#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：熔断快速切换（真实流量失败 → 十几秒内切换节点）与看门狗提前复查。

用法：python tools/test_breaker.py
不连内核、不改运行目录：日志用临时文件，cfg / is_running / 复核 / 切换全部 mock。
"""
import datetime
import importlib.util
import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location('aiproxy_mod', os.path.join(ROOT, 'aiproxy.py'))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)

TMP = os.path.join(ROOT, 'run', '.test-breaker-%d' % os.getpid())
os.makedirs(TMP, exist_ok=True)


def _line(group, host, err='context deadline exceeded', rule='DomainSuffix/x.com', age=0.0):
    now = datetime.datetime.now(datetime.timezone.utc) if age else datetime.datetime.now()
    ts = (now - datetime.timedelta(seconds=age)).strftime('%Y-%m-%dT%H:%M:%S.%f') + ('+00:00' if age else '')
    return ('time="%s" level=warning msg="[TCP] dial %s (match %s) '
            '127.0.0.1:54741 --> %s:443 error: %s"\n' % (ts, group, rule, host, err))


class _Stop(Exception):
    pass


class LogTimeTest(unittest.TestCase):
    def test_offset_timestamp(self):
        t = ap.log_time(_line('AI', 'a.com', age=5).rstrip('\n'))
        self.assertIsNotNone(t)
        self.assertTrue(3 <= time.time() - t <= 9)

    def test_naive_is_local(self):
        t = ap.log_time('time="2026-12-27T18:48:34" level=warning msg="x"')
        self.assertEqual(t, datetime.datetime(2026, 12, 27, 18, 48, 34).timestamp())

    def test_garbage_is_none(self):
        self.assertIsNone(ap.log_time('time="x" level=warning msg="x"'))
        self.assertIsNone(ap.log_time('level=warning msg="x"'))


class BreakerParseTest(unittest.TestCase):
    def test_ai_dial_timeout(self):
        self.assertEqual(ap.breaker_parse(_line('AI', 'api.openai.com')), ('ai', 'api.openai.com'))

    def test_global_group_maps_to_global(self):
        self.assertEqual(ap.breaker_parse(_line('PROXY', 'www.youtube.com', 'i/o timeout')), ('global', 'www.youtube.com'))

    def test_other_groups_ignored(self):
        self.assertIsNone(ap.breaker_parse(_line('MUSE', 'muse.ai', 'i/o timeout')))
        self.assertIsNone(ap.breaker_parse(_line('DIRECT', 'www.baidu.com')))

    def test_rejected_not_counted(self):
        # 规则/解析类拒绝不代表节点故障
        self.assertIsNone(ap.breaker_parse(_line('PROXY', 'x.com', 'connection rejected: open connection to x.com:443 using outbound/direct')))

    def test_ipv6_host(self):
        self.assertEqual(ap.breaker_parse(_line('AI', '[2600:90c:110::1]', 'connection refused')), ('ai', '2600:90c:110::1'))

    def test_non_log_line(self):
        self.assertIsNone(ap.breaker_parse('time="x" level=info msg="[TCP] 127.0.0.1:1 --> a.com:443 match AI using AI"'))
        self.assertIsNone(ap.breaker_parse(''))


class BreakerTripTest(unittest.TestCase):
    def _ev(self, group, hosts, n_each=3, now=None):
        now = time.time() if now is None else now
        out = []
        for h in hosts:
            out += [(now, group, h)] * n_each
        return out

    def test_trips_when_fails_and_hosts_reached(self):
        self.assertTrue(ap.breaker_should_trip(self._ev('ai', ['a.com', 'b.com', 'c.com'])))

    def test_single_host_not_enough(self):
        self.assertFalse(ap.breaker_should_trip(self._ev('ai', ['a.com'], n_each=20)))

    def test_few_fails_not_enough(self):
        self.assertFalse(ap.breaker_should_trip(self._ev('ai', ['a.com', 'b.com', 'c.com'], n_each=1)))

    def test_groups_isolated(self):
        ev = self._ev('global', ['a.com', 'b.com', 'c.com'])
        self.assertFalse(ap.breaker_should_trip(ev, group='ai'))
        self.assertTrue(ap.breaker_should_trip(ev, group='global'))

    def test_old_events_expire(self):
        now = time.time()
        ev = self._ev('ai', ['a.com', 'b.com', 'c.com'], now=now - ap.BREAKER_WINDOW - 5)
        self.assertFalse(ap.breaker_should_trip(ev, now=now))
        ev += self._ev('ai', ['a.com', 'b.com', 'c.com'], n_each=1, now=now)
        # 窗口内只剩 3 条：条数不够
        self.assertFalse(ap.breaker_should_trip(ev, now=now))

    def test_custom_thresholds(self):
        ev = self._ev('ai', ['a.com', 'b.com'], n_each=2)
        self.assertTrue(ap.breaker_should_trip(ev, min_fails=4, min_hosts=2))


class TailReadTest(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(TMP, 'mihomo-%s.log' % self.id().split('.')[-1])
        if os.path.exists(self.path):
            os.remove(self.path)
        self.st = {'pos': 0}

    def _w(self, s):
        with open(self.path, 'a', encoding='utf-8', newline='') as f:
            f.write(s)

    def test_missing_file_resets(self):
        self.assertEqual(ap._tail_read(self.path, self.st), '')
        self.assertEqual(self.st['pos'], 0)

    def test_incremental_and_partial_line(self):
        self._w('a\nb\n')
        self.assertEqual(ap._tail_read(self.path, self.st), 'a\nb\n')
        self.assertEqual(ap._tail_read(self.path, self.st), '')
        self._w('par')
        self.assertEqual(ap._tail_read(self.path, self.st), '')
        self._w('tial\n')
        self.assertEqual(ap._tail_read(self.path, self.st), 'partial\n')

    def test_truncated_file_reread_from_start(self):
        self._w('old-older-older\n')
        ap._tail_read(self.path, self.st)
        with open(self.path, 'w', encoding='utf-8', newline='') as f:
            f.write('new\n')
        self.assertEqual(ap._tail_read(self.path, self.st), 'new\n')


class WatchNapTest(unittest.TestCase):
    def test_first_failure_rechecks_early(self):
        self.assertEqual(ap._watch_next_nap(1, 300), 20)
        self.assertEqual(ap._watch_next_nap(1, 300, recheck=5), 5)

    def test_otherwise_full_interval(self):
        self.assertEqual(ap._watch_next_nap(0, 300), 300)
        self.assertEqual(ap._watch_next_nap(2, 300), 300)
        self.assertEqual(ap._watch_next_nap(1, 10), 10)   # 间隔比复查还短时不被拉长


class RecoverGroupTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self._orig = {}
        for name, fn in (('state', lambda: self.st),
                         ('save_state', lambda: self.calls.append(('save',))),
                         ('_failover_to_backup', lambda group, verbose=True: self.calls.append(('backup', group)) or self.backup_ok),
                         ('pick_best', lambda verbose=True: self.calls.append(('pick', 'ai'))),
                         ('pick_global', lambda verbose=True: self.calls.append(('pick', 'global')))):
            self._orig[name] = getattr(ap, name)
            setattr(ap, name, fn)
        self.st = {'pinned': 'main', 'bad': {}, 'global_pinned': 'gmain', 'bad_global': {}}
        self.backup_ok = False

    def tearDown(self):
        for k, v in self._orig.items():
            setattr(ap, k, v)

    def test_blacklists_pinned_then_reselects(self):
        self.assertTrue(ap._recover_group('ai', verbose=False))
        self.assertIn('main', self.st['bad'])
        self.assertEqual(self.calls, [('save',), ('backup', 'ai'), ('pick', 'ai')])

    def test_backup_hit_skips_full_pick(self):
        self.backup_ok = True
        self.assertTrue(ap._recover_group('ai', verbose=False))
        self.assertEqual(self.calls, [('save',), ('backup', 'ai')])
        self.assertEqual(self.st['pinned'], 'main')   # 备用切换函数自己写 pinned

    def test_clear_pinned_not_blacklisted(self):
        ap._recover_group('ai', clear_pinned=True, verbose=False)
        self.assertEqual(self.st['pinned'], '')
        self.assertEqual(self.st['bad'], {})

    def test_global_uses_global_keys(self):
        ap._recover_group('global', verbose=False)
        self.assertIn('gmain', self.st['bad_global'])
        self.assertEqual(self.st['bad'], {})
        self.assertEqual(self.calls[-1], ('pick', 'global'))


class BreakerLoopTest(unittest.TestCase):
    """跑线程体的一轮：sleep 第一次放行、第二次抛出结束循环。"""

    def setUp(self):
        self.path = os.path.join(TMP, 'loop.log')
        self._orig = {}
        self.st = {'pinned': 'main', 'bad': {}}
        self.calls = []
        self.backup_ok = True
        self.confirm = False
        self.busy = ''
        self.cfg = {'breaker': True, 'log_level': 'info'}
        for name, fn in (('LOG_PATH', self.path),
                         ('cfg', lambda: self.cfg),
                         ('is_running', lambda: True),
                         ('_breaker_confirm_up', lambda group: self.confirm),
                         ('state', lambda: self.st),
                         ('save_state', lambda: None),
                         ('_failover_to_backup', lambda group, verbose=True: self.calls.append(('backup', group)) or self.backup_ok),
                         ('pick_best', lambda verbose=True: self.calls.append(('pick', 'ai')))):
            self._orig[name] = getattr(ap, name)
            setattr(ap, name, fn)
        ap._BREAKER.update({'pos': 0, 'events': [], 'trips': 0, 'last_trip': 0.0, 'last_reason': ''})
        ap.BUSY['op'] = ''
        self._sleeps = 0

        def fake_sleep(sec):
            self._sleeps += 1
            self.assertEqual(sec, ap.BREAKER_STEP)
            if self._sleeps >= 2:
                raise _Stop()
        self._orig['sleep'] = ap.time.sleep
        ap.time.sleep = fake_sleep

    def tearDown(self):
        ap.time.sleep = self._orig['sleep']
        for k, v in self._orig.items():
            setattr(ap, k, v)
        ap.BUSY['op'] = ''
        ap._BREAKER.update({'pos': 0, 'events': [], 'trips': 0, 'last_trip': 0.0, 'last_reason': ''})

    def _write(self, lines):
        with open(self.path, 'w', encoding='utf-8', newline='') as f:
            f.write(''.join(lines))

    def _run(self):
        with self.assertRaises(_Stop):
            ap._breaker_loop(verbose=False)

    def test_trips_and_switches(self):
        self._write([_line('AI', h) for h in ('a.com', 'b.com', 'c.com') for _ in range(2)])
        self._run()
        self.assertEqual(ap._BREAKER['trips'], 1)
        self.assertEqual(ap._BREAKER['last_reason'], 'ai')
        self.assertEqual(self.calls, [('backup', 'ai')])
        self.assertIn('main', self.st['bad'])

    def test_confirm_up_means_no_switch(self):
        self.confirm = True
        self._write([_line('AI', h) for h in ('a.com', 'b.com', 'c.com') for _ in range(2)])
        self._run()
        self.assertEqual(ap._BREAKER['trips'], 0)

    def test_old_log_lines_ignored(self):
        # 控制台重启后补读的旧日志：条数再多、站点再多也不计入当前窗口
        self._write([_line('AI', h, age=600) for h in ('a.com', 'b.com', 'c.com') for _ in range(3)])
        self._run()
        self.assertEqual(ap._BREAKER['trips'], 0)
        self.assertEqual(ap._BREAKER['events'], [])
        self.assertEqual(self.calls, [])
        self.assertEqual(self.calls, [])
        self.assertEqual(ap._BREAKER['events'], [])   # 证据已清，不会反复复核

    def test_busy_skips_this_round(self):
        ap.BUSY['op'] = 'test'
        self._write([_line('AI', h) for h in ('a.com', 'b.com', 'c.com') for _ in range(2)])
        self._run()
        self.assertEqual(ap._BREAKER['trips'], 0)
        self.assertEqual(self.calls, [])

    def test_disabled_by_config(self):
        self.cfg = {'breaker': False}
        self._write([_line('AI', h) for h in ('a.com', 'b.com', 'c.com') for _ in range(2)])
        self._run()
        self.assertEqual(ap._BREAKER['trips'], 0)
        self.assertEqual(ap._BREAKER['pos'], os.path.getsize(self.path))   # 读位照常推进

    def test_disabled_by_silent_log_level(self):
        self.cfg = {'breaker': True, 'log_level': 'silent'}
        self._write([_line('AI', h) for h in ('a.com', 'b.com', 'c.com') for _ in range(2)])
        self._run()
        self.assertEqual(ap._BREAKER['trips'], 0)

    def test_lock_released_after_trip(self):
        self._write([_line('AI', h) for h in ('a.com', 'b.com', 'c.com') for _ in range(2)])
        self._run()
        self.assertTrue(ap._busy('probe'))
        ap._free()


if __name__ == '__main__':
    try:
        unittest.main(verbosity=2)
    finally:
        try:
            os.rmdir(TMP)
        except OSError:
            pass
