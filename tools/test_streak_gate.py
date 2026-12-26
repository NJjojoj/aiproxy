#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：1.1.13 B4 进池门槛（_streak_update / _streak_admit + pick_best / pick_global 插桩）。

用法：python tools/test_streak_gate.py
不连内核、不改运行目录：state / verify_cache 都指向临时目录，api / select_node /
test_all_delays / verify_via_proxy 全部 mock。
"""
import importlib.util
import os
import sys
import shutil
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location('aiproxy_mod', os.path.join(ROOT, 'aiproxy.py'))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)


def _mk_tmp():
    d = os.path.join(ROOT, 'run', '.test-streak-%d-%d' % (os.getpid(), int(time.time() * 1000) % 100000))
    os.makedirs(d, exist_ok=True)
    return d


def _node(name, delay=100, alive=True):
    return {'name': name, 'delay': delay, 'alive': alive}


class StreakGateTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = _mk_tmp()
        self._orig = {}
        for k, v in (('STATE_PATH', os.path.join(self.tmpdir, 'state.json')),
                     ('VERIFY_CACHE_PATH', os.path.join(self.tmpdir, 'verify_cache.json')),
                     ('STATS_PATH', os.path.join(self.tmpdir, 'stats.json'))):
            self._orig[k] = getattr(ap, k)
            setattr(ap, k, v)
        ap._state = None
        ap._state_mtime = 0.0
        ap._VERIFY_CACHE.clear()
        ap._VERIFY_CACHE_LOADED[0] = False
        self.selects = []
        self._patch('api', lambda method, path, body=None, timeout=15: {'all': [], 'now': ''})
        self._patch('select_node', self._fake_select)
        self._patch('verify_targets', lambda group='ai': [('t1', 'http://t1', True)])
        self._patch('core_indices', lambda group, checks=None: [0])
        self._patch('ai_lock_code', lambda: None)
        self._patch('lock_mismatch', lambda gi, code: False)
        self._patch('node_ok_for_ai', lambda res, checks=None: bool((res.get('t1') or (0, 0))[0]))
        self._patch('node_ok_for_global', lambda res, checks=None: bool((res.get('t1') or (0, 0))[0]))
        self._patch('verify_via_proxy', self._fake_verify)
        self.verify_results = {}
        self.cur = ''
        self._patch('verify_public', lambda res: {k: list(v) for k, v in res.items() if not k.startswith('_')})
        self._patch('remember_geo', lambda res, st=None: None)
        self._patch('remember_ai_geo', lambda res, st=None: None)
        self._patch('test_all_delays', self._fake_delays)
        self.delays = {}

    def tearDown(self):
        for k, v in self._orig.items():
            setattr(ap, k, v)
        ap._state = None
        ap._state_mtime = 0.0
        ap._VERIFY_CACHE.clear()
        ap._VERIFY_CACHE_LOADED[0] = False
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _patch(self, name, fn):
        self._orig.setdefault(name, getattr(ap, name))
        setattr(ap, name, fn)

    def _fake_select(self, name, group=None):
        self.selects.append((name, group))
        self.cur = name

    def _fake_verify(self, indices=None, timeout=12, checks=None, group='ai', light=False):
        # 仿生产形态：值是 (状态码, 毫秒) 元组，不含 '_ok'（pick_best 会把 res 原样存进 n['verify']）
        return dict(self.verify_results.get(self.cur, {'t1': (200, 50)}))

    def _fake_delays(self, group=None, verbose=False):
        return list(self.delays.get(group) or [])

    def _seed(self, **kw):
        st = {'pinned': 'main', 'bad': {}, 'last_verify': {}, 'backup': [],
              'global_pinned': 'gmain', 'bad_global': {}, 'global_backup': []}
        st.update(kw)
        ap.save_json(ap.STATE_PATH, st)
        ap._state = None
        ap._state_mtime = 0.0
        return ap.state()

    # ---------- _streak_update ----------

    def test_streak_update_accumulates_and_clears(self):
        st = self._seed()
        hist = ap._streak_update(st, 'alive_streak', ['a', 'b'])
        self.assertEqual(hist['a'], 1)
        self.assertEqual(hist['b'], 1)
        hist = ap._streak_update(st, 'alive_streak', ['a'])
        self.assertEqual(hist['a'], 2)
        self.assertNotIn('b', hist)          # 缺席一轮即清零
        self.assertEqual(ap.state()['alive_streak'], {'a': 2})   # 已落盘

    def test_streak_groups_independent(self):
        st = self._seed()
        ap._streak_update(st, 'alive_streak', ['a'])
        ap._streak_update(st, 'alive_streak_global', ['b'])
        self.assertEqual(ap.state()['alive_streak'], {'a': 1})
        self.assertEqual(ap.state()['alive_streak_global'], {'b': 1})
        # AI 组缺席不影响外网组计数
        ap._streak_update(st, 'alive_streak', [])
        self.assertEqual(ap.state()['alive_streak'], {})
        self.assertEqual(ap.state()['alive_streak_global'], {'b': 1})

    # ---------- _streak_admit ----------

    def test_first_round_not_admitted(self):
        st = self._seed()
        ap._streak_update(st, 'alive_streak', ['a', 'b'])
        alive = [_node('a'), _node('b')]
        ready, gated = ap._streak_admit(st, 'alive_streak', alive)
        self.assertFalse(gated)              # 首轮没人达标：门槛不启用，回退全量
        self.assertEqual([n['name'] for n in ready], ['a', 'b'])

    def test_second_round_admitted(self):
        st = self._seed()
        ap._streak_update(st, 'alive_streak', ['a', 'b'])
        ap._streak_update(st, 'alive_streak', ['a', 'b'])
        alive = [_node('a'), _node('b')]
        ready, gated = ap._streak_admit(st, 'alive_streak', alive)
        self.assertTrue(gated)
        self.assertEqual([n['name'] for n in ready], ['a', 'b'])
        # 连击被打断后重新计数：第三轮只来 a，b 清零；第四轮 a 在池、b 不在
        ap._streak_update(st, 'alive_streak', ['a'])
        ap._streak_update(st, 'alive_streak', ['a', 'b'])
        ready, gated = ap._streak_admit(st, 'alive_streak', [_node('a'), _node('b')])
        self.assertTrue(gated)
        self.assertEqual([n['name'] for n in ready], ['a'])

    def test_empty_ready_pool_falls_back(self):
        st = self._seed()
        ap._streak_update(st, 'alive_streak', ['a'])   # 全部只有 1 连击
        alive = [_node('a'), _node('b')]
        ready, gated = ap._streak_admit(st, 'alive_streak', alive)
        self.assertFalse(gated)
        self.assertEqual([n['name'] for n in ready], ['a', 'b'])

    # ---------- pick_best / pick_global 插桩 ----------

    def test_pick_best_gates_low_streak(self):
        self._seed()
        st = ap.state()
        ap._streak_update(st, 'alive_streak', ['good', 'flaky'])
        ap._streak_update(st, 'alive_streak', ['good', 'flaky'])
        ap._streak_update(st, 'alive_streak', ['good'])    # flaky 断连击，只剩 good 达标
        self.delays[None] = [_node('good', 80), _node('flaky', 60)]
        self.selects = []
        chosen = ap.pick_best(top=6, verbose=False, by_speed=False, want=1, scan=30)
        self.assertEqual(chosen['name'], 'good')
        self.assertEqual(ap.state()['pinned'], 'good')
        names = [s[0] for s in self.selects]
        self.assertIn('good', names)
        self.assertNotIn('flaky', names)     # 未达标节点不进验证池

    def test_pick_best_falls_back_when_nobody_ready(self):
        self._seed()
        st = ap.state()
        self.assertNotIn('alive_streak', st)               # 不播连击：起点无任何存活记录
        self.delays[None] = [_node('x', 80), _node('y', 60)]
        self.verify_results = {'x': {'t1': (0, 0)}}          # x 验证不过，轮到 y
        self.selects = []
        chosen = ap.pick_best(top=6, verbose=False, by_speed=False, want=1, scan=30)
        names = [s[0] for s in self.selects]
        self.assertIn('x', names)
        self.assertIn('y', names)            # 达标池为空 → 回退全量，冷启动不锁死
        self.assertEqual(chosen['name'], 'y')
        self.assertEqual(ap.state()['pinned'], 'y')
        self.assertIn('x', ap.state()['bad'])
        # 全程无节点达到 STREAK_MIN（测速后都只有 1）：走的是门槛未启用的回退分支，不是普通入池
        hist = ap.state()['alive_streak']
        self.assertTrue(hist and all(v < ap.STREAK_MIN for v in hist.values()))

    def test_pick_global_independent_gate(self):
        self._seed()
        st = ap.state()
        ap._streak_update(st, 'alive_streak_global', ['ggood', 'gflaky'])
        ap._streak_update(st, 'alive_streak_global', ['ggood', 'gflaky'])
        ap._streak_update(st, 'alive_streak_global', ['ggood'])
        # AI 组同轮存活不该动外网组计数
        ap._streak_update(st, 'alive_streak', ['ggood'])
        self.delays[ap.GROUP_G_AUTO] = [_node('ggood', 90), _node('gflaky', 70)]
        self.selects = []
        chosen = ap.pick_global(top=8, verbose=False, by_speed=False, want=1, scan=12)
        self.assertEqual(chosen['name'], 'ggood')
        self.assertEqual(ap.state()['global_pinned'], 'ggood')
        names = [s[0] for s in self.selects]
        self.assertIn('ggood', names)
        self.assertNotIn('gflaky', names)
        # pick_global 内部又记了一轮（测速里 gflaky 重新出现 → 断连击清零后从 1 重新起算）
        self.assertEqual(ap.state()['alive_streak_global'], {'ggood': 4, 'gflaky': 1})

    # ---------- 1.1.14 合并审查修复回归 ----------

    def test_light_verify_keeps_claude_region_veto(self):
        self._seed()
        st = ap.state()
        ap._streak_update(st, 'alive_streak', ['us1'])
        ap._streak_update(st, 'alive_streak', ['us1'])
        self._patch('verify_targets', lambda group='ai': [('t1', 'http://t1', True), ('Claude', 'https://claude.ai/', False)])
        self._patch('core_indices', lambda group, checks=None: [0])
        self._patch('node_ok_for_ai', self._orig['node_ok_for_ai'])
        self._patch('opener_proxy', lambda: None)
        self._patch('anthropic_probe', lambda opener, timeout=10: ('region', 'claude.ai 403 地区不可用', 403, 100))
        self.delays[None] = [_node('us1', 80)]
        self.verify_results = {'us1': {'t1': (200, 50)}}
        self.selects = []
        chosen = ap.pick_best(top=6, verbose=False, by_speed=False, want=1, scan=30)
        self.assertIsNone(chosen)                       # 轻验证通过 core，但 Claude 地区被拒 → 否决
        self.assertEqual(ap.state()['pinned'], '')
        self.assertIn('us1', ap.state()['bad'])

    def test_light_verify_keeps_us_lock(self):
        self._seed()
        st = ap.state()
        ap._streak_update(st, 'alive_streak', ['US - node1', 'US - node2'])
        ap._streak_update(st, 'alive_streak', ['US - node1', 'US - node2'])
        self._patch('ai_lock_code', lambda: 'US')
        self._patch('lock_mismatch', self._orig['lock_mismatch'])
        self._patch('node_ok_for_ai', self._orig['node_ok_for_ai'])
        self.delays[None] = [_node('US - node1', 80), _node('US - node2', 90)]
        self.verify_results = {
            'US - node1': {'t1': (200, 50), '_ai_geo_info': {'countryCode': 'DE', 'cf_loc': 'DE'}},
            'US - node2': {'t1': (200, 50), '_ai_geo_info': {'countryCode': 'US', 'cf_loc': 'US'}},
        }
        self.selects = []
        chosen = ap.pick_best(top=6, verbose=False, by_speed=False, want=1, scan=30)
        self.assertEqual(chosen['name'], 'US - node2')   # 名写 US、出口 DE 的节点被地区锁否决
        self.assertIn('US - node1', ap.state()['bad'])
        self.assertEqual(ap.state()['pinned'], 'US - node2')

    def test_sens_ok_rejects_blocked_responses(self):
        for code in (200, 204, 301, 302):
            self.assertTrue(ap.sens_ok(code), code)
        for code in (0, 403, 429, 500, 503):
            self.assertFalse(ap.sens_ok(code), code)

    def test_pick_global_sens_counts_only_acceptable_responses(self):
        self._seed()
        st = ap.state()
        ap._streak_update(st, 'alive_streak_global', ['g1'])
        ap._streak_update(st, 'alive_streak_global', ['g1'])
        self._patch('verify_targets', lambda group='ai': [('t1', 'http://t1', True), ('Reddit', 'https://www.reddit.com/', False)])
        self._patch('core_indices', lambda group, checks=None: [0])
        self.delays[ap.GROUP_G_AUTO] = [_node('g1', 80)]
        self.verify_results = {'g1': {'t1': (200, 50), 'Reddit': (403, 80)}}
        self.selects = []
        chosen = ap.pick_global(top=8, verbose=False, by_speed=False, want=1, scan=12)
        self.assertEqual(chosen['name'], 'g1')
        self.assertEqual(chosen['sens'], 0)             # 403 拒绝响应不算通过
        with open(ap.STATS_PATH, 'r', encoding='utf-8') as f:
            import json
            day = json.load(f)[time.strftime('%Y-%m-%d')]
        self.assertEqual(day.get('global_sens_pass'), 0)

    def test_stats_alerts_zero_us_when_scan_recorded(self):
        # 1.1.16：US 存活告警改为实时口径（直接数内核当前存活的 US 节点），不再读每日统计
        self._patch('all_nodes', lambda: [{'name': '🇺🇸 US Node %d' % i, 'alive': True} for i in range(10)])
        alerts = ap.stats_alerts()
        self.assertFalse(any('US 存活节点' in a for a in alerts), alerts)
        self._patch('all_nodes', lambda: [{'name': '🇺🇸 US Node 1', 'alive': True},
                                          {'name': '🇯🇵 JP Node 1', 'alive': True}])
        alerts = ap.stats_alerts()
        self.assertTrue(any('US 存活节点仅 1 个' in a for a in alerts), alerts)


if __name__ == '__main__':
    unittest.main(verbosity=2)
