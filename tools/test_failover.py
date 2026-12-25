#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：C2 备用池秒切 _failover_to_backup 与 C1 验证缓存落盘。

用法：python tools/test_failover.py
不连内核、不改运行目录：state / verify_cache 都指向临时目录，api / select_node / verify_via_proxy 全部 mock。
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
    d = os.path.join(ROOT, 'run', '.test-failover-%d-%d' % (os.getpid(), int(time.time() * 1000) % 100000))
    os.makedirs(d, exist_ok=True)
    return d


class FailoverTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = _mk_tmp()
        self._orig = {}
        for k, v in (('STATE_PATH', os.path.join(self.tmpdir, 'state.json')),
                     ('VERIFY_CACHE_PATH', os.path.join(self.tmpdir, 'verify_cache.json'))):
            self._orig[k] = getattr(ap, k)
            setattr(ap, k, v)
        ap._state = None
        ap._state_mtime = 0.0
        ap._VERIFY_CACHE.clear()
        ap._VERIFY_CACHE_LOADED[0] = False
        self.calls = []
        self.verify_kwargs = []
        self.select_results = {}
        self.verify_results = {}
        self.all_members = {'AI': [], 'PROXY': []}
        self._patch('api', self._fake_api)
        self._patch('select_node', self._fake_select)
        self._patch('select_ok', lambda r: not (isinstance(r, dict) and (r.get('error') or r.get('message'))))
        self._patch('verify_targets', lambda group='ai': [('t1', 'http://t1', True), ('t2', 'http://t2', True)])
        self._patch('core_indices', lambda group, checks=None: [0, 1])
        self._patch('ai_lock_code', lambda: 'US')
        self._patch('lock_mismatch', lambda gi, code: False)
        self._patch('node_ok_for_ai', lambda res, checks=None: bool(res.get('_ok')))
        self._patch('node_ok_for_global', lambda res, checks=None: bool(res.get('_ok')))
        self._patch('verify_via_proxy', self._fake_verify)
        self._patch('verify_public', lambda res: {k: list(v) for k, v in res.items() if not k.startswith('_')})
        self._patch('remember_geo', lambda res, st=None: None)
        self._patch('remember_ai_geo', lambda res, st=None: None)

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

    def _fake_api(self, method, path, body=None, timeout=15):
        self.calls.append(('api', method, path))
        if method == 'GET' and path.startswith('/proxies/'):
            grp = 'AI' if path.endswith('/AI') else 'PROXY'
            return {'all': list(self.all_members[grp]), 'now': ''}
        return {}

    def _fake_select(self, name, group=None):
        self.calls.append(('select', name, group))
        return self.select_results.get(name, {})

    def _fake_verify(self, indices=None, timeout=12, checks=None, group='ai'):
        self.verify_kwargs.append({'indices': indices, 'group': group})
        # 按当前选中的节点返回结果
        cur = ''
        for c in reversed(self.calls):
            if c[0] == 'select':
                cur = c[1]
                break
        return dict(self.verify_results.get(cur, {'_ok': False}))

    def _seed(self, **kw):
        st = {'pinned': 'main', 'bad': {}, 'last_verify': {'old': [200, 10]},
              'backup': [], 'global_pinned': 'gmain', 'bad_global': {}, 'global_backup': []}
        st.update(kw)
        ap.save_json(ap.STATE_PATH, st)
        ap._state = None
        ap._state_mtime = 0.0
        return ap.state()

    def test_no_backup_returns_false(self):
        self._seed(backup=[])
        self.assertFalse(ap._failover_to_backup('ai', verbose=False))
        self.assertEqual(self.calls, [])

    def test_first_backup_succeeds(self):
        self._seed(backup=['b1', 'b2', 'b3'])
        self.all_members['AI'] = ['main', 'b1', 'b2', 'b3']
        self.verify_results['b1'] = {'_ok': True, 't1': (200, 50), 't2': (204, 40), '_claude': 'ok'}
        self.assertTrue(ap._failover_to_backup('ai', verbose=False))
        st = ap.state()
        self.assertEqual(st['pinned'], 'b1')
        self.assertEqual(st['backup'], ['b2', 'b3'])
        self.assertEqual(st['last_verify']['old'], [200, 10])
        self.assertEqual(st['last_verify']['t1'], [200, 50])
        self.assertEqual(st['claude_region'], 'ok')
        self.assertNotIn('b1', st['bad'])
        # AI 组必须把 group='ai' 传给 verify_via_proxy（否则地区锁/Claude 探测被跳过）
        self.assertEqual(self.verify_kwargs[-1]['group'], 'ai')
        self.assertIn(('select', 'b1', None), self.calls)

    def test_failed_backup_blacklisted_then_next(self):
        self._seed(backup=['b1', 'b2'])
        self.all_members['AI'] = ['main', 'b1', 'b2']
        self.verify_results['b1'] = {'_ok': False}
        self.verify_results['b2'] = {'_ok': True, 't1': (200, 50)}
        self.assertTrue(ap._failover_to_backup('ai', verbose=False))
        st = ap.state()
        self.assertEqual(st['pinned'], 'b2')
        self.assertEqual(st['backup'], [])
        self.assertIn('b1', st['bad'])
        self.assertNotIn('b2', st['bad'])

    def test_select_failure_blacklisted(self):
        self._seed(backup=['b1', 'b2'])
        self.all_members['AI'] = ['main', 'b1', 'b2']
        self.select_results['b1'] = {'message': 'Selector update error: proxy not exist'}
        self.verify_results['b2'] = {'_ok': True}
        self.assertTrue(ap._failover_to_backup('ai', verbose=False))
        st = ap.state()
        self.assertEqual(st['pinned'], 'b2')
        self.assertIn('b1', st['bad'])

    def test_all_fail_returns_false_and_clears_backup(self):
        self._seed(backup=['b1', 'b2'])
        self.all_members['AI'] = ['main', 'b1', 'b2']
        self.verify_results['b1'] = {'_ok': False}
        self.verify_results['b2'] = {'_ok': False}
        self.assertFalse(ap._failover_to_backup('ai', verbose=False))
        st = ap.state()
        self.assertEqual(st['backup'], [])
        self.assertEqual(st['pinned'], 'main')
        self.assertIn('b1', st['bad'])
        self.assertIn('b2', st['bad'])

    def test_dropped_backup_removed(self):
        self._seed(backup=['gone', 'b1'])
        self.all_members['AI'] = ['main', 'b1']
        self.verify_results['b1'] = {'_ok': True}
        self.assertTrue(ap._failover_to_backup('ai', verbose=False))
        st = ap.state()
        self.assertEqual(st['pinned'], 'b1')
        self.assertEqual(st['backup'], [])
        self.assertNotIn('gone', st['bad'])

    def test_only_dropped_backups_returns_false(self):
        self._seed(backup=['gone'])
        self.all_members['AI'] = ['main']
        self.assertFalse(ap._failover_to_backup('ai', verbose=False))
        self.assertEqual(ap.state()['backup'], [])

    def test_ai_region_lock_mismatch_rejects(self):
        self._seed(backup=['b1', 'b2'])
        self.all_members['AI'] = ['main', 'b1', 'b2']
        self._patch('lock_mismatch', lambda gi, code: gi.get('countryCode') == 'DE')
        self.verify_results['b1'] = {'_ok': True, '_ai_geo_info': {'countryCode': 'DE'}}
        self.verify_results['b2'] = {'_ok': True, '_ai_geo_info': {'countryCode': 'US'}}
        self.assertTrue(ap._failover_to_backup('ai', verbose=False))
        st = ap.state()
        self.assertEqual(st['pinned'], 'b2')
        self.assertIn('b1', st['bad'])

    def test_global_group(self):
        self._seed(global_backup=['g1', 'g2'])
        self.all_members['PROXY'] = ['gmain', 'g1', 'g2']
        self.verify_results['g1'] = {'_ok': True, 't1': (200, 30)}
        self.assertTrue(ap._failover_to_backup('global', verbose=False))
        st = ap.state()
        self.assertEqual(st['global_pinned'], 'g1')
        self.assertEqual(st['global_backup'], ['g2'])
        self.assertEqual(self.verify_kwargs[-1]['group'], 'global')
        self.assertIn(('select', 'g1', ap.GROUP_G), self.calls)

    def test_global_all_fail_uses_bad_global(self):
        self._seed(global_backup=['g1'])
        self.all_members['PROXY'] = ['gmain', 'g1']
        self.verify_results['g1'] = {'_ok': False}
        self.assertFalse(ap._failover_to_backup('global', verbose=False))
        st = ap.state()
        self.assertEqual(st['global_backup'], [])
        self.assertIn('g1', st['bad_global'])
        self.assertNotIn('g1', st['bad'])

    def test_api_error_returns_false_keeps_backup(self):
        self._seed(backup=['b1'])
        self._patch('api', lambda *a, **k: {'error': 'timeout'})
        self.assertFalse(ap._failover_to_backup('ai', verbose=False))
        self.assertEqual(ap.state()['backup'], ['b1'])


class VerifyCacheTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = _mk_tmp()
        self._orig = ap.VERIFY_CACHE_PATH
        ap.VERIFY_CACHE_PATH = os.path.join(self.tmpdir, 'verify_cache.json')
        ap._VERIFY_CACHE.clear()
        ap._VERIFY_CACHE_LOADED[0] = False

    def tearDown(self):
        ap.VERIFY_CACHE_PATH = self._orig
        ap._VERIFY_CACHE.clear()
        ap._VERIFY_CACHE_LOADED[0] = False
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_flush_and_reload_within_ttl(self):
        calls = []

        def fn():
            calls.append(1)
            return True, {'t1': (200, 55), '_geo': 'US', '_geo_info': {'countryCode': 'US'}}
        ok, res = ap._verify_cached('ai', 'nodeA', fn)
        self.assertTrue(ok)
        self.assertTrue(os.path.exists(ap.VERIFY_CACHE_PATH))
        # 模拟进程重启：清内存、重置加载标记
        ap._VERIFY_CACHE.clear()
        ap._VERIFY_CACHE_LOADED[0] = False
        ok2, res2 = ap._verify_cached('ai', 'nodeA', fn)
        self.assertTrue(ok2)
        self.assertEqual(len(calls), 1)
        self.assertEqual(res2['t1'][0], 200)
        self.assertEqual(res2['_geo_info']['countryCode'], 'US')

    def test_expired_cache_not_loaded(self):
        ap._VERIFY_CACHE[('ai', 'old')] = (time.time() - ap.VERIFY_CACHE_TTL - 5, True, {'t1': (200, 1)})
        ap._verify_cache_flush()
        ap._VERIFY_CACHE.clear()
        ap._VERIFY_CACHE_LOADED[0] = False
        ap._verify_cache_load()
        self.assertNotIn(('ai', 'old'), ap._VERIFY_CACHE)

    def test_corrupt_file_ignored(self):
        with open(ap.VERIFY_CACHE_PATH, 'w', encoding='utf-8') as f:
            f.write('{not json')
        ap._verify_cache_load()
        self.assertEqual(ap._VERIFY_CACHE, {})


if __name__ == '__main__':
    unittest.main(verbosity=2)
