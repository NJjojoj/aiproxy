#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：1.1.19 自动清理失效节点（_filter_sub_text_names / _sanitize_sub_file / TTL 释放）。

用法：python tools/test_dead_prune.py
不连内核、不改真实配置：state 指向临时目录。
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location('aiproxy_mod', os.path.join(ROOT, 'aiproxy.py'))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)

YAML = """proxies:
- name: 🇺🇸 US UDP 01
  server: 1.1.1.1
  port: 443
  type: ss
- name: '🇭🇰 HK 保送 91'
  server: 2.2.2.2
  port: 8443
  type: vless
- name: 其他 001
  server: 3.3.3.3
  port: 80
  type: vmess
proxy-groups:
- name: G
  type: select
"""


class DeadPruneTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aiproxy-deadprune-')
        self._orig_state_path = ap.STATE_PATH
        ap.STATE_PATH = os.path.join(self.tmp, 'state.json')
        ap._state = None
        ap._state_mtime = 0.0

    def tearDown(self):
        ap.STATE_PATH = self._orig_state_path
        ap._state = None
        ap._state_mtime = 0.0
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_default_on(self):
        self.assertTrue(ap.DEFAULTS['auto_prune_dead'])

    def test_yaml_filter_drops_named_only(self):
        out, dropped = ap._filter_conf_text_names(YAML, {'其他 001', '🇭🇰 HK 保送 91'})
        self.assertEqual(dropped, 2)
        self.assertIn('US UDP 01', out)
        self.assertNotIn('其他 001', out)
        self.assertNotIn('HK 保送 91', out)
        self.assertIn('proxy-groups:', out)

    def test_yaml_filter_no_match(self):
        out, dropped = ap._filter_conf_text_names(YAML, {'不存在'})
        self.assertIsNone(out)
        self.assertEqual(dropped, 0)

    def test_json_filter(self):
        text = json.dumps({'proxies': [
            {'name': 'A', 'type': 'ss', 'server': '1.1.1.1', 'port': 1},
            {'name': 'B', 'type': 'ss', 'server': '2.2.2.2', 'port': 2},
        ]}, ensure_ascii=False)
        out, dropped = ap._filter_sub_text_names(text, {'B'})
        self.assertEqual(dropped, 1)
        self.assertEqual([n['name'] for n in json.loads(out)['proxies']], ['A'])

    def test_sanitize_sub_file_drops_pruned(self):
        p = os.path.join(self.tmp, 'sub.yaml')
        with open(p, 'w', encoding='utf-8') as f:
            f.write(YAML)
        ap.save_json(ap.STATE_PATH, {'dead_pruned': {'其他 001': time.time()}})
        ap._state = None
        ap._state_mtime = 0.0
        c = dict(ap.DEFAULTS, exclude_types=[])
        n = ap._sanitize_sub_file(p, c)
        self.assertEqual(n, 1)
        txt = open(p, encoding='utf-8').read()
        self.assertNotIn('其他 001', txt)
        self.assertIn('US UDP 01', txt)
        # 第二次没有可删的，返回 0
        self.assertEqual(ap._sanitize_sub_file(p, c), 0)

    def test_sanitize_disabled_setting(self):
        p = os.path.join(self.tmp, 'sub2.yaml')
        with open(p, 'w', encoding='utf-8') as f:
            f.write(YAML)
        ap.save_json(ap.STATE_PATH, {'dead_pruned': {'其他 001': time.time()}})
        ap._state = None
        ap._state_mtime = 0.0
        c = dict(ap.DEFAULTS, exclude_types=[], auto_prune_dead=False)
        self.assertEqual(ap._sanitize_sub_file(p, c), 0)
        self.assertIn('其他 001', open(p, encoding='utf-8').read())

    def test_ttl_release(self):
        old = time.time() - ap.DEAD_PRUNE_TTL - 10
        st = {'dead_pruned': {'old-node': old, 'new-node': time.time()}}
        changed = ap._prune_bad(st)
        self.assertTrue(changed)
        self.assertEqual(list(st['dead_pruned'].keys()), ['new-node'])


class DeadPruneDecideTest(unittest.TestCase):
    """2027-01-01 修复：group delay 漏测不再直接判死，必须显式复测失败才计 streak。"""

    def test_missing_from_got_but_retest_ok_not_pruned(self):
        # 存活率正常但大量漏测的场景：100 个节点里 got 只有 20，其余显式复测全通过
        names2 = ['m%03d' % i for i in range(100)]
        alive2 = set(names2[:20])
        retest_ok = {nm: True for nm in names2[20:]}
        streak, pr, newly, skipped = ap.dead_prune_decide(
            names2, alive2, retest_ok, {}, {}, time.time())
        self.assertEqual(skipped, '')
        self.assertEqual(streak, {})
        self.assertEqual(pr, {})
        self.assertEqual(newly, [])

    def test_retest_fail_two_rounds_pruned(self):
        names = ['a', 'b', 'c'] + ['ok%02d' % i for i in range(20)]
        alive = set(names[3:])
        retest_ok = {'a': False, 'b': True, 'c': False}
        now = time.time()
        streak, pr, newly, skipped = ap.dead_prune_decide(
            names, alive, retest_ok, {}, {}, now)
        self.assertEqual(skipped, '')
        self.assertEqual(streak, {'a': 1, 'c': 1})
        self.assertEqual(pr, {})
        self.assertEqual(newly, [])
        streak, pr, newly, skipped = ap.dead_prune_decide(
            names, alive, retest_ok, streak, pr, now)
        self.assertEqual(streak, {'a': 2, 'c': 2})
        self.assertEqual(set(pr.keys()), {'a', 'c'})
        self.assertEqual(set(newly), {'a', 'c'})
        # 显式复测通过的直接清 streak
        retest_ok2 = {'a': True, 'b': True, 'c': False}
        streak, pr, newly, skipped = ap.dead_prune_decide(
            names, alive, retest_ok2, streak, pr, now)
        self.assertNotIn('a', streak)
        self.assertEqual(streak, {'c': 3})
        self.assertEqual(newly, [])

    def test_low_alive_rate_skipped(self):
        names = ['n%03d' % i for i in range(1000)]
        alive = set(names[:10])          # 1% < 5%
        retest_ok = {nm: False for nm in names[10:]}
        old_streak = {'n500': 1}
        streak, pr, newly, skipped = ap.dead_prune_decide(
            names, alive, retest_ok, old_streak, {}, time.time())
        self.assertNotEqual(skipped, '')
        self.assertEqual(streak, old_streak)
        self.assertEqual(pr, {})
        self.assertEqual(newly, [])
        # got 为空同样跳过
        streak, pr, newly, skipped = ap.dead_prune_decide(
            names, set(), retest_ok, old_streak, {}, time.time())
        self.assertNotEqual(skipped, '')
        self.assertEqual(streak, old_streak)

    def test_alive_with_streak_retested(self):
        # 本轮在 got 里但已有 streak 的也属于候选：复测失败继续计 streak
        names = ['x', 'y'] + ['ok%02d' % i for i in range(20)]
        alive = set(names)
        retest_ok = {'x': False}
        streak, pr, newly, skipped = ap.dead_prune_decide(
            names, alive, retest_ok, {'x': 1}, {}, time.time())
        self.assertEqual(skipped, '')
        self.assertEqual(streak, {'x': 2})
        self.assertEqual(set(pr.keys()), {'x'})


if __name__ == '__main__':
    unittest.main()
