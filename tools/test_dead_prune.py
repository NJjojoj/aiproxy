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


if __name__ == '__main__':
    unittest.main()
