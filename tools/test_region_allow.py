#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：exclude_types 按地区放行（HK/TW 放行 http/socks5，其他地区照旧排除）。

用法：python tools/test_region_allow.py
不连内核、不改真实配置。
"""
import importlib.util
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location('aiproxy_mod', os.path.join(ROOT, 'aiproxy.py'))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)

YAML = """proxies:
- 'name': '🇭🇰 HK HongKong 45ms #37'
  'type': 'http'
  'server': '1.1.1.1'
  'port': 8080
- 'name': '🇨🇳台 TW Taipei 322ms #736'
  'type': 'socks5'
  'server': '2.2.2.2'
  'port': 1080
- 'name': '🇺🇸 US UDP 27'
  'type': 'http'
  'server': '3.3.3.3'
  'port': 8080
- 'name': '🇯🇵 JP Tokyo 80ms'
  'type': 'socks5'
  'server': '4.4.4.4'
  'port': 1080
- 'name': '🇺🇸 US UDP 01'
  'type': 'ss'
  'server': '5.5.5.5'
  'port': 443
proxy-groups:
- name: G
  type: select
"""


class RegionAllowTest(unittest.TestCase):
    def test_default_config(self):
        self.assertEqual(ap.DEFAULTS['exclude_types'], ['http', 'socks5'])
        self.assertEqual(ap.DEFAULTS['exclude_types_allow_regions'], ['HK', 'TW'])

    def test_yaml_filter_keeps_hk_tw_only(self):
        c = dict(ap.DEFAULTS)
        out, dropped, kept = ap._filter_conf_text(YAML, c)
        self.assertEqual((dropped, kept), (2, 3))
        self.assertIn('HK HongKong', out)
        self.assertIn('TW Taipei', out)
        self.assertIn('US UDP 01', out)
        self.assertNotIn('US UDP 27', out)
        self.assertNotIn('JP Tokyo', out)
        self.assertIn('proxy-groups:', out)

    def test_empty_allow_regions_old_behavior(self):
        c = dict(ap.DEFAULTS, exclude_types_allow_regions=[])
        out, dropped, kept = ap._filter_conf_text(YAML, c)
        self.assertEqual((dropped, kept), (4, 1))
        self.assertNotIn('HK HongKong', out)
        self.assertNotIn('TW Taipei', out)
        self.assertIn('US UDP 01', out)

    def test_json_filter(self):
        c = dict(ap.DEFAULTS)
        text = json.dumps({'proxies': [
            {'name': '🇭🇰 HK 01', 'type': 'http', 'server': '1.1.1.1', 'port': 80},
            {'name': '🇺🇸 US 01', 'type': 'socks5', 'server': '2.2.2.2', 'port': 80},
            {'name': '🇺🇸 US 02', 'type': 'ss', 'server': '3.3.3.3', 'port': 80},
        ]}, ensure_ascii=False)
        out, dropped, kept = ap._filter_sub_text(text, c)
        self.assertEqual((dropped, kept), (1, 2))
        names = [n['name'] for n in json.loads(out)['proxies']]
        self.assertEqual(names, ['🇭🇰 HK 01', '🇺🇸 US 02'])

    def test_node_type_excluded(self):
        c = dict(ap.DEFAULTS)
        self.assertFalse(ap._node_type_excluded('http', '🇭🇰 HK 01', c))
        self.assertFalse(ap._node_type_excluded('socks5', 'TW Taipei', c))
        self.assertTrue(ap._node_type_excluded('http', '🇺🇸 US 01', c))
        self.assertTrue(ap._node_type_excluded('socks5', 'JP Tokyo', c))
        self.assertFalse(ap._node_type_excluded('ss', '🇺🇸 US 01', c))


if __name__ == '__main__':
    unittest.main()
