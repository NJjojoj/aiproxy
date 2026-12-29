#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：外网组地区偏好（默认 HK 优先、US 兜底，按偏好顺序排序，核心站不过自动回退）。

用法：python tools/test_region_prefer.py
不连内核、不改真实配置。
"""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location('aiproxy_mod', os.path.join(ROOT, 'aiproxy.py'))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)

CHECKS = [('Google', 'http://g', True), ('YouTube', 'http://y', True), ('GitHub', 'http://gh', True),
          ('Reddit', 'http://r', False), ('Netflix', 'http://n', False)]


class RegionPreferTest(unittest.TestCase):
    def setUp(self):
        self._orig = {}
        self.selected = []
        self.speeds = {}
        self.results = {}
        self.state_data = {'bad_global': {}}
        self._patch('cfg', lambda: {})
        self._patch('state', lambda: self.state_data)
        self._patch('save_state', lambda: None)
        self._patch('verify_targets', lambda group='ai': list(CHECKS))
        self._patch('core_indices', lambda group, checks=None: [0, 1, 2])
        self._patch('_streak_update', lambda st, key, names: {})
        self._patch('_streak_admit', lambda st, key, alive: (alive, False))
        self._patch('select_node', self._fake_select)
        self._patch('_verify_cached', lambda group, name, fn: fn())
        self._patch('verify_via_proxy', self._fake_verify)
        self._patch('speed_target', lambda: 'http://speed')
        self._patch('speed_via_proxy', self._fake_speed)
        self._patch('verify_public', lambda res: {k: list(v) for k, v in res.items() if not k.startswith('_')})
        self._patch('stats_record', lambda **kw: None)

    def tearDown(self):
        for k, v in self._orig.items():
            setattr(ap, k, v)

    def _patch(self, name, fn):
        self._orig.setdefault(name, getattr(ap, name))
        setattr(ap, name, fn)

    def _fake_select(self, name, group=None):
        self.selected.append((name, group))
        return {}

    def _fake_verify(self, idxs, timeout=10, checks=None, group='global', light=True):
        return self.results.get(self.selected[-1][0], {})

    def _fake_speed(self, url, max_bytes=0, timeout=0):
        return (0, self.speeds.get(self.selected[-1][0], 100), 0)

    def _node(self, name, delay):
        return {'name': name, 'alive': True, 'delay': delay, 'provider': 'p'}

    def test_default_prefer_hk_first(self):
        self.assertEqual(ap.DEFAULTS['global_region_prefer'], ['HK', 'TW', 'JP', 'SG', 'US'])
        self.assertEqual(ap.global_region_prefer(), ['HK', 'TW', 'JP', 'SG', 'US'])

    def test_region_rank_order(self):
        prefer = ['HK', 'TW', 'JP', 'SG', 'US']
        self.assertEqual(ap._region_rank('🇭🇰 HK 保送 93', prefer), 0)
        self.assertEqual(ap._region_rank('🇹🇼 TW 01', prefer), 1)
        self.assertEqual(ap._region_rank('🇺🇸 US UDP 08', prefer), 4)
        self.assertEqual(ap._region_rank('🇫🇷 FR 01', prefer), 5)

    def test_pick_global_prefers_hk_over_faster_us(self):
        nodes = [self._node('🇺🇸 US UDP 08', 30), self._node('🇭🇰 HK 保送 93', 40)]
        self._patch('test_all_delays', lambda group=None: nodes)
        self._patch('global_region_prefer', lambda: ['HK', 'TW', 'JP', 'SG', 'US'])
        ok = {'Google': (200, 100), 'YouTube': (200, 100), 'GitHub': (200, 100),
              'Reddit': (200, 100), 'Netflix': (200, 100)}
        self.results = {'🇺🇸 US UDP 08': ok, '🇭🇰 HK 保送 93': ok}
        self.speeds = {'🇺🇸 US UDP 08': 900, '🇭🇰 HK 保送 93': 500}
        chosen = ap.pick_global(verbose=False)
        self.assertEqual(chosen['name'], '🇭🇰 HK 保送 93')
        self.assertEqual(self.state_data['global_pinned'], '🇭🇰 HK 保送 93')

    def test_pick_global_falls_back_to_us_when_hk_fails_core(self):
        nodes = [self._node('🇭🇰 HK 保送 93', 40), self._node('🇺🇸 US UDP 08', 60)]
        self._patch('test_all_delays', lambda group=None: nodes)
        self._patch('global_region_prefer', lambda: ['HK', 'TW', 'JP', 'SG', 'US'])
        ok = {'Google': (200, 100), 'YouTube': (200, 100), 'GitHub': (200, 100),
              'Reddit': (200, 100), 'Netflix': (200, 100)}
        self.results = {'🇭🇰 HK 保送 93': {'Google': (0, 0), 'YouTube': (0, 0), 'GitHub': (0, 0)}, '🇺🇸 US UDP 08': ok}
        self.speeds = {'🇺🇸 US UDP 08': 800}
        chosen = ap.pick_global(verbose=False)
        self.assertEqual(chosen['name'], '🇺🇸 US UDP 08')
        self.assertIn('🇭🇰 HK 保送 93', self.state_data['bad_global'])

    def test_pick_global_uses_tw_before_us(self):
        nodes = [self._node('🇺🇸 US UDP 08', 30), self._node('🇹🇼 TW 01', 80)]
        self._patch('test_all_delays', lambda group=None: nodes)
        self._patch('global_region_prefer', lambda: ['HK', 'TW', 'JP', 'SG', 'US'])
        ok = {'Google': (200, 100), 'YouTube': (200, 100), 'GitHub': (200, 100),
              'Reddit': (200, 100), 'Netflix': (200, 100)}
        self.results = {'🇺🇸 US UDP 08': ok, '🇹🇼 TW 01': ok}
        self.speeds = {'🇺🇸 US UDP 08': 900, '🇹🇼 TW 01': 300}
        chosen = ap.pick_global(verbose=False)
        self.assertEqual(chosen['name'], '🇹🇼 TW 01')


if __name__ == '__main__':
    unittest.main()
