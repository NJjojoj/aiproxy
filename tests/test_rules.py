#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""规则与安全锁回归测试（2026-12-31 加，Muse/ChatGPT 复核 P0/P1）。

覆盖：
  1. build_rules() 分流断言：AI 域名走 AI 组、国内域名直连、@DIRECT 例外最先；
  2. @AI-<地区> 引用不存在的地区池组时回落 AI 组；
  3. validate_ai_lock()：allow-lan/bind 强制回环、AI 主组候选收窄到 US 路径、AUTO/FALLBACK 带 US filter。
不连内核、不改真实配置（rules 文件与 cfg 都在内存/临时目录里替换）。
"""
import importlib.util
import os
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location('aiproxy_mod', os.path.join(ROOT, 'aiproxy.py'))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)


class BuildRulesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aiproxy_rules_test_')
        self._saved = (ap.RULES_PATH, ap.RULES_GOOGLE_PATH, ap._cfg, ap.available_pool_group_names)
        ap.RULES_PATH = os.path.join(self.tmp, 'ai-domains.txt')
        ap.RULES_GOOGLE_PATH = os.path.join(self.tmp, 'google-domains.txt')
        with open(ap.RULES_PATH, 'w', encoding='utf-8', newline='\n') as f:
            f.write('\n'.join([
                '# test table',
                '@DIRECT google.cn',
                'chatgpt.com',
                'claude.ai',
                '@AI gemini.google.com',
                '@AI-US api.openai.com',
                '@AI-JP should-fallback.example',
            ]) + '\n')
        with open(ap.RULES_GOOGLE_PATH, 'w', encoding='utf-8', newline='\n') as f:
            f.write('@AI gemini.google.com\n')
        base = dict(ap.DEFAULTS)
        base['rule_sets'] = {'ai': True, 'cn_direct': True, 'global': True, 'reject': False, 'telegram': True}
        ap._cfg = base
        ap.available_pool_group_names = lambda: {'AI-US'}   # 只有美国池存在

    def tearDown(self):
        ap.RULES_PATH, ap.RULES_GOOGLE_PATH, ap._cfg, ap.available_pool_group_names = self._saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _match(self, rules, domain):
        """按 mihomo 的 DOMAIN-SUFFIX 语义（后缀命中）找第一条命中的规则目标。"""
        for r in rules:
            parts = r.split(',')
            if parts[0] == 'DOMAIN-SUFFIX' and (domain == parts[1] or domain.endswith('.' + parts[1])):
                return parts[2]
        return None

    def test_routing_assertions(self):
        rules = ap.build_rules()
        # AI 域名走 AI 组
        self.assertEqual('AI', self._match(rules, 'chatgpt.com'))
        self.assertEqual('AI-US', self._match(rules, 'api.openai.com'))
        self.assertEqual('AI', self._match(rules, 'claude.ai'))
        self.assertEqual('AI', self._match(rules, 'gemini.google.com'))
        # 国内域名直连
        self.assertEqual('DIRECT', self._match(rules, 'www.baidu.com'))
        self.assertEqual('DIRECT', self._match(rules, 'google.cn'))
        self.assertEqual('DIRECT', self._match(rules, 'qq.com'))

    def test_direct_exception_comes_before_ai(self):
        rules = ap.build_rules()
        idx_direct = next(i for i, r in enumerate(rules) if r == 'DOMAIN-SUFFIX,google.cn,DIRECT')
        idx_ai = next(i for i, r in enumerate(rules) if r == 'DOMAIN-SUFFIX,chatgpt.com,AI')
        self.assertLess(idx_direct, idx_ai)

    def test_missing_region_pool_falls_back_to_ai(self):
        rules = ap.build_rules()
        # @AI-JP 组不存在（available_pool_group_names 只有 AI-US）→ 回落 AI
        self.assertEqual('AI', self._match(rules, 'should-fallback.example'))
        # @AI-US 组存在 → 保留
        self.assertEqual('AI-US', self._match(rules, 'api.openai.com'))

    def test_child_rule_ordered_before_parent(self):
        # 文件里父域写在子域前面（google.com 在第 2 行，@AI gemini.google.com 在第 3 行），
        # build_rules 必须把子域排到父域前面，否则子域规则永远命中不到。
        with open(ap.RULES_PATH, 'w', encoding='utf-8', newline='\n') as f:
            f.write('google.com\n@AI gemini.google.com\n')
        rules = ap.build_rules()
        idx_child = rules.index('DOMAIN-SUFFIX,gemini.google.com,AI')
        idx_parent = rules.index('DOMAIN-SUFFIX,google.com,AI')
        self.assertLess(idx_child, idx_parent)
        self.assertEqual('AI', self._match(rules, 'gemini.google.com'))


class AiLockTest(unittest.TestCase):
    def _conf(self, **over):
        lock = 'US'
        pat = ap.ai_lock_pat(lock)
        conf = {
            'allow-lan': False,
            'bind-address': '127.0.0.1',
            'proxy-groups': [
                {'name': 'AI', 'type': 'select', 'proxies': ['AUTO', 'FALLBACK', 'AI-US'], 'filter': pat},
                {'name': 'AUTO', 'type': 'url-test', 'filter': pat},
                {'name': 'FALLBACK', 'type': 'fallback', 'filter': pat},
            ],
        }
        conf.update(over)
        return conf

    def setUp(self):
        self._cfg = ap._cfg
        c = dict(ap.DEFAULTS)
        c['ai_region_lock'] = 'US'
        ap._cfg = c

    def tearDown(self):
        ap._cfg = self._cfg

    def test_good_config_passes(self):
        ok, errs = ap.validate_ai_lock(self._conf())
        self.assertTrue(ok, errs)

    def test_allow_lan_rejected(self):
        ok, errs = ap.validate_ai_lock(self._conf(**{'allow-lan': True}))
        self.assertFalse(ok)
        self.assertTrue(any('allow-lan' in e for e in errs), errs)

    def test_bind_address_must_be_loopback(self):
        ok, errs = ap.validate_ai_lock(self._conf(**{'bind-address': '0.0.0.0'}))
        self.assertFalse(ok)
        self.assertTrue(any('bind-address' in e for e in errs), errs)

    def test_non_us_candidate_rejected(self):
        bad = self._conf()
        bad['proxy-groups'][0]['proxies'] = ['AUTO', 'FALLBACK', 'PROXY', 'DIRECT', 'AI-JP']
        ok, errs = ap.validate_ai_lock(bad)
        self.assertFalse(ok)
        self.assertTrue(any('PROXY' in e for e in errs), errs)
        self.assertTrue(any('DIRECT' in e for e in errs), errs)

    def test_missing_filter_rejected(self):
        bad = self._conf()
        bad['proxy-groups'][1].pop('filter')
        ok, errs = ap.validate_ai_lock(bad)
        self.assertFalse(ok)
        self.assertTrue(any('AUTO' in e for e in errs), errs)


if __name__ == '__main__':
    unittest.main(verbosity=2)
