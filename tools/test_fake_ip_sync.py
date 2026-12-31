#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：FAKE_IP_DOMAINS（fake-ip 白名单）与 AI 规则表保持同步。

约束（2026-12-31 加，来自 Muse 复核）：
  1. FAKE_IP_DOMAINS 里每个域名（去掉 '+.' 前缀）都必须被 rules/ai-domains.txt 或
     rules/google-domains.txt 中一条「走代理」的规则覆盖（等于或父域后缀命中）；
  2. 覆盖它的规则不能是 @DIRECT（否则白名单放 fake-ip 却强制直连，自相矛盾）。

用法：python tools/test_fake_ip_sync.py
不连内核、不改真实配置。
"""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location('aiproxy_mod', os.path.join(ROOT, 'aiproxy.py'))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)

RULE_FILES = [os.path.join(ROOT, 'rules', 'ai-domains.txt'),
              os.path.join(ROOT, 'rules', 'google-domains.txt')]


def load_rules():
    """返回 [(domain, is_direct)]，只含有效规则行。"""
    out = []
    for path in RULE_FILES:
        if not os.path.exists(path):
            continue
        with open(path, 'r', encoding='utf-8') as f:
            for raw in f.read().splitlines():
                ln = raw.strip()
                if not ln or ln.startswith('#'):
                    continue
                if ln.startswith('@'):
                    parts = ln[1:].split(' ', 1)
                    if len(parts) != 2:
                        continue
                    out.append((parts[1].strip().lower(), parts[0].strip().upper() == 'DIRECT'))
                else:
                    out.append((ln.lower(), False))
    return out


class FakeIpRuleSyncTest(unittest.TestCase):
    def test_rules_files_exist(self):
        for path in RULE_FILES:
            self.assertTrue(os.path.exists(path), '缺少规则文件：%s' % path)

    def test_fake_ip_domains_covered_by_proxy_rules(self):
        rules = load_rules()
        self.assertTrue(rules, '规则表为空')
        missing = []
        for entry in ap.FAKE_IP_DOMAINS:
            dom = entry.strip().lower()
            if dom.startswith('+.'):
                dom = dom[2:]
            hits = [d for d, _ in rules if dom == d or dom.endswith('.' + d)]
            if not hits:
                missing.append(dom)
                continue
            # 命中的规则里必须至少有一条不是 @DIRECT（build_rules 里 AI 文件规则整块进 AI 组）
            proxy_hit = [d for d, direct in rules if not direct and (dom == d or dom.endswith('.' + d))]
            self.assertTrue(proxy_hit, 'fake-ip 白名单域名 %s 只命中 @DIRECT 规则' % dom)
        self.assertEqual([], missing, 'FAKE_IP_DOMAINS 里这些域名不在 AI 规则表中：%s' % missing)

    def test_write_default_rules_never_overwrites_user_file(self):
        import shutil
        import tempfile
        tmp = tempfile.mkdtemp(prefix='aiproxy_rules_')
        old_main, old_google = ap.RULES_PATH, ap.RULES_GOOGLE_PATH
        try:
            ap.RULES_PATH = os.path.join(tmp, 'ai-domains.txt')
            ap.RULES_GOOGLE_PATH = os.path.join(tmp, 'google-domains.txt')
            # 首次：文件不存在 → 写默认表
            self.assertTrue(ap.write_default_rules())
            self.assertTrue(os.path.exists(ap.RULES_PATH))
            self.assertTrue(os.path.exists(ap.RULES_GOOGLE_PATH))
            # 用户自定义后再次调用 → 不覆盖，只留 .bak
            with open(ap.RULES_PATH, 'w', encoding='utf-8', newline='\n') as f:
                f.write('@AI my-custom.example\n')
            self.assertFalse(ap.write_default_rules())
            with open(ap.RULES_PATH, 'r', encoding='utf-8') as f:
                self.assertEqual('@AI my-custom.example\n', f.read())
            self.assertTrue(os.path.exists(ap.RULES_PATH + '.bak'))
        finally:
            ap.RULES_PATH, ap.RULES_GOOGLE_PATH = old_main, old_google
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
