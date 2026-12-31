#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""单测：内嵌默认规则表与 rules/*.txt 单源一致（2027-01-01，Muse/Helium 复核 P0-1）。

断言：
  1. aiproxy.py 里内嵌的 DEFAULT_RULES / DEFAULT_GOOGLE_RULES 与仓库 rules/*.txt 内容逐字相同；
  2. 全新初始化（write_default_rules 在空目录）写出的文件与仓库 rules/*.txt 相同；
  3. src/rules.py 里不再有手写的大段规则表（只有 @@RULES_*@@ 标记，构建时注入）。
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


def _read(path):
    with open(path, 'r', encoding='utf-8', newline='') as f:
        return f.read().replace('\r\n', '\n')


class DefaultRulesSyncTest(unittest.TestCase):
    def test_embedded_matches_files(self):
        self.assertEqual(_read(os.path.join(ROOT, 'rules', 'ai-domains.txt')), ap.DEFAULT_RULES)
        self.assertEqual(_read(os.path.join(ROOT, 'rules', 'google-domains.txt')), ap.DEFAULT_GOOGLE_RULES)

    def test_fresh_init_writes_same_content(self):
        tmp = tempfile.mkdtemp(prefix='aiproxy_fresh_')
        old_main, old_google = ap.RULES_PATH, ap.RULES_GOOGLE_PATH
        try:
            ap.RULES_PATH = os.path.join(tmp, 'ai-domains.txt')
            ap.RULES_GOOGLE_PATH = os.path.join(tmp, 'google-domains.txt')
            self.assertTrue(ap.write_default_rules())
            self.assertEqual(_read(os.path.join(ROOT, 'rules', 'ai-domains.txt')), _read(ap.RULES_PATH))
            self.assertEqual(_read(os.path.join(ROOT, 'rules', 'google-domains.txt')), _read(ap.RULES_GOOGLE_PATH))
        finally:
            ap.RULES_PATH, ap.RULES_GOOGLE_PATH = old_main, old_google
            shutil.rmtree(tmp, ignore_errors=True)

    def test_src_has_markers_not_handwritten_tables(self):
        src = _read(os.path.join(ROOT, 'src', 'rules.py'))
        self.assertIn('@@RULES_AI_DOMAINS@@', src)
        self.assertIn('@@RULES_GOOGLE_DOMAINS@@', src)
        # 手写大段规则表已移除：src 里不应再出现具体的规则行
        self.assertNotIn('@DIRECT google.cn', src)
        self.assertNotIn('@AI gemini.google.com', src)


if __name__ == '__main__':
    unittest.main(verbosity=2)
