#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：validate_rules_text()（G5 保存前规则语法预检）。

用法：python tools/test_rules_validate.py
不连内核、不改真实配置。
"""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location('aiproxy_mod', os.path.join(ROOT, 'aiproxy.py'))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)


class RulesValidateTest(unittest.TestCase):
    def test_valid_rules(self):
        text = '\n'.join([
            '# 注释',
            '',
            '@DIRECT google.cn',
            'openai.com',
            '@AI chatgpt.com',
            '@PROXY github.com',
            '@AI-US api.openai.com',
            '  @MUSE muse.ai  ',
        ])
        ok, errs = ap.validate_rules_text(text)
        self.assertTrue(ok, errs)

    def test_rejects_bad_lines(self):
        cases = [
            ('@AI', '缺域名'),
            ('@NOPE example.com', '未知策略组'),
            ('https://openai.com/path', '带协议/路径'),
            ('openai .com', '带空格'),
            ('openai..com', '空标签'),
            ('@DIRECT', 'DIRECT 缺域名'),
        ]
        for line, why in cases:
            ok, errs = ap.validate_rules_text(line)
            self.assertFalse(ok, '应判非法（%s）：%r' % (why, line))
            self.assertTrue(errs and '第 1 行' in errs[0], errs)

    def test_error_line_numbers(self):
        text = 'openai.com\n# x\nbad line here\n'
        ok, errs = ap.validate_rules_text(text)
        self.assertFalse(ok)
        self.assertTrue(any('第 3 行' in e for e in errs), errs)


if __name__ == '__main__':
    unittest.main(verbosity=2)
