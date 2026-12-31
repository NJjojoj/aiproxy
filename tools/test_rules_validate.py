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

    def test_conflict_same_domain_different_group_is_error(self):
        text = 'openai.com\n@PROXY openai.com\n'
        ok, errs, warns = ap.validate_rules_text(text, with_warnings=True)
        self.assertFalse(ok)
        self.assertTrue(any('冲突' in e and '第 2 行' in e for e in errs), errs)

    def test_duplicate_same_group_is_warning(self):
        text = 'openai.com\nopenai.com\n'
        ok, errs, warns = ap.validate_rules_text(text, with_warnings=True)
        self.assertTrue(ok, errs)
        self.assertTrue(any('重复' in w for w in warns), warns)

    def test_parent_before_child_is_warning(self):
        # 父域 AI、子域 PROXY 不同组，父域在前会掩蔽子域 → 告警
        text = 'google.com\n@PROXY gemini.google.com\n'
        ok, errs, warns = ap.validate_rules_text(text, with_warnings=True)
        self.assertTrue(ok, errs)
        self.assertTrue(any('掩蔽' in w for w in warns), warns)
        # 子域在前就不该告警
        ok2, errs2, warns2 = ap.validate_rules_text('@PROXY gemini.google.com\ngoogle.com\n', with_warnings=True)
        self.assertTrue(ok2, errs2)
        self.assertFalse(any('掩蔽' in w for w in warns2), warns2)
        # 同组父子域掩蔽无害，不告警
        ok3, errs3, warns3 = ap.validate_rules_text('google.com\n@AI gemini.google.com\n', with_warnings=True)
        self.assertTrue(ok3, errs3)
        self.assertFalse(any('掩蔽' in w for w in warns3), warns3)

    def test_muse_counts_as_ai_for_conflict(self):
        # @MUSE 在 build_rules 里固定回落 AI 组，所以 @MUSE x 与 x 不冲突
        ok, errs, warns = ap.validate_rules_text('muse.ai\n@MUSE muse.ai\n', with_warnings=True)
        self.assertTrue(ok, errs)
        self.assertTrue(any('重复' in w for w in warns), warns)


if __name__ == '__main__':
    unittest.main(verbosity=2)
