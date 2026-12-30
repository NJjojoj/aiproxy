#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：自更新回滚（_rollback_update 恢复旧文件 + 删除本次新增的文件/目录）。

用法：python tools/test_update_rollback.py
不连内核、不动真实安装目录：ROOT / UPDATE_FILES / UPDATE_DIRS 全部指向临时目录。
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


class UpdateRollbackTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aiproxy-rollback-')
        self.root = os.path.join(self.tmp, 'root')
        self.bk = os.path.join(self.tmp, 'bk')
        os.makedirs(os.path.join(self.root, 'web'))
        os.makedirs(os.path.join(self.bk, 'web'))
        self._orig = (ap.ROOT, ap.UPDATE_FILES, ap.UPDATE_DIRS)
        ap.ROOT = self.root
        ap.UPDATE_FILES = ('aiproxy.py', 'README.md')
        ap.UPDATE_DIRS = ('web',)
        # 旧版
        for base in (self.root, self.bk):
            open(os.path.join(base, 'aiproxy.py'), 'w', encoding='utf-8').write('OLD')
            open(os.path.join(base, 'README.md'), 'w', encoding='utf-8').write('OLD README')
            open(os.path.join(base, 'web', 'old.js'), 'w', encoding='utf-8').write('OLD JS')

    def tearDown(self):
        ap.ROOT, ap.UPDATE_FILES, ap.UPDATE_DIRS = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_restore_and_remove_added(self):
        # 模拟更新写了一半：aiproxy.py 换成新版、web 多了 new.js、README 被改
        open(os.path.join(self.root, 'aiproxy.py'), 'w', encoding='utf-8').write('NEW')
        open(os.path.join(self.root, 'README.md'), 'w', encoding='utf-8').write('NEW README')
        open(os.path.join(self.root, 'web', 'new.js'), 'w', encoding='utf-8').write('NEW JS')
        newf = os.path.join(self.root, 'web', 'new.js')
        ap._rollback_update(self.bk, added_files=[newf], added_dirs=[])
        self.assertEqual(open(os.path.join(self.root, 'aiproxy.py'), encoding='utf-8').read(), 'OLD')
        self.assertEqual(open(os.path.join(self.root, 'README.md'), encoding='utf-8').read(), 'OLD README')
        self.assertTrue(os.path.exists(os.path.join(self.root, 'web', 'old.js')))
        self.assertFalse(os.path.exists(newf), '回滚后新增文件必须被删掉')

    def test_remove_new_file_not_in_backup(self):
        # 备份里没有 README.md（旧版没有），回滚要删掉 ROOT 里新增的
        os.remove(os.path.join(self.bk, 'README.md'))
        ap._rollback_update(self.bk, added_files=[], added_dirs=[])
        self.assertFalse(os.path.exists(os.path.join(self.root, 'README.md')))

    def test_remove_new_dir(self):
        nd = os.path.join(self.root, 'tools')
        os.makedirs(nd)
        open(os.path.join(nd, 'x.py'), 'w', encoding='utf-8').write('x')
        ap._rollback_update(self.bk, added_files=[], added_dirs=[nd])
        self.assertFalse(os.path.exists(nd))


if __name__ == '__main__':
    unittest.main()
