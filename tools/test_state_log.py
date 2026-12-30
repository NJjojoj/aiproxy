#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：状态并发锁（读-改-写全链路）与日志轮转 / error.log。

用法：python tools/test_state_log.py
不连内核、不动运行目录：STATE_PATH / LOGS / ERROR_LOG_PATH 全部指向临时目录。
"""
import importlib.util
import json
import os
import shutil
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location('aiproxy_mod', os.path.join(ROOT, 'aiproxy.py'))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)


class LogRotationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aiproxy-log-')
        self._orig = (ap.LOGS, ap.ERROR_LOG_PATH, ap.LOG_MAX_BYTES, ap.LOG_BACKUPS,
                      ap.ERROR_LOG_MAX_BYTES, ap.ERROR_LOG_BACKUPS)
        ap.LOGS = self.tmp
        ap.ERROR_LOG_PATH = os.path.join(self.tmp, 'error.log')
        ap.LOG_MAX_BYTES = 100
        ap.LOG_BACKUPS = 3
        ap.ERROR_LOG_MAX_BYTES = 100
        ap.ERROR_LOG_BACKUPS = 3

    def tearDown(self):
        (ap.LOGS, ap.ERROR_LOG_PATH, ap.LOG_MAX_BYTES, ap.LOG_BACKUPS,
         ap.ERROR_LOG_MAX_BYTES, ap.ERROR_LOG_BACKUPS) = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)

    def test_rotate_single_file_keeps_backups(self):
        p = os.path.join(self.tmp, 'mihomo.log')
        self.assertFalse(ap._rotate_log(p, 100, 3), '文件不存在不应轮转')
        self._write(p, 'x' * 200)
        self.assertTrue(ap._rotate_log(p, 100, 3))
        self.assertFalse(os.path.exists(p))
        self.assertTrue(os.path.exists(p + '.1'))
        self.assertFalse(os.path.exists(p + '.2'))
        for i in range(1, 5):
            self._write(p, 'gen%d-' % i + 'x' * 200)
            self.assertTrue(ap._rotate_log(p, 100, 3))
        self.assertFalse(os.path.exists(p + '.4'), '超过保留份数的最旧备份应删除')
        self.assertIn('gen4-', open(p + '.1', encoding='utf-8').read())
        self.assertIn('gen3-', open(p + '.2', encoding='utf-8').read())
        self.assertIn('gen2-', open(p + '.3', encoding='utf-8').read())
        self.assertNotIn('gen1-', open(p + '.3', encoding='utf-8').read())

    def test_rotate_below_threshold_noop(self):
        p = os.path.join(self.tmp, 'small.log')
        self._write(p, 'small')
        self.assertFalse(ap._rotate_log(p, 100, 3))
        self.assertTrue(os.path.exists(p))
        self.assertFalse(os.path.exists(p + '.1'))

    def test_rotate_logs_dir_all_and_skip(self):
        big1 = os.path.join(self.tmp, 'mihomo.log')
        big2 = os.path.join(self.tmp, 'error.log')
        big3 = os.path.join(self.tmp, 'subupd.log')
        small = os.path.join(self.tmp, 'gui.out.log')
        self._write(big1, 'a' * 200)
        self._write(big2, 'b' * 200)
        self._write(big3, 'c' * 200)
        self._write(small, 'ok')
        self._write(os.path.join(self.tmp, 'mihomo.log.1'), 'old')
        rotated = ap.rotate_logs_dir(skip=('mihomo.log',))
        self.assertNotIn('mihomo.log', rotated)
        self.assertTrue(os.path.exists(big1), 'skip 的日志不应轮转')
        self.assertIn('error.log', rotated)
        self.assertIn('subupd.log', rotated)
        self.assertNotIn('gui.out.log', rotated)
        self.assertTrue(os.path.exists(big2 + '.1'))
        self.assertTrue(os.path.exists(big3 + '.1'))
        self.assertTrue(os.path.exists(small))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, 'mihomo.log.1.1')))
        rotated2 = ap.rotate_logs_dir()
        self.assertIn('mihomo.log', rotated2)
        self.assertTrue(os.path.exists(big1 + '.1'))

    def test_log_error_writes_time_func_traceback(self):
        try:
            raise ValueError('boom-test')
        except ValueError as e:
            ap.log_error('demo_func', e, '测试失败路径')
        text = open(ap.ERROR_LOG_PATH, encoding='utf-8').read()
        self.assertIn('[demo_func] 测试失败路径', text)
        self.assertRegex(text, r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}')
        self.assertIn('Traceback (most recent call last)', text)
        self.assertIn('ValueError: boom-test', text)

    def test_log_error_without_exception_still_has_line(self):
        ap.log_error('plain_func', msg='纯失败消息')
        text = open(ap.ERROR_LOG_PATH, encoding='utf-8').read()
        self.assertIn('[plain_func] 纯失败消息', text)
        self.assertNotIn('Traceback', text)

    def test_log_error_rotates(self):
        for i in range(6):
            ap.log_error('rot_func', msg='msg-%d-' % i + 'x' * 80)
        self.assertTrue(os.path.exists(ap.ERROR_LOG_PATH + '.1'))
        self.assertTrue(os.path.exists(ap.ERROR_LOG_PATH + '.2'))
        self.assertFalse(os.path.exists(ap.ERROR_LOG_PATH + '.4'))
        self.assertIn('msg-5-', open(ap.ERROR_LOG_PATH, encoding='utf-8').read())


class StateLockTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aiproxy-state-')
        self._orig = (ap.STATE_PATH, ap._state, ap._state_mtime)
        ap.STATE_PATH = os.path.join(self.tmp, 'state.json')
        ap._state = None
        ap._state_mtime = 0.0

    def tearDown(self):
        ap.STATE_PATH, ap._state, ap._state_mtime = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_rlock_is_reentrant_and_state_save_inside_lock(self):
        with ap._STATE_LOCK:
            st = ap.state()
            st['x'] = 1
            ap.save_state()
        self.assertEqual(ap.state().get('x'), 1)
        disk = json.load(open(ap.STATE_PATH, encoding='utf-8'))
        self.assertEqual(disk.get('x'), 1)

    def test_state_waits_for_lock(self):
        acquired = threading.Event()
        done = threading.Event()

        def worker():
            acquired.set()
            ap.state()
            done.set()

        with ap._STATE_LOCK:
            t = threading.Thread(target=worker)
            t.start()
            self.assertTrue(acquired.wait(2))
            time.sleep(0.25)
            self.assertFalse(done.is_set(), 'state() 必须在锁外等待')
        t.join(2)
        self.assertTrue(done.is_set())

    def test_concurrent_read_modify_save_no_lost_updates(self):
        threads, rounds = 8, 25
        errs = []

        def worker():
            try:
                for _ in range(rounds):
                    with ap._STATE_LOCK:
                        st = ap.state()
                        st['counter'] = int(st.get('counter') or 0) + 1
                        ap.save_state()
            except Exception as e:
                errs.append(e)

        ts = [threading.Thread(target=worker) for _ in range(threads)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
        self.assertEqual(errs, [])
        self.assertEqual(ap.state().get('counter'), threads * rounds)
        disk = json.load(open(ap.STATE_PATH, encoding='utf-8'))
        self.assertEqual(disk.get('counter'), threads * rounds)

    def test_save_state_merges_external_disk_keys(self):
        with ap._STATE_LOCK:
            st = ap.state()
            st['pinned'] = 'node-a'
            ap.save_state()
        # 模拟另一个实例直接改盘
        disk = json.load(open(ap.STATE_PATH, encoding='utf-8'))
        disk['global_pinned'] = 'node-g'
        with open(ap.STATE_PATH, 'w', encoding='utf-8') as f:
            json.dump(disk, f)
        # 内存 mtime 缓存未刷新时 save_state 也要保留磁盘上的其他键
        ap._state_mtime = 0.0
        with ap._STATE_LOCK:
            st = ap.state()
            st['pinned'] = 'node-b'
            ap.save_state()
        disk = json.load(open(ap.STATE_PATH, encoding='utf-8'))
        self.assertEqual(disk.get('pinned'), 'node-b')
        self.assertEqual(disk.get('global_pinned'), 'node-g')


if __name__ == '__main__':
    unittest.main(verbosity=2)
