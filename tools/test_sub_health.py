#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：1.1.17 订阅源迁移 + 每源健康记录 + 连续失败自动禁用/恢复。

用法：python tools/test_sub_health.py
不连内核、不改真实配置：CONFIG_PATH / SUBS 都指向临时目录，_fetch 全部 mock。
"""
import importlib.util
import io
import json
import os
import shutil
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location('aiproxy_mod', os.path.join(ROOT, 'aiproxy.py'))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)

GOOD_YAML = """proxies:
- name: 'US 1'
  type: ss
  server: 1.1.1.1
  port: 443
  cipher: aes-256-gcm
  password: x
- name: 'US 2'
  type: ss
  server: 2.2.2.2
  port: 443
  cipher: aes-256-gcm
  password: x
"""

EMPTY_YAML = """proxies:
"""


def _mk_tmp():
    d = os.path.join(ROOT, 'run', '.test-subhealth-%d-%d' % (os.getpid(), int(time.time() * 1000) % 100000))
    os.makedirs(d, exist_ok=True)
    return d


class SubHealthTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = _mk_tmp()
        self._orig = {}
        for k, v in (('CONFIG_PATH', os.path.join(self.tmpdir, 'config.json')),
                     ('SUBS', os.path.join(self.tmpdir, 'subs'))):
            self._orig[k] = getattr(ap, k)
            setattr(ap, k, v)
        os.makedirs(ap.SUBS, exist_ok=True)
        ap._cfg = None
        self._orig_fetch = ap._fetch

    def tearDown(self):
        ap._fetch = self._orig_fetch
        for k, v in self._orig.items():
            setattr(ap, k, v)
        ap._cfg = None
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _write_cfg(self, subs):
        with io.open(ap.CONFIG_PATH, 'w', encoding='utf-8') as f:
            json.dump({'subs': subs}, f, ensure_ascii=False)

    def _read_cfg(self):
        with io.open(ap.CONFIG_PATH, 'r', encoding='utf-8') as f:
            return json.load(f)

    # ---------- 配置迁移 ----------
    def test_migration_removes_deprecated_default(self):
        self._write_cfg([
            {'name': 'GitHub精选', 'url': ap.SUB_REPO_RAW + 'clash-verified.yaml', 'enabled': True},
            {'name': '本地台湾节点', 'url': 'file:tw_nodes.yaml', 'enabled': True},
            {'name': '我的自建源', 'url': 'file:my.yaml', 'enabled': True},
        ])
        c = ap.cfg()
        names = [s['name'] for s in c['subs']]
        self.assertNotIn('本地台湾节点', names)
        self.assertIn('GitHub精选', names)
        self.assertIn('我的自建源', names)
        # 已落盘
        self.assertNotIn('本地台湾节点', [s['name'] for s in self._read_cfg()['subs']])

    def test_migration_idempotent(self):
        self._write_cfg([
            {'name': 'GitHub精选', 'url': ap.SUB_REPO_RAW + 'clash-verified.yaml', 'enabled': True},
            {'name': '本地台湾节点', 'url': 'file:tw_nodes.yaml', 'enabled': True},
        ])
        ap.cfg()
        ap._cfg = None
        c = ap.cfg()
        self.assertEqual([s['name'] for s in c['subs']], ['GitHub精选'])

    def test_migration_keeps_user_modified_source(self):
        # 同名但 URL 被用户改过 → 保留
        self._write_cfg([
            {'name': '本地台湾节点', 'url': 'file:my-tw.yaml', 'enabled': True},
        ])
        c = ap.cfg()
        names = [s['name'] for s in c['subs']]
        self.assertIn('本地台湾节点', names)
        # 缺失的新默认源会以停用状态补进来，但不影响用户改过的同名源
        gh = [s for s in c['subs'] if s['name'] == 'GitHub精选']
        self.assertTrue(gh and gh[0].get('enabled') is False)

    # ---------- 健康记录 / 自动禁用 ----------
    def test_fail_streak_auto_disable(self):
        s = {'name': 'x', 'url': 'https://example.invalid/x.yaml', 'enabled': True}
        for i in range(ap.SUB_FAIL_LIMIT - 1):
            ap._sub_health_fail(s, 'boom')
            self.assertTrue(s['enabled'])
            self.assertFalse(s.get('auto_disabled'))
        ap._sub_health_fail(s, 'boom')
        self.assertFalse(s['enabled'])
        self.assertTrue(s['auto_disabled'])
        self.assertIn('连续', s['disabled_reason'])
        self.assertEqual(s['health']['fail_streak'], ap.SUB_FAIL_LIMIT)

    def test_auto_disable_can_be_turned_off(self):
        s = {'name': 'x', 'url': 'https://example.invalid/x.yaml', 'enabled': True}
        for _ in range(ap.SUB_FAIL_LIMIT + 1):
            ap._sub_health_fail(s, 'boom', auto_disable=False)
        self.assertTrue(s['enabled'])
        self.assertFalse(s.get('auto_disabled'))
        self.assertEqual(s['health']['fail_streak'], ap.SUB_FAIL_LIMIT + 1)

    def test_ok_resets_streak_and_flag(self):
        s = {'name': 'x', 'url': 'https://example.invalid/x.yaml', 'enabled': True}
        for _ in range(ap.SUB_FAIL_LIMIT):
            ap._sub_health_fail(s, 'boom')
        self.assertTrue(s['auto_disabled'])
        ap._sub_health_ok(s, 12, 3, 1.5)
        self.assertEqual(s['health']['fail_streak'], 0)
        self.assertEqual(s['health']['last_err'], '')
        self.assertEqual(s['health']['count'], 12)
        self.assertEqual(s['health']['dedupe_skipped'], 3)
        self.assertNotIn('auto_disabled', s)
        self.assertNotIn('disabled_reason', s)

    # ---------- cmd_sub_update 端到端（mock _fetch） ----------
    def test_update_success_records_health(self):
        self._write_cfg([{'name': 'src', 'url': 'https://example.invalid/src.yaml', 'enabled': True}])
        ap._fetch = lambda url, **kw: (GOOD_YAML.encode('utf-8'), 'mirror', {})
        ok = ap.cmd_sub_update()
        self.assertTrue(ok)
        s = self._read_cfg()['subs'][0]
        self.assertEqual(s['count'], 2)
        self.assertEqual(s['health']['fail_streak'], 0)
        self.assertTrue(s['health']['last_ok'])
        self.assertEqual(s['health']['last_err'], '')
        self.assertTrue(os.path.exists(os.path.join(ap.SUBS, 'src.yaml')))

    def test_update_failure_keeps_cache_and_records_error(self):
        self._write_cfg([{'name': 'src', 'url': 'https://example.invalid/src.yaml', 'enabled': True}])
        cache = os.path.join(ap.SUBS, 'src.yaml')
        with io.open(cache, 'w', encoding='utf-8') as f:
            f.write(GOOD_YAML)

        def boom(url, **kw):
            raise RuntimeError('timeout')
        ap._fetch = boom
        ok = ap.cmd_sub_update()
        self.assertFalse(ok)
        s = self._read_cfg()['subs'][0]
        self.assertEqual(s['health']['fail_streak'], 1)
        self.assertIn('timeout', s['health']['last_err'])
        self.assertTrue(s['enabled'])
        # 旧缓存保留
        with io.open(cache, 'r', encoding='utf-8') as f:
            self.assertEqual(f.read(), GOOD_YAML)

    def test_update_zero_nodes_treated_as_failure(self):
        self._write_cfg([{'name': 'src', 'url': 'https://example.invalid/src.yaml', 'enabled': True}])
        cache = os.path.join(ap.SUBS, 'src.yaml')
        with io.open(cache, 'w', encoding='utf-8') as f:
            f.write(GOOD_YAML)
        ap._fetch = lambda url, **kw: (EMPTY_YAML.encode('utf-8'), 'mirror', {})
        ok = ap.cmd_sub_update()
        self.assertFalse(ok)
        s = self._read_cfg()['subs'][0]
        self.assertEqual(s['health']['fail_streak'], 1)
        self.assertIn('0 个节点', s['health']['last_err'])
        with io.open(cache, 'r', encoding='utf-8') as f:
            self.assertEqual(f.read(), GOOD_YAML)

    def test_node_key_distinguishes_same_server_port_credentials(self):
        # 2026-12-27 回归：同 server:port 不同密码/sni 的 hysteria 节点是不同节点，不能被去重误删
        a = "  type: hysteria2\n  server: 1.2.3.4\n  port: 443\n  password: aaa\n  sni: x\n"
        b = "  type: hysteria2\n  server: 1.2.3.4\n  port: 443\n  password: bbb\n  sni: x\n"
        self.assertNotEqual(ap._node_key_of(a), ap._node_key_of(b))
        self.assertIn('aaa', ap._node_key_of(a))

    def test_dedupe_conf_text_alpn_list_not_split(self):
        # 2026-12-27 回归：节点内 alpn: - h3 列表项曾被 _ITEM 误当节点起点，去重后 YAML 损坏
        text = (
            "proxies:\n"
            "- name: 'n1'\n"
            "  type: vless\n"
            "  server: 1.1.1.1\n"
            "  port: 443\n"
            "  alpn:\n"
            "  - h3\n"
            "  - h2\n"
            "- name: 'n2'\n"
            "  type: vless\n"
            "  server: 2.2.2.2\n"
            "  port: 443\n"
            "  alpn:\n"
            "  - h3\n"
        )
        gseen = {ap._node_key_of("- name: 'n2'\n  type: vless\n  server: 2.2.2.2\n  port: 443\n")}
        out, skipped, kept = ap._dedupe_conf_text(text, gseen)
        self.assertEqual(skipped, 1)
        self.assertEqual(kept, 1)
        self.assertIn('- h2', out)
        self.assertNotIn('2.2.2.2', out)
        try:
            import yaml
        except Exception:
            return
        d = yaml.safe_load(out)
        self.assertEqual(len(d['proxies']), 1)
        self.assertEqual(d['proxies'][0]['alpn'], ['h3', 'h2'])

    def test_three_failures_auto_disable_source(self):
        self._write_cfg([{'name': 'src', 'url': 'https://example.invalid/src.yaml', 'enabled': True}])

        def boom(url, **kw):
            raise RuntimeError('timeout')
        ap._fetch = boom
        for _ in range(ap.SUB_FAIL_LIMIT):
            ap.cmd_sub_update()
        s = self._read_cfg()['subs'][0]
        self.assertFalse(s['enabled'])
        self.assertTrue(s['auto_disabled'])
        self.assertEqual(s['health']['fail_streak'], ap.SUB_FAIL_LIMIT)


if __name__ == '__main__':
    unittest.main(verbosity=2)
