#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线单测：控制台 API 加固（Host / Origin / Sec-Fetch-Site / X-AIProxy-Request / 会话 token）。

用法：python tools/test_console_guard.py
起一个只监听 127.0.0.1 随机端口的临时控制台服务，不连内核、不改运行目录。
"""
import http.client
import importlib.util
import os
import re
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location('aiproxy_mod', os.path.join(ROOT, 'aiproxy.py'))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)


class ConsoleGuardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ap._QuietServer(('127.0.0.1', 0), ap.ConsoleHandler)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()
        code, headers, body = cls.request('GET', '/', host='127.0.0.1:%d' % cls.port)
        assert code == 200, code
        m = re.search(r'<meta name="aiproxy-token" content="([^"]+)"', body)
        assert m, '首页未注入 aiproxy-token meta'
        cls.token = m.group(1)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.thread.join(3)

    @classmethod
    def request(cls, method, path, host=None, headers=None, body=None):
        conn = http.client.HTTPConnection('127.0.0.1', cls.port, timeout=5)
        h = dict(headers or {})
        if host is not None:
            h['Host'] = host
        data = None
        if body is not None:
            data = body.encode('utf-8')
            h.setdefault('Content-Type', 'application/json')
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        raw = r.read().decode('utf-8', 'replace')
        conn.close()
        return r.status, dict(r.getheaders()), raw

    def _post_headers(self, host=None, **extra):
        h = {
            'Host': host or ('127.0.0.1:%d' % self.port),
            'X-AIProxy-Request': '1',
            'X-AIProxy-Token': self.token,
        }
        h.update(extra)
        return h

    def test_index_injects_session_token_and_no_store(self):
        code, hdrs, body = self.request('GET', '/', host='127.0.0.1:%d' % self.port)
        self.assertEqual(code, 200)
        self.assertIn('name="aiproxy-token" content="%s"' % self.token, body)
        self.assertEqual(hdrs.get('Cache-Control'), 'no-store')

    def test_host_only_loopback(self):
        for bad in ('evil.example', '127.0.0.1.evil.example', '[::1]:%d' % self.port, ''):
            code, _, body = self.request('GET', '/', host=bad)
            self.assertEqual(code, 403, 'bad host %r 应被拒' % bad)
            self.assertIn('bad host', body)
        for ok in ('127.0.0.1:%d' % self.port, 'localhost:%d' % self.port):
            code, _, _ = self.request('GET', '/', host=ok)
            self.assertEqual(code, 200, 'host %r 应放行' % ok)

    def test_get_api_allowed_without_marker_or_token(self):
        code, _, body = self.request('GET', '/api/nonexistent', host='127.0.0.1:%d' % self.port)
        self.assertEqual(code, 404)
        self.assertIn('not found', body)

    def test_get_api_bad_origin_or_cross_site_rejected(self):
        host = '127.0.0.1:%d' % self.port
        code, _, _ = self.request('GET', '/api/nonexistent', host=host, headers={'Origin': 'http://evil.example'})
        self.assertEqual(code, 403)
        code, _, _ = self.request('GET', '/api/nonexistent', host=host, headers={'Sec-Fetch-Site': 'cross-site'})
        self.assertEqual(code, 403)

    def test_post_rejected_without_marker_or_token(self):
        host = '127.0.0.1:%d' % self.port
        cases = [
            {},
            {'X-AIProxy-Request': '1'},
            {'X-AIProxy-Token': self.token},
            {'X-AIProxy-Request': '1', 'X-AIProxy-Token': 'wrong-token'},
        ]
        for extra in cases:
            code, _, _ = self.request('POST', '/api/nonexistent', host=host, headers=extra, body='{}')
            self.assertEqual(code, 403, '缺头/错 token 应被拒: %r' % (extra,))

    def test_post_rejected_bad_host_origin_sec_fetch(self):
        host = '127.0.0.1:%d' % self.port
        code, _, _ = self.request('POST', '/api/nonexistent', host='evil.example',
                                  headers=self._post_headers(host='evil.example'), body='{}')
        self.assertEqual(code, 403)
        code, _, _ = self.request('POST', '/api/nonexistent', host=host,
                                  headers=self._post_headers(Origin='http://evil.example'), body='{}')
        self.assertEqual(code, 403)
        code, _, _ = self.request('POST', '/api/nonexistent', host=host,
                                  headers=self._post_headers(Origin='http://127.0.0.1:1'), body='{}')
        self.assertEqual(code, 403)
        code, _, _ = self.request('POST', '/api/nonexistent', host=host,
                                  headers=self._post_headers(**{'Sec-Fetch-Site': 'cross-site'}), body='{}')
        self.assertEqual(code, 403)

    def test_post_valid_token_and_same_origin_passes_guard(self):
        host = '127.0.0.1:%d' % self.port
        h = self._post_headers(host=host, Origin='http://%s' % host, **{'Sec-Fetch-Site': 'same-origin'})
        code, _, body = self.request('POST', '/api/nonexistent', host=host, headers=h, body='{}')
        self.assertEqual(code, 404, body)
        # localhost 同源同样放行
        host2 = 'localhost:%d' % self.port
        h2 = self._post_headers(host=host2, Origin='http://%s' % host2)
        code, _, _ = self.request('POST', '/api/nonexistent', host=host2, headers=h2, body='{}')
        self.assertEqual(code, 404)

    def test_delete_requires_token(self):
        host = '127.0.0.1:%d' % self.port
        code, _, _ = self.request('DELETE', '/api/connections', host=host)
        self.assertEqual(code, 403)
        code, _, _ = self.request('DELETE', '/api/nonexistent', host=host, headers=self._post_headers(host=host))
        self.assertEqual(code, 404)


if __name__ == '__main__':
    unittest.main(verbosity=2)
