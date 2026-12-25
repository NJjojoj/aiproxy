#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""只读冒烟测试：对运行中的 aiproxy 控制台依次 GET 关键接口，校验状态码、JSON 结构与耗时阈值。

用法：
  python tools/smoke_test.py [--base http://127.0.0.1:7899] [--max-ms 1500]

只调用只读 GET 接口，不改节点、配置、状态，也不触发验证/测速等耗时任务。
退出码 0 = 全部通过，1 = 有失败项。
"""
import argparse
import gzip
import json
import sys
import time
import urllib.error
import urllib.request

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

CHECKS = [
    ('/api/status', lambda j: isinstance(j, dict) and 'running' in j and 'app_version' in j, 'running/app_version'),
    ('/api/nodes', lambda j: isinstance(j, dict) and isinstance(j.get('nodes'), list), 'nodes[]'),
    ('/api/groups', lambda j: isinstance(j, dict) and isinstance(j.get('groups'), list), 'groups[]'),
    ('/api/rules', lambda j: isinstance(j, dict) and isinstance(j.get('rules'), list), 'rules[]'),
    ('/api/version', lambda j: isinstance(j, dict) and 'app_version' in j and 'latest' in j, 'app_version/latest'),
    ('/api/targets', lambda j: isinstance(j, dict) and isinstance(j.get('ai'), list) and isinstance(j.get('global'), list), 'ai[]/global[]'),
    ('/api/env', lambda j: isinstance(j, dict) and 'proxy' in j, 'proxy'),
    ('/api/log?n=20', lambda j: isinstance(j, dict) and isinstance(j.get('log'), str), 'log 文本'),
]


def fetch(base, path, timeout=10):
    req = urllib.request.Request(base + path, headers={'Accept-Encoding': 'gzip', 'User-Agent': 'aiproxy-smoke'})
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        code = r.status
        enc = (r.headers.get('Content-Encoding') or '').lower()
    ms = (time.perf_counter() - t0) * 1000
    if enc == 'gzip' and raw:
        raw = gzip.decompress(raw)
    return code, raw, ms


def main(argv=None):
    ap = argparse.ArgumentParser(description='aiproxy 只读冒烟测试')
    ap.add_argument('--base', default='http://127.0.0.1:7899', help='控制台地址，默认 http://127.0.0.1:7899')
    ap.add_argument('--max-ms', type=int, default=1500, help='单个接口耗时上限（毫秒），默认 1500')
    args = ap.parse_args(argv)
    base = args.base.rstrip('/')
    failed = 0

    try:
        code, raw, ms = fetch(base, '/')
        ok = code == 200 and b'<html' in raw.lower()
        print('%-4s %-22s %4dms  %6dB  %s' % ('PASS' if ok else 'FAIL', '/', ms, len(raw), 'HTML 首页'))
        failed += 0 if ok else 1
    except Exception as e:
        print('FAIL /  %s' % e)
        failed += 1

    for path, check, desc in CHECKS:
        try:
            code, raw, ms = fetch(base, path)
            j = json.loads(raw.decode('utf-8'))
            ok = code == 200 and check(j) and ms <= args.max_ms
            note = desc if ok else ('HTTP %s / 字段不符 / 超时阈值 %dms' % (code, args.max_ms))
            print('%-4s %-22s %4dms  %6dB  %s' % ('PASS' if ok else 'FAIL', path, ms, len(raw), note))
            failed += 0 if ok else 1
        except Exception as e:
            print('FAIL %-22s %s' % (path, e))
            failed += 1

    print('结果：%d 项通过，%d 项失败' % (len(CHECKS) + 1 - failed, failed))
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
