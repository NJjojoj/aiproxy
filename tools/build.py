#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 src/ 下的模块按固定顺序拼回根目录 aiproxy.py（单文件发行产物）。

改代码流程：改 src/<模块>.py → python tools/build.py → 提交 src/ 与生成的 aiproxy.py。
构建是确定性的：同样输入逐字节产出同样的 aiproxy.py；--check 只校验不写盘。
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(ROOT, 'src')
OUT_PATH = os.path.join(ROOT, 'aiproxy.py')

MODULES = (
    '00_header.py',
    'logging.py',
    'state.py',
    'verify.py',
    'stats.py',
    'net.py',
    'node.py',
    'mihomo.py',
    'subs.py',
    'rules.py',
    'selection.py',
    'commands.py',
    'console.py',
    'update.py',
    'web.py',
    'window.py',
    'watchdog.py',
    'gui.py',
    'cli.py',
)


def _lf(data):
    return data.replace(b'\r\n', b'\n')


def build_bytes():
    parts = []
    for name in MODULES:
        path = os.path.join(SRC_DIR, name)
        if not os.path.isfile(path):
            raise SystemExit('缺少模块：%s' % path)
        with open(path, 'rb') as f:
            parts.append(_lf(f.read()))
    return b''.join(parts)


def main(argv):
    present = sorted(n for n in os.listdir(SRC_DIR) if n.endswith('.py'))
    extra = [n for n in present if n not in MODULES]
    if extra:
        raise SystemExit('src/ 中存在未列入 MODULES 的模块：%s' % ', '.join(extra))
    data = build_bytes()
    if '--check' in argv:
        try:
            with open(OUT_PATH, 'rb') as f:
                current = _lf(f.read())
        except OSError:
            current = None
        if current != data:
            print('aiproxy.py 与 src/ 不一致，请运行：python tools/build.py')
            return 1
        print('aiproxy.py 与 src/ 一致（%d 字节）' % len(data))
        return 0
    with open(OUT_PATH, 'wb') as f:
        f.write(data)
    print('已生成 aiproxy.py（%d 模块，%d 字节）' % (len(MODULES), len(data)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
