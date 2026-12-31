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


RULES_FILES = {
    '@@RULES_AI_DOMAINS@@': os.path.join(ROOT, 'rules', 'ai-domains.txt'),
    '@@RULES_GOOGLE_DOMAINS@@': os.path.join(ROOT, 'rules', 'google-domains.txt'),
}


def _inject_rules(text):
    """把 src/rules.py 里的 @@RULES_*@@ 标记替换成 rules/*.txt 的当前内容（单源：文件是唯一真相）。

    2027-01-01（Muse/Helium 复核 P0-1）：原来 DEFAULT_RULES 内嵌一份旧表，与 rules/ai-domains.txt 漂移，
    新装机和老用户行为分叉。现在内嵌常量在构建时由 rules 文件生成；文件内容里的三引号和反斜杠会转义，
    保证生成的是合法 Python 字面量且内容逐字节等于文件。
    """
    for marker, path in RULES_FILES.items():
        if marker not in text:
            continue
        if not os.path.isfile(path):
            raise SystemExit('缺少规则文件：%s' % path)
        with open(path, 'r', encoding='utf-8', newline='') as f:
            body = f.read().replace('\r\n', '\n')
        body = body.replace('\\', '\\\\').replace('"""', '\\"\\"\\"')
        if not body.endswith('\n'):
            body += '\n'
        text = text.replace(marker, body)
    return text


def build_bytes():
    parts = []
    for name in MODULES:
        path = os.path.join(SRC_DIR, name)
        if not os.path.isfile(path):
            raise SystemExit('缺少模块：%s' % path)
        with open(path, 'rb') as f:
            data = _lf(f.read())
        if name == 'rules.py':
            data = _inject_rules(data.decode('utf-8')).encode('utf-8')
        parts.append(data)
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
