# -*- coding: utf-8 -*-
"""把 Residential VPN 的本地 HTTP 代理端口同步进 aiproxy，并把系统代理交回 aiproxy。

何时运行：在 Residential VPN 里断开/重连之后（它会随机换端口并改写系统代理），
或 aiproxy 重启之后。运行：
    D:\\Apps\\Python313\\python.exe D:\\开发\\成品仓库\\系统工具\\aiproxy\\tools\\rv_sync.py

做的事：
  1. 从注册表 Internet Settings 读 Residential VPN 当前本地代理端口（仅接受 127.0.0.1/localhost）
  2. 备份 run\\custom_nodes.json，把固定名字的 RV 节点端口更新为该端口（同名去重）
  3. POST /api/reload 重载 mihomo → 等待 → POST /api/pin 把 AI 组钉到该节点
  4. POST /api/sysproxy {"on": true} 让系统代理回到 127.0.0.1:7898（aiproxy），RV 只当上游节点
  5. 打印 AI.now、aiproxy 记录的 sysproxy、AI 出口判定
"""
import os, sys, json, time, shutil, winreg, urllib.request, datetime

def _resolve_root():
    env = os.environ.get('AIPROXY_ROOT')
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    cand = os.path.dirname(here)
    if os.path.isdir(os.path.join(cand, 'run')):
        return cand
    for p in (r'D:\Apps\aiproxy',):
        if os.path.isdir(os.path.join(p, 'run')):
            return p
    return cand


ROOT = _resolve_root()
RUN = os.path.join(ROOT, 'run')
CN = os.path.join(RUN, 'custom_nodes.json')
API = 'http://127.0.0.1:7899'
NAME = '🏠 US Comcast Houston 住宅 (Residential VPN)'


def opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


_TOKEN = None


def console_token():
    global _TOKEN
    if _TOKEN is None:
        _TOKEN = ''
        try:
            with opener().open(API + '/', timeout=5) as r:
                html = r.read().decode('utf-8', 'replace')
            marker = 'name="aiproxy-token" content="'
            i = html.find(marker)
            if i >= 0:
                j = html.find('"', i + len(marker))
                if j > i:
                    _TOKEN = html[i + len(marker):j]
        except Exception:
            pass
    return _TOKEN


def api(path, payload=None, timeout=90):
    global _TOKEN
    for attempt in (0, 1):
        data = None if payload is None else json.dumps(payload).encode('utf-8')
        req = urllib.request.Request(API + path, data=data, method='GET' if payload is None else 'POST')
        if data is not None:
            req.add_header('Content-Type', 'application/json')
            req.add_header('X-AIProxy-Request', '1')
            tok = console_token()
            if tok:
                req.add_header('X-AIProxy-Token', tok)
        try:
            with opener().open(req, timeout=timeout) as r:
                return r.status, r.read().decode('utf-8', 'replace')
        except Exception as e:
            if getattr(e, 'code', None) == 403 and data is not None and attempt == 0:
                _TOKEN = None
                continue
            return 'ERR', str(e)[:300]


def rv_port():
    """RV 进程自己监听的 127.0.0.1 端口（不依赖注册表，避免把 aiproxy 的 7898 误当 RV 端口）。"""
    import subprocess, re
    r = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq residential_vpn.exe', '/FO', 'CSV', '/NH'], capture_output=True, text=True, errors='replace')
    pids = set(re.findall(r'"residential_vpn\.exe","(\d+)"', r.stdout))
    if not pids:
        return None
    r = subprocess.run(['netstat', '-ano', '-p', 'TCP'], capture_output=True, text=True, errors='replace')
    for ln in r.stdout.splitlines():
        parts = ln.split()
        if len(parts) >= 5 and parts[0].upper() == 'TCP' and parts[3].upper() == 'LISTENING' and parts[4] in pids:
            host, _, port = parts[1].rpartition(':')
            if host == '127.0.0.1' and port.isdigit():
                return int(port)
    return None


def main():
    port = rv_port()
    if not port:
        print('注册表系统代理当前不是 Residential VPN 的本地端口（可能 RV 未连接）；未改动任何配置')
        return 2
    print('RV 本地代理端口:', port)
    nodes = json.load(open(CN, encoding='utf-8'))
    old = [n for n in nodes if n.get('name') == NAME]
    if old and old[0].get('port') == port and len(old) == 1:
        print('节点端口已是', port, '，无需改 custom_nodes.json')
    else:
        bak = CN + '.bak-rv-' + datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
        shutil.copy2(CN, bak)
        print('备份:', bak)
        nodes = [n for n in nodes if n.get('name') != NAME]
        nodes.append({'name': NAME, 'type': 'http', 'server': '127.0.0.1', 'port': port})
        with open(CN, 'w', encoding='utf-8', newline='\n') as f:
            json.dump(nodes, f, ensure_ascii=False, indent=2)
        print('reload ->', api('/api/reload', {}))
        time.sleep(12)
    print('pin ->', api('/api/pin', {'name': NAME}, timeout=45))
    time.sleep(2)
    print('sysproxy ->', api('/api/sysproxy', {'on': True}))
    time.sleep(1)
    st, body = api('/api/status', timeout=30)
    if st == 200:
        s = json.loads(body)
        print('AI 出口:', s.get('ai_exit_geo'), '| 系统代理:', s.get('sysproxy'))
    st, body = api('/api/groups')
    if st == 200:
        try:
            g = json.loads(body)
            print('AI.now ->', [(x.get('name'), x.get('now')) for x in g.get('groups', []) if x.get('name') == 'AI'])
        except Exception as e:
            print('groups parse err', e, body[:200])
    return 0


if __name__ == '__main__':
    sys.exit(main())
