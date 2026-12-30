# -*- coding: utf-8 -*-
"""把 URnetwork 免费 hosted proxy 同步进 aiproxy 的自定义节点（配置层，不改 aiproxy.py）。

何时运行：URnetwork hosted proxy 重建之后（server / 端口 / auth_token 会变）。
数据源：run\\urnetwork_hosted.json（/network/auth-client 的响应，含 auth_token，勿外传）。
用法：
    python ur_sync.py            更新节点 + reload + pin 到该节点并验证
    python ur_sync.py --no-pin   只更新节点 + reload，不动当前 AI 选择
    python ur_sync.py --restore "<原 AI 节点名>"   测试完把 AI 组切回原节点
"""
import os, sys, json, time, shutil, datetime, urllib.request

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
HOSTED = os.path.join(RUN, 'urnetwork_hosted.json')
API = 'http://127.0.0.1:7899'
NAME = '☁️ URnetwork 免费出口 (hosted)'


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


def show_ai(tag):
    st, body = api('/api/groups')
    if st == 200:
        try:
            g = json.loads(body)
            print(tag, [(x.get('name'), x.get('now')) for x in g.get('groups', []) if x.get('name') == 'AI'])
        except Exception as e:
            print(tag, 'groups parse err', e, body[:200])
    st, body = api('/api/status', timeout=30)
    if st == 200:
        s = json.loads(body)
        print('status: ai_exit_geo =', s.get('ai_exit_geo'), '| sysproxy =', s.get('sysproxy'))


def main():
    args = sys.argv[1:]
    if args and args[0] == '--restore' and len(args) > 1:
        print('pin ->', api('/api/pin', {'name': args[1]}, timeout=45))
        time.sleep(2)
        show_ai('AI.now ->')
        return 0
    h = json.load(open(HOSTED, encoding='utf-8'))
    p = h['response']['proxy_config_result']
    # 认证走 https 代理 URL：主机名里的 <token 小写> 就是凭据，免 Proxy-Authorization
    # （mihomo 的 http 出站发 token:空密码 会被 URnetwork 回 407 "HTTP need auth"，实测 04:48）
    import urllib.parse
    u = urllib.parse.urlparse(p['https_proxy_url'])
    server, port = u.hostname, u.port
    print('URnetwork hosted proxy: %s:%s (tls, hostname carries credential len %d)' % (p['proxy_host'], port, len(u.hostname.split('.')[0])))
    nodes = json.load(open(CN, encoding='utf-8'))
    node = {'name': NAME, 'type': 'http', 'server': server, 'port': port, 'tls': True, 'sni': server}
    old = [n for n in nodes if n.get('name') == NAME]
    if old and old[0] == node and len(old) == 1:
        print('节点已是最新，无需改 custom_nodes.json')
    else:
        bak = CN + '.bak-ur-' + datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
        shutil.copy2(CN, bak)
        print('备份:', bak)
        nodes = [n for n in nodes if n.get('name') != NAME]
        nodes.append(node)
        with open(CN, 'w', encoding='utf-8', newline='\n') as f:
            json.dump(nodes, f, ensure_ascii=False, indent=2)
        print('reload ->', api('/api/reload', {}))
        time.sleep(12)
    show_ai('AI.now(before pin) ->')
    if '--no-pin' in args:
        return 0
    print('pin ->', api('/api/pin', {'name': NAME}, timeout=45))
    time.sleep(2)
    show_ai('AI.now(after pin) ->')
    return 0


if __name__ == '__main__':
    sys.exit(main())
