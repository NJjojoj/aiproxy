# -*- coding: utf-8 -*-
"""保活/自愈：维护 URnetwork hosted proxy 备用节点、确保系统代理交回 aiproxy，并把 AI 组钉在具体美国节点。

由定时任务（subupdate-auto.ps1，每 6 小时）在订阅更新之后调用；也可手动运行：
    D:\\Apps\\Python313\\python.exe D:\\开发\\成品仓库\\系统工具\\aiproxy\\tools\\ur_ensure.py

2026-12-22 改：AI 组钉具体美国节点（不是 URLTest 池、不是 URnetwork hosted）——
URLTest 池的选中项会漂移，免费 hosted 出口 IP 会轮换/切 ASN，Meta Muse 桌面端只认稳定的美国出口 IP，
IP 一变就拒绝 VM lease（界面显示 You don't have access yet）。
2026-12-28 改：不再写死节点名，动态取 AI 组当前 pinned/选中节点；路径从环境变量或脚本位置推导。

做的事：
  1. 读 run\\urnetwork.json 的 api_key，GET /network/proxies 确认 hosted proxy 还在；
     不在（过期/被删）就用 POST /network/auth-client 重建，并把响应写回 run\\urnetwork_hosted.json；
     状态文件不存在时跳过 hosted 维护（记 hosted=skipped(no_state)），继续后面的 pin/探测
  2. 用 https_proxy_url 的主机名+端口（tls）生成节点，更新 run\\custom_nodes.json 里的
     「☁️ URnetwork 免费出口 (hosted)」；同时把 Residential VPN 节点端口同步到它当前的本地监听端口
  3. 有改动才备份 custom_nodes.json -> reload -> 等 busy 清空
  4. 动态取 AI 组当前 pinned/选中节点（须在 AI 组成员里）；确保 AI 组 pinned 保持该节点
     （已是则跳过；否则 POST /api/pin；取不到目标则跳过 pin 并记 note）；
     若系统代理被 Residential VPN 抢走，POST /api/sysproxy 交回 aiproxy
  5. 经 127.0.0.1:7898 实测 chatgpt.com/cdn-cgi/trace，要求 loc=US；瞬时失败（如 curl 35 TLS 抖动）最多重试 3 次。
     仍失败只报 FAIL 并保留当前钉的节点，绝不自动切到会轮换 IP 的 URnetwork hosted。
输出一行摘要（定时任务把它写进 logs\\subupd.log）。
"""
import os, sys, json, time, shutil, datetime, subprocess, urllib.request, urllib.parse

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
STATE = os.path.join(RUN, 'urnetwork.json')
API = 'http://127.0.0.1:7899'
UR_BASE = 'https://api.bringyour.com'
CURL = r'C:\Windows\System32\curl.exe'
UR_NAME = '☁️ URnetwork 免费出口 (hosted)'
RV_NAME = '🏠 US Comcast Houston 住宅 (Residential VPN)'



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


def api(path, payload=None, timeout=60):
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
                return r.status, json.loads(r.read().decode('utf-8', 'replace'))
        except Exception as e:
            if getattr(e, 'code', None) == 403 and data is not None and attempt == 0:
                _TOKEN = None
                continue
            return 'ERR', str(e)[:200]


def ur_call(path, payload=None, token=None, method=None):
    data = None if payload is None else json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(UR_BASE + path, data=data, method=method or ('GET' if payload is None else 'POST'))
    req.add_header('Content-Type', 'application/json')
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    try:
        with opener().open(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode('utf-8', 'replace'))
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode('utf-8', 'replace'))
        except Exception:
            return e.code, {}


def rv_port():
    r = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq residential_vpn.exe', '/FO', 'CSV', '/NH'], capture_output=True, text=True, errors='replace')
    import re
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


def node_from_hosted(res):
    p = res['response']['proxy_config_result']
    u = urllib.parse.urlparse(p['https_proxy_url'])
    return {'name': UR_NAME, 'type': 'http', 'server': u.hostname, 'port': u.port, 'tls': True, 'sni': u.hostname}


def ensure_hosted():
    """返回 (hosted_dict, action)；action in ('kept', 'recreated')"""
    key = json.load(open(STATE, encoding='utf-8'))['api_key']
    h = None
    try:
        h = json.load(open(HOSTED, encoding='utf-8'))
    except Exception:
        pass
    code, res = ur_call('/network/proxies', token=key)
    alive = False
    if code == 200 and isinstance(res, dict) and h:
        try:
            want_host = urllib.parse.urlparse(h['response']['proxy_config_result']['https_proxy_url']).hostname
        except Exception:
            want_host = None
        for c in res.get('clients') or []:
            pc = c.get('proxy_client')
            if pc and pc.get('https_proxy_url') and want_host and urllib.parse.urlparse(pc['https_proxy_url']).hostname == want_host:
                alive = True
    if alive:
        return h, 'kept'
    body = {'description': 'aiproxy-residential', 'device_spec': 'aiproxy-win',
            'proxy_config': {'enable_wg': True, 'initial_device_state': {'country_code': 'us'}}}
    code, res = ur_call('/network/auth-client', body, token=key)
    if code == 200 and isinstance(res, dict) and res.get('proxy_config_result'):
        h = {'created_at': time.strftime('%Y-%m-%d %H:%M:%S'), 'request': {'country': 'us'}, 'response': res}
        json.dump(h, open(HOSTED, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
        return h, 'recreated'
    return h, 'create_failed:%s:%s' % (code, str(res)[:120])


def probe_ai():
    try:
        r = subprocess.run([CURL, '-sS', '--max-time', '25', '-x', 'http://127.0.0.1:7898', 'https://chatgpt.com/cdn-cgi/trace'], capture_output=True, text=True, encoding='utf-8', errors='replace')
        d = dict(l.split('=', 1) for l in (r.stdout or '').splitlines() if '=' in l)
        if d.get('loc') == 'US':
            return True, 'loc=%s colo=%s ip=%s' % (d.get('loc'), d.get('colo'), d.get('ip'))
        if d.get('loc'):
            return False, 'not_us loc=%s colo=%s' % (d.get('loc'), d.get('colo'))
        return False, ((r.stderr or '') + ' ' + (r.stdout or '')).strip()[:120]
    except Exception as e:
        return False, str(e)[:120]


def ai_group():
    """从内核 /proxies 读 AI 组；查询失败返回 None。"""
    try:
        cfg = json.load(open(os.path.join(RUN, 'config.json'), encoding='utf-8'))
        req = urllib.request.Request('http://127.0.0.1:9099/proxies', headers={'Authorization': 'Bearer ' + cfg.get('secret', '')})
        with opener().open(req, timeout=20) as r:
            p = json.loads(r.read().decode('utf-8', 'replace'))['proxies']
        return p.get('AI') or {}
    except Exception:
        return None


def resolve_pin_name(status):
    """动态取 AI 组应钉的节点：优先 aiproxy 记录的 pinned，其次内核 AI.now；须在 AI 组成员里。"""
    g = ai_group()
    if g is None:
        return None
    members = g.get('all') or []
    for cand in ((status or {}).get('pinned'), g.get('now')):
        if cand and cand in members:
            return cand
    return None


def main():
    notes = []
    if os.path.isfile(STATE):
        try:
            h, act = ensure_hosted()
        except Exception as e:
            h, act = None, 'err:' + str(e)[:120]
    else:
        h, act = None, 'skipped(no_state)'
    notes.append('hosted=' + act)
    nodes = None
    if os.path.isfile(CN):
        try:
            nodes = json.load(open(CN, encoding='utf-8'))
        except Exception:
            nodes = None
    changed = False
    if h and nodes is not None:
        want = node_from_hosted(h)
        cur = [n for n in nodes if n.get('name') == UR_NAME]
        if len(cur) != 1 or cur[0] != want:
            nodes = [n for n in nodes if n.get('name') != UR_NAME] + [want]
            changed = True
            notes.append('ur_node=updated')
        else:
            notes.append('ur_node=ok')
    elif h:
        notes.append('ur_node=skipped(no_custom_nodes)')
    else:
        notes.append('ur_node=skipped')
    if nodes is not None:
        port = rv_port()
        if port:
            rv = [n for n in nodes if n.get('name') == RV_NAME]
            if rv and rv[0].get('port') != port:
                rv[0]['port'] = port
                changed = True
                notes.append('rv_node_port=%d' % port)
            elif not rv:
                notes.append('rv_node=missing')
            else:
                notes.append('rv_node=ok')
        else:
            notes.append('rv=not_listening')
    else:
        notes.append('rv_node=skipped(no_custom_nodes)')
    if changed:
        bak = CN + '.bak-ensure-' + datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
        shutil.copy2(CN, bak)
        with open(CN, 'w', encoding='utf-8', newline='\n') as f:
            json.dump(nodes, f, ensure_ascii=False, indent=2)
        api('/api/reload', {})
        for _ in range(30):
            time.sleep(2)
            st, s = api('/api/status', timeout=20)
            if st == 200 and not s.get('busy'):
                break
        notes.append('reloaded')
    st, s = api('/api/status', timeout=20)
    status = s if st == 200 and isinstance(s, dict) else {}
    pin_name = resolve_pin_name(status)
    if not pin_name:
        notes.append('pin=skipped(no_target)')
    elif status.get('pinned') == pin_name:
        notes.append('pin=already')
    else:
        # /api/pin 同步等待出口地理探测，可能超过 60s；超时只代表等待超时，不重试
        st, r = api('/api/pin', {'name': pin_name}, timeout=150)
        notes.append('pin=' + ('ok' if st == 200 else 'timeout_or_err:%s' % st))
    time.sleep(1)
    st, s = api('/api/status', timeout=20)
    if st == 200:
        sp = s.get('sysproxy') or {}
        if not (sp.get('enabled') and sp.get('mine')):
            st2, _ = api('/api/sysproxy', {'on': True}, timeout=30)
            notes.append('sysproxy=restored(%s)' % st2)
        else:
            notes.append('sysproxy=ok')
    ok, info = False, ''
    for attempt in range(3):
        ok, info = probe_ai()
        if ok:
            break
        if attempt < 2:
            time.sleep(3)
    notes.append('chatgpt=' + ('ok ' + info if ok else 'FAIL ' + info))
    if not ok:
        # 2026-12-22 教训：一次 curl(35) TLS 抖动曾触发回退到 hosted，出口立刻换成轮换 IP，Muse 又断。
        # 这里只报 FAIL，不换节点；下一轮定时任务（或主人手动）再复验。
        notes.append('pin_kept(no_fallback)')
        print(' '.join(notes))
        return 1
    print(' '.join(notes))
    return 0


if __name__ == '__main__':
    sys.exit(main())
