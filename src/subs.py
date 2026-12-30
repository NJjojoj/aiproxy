# ---------------------------------------------------------------- 订阅

def _b64(s):
    s = s.strip().replace('-', '+').replace('_', '/')
    return base64.b64decode(s + '=' * (-len(s) % 4)).decode('utf-8', 'replace')


def _net_opts(net, host, path, sni):
    o = {}
    if net == 'ws':
        o['ws-opts'] = {'path': path or '/', 'headers': {'Host': host} if host else {}}
    elif net == 'grpc':
        o['grpc-opts'] = {'grpc-service-name': path or ''}
    elif net == 'h2':
        o['h2-opts'] = {'path': path or '/', 'host': [host] if host else []}
    elif net == 'http':
        o['http-opts'] = {'path': [path or '/'], 'headers': {'Host': [host]} if host else {}}
    return o


def parse_uri(line):
    """把单条分享链接转成 Clash 节点 dict；不认识的返回 None。"""
    line = line.strip()
    if '://' not in line:
        return None
    scheme, rest = line.split('://', 1)
    scheme = scheme.lower()
    name = urllib.parse.unquote(rest.split('#', 1)[1]) if '#' in rest else ''
    body = rest.split('#', 1)[0]
    try:
        if scheme == 'ss':
            if '@' not in body:
                dec = _b64(body)
                userinfo, hostport = dec.rsplit('@', 1)
            else:
                userinfo, hostport = body.rsplit('@', 1)
                try:
                    userinfo = _b64(userinfo)
                except Exception:
                    userinfo = urllib.parse.unquote(userinfo)
            qs = urllib.parse.parse_qs(urllib.parse.urlparse('ss://x' + ('?' + body.split('?', 1)[1] if '?' in body else '')).query)
            hostport = hostport.split('?')[0].split('/')[0]
            method, password = userinfo.split(':', 1)
            host, port = hostport.rsplit(':', 1)
            node = {'type': 'ss', 'server': host.strip('[]'), 'port': int(port), 'cipher': method,
                    'password': password, 'udp': True}
            plug = qs.get('plugin', [''])[0]
            if plug:
                parts = plug.split(';')
                kind = parts[0]
                opts = dict(p.split('=', 1) for p in parts[1:] if '=' in p)
                if kind == 'obfs':
                    node['plugin'] = 'obfs'
                    node['plugin-opts'] = {'mode': opts.get('obfs', 'http'), 'host': opts.get('obfs-host', '')}
                elif kind == 'v2ray-plugin':
                    node['plugin'] = 'v2ray-plugin'
                    po = {'mode': 'websocket', 'tls': opts.get('tls', '') in ('1', 'true'), 'host': opts.get('host', ''), 'path': opts.get('path', '/')}
                    if opts.get('mux', '') in ('1', 'true'):
                        po['mux'] = True
                    node['plugin-opts'] = po
                elif kind == 'shadow-tls':
                    node['plugin'] = 'shadow-tls'
                    node['plugin-opts'] = {'password': opts.get('password', ''), 'host': opts.get('host', ''), 'version': int(opts.get('version', '2'))}
        elif scheme == 'vmess':
            j = json.loads(_b64(body))
            node = {'type': 'vmess', 'server': j['add'], 'port': int(j['port']), 'uuid': j['id'],
                    'alterId': int(j.get('aid', 0) or 0), 'cipher': j.get('scy', 'auto'), 'udp': True}
            node['tls'] = str(j.get('tls', '')).lower() == 'tls'
            net = j.get('net', 'tcp')
            node['network'] = net
            sni = j.get('sni') or (j.get('host') if node['tls'] else '')
            if sni:
                node['servername'] = sni
            node.update(_net_opts(net, j.get('host', ''), j.get('path', ''), sni))
            if j.get('alpn'):
                node['alpn'] = str(j['alpn']).split(',')
            if j.get('fp'):
                node['client-fingerprint'] = j['fp']
            name = name or j.get('ps', '')
        elif scheme == 'vless':
            u = urllib.parse.urlparse(line)
            qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            sec = qs.get('security', 'none')
            node = {'type': 'vless', 'server': u.hostname, 'port': u.port or 443, 'uuid': u.username,
                    'udp': True, 'tls': sec in ('tls', 'reality')}
            if qs.get('flow'):
                node['flow'] = qs['flow']
            net = qs.get('type', 'tcp')
            node['network'] = net
            sni = qs.get('sni') or qs.get('host', '')
            if sni:
                node['servername'] = sni
            if sec == 'reality':
                node['reality-opts'] = {'public-key': qs.get('pbk', ''), 'short-id': qs.get('sid', '')}
            if qs.get('fp'):
                node['client-fingerprint'] = qs['fp']
            if qs.get('alpn'):
                node['alpn'] = qs['alpn'].split(',')
            node.update(_net_opts(net, qs.get('host', ''), qs.get('path', ''), sni))
            if not name:
                name = urllib.parse.unquote(u.fragment)
        elif scheme == 'trojan':
            u = urllib.parse.urlparse(line)
            qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            node = {'type': 'trojan', 'server': u.hostname, 'port': u.port or 443, 'password': urllib.parse.unquote(u.username or ''), 'udp': True}
            if qs.get('sni'):
                node['sni'] = qs['sni']
            if qs.get('allowInsecure') in ('1', 'true'):
                node['skip-cert-verify'] = True
            net = qs.get('type', 'tcp')
            node['network'] = net
            node.update(_net_opts(net, qs.get('host', ''), qs.get('path', ''), qs.get('sni', '')))
            if not name:
                name = urllib.parse.unquote(u.fragment)
        elif scheme == 'hysteria2' or scheme == 'hy2':
            u = urllib.parse.urlparse(line)
            qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            node = {'type': 'hysteria2', 'server': u.hostname, 'port': u.port or 443,
                    'password': urllib.parse.unquote(u.username or ''), 'udp': True}
            if qs.get('sni'):
                node['sni'] = qs['sni']
            if qs.get('insecure') in ('1', 'true'):
                node['skip-cert-verify'] = True
            if qs.get('obfs'):
                node['obfs'] = qs['obfs']
                node['obfs-password'] = qs.get('obfs-password', '')
            name = name or urllib.parse.unquote(u.fragment)
        elif scheme == 'tuic':
            u = urllib.parse.urlparse(line)
            qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            uuid_, pwd = (urllib.parse.unquote(u.username or '').split(':', 1) + [''])[:2]
            node = {'type': 'tuic', 'server': u.hostname, 'port': u.port or 443, 'uuid': uuid_, 'password': pwd, 'udp': True}
            if qs.get('sni'):
                node['sni'] = qs['sni']
            if qs.get('congestion_control'):
                node['congestion-controller'] = qs['congestion_control']
            if qs.get('alpn'):
                node['alpn'] = qs['alpn'].split(',')
            name = name or urllib.parse.unquote(u.fragment)
        else:
            return None
        node['name'] = (name or '%s %s:%s' % (scheme, node.get('server'), node.get('port'))).strip()
        return node
    except Exception:
        return None


def convert_share_links(text):
    nodes = []
    for line in text.splitlines():
        n = parse_uri(line)
        if n:
            nodes.append(n)
    return nodes



def _node_key_of(block):
    """从订阅节点块取 (type, server, port, 凭证, sni, tls) 作去重键；取不全返回 None。
    同一 server:port 上不同密码/认证/SNI/TLS 的节点是不同节点（如 hysteria 同机多配置），
    只按 (type, server, port) 去重会把可用节点误删。"""
    def _fld(name):
        m = re.search(r'["\']?%s["\']?\s*:\s*["\']?([^"\',\s}]+)' % re.escape(name), block)
        return m.group(1) if m else ''
    t = _fld('type').lower()
    srv = _fld('server')
    prt = _fld('port')
    if not srv or not prt:
        return None
    cred = _fld('password') or _fld('uuid') or _fld('auth-str') or _fld('auth_str')
    sni = _fld('sni') or _fld('servername')
    tls = '1' if re.search(r'["\']?tls["\']?\s*:\s*true', block, re.I) else '0'
    return (t, srv, prt, cred, sni, tls)


def _conf_field(block, name):
    m = re.search(r'(?<![\w-])["\']?%s["\']?\s*:\s*["\']?([^"\',\s}]+)' % re.escape(name), block)
    return m.group(1) if m else ''


def _conf_name(block):
    m = re.search(r'(?<![\w-])["\']?name["\']?\s*:\s*(["\'])(.*?)\1', block)
    if m:
        return m.group(2)
    m = re.search(r'(?<![\w-])["\']?name["\']?\s*:\s*([^\r\n,}]+)', block)
    return m.group(1).strip() if m else ''


def _exclude_type_allow_pat(c):
    """exclude_types 的地区放行正则（config.exclude_types_allow_regions）；空串 = 不放行。"""
    codes = c.get('exclude_types_allow_regions')
    if not isinstance(codes, list):
        codes = DEFAULTS.get('exclude_types_allow_regions') or []
    pats = []
    for code in codes:
        p = ai_lock_pat(str(code).upper())
        if p:
            pats.append('(?:%s)' % p)
    return '|'.join(pats)


def _node_type_excluded(ntype, name, c, allow_pat=None):
    """节点类型是否应被排除：在 exclude_types 里，且名字不命中放行地区。"""
    ex = {str(x).lower() for x in (c.get('exclude_types') or [])}
    if not ntype or str(ntype).lower() not in ex:
        return False
    if allow_pat is None:
        allow_pat = _exclude_type_allow_pat(c)
    if allow_pat and name and re.search(allow_pat, str(name), re.I):
        return False
    return True


def _filter_conf_text(text, c):
    """按 exclude_types + exclude_types_allow_regions 过滤 Clash YAML 的 proxies 条目。
    返回 (新文本, 删除数, 保留数)；无删除或结构不识别返回 (None, 0, 保留数/0)。"""
    ex = {str(x).lower() for x in (c.get('exclude_types') or [])}
    if not ex:
        return None, 0, 0
    allow_pat = _exclude_type_allow_pat(c)
    lines = text.splitlines(True)
    pi = None
    for i, ln in enumerate(lines):
        if re.match(r"^['\"]?proxies['\"]?\s*:\s*$", ln.rstrip('\r\n')):
            pi = i
            break
    if pi is None:
        return None, 0, 0
    head = lines[:pi + 1]
    j = pi + 1
    while j < len(lines):
        ln = lines[j]
        if ln.strip() and not _ITEM.match(ln) and _TOP_KEY.match(ln):
            break
        j += 1
    body, tail = lines[pi + 1:j], lines[j:]
    starts = [k for k, ln in enumerate(body) if _ITEM.match(ln)]
    if not starts:
        return None, 0, 0
    segs = []
    if starts[0] > 0:
        segs.append((False, body[:starts[0]]))
    for idx, st in enumerate(starts):
        en = starts[idx + 1] if idx + 1 < len(starts) else len(body)
        segs.append((True, body[st:en]))
    out, dropped, kept = [], 0, 0
    for is_item, blk in segs:
        if not is_item:
            out.extend(blk)
            continue
        txt = ''.join(blk)
        if _node_type_excluded(_conf_field(txt, 'type'), _conf_name(txt), c, allow_pat):
            dropped += 1
            continue
        kept += 1
        out.extend(blk)
    if dropped == 0:
        return None, 0, kept
    return ''.join(head + out + tail), dropped, kept


def _filter_sub_text(text, c):
    """过滤订阅缓存文本（Clash YAML 或 JSON {'proxies': [...]}）。返回 (新文本|None, 删除数, 保留数)。"""
    ex = {str(x).lower() for x in (c.get('exclude_types') or [])}
    if not ex:
        return None, 0, 0
    if text.lstrip().startswith('{'):
        try:
            d = json.loads(text)
        except Exception:
            d = None
        if isinstance(d, dict) and isinstance(d.get('proxies'), list):
            allow_pat = _exclude_type_allow_pat(c)
            kept, dropped = [], 0
            for n in d['proxies']:
                if isinstance(n, dict) and _node_type_excluded(n.get('type'), n.get('name'), c, allow_pat):
                    dropped += 1
                else:
                    kept.append(n)
            if dropped == 0:
                return None, 0, len(kept)
            d['proxies'] = kept
            return json.dumps(d, ensure_ascii=False), dropped, len(kept)
    return _filter_conf_text(text, c)


def _dead_pruned_names():
    """当前被自动清理剔除的节点名集合（TTL 内的）；过期条目已在 state() 的 _prune_bad 里释放。"""
    with _STATE_LOCK:
        dp = state().get('dead_pruned')
        return set(dp.keys()) if isinstance(dp, dict) else set()


def _filter_conf_text_names(text, names):
    """从 Clash YAML 文本的顶层 proxies: 列表里删掉名字在 names 里的条目。
    返回 (新文本|None, 删除数)；不依赖 YAML 库，块切分同 _filter_conf_text。"""
    if not names:
        return None, 0
    lines = text.splitlines(True)
    pi = None
    for i, ln in enumerate(lines):
        if re.match(r"^['\"]?proxies['\"]?\s*:\s*$", ln.rstrip('\r\n')):
            pi = i
            break
    if pi is None:
        return None, 0
    head = lines[:pi + 1]
    j = pi + 1
    while j < len(lines):
        ln = lines[j]
        if ln.strip() and not _ITEM.match(ln) and _TOP_KEY.match(ln):
            break
        j += 1
    body, tail = lines[pi + 1:j], lines[j:]
    starts = [k for k, ln in enumerate(body) if _ITEM.match(ln)]
    if not starts:
        return None, 0
    segs = []
    if starts[0] > 0:
        segs.append((False, body[:starts[0]]))
    for idx, st in enumerate(starts):
        en = starts[idx + 1] if idx + 1 < len(starts) else len(body)
        segs.append((True, body[st:en]))
    out, dropped = [], 0
    for is_item, blk in segs:
        if not is_item:
            out.extend(blk)
            continue
        if _conf_name(''.join(blk)) in names:
            dropped += 1
            continue
        out.extend(blk)
    if dropped == 0:
        return None, 0
    return ''.join(head + out + tail), dropped


def _filter_sub_text_names(text, names):
    """过滤订阅缓存文本（Clash YAML 或 JSON {'proxies': [...]}）里名字在 names 的节点。"""
    if not names:
        return None, 0
    if text.lstrip().startswith('{'):
        try:
            d = json.loads(text)
        except Exception:
            d = None
        if isinstance(d, dict) and isinstance(d.get('proxies'), list):
            kept = [n for n in d['proxies'] if not (isinstance(n, dict) and n.get('name') in names)]
            dropped = len(d['proxies']) - len(kept)
            if dropped == 0:
                return None, 0
            d['proxies'] = kept
            return json.dumps(d, ensure_ascii=False), dropped
    return _filter_conf_text_names(text, names)


def _sanitize_sub_file(path, c):
    """把已缓存订阅里被排除的节点（类型 + 地区规则 + 自动清理的失效节点）清掉，返回删除数。"""
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            text = f.read()
    except Exception:
        return 0
    dropped = 0
    if c.get('auto_prune_dead', True):
        pruned = _dead_pruned_names()
        if pruned:
            ft0, d0 = _filter_sub_text_names(text, pruned)
            if ft0 is not None and d0:
                text, dropped = ft0, dropped + d0
    ft, d1, kept = _filter_sub_text(text, c)
    if ft is not None and d1:
        text, dropped = ft, dropped + d1
    if dropped == 0:
        return 0
    try:
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
    except Exception:
        return 0
    return dropped


_TOP_KEY = re.compile(r"^['\"]?[A-Za-z_][\w-]*['\"]?\s*:")
_ITEM = re.compile(r"^\s*-\s+(?:['\"]?[A-Za-z_][\w-]*['\"]?\s*:|\{)")


def _dedupe_conf_text(text, gseen):
    """纯文本级跨源去重：只处理顶层 proxies: 下的列表条目，按 (type, server, port) 先到先得。
    不依赖 YAML 库（嵌入式运行时没有 PyYAML）。兼容 "- key:" 顶格与 "  - key:" 缩进两种写法。
    返回 (新文本, 跳过数, 保留数)；结构不识别返回 (None, 0, 0)，调用方原样保存。"""
    lines = text.splitlines(True)
    pi = None
    for i, ln in enumerate(lines):
        if re.match(r"^['\"]?proxies['\"]?\s*:\s*$", ln.rstrip('\r\n')):
            pi = i
            break
    if pi is None:
        return None, 0, 0
    head = lines[:pi + 1]
    j = pi + 1
    while j < len(lines):
        ln = lines[j]
        if ln.strip() and not _ITEM.match(ln) and _TOP_KEY.match(ln):
            break
        j += 1
    body, tail = lines[pi + 1:j], lines[j:]
    starts = [k for k, ln in enumerate(body) if _ITEM.match(ln)]
    if not starts:
        return None, 0, 0
    segs = []
    if starts[0] > 0:
        segs.append((False, body[:starts[0]]))
    for idx, st in enumerate(starts):
        en = starts[idx + 1] if idx + 1 < len(starts) else len(body)
        segs.append((True, body[st:en]))
    out, skipped, kept = [], 0, 0
    for is_item, blk in segs:
        if not is_item:
            out.extend(blk)
            continue
        key = _node_key_of(''.join(blk))
        if key is not None and key in gseen:
            skipped += 1
            continue
        if key is not None:
            gseen.add(key)
        kept += 1
        out.extend(blk)
    if skipped == 0:
        return None, 0, kept
    return ''.join(head + out + tail), skipped, kept


def _sub_yaml_check(text):
    """订阅内容（Clash YAML）语法预检：可选依赖 PyYAML，没装或非结构性错误返回 None（不拦）。
    只把 ParserError / ScannerError 这类结构性语法错误判为坏（False），避免误伤 mihomo
    私有关键字导致的其它解析异常。2026-12-24 实测：上游某次提供坏 YAML（节点 map 里
    孤立 `- h2` 列表项），旧逻辑照写覆盖缓存，mihomo 加载该 provider 整批失败（整源节点消失）。"""
    try:
        import yaml
    except Exception:
        return None
    try:
        yaml.safe_load(text)
        return True
    except Exception as e:
        if type(e).__name__ in ('ParserError', 'ScannerError'):
            msg = str(e).splitlines()[0][:160]
            print('    - YAML 语法错误：%s' % msg)
            return False
        return None


def normalize_subscription(data):
    """订阅内容 → 节点 dict 列表（Clash YAML 由内核解析，这里只处理 base64 分享链接格式）。"""
    text = data.decode('utf-8', 'replace') if isinstance(data, bytes) else data
    if re.search(r'(?m)^proxies\s*:', text) or '"proxies"' in text[:200]:
        return None  # 已是 Clash YAML/JSON，原样交给内核
    stripped = re.sub(r'\s+', '', text)
    try:
        decoded = base64.b64decode(stripped + '=' * (-len(stripped) % 4)).decode('utf-8', 'replace')
    except Exception:
        decoded = text
    nodes = convert_share_links(decoded)
    return nodes or None


CUSTOM_PATH = os.path.join(RUN, 'custom_nodes.json')


def load_custom_nodes():
    try:
        with open(CUSTOM_PATH, 'r', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, list) else []
    except Exception:
        return []


def save_custom_nodes(nodes):
    save_json(CUSTOM_PATH, nodes)


def _b64d(s):
    s = s.strip().replace('-', '+').replace('_', '/')
    s += '=' * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode('utf-8', 'replace')
    except Exception:
        return ''


def parse_share_link(link):
    """单条分享链接 -> mihomo proxy dict；解析失败返回 None。支持 ss / vmess / vless / trojan / hy2。"""
    link = (link or '').strip()
    if not link:
        return None
    import urllib.parse as _up
    try:
        if link.startswith('ss://'):
            body = link[5:]
            if '#' in body:
                body, tag = body.split('#', 1)
            else:
                tag = ''
            name = _up.unquote(tag) or '自建-SS'
            if '@' in body:
                userinfo, hostport = body.rsplit('@', 1)
                if userinfo and ':' not in userinfo:
                    dec = _b64d(userinfo)
                    userinfo = dec if ':' in dec else userinfo
                method, pwd = userinfo.split(':', 1) if ':' in userinfo else (userinfo, '')
            else:
                dec = _b64d(body)
                if not dec or '@' not in dec:
                    return None
                dec = dec.split('#', 1)[0]
                userinfo, hostport = dec.rsplit('@', 1)
                method, pwd = userinfo.split(':', 1) if ':' in userinfo else (userinfo, '')
            host, port = hostport.rsplit(':', 1)
            host = host.strip('[]')
            return {'name': name, 'type': 'ss', 'server': host, 'port': int(port), 'cipher': method, 'password': pwd}
        if link.startswith(('vmess://', 'vless://')):
            scheme, rest = link.split('://', 1)
            if scheme == 'vmess' and '@' not in rest.split('#')[0]:
                j = json.loads(_b64d(rest.split('#')[0]))
                p = {'name': j.get('ps') or ('自建-VMess'), 'type': 'vmess',
                     'server': j.get('add', ''), 'port': int(j.get('port', 0)),
                     'uuid': j.get('id', ''), 'alterId': int(j.get('aid', 0) or 0),
                     'cipher': j.get('scy') or j.get('security') or 'auto'}
                if str(j.get('tls', '')) in ('tls', 'True', '1'):
                    p['tls'] = True
                    if j.get('sni') or j.get('host'):
                        p['servername'] = j.get('sni') or j.get('host')
                net = j.get('net', '')
                if net in ('ws', 'h2', 'grpc', 'tcp'):
                    if net == 'ws':
                        p['network'] = 'ws'
                        ws = {'path': j.get('path') or '/'}
                        if j.get('host'):
                            ws['headers'] = {'Host': j['host']}
                        p['ws-opts'] = ws
                    elif net == 'grpc':
                        p['network'] = 'grpc'
                        p['grpc-opts'] = {'grpc-service-name': j.get('path') or ''}
                return p
            frag = ''
            if '#' in rest:
                rest, frag = rest.split('#', 1)
            qs = rest.split('?', 1)
            q = _up.parse_qs(qs[1]) if len(qs) > 1 else {}
            hostport = qs[0]
            ui = None
            if '@' in hostport:
                ui, hostport = hostport.rsplit('@', 1)
            host, port = hostport.rsplit(':', 1)
            host = host.strip('[]')
            p = {'name': _up.unquote(frag) or ('自建-' + scheme.upper()), 'type': scheme,
                 'server': host, 'port': int(port), 'uuid': _up.unquote(ui or '')}
            if scheme == 'vmess':
                p['cipher'] = 'auto'
                p['alterId'] = 0
            security = (q.get('type', ['tcp'])[0] or 'tcp')
            sni = _up.unquote(q.get('sni', [''])[0] or q.get('host', [''])[0] or '')
            if security in ('ws', 'httpupgrade', 'http'):
                net = {'http': 'http'}.get(security, security)
                p['network'] = net
                ws = {'path': _up.unquote(q.get('path', ['/'])[0])}
                if q.get('host'):
                    ws['headers'] = {'Host': _up.unquote(q['host'][0])}
                p['ws-opts'] = ws
            elif security == 'grpc':
                p['network'] = 'grpc'
                p['grpc-opts'] = {'grpc-service-name': _up.unquote(q.get('serviceName', [''])[0])}
            if q.get('security', [''])[0] == 'tls' or q.get('tls', [''])[0] == '1' or scheme == 'vless' and security in ('ws', 'grpc', 'tcp') and q.get('security', [''])[0] == 'tls':
                p['tls'] = True
            if sni:
                p['servername'] = sni
            if q.get('flow'):
                p['flow'] = q['flow'][0]
            if q.get('pbk'):
                p['reality-opts'] = {'public-key': q['pbk'][0],
                                      **({'short-id': q['sid'][0]} if q.get('sid') else {})}
            if q.get('fp'):
                p['client-fingerprint'] = q['fp'][0]
            return p
        if link.startswith('trojan://'):
            rest = link[9:]
            frag = ''
            if '#' in rest:
                rest, frag = rest.split('#', 1)
            ui, hostport = rest.split('@', 1)
            host, port = hostport.split('?')[0].rsplit(':', 1)
            q = _up.parse_qs(_up.urlparse('//' + rest).query)
            p = {'name': _up.unquote(frag) or '自建-Trojan', 'type': 'trojan',
                 'server': host.strip('[]'), 'port': int(port), 'password': _up.unquote(ui)}
            sni = q.get('sni', [''])[0] or q.get('peer', [''])[0]
            if sni:
                p['sni'] = _up.unquote(sni)
            if q.get('type', [''])[0] == 'ws':
                p['network'] = 'ws'
                p['ws-opts'] = {'path': _up.unquote(q.get('path', ['/'])[0])}
            return p
        if link.startswith(('hysteria2://', 'hy2://')):
            rest = link.split('://', 1)[1]
            frag = ''
            if '#' in rest:
                rest, frag = rest.split('#', 1)
            ui, hostport = rest.split('@', 1)
            host, port = hostport.split('?')[0].rsplit(':', 1)
            q = _up.parse_qs(_up.urlparse('//' + rest).query)
            p = {'name': _up.unquote(frag) or '自建-Hysteria2', 'type': 'hysteria2',
                 'server': host.strip('[]'), 'port': int(port), 'password': _up.unquote(ui)}
            if q.get('sni'):
                p['sni'] = _up.unquote(q['sni'][0])
            if q.get('insecure', ['0'])[0] in ('1', 'true'):
                p['skip-cert-verify'] = True
            return p
    except Exception as e:
        print('share link parse fail:', e)
    return None


def cmd_custom_add(link, name=None):
    nodes = load_custom_nodes()
    added = 0
    lines = [x.strip() for x in re.split(r'[\r\n]+', link or '') if x.strip()]
    for raw in lines:
        p = parse_share_link(raw)
        if not p:
            continue
        if name and len(lines) == 1:
            p['name'] = name
        base, k = p['name'], 2
        while any(n['name'] == p['name'] for n in nodes):
            p['name'] = '%s-%d' % (base, k)
            k += 1
        nodes.append(p)
        added += 1
    if added:
        save_custom_nodes(nodes)
    return added


def cmd_custom_rm(index):
    nodes = load_custom_nodes()
    try:
        i = int(index)
    except Exception:
        return False
    if 0 <= i < len(nodes):
        nodes.pop(i)
        save_custom_nodes(nodes)
        return True
    return False


def cmd_custom_clean():
    """一键清死节点：删除当前内核延迟测速未通过（alive=False 或查不到）的自建节点。
    判定口径：内核 url-test 对该节点测延迟无回包（超时/连接失败）即死；内核没在跑时不动，
    查不到的节点（未加载进内核）视为未验证也不动，避免误删。返回删除的名称列表。"""
    nodes = load_custom_nodes()
    if not is_running():
        return []
    try:
        r = api('GET', '/proxies', timeout=20)
        live = {name: px for name, px in (r.get('proxies') or {}).items() if isinstance(px, dict)}
    except Exception:
        return []
    kept, removed = [], []
    for n in nodes:
        px = live.get(n['name'])
        if px is None:
            kept.append(n)          # 内核里查不到：可能没加载，不误删
            continue
        alive = px.get('alive', (px.get('extra') or {}).get('alive', False))
        if alive:
            kept.append(n)
        else:
            removed.append(n['name'])
    if removed:
        save_custom_nodes(kept)
    return removed


def cmd_sub_add(url, name=None):
    c = cfg()
    if not name:
        name = os.path.splitext(os.path.basename(urllib.parse.urlparse(url).path))[0] or 'sub%d' % (len(c['subs']) + 1)
        name = re.sub(r'[^\w\-]+', '_', name)[:40]
    if not re.match(r'^[^\s/\\:*?"<>|]{1,64}$', name):
        print('订阅名非法（含空白或路径/Windows 非法字符）：', name)
        return False
    if url.startswith('file:') or not re.match(r'^https?://', url):
        p = url[5:] if url.startswith('file:') else url
        if not os.path.isabs(p):
            p = os.path.join(ROOT, p)
        if not os.path.exists(p):
            print('本地文件不存在：', p)
            return False
        # 放在程序目录下的文件用相对路径记录，整个目录搬走也不断
        rel = os.path.relpath(p, ROOT)
        url = 'file:' + (rel if not rel.startswith('..') else p)
    for s in c['subs']:
        if s['name'] == name:
            s['url'] = url
            break
    else:
        c['subs'].append({'name': name, 'url': url, 'enabled': True})
    save_json(CONFIG_PATH, c)
    print('已添加订阅 [%s] %s' % (name, url))
    return cmd_sub_update([name])


def _sub_health(s):
    """取订阅源的 health 字典（拷贝），没有则返回空字典。"""
    h = s.get('health')
    return dict(h) if isinstance(h, dict) else {}


def _sub_health_fail(s, reason, elapsed=0.0, auto_disable=True):
    """记录一次订阅源更新失败（拉取失败 / 内容损坏 / 0 节点）；连续 SUB_FAIL_LIMIT 次自动禁用。"""
    h = _sub_health(s)
    h['fail_streak'] = int(h.get('fail_streak', 0)) + 1
    h['last_err'] = reason
    h['last_fail'] = time.strftime('%Y-%m-%d %H:%M:%S')
    h['elapsed'] = round(elapsed, 1)
    s['health'] = h
    if auto_disable and h['fail_streak'] >= SUB_FAIL_LIMIT and s.get('enabled', True):
        s['enabled'] = False
        s['auto_disabled'] = True
        s['disabled_reason'] = '连续 %d 次更新失败：%s' % (h['fail_streak'], reason)
        print('    - 连续 %d 次失败，已自动禁用（控制台可重新启用）' % h['fail_streak'])
    return h


def _sub_health_ok(s, count, skipped, elapsed):
    """记录一次订阅源更新成功：清零失败计数，清掉自动禁用标记。"""
    h = _sub_health(s)
    h['last_ok'] = time.strftime('%Y-%m-%d %H:%M:%S')
    h['last_err'] = ''
    h['fail_streak'] = 0
    h['zero_streak'] = 0
    h['count'] = count
    h['dedupe_skipped'] = skipped
    h['elapsed'] = round(elapsed, 1)
    s['health'] = h
    s.pop('auto_disabled', None)
    s.pop('disabled_reason', None)
    return h


@log_errors
def cmd_sub_update(only=None):
    c = cfg()
    os.makedirs(SUBS, exist_ok=True)
    if not c['subs']:
        print('没有订阅源。')
        return False
    ok_any = False
    # 2026-12-20：跨订阅去重。各源之间重复率实测 58.7%（2233 条里仅 923 条唯一），
    # 重复节点会各自占用测速名额、拉长启动与看门狗遍历，且同一台机器被反复计入存活率。
    # 规则：按 config 里 subs 的顺序先到先得，后面的源只保留前面没有的 (type, server, port)。
    gseen, gdup = set(), 0
    dedupe_on = c.get('dedupe_subs', True)
    auto_disable = c.get('sub_auto_disable', True)
    for s in c['subs']:
        if only and s['name'] not in only:
            continue
        if not re.match(r'^[^\s/\\:*?"<>|]{1,64}$', s['name']):
            print('  ✗ %-20s 订阅名非法，跳过' % s['name'])
            continue
        if not s.get('enabled', True):
            continue
        t0 = time.time()
        hdrs = {}
        try:
            if s['url'].startswith('file:'):
                fp = s['url'][5:]
                if not os.path.isabs(fp):
                    fp = os.path.join(ROOT, fp)
                with open(fp, 'rb') as f:
                    data, via = f.read(), 'local'
            else:
                # 2026-12-18：订阅下载不再 prefer_fresh（订阅内容对几分钟的 CDN 缓存不敏感），
                # 走 jsDelivr → 镜像 的快路径；prefer_fresh 会先直连 raw，国内多半挂 40s×4 次才轮到代理，
                # 一次订阅更新能拖到好几分钟，期间 BUSY 把所有其它操作都拒了。
                data, via, hdrs = _fetch(s['url'], timeout=25, prefer_fresh=False)
        except Exception as e:
            print('  ✗ %-20s %s' % (s['name'], e))
            log_error('cmd_sub_update', e, '订阅 %s 拉取失败' % s['name'])
            _sub_health_fail(s, str(e), time.time() - t0, auto_disable)
            save_json(CONFIG_PATH, c)
            continue
        nodes = normalize_subscription(data)
        out = SUBS + os.sep + s['name'] + '.yaml'
        skipped_n = 0
        if nodes is None:
            txt = data.decode('utf-8', 'replace')
            if _sub_yaml_check(txt) is False:
                print('  ✗ %-20s 源内容 YAML 语法损坏，保留旧缓存不覆盖' % s['name'])
                log_error('cmd_sub_update', msg='订阅 %s 源内容 YAML 语法损坏，保留旧缓存' % s['name'])
                _sub_health_fail(s, '源内容 YAML 语法损坏', time.time() - t0, auto_disable)
                save_json(CONFIG_PATH, c)
                continue
            raw_cnt = len(re.findall(r'(?m)^\s*-?\s*[\'"]?type[\'"]?\s*:\s*[\'"]?\w+', txt))
            kind, cnt = 'clash-yaml', raw_cnt
            nt, skipped, kept = (None, 0, 0)
            if dedupe_on:
                nt, skipped, kept = _dedupe_conf_text(txt, gseen)
            if nt is not None and _sub_yaml_check(nt) is False:
                print('    - 去重后内容 YAML 异常，改用原内容写入')
                nt, skipped, kept = (None, 0, 0)
            base_text = nt if nt is not None else txt
            ft, fdrop, fkeep = _filter_sub_text(base_text, c)
            if ft is not None:
                if nt is not None:
                    nt = ft
                    kept = fkeep
                    cnt = fkeep
                else:
                    data = ft.encode('utf-8')
                    cnt = fkeep
                print('    - 按类型/地区过滤跳过 %d 条，保留 %d 条' % (fdrop, fkeep))
            elif nt is not None:
                cnt = kept
            if cnt == 0:
                print('  ✗ %-20s 返回 0 个节点，保留旧缓存不覆盖' % s['name'])
                log_error('cmd_sub_update', msg='订阅 %s 返回 0 个节点，保留旧缓存' % s['name'])
                _sub_health_fail(s, '返回 0 个节点', time.time() - t0, auto_disable)
                save_json(CONFIG_PATH, c)
                continue
            if nt is not None:
                gdup += skipped
                skipped_n = skipped
                with open(out, 'w', encoding='utf-8', newline='\n') as f:
                    f.write(nt)
                print('    - 跨源重复跳过 %d 条，保留 %d 条' % (skipped, kept))
            else:
                with open(out, 'wb') as f:
                    f.write(data)
        else:
            allow_pat = _exclude_type_allow_pat(c)
            nodes = [n for n in nodes if not _node_type_excluded(n.get('type'), n.get('name'), c, allow_pat)]
            seen, uniq = set(), []
            _dup = 0
            for n in nodes:
                key = (n['type'], n.get('server'), n.get('port'))
                if key in seen or (dedupe_on and key in gseen):
                    _dup += 1
                    continue
                seen.add(key)
                if dedupe_on:
                    gseen.add(key)
                uniq.append(n)
            if dedupe_on:
                gdup += _dup
                skipped_n = _dup
            cnt, kind = len(uniq), 'share-links'
            if cnt == 0:
                print('  ✗ %-20s 返回 0 个节点，保留旧缓存不覆盖' % s['name'])
                log_error('cmd_sub_update', msg='订阅 %s 返回 0 个节点，保留旧缓存' % s['name'])
                _sub_health_fail(s, '返回 0 个节点', time.time() - t0, auto_disable)
                save_json(CONFIG_PATH, c)
                continue
            names = {}
            for n in uniq:
                base = n['name']
                k = names.get(base, 0)
                names[base] = k + 1
                if k:
                    n['name'] = '%s (%d)' % (base, k + 1)
            with open(out, 'w', encoding='utf-8') as f:
                json.dump({'proxies': uniq}, f, ensure_ascii=False)
        elapsed = time.time() - t0
        s['cached'] = time.strftime('%Y-%m-%d %H:%M:%S')
        s['count'] = cnt
        s['via'] = via
        _sub_health_ok(s, cnt, skipped_n, elapsed)
        ui = parse_userinfo(hdrs)
        if ui:
            s['userinfo'] = ui
        save_json(CONFIG_PATH, c)
        ok_any = True
        print('  ✓ %-20s %4d 节点  %-12s %5.1fs  通道=%s' % (s['name'], cnt, kind, elapsed, via))
        if ui:
            used, total = ui.get('upload', 0) + ui.get('download', 0), ui.get('total', 0)
            exp = time.strftime('%Y-%m-%d', time.localtime(ui['expire'])) if ui.get('expire') else '-'
            print('     流量 %s / %s（%.1f%%）  到期 %s' % (
                human_bytes(used), human_bytes(total) if total else '不限', (used / total * 100) if total else 0, exp))
    if dedupe_on and gdup:
        print('  去重合计：跨源重复跳过 %d 条' % gdup)
    return ok_any


def cmd_sub_list():
    c = cfg()
    if not c['subs']:
        print('没有订阅源。')
        return
    for s in c['subs']:
        print('%s %-20s %s  节点=%s  缓存=%s' % ('✓' if s.get('enabled', True) else '✗', s['name'], s['url'], s.get('count', '?'), s.get('cached', '-')))


def cmd_sub_rm(name):
    c = cfg()
    if not re.match(r'^[^\s/\\:*?"<>|]{1,64}$', name):
        print('订阅名非法，不移除：', name)
        return False
    c['subs'] = [s for s in c['subs'] if s['name'] != name]
    save_json(CONFIG_PATH, c)
    try:
        os.remove(os.path.join(SUBS, name + '.yaml'))
    except Exception:
        pass
    print('已移除', name)


