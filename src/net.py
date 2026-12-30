def _dns_udp_a(name, server, port, timeout=4.0):
    """向内核 DNS 监听口发一条原始 A 记录查询（UDP），返回 (rcode, [ip...])。不依赖 dnspython。"""
    import struct, random
    tid = random.randint(0, 65535)
    hdr = struct.pack('!HHHHHH', tid, 0x0100, 1, 0, 0, 0)
    qn = b''.join(bytes([len(p)]) + p.encode('ascii') for p in name.strip('.').split('.')) + b'\x00'
    pkt = hdr + qn + struct.pack('!HH', 1, 1)
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.settimeout(timeout)
    try:
        sk.sendto(pkt, (server, port))
        data, _ = sk.recvfrom(4096)
    finally:
        sk.close()
    if len(data) < 12:
        return -1, []
    _id, flags, qd, an, _ns, _ar = struct.unpack('!HHHHHH', data[:12])
    rcode = flags & 0x0F
    off = 12
    for _ in range(qd):                      # 跳过问题段（处理压缩指针）
        while True:
            if off >= len(data):
                return rcode, []
            ln = data[off]
            if ln == 0:
                off += 1
                break
            if ln & 0xC0 == 0xC0:
                off += 2
                break
            off += ln + 1
        off += 4
    ips = []
    for _ in range(an):
        while True:                          # 跳过 owner name
            if off >= len(data):
                return rcode, ips
            ln = data[off]
            if ln == 0:
                off += 1
                break
            if ln & 0xC0 == 0xC0:
                off += 2
                break
            off += ln + 1
        if off + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack('!HHIH', data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(rdata))
    return rcode, ips


def dns_check():
    """DNS 自检（2026-12-21 改）：直接向内核 DNS 监听口（127.0.0.1:api_port+1）发 UDP A 查询。
    不用控制器 /dns/query —— 那个接口绕开 fake-ip 池、永远回真实 IP，验证不了假 IP。
    预期：白名单里的 AI 域名回 198.18.x.x（fake-ip 生效），其余回真实 IP。"""
    c = cfg()
    host, port = '127.0.0.1', int(c['api_port']) + 1
    out = []
    for name, tag in DNS_CHECK_DOMAINS:
        try:
            rcode, ips = _dns_udp_a(name, host, port, timeout=4.0)
        except Exception:
            rcode, ips = -1, []
        fake = bool(ips) and all(ip.startswith('198.18.') or ip.startswith('198.19.') for ip in ips)
        out.append({'name': name, 'tag': tag, 'ips': ips[:4], 'fake': fake, 'ok': bool(ips), 'rcode': rcode})
    return {'ok': any(x['ok'] for x in out), 'port': port, 'items': out}


def q(s):
    return urllib.parse.quote(s, safe='')


def _fetch(url, timeout=30, try_proxy=True, prefer_fresh=False):
    """jsDelivr 优先（CDN 实测快且稳），再 gh-proxy 镜像，再直连，最后走本机代理。返回 (数据, 通道, 响应头)。
    prefer_fresh=True：直连 raw 优先（更新清单必须拿最新的，jsDelivr 对 @main 分支有缓存，刚发布会拿到旧版）。"""
    tries = []
    if 'raw.githubusercontent.com' in url:
        m = re.match(r'https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.*)$', url)
        cdn = ('https://cdn.jsdelivr.net/gh/%s/%s@%s/%s' % (m.group(1), m.group(2), m.group(3), m.group(4))) if m else None
        if prefer_fresh:
            tries.append(url)
            if cdn:
                tries.append(cdn)
            tries += [m2 + url for m2 in MIRRORS]
        else:
            if cdn:
                tries.append(cdn)
            tries += [m2 + url for m2 in MIRRORS]
            tries.append(url)
    else:
        tries.append(url)
    errors = []
    hdrs = {'User-Agent': 'clash-verge/v2 aiproxy/1.0'}
    # 非 raw 地址（如 GitHub Releases 附件 github.com/.../releases/download/...）直连常被墙，
    # 直连只给 15 秒，超时就转走本机代理，避免一次更新先干等几分钟
    direct_timeout = timeout if 'raw.githubusercontent.com' in url else min(timeout, 15)
    for i, u in enumerate(tries):
        try:
            req = urllib.request.Request(u, headers=hdrs)
            with opener_direct().open(req, timeout=direct_timeout) as r:
                data = r.read()
                if data:
                    return data, ('direct' if u == url else 'mirror'), dict(r.headers)
        except Exception as e:
            errors.append('%s: %s' % (u[:60], e))
    if try_proxy and is_running():
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with opener_proxy().open(req, timeout=timeout) as r:
                return r.read(), 'proxy', dict(r.headers)
        except Exception as e:
            errors.append('via proxy: %s' % e)
    raise RuntimeError('下载失败：' + ' | '.join(errors[-3:]))


def fetch_bytes(url, timeout=30, try_proxy=True):
    data, via, _ = _fetch(url, timeout, try_proxy)
    return data, via


def parse_userinfo(h):
    """机场订阅响应头 subscription-userinfo: upload=..; download=..; total=..; expire=..（字节 / unix 秒）"""
    raw = ''
    for k, v in (h or {}).items():
        if k.lower() == 'subscription-userinfo':
            raw = v
    out = {}
    for part in raw.split(';'):
        if '=' in part:
            k, v = part.split('=', 1)
            if v.strip().isdigit():
                out[k.strip().lower()] = int(v.strip())
    return out


def human_bytes(n):
    n = float(n or 0)
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024 or unit == 'TB':
            return '%.0f %s' % (n, unit) if unit == 'B' else '%.2f %s' % (n, unit)
        n /= 1024


def region_regex(codes):
    return '|'.join(REGION_PAT[x] for x in (codes or []) if x in REGION_PAT)


