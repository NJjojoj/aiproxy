PROBE_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
# 2026-12-23 实测：Cloudflare 托管站（claude.ai / perplexity.ai）只认 UA 会返回 403 + "Just a moment" 质询页；
# 补上 sec-ch-ua 客户端提示头（同 Chrome 131）后同一节点直接 200。探测统一带这套头，别再单发 UA。
PROBE_HDR = {
    'User-Agent': PROBE_UA,
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    'Accept-Encoding': 'gzip, deflate',
    'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"Windows"',
    'Sec-Fetch-Dest': 'document',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-Site': 'none',
    'Sec-Fetch-User': '?1',
    'Upgrade-Insecure-Requests': '1',
}


def http_code(opener, url, timeout=8):
    """返回 (状态码, 毫秒)。连不上返回 (0, 毫秒)。"""
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers=PROBE_HDR)
        with opener.open(req, timeout=timeout) as r:
            r.read(4096)
            return _final_status(r.status), int((time.time() - t0) * 1000)
    except urllib.error.HTTPError as e:
        try:
            e.read(4096)
        except Exception:
            pass
        return _final_status(e.code), int((time.time() - t0) * 1000)
    except Exception:
        return 0, int((time.time() - t0) * 1000)


def _final_status(code):
    """1xx 是服务器先发的中间响应（如 103 Early Hints），不是最终结果。
    urllib 不会自动跳过 1xx，会把 103 当最终状态码返回——Muse(muse.ai) 就稳定回 103 再回 200，
    显示成 103 会让人误以为异常。1xx 已证明端点有回包，统一按 200 记。"""
    return 200 if code and 100 <= code < 200 else code


REGION_TEXT = {'ok': '可用', 'region': '✗ 被拒（400 User location is not supported）', '': '? 没回包'}


def http_code_body(opener, url, timeout=8):
    """同 http_code，但把回包前 4KB 一起返回（响应体用来区分「地区不支持」和「key 无效」）。"""
    t0 = time.time()
    body, code = b'', 0
    try:
        req = urllib.request.Request(url, headers=PROBE_HDR)
        with opener.open(req, timeout=timeout) as r:
            body = r.read(4096)
            code = r.status
            if (r.headers.get('Content-Encoding') or '').lower() == 'gzip':
                body = _gunzip_prefix(body)
    except urllib.error.HTTPError as e:
        body = e.read(4096)
        code = e.code
    except Exception:
        pass
    return code, int((time.time() - t0) * 1000), body.decode('utf-8', 'replace')


def _gunzip_prefix(raw):
    """截断的 gzip 流解不开就原样返回：只要状态码对了，正文取不到不影响判定。"""
    try:
        return gzip.decompress(raw)
    except Exception:
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            return d.decompress(raw)
        except Exception:
            return raw


# 出口 IP 归属：多数据源依次回退。全部经代理口访问（域名在 rules/ai-domains.txt 里走 AI 组），
# 查到的才是代理出口；不在规则表里的第三方域名会走直连，显示成国内宽带就错了。
# ip-api 免费版只有 http，但字段最全（含 proxy/hosting/mobile/reverse）；其余各家是 HTTPS 兜底。
GEO_SOURCES = [
    ('ip-api', 'http://ip-api.com/json/?fields=status,message,continent,continentCode,country,countryCode,region,regionCode,regionName,city,district,zip,lat,lon,timezone,offset,currency,isp,org,as,asname,reverse,mobile,proxy,hosting,query'),
    ('ipwho.is', 'https://ipwho.is/'),
    ('ip.sb', 'https://api.ip.sb/geoip'),
    ('freeipapi', 'https://free.freeipapi.com/api/v1/json'),
    ('ipapi.is', 'https://api.ipapi.is/'),
    ('ipinfo.io', 'https://ipinfo.io/json'),
]
# 统一后的字段（前端只认这一套；缺的写空串，不写 None）
GEO_FIELDS = ('query', 'ipVersion', 'continent', 'continentCode', 'country', 'countryCode',
              'regionName', 'regionCode', 'city', 'district', 'postal', 'latitude', 'longitude',
              'timezone', 'timezoneAbbr', 'utcOffset', 'isp', 'org', 'as', 'asFull', 'asn', 'asname',
              'domain', 'reverse', 'proxy', 'hosting', 'mobile', 'colo', 'cf_loc', 'source', 'sourceMs')
GEO_REFRESH_LOCK = threading.Lock()
# 国别两位码 → 中文名，仅用于面板文案（「美国 US」比光一个 US 好认）。
# 只收常用国家，其余码原样显示，不编造。
GEO_CN = {
    'US': '美国', 'CN': '中国', 'HK': '中国香港', 'TW': '中国台湾', 'MO': '中国澳门',
    'SG': '新加坡', 'JP': '日本', 'KR': '韩国', 'IN': '印度', 'ID': '印度尼西亚',
    'MY': '马来西亚', 'TH': '泰国', 'VN': '越南', 'PH': '菲律宾', 'AU': '澳大利亚',
    'NZ': '新西兰', 'GB': '英国', 'IE': '爱尔兰', 'DE': '德国', 'FR': '法国',
    'NL': '荷兰', 'BE': '比利时', 'CH': '瑞士', 'AT': '奥地利', 'SE': '瑞典',
    'NO': '挪威', 'DK': '丹麦', 'FI': '芬兰', 'PL': '波兰', 'CZ': '捷克',
    'RU': '俄罗斯', 'UA': '乌克兰', 'TR': '土耳其', 'IL': '以色列', 'AE': '阿联酋',
    'SA': '沙特阿拉伯', 'CA': '加拿大', 'MX': '墨西哥', 'BR': '巴西', 'AR': '阿根廷',
    'CL': '智利', 'CO': '哥伦比亚', 'ZA': '南非', 'NG': '尼日利亚', 'EG': '埃及',
    'MG': '马达加斯加', 'SY': '叙利亚', 'IR': '伊朗', 'PK': '巴基斯坦', 'BD': '孟加拉国',
}


def _geo_str(v):
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, (list, tuple)):
        return ' '.join(_geo_str(x) for x in v if x not in (None, ''))
    return '' if v is None else str(v).strip()


def _geo_offset(sec):
    """秒偏移 → UTC+08:00 这种写法；解析失败返回空串。"""
    try:
        n = int(float(sec))
    except Exception:
        return ''
    sign = '+' if n >= 0 else '-'
    n = abs(n)
    return 'UTC%s%02d:%02d' % (sign, n // 3600, (n % 3600) // 60)


def _geo_ipapi(j):
    if not isinstance(j, dict) or j.get('status') != 'success' or not j.get('query'):
        return {}
    as_full = _geo_str(j.get('as'))
    m = re.match(r'AS(\d+)', as_full)
    return {
        'query': j.get('query'), 'continent': j.get('continent'), 'continentCode': j.get('continentCode'),
        'country': j.get('country'), 'countryCode': j.get('countryCode'),
        'regionName': j.get('regionName'), 'regionCode': j.get('region'),
        'city': j.get('city'), 'district': j.get('district'), 'postal': j.get('zip'),
        'latitude': j.get('lat'), 'longitude': j.get('lon'),
        'timezone': j.get('timezone'), 'utcOffset': _geo_offset(j.get('offset')),
        'isp': j.get('isp'), 'org': j.get('org'), 'as': as_full, 'asFull': as_full,
        'asn': m.group(1) if m else '', 'asname': j.get('asname'), 'reverse': j.get('reverse'),
        'proxy': j.get('proxy'), 'hosting': j.get('hosting'), 'mobile': j.get('mobile'),
    }


def _geo_ipwhois(j):
    if not isinstance(j, dict) or j.get('success') is False or not j.get('ip'):
        return {}
    conn = j.get('connection') or {}
    tz = j.get('timezone') or {}
    asn = _geo_str(conn.get('asn'))
    org = _geo_str(conn.get('org'))
    return {
        'query': j.get('ip'), 'ipVersion': j.get('type'), 'continent': j.get('continent'),
        'continentCode': j.get('continent_code'), 'country': j.get('country'), 'countryCode': j.get('country_code'),
        'regionName': j.get('region'), 'regionCode': j.get('region_code'), 'city': j.get('city'),
        'postal': j.get('postal'), 'latitude': j.get('latitude'), 'longitude': j.get('longitude'),
        'timezone': tz.get('id'), 'timezoneAbbr': tz.get('abbr'),
        'utcOffset': ('UTC' + _geo_str(tz.get('utc'))) if tz.get('utc') else '',
        'isp': conn.get('isp'), 'org': org, 'asn': asn,
        'asFull': ('AS' + asn + ' ' + org).strip() if asn else org, 'domain': conn.get('domain'),
    }


def _geo_ipsb(j):
    if not isinstance(j, dict) or not j.get('ip'):
        return {}
    asn = _geo_str(j.get('asn'))
    asorg = _geo_str(j.get('asn_organization'))
    org = _geo_str(j.get('organization'))
    return {
        'query': j.get('ip'), 'continentCode': j.get('continent_code'), 'country': j.get('country'),
        'countryCode': j.get('country_code'), 'regionName': j.get('region'), 'regionCode': j.get('region_code'),
        'city': j.get('city'), 'latitude': j.get('latitude'), 'longitude': j.get('longitude'),
        'timezone': j.get('timezone'), 'utcOffset': _geo_offset(j.get('offset')),
        'isp': j.get('isp'), 'org': org or asorg, 'asn': asn,
        'asFull': ('AS' + asn + ' ' + (asorg or org)).strip() if asn else (asorg or org), 'asname': asorg,
    }


def _geo_freeipapi(j):
    if not isinstance(j, dict) or not j.get('ipAddress'):
        return {}
    asn = _geo_str(j.get('asn'))
    asorg = _geo_str(j.get('asnOrganization'))
    tzs = j.get('timeZones')
    tzs = tzs[0] if isinstance(tzs, list) and tzs else _geo_str(j.get('timeZone'))
    return {
        'query': j.get('ipAddress'), 'ipVersion': ('IPv' + _geo_str(j.get('ipVersion'))) if j.get('ipVersion') else '',
        'continent': j.get('continent'), 'continentCode': j.get('continentCode'),
        'country': j.get('countryName'), 'countryCode': j.get('countryCode'),
        'regionName': j.get('regionName'), 'regionCode': j.get('regionCode'), 'city': j.get('cityName'),
        'postal': j.get('zipCode'), 'latitude': j.get('latitude'), 'longitude': j.get('longitude'),
        'timezone': tzs, 'isp': asorg, 'org': asorg, 'asn': asn,
        'asFull': ('AS' + asn + ' ' + asorg).strip() if asn else asorg, 'asname': asorg,
        'proxy': j.get('isProxy'),
    }


def _geo_ipinfo(j):
    # ipinfo.io/json：无 status 字段，有 ip 即算成功；country 字段是两位 ISO 代码（如 TW），无 proxy/hosting/mobile 标记
    if not isinstance(j, dict) or not j.get('ip'):
        return {}
    loc = _geo_str(j.get('loc'))
    lat = lon = ''
    if loc and ',' in loc:
        lat, lon = loc.split(',', 1)
    as_full = _geo_str(j.get('org'))
    m = re.match(r'AS(\d+)', as_full)
    cc = _geo_str(j.get('country')).upper()
    return {
        'query': j.get('ip'), 'continent': j.get('continent'), 'continentCode': j.get('continent_code'),
        'country': '', 'countryCode': cc,
        'regionName': j.get('region'), 'regionCode': j.get('region_code'), 'city': j.get('city'),
        'postal': j.get('postal'), 'latitude': lat, 'longitude': lon,
        'timezone': j.get('timezone'), 'utcOffset': _geo_offset(j.get('utc_offset')),
        'isp': j.get('org'), 'org': j.get('org'), 'as': as_full, 'asFull': as_full,
        'asn': m.group(1) if m else '',
    }


def _geo_ipapiis(j):
    # api.ipapi.is：字段为 ip/city/region/country/lat/lon/timezone/company/asn；无 proxy 标记
    if not isinstance(j, dict) or not j.get('ip'):
        return {}
    as_full = _geo_str(j.get('asn'))
    m = re.match(r'AS(\d+)', as_full)
    return {
        'query': j.get('ip'), 'country': j.get('country'),
        'regionName': j.get('region'), 'regionCode': j.get('region_code'),
        'city': j.get('city'), 'latitude': j.get('lat'), 'longitude': j.get('lon'),
        'timezone': j.get('timezone'), 'isp': j.get('company'), 'org': j.get('company'),
        'as': as_full, 'asFull': as_full, 'asn': m.group(1) if m else '',
    }


GEO_PARSERS = {'ip-api': _geo_ipapi, 'ipwho.is': _geo_ipwhois, 'ip.sb': _geo_ipsb,
               'freeipapi': _geo_freeipapi, 'ipinfo.io': _geo_ipinfo, 'ipapi.is': _geo_ipapiis}


def _geo_norm(info, source, ms):
    """补齐统一字段：countryCode 大写、缺的字段写空串、标注数据源与耗时。"""
    info = {k: _geo_str(v) for k, v in info.items() if k in GEO_FIELDS}
    cc = (info.get('countryCode') or '').upper()
    if cc:
        info['countryCode'] = cc
    q = info.get('query') or ''
    if not info.get('ipVersion') and q:
        info['ipVersion'] = 'IPv6' if ':' in q else 'IPv4'
    if not info.get('as') and info.get('asFull'):
        info['as'] = info['asFull']
    if not info.get('asFull') and info.get('as'):
        info['asFull'] = info['as']
    info['source'] = source
    info['sourceMs'] = str(int(ms))
    return info


def merge_geo_info(old, new):
    """Merge one probe into stored IP details without blanking known fields.

    Same-IP results from a lower-priority provider only fill missing fields;
    otherwise city/timezone would flap between providers on every refresh.
    A higher-priority complete result may replace the previous provider.
    """
    old = old if isinstance(old, dict) else {}
    new = new if isinstance(new, dict) else {}
    old_q = _geo_str(old.get('query'))
    new_q = _geo_str(new.get('query'))
    same_ip = bool(new_q) and old_q == new_q
    priority = ('ip-api', 'ipwho.is', 'ip.sb', 'freeipapi', 'ipapi.is', 'ipinfo.io')
    ranks = {name: i for i, name in enumerate(priority)}
    old_rank = ranks.get(_geo_str(old.get('source')), 99)
    new_rank = ranks.get(_geo_str(new.get('source')), 99)
    new_preferred = not old or (new_rank <= old_rank and not geo_info_incomplete(new))
    old_first = same_ip and not new_preferred
    merged = {}
    for k in GEO_FIELDS:
        ov = _geo_str(old.get(k))
        nv = _geo_str(new.get(k))
        if k == 'colo':
            value = nv or (ov if same_ip else '')
        elif old_first:
            value = ov or nv
        else:
            value = nv or (ov if same_ip else '')
        if value:
            merged[k] = value
    return merged


def geo_info_incomplete(info):
    """Whether the response has no usable country/network details at all."""
    info = info if isinstance(info, dict) else {}
    has_country = bool(info.get('countryCode') or info.get('country'))
    has_detail = bool(info.get('city') or info.get('regionName') or info.get('isp') or info.get('org'))
    return not (_geo_str(info.get('query')) and has_country and has_detail)


def geo_probe(opener, timeout=8):
    """读一次出口 IP 的归属信息：按 GEO_SOURCES 顺序回退，第一个成功的为准。
    仅用于控制台展示（不参与节点判定）。返回 (文字摘要, 结构化信息)；全部失败返回 ('', {})。
    多源串行时用总时限兜底：单源 timeout 之外再封顶整体耗时，避免逐源挂起把总耗时成倍拉长。"""
    deadline = time.time() + max(timeout, 1) * 2
    for name, url in GEO_SOURCES:
        if time.time() >= deadline:
            break
        try:
            code, ms, body = http_code_body(opener, url, timeout)
        except Exception:
            continue
        if code != 200 or not body:
            continue
        try:
            info = _geo_norm(GEO_PARSERS[name](json.loads(body)), name, ms)
        except Exception:
            info = {}
        if not info.get('query'):
            continue
        cc = info.get('countryCode', '')
        # 标明归属组：这里是「外网通用组」出口（ip-api.com 在 rules/ai-domains.txt 里是 @PROXY），
        # 跟 AI 组出口不是同一个 IP；只写「出口 SG」会让主人以为 AI 组也在新加坡。
        return (exit_geo_text(info, '外网组') or '外网组出口 %s（按 IP 粗判）' % (cc or info['query'])), info
    return '', {}


def exit_geo_probe(opener, timeout=8):
    """兼容旧调用：只要文字摘要。"""
    return geo_probe(opener, timeout)[0]


# ---------------------------------------------------------------- 出口 IP 回显（AI 组真实出口）
# 2026-12-25 实测：chatgpt.com/cdn-cgi/trace 的 ip= 已改成返回 Cloudflare 任播地址
# （2a06:98c1:3101:: / 2606:4700:7:: / 104.18.32.0 / 2607:6bc0::），拿它去查归属会得到
# 「IP 归属 GB London / CA Montreal」这种与真实出口无关的国别，面板误报，且无法判断 IP 类型。
# 改成直接取回显出来的真实出口 IP，再按 IP 查归属：国别、机房/住宅、代理标记都对应真实出口。
ECHO_URLS = [
    'https://api.ipify.org',      # 纯文本，只回 IPv4
    'https://icanhazip.com',      # 纯文本，双栈
    'https://api64.ipify.org',    # 纯文本，双栈
    'http://myip.ipip.net',       # 纯文本带 ISP，IPv4
]
# 这三个域名在 rules/ai-domains.txt 里不带前缀 → 走 AI 组；ipify.org 的 AAAA 曾解析到内网地址，
# 所以只取 IPv4 文本回显，避免经代理口连到不可达的 IPv6 上。
IPV4_PAT = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b')
# 内网 / 回环 / CGNAT 段不算出口：命中就当这次没拿到，别把 192.168.x 写进面板
_PRIVATE_NETS = [
    (0x0A000000, 0xFF000000), (0xAC100000, 0xFFF00000), (0xC0A80000, 0xFFFF0000),
    (0x7F000000, 0xFF000000), (0x64400000, 0xFFC00000),
]


def _ip4_is_private(ip):
    try:
        a, b, c, d = (int(x) for x in ip.split('.'))
    except Exception:
        return True
    n = (a << 24) | (b << 16) | (c << 8) | d
    return any((n & mask) == net for net, mask in _PRIVATE_NETS)


def echo_exit_ip(opener, timeout=8):
    """经代理口取当前真实出口 IP（IPv4）；取不到返回空串。
    并发打各家回显站：pick_best 每个候选节点都要探一次，串行逐个试会把验节点时间翻倍。
    第一个有效结果为准（都是同一出口，谁先回都一样）。"""
    def one(url):
        try:
            code, _ms, body = http_code_body(opener, url, timeout)
        except Exception:
            return ''
        if code != 200 or not body:
            return ''
        m = IPV4_PAT.search(body)
        if not m:
            return ''
        ip = m.group(0)
        return '' if _ip4_is_private(ip) else ip
    # 2026-12-25 改：拿到第一个有效结果就返回，剩下的慢站直接取消，不等它们。
    # 原来用 with 块，退出时会 wait 全部线程——实测 api64.ipify.org 经代理 TLS 失败要拖 3 秒，
    # 而优选阶段每个候选节点都要探一次，白等的那几秒会累加到整轮优选上。
    ex = ThreadPoolExecutor(max_workers=len(ECHO_URLS))
    try:
        futs = [ex.submit(one, u) for u in ECHO_URLS]
        for f in as_completed(futs):
            try:
                ip = f.result()
            except Exception:
                ip = ''
            if ip:
                return ip
        return ''
    except Exception:
        return ''
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


_IP_GEO_CACHE = {}          # ip -> (时间戳, info)；同一出口 IP 10 分钟内不重复查归属
IP_GEO_CACHE_TTL = 600


def ip_geo_info(ip, timeout=8):
    """按指定 IP 查归属（走直连：这些站经 AI 组访问会超时，实测见 ai_exit_probe 说明）。
    2026-12-25：加 IP 级缓存。优选时多个候选节点常共用同一个出口 IP（同一机房/同一上游），
    每次重查归属要 0.5–3 秒，缓存后第 2 个起直接命中。"""
    if not ip:
        return {}
    hit = _IP_GEO_CACHE.get(ip)
    if hit and time.time() - hit[0] < IP_GEO_CACHE_TTL:
        return dict(hit[1])
    lookup = opener_direct()
    # 2026-12-25：多源并发取首个有效结果。原来串行回退，ip-api 一慢（实测 9.7s）就整段拖长；
    # 并发后谁先回用谁，冷缓存查询从 ~10s 降到 ~1-2s。
    def one(src):
        name, tpl = src
        try:
            code, ms, text = http_code_body(lookup, tpl % ip, timeout=timeout)
            if code != 200:
                return None
            g = _geo_norm(GEO_PARSERS[name](json.loads(text)), name, ms)
            if g.get('query') == ip and (g.get('countryCode') or g.get('isp') or g.get('org')):
                return g
        except Exception:
            return None
        return None
    ex = ThreadPoolExecutor(max_workers=len(AI_GEO_IP_SOURCES))
    try:
        futs = [ex.submit(one, s) for s in AI_GEO_IP_SOURCES]
        for f in as_completed(futs, timeout=max(timeout, 1) * 2):
            try:
                g = f.result()
            except Exception:
                g = None
            if g:
                _IP_GEO_CACHE[ip] = (time.time(), dict(g))
                return g
    except Exception:
        pass
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    return {}


def geo_region_text(cc, detail=''):
    """国别两位码 → 中文常用写法，用于面板文案；未知码原样返回。"""
    c = str(cc or '').upper()
    if not c:
        return ''
    cn = GEO_CN.get(c)
    return ('%s %s' % (cn, c)) if cn else c


def exit_geo_text(gi, group_label, code=''):
    """出口摘要：归属库国别为准（现在拿的是真实出口 IP，不再有任播误判），
    Cloudflare loc 不一致时括注出来。2026-12-25 前用 loc 优先，是因为旧 IP 来源是
    Cloudflare 任播地址、归属库不可信；换成回显真实 IP 后归属库才可信。"""
    gi = gi if isinstance(gi, dict) else {}
    cc, loc = exit_codes(gi)
    ip = gi.get('query') or ''
    if not cc and not loc and not ip:
        return ''
    parts = [geo_region_text(cc or loc) or ip]
    if cc and loc and cc != loc:
        parts.append('Cloudflare 判定 %s' % loc)
    elif not cc and loc:
        parts.append('Cloudflare 判定')
    detail = gi.get('city') or gi.get('isp') or gi.get('org') or ''
    if detail:
        # Cloudflare 网段：城市是 CF 边缘位置，不是落地机房位置，必须标出来
        if exit_cf_edge(gi) and gi.get('city'):
            detail += '（Cloudflare 边缘）'
        parts.append(detail)
    # 2026-12-25：带上 ASN。实测同一个「美国」出口，AS13335 是 Cloudflare WARP 落地，
    # AS31898 是 Oracle 机房，AS201106 是 Spartan Host；只看城市和「机房出口」三者无法区分。
    asn = str(gi.get('as') or gi.get('asname') or '').strip()
    if asn and asn not in detail:
        parts.append(asn[:32])
    kind = exit_residential(gi)
    if kind is not None:
        parts.append('住宅出口' if kind else '机房出口')
    txt = '%s出口 %s' % (group_label, ' · '.join(parts))
    if ip:
        txt += '（%s）' % ip
    if code:
        cc2, loc2 = exit_codes(gi)
        if any(e and e != code for e in (cc2, loc2)):
            txt += ' ← 与地区锁 %s 不符' % code
    return txt


AI_TRACE_URL = 'https://chatgpt.com/cdn-cgi/trace'
# 按指定 IP 查归属（AI 组出口的 IP 跟外网组不同，不能再用「查自己」的地址）
AI_GEO_IP_SOURCES = [
    ('ip-api', 'http://ip-api.com/json/%s?fields=status,message,continent,continentCode,country,countryCode,region,regionCode,regionName,city,district,zip,lat,lon,timezone,offset,currency,isp,org,as,asname,reverse,mobile,proxy,hosting,query'),
    ('ipwho.is', 'https://ipwho.is/%s'),
    ('ip.sb', 'https://api.ip.sb/geoip/%s'),
    ('ipapi.is', 'https://api.ipapi.is/?q=%s'),
    ('ipinfo.io', 'https://ipinfo.io/%s/json'),
]


def ai_geo_label(info):
    """AI 组出口摘要。
    2026-12-25 改口径：以前「国别以 Cloudflare loc 为准」，是因为 IP 来源是 trace 里的
    `ip=`，而它已改成返回 Cloudflare 任播地址（实测 2a06:98c1:3101:: 等），归属库查的是
    任播、不是节点真实出口，只能拿 loc 兜。现在改成用回显站取真实出口 IP 再查归属，
    归属库重新可信：国别以归属库为准，loc 不一致时括注，两个视角都留痕。"""
    return exit_geo_text(info, 'AI 组')


def ai_exit_probe(opener, timeout=8):
    """AI 组出口探测：取 AI 组真实出口 IP 并查归属。返回 (摘要, info)；
    失败返回 ('', {})，不覆盖上次结果。

    两步走：
    1) 经 AI 组打 chatgpt.com/cdn-cgi/trace，只取 loc/colo（AI 站点实际看到的国别与机房）。
       注意 trace 的 `ip=` 已是 Cloudflare 任播地址，不能拿去查归属（2026-12-25 实测）。
    2) 经 AI 组打出口 IP 回显站（rules/ai-domains.txt 里走 AI 组），拿真实出口 IP，
       再按该 IP 查归属 —— 归属查询本身走直连（这些站经 AI 代理会超时，见 2026-12-23 实测）。"""
    # 2026-12-25 改：trace 与回显站并发。两者互不依赖（trace 只要 loc/colo，IP 来自回显站），
    # 原来串行做要等 trace 先返回，逐节点验证时每次多花一个 RTT 段。
    trace = {}
    box = {}

    def do_trace():
        try:
            stc, _ms0, body = http_code_body(opener, AI_TRACE_URL, timeout=timeout)
            if stc == 200 and body:
                m = re.search(r'^colo=([A-Za-z0-9]+)\s*$', body, re.M)
                if m:
                    box['colo'] = m.group(1).upper()
                # Cloudflare 判给本站点的国别（两位码），AI 网站看到的就是它
                m = re.search(r'^loc=([A-Za-z]{2})\s*$', body, re.M)
                if m:
                    box['cf_loc'] = m.group(1).upper()
        except Exception:
            pass

    def do_echo():
        try:
            box['ip'] = echo_exit_ip(opener, timeout)
        except Exception:
            pass

    ths = [threading.Thread(target=do_trace, daemon=True), threading.Thread(target=do_echo, daemon=True)]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout + 2)
    trace = {'colo': box.get('colo', ''), 'cf_loc': box.get('cf_loc', '')}
    trace = {k: v for k, v in trace.items() if v}
    ip = box.get('ip', '')
    if not ip:
        return '', {}
    info = ip_geo_info(ip, timeout) or {'query': ip}
    if trace.get('colo'):
        info['colo'] = trace['colo']
    if trace.get('cf_loc'):
        info['cf_loc'] = trace['cf_loc']
    return ai_geo_label(info), info


def remember_ai_geo(res, st=None):
    """把 AI 组出口写进 state；这次没探到就保留上次结果，不覆盖成空。"""
    try:
        gi = res.get('_ai_geo_info') or {}
        if not (isinstance(gi, dict) and gi.get('query')):
            return
        # 2026-12-22：手动切节点后的完整验证也走这里；同步当前 AI.now，
        # 否则 ai_geo_time 很新时状态接口不会触发后台刷新，界面会长期显示旧节点名。
        node = ''
        try:
            node = api('GET', '/proxies/%s' % q(GROUP), timeout=3).get('now', '')
        except Exception:
            node = ''
        with _STATE_LOCK:
            st = st if st is not None else state()
            st['ai_geo_info'] = merge_geo_info(st.get('ai_geo_info'), gi)
            st['ai_geo_time'] = int(time.time())
            info = st['ai_geo_info']
            st['ai_exit_geo'] = ai_geo_label(info) or res.get('_ai_geo', '')
            if node:
                st['ai_geo_node'] = node
    except Exception as e:
        log_error('remember_ai_geo', e, '写入 AI 出口归属失败')


_AI_GEO_THROTTLE = {'t': 0.0}


def refresh_ai_geo_bg(min_interval=20):
    """后台刷新 AI 组出口（过期 / 切节点时调用），不阻塞接口。"""
    now_t = time.time()
    if now_t - _AI_GEO_THROTTLE.get('t', 0.0) < min_interval:
        return False
    _AI_GEO_THROTTLE['t'] = now_t

    def run():
        try:
            summary, info = ai_exit_probe(opener_proxy(), timeout=6)
            if not info:
                return
            node = ''
            try:
                node = api('GET', '/proxies/%s' % q(GROUP), timeout=3).get('now', '')
            except Exception:
                node = ''
            with _STATE_LOCK:
                st = state()
                remember_ai_geo({'_ai_geo': summary, '_ai_geo_info': info}, st)
                if node:
                    st['ai_geo_node'] = node
                save_state()
            status_invalidate()
        except Exception as e:
            log_error('refresh_ai_geo_bg', e, '后台刷新 AI 出口失败')
    threading.Thread(target=run, daemon=True).start()
    return True

def remember_geo(res, st=None):
    """把一次验证顺带拿到的出口归属写进 state；这次没探到就保留上次结果，不覆盖成空。"""
    try:
        with _STATE_LOCK:
            st = st if st is not None else state()
            gi = res.get('_geo_info') or {}
            if isinstance(gi, dict) and gi.get('query'):
                st['geo_info'] = merge_geo_info(st.get('geo_info'), gi)
                st['geo_time'] = int(time.time())
            if st.get('geo_info'):
                # 标注归属组：这条查的是「外网通用组」出口（ip-api.com 在 rules/ai-domains.txt 里是 @PROXY），
                # 与 AI 组出口是两个不同 IP。以前只写「出口 SG」，主人看面板以为 AI 也在新加坡。
                st['exit_geo'] = exit_geo_text(st['geo_info'], '外网组') or res.get('_geo')
            elif res.get('_geo'):
                st['exit_geo'] = res.get('_geo')
    except Exception as e:
        log_error('remember_geo', e, '写入出口归属失败')


CLAUDE_URL = 'https://claude.ai/'
# 带浏览器指纹头的请求：claude.ai 前的 Cloudflare 对裸 UA 也会拦，头不全就分不清「节点地区被拒」和「脚本被拦」
# 2026-12-23 实测：sec-ch-ua 缺 "Google Chrome";v="131" 一项就必被判 403「Just a moment」，
# 补全成真 Chrome 131 的完整客户端提示后，同一节点从 403 变 302 -> /login（可用）。
# 直接复用 PROBE_HDR，避免两套头各自漂移；Accept-Language 用 en-US 更贴近 Anthropic 支持区用户的浏览器。
CLAUDE_HDRS = dict(PROBE_HDR)
CLAUDE_TEXT = {'ok': '可用', 'region': '✗ 出口地区不在 Anthropic 支持范围', 'challenge': '✗ 被 Cloudflare 拦截', '': '? 没回包'}


def _curl_claude_code(timeout=15):
    """用系统 curl（Windows Schannel TLS）复核 claude.ai，返回 (状态码, 秒)。
    Cloudflare 拦的是 TLS 握手指纹：同一节点 Python/OpenSSL 拿 403 质询页，curl/Schannel 却直接 302 到 /login。
    2026-12-23 实测（节点 美国|非代理·原生|17）：urllib 403「Just a moment」，curl 302 -> /login。
    所以 Python 侧判到 challenge 时必须用 curl 复核一次，否则会把可用节点误标成被拦。
    连 curl 都不在就当没复核（返回 0），调用方维持原判。"""
    exe = shutil.which('curl') or shutil.which('curl.exe')
    if not exe:
        return 0, 0.0
    cmd = [exe, '-s', '--noproxy', '', '-x', 'http://127.0.0.1:%d' % cfg().get('port', 7898),
           '--max-time', str(timeout), '-o', 'NUL', '-w', '%{http_code}|%{time_total}']
    for k, v in CLAUDE_HDRS.items():
        cmd += ['-H', '%s: %s' % (k, v)]
    cmd.append(CLAUDE_URL)
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout + 5)
        out = (p.stdout or b'').decode('utf-8', 'replace').strip()
        code_s, _, sec_s = out.partition('|')
        return int(code_s or 0), float(sec_s or 0)
    except Exception:
        return 0, 0.0


def anthropic_probe(opener, timeout=10):
    """探测 claude.ai：返回 (状态, 说明, 状态码, 毫秒)。
    'ok' = 登录页可达；'region' = Anthropic 判出口为不支持地区（App unavailable in region）；
    'challenge' = 机房/风控 IP 被 Cloudflare 拦（真浏览器也多半过不去）；'' = 没回包。
    2026-12-16 实测：意大利 Milan 机房 IP 虽在支持清单里，仍判 region/challenge，必须当坏节点排除。"""
    t0 = time.time()
    code, body = 0, ''
    try:
        req = urllib.request.Request(CLAUDE_URL, headers=CLAUDE_HDRS)
        with opener.open(req, timeout=timeout) as r:
            code = r.status
            body = r.read(16384).decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        code = e.code
        try:
            body = e.read(16384).decode('utf-8', 'replace')
        except Exception:
            pass
    except Exception:
        return '', '', 0, int((time.time() - t0) * 1000)
    ms = int((time.time() - t0) * 1000)
    low = body.lower()
    if 'unavailable in region' in low or 'not available in your region' in low:
        return 'region', 'claude.ai %d 地区不可用' % code, code, ms
    if code in (403, 429, 503) and ('just a moment' in low or 'cf-chl' in low or 'challenge-platform' in low
                                    or 'enable javascript and cookies' in low or 'attention required' in low):
        # Python 的 OpenSSL 指纹会被 Cloudflare 拦，同一节点用 curl(Schannel) 往往直接放行 → 复核一次再下结论
        ccode, csec = _curl_claude_code(timeout=max(12, timeout))
        if ccode and ccode < 400:
            return 'ok', 'curl %d 复核通过（Python TLS 指纹被拦，非节点问题）' % ccode, ccode, int(csec * 1000)
        if ccode:
            return 'challenge', 'claude.ai %d Cloudflare 拦截（curl 复核 %d）' % (code, ccode), code, ms
        return 'challenge', 'claude.ai %d Cloudflare 拦截' % code, code, ms
    if code and code < 400:
        return 'ok', '', code, ms
    return '', 'claude.ai %d' % code, code, ms


def verify_public(results):
    """last_verify 只放 (状态码, 毫秒) 的条目，下划线开头的内部字段不进状态文件 / 控制台。"""
    return {k: list(v) for k, v in results.items() if not k.startswith('_')}


