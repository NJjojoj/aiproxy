# ---------------------------------------------------------------- AI 出口地区硬锁
# 2026-12-23 主人定：AI 组出口固定美国。实现分两层，缺一层都锁不住：
#   1) 内核层：AUTO / FALLBACK 组加 filter，url-test 只在名字命中该地区的节点里选；
#   2) 程序层：pick_best 只在该地区的存活节点里逐个验，且用真实出口国家码复核。
# 只做第 1 层不够——免费节点名写 US、出口可能是 FR/DE，必须按 chatgpt.com trace 的出口 IP 判。

def ai_lock_code():
    """当前 AI 出口地区锁（ISO 两位码，大写）；空串表示不锁。"""
    try:
        v = str(cfg().get('ai_region_lock') or '').strip().upper()
    except Exception:
        return ''
    return v if v and ai_lock_pat(v) else ''


def ai_lock_pat(code):
    for c, label, pat in AI_POOLS:
        if c == code:
            return pat
    return ''


def ai_lock_label(code):
    for c, label, pat in AI_POOLS:
        if c == code:
            return label
    return code


def exit_country(gi):
    """一次出口探测结果里节点真实出口的国别：以归属库为准（现在 IP 来源是回显站取到的
    真实出口 IP，归属库定位可信），缺归属库才退回 Cloudflare loc。
    2026-12-24 时是 loc 优先，因为那时 IP 来自 trace 的任播地址；2026-12-25 换源后口径反过来。"""
    gi = gi if isinstance(gi, dict) else {}
    return str(gi.get('countryCode') or gi.get('cf_loc') or '').upper()


def exit_codes(gi):
    """返回 (归属库国别, Cloudflare loc)，都大写；没有的为空串。仅供展示/比对。"""
    gi = gi if isinstance(gi, dict) else {}
    return (str(gi.get('countryCode') or '').upper(), str(gi.get('cf_loc') or '').upper())


def lock_mismatch(gi, code):
    """出口与锁定地区不符：归属库国别与 Cloudflare loc 任一已知且不等于锁定地区 → 不符。
    两个源现在都对着真实出口（归属库查的是回显站取到的真实出口 IP，loc 是 Cloudflare
    按实际接入判的），任一不符都当不符 —— 主人要的是「AI 网站看到的也在该国」，
    宁可少一个候选，也不能放过「IP 注册 US、实际路由到欧洲」的节点。
    两个源都缺时才不否决（探不到不等于不符，交给端点验证兜）。"""
    if not code:
        return False
    cc, loc = exit_codes(gi)
    return any(e and e != code for e in (cc, loc))


def name_in_region(name, code):
    """节点名是否命中该地区（与地区池 AI-<CODE> 组用同一套正则，保证界面分组与实际筛选一致）。"""
    pat = ai_lock_pat(code)
    if not pat or not name:
        return False
    try:
        return bool(re.search(pat, str(name), re.I))
    except re.error:
        return False


# ---------------------------------------------------------------- 出口 IP 类型（机房 / 住宅）
# 2026-12-25 主人实测：Capy 免费档不只看国别，还看数据中心 IP——出口 loc=US 但
# 209.141.54.235（FranTech 机房，ip-api 标 proxy=true hosting=true）仍报 Region unsupported。
# 所以选节点时在「国别对」之上再叠一层「IP 类型」，住宅出口优先。
RESIDENTIAL_NAME_PAT = re.compile(r'住宅|Residential', re.I)


def node_is_residential(name):
    """自建住宅出口节点：名字带「住宅 / Residential」（run/custom_nodes.json 里人工标注，可信度高于地区码）。"""
    if not name:
        return False
    try:
        return bool(RESIDENTIAL_NAME_PAT.search(str(name)))
    except re.error:
        return False


def exit_cf_edge(gi):
    """出口是否落在 Cloudflare 自家网段（AS13335）。2026-12-25 实测：
    #64 的回显 IP 是 172.67.72.0 / 104.26.0.0，归属库报 Newark / San Francisco —— 那是 CF 边缘
    节点的位置，不是这台节点的机房位置；这类节点是 WARP 落地，城市不可当落地城市用。"""
    gi = gi if isinstance(gi, dict) else {}
    s = ' '.join(str(gi.get(k) or '') for k in ('as', 'asFull', 'asname', 'isp', 'org')).lower()
    return 'as13335' in s or 'cloudflare' in s


def exit_residential(gi):
    """出口 IP 是否住宅：ip-api 的 proxy 与 hosting 都为 false 才算住宅；
    这两字段没取到时（走了别的归属源）返回 None = 未知，既不当住宅优先也不否决。"""
    gi = gi if isinstance(gi, dict) else {}
    # 注意：探测结果经 _geo_norm → _geo_str 统一转成了字符串，这里拿到的是 'true'/'false' 而不是布尔，
    # 直接写 `is True` 会永远判不中（2026-12-25 实测踩过）。统一按字符串小写比对。
    def _flag(v):
        if v is True or v is False:
            return v
        s = str(v).strip().lower() if v is not None else ''
        return True if s == 'true' else (False if s == 'false' else None)
    p, h = _flag(gi.get('proxy')), _flag(gi.get('hosting'))
    if p is True or h is True:
        return False            # 任一项标了代理/机房即视为数据中心出口
    if p is False and h is False:
        return True
    return None                 # 字段缺失（别的归属源）→ 未知


