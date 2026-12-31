# ---------------------------------------------------------------- 规则与配置

DEFAULT_RULES = """@@RULES_AI_DOMAINS@@"""  # 由 tools/build.py 从 rules/ai-domains.txt 注入


DEFAULT_GOOGLE_RULES = """@@RULES_GOOGLE_DOMAINS@@"""  # 由 tools/build.py 从 rules/google-domains.txt 注入


def write_default_rules():
    """仅在规则文件不存在时写默认表；已存在的用户文件绝不覆盖（覆盖前先留 .bak）。

    返回 True 表示写了文件，False 表示文件已存在、未动。
    """
    os.makedirs(os.path.dirname(RULES_PATH), exist_ok=True)
    wrote = False
    if os.path.exists(RULES_PATH):
        # 用户已有自定义规则：只备份一份 .bak 供回滚，不覆盖
        try:
            shutil.copy2(RULES_PATH, RULES_PATH + '.bak')
        except OSError:
            pass
    else:
        with open(RULES_PATH, 'w', encoding='utf-8', newline='\n') as f:
            f.write(DEFAULT_RULES)
        wrote = True
    if not os.path.exists(RULES_GOOGLE_PATH):
        with open(RULES_GOOGLE_PATH, 'w', encoding='utf-8', newline='\n') as f:
            f.write(DEFAULT_GOOGLE_RULES)
        wrote = True
    return wrote


_DOMAIN_RE = re.compile(r'^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$')


def validate_rules_text(text, with_warnings=False):
    """校验规则文件文本（保存前预检，G5 + P0-3）。

    - error（阻止保存）：语法错误、未知策略组、非法域名、**同一域名指向不同组（冲突）**；
    - warning（允许保存但提示）：重复同组、**父域写在子域前面会掩蔽子域**、通配/整域过宽（如 google.com 之外还写了大量子域）。

    返回 (ok, errors)；with_warnings=True 时返回 (ok, errors, warnings)。
    """
    known = {GROUP, GROUP_AUTO, GROUP_FB, GROUP_G, GROUP_G_AUTO, GROUP_G_FB, GROUP_MUSE, 'DIRECT', 'REJECT'}
    errors = []
    warnings = []
    seen = {}   # domain -> (line, group)
    order = []  # (line, domain, group) 有效规则，按出现顺序
    for i, raw in enumerate((text or '').replace('\r\n', '\n').split('\n'), 1):
        ln = raw.strip()
        if not ln or ln.startswith('#'):
            continue
        if ln.startswith('@'):
            parts = ln[1:].split(' ', 1)
            if len(parts) != 2 or not parts[1].strip():
                errors.append('第 %d 行: @ 规则要写成「@组名 域名」' % i)
                continue
            g, d = parts[0].strip(), parts[1].strip()
            if g not in known and not g.startswith('AI-'):
                errors.append('第 %d 行: 未知策略组 %r' % (i, g))
                continue
            if g == GROUP_MUSE:
                g = GROUP   # build_rules 里 @MUSE 固定回落 AI 组，冲突判断按实际组算
        else:
            d, g = ln, GROUP
        if any(ch.isspace() for ch in d) or '/' in d or ':' in d:
            errors.append('第 %d 行: 域名非法（只写域名，不带协议/路径/空格）: %r' % (i, d))
            continue
        d = d.lower()
        if not _DOMAIN_RE.match(d):
            errors.append('第 %d 行: 域名格式不合法: %r' % (i, d))
            continue
        if d in seen:
            pl, pg = seen[d]
            if pg != g:
                errors.append('第 %d 行: 域名 %s 与第 %d 行冲突（%s vs %s）' % (i, d, pl, pg, g))
            else:
                warnings.append('第 %d 行: 域名 %s 与第 %d 行重复（同组 %s）' % (i, d, pl, g))
            continue
        seen[d] = (i, g)
        order.append((i, d, g))
    # 父域掩蔽子域：父域规则排在子域之前 → 子域永远不会被命中（DOMAIN-SUFFIX 先匹配先生效）。
    # 同组父子域掩蔽结果相同（都进同一个组），不算问题、不告警；只有不同组时才是真问题。
    for li, dom, g in order:
        for pi, pdom, pg in order:
            if pi >= li:
                break
            if dom != pdom and dom.endswith('.' + pdom) and pg != g:
                warnings.append('第 %d 行: 父域 %s（%s，第 %d 行）排在子域 %s（%s，第 %d 行）前面，会掩蔽子域'
                                % (pi, pdom, pg, pi, dom, g, li))
                break
    ok = len(errors) == 0
    if with_warnings:
        return ok, errors, warnings
    return ok, errors


REJECT_DOMAINS = [
    'ad.doubleclick.net', 'static.doubleclick.net', 'metrics.g.doubleclick.net', 'googleads.g.doubleclick.net',
    'pagead2.googlesyndication.com', 'pagead.l.google.com', 'adservice.google.com', 'www.googletagmanager.com',
    'adeventtracker.spotify.com', 'ads.yahoo.com', 'ad.atdmt.com', 'ad.doubleclick.com', 'ads.linkedin.com',
]


def available_pool_group_names():
    """当前订阅里真实有节点的地区池组名（如 AI-US）；build_core_config 与 build_rules 共用，
    保证 @AI-XX 规则不会引用不存在的组（mihomo 会因未知策略组校验失败）。"""
    try:
        names_low = [str(x) for x in sub_node_names()]
    except Exception:
        names_low = []
    out = set()
    for code, label, pat in AI_POOLS:
        try:
            hit = any(re.search(pat, nm, re.I) for nm in names_low)
        except re.error:
            hit = False
        if hit:
            out.add('AI-%s' % code)
    return out


def validate_ai_lock(conf=None):
    """AI 出口地区锁校验（P0，2026-12-31）：返回 (ok, errors)。
    - 内核只监听回环：allow-lan 必须 False、bind-address 必须 127.0.0.1；
    - 配了 ai_region_lock 时：AI 主组候选只能是「锁定地区池组 + AUTO + FALLBACK + 命中锁定地区的自建节点」，
      AUTO/FALLBACK 必须带 filter=锁定地区正则，且 AI 主组自身也带同样 filter。"""
    errors = []
    if conf is None:
        conf = build_core_config()
    if conf.get('allow-lan') is not False:
        errors.append('allow-lan 必须为 false（当前 %r）' % conf.get('allow-lan'))
    if str(conf.get('bind-address') or '') != '127.0.0.1':
        errors.append('bind-address 必须为 127.0.0.1（当前 %r）' % conf.get('bind-address'))
    lock = ai_lock_code()
    if not lock:
        return (not errors), errors
    pat = ai_lock_pat(lock)
    by_name = {g.get('name'): g for g in (conf.get('proxy-groups') or []) if isinstance(g, dict)}
    ai = by_name.get(GROUP) or {}
    allowed = {GROUP_AUTO, GROUP_FB, 'AI-%s' % lock}
    bad = [p for p in (ai.get('proxies') or []) if p not in allowed and not re.search(pat, str(p), re.I)]
    if bad:
        errors.append('AI 主组含非 %s 候选：%s' % (lock, '、'.join(map(str, bad[:8]))))
    if 'DIRECT' in (ai.get('proxies') or []):
        errors.append('AI 主组不应含 DIRECT')
    if str(ai.get('filter') or '') != pat:
        errors.append('AI 主组缺少 %s filter' % lock)
    for gname in (GROUP_AUTO, GROUP_FB):
        g = by_name.get(gname) or {}
        if str(g.get('filter') or '') != pat:
            errors.append('%s 组缺少 %s filter' % (gname, lock))
    return (not errors), errors


def build_rules():
    """规则顺序：私网直连 → REJECT（可选）→ 国内强制直连 → AI 文件规则（AI 组）
    → 内置外网通用表（PROXY 组）→ MATCH,<final>（默认 DIRECT，国内永不误走代理）。"""
    c = cfg()
    rs = c.get('rule_sets', {}) or {}
    rules = []
    # 1) 本机 / 内网 / 回环：永不进代理
    for kind, cidr in CN_DIRECT_CIDRS:
        rules.append('%s,%s,DIRECT,no-resolve' % (kind, cidr))
    # 2) 可选广告拦截
    if rs.get('reject', False):
        for d in REJECT_DOMAINS:
            rules.append('DOMAIN-SUFFIX,%s,REJECT' % d)
    # 3) 国内站点强制直连（.cn + 大厂主域），排在任何代理规则之前
    if rs.get('cn_direct', True):
        for d in CN_DIRECT_DOMAINS:
            rules.append('DOMAIN-SUFFIX,%s,DIRECT' % d)
    # 4) AI 分流域名
    if rs.get('ai', True):
        if not os.path.exists(RULES_PATH):
            write_default_rules()
        known = {GROUP, GROUP_AUTO, GROUP_FB, GROUP_G, GROUP_G_AUTO, GROUP_G_FB, GROUP_MUSE, 'DIRECT', 'REJECT'}
        # 2026-12-31（P1）：@AI-<地区> 引用的地区池组必须真实存在，否则 mihomo 校验会因未知策略组失败
        avail_pools = available_pool_group_names()

        def _read_rules(rp):
            if not os.path.exists(rp):
                return []
            with open(rp, 'r', encoding='utf-8') as f:
                return f.read().splitlines()

        _main = _read_rules(RULES_PATH)

        # 2027-01-01（P0-3）：同一区段内按域名后缀深度降序（子域先于父域），避免父域规则把子域掩蔽掉
        # （DOMAIN-SUFFIX 第一条命中生效）。稳定排序，深度相同的保持文件里的原顺序。
        def _rule_domain(line):
            s = line.strip()
            if s.startswith('@DIRECT '):
                return s[8:].strip()
            if s.startswith('@'):
                parts = s[1:].split(' ', 1)
                return parts[1].strip() if len(parts) == 2 else ''
            return s

        def _order(lines):
            body = [l for l in lines if l.strip() and not l.strip().startswith('#')]
            return sorted(body, key=lambda l: -_rule_domain(l).count('.'))

        # 顺序：主表 @DIRECT 例外（最先）→ Google 专表（@AI 必须先于 googleapis.com 等父域）
        #      → 主表其余 → 内置通用表
        _direct = _order([l for l in _main if l.strip().startswith('@DIRECT ')])
        _rest = _order([l for l in _main if not l.strip().startswith('@DIRECT ')])
        for ln in (_direct + _order(_read_rules(RULES_GOOGLE_PATH)) + _rest):
            ln = ln.strip()
            if not ln or ln.startswith('#'):
                continue
            if ln.startswith('@DIRECT '):
                rules.append('DOMAIN-SUFFIX,%s,DIRECT' % ln[8:].strip())
            elif ln.startswith('@'):
                # 自定义：@GROUP domain（组名必须是已知组或 AI-<地区> 池，否则回落 AI 组）
                parts = ln[1:].split(' ', 1)
                if len(parts) != 2:
                    continue
                g, d = parts[0].strip(), parts[1].strip()
                if g not in known and g not in avail_pools:
                    print('[rules] 未知策略组 %r（域名 %s）→ 回落 %s' % (g, d, GROUP))
                    g = GROUP
                # 2026-12-29 主人定：Muse 桌面端对出口 IP 变化敏感，不要来回切。HK 虽可用（muse.ai/api.muse.ai/
                # applink.muse.ai/hatch.metaaivm.com/auth.meta.com 实测与 US 一致），但免费 HK 节点几分钟就死，
                # 外网组一换节点出口 IP 就变、Muse 桌面端掉线；AI 组锁 US（pinned + 备用，存活 45 个）更稳。
                # 所以 @MUSE 固定回 AI 组（US），不再走 HK。
                if g == GROUP_MUSE:
                    g = GROUP
                rules.append('DOMAIN-SUFFIX,%s,%s' % (d, g))
            else:
                rules.append('DOMAIN-SUFFIX,%s,%s' % (ln, GROUP))
    # 4.5) Telegram 裸 IP（桌面端/手机端）：走外网组 PROXY（no-resolve：只匹配直接连 IP 的连接）
    if rs.get('telegram', True):
        for cidr in TELEGRAM_CIDRS:
            rules.append('IP-CIDR,%s,%s,no-resolve' % (cidr, GROUP_G))
        for cidr in TELEGRAM_CIDRS6:
            rules.append('IP-CIDR6,%s,%s,no-resolve' % (cidr, GROUP_G))
    # 5) 内置外网通用表
    if rs.get('global', True):
        for d in GLOBAL_DOMAINS:
            rules.append('DOMAIN-SUFFIX,%s,%s' % (d, GROUP_G))
    # 6) 有 geoip 数据时追加国内 IP 兜底（纯 IP 访问也能直连）
    if os.path.exists(os.path.join(RUN, 'geoip.metadb')) or os.path.exists(os.path.join(RUN, 'geoip.dat')):
        rules.append('GEOIP,CN,DIRECT')
    rules.append('MATCH,%s' % (c.get('final') or 'DIRECT'))
    return rules


def sub_node_names():
    """扫 run/subs/*.yaml 的 proxies: 段节点名 → 判断哪些地区池真的有节点（避免建空组）。
    只认 proxies 段：早期按行匹配 name: 会把 proxy-groups 里的组名当节点名，
    导致 AI_POOLS 正则命中组名、建出只含组名的空 url-test 组（2026-12-20 修复）。"""
    out = set()
    try:
        for fn in os.listdir(SUBS):
            if not fn.lower().endswith(('.yaml', '.yml')):
                continue
            try:
                with open(os.path.join(SUBS, fn), 'r', encoding='utf-8', errors='ignore') as f:
                    section = None
                    for ln in f:
                        s = ln.strip()
                        if not s or s.startswith('#'):
                            continue
                        if not ln[:1].isspace() and not s.startswith('-'):
                            section = s.split(':', 1)[0].strip().strip('\'"') if ':' in s else None
                            continue
                        if section != 'proxies':
                            continue
                        t = s.lstrip('- ').strip()
                        v = None
                        for key in ('name:', "'name':", '"name":'):
                            if t.startswith(key):
                                v = t[len(key):].strip().strip('\'"')
                                break
                        if v is None:
                            continue
                        if v:
                            out.add(v)
            except Exception as e:
                print('[subs] 解析失败 %s：%s' % (fn, e))
                continue
    except Exception:
        pass
    return sorted(out)


def build_core_config():
    c = cfg()
    os.makedirs(SUBS, exist_ok=True)
    providers, names = {}, []
    for s in c['subs']:
        if not s.get('enabled', True):
            continue
        if not re.match(r'^[^\s/\\:*?"<>|]{1,64}$', s['name']):
            print('[config] 订阅名非法（含空白或路径/Windows 非法字符）：%r，已跳过' % s['name'])
            continue
        p = os.path.join(SUBS, s['name'] + '.yaml')
        if not os.path.exists(p):
            continue
        dropped = _sanitize_sub_file(p, c)
        if dropped:
            print('[config] 订阅 %s 缓存中按类型/地区规则过滤 %d 条' % (s['name'], dropped))
        names.append(s['name'])
        prov = {
            'type': 'file',
            'path': 'subs/%s.yaml' % s['name'],
            'exclude-filter': r'(?i)到期|剩余|流量|过期|expire|traffic|官网|更新|订阅|防失联|急救|客服|群|频道|地址|获取|下次|有效期|剩余',
            'healthcheck': {'enable': True, 'lazy': True, 'url': c['test_url'], 'interval': 300},
        }
        # 有地区放行名单时，类型排除已在写订阅缓存时按节点名过滤（mihomo 的 exclude-type 无法按地区区分），
        # 这里不能再全局 exclude-type，否则 HK/TW 放行的 http/socks5 也会被内核挡掉。
        if not _exclude_type_allow_pat(c):
            prov['exclude-type'] = '|'.join(c['exclude_types'])
        providers[s['name']] = prov
    region = region_regex(c.get('exclude_regions')) if c.get('exclude_regions') else ''
    ai_extra = {'exclude-filter': region} if region else {}
    # AI 出口地区硬锁：给 AUTO / FALLBACK 加 filter，内核 url-test 只在该地区的节点里选。
    # 与地区池组用的是同一个正则（AI_POOLS），界面看到的 AI-<CODE> 分组就是锁定范围。
    lock = ai_lock_code()
    if lock:
        ai_extra['filter'] = ai_lock_pat(lock)
    customs = load_custom_nodes()
    custom_names = [n['name'] for n in customs]
    # 2026-12-31（P0，Muse/ChatGPT 复核）：AI 主组 select 候选收窄到「锁定地区」的路径。
    # 原来候选里带 PROXY-AUTO/PROXY-FALLBACK/PROXY/DIRECT 和所有 AI-<地区> 池，手动选或
    # 控制台切一下就绕过了美国锁；现在只留：锁定地区池组（如 AI-US）+ AUTO + FALLBACK +
    # 自建节点里名字命中锁定地区的。provider 节点仍通过 use+filter（ai_extra）暴露，固定节点照旧可用。
    pool_names = available_pool_group_names()
    pool_groups = []
    for code, label, pat in AI_POOLS:
        gname = 'AI-%s' % code
        if gname not in pool_names:
            continue
        pool_groups.append({
            'name': gname, 'type': 'url-test', 'use': names, 'filter': pat,
            'url': c['test_url'], 'interval': 300, 'tolerance': 80, 'lazy': True,
            # 2026-12-22 修复：地区池组不再套全局 exclude-filter。
            # 原来 exclude_regions=HK 时，AI-HK 组的 filter=HK 与 exclude-filter=HK 互相抵消，
            # 导致该组只剩 COMPATIBLE 的空组、永远选不了节点。exclude_regions 的语义是
            # 「AI 主组/AUTO/FALLBACK 自动优选时排除该地区」，不该连手动指定的地区池一起清空。
        })
    ai_candidates = list(custom_names) + [GROUP_AUTO, GROUP_FB]
    if lock:
        pat = ai_lock_pat(lock)
        bad_custom = [n for n in custom_names if not re.search(pat, n, re.I)]
        if bad_custom:
            print('[config] 自建节点未确认属 %s，已从 AI 组候选移除：%s' % (lock, '、'.join(bad_custom[:5])))
        ai_candidates = [n for n in custom_names if re.search(pat, n, re.I)] + [GROUP_AUTO, GROUP_FB]
        if ('AI-%s' % lock) in pool_names:
            ai_candidates.append('AI-%s' % lock)
    else:
        ai_candidates = list(custom_names) + [GROUP_AUTO, GROUP_FB] + [g['name'] for g in pool_groups]
    groups = [
        {'name': GROUP, 'type': 'select', 'proxies': ai_candidates, 'use': names, **ai_extra},
        {'name': GROUP_AUTO, 'type': 'url-test', 'proxies': custom_names, 'use': names, 'url': c['test_url'], 'interval': 300,
         'tolerance': 80, 'lazy': True, **ai_extra},
        {'name': GROUP_FB, 'type': 'fallback', 'proxies': custom_names, 'use': names, 'url': c['test_url'], 'interval': 300, 'lazy': True, **ai_extra},
        {'name': GROUP_G, 'type': 'select', 'proxies': custom_names + [GROUP_G_AUTO, GROUP_G_FB, GROUP_AUTO, 'DIRECT'], 'use': names},
        # 2026-12-23：外网组「选一个快节点就固定用」——url-test 间隔与容差都可配（config.json 的
        # g_interval / g_tolerance），默认 15 分钟 + 200ms 容差。间隔拉长、容差放大，节点就不会因为
        # 几十毫秒的抖动来回换；只有真不通（delay 超时）才会被换掉。想「一直自动测速选最快」就
        # 把 g_interval 调回 300、g_tolerance 调回 80。
        {'name': GROUP_G_AUTO, 'type': 'url-test', 'proxies': custom_names, 'use': names, 'url': c['test_url'],
         'interval': int(c.get('g_interval', 900)), 'tolerance': int(c.get('g_tolerance', 200)), 'lazy': True},
        {'name': GROUP_G_FB, 'type': 'fallback', 'proxies': custom_names, 'use': names, 'url': c['test_url'], 'interval': 300, 'lazy': True},
    ] + pool_groups
    # 并发验证通道：4 个独立 select 组 + 4 个仅监听 127.0.0.1 的 mixed 端口，
    # 优选时各通道自己选节点，不动 AI/PROXY 主组与固定节点。
    for i in range(VERIFY_LANES):
        groups.append({
            'name': '%s%d' % (VERIFY_GROUP_PREFIX, i + 1), 'type': 'select', 'hidden': True,
            'proxies': custom_names + ['DIRECT'], 'use': names,
        })
    listeners = [{'name': 'verify-%d' % (i + 1), 'type': 'mixed', 'port': p,
                  'listen': '127.0.0.1', 'proxy': '%s%d' % (VERIFY_GROUP_PREFIX, i + 1)}
                 for i, p in enumerate(verify_lane_ports()) if 0 < p < 65536]
    # Muse 专用 HK 组已取消（2026-12-27 晚，主人定）：订阅刷新后 HK 节点名全变、组成员悬空导致 Muse
    # 断连。2026-12-29 复测 HK 可用（muse.ai/api.muse.ai/applink.muse.ai/hatch.metaaivm.com/auth.meta.com
    # 与 US 一致），@MUSE 改走外网通用组（HK 优先、US 兜底），不再单独建 HK 组。
    conf = {
        'mixed-port': c['port'],
        # 2026-12-31（P0，Muse/ChatGPT 复核）：只监听回环。原来的 allow_lan 开关会把内核绑到
        # 0.0.0.0（实测本机 7898 曾监听 0.0.0.0），现在强制关闭、不再读取该开关。
        'allow-lan': False,
        'bind-address': '127.0.0.1',
        'mode': 'rule',
        'log-level': c['log_level'],
        'ipv6': False,
        'external-controller': '127.0.0.1:%d' % c['api_port'],
        'secret': c['secret'],
        'unified-delay': True,
        'tcp-concurrent': True,
        'find-process-mode': 'off',
        # 规则全部为域名后缀，不依赖 geo 库；关闭自动更新，避免启动时反复报
        # “找不到 GeoSite.dat / GeoIP.dat” 的噪音。本地若放入 geo 文件仍可被内核加载。
        'geo-auto-update': False,
        'geo-update-interval': 168,
        'geodata-loader': 'memconservative',
        'keep-alive-idle': 600,
        'keep-alive-interval': 15,
        'etag-support': True,
        'profile': {'store-selected': True, 'store-fake-ip': False},
        # 嗅探：纯 IP 连接从 TLS SNI/HTTP Host 还原域名参与分流（借鉴 Clash Verge Rev 默认配置）；
        # override-destination 关闭——只影响分流匹配，不重写目标，证书校验类应用不受干扰。
        'sniffer': {
            'enable': True,
            'force-dns-mapping': True,
            'parse-pure-ip': True,
            'override-destination': False,
            'sniff': {
                'TLS': {'ports': ['443', '8443']},
                'QUIC': {'ports': ['443', '8443']},
                'HTTP': {'ports': ['80', '8080-8880'], 'override-destination': False},
            },
        },
        'proxy-providers': providers,
        **({'proxies': customs} if customs else {}),
        'proxy-groups': groups,
        **({'listeners': listeners} if listeners else {}),
        'rules': build_rules(),
    }
    # TUN 模式：网络层虚拟网卡接管，所有应用（浏览器 / Electron / Python / Node）免配置自动走代理。
    # 比 WinINET 系统代理更可靠，不依赖每个应用读系统代理设置。需管理员权限启动 mihomo。
    if c.get('tun_enabled'):
        stack = c.get('tun_stack') or 'system'
        conf['tun'] = {
            'enable': True,
            'stack': stack,
            'dns-hijack': ['any:53', 'tcp://any:53'],
            'strict-route': False,
        }
    # DNS 配置（schema 对齐 mihomo config.go RawDNS，2026-12-15 源码研读）：
    # 旧写法 dns.fake-ip={enable:..} 是无效 schema（RawDNS 无此字段），等于 DNS 模块没开。
    # 现按源码：enhanced-mode=fake-ip + fake-ip-range + fake-ip-filter（排除 Windows 联网检测）。
    # nameserver 分流：国内域走阿里 DoH（直连快、不污染），代理域走 8.8.8.8 经内核出站；
    # proxy-server-nameserver 专解析节点服务器域名（直连，避免鸡生蛋）。
    # fake-ip 只罩住「登录 / 注册会被地区卡」的 AI 域名（whitelist 模式）：
    #   这些站点的登录页、验证码、注册流程会核对客户端解析结果与出口地区，走假 IP 交给代理解析更稳；
    #   其它站点（含内网、国内站、Windows 联网检测）一律真实解析，避免拿到 198.18.x.x 导致打不开。
    #   2026-12-18 改：原来 fake-ip 全局生效（只排除了 msft 几条），副作用大于收益。
    FAKE_IP_AI = FAKE_IP_DOMAINS
    dns = {
        'enable': True,
        'listen': '127.0.0.1:%d' % (c['api_port'] + 1),
        'ipv6': False,
        'enhanced-mode': 'fake-ip',
        'fake-ip-range': '198.18.0.1/16',
        'fake-ip-filter-mode': 'whitelist',   # 白名单：只有 fake-ip-filter 里的域名用假 IP
        'fake-ip-filter': FAKE_IP_AI,
        'default-nameserver': ['223.5.5.5', '119.29.29.29'],
        # 2026-12-21 DNS 优化（mihomo wiki「DNS 配置」）：
        #   nameserver            通用解析：国内 DoH 双活，直连快、不污染
        #   direct-nameserver     直连出口域名专用解析（与通用同一组国内 DoH）
        #   proxy-server-nameserver 只解析节点服务器域名（直连，避免鸡生蛋），由单点改双活
        #   respect-rules         DNS 上游连接本身也按规则路由：国内 DoH 命中 MATCH,DIRECT 直连
        'nameserver': list(DNS_CN_DEFAULT),
        'direct-nameserver': list(DNS_CN_DEFAULT),
        'proxy-server-nameserver': list(DNS_CN_DEFAULT),
        'respect-rules': True,
        'use-hosts': True,
        'use-system-hosts': True,
    }
    # 2027-01-01（P0-2）：AI/Google 登录域走境外 DoH 经 AI 组解析（nameserver-policy）。
    # 注意：mihomo 对同一域名并发查询列表里的所有上游、谁先回用谁，所以这里只放境外 DoH，
    # 不能把国内 DoH 塞进同一个列表当「回退」（实测国内会抢答返回污染结果）。
    if c.get('dns_ai_policy', True):
        dns['nameserver-policy'] = {d: list(AI_DNS_OVERSEAS) for d in AI_DNS_POLICY_DOMAINS}
    ns = c.get('dns_nameserver') or []
    if isinstance(ns, list) and ns:
        dns['nameserver'] = [str(x) for x in ns]
    if not c.get('dns_fake_ip'):
        dns['enhanced-mode'] = 'redir-host'
    conf['dns'] = dns
    # 2026-12-31（P0 启动保护）：AI 出口锁 / 只监听回环校验不过就拒绝写配置，避免带病热重载。
    _ok_lock, _errs_lock = validate_ai_lock(conf)
    if not _ok_lock:
        for e in _errs_lock:
            log_error('build_core_config', msg='安全校验失败：' + e)
        raise RuntimeError('配置安全校验失败：' + '；'.join(_errs_lock))
    os.makedirs(RUN, exist_ok=True)
    # 原子写入：先写临时文件再 os.replace，校验/写入中途失败不会留下半截配置（P1）
    tmp_cfg = CORE_CFG + '.tmp'
    with open(tmp_cfg, 'w', encoding='utf-8') as f:
        json.dump(conf, f, ensure_ascii=False, indent=1)
    os.replace(tmp_cfg, CORE_CFG)
    return conf


def validate_config():
    if not os.path.exists(CORE):
        print('内核不存在，先运行 setup')
        return False
    out = subprocess.run([CORE, '-t', '-d', RUN, '-f', CORE_CFG], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60,
                         cwd=RUN, creationflags=0x08000000,
                         env={k: v for k, v in os.environ.items() if 'proxy' not in k.lower()})
    txt = (out.stdout or '') + (out.stderr or '')
    if out.returncode != 0 or 'test failed' in txt.lower():
        print(txt.strip()[-1500:])
        print('配置校验失败')
        return False
    return True


