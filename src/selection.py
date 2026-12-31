# ---------------------------------------------------------------- 节点信息 / 优选

GROUP_TYPES = {'Direct', 'Reject', 'RejectDrop', 'Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay', 'Pass', 'Compatible'}


_ALL_NODES = {'t': 0.0, 'v': None}
ALL_NODES_TTL = 5.0     # 秒；/providers/proxies 实测 47–50ms。2026-12-25 由 2s 放宽到 5s：
                        # 页面 2.5s 轮询 + 代理页 6s 轮询，2s TTL 几乎每轮都要穿透一次内核；
                        # 切节点 / 测速完成后都会显式 all_nodes_invalidate()，不会读到旧值。


def all_nodes():
    """节点清单 + 每个节点最近一次延迟。2 秒内复用上次结果（延迟测完会 invalidate）。"""
    now = time.time()
    if _ALL_NODES['v'] is not None and now - _ALL_NODES['t'] < ALL_NODES_TTL:
        return list(_ALL_NODES['v'])
    r = api('GET', '/providers/proxies', timeout=20)
    nodes = []
    for pname, prov in (r.get('providers') or {}).items():
        if pname == 'default' or pname == GROUP or (prov.get('vehicleType') or '').lower() == 'compatible':
            continue
        for p in prov.get('proxies') or []:
            if p.get('type') in GROUP_TYPES:
                continue
            hist = p.get('history') or (p.get('extra') or {}).get('history') or []
            last = hist[-1] if hist else {}
            delay = last.get('delay', 0) if isinstance(last, dict) else 0
            alive = p.get('alive', (p.get('extra') or {}).get('alive', False))
            nodes.append({'name': p['name'], 'type': p['type'], 'alive': bool(alive), 'delay': delay, 'provider': pname})
    _ALL_NODES['t'], _ALL_NODES['v'] = now, nodes
    return list(nodes)


def all_nodes_invalidate():
    _ALL_NODES['t'] = 0.0


def delay_one(name, url=None, timeout=5000):
    r = api('GET', '/proxies/%s/delay?url=%s&timeout=%d' % (q(name), q(url or cfg()['test_url']), timeout), timeout=timeout / 1000 + 5)
    if 'delay' in r:
        return r['delay']
    return 0


def dead_prune_decide(names, alive, retest_ok, streak, pr, now,
                      rounds=DEAD_PRUNE_ROUNDS, min_rate=DEAD_PRUNE_MIN_ALIVE_RATE):
    """纯函数：根据一轮全量测速结果 + 候选节点显式复测结果，计算新的 dead_streak / dead_pruned。

    names: 本轮节点名列表；alive: 本轮 group delay 返回存活的名字集合；
    retest_ok: {name: bool} 显式 delay_one 复测结果（只对候选节点有值，True=复测通过）；
    streak / pr: 旧 state 字典（不原地修改）。
    返回 (new_streak, new_pr, newly, skipped)。skipped 非空表示本轮跳过（存活率异常低）。
    规则：存活率 < min_rate 或 alive 为空 → 整轮跳过；复测通过（或本轮存活且非候选）→ 清 streak；
    只有显式复测失败才累加 streak，连续 rounds 轮失败记入 dead_pruned。
    """
    names = [nm for nm in names if nm]
    alive_set = set(alive or ())
    retest = retest_ok or {}
    if not names or not alive_set or len(alive_set) / float(len(names)) < min_rate:
        return dict(streak or {}), dict(pr or {}), [], '存活率异常低'
    new_streak = {}
    new_pr = dict(pr or {})
    newly = []
    for nm in names:
        if nm in retest:
            ok = bool(retest[nm])
        else:
            ok = nm in alive_set
        if ok:
            continue
        cnt = int((streak or {}).get(nm) or 0) + 1
        new_streak[nm] = cnt
        if cnt >= rounds and nm not in new_pr:
            new_pr[nm] = now
            newly.append(nm)
    return new_streak, new_pr, newly, ''


def test_all_delays(workers=8, timeout=None, group=None):
    """优先走 /group/AUTO/delay：mihomo 自己并发测全部节点，一次返回 {name: delay}。
    实测本版本 provider 节点不在 /proxies/{name} 里（404），逐节点接口只作兜底。
    group：按哪个组测（AUTO 组已排除香港等地区；PROXY-AUTO 组含全部节点）。
    timeout：毫秒；None 时取 settings.test_timeout（默认 5000）。"""
    nodes = all_nodes()
    if not nodes:
        return []
    if not timeout:
        try:
            timeout = int(cfg().get('test_timeout') or 5000)
        except Exception:
            timeout = 5000
    timeout = max(1000, min(int(timeout), 20000))
    got = {}
    group_ok = False
    try:
        r = api('GET', '/group/%s/delay?url=%s&timeout=%d' % (q(group or GROUP_AUTO), q(cfg()['test_url']), timeout), timeout=150)
        got = {k: v for k, v in (r or {}).items() if isinstance(v, int) and v > 0}
        group_ok = True
    except Exception:
        got = {}
    # 补测只在「比上一轮明显变差」时触发，而不是无条件按比例触发：
    # 一次扫描对上千节点偏紧（实测 948 节点约 6 成测出），慢节点会被记成超时；
    # 但常态化补测会把一次手动测速从十几秒拖到几分钟，故以上一轮成功率为基准，
    # 掉 15 个百分点以上才用 9 秒再扫一轮并合并（取较快值）。
    rate = len(got) / float(len(nodes))
    try:
        with _STATE_LOCK:
            pc = state()
            prev_ok, prev_tot = int(pc.get('delay_ok') or 0), int(pc.get('delay_tot') or 0)
    except Exception:
        prev_ok, prev_tot = 0, 0
    prev_rate = (prev_ok / float(prev_tot)) if prev_tot else 0.0
    if group_ok and prev_rate >= 0.55 and rate < prev_rate - 0.15 and timeout < 9000:
        try:
            r2 = api('GET', '/group/%s/delay?url=%s&timeout=%d' % (q(group or GROUP_AUTO), q(cfg()['test_url']), 9000), timeout=300)
            for k, v in (r2 or {}).items():
                if isinstance(v, int) and v > 0 and (k not in got or v < got[k]):
                    got[k] = v
        except Exception:
            pass
    if group_ok:
        # group 接口返回后，provider 里的 history/alive 已被内核更新；重新读一遍拿准确状态。
        # 2026-12-25：TTL 放宽到 5 秒后这里必须显式失效，否则测速够快时会读到缓存里的旧 history。
        all_nodes_invalidate()
        try:
            fresh = {n['name']: n for n in all_nodes()}
        except Exception:
            fresh = {}
        for n in nodes:
            fn = fresh.get(n['name'], {})
            n['delay'] = got.get(n['name'], fn.get('delay', 0) if fn.get('alive') else 0)
            n['alive'] = n['name'] in got
    else:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(delay_one, n['name'], None, timeout): n for n in nodes}
            for f in as_completed(futs):
                n = futs[f]
                try:
                    n['delay'] = f.result()
                except Exception:
                    n['delay'] = 0
                n['alive'] = n['delay'] > 0
    nodes.sort(key=lambda x: (not x['alive'], x['delay'] or 99999))
    # 记下本轮成功率，作为下一轮「是否明显变差」的基准（只进 state，不进配置）
    try:
        with _STATE_LOCK:
            pc = state()
            pc['delay_ok'] = len(got) if group_ok else sum(1 for n in nodes if n['alive'])
            pc['delay_tot'] = len(nodes)
            save_state()
    except Exception as e:
        log_error('test_all_delays', e, '记录测速成功率失败')
    # 每日统计（2026-12-25 加）：按来源 / 地区记存活数，供控制台与阈值告警使用
    try:
        by_src, by_reg = {}, {}
        alive_n = [n for n in nodes if n['alive']]
        for n in alive_n:
            src = n.get('provider') or '?'
            by_src[src] = by_src.get(src, 0) + 1
            for code, _label, _pat in AI_POOLS:
                if name_in_region(n['name'], code):
                    by_reg[code] = by_reg.get(code, 0) + 1
                    break
        stats_record(alive_by_source=by_src, alive_by_region=by_reg,
                     alive_total=len(alive_n), nodes_total=len(nodes))
    except Exception:
        pass
    # 自动清理失效节点（1.1.19）：只有全量测速（PROXY-AUTO 组含全部节点）才计连续失败，避免只测了
    # AI 池（AUTO 组排除 HK 等）时把别的地区节点误判成死节点。连续 DEAD_PRUNE_ROUNDS 轮不通 →
    # 记入 dead_pruned，下次生成配置时从订阅缓存里剔除，TTL 到了自动放回重测。
    # 2027-01-01 修复误杀：group delay 一次没测到不代表节点死（150s 超时/并发限制下大量节点没测到就
    # 返回），候选节点必须逐个 delay_one 显式复测，复测失败才计 streak；本轮存活率异常低整轮跳过。
    if group_ok and group == GROUP_G_AUTO and cfg().get('auto_prune_dead', True):
        try:
            names = [n.get('name') or '' for n in nodes]
            alive = set(got.keys())
            with _STATE_LOCK:
                st = state()
                streak = st.get('dead_streak') if isinstance(st.get('dead_streak'), dict) else {}
                pr = st.get('dead_pruned') if isinstance(st.get('dead_pruned'), dict) else {}
            rate = len(alive) / float(len(names)) if names else 0.0
            if not alive or rate < DEAD_PRUNE_MIN_ALIVE_RATE:
                msg = '[自动清理] 本轮 group delay 存活率异常低（%d/%d），疑似测速失真，跳过计轮/剔除' % (len(alive), len(names))
                print(msg)
                log_error('test_all_delays', None, msg)
            else:
                # 候选：本轮不在 got 里的，或已有 streak 的（哪怕本轮在 got 里也要复测确认）
                cands = [nm for nm in names if nm and (nm not in alive or nm in streak)]
                retest_ok = {}
                if cands:
                    with ThreadPoolExecutor(max_workers=8) as ex:
                        futs = {ex.submit(delay_one, nm, None, DEAD_PRUNE_RETEST_TIMEOUT): nm for nm in cands}
                        for f in as_completed(futs):
                            nm = futs[f]
                            try:
                                retest_ok[nm] = f.result() > 0
                            except Exception:
                                retest_ok[nm] = False
                with _STATE_LOCK:
                    st = state()
                    streak = st.get('dead_streak') if isinstance(st.get('dead_streak'), dict) else {}
                    pr = st.get('dead_pruned') if isinstance(st.get('dead_pruned'), dict) else {}
                    new_streak, new_pr, newly, skipped = dead_prune_decide(
                        names, alive, retest_ok, streak, pr, time.time())
                    if skipped:
                        print('[自动清理] %s，跳过计轮/剔除' % skipped)
                    else:
                        st['dead_streak'] = new_streak
                        st['dead_pruned'] = new_pr
                        if newly:
                            st['dead_prune_pending'] = True
                            print('[自动清理] 连续 %d 轮显式复测不通的 %d 个节点已记入剔除名单（%d 小时后放回重测）'
                                  % (DEAD_PRUNE_ROUNDS, len(newly), DEAD_PRUNE_TTL // 3600))
                        save_state()
        except Exception as e:
            print('[自动清理] 记录失败（忽略）：%s' % e)
            log_error('test_all_delays', e, '自动清理记录失败')
    return nodes


def select_node(name, group=None):
    all_nodes_invalidate()      # 切节点后内核的 now/alive 立刻变，别让 2 秒缓存报旧值
    return api('PUT', '/proxies/%s' % q(group or GROUP), {'name': name}, timeout=10)


def select_ok(r):
    """mihomo 切换成功返回 HTTP 204 空体（api() 得 {}）；失败可能是 {'error':...}（请求异常/超时）
    或 HTTP 200 + {'message': 'Selector update error: proxy not exist'}（节点不在组里）。
    判定成功必须两个键都排除，否则不存在的节点会被误判成功。"""
    if r is False:
        return False
    if isinstance(r, dict):
        return not r.get('error') and not r.get('message')
    return True


def close_all_connections():
    """断开内核全部连接（对标 Verge auto_close_connection：切节点/切模式后旧 keep-alive
    连接仍挂在旧节点上，导致「换了节点但流量还走老的」）。失败静默，不影响切换本身。"""
    try:
        api('DELETE', '/connections', timeout=10)
    except Exception:
        pass
    return True


def current_selection(group=None):
    r = api('GET', '/proxies/%s' % q(group or GROUP), timeout=10)
    return r.get('now', ''), r


# ---------------------------------------------------------------- 优选进度（/api/status 展示）
PICK_PROGRESS = {'stage': '', 'percent': 0, 'group': ''}
_PICK_PROGRESS_LOCK = threading.Lock()


def _pick_progress(stage, percent, group='', lo=0, hi=100):
    try:
        pct = int(round(lo + (hi - lo) * max(0.0, min(100.0, float(percent))) / 100.0))
    except Exception:
        pct = 0
    pct = max(0, min(100, pct))
    with _PICK_PROGRESS_LOCK:
        PICK_PROGRESS['stage'] = stage or ''
        PICK_PROGRESS['percent'] = pct if stage else 0
        PICK_PROGRESS['group'] = group or ''


def pick_progress_snapshot():
    with _PICK_PROGRESS_LOCK:
        return dict(PICK_PROGRESS)


# ---------------------------------------------------------------- 并发验证通道（内核 listeners + VERIFY-i 选择组）
# 不碰 AI/PROXY 主组与固定节点：每个通道有独立的选择组和监听端口，4 路同时 select_node → verify。
VERIFY_LANES = 4
VERIFY_GROUP_PREFIX = 'VERIFY-'
VERIFY_PORT_OFFSET = 1000


def verify_lane_ports():
    try:
        base = int(cfg().get('port') or 7898) + VERIFY_PORT_OFFSET
    except Exception:
        base = 7898 + VERIFY_PORT_OFFSET
    return [base + i for i in range(VERIFY_LANES)]


def verify_lanes():
    """探测内核是否已加载并发验证监听器；可用返回 [(VERIFY-i, 端口), ...]，否则 []（回退串行）。"""
    if not pid_alive(read_pid()):
        return []
    ports = [p for p in verify_lane_ports() if p <= 65535]
    out = []
    for i, port in enumerate(ports):
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.25):
                out.append(('%s%d' % (VERIFY_GROUP_PREFIX, i + 1), port))
        except Exception:
            if i == 0:
                return []       # 第一个通道没起：内核尚未加载验证监听器，直接走串行
    return out


def verify_via_proxy(indices=None, timeout=12, checks=None, group='ai', light=False, port=None):
    """通过本机代理端口访问各检查项；AI 组走 AI 组代理，global 组走外网组。
    checks 可传 [(name, url)] 或 [(name, url, core)]；缺省用 verify_targets(group)（config 自定义优先）。
    light=True 用于优选阶段的候选筛查（2026-12-25 加）：只跑判定必需的项——
    全部检查项一次并发、失败不串行补测、不探外网组出口归属、不跑 claude.ai 指纹重探；
    AI 组仍探真实出口（地区锁判定要用）。完整验证留给最终入选节点。
    port 指定并发验证通道端口（默认主代理端口）。"""
    checks = [(t[0], t[1]) for t in (checks if checks is not None else verify_targets(group))]
    idx = list(indices if indices is not None else range(len(checks)))
    results = {}
    op = opener_proxy(port)

    def one(i):
        label, url = checks[i]
        results[label] = http_code(op, url, timeout)
    with ThreadPoolExecutor(max_workers=max(1, min(len(idx), 12))) as ex:
        list(ex.map(one, idx))
    # 并发打同一节点容易把慢站（多跳重定向的站点）挤成 0；失败的项串行补测一次再下结论
    retry = [i for i in idx if results.get(checks[i][0], (0, 0))[0] == 0]
    if retry and len(idx) > 1 and not light:
        for i in retry:
            label, url = checks[i]
            results[label] = http_code(op, url, max(timeout, 25))
    # 顺手记一次出口地区（只给控制台显示，不参与判定）
    if light:
        results['_geo'], results['_geo_info'] = '', {}
    else:
        results['_geo'], results['_geo_info'] = geo_probe(op, timeout)
    if group == 'ai':
        # AI 组出口另探一次：AI 站点走 AI 组，跟外网组的出口不是同一个
        results['_ai_geo'], results['_ai_geo_info'] = ai_exit_probe(op, timeout)
    # AI 组里带 Claude 目标时，用浏览器指纹头重探一次：地区被拒 / CF 拦截的节点不能用（403 不算「有回包」）。
    # 注意遍历完整 checks 而不是 idx：Claude 默认是 core=false，idx 里没有它，但判定仍要看它。
    if group == 'ai' and not light:
        for label, url in checks:
            if 'claude.ai' in url:
                cst, cnote, ccode, cms = anthropic_probe(op, timeout)
                results['_claude'], results['_claude_note'] = cst, cnote
                if ccode:
                    results[label] = (ccode, cms)
                break
    return results


def verify_chain_via_log(host_hint, timeout=4):
    """从内核日志里找最近一条到 host_hint 的连接走了哪条链。"""
    time.sleep(0.4)
    try:
        with open(LOG_PATH, 'rb') as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 200000))
            tail = f.read().decode('utf-8', 'replace')
    except Exception:
        return ''
    pat = re.compile(r'--> ([\w.\-\[\]:]*%s[\w.\-]*:\d+) match (.+?) using (.+)$' % re.escape(host_hint), re.M)
    m = None
    for m in pat.finditer(tail):
        pass
    return m.group(3).strip().strip('"') if m else ''


def node_ok_for_ai(results, checks=None):
    """core 项里最多差一项有回包（任何状态码都证明网络可达）。"""
    checks = checks if checks is not None else verify_targets('ai')
    codes = [results.get(checks[i][0], (0, 0))[0] for i in core_indices('ai', checks)]
    need = max(1, len(codes) - 1)   # core 项至少差一项有回包（1 项：必须过；3 项：≥2；4 项：≥3）
    # Claude 属非 core 项：Cloudflare 403 挑战是数据中心 IP 共性拦截，与其余 AI 可用性无必然关联，
    # 不否决节点；仅出口地区被拒(region)记为不可用。探测结果仍在控制台展示。
    claude_blocked = results.get('_claude') == 'region'
    return (not claude_blocked) and sum(1 for c in codes if c) >= need


_VERIFY_CACHE = {}   # (组, 节点名) -> (时间戳, ok, res)；10 分钟内同一节点不重复做真实端点验证
VERIFY_CACHE_TTL = 600
_VERIFY_CACHE_LOADED = [False]


def _verify_cache_load():
    """验证缓存落盘恢复（C1 优选提速的落盘部分）：进程重启（start-fast / 看门狗重选）后
    10 分钟内的验证结果仍然有效，候选节点不必重验一遍。坏文件静默忽略。"""
    if _VERIFY_CACHE_LOADED[0]:
        return
    _VERIFY_CACHE_LOADED[0] = True
    try:
        d = load_json(VERIFY_CACHE_PATH, {})
        now = time.time()
        for k, v in d.items():
            try:
                ts, ok, res = v
                if now - ts >= VERIFY_CACHE_TTL:
                    continue
                group, name = k.split('|', 1)
                _VERIFY_CACHE[(group, name)] = (ts, ok, dict(res))
            except Exception:
                continue
    except Exception:
        pass


def _verify_cache_flush():
    """把未过期的验证缓存写盘；res 里的 (code, ms) 元组转成列表，读回来照常按 [0] 取码。"""
    try:
        now = time.time()
        d = {}
        for (group, name), (ts, ok, res) in _VERIFY_CACHE.items():
            if now - ts < VERIFY_CACHE_TTL:
                d['%s|%s' % (group, name)] = [ts, ok, {rk: (list(rv) if isinstance(rv, tuple) else rv) for rk, rv in res.items()}]
        save_json(VERIFY_CACHE_PATH, d)
    except Exception:
        pass


_VERIFY_CACHE_LOCK = threading.Lock()


def _verify_cached(group, name, fn):
    _verify_cache_load()
    key = (group, name)
    with _VERIFY_CACHE_LOCK:
        hit = _VERIFY_CACHE.get(key)
        if hit and time.time() - hit[0] < VERIFY_CACHE_TTL:
            return hit[1], hit[2]
    ok, res = fn()
    with _VERIFY_CACHE_LOCK:
        _VERIFY_CACHE[key] = (time.time(), ok, res)
        _verify_cache_flush()
    return ok, res


@log_errors
def pick_best(top=6, verbose=True, by_speed=True, want=4, scan=30, progress_lo=0, progress_hi=100):
    """延迟排序 → 真实端点验证（≥3/4 有回包）→ 对通过的前几个测吞吐 → 固定最快且可用的 → 全量复验。
    候选按地区偏好 + 历史存活连击排序（住宅出口仍优先），最多验 scan 个节点；
    有并发验证通道时 4 路同时验证（独立选择组/端口，不碰 AI 主组与固定节点）。"""
    st = state()
    _pick_progress('测延迟', 0, 'AI 组', progress_lo, progress_hi)
    checks_ai = verify_targets('ai')
    cidx_ai = core_indices('ai', checks_ai)
    nodes = test_all_delays()
    _streak_update(st, 'alive_streak', [n['name'] for n in nodes if n['alive'] and n['name']])
    with _STATE_LOCK:
        bad_now = set((st.get('bad') or {}).keys())
    alive = [n for n in nodes if n['alive'] and n['name'] and n['name'] not in bad_now]
    # 2026-12-23 AI 出口地区硬锁（config.ai_region_lock，默认 US）：
    # 候选先按节点名筛到该地区；全池存活节点本来就少，这里不再受 top/scan 截断。
    # 免费节点名写 US、出口却是 FR/DE 的情况，靠下面逐节点的真实出口国家码复核兜住。
    lock = ai_lock_code()
    if lock:
        in_region = [n for n in alive if name_in_region(n['name'], lock)]
        if verbose:
            print('AI 出口地区锁：%s（%s），存活候选 %d 个属该地区（其余 %d 个跳过）'
                  % (ai_lock_label(lock), lock, len(in_region), len(alive) - len(in_region)))
        if not in_region:
            # 该地区的存活节点全在黑名单里：只清「该地区」的黑名单项，别把无关地区一起清掉
            with _STATE_LOCK:
                cleared = [k for k in list(st['bad']) if name_in_region(k, lock)]
                if cleared:
                    if verbose:
                        print('%s 的存活节点全在黑名单里（%d 项），清空该地区黑名单重试。' % (ai_lock_label(lock), len(cleared)))
                    for k in cleared:
                        st['bad'].pop(k, None)
                    save_state()
                    alive = [n for n in nodes if n['alive'] and n['name'] and n['name'] not in st['bad']]
                    in_region = [n for n in alive if name_in_region(n['name'], lock)]
        if not in_region:
            if verbose:
                print('订阅里没有存活的 %s 节点；AI 组留在 %s（内核层已按地区过滤，不会漂到别的国家）。'
                      % (ai_lock_label(lock), GROUP_AUTO))
            log_error('pick_best', msg='订阅里没有存活的 %s 节点，跳过 AI 组优选' % ai_lock_label(lock))
            return None
        alive = in_region
    if not alive and any(n['alive'] for n in nodes):
        if verbose:
            print('全部存活节点都在黑名单里，清空黑名单重试。')
        with _STATE_LOCK:
            st['bad'] = {}
            save_state()
            alive = [n for n in nodes if n['alive'] and n['name']]
    ready, gated = _streak_admit(st, 'alive_streak', alive)
    if gated and verbose:
        print('进池门槛：连续 %d 轮存活的 %d 个节点进验证池，其余 %d 个观察中（连续存活不足 %d 轮）。'
              % (STREAK_MIN, len(ready), len(alive) - len(ready), STREAK_MIN))
    if gated:
        alive = ready
    if verbose:
        print('节点延迟测试完成：%d 个总数，%d 个存活' % (len(nodes), len(alive)))
    prefer = global_region_prefer()
    with _STATE_LOCK:
        streak = dict(st.get('alive_streak') or {}) if isinstance(st.get('alive_streak'), dict) else {}
    cand = sorted(alive, key=lambda n: (
        (not node_is_residential(n['name'])) if lock else False,
        _region_rank(n['name'], prefer) if prefer else 0,
        -int(streak.get(n['name']) or 0)))
    if lock:
        # 住宅出口优先验、优先入选：Capy 等服务除国别还看数据中心 IP，机房 US 节点 loc=US 也会被拒。
        # 住宅节点排在前面；同类型内按地区偏好 → 历史存活连击 → 延迟排序；仍受 scan 上限约束。
        res_first = [n for n in cand if node_is_residential(n['name'])]
        if res_first and verbose:
            print('住宅出口节点 %d 个，优先验证（其余 %d 个排后）' % (len(res_first), len(cand) - len(res_first)))
    cand = cand[:max(top, scan)]
    if not cand:
        if verbose:
            print('没有存活节点。')
        log_error('pick_best', msg='没有存活节点，无法优选 AI 组')
        return None
    _pick_progress('验端点', 20, 'AI 组', progress_lo, progress_hi)
    lanes = verify_lanes() or [None]
    if verbose and lanes[0] is not None:
        print('真实端点验证并发：%d 路（%s）' % (len(lanes), '、'.join(l[0] for l in lanes)))
    passed = []
    verified = 0
    limit = max(1, min(len(cand), scan))

    def _verify_one(n, lane):
        lane_group, lane_port = lane if lane else (None, None)
        if lane:
            select_node(n['name'], lane_group)
        else:
            select_node(n['name'])

        def _do_verify():
            if lane:
                r = verify_via_proxy(cidx_ai, timeout=8, checks=checks_ai, light=True, port=lane_port)
            else:
                r = verify_via_proxy(cidx_ai, timeout=8, checks=checks_ai, light=True)
            if node_ok_for_ai(r, checks_ai):
                # light 路径省掉 claude.ai 指纹重探，但 AI 组的 Claude 地区否决不能省：
                # 候选过了 core 后再探一次，地区被拒的节点照旧否决（challenge 不否决，见 node_ok_for_ai）。
                for t in checks_ai:
                    if 'claude.ai' in t[1]:
                        op = opener_proxy(lane_port) if lane else opener_proxy()
                        cst, cnote, ccode, cms = anthropic_probe(op, 8)
                        r['_claude'], r['_claude_note'] = cst, cnote
                        if ccode:
                            r[t[0]] = (ccode, cms)
                        break
            return node_ok_for_ai(r, checks_ai), r
        ok, res = _verify_cached('ai', n['name'], _do_verify)
        if ok and '_claude' not in res and any('claude.ai' in t[1] for t in checks_ai):
            # 兼容旧缓存（light 路径早期版本未探 claude）：重验一次，地区被拒仍否决
            ok, res = _do_verify()
            with _VERIFY_CACHE_LOCK:
                _VERIFY_CACHE[('ai', n['name'])] = (time.time(), ok, res)
                _verify_cache_flush()
        gi = res.get('_ai_geo_info') or {}
        exit_cc, exit_loc = exit_codes(gi)
        exit_res = exit_residential(gi)
        reject = ''
        if lock:
            # 名字筛不掉「名写 US、出口却是 FR/DE」的节点，这里按真实出口复核：
            # 归属库国别（回显站取到的真实出口 IP 的归属）+ Cloudflare loc 任一已知且
            # 不等于锁定地区 → 否决（不写黑名单，是地区不符不是节点坏）。
            if lock_mismatch(gi, lock):
                reject = '与地区锁 %s 不符' % lock
                ok = False
        return ok, res, exit_cc, exit_loc, exit_res, reject

    stop = False
    for start in range(0, limit, len(lanes)):
        if stop or verified >= scan:
            break
        batch = []
        for j, n in enumerate(cand[start:start + len(lanes)]):
            if verified + len(batch) >= scan:
                break
            batch.append((n, lanes[j]))
        if not batch:
            break
        if len(batch) == 1:
            outs = [_verify_one(batch[0][0], batch[0][1])]
        else:
            with ThreadPoolExecutor(max_workers=len(batch)) as ex:
                futs = [ex.submit(_verify_one, n, lane) for n, lane in batch]
                outs = [f.result() for f in futs]
        for (n, _lane), (ok, res, exit_cc, exit_loc, exit_res, reject) in zip(batch, outs):
            verified += 1
            gi = res.get('_ai_geo_info') or {}
            line = '  %s %-36s %4dms  ' % ('✓' if ok else '✗', n['name'][:36], n['delay'])
            line += '  '.join('%s=%s' % (checks_ai[i][0].split(' ')[0], res.get(checks_ai[i][0], (0, 0))[0]) for i in cidx_ai)
            if res.get('_claude') in ('region', 'challenge'):
                line += '  ← Claude %s' % (res.get('_claude_note') or res.get('_claude'))
            if lock:
                parts = []
                if exit_cc:
                    parts.append(geo_region_text(exit_cc))
                if exit_loc and exit_loc != exit_cc:
                    parts.append('CF %s' % exit_loc)
                city = gi.get('city') or ''
                if city:
                    parts.append(city + '（CF 边缘）' if exit_cf_edge(gi) else city)
                # ASN 决定这个出口「是谁家的」：Cloudflare(AS13335) 是 WARP 落地，
                # Oracle/AWS/等是机房直出，住宅 ISP 才算家宽。只看城市分不出这些差别。
                asn = str(gi.get('as') or gi.get('asname') or gi.get('isp') or '').strip()
                if asn:
                    parts.append(asn[:28])
                if exit_res is not None:
                    parts.append('住宅' if exit_res else '机房')
                ip = gi.get('query') or ''
                if ip:
                    parts.append(ip)
                if reject:
                    parts.append(reject)      # 2026-12-25：否决原因并入出口行，原来重复打印两段「出口 …」
                line += '  ← 出口 %s' % (' · '.join(parts) if parts else '未知')
            if verbose:
                print(line)
            if ok:
                n['verify'] = {k: list(v) for k, v in res.items()}
                n['exit_cc'] = exit_cc or exit_loc
                n['res_exit'] = exit_res
                passed.append(n)
                with _STATE_LOCK:
                    st['bad'].pop(n['name'], None)
                if len(passed) >= want:
                    stop = True
                    break
            else:
                # 出口地区不符也进黑名单：这类节点名字写着 US、真实出口却是 SG/DE/ID/NL，
                # 延迟往往最低（实测 411 只有 73ms，排在候选第一位），不封就每轮优选都要先把它验一遍再否决。
                # 2026-12-25 实测 7 个候选里 3 个是这种。BAD_TTL(30 分钟) 到期自动释放，不会永久封杀。
                with _STATE_LOCK:
                    st['bad'][n['name']] = int(time.time())
                    save_state()
        _pick_progress('验端点', 20 + 60.0 * min(verified, limit) / limit, 'AI 组', progress_lo, progress_hi)
    stats_record(ai_core_pass=len(passed), ai_verified=verified)
    if not passed:
        # 退回自动选择
        select_node(GROUP_AUTO)
        with _STATE_LOCK:
            st['pinned'] = ''
            st['backup'] = []
            st['claude_region'] = ''
            save_state()
        log_error('pick_best', msg='验证了 %d 个节点都过不了 AI 端点验证，已切回 %s' % (verified, GROUP_AUTO))
        if verbose:
            print('验证了 %d 个节点都过不了 AI 端点验证（不可达或出口地区被拒），已切回 %s。' % (verified, GROUP_AUTO))
        return None
    chosen = passed[0]
    if by_speed and len(passed) > 1:
        _pick_progress('测吞吐', 82, 'AI 组', progress_lo, progress_hi)
        speed_n = min(3, len(passed))
        lanes_s = verify_lanes()
        if lanes_s:
            speed_batch = [(n, lanes_s[i]) for i, n in enumerate(passed[:min(speed_n, len(lanes_s))])]

            def _speed_one(n, lane):
                select_node(n['name'], lane[0])
                _, n['kbps'], _ = speed_via_proxy(speed_target(), max_bytes=1_500_000, timeout=10, port=lane[1])
                return n
            with ThreadPoolExecutor(max_workers=len(speed_batch)) as ex:
                futs = [ex.submit(_speed_one, n, lane) for n, lane in speed_batch]
                for f in futs:
                    f.result()
            for n in passed[:speed_n]:
                if verbose:
                    print('  吞吐 %-36s %5d KB/s' % (n['name'][:36], n.get('kbps', 0)))
        else:
            for si, n in enumerate(passed[:speed_n]):
                select_node(n['name'])
                _, n['kbps'], _ = speed_via_proxy(speed_target(), max_bytes=1_500_000, timeout=10)
                if verbose:
                    print('  吞吐 %-36s %5d KB/s' % (n['name'][:36], n['kbps']))
                _pick_progress('测吞吐', 82 + 10.0 * (si + 1) / speed_n, 'AI 组', progress_lo, progress_hi)
        _pick_progress('测吞吐', 92, 'AI 组', progress_lo, progress_hi)
        # 住宅出口排在机房出口前面：Capy 一类服务拒数据中心 IP，loc=US 的机房节点再快也用不了。
        # 同一类型内仍按吞吐→延迟排，行为与原来一致（不锁地区时 res_exit 恒为 None，排序完全不变）。
        passed.sort(key=lambda x: (x.get('res_exit') is not True, -x.get('kbps', 0), x['delay']))
        chosen = passed[0]
        select_node(chosen['name'])
    # 最终节点全量复验（6 个端点），结果进 status / 控制台
    _pick_progress('全量复验', 94, 'AI 组', progress_lo, progress_hi)
    full = verify_via_proxy(None, timeout=10)
    with _STATE_LOCK:
        st['last_verify'] = verify_public(full)
        st['claude_region'] = full.get('_claude', '')
        remember_geo(full, st)
        remember_ai_geo(full, st)
        st['pinned'] = chosen['name']
        st['backup'] = [n['name'] for n in passed[1:4]]   # passed 已按住宅优先重排，备用节点同样住宅优先
        save_state()
    _pick_progress('全量复验', 100, 'AI 组', progress_lo, progress_hi)
    if verbose:
        extra = ('  备用：%s' % '、'.join('%s(%dKB/s)' % (b['name'][:18], b['kbps']) for b in passed[1:4] if 'kbps' in b)) if by_speed and len(passed) > 1 else ''
        print('已固定节点：%s（%dms%s）%s  共验证 %d 个' % (chosen['name'], chosen['delay'],
              (', %d KB/s' % chosen['kbps']) if 'kbps' in chosen else '', extra, verified))
        if chosen.get('res_exit') is not None:
            print('出口 IP 类型：%s' % ('住宅（非数据中心）' if chosen['res_exit'] else '机房/数据中心'))
        # 2026-12-25：这里原来打 st['exit_geo']（外网组出口），AI 优选后显示「印度尼西亚 Batam」
        # 会让人误以为 AI 组走了印尼。两组分别打，文案本身已带「AI 组出口 / 外网组出口」前缀。
        for k in ('ai_exit_geo', 'exit_geo'):
            if st.get(k):
                print(st[k])
        if st.get('claude_region') in ('region', 'challenge'):
            print('注意：这个节点的 claude.ai 仍被拒/被 Cloudflare 拦（%s），订阅里没有更好的节点了。' % st['claude_region'])
    return chosen


def node_ok_for_global(results, checks=None):
    """外网通用站：core 项里最多差一项有回包（任何状态码都算可达）。"""
    checks = checks if checks is not None else verify_targets('global')
    codes = [results.get(checks[i][0], (0, 0))[0] for i in core_indices('global', checks)]
    return sum(1 for c in codes if c) >= max(1, len(codes) - 1)


def sens_ok(code):
    """IP 敏感站（Reddit / X / Netflix / Spotify）判定：只有 2xx/3xx 算真实可达；
    403/429/503 等拒绝/封禁/限流响应按未通过计（与 core 项「任何回包即可达」区分）。"""
    try:
        c = int(code or 0)
    except Exception:
        return False
    return 200 <= c < 400


@log_errors
def pick_global(top=8, verbose=True, by_speed=True, want=3, scan=12, progress_lo=0, progress_hi=100):
    """外网组优选：不挑地区（香港节点也能看 YouTube / Google 搜索），四项通用站 ≥3 有回包即可，对通过的前 3 个测吞吐选最快。"""
    st = state()
    _pick_progress('测延迟', 0, '外网组', progress_lo, progress_hi)
    checks_g = verify_targets('global')
    cidx_g = core_indices('global', checks_g)
    nodes = test_all_delays(group=GROUP_G_AUTO)
    _streak_update(st, 'alive_streak_global', [n['name'] for n in nodes if n['alive'] and n['name']])
    with _STATE_LOCK:
        bad_g_now = set((st.get('bad_global') or {}).keys())
    alive = [n for n in nodes if n['alive'] and n['name'] and n['name'] not in bad_g_now]
    if not alive and any(n['alive'] for n in nodes):
        if verbose:
            print('外网组全部存活节点都在黑名单里，清空黑名单重试。')
        with _STATE_LOCK:
            st['bad_global'] = {}
            save_state()
            alive = [n for n in nodes if n['alive'] and n['name']]
    ready, gated = _streak_admit(st, 'alive_streak_global', alive)
    if gated and verbose:
        print('外网组进池门槛：连续 %d 轮存活的 %d 个节点进验证池，其余 %d 个观察中（连续存活不足 %d 轮）。'
              % (STREAK_MIN, len(ready), len(alive) - len(ready), STREAK_MIN))
    if gated:
        alive = ready
    if verbose:
        print('外网组节点延迟测试完成：%d 个总数，%d 个存活' % (len(nodes), len(alive)))
    # 2026-12-25：地区偏好（config.global_region_prefer，默认 HK/TW/JP/SG/US，HK 优先、US 兜底）——
    # 偏好地区的存活节点按偏好顺序排前优先验证，其余地区排后兜底；只改顺序，不否决。
    # 同一地区内按历史存活连击（alive_streak_global）→ 延迟排序，最多验前 scan 个（≤30）。
    prefer = global_region_prefer()
    with _STATE_LOCK:
        streak_g = dict(st.get('alive_streak_global') or {}) if isinstance(st.get('alive_streak_global'), dict) else {}
    if alive:
        alive = sorted(alive, key=lambda n: (
            _region_rank(n['name'], prefer) if prefer else 0,
            -int(streak_g.get(n['name']) or 0)))
        pref_n = sum(1 for n in alive if prefer and _region_rank(n['name'], prefer) < len(prefer))
        if prefer and pref_n and verbose:
            print('外网组地区偏好：%s，优先验证 %d 个（其余 %d 个排后）'
                  % ('/'.join(prefer), pref_n, len(alive) - pref_n))
    cand = alive[:max(top, scan)]
    if not cand:
        if verbose:
            print('没有存活节点。')
        log_error('pick_global', msg='没有存活节点，无法优选外网组')
        return None
    _pick_progress('验端点', 20, '外网组', progress_lo, progress_hi)
    lanes = verify_lanes() or [None]
    if verbose and lanes[0] is not None:
        print('外网组真实端点验证并发：%d 路（%s）' % (len(lanes), '、'.join(l[0] for l in lanes)))
    sens_idx = [i for i in range(len(checks_g)) if i not in cidx_g]
    passed = []
    verified = 0
    limit = max(1, min(len(cand), scan))

    def _verify_one_g(n, lane):
        lane_group, lane_port = lane if lane else (None, None)
        if lane:
            select_node(n['name'], lane_group)
        else:
            select_node(n['name'], GROUP_G)

        def _do_verify_g():
            # 全部目标都跑（core + IP 敏感站），敏感站通过项用于入选排序
            if lane:
                r = verify_via_proxy(list(range(len(checks_g))), timeout=10, checks=checks_g, group='global', light=True, port=lane_port)
            else:
                r = verify_via_proxy(list(range(len(checks_g))), timeout=10, checks=checks_g, group='global', light=True)
            return node_ok_for_global(r, checks_g), r
        ok, res = _verify_cached('global', n['name'], _do_verify_g)
        n['sens'] = sum(1 for i in sens_idx if sens_ok(res.get(checks_g[i][0], (0, 0))[0]))
        return ok, res

    stop = False
    for start in range(0, limit, len(lanes)):
        if stop or verified >= scan:
            break
        batch = []
        for j, n in enumerate(cand[start:start + len(lanes)]):
            if verified + len(batch) >= scan:
                break
            batch.append((n, lanes[j]))
        if not batch:
            break
        if len(batch) == 1:
            outs = [_verify_one_g(batch[0][0], batch[0][1])]
        else:
            with ThreadPoolExecutor(max_workers=len(batch)) as ex:
                futs = [ex.submit(_verify_one_g, n, lane) for n, lane in batch]
                outs = [f.result() for f in futs]
        for (n, _lane), (ok, res) in zip(batch, outs):
            verified += 1
            line = '  %s %-36s %4dms  ' % ('✓' if ok else '✗', n['name'][:36], n['delay'])
            line += '  '.join('%s=%s' % (checks_g[i][0].split(' ')[0], res.get(checks_g[i][0], (0, 0))[0]) for i in cidx_g)
            if sens_idx:
                line += '  敏感站 %d/%d' % (n['sens'], len(sens_idx))
            if verbose:
                print(line)
            if ok:
                n['verify'] = {k: list(v) for k, v in res.items()}
                passed.append(n)
                with _STATE_LOCK:
                    st.setdefault('bad_global', {}).pop(n['name'], None)
                    save_state()
                if len(passed) >= want:
                    stop = True
                    break
            else:
                with _STATE_LOCK:
                    st.setdefault('bad_global', {})[n['name']] = int(time.time())
                    save_state()
        _pick_progress('验端点', 20 + 60.0 * min(verified, limit) / limit, '外网组', progress_lo, progress_hi)
    stats_record(global_sens_pass=sum(1 for n in passed if n.get('sens', 0) >= max(1, len(sens_idx) - 1)),
                 global_sens_total=len(passed), global_verified=verified)
    if not passed:
        select_node(GROUP_G_AUTO, GROUP_G)
        with _STATE_LOCK:
            st['global_pinned'] = ''
            st['global_backup'] = []
            save_state()
        log_error('pick_global', msg='验证了 %d 个节点都打不开外网通用站，%s 组已切回 %s' % (verified, GROUP_G, GROUP_G_AUTO))
        if verbose:
            print('验证了 %d 个节点都打不开外网通用站，%s 组已切回 %s。' % (verified, GROUP_G, GROUP_G_AUTO))
        return None
    chosen = passed[0]
    if by_speed and len(passed) > 1:
        _pick_progress('测吞吐', 82, '外网组', progress_lo, progress_hi)
        speed_n = min(3, len(passed))
        lanes_s = verify_lanes()
        if lanes_s:
            speed_batch = [(n, lanes_s[i]) for i, n in enumerate(passed[:min(speed_n, len(lanes_s))])]

            def _speed_one_g(n, lane):
                select_node(n['name'], lane[0])
                _, n['kbps'], _ = speed_via_proxy(speed_target(), max_bytes=1_500_000, timeout=10, port=lane[1])
                return n
            with ThreadPoolExecutor(max_workers=len(speed_batch)) as ex:
                futs = [ex.submit(_speed_one_g, n, lane) for n, lane in speed_batch]
                for f in futs:
                    f.result()
            for n in passed[:speed_n]:
                if verbose:
                    print('  吞吐 %-36s %5d KB/s' % (n['name'][:36], n.get('kbps', 0)))
        else:
            for si, n in enumerate(passed[:speed_n]):
                select_node(n['name'], GROUP_G)
                _, n['kbps'], _ = speed_via_proxy(speed_target(), max_bytes=1_500_000, timeout=10)
                if verbose:
                    print('  吞吐 %-36s %5d KB/s' % (n['name'][:36], n['kbps']))
                _pick_progress('测吞吐', 82 + 10.0 * (si + 1) / speed_n, '外网组', progress_lo, progress_hi)
        _pick_progress('测吞吐', 92, '外网组', progress_lo, progress_hi)
        # 偏好地区顺序优先（HK → TW → JP → SG → US）→ IP 敏感站通过项多优先 → 吞吐 → 延迟
        passed.sort(key=lambda x: (_region_rank(x['name'], prefer) if prefer else 0,
                                   -x.get('sens', 0), -x.get('kbps', 0), x['delay']))
        chosen = passed[0]
    select_node(chosen['name'], GROUP_G)
    with _STATE_LOCK:
        st['global_pinned'] = chosen['name']
        st['global_backup'] = [n['name'] for n in passed[1:3]]
        # 2026-12-25：把入选节点的验证结果写进 global_verify，首页/测试页的敏感站计数才跟优选一致
        if chosen.get('verify'):
            st['global_verify'] = verify_public(chosen['verify'])
        save_state()
    _pick_progress('全量复验', 100, '外网组', progress_lo, progress_hi)
    if verbose:
        extra = ('  备用：%s' % '、'.join('%s(%dKB/s)' % (b['name'][:18], b['kbps']) for b in passed[1:3] if 'kbps' in b)) if by_speed and len(passed) > 1 else ''
        print('外网组已固定节点：%s（%dms%s）%s  共验证 %d 个' % (chosen['name'], chosen['delay'],
              (', %d KB/s' % chosen['kbps']) if 'kbps' in chosen else '', extra, verified))
    return chosen


def pin_alive(name):
    """固定节点是否还在当前订阅里且内核判其存活。
    订阅刷新后节点名会变、旧节点会被整批剔除，旧固定名就成了死指向；
    2026-12-24 实测：09:10 订阅刷新把固定节点剔掉后，start 时无条件选回旧名，
    内核里 PROXY/AUTO 一直指着一个不存在的节点，代理实际断链。"""
    if not name:
        return False
    for n in all_nodes():
        if n['name'] == name:
            return bool(n['alive'])
    return False


def restore_pin(repair=True):
    """恢复固定节点；先校验固定名是否仍然存活，失效就退回自动选择并清掉固定记录，
    让调用方的 pick 环节重新优选一个（repair=False 时只退回、不指望后面重选）。
    2026-12-24 加：此前无条件选回旧名且忽略 select_node 的返回值，订阅刷新后
    固定节点被剔除即长期断链，界面还一直显示旧节点名。"""
    with _STATE_LOCK:
        st = state()
        cur = {k: (st.get(k) or '') for k in ('pinned', 'global_pinned')}
    got = ''
    touched = False
    for key, group, group_auto, label in (
            ('pinned', GROUP, GROUP_AUTO, 'AI 组'),
            ('global_pinned', GROUP_G, GROUP_G_AUTO, '外网组')):
        name = cur.get(key) or ''
        if not name:
            continue
        r = select_node(name, group)          # 先让内核实际选一次：all_nodes 缓存可能比内核旧
        # mihomo 对不存在的节点名返回 HTTP 200 + {'message': '...proxy not exist'}，不进 api() 的 error 分支，
        # 所以必须同时排除 'error' 与 'message' 两个键，否则失效固定名会被误判为成功、永远不会重选。
        if pin_alive(name) or select_ok(r):
            if key == 'pinned':
                got = name
            continue
        print('[固定节点] %s 固定节点 %r 已不在订阅里或不可用，退回 %s%s' % (
            label, name, group_auto, '（待重选）' if repair else ''))
        select_node(group_auto, group)
        with _STATE_LOCK:
            st[key] = ''
            save_state()
        touched = True
    return got


