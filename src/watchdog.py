@log_errors
def _failover_to_backup(group='ai', verbose=True):
    """C2 备用池秒切：主节点连续失败时，先逐个试优选时验证过的备用节点（同组同地区），
    切过去复验通过就直接固定，不再跑 1.5–2 分钟的整轮优选。
    备用也失败才返回 False，让调用方走 pick_best / pick_global 全量重选。
    2026-12-25 加：此前 st['backup'] / st['global_backup'] 只存不用，主节点一挂永远整轮重选。"""
    grp = GROUP if group == 'ai' else GROUP_G
    key_backup = 'backup' if group == 'ai' else 'global_backup'
    key_pinned = 'pinned' if group == 'ai' else 'global_pinned'
    key_bad = 'bad' if group == 'ai' else 'bad_global'
    with _STATE_LOCK:
        st = state()
        backups = [b for b in (st.get(key_backup) or []) if b]
        bad_now = dict(st.get(key_bad) or {})
    if not backups:
        return False
    try:
        r = api('GET', '/proxies/%s' % q(grp), timeout=10)
        allm = r.get('all') if isinstance(r, dict) else None
    except Exception as e:
        log_error('_failover_to_backup', e, '读取 %s 组成员失败' % grp)
        return False
    if not isinstance(allm, list):
        return False
    checks = verify_targets(group)
    cidx = core_indices(group, checks)
    lock = ai_lock_code() if group == 'ai' else ''
    # 备用只留还在组里的（订阅刷新后可能整批换名）；组里已消失的直接从备用表剔除
    usable = [b for b in backups if b in allm and b not in bad_now]
    dropped = [b for b in backups if b not in allm]
    if dropped:
        with _STATE_LOCK:
            st[key_backup] = usable
            save_state()
        if verbose:
            print('[备用切换] 剔除已不在组里的备用：%s' % '、'.join(dropped))
    if not usable:
        return False
    for name in usable:
        if not select_ok(select_node(name, None if group == 'ai' else GROUP_G)):
            with _STATE_LOCK:
                st.setdefault(key_bad, {})[name] = int(time.time())
                save_state()
            continue

        def _do_verify_b():
            r2 = verify_via_proxy(cidx, timeout=12, checks=checks,
                                  group='ai' if group == 'ai' else 'global')
            ok2 = node_ok_for_ai(r2, checks) if group == 'ai' else node_ok_for_global(r2, checks)
            # AI 组地区锁复核：备用节点优选时虽然按地区筛过，出口仍可能漂移，切之前按真实出口再卡一次
            if ok2 and group == 'ai' and lock and lock_mismatch(r2.get('_ai_geo_info') or {}, lock):
                ok2 = False
            return ok2, r2
        ok, res = _verify_cached(group, name, _do_verify_b)
        if ok:
            with _STATE_LOCK:
                st[key_pinned] = name
                st[key_backup] = [b for b in usable if b != name and b not in st.get(key_bad, {})]
                merged = dict(st.get('last_verify') or {})
                merged.update(verify_public(res))
                st['last_verify'] = merged
                st['claude_region'] = res.get('_claude', '')
                remember_geo(res, st)
                if group == 'ai':
                    remember_ai_geo(res, st)
                save_state()
                left = list(st[key_backup])
            if verbose:
                print('[备用切换] %s 主节点失败，已切到备用节点 %s（剩余备用：%s），跳过整轮优选。'
                      % ('AI 组' if group == 'ai' else '外网组', name,
                         '、'.join(left) if left else '无'))
            return True
        with _STATE_LOCK:
            st.setdefault(key_bad, {})[name] = int(time.time())
            save_state()
        if verbose:
            print('[备用切换] 备用节点 %s 复验不过，拉黑试下一个' % name)
    with _STATE_LOCK:
        st[key_backup] = []
        save_state()
    log_error('_failover_to_backup', msg='%s 备用节点全部失败，转整轮优选' % ('AI 组' if group == 'ai' else '外网组'))
    if verbose:
        print('[备用切换] 备用节点全部失败，转整轮优选。')
    return False


# ---------------------------------------------------------------- 熔断：真实流量失败快速切换
# 2026-12-27 实测：固定节点失联后，内核日志每分钟 100–200 条「[TCP] dial AI ... context deadline exceeded」，
# 而看门狗每 300 秒一轮、要连续 2 轮失败才切换 —— 这 10 分钟里每个 AI 请求都要先等满拨号超时才失败，
# 用户感受就是「代理很卡」。熔断线程只增量读内核日志：窗口内拨号失败的条数与涉及的目标站点数同时达标，
# 先经本机端口复核一次（有回包就不切），再走与看门狗相同的切换路径，把断流时间从分钟级压到十几秒。
# 纯函数 breaker_parse / breaker_should_trip / _tail_read / _watch_next_nap 由 tools/test_breaker.py 离线单测覆盖。
BREAKER_STEP = 2             # 秒；扫描内核日志增量的间隔
BREAKER_WINDOW = 30          # 秒；拨号失败统计窗口
BREAKER_MIN_FAILS = 6        # 窗口内至少多少条拨号失败
BREAKER_MIN_HOSTS = 3        # 且至少涉及多少个不同目标站点（单个站点自己挂了不算节点故障）
BREAKER_COOLDOWN = 120       # 秒；两次熔断切换的最短间隔，防抖
WATCH_RECHECK = 20           # 秒；看门狗 AI 组第 1 次失败后提前复查的间隔（第 2 次失败即可切换）
_BREAKER = {'pos': 0, 'events': [], 'trips': 0, 'last_trip': 0.0, 'last_reason': ''}
_LOG_TIME_RE = re.compile(r'^time="(\S+?)"')
_BREAKER_DIAL_RE = re.compile(r'level=warning msg="\[TCP\] dial (\S+) \(match [^)]*\) \S+ --> (.+?):\d+ error: (.*)"\s*$')
# 只统计「节点侧拨不通」类错误；「connection rejected」（规则/解析类拒绝）不代表节点故障，不计入
_BREAKER_ERR_RE = re.compile(r'deadline|i/o timeout|connection refused|reset by peer|no route|network is unreachable|EOF|broken pipe', re.I)


def breaker_parse(line):
    """解析一行内核日志：受监控组（AI / 外网组）的节点拨号失败返回 (组, 目标主机)，否则返回 None。"""
    m = _BREAKER_DIAL_RE.search(line)
    if not m:
        return None
    grp = {GROUP: 'ai', GROUP_G: 'global'}.get(m.group(1))
    if not grp or not _BREAKER_ERR_RE.search(m.group(3)):
        return None
    return grp, m.group(2).strip('[]')


def log_time(line, now=None):
    """取内核日志行自带的时间戳（epoch 秒）；没有或无法解析时返回 None，调用方按当前时间处理。"""
    m = _LOG_TIME_RE.match(line)
    if not m:
        return None
    s = m.group(1).replace('Z', '+00:00')
    # mihomo 会输出纳秒级小数秒（9 位），Python 3.9/3.10 的 fromisoformat 只认 3/6 位：截到 6 位再解析
    dot = s.find('.')
    tz = s.find('+', dot) if dot >= 0 else -1
    if dot >= 0 and tz > dot and tz - dot > 7:
        s = s[:dot + 7] + s[tz:]
    try:
        d = datetime.datetime.fromisoformat(s)
    except ValueError:
        return None
    if d.tzinfo is None:
        return d.timestamp()        # 无时区标记按本地时间
    return d.timestamp()


def breaker_should_trip(events, now=None, window=BREAKER_WINDOW, min_fails=BREAKER_MIN_FAILS,
                        min_hosts=BREAKER_MIN_HOSTS, group='ai'):
    """events 元素形如 (时间戳, 组, 目标主机)。窗口内该组的失败条数与不同目标站点数同时达标才返回 True。"""
    now = time.time() if now is None else now
    recent = [h for t, g, h in events if g == group and now - t <= window]
    return len(recent) >= min_fails and len(set(recent)) >= min_hosts


def _tail_read(path, st):
    """从 st['pos'] 起增量读文件新内容并推进读位。文件被轮转/截断（变小）时从头重读；
    末尾不足一行的残片不推进读位，留给下一次读完再解析。纯文件操作，不碰内核。"""
    try:
        size = os.path.getsize(path)
    except OSError:
        st['pos'] = 0
        return ''
    if size < st['pos']:
        st['pos'] = 0
    if size == st['pos']:
        return ''
    with open(path, 'rb') as f:
        f.seek(st['pos'])
        data = f.read(size - st['pos'])
    cut = data.rfind(b'\n')
    if cut < 0:
        return ''
    st['pos'] += cut + 1
    return data[:cut + 1].decode('utf-8', 'replace')


def _watch_next_nap(fails, interval, recheck=None):
    """看门狗下一轮的等待秒数：AI 组刚失败 1 次时不等整轮间隔，提前复查一次，第 2 次失败即可切换。"""
    recheck = WATCH_RECHECK if recheck is None else recheck
    return min(interval, recheck) if fails == 1 else interval


@log_errors
def _recover_group(group, clear_pinned=False, verbose=True, tag='看门狗'):
    """节点切换的唯一入口（看门狗与熔断共用）：固定节点拉黑（或清除）→ 备用池秒切 → 备用全灭才整轮优选。
    调用方必须已持有 _busy 锁，并在 finally 里 _free()。"""
    key_pinned = 'pinned' if group == 'ai' else 'global_pinned'
    key_bad = 'bad' if group == 'ai' else 'bad_global'
    with _STATE_LOCK:
        st = state()
        pinned = st.get(key_pinned) or ''
        if clear_pinned:
            st[key_pinned] = ''
        elif pinned:
            # 出口地区不符同样落黑名单：不清黑名单就会每轮都被选中重验一遍（延迟最低，排在最前）
            st.setdefault(key_bad, {})[pinned] = int(time.time())
        save_state()
    # 备用池秒切：备用里还有验证过的节点就先切备用（秒级），全灭才整轮优选
    if _failover_to_backup(group, verbose=verbose):
        return True
    print('[%s] %s备用节点不可用，重新优选节点…' % (tag, 'AI 组' if group == 'ai' else '外网组'))
    if group == 'ai':
        res = pick_best(verbose=verbose)
    else:
        res = pick_global(verbose=verbose)
    if res is None:
        log_error('_recover_group', msg='%s 整轮优选未选出可用节点' % ('AI 组' if group == 'ai' else '外网组'))
    return True


def _breaker_confirm_up(group):
    """熔断前复核：让内核按触发故障的那个组当前节点测一次延迟（/proxies/<组>/delay），
    拿到延迟值即视为该组节点仍通（避免误切）。不用普通代理请求：规则可能把测试域名分到别的组。"""
    try:
        if group == 'ai':
            url = cfg().get('test_url') or 'https://www.gstatic.com/generate_204'
        else:
            tg = verify_targets('global')
            url = tg[0][1] if tg else 'https://www.google.com/generate_204'
        r = api('GET', '/proxies/%s/delay?url=%s&timeout=8000' % (q(GROUP if group == 'ai' else GROUP_G), q(url)), timeout=15)
    except Exception as e:
        log_error('_breaker_confirm_up', e, '熔断前复核请求失败（%s）' % group)
        return False
    return 'delay' in r


@log_errors
def _breaker_loop(step=None, verbose=True):
    """熔断守护线程：每 BREAKER_STEP 秒增量读内核日志，按窗口统计 AI 组 / 外网组的节点拨号失败。
    达标且不在冷却期、没有别的长操作在跑 → 复核仍不通 → 立即切换节点。内核未运行或日志级别为 silent 时静默。"""
    step = step or BREAKER_STEP
    while True:
        time.sleep(step)
        try:
            c = cfg()     # 内存缓存，无 I/O
            if (not c.get('breaker', True)) or c.get('log_level', 'info') == 'silent':
                _BREAKER['events'] = []
                _tail_read(LOG_PATH, _BREAKER)   # 仍然推进读位：内核停过再启动后不补读旧日志
                continue
            now = time.time()
            for line in _tail_read(LOG_PATH, _BREAKER).splitlines():
                ev_ = breaker_parse(line)
                if not ev_:
                    continue
                ts = log_time(line)
                if ts is not None and now - ts > BREAKER_WINDOW:
                    continue        # 日志自带时间已出窗口（控制台重启后补读的旧日志、长操作期间积压的日志）：不计
                _BREAKER['events'].append((now if ts is None else ts,) + ev_)
            ev = _BREAKER['events']
            cut = now - BREAKER_WINDOW
            while ev and ev[0][0] < cut:
                ev.pop(0)
            if not ev:
                continue        # 窗口内没有拨号失败：不查内核状态（省掉每 2 秒一次 /version 请求）
            if not is_running():
                ev[:] = []
                continue
            if now - _BREAKER['last_trip'] < BREAKER_COOLDOWN or BUSY['op']:
                continue
            trip = next((g for g in ('ai', 'global') if breaker_should_trip(ev, now, group=g)), '')
            if not trip or not _busy('breaker'):
                continue
            try:
                ev[:] = []      # 无论复核结果如何都清空本轮证据：复核请求本身也会产生失败日志
                if _breaker_confirm_up(trip):
                    if verbose:
                        print('[熔断] %s 组短时间内多次拨号失败，但复核已有回包，不切换' % ('AI' if trip == 'ai' else '外网'))
                    continue
                _BREAKER['trips'] += 1
                _BREAKER['last_trip'] = now
                _BREAKER['last_reason'] = trip
                print('[熔断] %s 组 %d 秒内拨号连续失败且复核不通，立即切换节点' % ('AI' if trip == 'ai' else '外网', BREAKER_WINDOW))
                _recover_group(trip, verbose=verbose, tag='熔断')
            finally:
                _free()
        except Exception as e:
            log_error('_breaker_loop', e, '熔断循环异常')
            if verbose:
                print('[熔断] 异常：', e)


@log_errors
def watchdog(interval=None, verbose=True):
    """后台看门狗：每 interval 秒对当前固定节点做一次端点验证，连续失败就重新优选；外网组隔轮验一次。
    2026-12-24 修两点：一是原先 AI 轻探测成功就 continue，外网组隔轮验证永远轮不到（watch_global_ok 长期停更）；
    二是订阅刷新把固定节点删掉后要等探测失败两次才重选；现在每轮先核对固定节点是否还在组内，失效立即重选。"""
    interval = interval or int(cfg().get('watch_interval', 300))
    fails = 0
    gfails = 0
    rounds = 0
    nap = interval
    while True:
        time.sleep(nap)
        try:
            interval = int(cfg().get('watch_interval', 300)) or 300
            nap = interval
            if not is_running() or BUSY['op']:
                continue
            rounds += 1

            # 0. 固定节点成员核对：订阅刷新/热重载后旧固定名可能已不在组里（select_node 指向不存在的节点，
            #    探测结果不能代表真实链路）→ 当轮直接重选，不等连续失败两次。
            repin_ai = False
            repin_g = False
            with _STATE_LOCK:
                st0 = state()
                pg = st0.get('pinned') or ''
                gg = st0.get('global_pinned') or ''
            if pg:
                r = api('GET', '/proxies/%s' % q(GROUP), timeout=10)
                allm = r.get('all') if isinstance(r, dict) else None
                if isinstance(allm, list) and pg not in allm:
                    repin_ai = True
                    log_error('watchdog', msg='AI 固定节点 %r 已不在 %s 组成员里，立即重选' % (pg, GROUP))
                    if verbose:
                        print('[看门狗] %s AI 固定节点 %r 已不在 %s 组成员里（订阅已变），立即重选'
                              % (time.strftime('%H:%M:%S'), pg, GROUP))
                else:
                    # 固定节点对账：state 里的 pinned 与内核实际选中（now）不一致时以内核为准。
                    # 2026-12-25 实测：手工改 state 的 pinned 后内核仍停在旧节点，面板显示 pinned、
                    # 实际流量走 now，两边长期背离，看门狗却拿 pinned 的名字报「出口不符」。
                    kp = (r.get('now') if isinstance(r, dict) else '') or ''
                    if kp and kp != pg and isinstance(allm, list) and kp in allm:
                        with _STATE_LOCK:
                            st0['pinned'] = kp
                            save_state()
                        if verbose:
                            print('[看门狗] %s 固定节点记录 %r 与内核实际 %r 不一致，按内核回写'
                                  % (time.strftime('%H:%M:%S'), pg, kp))
                        pg = kp
            if gg:
                r = api('GET', '/proxies/%s' % q(GROUP_G), timeout=10)
                allm = r.get('all') if isinstance(r, dict) else None
                if isinstance(allm, list) and gg not in allm:
                    repin_g = True
                    log_error('watchdog', msg='外网组固定节点 %r 已不在 %s 组成员里，立即重选' % (gg, GROUP_G))
                    if verbose:
                        print('[看门狗] %s 外网组固定节点 %r 已不在 %s 组成员里（订阅已变），立即重选'
                              % (time.strftime('%H:%M:%S'), gg, GROUP_G))
                else:
                    # 外网组同样对账：state 的 global_pinned 与内核实际选中不一致时以内核为准
                    kp = (r.get('now') if isinstance(r, dict) else '') or ''
                    if kp and kp != gg and isinstance(allm, list) and kp in allm:
                        with _STATE_LOCK:
                            st0['global_pinned'] = kp
                            save_state()
                        if verbose:
                            print('[看门狗] %s 外网组固定节点记录 %r 与内核实际 %r 不一致，按内核回写'
                                  % (time.strftime('%H:%M:%S'), gg, kp))
                        gg = kp

            # ---- AI 组 ----
            ai_ok = False
            cnote = ''
            exit_bad = False
            if not repin_ai:
                checks_ai = verify_targets('ai')
                cidx_ai = core_indices('ai', checks_ai)
                # 轻探测：打 core 里的 204 类端点（毫秒级），节点活着就不惊动；全套验证只在疑似故障时跑
                # （2026-12-15 主人定：面板验证不要一直跑，免得每 5 分钟都去敲各个 AI 站点的门）
                qi = next((i for i, t in enumerate(checks_ai) if '204' in t[1] or 'gstatic' in t[1]), 0)
                quick = verify_via_proxy([qi], timeout=12, checks=checks_ai)
                # 轻探测只证明「通网」，不证明出口国别。地区锁开启时每轮再用 chatgpt.com trace
                # 复核一次当前固定节点的真实出口：2026-12-25 实测节点名写 US、出口却是 SG 时，
                # 204 与 claude.ai 都照过，节点被判健康、永远不会被换掉，AI 站点地区限制持续报错。
                # verify_via_proxy 打 204 的同时已带回 _ai_geo_info，这里只是多读一次结果，不额外发请求。
                lock_code = ai_lock_code()
                if lock_code:
                    qgi = quick.get('_ai_geo_info') or {}
                    if lock_mismatch(qgi, lock_code):
                        exit_bad = True
                        if verbose:
                            print('[看门狗] %s 固定节点 %r 真实出口 %s，与地区锁 %s 不符，立即重选' % (
                                time.strftime('%H:%M:%S'), st0.get('pinned') or '', exit_country(qgi), lock_code))
                if quick.get(checks_ai[qi][0], (0, 0))[0]:
                    # 轻探测只证明「通网」；地区被拒 / 被 Cloudflare 拦的节点 204 也照样过，所以每轮再补一次 claude.ai 探测
                    cr = ''
                    if any('claude.ai' in t[1] for t in checks_ai):
                        cr, cnote, _, _ = anthropic_probe(opener_proxy(), 12)
                    if cr not in ('region', 'challenge') and not exit_bad:
                        fails = 0
                        with _STATE_LOCK:
                            st = state()
                            st['claude_region'] = cr
                            st['watch_last_ok'] = int(time.time())
                            remember_ai_geo(quick, st)
                            save_state()
                        ai_ok = True
                if not ai_ok and not exit_bad:
                    res = verify_via_proxy(cidx_ai, timeout=12, checks=checks_ai)
                    if node_ok_for_ai(res, checks_ai):
                        fails = 0
                        with _STATE_LOCK:
                            st = state()
                            # 这里只测了 core 子集：合并进旧结果，别冲掉非判定项
                            merged = dict(st.get('last_verify') or {})
                            merged.update(verify_public(res))
                            st['last_verify'] = merged
                            st['claude_region'] = res.get('_claude', '')
                            remember_geo(res, st)
                            remember_ai_geo(res, st)
                            st['watch_last_ok'] = int(time.time())
                            save_state()
                        ai_ok = True
                    else:
                        fails += 1
                        cnote = res.get('_claude_note') or cnote
                        if fails >= 2:
                            log_error('watchdog', msg='AI 组当前节点连续 %d 次验证失败' % fails)
                        if verbose:
                            print('[看门狗] %s 当前节点验证失败（第 %d 次）：%s%s%s' % (
                                time.strftime('%H:%M:%S'), fails,
                                '  '.join('%s=%s' % (checks_ai[i][0], res.get(checks_ai[i][0], (0, 0))[0]) for i in cidx_ai),
                                ('  ← Claude ' + cnote) if cnote else '',
                                '  （连续两次将自动重选）' if fails >= 2 else ''))
            # AI 组刚失败 1 次：不等下一整轮，WATCH_RECHECK 秒后提前复查；第 2 次失败即可切换
            nap = _watch_next_nap(fails, interval)
            if (repin_ai or exit_bad or fails >= 2) and _busy('watchdog'):
                try:
                    _recover_group('ai', clear_pinned=repin_ai, verbose=verbose, tag='看门狗')
                    fails = 0
                    nap = interval
                finally:
                    _free()

            # ---- 外网组：隔轮验证；固定名失效当轮立即重选 ----
            if repin_g and _busy('watchdog'):
                try:
                    with _STATE_LOCK:
                        st = state()
                        st['global_pinned'] = ''
                        save_state()
                    print('[看门狗] 重新优选外网组节点…')
                    pick_global(verbose=verbose)
                    gfails = 0
                finally:
                    _free()
            elif rounds % 2 == 0 and not BUSY['op']:
                tv_g = verify_targets('global')
                gres = verify_via_proxy(core_indices('global', tv_g), timeout=12, checks=tv_g, group='global')
                with _STATE_LOCK:
                    st = state()
                    gv = dict(st.get('global_verify') or {})
                    gv.update({k: list(v) for k, v in gres.items()})   # 只测了 core 子集：合并，别冲掉非判定项
                    st['global_verify'] = gv
                    if node_ok_for_global(gres, tv_g):
                        gfails = 0
                        st['watch_global_ok'] = int(time.time())
                    else:
                        gfails += 1
                    save_state()
                if gfails:
                    if gfails >= 2:
                        log_error('watchdog', msg='外网组当前节点连续 %d 次验证失败' % gfails)
                    if verbose:
                        print('[看门狗] 外网组当前节点验证失败（第 %d 次）：%s' % (gfails,
                              '  '.join('%s=%s' % (tv_g[i][0], gres.get(tv_g[i][0], (0, 0))[0]) for i in core_indices('global', tv_g))))
                    if gfails >= 2 and _busy('watchdog'):
                        try:
                            _recover_group('global', verbose=verbose, tag='看门狗')
                            gfails = 0
                        finally:
                            _free()
        except Exception as e:
            log_error('watchdog', e, '看门狗异常')
            if verbose:
                print('[看门狗] 异常：', e)


