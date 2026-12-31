# ---------------------------------------------------------------- 命令

@log_errors
def cmd_start(pick=True):
    c = cfg()
    if not os.path.exists(CORE):
        print('内核不存在，先运行 setup')
        log_error('cmd_start', msg='内核不存在，无法启动：%s' % CORE)
        return False
    if is_running():
        print('内核已在运行（pid %d）' % read_pid())
    else:
        if not c['subs'] or not any(os.path.exists(os.path.join(SUBS, s['name'] + '.yaml')) for s in c['subs'] if s.get('enabled', True)):
            print('没有订阅缓存，先拉一次订阅...')
            if not cmd_sub_update():
                print('订阅拉取失败：检查网络，或 sub add <url> 手动添加')
                log_error('cmd_start', msg='没有订阅缓存且订阅拉取失败，无法启动')
                return False
        if not ensure_core():
            print('内核缺失且下载失败：检查网络后重试，或手动运行 setup')
            log_error('cmd_start', msg='内核缺失且下载失败')
            return False
        ensure_geo()
        conf = build_core_config()
        if not validate_config():
            log_error('cmd_start', msg='配置校验失败，无法启动')
            return False
        print('配置已生成：%d 条规则，%d 个订阅源，代理端口 %d' % (len(conf['rules']), len(conf['proxy-providers']), c['port']))
        pid = launch_detached()
        os.makedirs(RUN, exist_ok=True)
        with open(PID_PATH, 'w', encoding='utf-8') as f:
            f.write(str(pid))
        if not wait_ready(45):
            print('内核没有在 45s 内就绪，看日志：', LOG_PATH)
            print(tail_log(20))
            log_error('cmd_start', msg='内核 45s 内未就绪（pid=%s）' % pid)
            return False
        print('内核已启动（pid %d）' % pid)
        time.sleep(1.0)
    # 2026-12-24：内核已在运行时也要核对固定节点是否还在订阅里（订阅可能刚刷新过）
    restore_pin()
    if pick:
        with _STATE_LOCK:
            has_ai_pin = bool(state().get('pinned'))
            has_g_pin = bool(state().get('global_pinned'))
        if not has_ai_pin:
            pick_best()
        if not has_g_pin:
            pick_global()
    cmd_status()
    return True


def tail_log(n=30, path=None):
    try:
        with open(path or LOG_PATH, 'rb') as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 60000))
            lines = f.read().decode('utf-8', 'replace').splitlines()
        return '\n'.join(lines[-n:])
    except Exception:
        return ''


def cmd_status():
    c = cfg()
    v = api('GET', '/version', timeout=3)
    running = 'version' in v and pid_alive(read_pid())
    print('状态：%s' % ('运行中' if running else '未运行'))
    if not running:
        return running
    print('  内核版本：%s   pid：%d' % (v.get('version', '?'), read_pid()))
    print('  代理地址：http://127.0.0.1:%d  （HTTP 与 SOCKS5 同端口）' % c['port'])
    print('  控制 API：http://127.0.0.1:%d' % c['api_port'])
    now, grp = current_selection()
    print('  %s 组当前：%s' % (GROUP, now or '?'))
    gnow, _ = current_selection(GROUP_G)
    print('  %s 组当前：%s' % (GROUP_G, gnow or '?'))
    nodes = all_nodes()
    alive = [n for n in nodes if n['alive']]
    print('  节点：%d 个，存活 %d 个（已测速）' % (len(nodes), len(alive)))
    st = state()
    if st.get('pinned'):
        print('  固定节点：%s' % st['pinned'])
    if st.get('global_pinned'):
        print('  外网组固定节点：%s' % st['global_pinned'])
    if st.get('last_verify'):
        print('  最近验证：' + '  '.join('%s=%s(%sms)' % (k, v[0], v[1]) for k, v in st['last_verify'].items()))
    try:
        with open(PID_PATH) as f:
            age = int(time.time() - os.path.getmtime(PID_PATH))
        print('  运行时长：%d 分 %d 秒' % (age // 60, age % 60))
    except Exception:
        pass
    return running


def cmd_stop():
    with _STATE_LOCK:
        st = state()
        sysproxy_on = st.get('sysproxy') == 'on'
    if sysproxy_on:
        en, sv, _, _ = sysproxy_info()
        if en and sv == '127.0.0.1:%d' % cfg()['port']:
            cmd_sysproxy('off')
            print('  （全局接管已随之关闭，否则浏览器会断网）')
        with _STATE_LOCK:
            st['sysproxy'] = 'off'
            save_state()
    if is_running():
        stop_core()
        print('内核已停止。')
    else:
        print('内核本来就没在运行。')
    return True


def cmd_restart():
    stop_core()
    time.sleep(1)
    return cmd_start()


@log_errors
def cmd_reload(pick=True):
    """重新生成配置并让运行中的内核热重载（PUT /configs?force=true）；保留当前固定节点。
    2026-12-24：固定节点被订阅刷新删掉时，restore_pin 会清掉固定记录；pick=True 时随后
    自动重选（AI 组走 pick_best 的 US 锁 + 真实出口复核，外网组走 pick_global），
    不再停在 AUTO 等主人手动选。调用方都在后台 job / CLI 里，重选耗时不影响界面请求。"""
    conf = build_core_config()
    if not validate_config():
        log_error('cmd_reload', msg='配置校验失败，未热重载')
        return False
    if not is_running():
        print('配置已生成：%d 条规则（内核未运行，start 时生效）' % len(conf['rules']))
        return True
    rr = api('PUT', '/configs?force=true', {'path': CORE_CFG}, timeout=30)
    if isinstance(rr, dict) and rr.get('error'):
        print('热重载失败：', rr)
        log_error('cmd_reload', msg='内核热重载失败：%s' % rr)
        return False
    time.sleep(0.5)
    n = len((api('GET', '/rules') or {}).get('rules', []))
    restore_pin()
    if pick:
        with _STATE_LOCK:
            has_ai_pin = bool(state().get('pinned'))
            has_g_pin = bool(state().get('global_pinned'))
        if not has_ai_pin:
            pick_best()
        if not has_g_pin:
            pick_global()
    print('热重载完成：%d 条规则（内核已载入 %d 条），%d 个订阅源，当前节点 %s / 外网组 %s' % (
        len(conf['rules']), n, len(conf['proxy-providers']), current_selection()[0], current_selection(GROUP_G)[0]))
    return True


def cmd_test(top=6, do_global=True):
    if not is_running():
        print('内核没在运行，先 start')
        return False
    print('全节点测速（≤8 并发，超时 5s）...')
    t0 = time.time()
    try:
        _pick_progress('测延迟', 0, 'AI 组')
        chosen = pick_best(top=top, progress_lo=0, progress_hi=65 if do_global else 100)
        if do_global:
            print('外网组优选...')
            pick_global(progress_lo=65, progress_hi=100)
            # 自动清理：这轮全量测速新剔除的失效节点，热重载一次让内核不再加载它们（不重选，保留固定节点）
            try:
                with _STATE_LOCK:
                    st = state()
                    pending = bool(st.get('dead_prune_pending'))
                    if pending:
                        st['dead_prune_pending'] = False
                        save_state()
                if pending:
                    print('[自动清理] 热重载配置，剔除失效节点…')
                    cmd_reload(pick=False)
            except Exception as e:
                print('[自动清理] 热重载失败（忽略）：%s' % e)
                log_error('cmd_test', e, '自动清理热重载失败')
        print('用时 %.0fs' % (time.time() - t0))
        return chosen is not None
    finally:
        _pick_progress('', 0)


def cmd_nodes(filter_alive=False, limit=200):
    if not is_running():
        print('内核没在运行，先 start')
        return False
    nodes = all_nodes()
    nodes.sort(key=lambda x: (not x['alive'], x['delay'] or 99999))
    if filter_alive:
        nodes = [n for n in nodes if n['alive']]
    now, _ = current_selection()
    print('%-4s %-40s %-10s %6s  %s' % ('', '节点', '类型', '延迟', '订阅'))
    for n in nodes[:limit]:
        mark = '▶' if n['name'] == now else ' '
        print('%-4s %-40s %-10s %6s  %s' % (mark, n['name'][:40], n['type'], n['delay'] if n['delay'] else '-', n['provider']))
    print('共 %d 个节点，显示 %d 个。' % (len(nodes), min(limit, len(nodes))))
    return True


def cmd_select(name, group=None):
    if not is_running():
        print('内核没在运行，先 start')
        return False
    group = group or GROUP
    r = select_node(name, group)
    if not select_ok(r):
        print('切换失败：', r)
        return False
    close_all_connections()
    if group == GROUP_G:
        tv_g = verify_targets('global')
        with _STATE_LOCK:
            st = state()
            st['global_pinned'] = name
            save_state()
        res = verify_via_proxy(core_indices('global', tv_g), timeout=12, checks=tv_g, group='global')
        print('外网组已固定：%s   %s' % (name, '  '.join('%s=%s' % (tv_g[i][0].split(' ')[0], res.get(tv_g[i][0], (0, 0))[0]) for i in core_indices('global', tv_g))))
        return True
    tv_a = verify_targets('ai')
    with _STATE_LOCK:
        st = state()
        st['pinned'] = name
        save_state()
    res = verify_via_proxy(core_indices('ai', tv_a), timeout=12, checks=tv_a)
    print('已固定：' + '%s   %s' % (name, '  '.join('%s=%s' % (tv_a[i][0].split(' ')[0], res.get(tv_a[i][0], (0, 0))[0]) for i in core_indices('ai', tv_a))))
    print('出口地区：%s' % (res.get('_geo') or ''))
    with _STATE_LOCK:
        _st_ai = state()
        remember_ai_geo(res, _st_ai)
        save_state()
    if '_claude' in res:
        print('Claude 网页可用性：%s %s' % (CLAUDE_TEXT.get(res.get('_claude', ''), res.get('_claude')), res.get('_claude_note') or ''))
    return True


def cmd_env():
    c = cfg()
    px = 'http://127.0.0.1:%d' % c['port']
    print('# PowerShell（当前窗口临时生效）')
    print("$env:HTTP_PROXY='%s'; $env:HTTPS_PROXY='%s'" % (px, px))
    print('# CMD')
    print('set HTTP_PROXY=%s\nset HTTPS_PROXY=%s' % (px, px))
    print('# Git')
    print("git config --global http.proxy %s  (只对 github.com：加 http.https://github.com.proxy)" % px)
    print('# 应用里填：HTTP 代理 %s   SOCKS5 代理 127.0.0.1:%d' % (px, c['port']))
    return True


def _probe_matrix(items, opener, timeout=8, want_chain=False):
    """并发探测一组 URL；返回 {名称: (code, ms, chain)}。"""
    out = {}

    def one(item):
        name, url = item[0], item[1]
        code, ms = http_code(opener, url, timeout)
        if not code:
            # 一次失败不算数（实测百度经代理偶发 11ms 瞬断），重试一次
            time.sleep(0.4)
            code, ms = http_code(opener, url, timeout)
        chain = ''
        if want_chain and code:
            host = (urllib.parse.urlsplit(url).hostname or '').removeprefix('www.')
            chain = verify_chain_via_log(host, timeout=3)
        out[name] = (code, ms, chain)
    with ThreadPoolExecutor(max_workers=4) as ex:
        list(ex.map(one, items))
    return out


def speed_via_proxy(url, max_bytes=3_000_000, timeout=20, port=None):
    """经代理读最多 max_bytes，返回 (字节, KB/s, 毫秒)。"""
    t0 = time.time()
    # 测速要数「实际搬了多少字节」，所以去掉 Accept-Encoding：带 gzip 时数到的是压缩后字节，和原始吞吐对不上
    hdr = {k: v for k, v in PROBE_HDR.items() if k != 'Accept-Encoding'}
    try:
        req = urllib.request.Request(url, headers=hdr)
        deadline = t0 + timeout
        with opener_proxy(port).open(req, timeout=timeout) as r:
            n = 0
            while n < max_bytes:
                if time.time() >= deadline:
                    break
                b = r.read(65536)
                if not b:
                    break
                n += len(b)
        ms = int((time.time() - t0) * 1000)
        return n, int(n / 1024 / max(0.001, ms / 1000)), ms
    except Exception:
        return 0, 0, int((time.time() - t0) * 1000)


# ---------------------------------------------------------------- 系统代理（可选，显式开启）

INET_KEY = r'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
BYPASS = 'localhost;127.*;192.168.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;<local>;scnet.cn;teleai.com.cn;xunfei.cn;skillpie.cn;deepseek.com;deepseek.cn;moonshot.cn;bigmodel.cn;zhipuai.cn;chatglm.cn;minimaxi.com;minimax.chat;minimax.cn;stepfun.com;baichuan-ai.com;01.ai;xfyun.cn;iflytek.com;volces.com;doubao.com;aliyuncs.com;aliyun.com;baidu.com;jianying.com;museailab.com;museai.cc;musedam.cc;musetransfer.com;muselink.cc;tezign.com'


def _run_capture(cmd, timeout=15):
    """跑一个系统命令，按 GBK/UTF-8 容错解码 stdout（netstat/tasklist 在中文 Windows 输出 GBK）。"""
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=0x08000000)
        raw = out.stdout or b''
        try:
            return raw.decode('utf-8')
        except UnicodeDecodeError:
            return raw.decode('gbk', 'replace')
    except Exception:
        return ''


_PORT_OWNER_CACHE = {}


def port_owner(port):
    """谁在 127.0.0.1:port 监听 → '进程名(pid)'；查不到返回 ''。
    结果缓存 5 秒：netstat + tasklist 要 ~0.18s，而 /api/status 每次都会问，缓存后状态接口不再被拖慢。"""
    now = time.time()
    hit = _PORT_OWNER_CACHE.get(port)
    if hit and now - hit[0] < 5:
        return hit[1]
    ans = ''
    # 2026-12-25 性能：先问 iphlpapi.GetExtendedTcpTable（本机实测 0.14ms，netstat+tasklist 60ms）。
    # 拿不到再退回 netstat，行为与原来完全一致。
    pid = _listen_pid_fast(port)
    if not pid:
        for ln in _run_capture(['netstat', '-ano', '-p', 'TCP']).splitlines():
            parts = ln.split()
            if len(parts) >= 5 and parts[0].upper() == 'TCP' and parts[3].upper() == 'LISTENING':
                if parts[1].endswith(':%d' % port) and (parts[1].startswith('127.0.0.1:') or parts[1].startswith('0.0.0.0:') or parts[1].startswith('[::]:')):
                    pid = parts[4]
                    break
    if pid:
        pname = _proc_name(pid)
        ans = ('%s(pid %s)' % (pname, pid)) if pname else ('pid %s' % pid)
    _PORT_OWNER_CACHE[port] = (now, ans)
    return ans


def _proc_name(pid):
    """PID → 进程名；查不到返回 ''。OpenProcess 一次即可，不再起 tasklist 子进程。"""
    try:
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        h = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not h:
            return ''
        try:
            buf = ctypes.create_unicode_buffer(260)
            size = ctypes.c_ulong(len(buf))
            if ctypes.windll.kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return buf.value.rsplit('\\', 1)[-1]
            return ''
        finally:
            ctypes.windll.kernel32.CloseHandle(h)
    except Exception:
        return ''


def _listen_pid_fast(port):
    """127.0.0.1/0.0.0.0/[::]:port 的监听 PID，走 iphlpapi 一次拿全表（实测 0.14ms）。
    失败或不支持时返回 ''，调用方退回 netstat 解析。"""
    try:
        iphlp = ctypes.windll.iphlpapi
        size = ctypes.c_ulong(0)
        iphlp.GetExtendedTcpTable(None, ctypes.byref(size), False, 2, 3, 0)   # AF_INET, TCP_TABLE_OWNER_PID_LISTENER
        if not size.value:
            return ''
        buf = ctypes.create_string_buffer(size.value)
        if iphlp.GetExtendedTcpTable(buf, ctypes.byref(size), False, 2, 3, 0) != 0:
            return ''
        n = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ulong))[0]
        base = ctypes.addressof(buf) + ctypes.sizeof(ctypes.c_ulong)
        # MIB_TCPROW_OWNER_PID：dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid（各 4 字节）
        ROW = ctypes.c_ulong * 6
        for i in range(n):
            row = ROW.from_address(base + i * ctypes.sizeof(ROW))
            lport = ((row[2] & 0xFF) << 8) | ((row[2] >> 8) & 0xFF)      # 端口按网络字节序存放
            if lport == int(port):
                return str(row[5])
        return ''
    except Exception:
        return ''


def sysproxy_info():
    """读 HKCU Internet Settings → (enabled, server, owner, override)。"""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY) as k:
            en, _ = winreg.QueryValueEx(k, 'ProxyEnable')
            try:
                sv, _ = winreg.QueryValueEx(k, 'ProxyServer')
            except OSError:
                sv = ''
            try:
                ov, _ = winreg.QueryValueEx(k, 'ProxyOverride')
            except OSError:
                ov = ''
    except Exception:
        return False, '', '', ''
    owner = ''
    m = re.search(r'(?:^|;)(\d+\.\d+\.\d+\.\d+):(\d+)', sv or '')
    if en and m and m.group(1) == '127.0.0.1':      # 系统代理关闭时没必要查监听者（省掉每次 netstat）
        owner = port_owner(int(m.group(2)))
    return bool(en), sv or '', owner, ov or ''


def is_running_as_admin():
    """判断当前进程是否以管理员权限运行（TUN 模式需要）。"""
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def _inet_refresh():
    """通知 WinINET 设置已变（浏览器等立即生效）。"""
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, None, 0)   # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(0, 37, None, 0)   # INTERNET_OPTION_REFRESH
    except Exception:
        pass


def cmd_sysproxy(action='status'):
    """可选功能：把系统代理指到本工具（浏览器/桌面应用全局走核心；规则保证国内站点仍 DIRECT）。"""
    import winreg
    en, sv, owner, ov = sysproxy_info()
    if action == 'status':
        print('系统代理：%s  → %s %s' % ('开' if en else '关', sv or '(空)', ('  进程：%s' % owner) if owner else ''))
        with _STATE_LOCK:
            recorded = state().get('sysproxy') or 'off'
        print('本工具记录：sysproxy=%s' % recorded)
        return True
    if action == 'on':
        if not is_running():
            print('内核没在运行，先 start')
            return False
        px = '127.0.0.1:%d' % cfg()['port']
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, 'ProxyServer', 0, winreg.REG_SZ, px)
            winreg.SetValueEx(k, 'ProxyOverride', 0, winreg.REG_SZ, BYPASS)
            winreg.SetValueEx(k, 'ProxyEnable', 0, winreg.REG_DWORD, 1)
        _inet_refresh()
        with _STATE_LOCK:
            st = state()
            st['sysproxy'] = 'on'
            st['sysproxy_prev'] = sv if (en and not sv.startswith('127.0.0.1:%d' % cfg()['port'])) else ''
            save_state()
        print('系统代理已指向 %s（全局接管：浏览器 / 桌面应用都经核心；国内站点按规则仍 DIRECT）。' % px)
        print('之前是：%s %s' % ('开 → ' + sv if en else '关', ('（' + owner + '）') if owner else ''))
        print('关闭：python aiproxy.py sysproxy off')
        return True
    if action == 'off':
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, 'ProxyEnable', 0, winreg.REG_DWORD, 0)
        _inet_refresh()
        with _STATE_LOCK:
            st = state()
            st['sysproxy'] = 'off'
            save_state()
        print('系统代理已关闭（ProxyEnable=0）。')
        return True
    print('用法：sysproxy on | off | status')
    return False


# ---------------------------------------------------------------- 实测矩阵

def cmd_check(quick=True):
    """实测矩阵：国内站点 直连/经代理（应走 DIRECT）；AI 站点 直连/经代理（直连打不开、经代理有回包）；
    经代理下载速度；系统代理归属；监听只在 127.0.0.1。"""
    c = cfg()
    ok = True
    fails = []
    if not is_running():
        print('内核没在运行，先 start')
        return False
    now, _ = current_selection()
    print('出口节点：%s   代理端口：127.0.0.1:%d   时间：%s' % (now, c['port'], time.strftime('%Y-%m-%d %H:%M:%S')))
    print('== 1. 国内站点：直连 vs 经代理（经代理必须走 DIRECT） ==')
    d = _probe_matrix(CHECK_CN, opener_direct(), 8)
    p = _probe_matrix(CHECK_CN, opener_proxy(), 8, want_chain=True)
    print('  %-10s %-14s %-22s %s' % ('站点', '直连', '经代理', '链路'))
    for name, url in CHECK_CN:
        dc, dm, _ = d.get(name, (0, 0, ''))
        pc, pm, chain = p.get(name, (0, 0, ''))
        good = dc == 200 and pc == 200 and 'DIRECT' in chain.upper()
        flag = '✓' if good else '✗'
        print('  %-10s %-14s %-22s %s %s' % (name, '%s %dms' % (dc or '失败', dm), '%s %dms' % (pc or '失败', pm), chain or '?', flag))
        if not good:
            ok = False; fails.append('国内站点 %s 直连=%s 经代理=%s 链路=%s' % (name, dc, pc, chain))
    print('== 2. AI 站点：国内直连 vs 经代理（直连预期打不开；经代理任何 HTTP 回包都证明可达）%s ==' % ('' if quick else '  [--full]'))
    d = _probe_matrix([(n, u) for n, u, exp in CHECK_AI], opener_direct(), 6) if not quick else {}
    p = _probe_matrix([(n, u) for n, u, exp in CHECK_AI], opener_proxy(), 10, want_chain=True)
    print('  %-16s %-14s %-14s %s' % ('站点', '国内直连', '经代理', '链路'))
    for name, url, exp in CHECK_AI:
        dc, dm, _ = d.get(name, ('-', 0, ''))
        pc, pm, chain = p.get(name, (0, 0, ''))
        dstr = '-' if quick else ('%s %dms' % (dc if dc else '不通', dm))
        good = bool(pc) and 'DIRECT' not in chain.upper()
        flag = '✓' if good else '✗'
        print('  %-16s %-14s %-14s %s %s' % (name, dstr, '%s %dms' % (pc or '不通', pm), chain or '?', flag))
        if not good:
            ok = False; fails.append('AI 站点 %s 直连=%s 经代理=%s 链路=%s' % (name, dc, pc, chain))
    print('  判定口径：直接访问 AI 站点网页，能正常打开就算可用。')
    print('== 3. 经代理下载速度（Google 源，≤3MB） ==')
    n, kbps, ms = speed_via_proxy(speed_target())
    print('  %.0f KB 用时 %dms  ≈ %d KB/s' % (n / 1024, ms, kbps))
    if n == 0 or kbps < 20:
        ok = False; fails.append('下载速度过低 %d KB/s' % kbps)
    print('== 4. 系统代理（本工具默认不改；只有显式 sysproxy on 才会改） ==')
    en, sv, owner, ov = sysproxy_info()
    mine = '127.0.0.1:%d' % c['port']
    if sv == mine:
        print('  系统代理：%s → %s（本工具，%s）' % ('开' if en else '关', sv, 'sysproxy on 开启的全局接管模式' if en else '已关闭'))
    elif en:
        print('  系统代理：开 → %s  %s' % (sv, ('进程：%s' % owner) if owner else ''))
        print('  ↑ 指向别的软件（不是本工具）。这会影响所有走系统代理的应用，但与本工具无关。')
    else:
        print('  系统代理：关（未被任何软件改动）')
    tun = None
    txt = _run_capture(['netsh', 'interface', 'show', 'interface']).lower()
    tun = any(k in txt for k in ('meta', 'mihomo', 'utun', 'wintun', 'tun')) if txt else None
    print('  TUN 虚拟网卡：%s（本工具配置 tun.enable=false，不接管全局流量）' % ('有' if tun else ('无' if tun is not None else '未检查')))
    print('== 5. 监听端口（只应出现在 127.0.0.1） ==')
    seen = 0
    for ln in _run_capture(['netstat', '-ano', '-p', 'TCP']).splitlines():
        parts = ln.split()
        if len(parts) >= 4 and parts[0].upper() == 'TCP' and parts[3].upper() == 'LISTENING' and (parts[1].endswith(':%d' % c['port']) or parts[1].endswith(':%d' % c['api_port'])):
            seen += 1
            local = parts[1]
            flag = '✓' if local.startswith('127.0.0.1:') else '✗'
            print('  %-24s pid=%-6s %s' % (local, parts[4], flag))
            if not local.startswith('127.0.0.1:'):
                ok = False; fails.append('监听在非回环地址 %s' % local)
    if not seen:
        print('  （netstat 没抓到监听行，但代理端口可用）')
    print('== 结果：%s ==' % ('全部通过' if ok else '有 %d 项未通过' % len(fails)))
    for f_ in fails:
        print('  ✗ ' + f_)
    return ok


