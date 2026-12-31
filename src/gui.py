_TRAY_SLOT = [None]
# 最近一次收到 /api/activate 的时间戳：窗口守护在刚收到激活请求的几秒内不累计「窗口消失」，
# 避免「关窗后马上双击启动器」时旧进程正准备开窗却被自己退出掉（实测 3s 宽限下会留下一扇无后台的孤儿窗口）
_LAST_ACTIVATE = [0.0]


def _sysproxy_points_at_us():
    """系统代理是否正指向本程序的内核端口（退出时才该关掉，别的工具设的不能动）。"""
    try:
        en, sv, owner, _ov = sysproxy_info()
        if not en:
            return False
        m = re.search(r'(?:^|;)(127\.0\.0\.1):(\d+)', sv or '')
        if not m:
            return False
        if owner and ('mihomo' in owner.lower() or 'aiproxy' in owner.lower()):
            return True
        # 端口没人监听（内核已死）且写的是本内核默认口，同样视为本程序留的
        return int(m.group(2)) == int(cfg().get('port') or 0)
    except Exception:
        return False


def _tray_quit():
    """托盘退出 = 全量清场：关系统代理 → 杀控制台 Edge 进程树 → 停内核 → 清 pid → 退出进程。
    顺序不可换：先关系统代理，否则进程退干净了浏览器还指着已停的端口，表现为「全机断网」。"""
    # 0. 系统代理指向本内核时先关掉（本程序设的才关）
    try:
        if _sysproxy_points_at_us():
            cmd_sysproxy('off')
    except Exception:
        pass
    # 1. 关掉 Edge 访客控制台窗口（taskkill /T /F 整棵进程树，不止主进程）
    try:
        rec = pidfile_read(EDGE_PID_PATH) or {}
        wpid = int(rec.get('pid') or 0)
        if wpid:
            kill_proc(wpid, tree=False)   # 树杀会连带后端，这里只收窗口本体
    except Exception:
        pass
    # 2. 停内核
    try:
        stop_core()
    except Exception:
        pass
    # 3. 托盘图标收掉
    try:
        if _TRAY_SLOT[0]:
            _TRAY_SLOT[0].stop()
    except Exception:
        pass
    # 4. 清 pid 记录（含内核 pid，免得下次启动把死 pid 当活实例）
    for _p in (GUI_PID_PATH, EDGE_PID_PATH, PID_PATH):
        pidfile_clear(_p)
    os._exit(0)


def _window_visible(hwnd=None):
    """控制台窗口当前是否可见（True=在屏幕上；False=已隐藏到托盘或窗口不存在）。"""
    try:
        if hwnd:
            return bool(ctypes.windll.user32.IsWindowVisible(hwnd))
        return any(ctypes.windll.user32.IsWindowVisible(h) for h, _p in console_windows(include_hidden=True))
    except Exception:
        return False


def minimize_console_window(notify=True):
    """最小化到托盘：把控制台窗口藏起来（SW_HIDE）。控制台进程、内核、系统代理都不受影响。
    恢复：左键托盘图标 / 托盘菜单「显示控制台窗口」/ 再双击启动器。"""
    wins = console_windows(include_hidden=True)
    ok = False
    for hwnd, _wpid in wins:
        try:
            ctypes.windll.user32.ShowWindow(hwnd, 0)   # SW_HIDE
            ok = True
        except Exception:
            pass
    if not ok:
        return False
    if notify:
        t = _TRAY_SLOT[0]
        if t:
            try:
                t.balloon('aiproxy 已最小化到托盘', '代理继续运行。点击托盘图标恢复窗口；右键托盘图标可退出程序。')
            except Exception:
                pass
    return True


def _console_exit(quit_all=False):
    """退出控制台进程（给界面「关闭 / 退出」按钮用）。
    quit_all=False：只退控制台（关掉控制台窗口、清 pid、收托盘图标），内核与系统代理继续工作；
    quit_all=True ：同托盘「退出程序（停代理）」——关系统代理、停内核、清场后退出。"""
    if quit_all:
        _tray_quit()   # 内部 os._exit(0)
        return
    try:
        rec_e = pidfile_read(EDGE_PID_PATH) or {}
        wpid_e = int(rec_e.get('pid') or 0)
        if wpid_e:
            # 2026-12-18：窗口现在由 aiproxy.exe 宿主用 WebView2 承载。先温和 WM_CLOSE 让它自己收尾
            # （WebView2 释放 profile 锁、写回窗口位置），1.2s 还没退的再硬杀，免得留下 .lock 残留。
            closed = False
            for hwnd, wpid in console_windows(include_hidden=True):
                if wpid != wpid_e:
                    continue
                try:
                    ctypes.windll.user32.ShowWindow(hwnd, 5)   # 隐藏到托盘的先显示出来，否则关窗消息可能被忽略
                    ctypes.windll.user32.PostMessageW(hwnd, 0x0010, 0, 0)
                    closed = True
                except Exception:
                    pass
            if closed:
                for _ in range(12):
                    if not pid_alive(wpid_e):
                        break
                    time.sleep(0.1)
            if pid_alive(wpid_e):
                # tree=False：宿主是后端（aiproxy-core.exe）的父进程，树杀会把后端一起端掉，
                # 后端自己会在窗口消失后按守护退出（内核继续跑），不需要连带。
                kill_proc(wpid_e, tree=False)
    except Exception:
        pass
    try:
        if _TRAY_SLOT[0]:
            _TRAY_SLOT[0].stop()
    except Exception:
        pass
    rec = pidfile_read(GUI_PID_PATH)
    if int(rec.get('pid') or 0) == os.getpid():
        pidfile_clear(GUI_PID_PATH)
    pidfile_clear(EDGE_PID_PATH)
    os._exit(0)


def _window_watchdog(grace=3, step=1):
    """窗口守护：界面没了就退出本进程（内核与系统代理继续运行）。
    2026-12-18 修复「控制台自己关了、系统代理跟着断」：
    新形态下窗口由宿主 aiproxy.exe 承载，宿主 pid 经环境变量 AIPROXY_HOST_PID 带进来。
    原来只靠「按标题枚举窗口」判断关窗，WebView2 初始化期标题未就绪、或建 1×1 辅助窗口时
    会连续认不到；3 秒后不但判成关窗，还用 tree=True 把宿主整棵进程树杀掉 —— 宿主是后端父进程，
    结果连自己一起被杀，用户看到的是「窗口一闪就没、系统代理也关」。
    现在主判据改成「宿主进程是否存活」：宿主活着 = 界面在（含最小化到托盘的隐藏态），
    宿主退出才是真关窗。没有宿主 pid 的老形态（python aiproxy.py gui 直跑）仍走窗口枚举。"""
    seen = False
    gone = 0
    need = max(1, int(grace / step))
    host_pid = 0
    try:
        hp = (os.environ.get('AIPROXY_HOST_PID') or '').strip()
        host_pid = int(hp) if hp.isdigit() and int(hp) > 1 else 0
    except Exception:
        host_pid = 0

    def _host_alive(pid):
        try:
            if pid == os.getpid() or not proc_alive(pid):
                return False
            nm = (_exe_name(pid) or '').lower()
            # 读不到进程名时保守当成活着，宁愿不退出也不要误杀
            return (not nm) or is_ui_host(nm) or nm.startswith('aiproxy')
        except Exception:
            return True

    while True:
        time.sleep(step)
        if host_pid:
            if _host_alive(host_pid):
                seen = True
                gone = 0
                continue
        else:
            try:
                hwnd, _wpid = find_console_window(include_hidden=True)
            except Exception:
                continue
            if hwnd:
                seen = True
                gone = 0
                continue
        if not seen:
            continue
        # 刚收到激活请求（关窗后立刻双击启动器）：给开窗留足时间，不累计消失次数
        if time.time() - _LAST_ACTIVATE[0] < max(8, grace + step + 3):
            gone = 0
            continue
        gone += 1
        if gone < need:
            continue
        try:
            # 只清记录，绝不树杀：宿主已退时无需杀；pid 可能被复用，tree 杀父进程会连带杀掉自己
            rec_e = pidfile_read(EDGE_PID_PATH) or {}
            wpid_e = int(rec_e.get('pid') or 0)
            if wpid_e and wpid_e != host_pid and wpid_e != os.getpid():
                kill_proc(wpid_e, tree=False)
        except Exception:
            pass
        try:
            print('[窗口守护] 控制台窗口已关闭，退出控制台进程（内核继续运行）')
        except Exception:
            pass
        try:
            if _TRAY_SLOT[0]:
                _TRAY_SLOT[0].stop()
        except Exception:
            pass
        rec = pidfile_read(GUI_PID_PATH)
        if int(rec.get('pid') or 0) == os.getpid():
            pidfile_clear(GUI_PID_PATH)
        # edge.pid 存的是 msedge 的 pid，与 os.getpid() 永不相等，必须直接清
        pidfile_clear(EDGE_PID_PATH)
        os._exit(0)


def _gui_log_setup():
    """把控制台进程的 stdout/stderr 落到 logs/gui.out.log，未捕获异常落 logs/gui.err.log。
    启动方式若是 pythonw（无控制台），sys.stdout 为 None，print 会直接抛异常，这里统一兜住。"""
    os.makedirs(LOGS, exist_ok=True)
    out_p = os.path.join(LOGS, 'gui.out.log')
    err_p = os.path.join(LOGS, 'gui.err.log')
    # 启动时按大小轮转 logs/ 下日志（保留最近 LOG_BACKUPS 份）；mihomo.log 由内核持有句柄，只在拉起内核前轮转
    rotate_logs_dir(skip=('mihomo.log',))

    def ok(stream):
        try:
            stream.write('')
            return True
        except Exception:
            return False

    if not ok(sys.stdout) or not ok(sys.stderr):
        try:
            fh = open(out_p, 'a', encoding='utf-8', buffering=1)
            sys.stdout = fh
            sys.stderr = fh
        except Exception:
            pass
    try:
        with open(out_p, 'a', encoding='utf-8') as f:
            f.write('\n===== gui 启动 %s pid=%d =====\n'
                    % (time.strftime('%Y-%m-%d %H:%M:%S'), os.getpid()))
    except Exception:
        pass

    def _hook(tp, val, tb):
        try:
            import traceback
            with open(err_p, 'a', encoding='utf-8') as f:
                f.write('\n===== %s 未捕获异常 pid=%d =====\n'
                        % (time.strftime('%Y-%m-%d %H:%M:%S'), os.getpid()))
                traceback.print_exception(tp, val, tb, file=f)
        except Exception:
            pass
        log_error('sys.excepthook', val, '未捕获异常')
    sys.excepthook = _hook
    try:
        threading.excepthook = lambda a: _hook(a.exc_type, a.exc_value, a.exc_traceback)
    except Exception:
        pass


def _relaunch_windowless():
    """控制台 python 跑 gui 会留黑窗；用 runtime 里的无窗口解释器重启自己。
    2026-12-18：后端解释器改名 aiproxy-core.exe（GUI 子系统，本身无控制台），它和 pythonw 都直接放行。"""
    if os.path.normcase(os.path.basename(sys.executable)) in ('pythonw.exe', 'aiproxy.exe', 'aiproxy-core.exe'):
        return False
    exe = ''
    for _name in ('aiproxy-core.exe', 'pythonw.exe'):
        _cand = os.path.join(ROOT, 'runtime', _name)
        if os.path.isfile(_cand):
            exe = _cand
            break
    if not exe:
        return False
    try:
        DETACHED = 0x00000008
        CREATE_NO_WINDOW = 0x08000000
        subprocess.Popen(
            [exe, os.path.abspath(__file__), 'gui'],
            cwd=ROOT,
            creationflags=DETACHED | CREATE_NO_WINDOW,
            close_fds=True,
        )
        return True
    except Exception:
        return False


def _core_watchdog(step=30):
    """内核自愈守护：每 30s 查一次内核（pid 存活 + API 应答）。
    pid 文件还在但进程没了 → 自动重启；进程在但 API 连续 2 次无应答 → 判卡死，结束并重启。
    重启连败 5 次后退避 5 分钟，防风暴。用户手动 stop 会清 pid 文件，这里不会误拉起。
    2026-12-15 加：此前内核意外退出后无人管，AI 断流要手动修。"""
    api_fails = 0
    start_fails = 0
    while True:
        time.sleep(step)
        try:
            rotate_logs_dir(skip=('mihomo.log',))
            if not os.path.exists(PID_PATH):
                api_fails = 0
                continue
            pid = read_pid()
            alive = bool(pid and pid_alive(pid))
            ready = bool(alive and core_ready(2))
            if alive and ready:
                api_fails = 0
                continue
            if alive and not ready:
                api_fails += 1
                if api_fails < 2:
                    continue
                print('[自愈] 内核进程在但 API 无应答（疑似卡死），结束并重启')
                log_error('_core_watchdog', msg='内核进程在但 API 连续无应答，判定卡死并重启')
                try:
                    stop_core()
                except Exception as e:
                    log_error('_core_watchdog', e, '停止卡死内核失败')
            else:
                print('[自愈] 内核进程消失，自动重启')
                log_error('_core_watchdog', msg='内核进程消失，自动重启')
            # 避让：用户/看门狗正在跑长操作时本轮不抢，下轮再拉
            if BUSY['op']:
                continue
            # 自愈线程本身后台运行，同步直调 cmd_start 等待就绪；按真实结果累计连败，
            # 避免此前异步 run_job 排队即清零、连败退避保护失效的问题。
            try:
                ok = cmd_start(pick=True)
                start_fails = 0 if ok else start_fails + 1
            except Exception as e:
                print('[自愈] 重启失败：', e)
                log_error('_core_watchdog', e, '内核自愈重启异常')
                start_fails += 1
            if start_fails >= 5:
                print('[自愈] 连续失败 %d 次，退避 5 分钟' % start_fails)
                log_error('_core_watchdog', msg='内核自愈连续失败 %d 次，退避 5 分钟' % start_fails)
                time.sleep(300)
        except Exception as e:
            log_error('_core_watchdog', e, '内核自愈循环异常')
            continue


def elevate_for_tun():
    """弹 UAC 以管理员身份重启控制台（TUN 需要管理员）。用户点「是」返回 ok=True。"""
    if is_running_as_admin():
        return {'ok': True, 'already_admin': True}
    try:
        exe = sys.executable
        params = '"%s" gui --elevated --tun-on' % os.path.abspath(__file__)
        rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', exe, params, ROOT, 1)
    except Exception as e:
        return {'ok': False, 'error': str(e)}
    if rc <= 32:
        return {'ok': False, 'error': 'UAC 授权被取消或无法提权'}
    return {'ok': True, 'elevating': True}


def elevated_takeover(tun_on=False):
    """UAC 提权后的管理员实例接管：结束旧控制台（非管理员）与旧内核 → 写 TUN 开关 → 本实例以管理员重起内核。"""
    if not is_running_as_admin():
        return False
    old = pidfile_read(GUI_PID_PATH) or {}
    opid = int(old.get('pid') or 0)
    if opid and opid != os.getpid() and proc_alive(opid):
        kill_proc(opid, tree=False)  # 不能 /T：UAC 提权出来的本进程挂在旧控制台名下，/T 会把自己也杀掉；旧内核随后由 stop_core 结束
    try:
        if is_running():
            stop_core()
    except Exception:
        pass
    time.sleep(0.5)
    for _p in (GUI_PID_PATH, EDGE_PID_PATH):
        pidfile_clear(_p)
    if tun_on:
        c = cfg()
        if not c.get('tun_enabled'):
            c['tun_enabled'] = True
            save_json(CONFIG_PATH, c)
    return True


def _cmd_gui_run(open_browser=True, serve_only=False, elevated=False, tun_on=False):
    if not elevated and _relaunch_windowless():
        return
    c = cfg()
    os.makedirs(WEB, exist_ok=True)
    _gui_log_setup()
    # 上次进程若在测速途中被结束（关窗/杀进程/重启控制台），state 里的 testing 会残留为 True，
    # 面板就会一直显示「测速中」、再点测速也被挡。启动即清一次。
    try:
        with _STATE_LOCK:
            _st0 = state()
            if _st0.get('testing'):
                _st0['testing'] = False
                save_state()
                print('[state] 已清除上次异常退出遗留的 testing 标记')
    except Exception as e:
        log_error('_cmd_gui_run', e, '清理遗留 testing 标记失败')
    # 单实例：已有可用实例则激活窗口并退出本进程，不重复打开（像 AFS）
    if elevated:
        elevated_takeover(tun_on)      # UAC 提权后的管理员实例：接管旧实例，不走单实例退出
    elif activate_or_quit(open_browser=open_browser):
        return True
    # 缓存自动清理：每次启动控制台前清掉内嵌 Edge profile 的缓存（保留 Default 里的界面偏好）。
    # 控制台窗口已存在时（重启控制台等场景，Edge 进程还在跑）跳过，避免删正在使用的文件。
    if c.get('cache_auto_clean', True):
        try:
            if not find_console_window(include_hidden=True)[0]:
                freed, before = clean_edge_cache()
                if freed > 0:
                    print('已自动清理内嵌浏览器缓存：释放 %.1f MB（清理前 %.1f MB）' % (freed / 1048576.0, before / 1048576.0))
        except Exception as e:
            print('清理内嵌浏览器缓存失败（忽略）：%s' % e)
    # 记录当前控制台进程（pid+进程名+端口三重确认），供下次启动判断实例是否真在跑
    pidfile_write(GUI_PID_PATH, os.getpid(), kind='gui', port=c['web_port'])
    # 2026-12-18：新形态下窗口由 aiproxy.exe 宿主先起来、再由它拉起本后端，宿主的 pid 用环境变量带进来，
    # 这里补写 edge.pid，托盘恢复/退出清理/激活判据才认得出这个窗口。
    _host_pid = (os.environ.get('AIPROXY_HOST_PID') or '').strip()
    if _host_pid.isdigit():
        try:
            pidfile_write(EDGE_PID_PATH, int(_host_pid), kind='host', port=c['web_port'])
        except Exception:
            pass
    srv = _QuietServer(('127.0.0.1', c['web_port']), ConsoleHandler)
    srv.daemon_threads = True
    url = 'http://127.0.0.1:%d/' % c['web_port']
    print('控制台：%s   （界面右上角 — 最小化到托盘 / ✕ 关闭可选退出；托盘右键可退出程序并停代理）' % url)
    print('看门狗：每 %d 秒验证一次当前节点，连续 2 次失败自动重选' % int(c.get('watch_interval', 300)))
    threading.Thread(target=watchdog, daemon=True).start()
    # 熔断守护：内核日志里拨号失败密集时十几秒内切换节点，不再等看门狗两轮
    threading.Thread(target=_breaker_loop, daemon=True).start()
    # 内核自愈守护：内核意外退出 30s 内自动拉起（用户手动 stop 不受影响）
    threading.Thread(target=_core_watchdog, daemon=True).start()
    # 窗口守护：控制台窗口关闭 3s 后退出控制台进程（内核继续运行）——与启动提示一致
    threading.Thread(target=_window_watchdog, daemon=True).start()
    if not is_running() and not serve_only:
        print('内核未运行，后台启动中（界面里会显示进度）…')
        run_job('start', lambda: cmd_start())
    if open_browser:
        threading.Timer(0.8, lambda: activate_edge_window()).start()
    # 启动系统托盘图标
    tray = None
    try:
        icon_path = os.path.join(ROOT, 'aiproxy.ico')
        if os.path.exists(icon_path):
            def _tray_dynamic():
                """托盘右键菜单 + 悬停提示（每次现取）：内核没跑时把验证/测速/重启/停止置灰。"""
                alive = bool(pid_alive(read_pid()))
                hwnd_w, _ = find_console_window(include_hidden=True)
                vis = _window_visible(hwnd_w) if hwnd_w else False
                tip = 'aiproxy 代理控制台\n内核：%s' % (('运行中 · 127.0.0.1:%s' % cfg().get('port', 7898)) if alive else '未运行')
                items = [
                    ('显示控制台窗口', 'open', True),
                    ('最小化到托盘', 'minimize', bool(hwnd_w) and vis),
                    ('---', '---', True),
                    ('验证 AI 可用性', 'verify', alive),
                    ('立即测速换最快节点', 'repick', alive),
                    ('重启内核', 'restart', alive),
                    ('停止内核', 'stop', alive),
                    ('---', '---', True),
                    ('退出程序（停代理）', 'quit', True),
                ]
                return tip, items
            tray = _TrayIcon(icon_path, 'aiproxy 代理控制台', dynamic=_tray_dynamic)
            tray.actions['open'] = lambda: activate_edge_window()
            tray.actions['minimize'] = lambda: minimize_console_window()
            tray.actions['stop'] = lambda: run_job('stop', cmd_stop)
            tray.actions['repick'] = lambda: run_job('repick', lambda: (pick_best(verbose=True), pick_global(verbose=True)))
            tray.actions['verify'] = lambda: run_job('verify', lambda: verify_public(verify_via_proxy(core_indices('ai'), timeout=12)))
            tray.actions['restart'] = lambda: run_job('restart', cmd_restart)
            tray.actions['quit'] = _tray_quit
            tray.start()
            _TRAY_SLOT[0] = tray
            print('系统托盘图标已启动（左键打开/恢复控制台，右键菜单）')
    except Exception as e:
        print('托盘图标启动失败（不影响控制台）：%s' % e)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        if tray:
            tray.stop()
        # 按界面提示：退出控制台不停内核（代理继续工作），除非配置显式要求
        try:
            if cfg().get('stop_core_on_exit'):
                stop_core()
        except Exception:
            pass
        # 只在记录仍指向本进程时才清理，避免误删新实例的记录；edge.pid 存 msedge 的 pid，直接清
        rec = pidfile_read(GUI_PID_PATH)
        if int(rec.get('pid') or 0) == os.getpid():
            pidfile_clear(GUI_PID_PATH)
        pidfile_clear(EDGE_PID_PATH)
    return True


def cmd_gui(open_browser=True, serve_only=False, elevated=False, tun_on=False):
    """入口包装：把控制台启动中的未捕获异常落盘到 logs/gui.err.log（pythonw 无控制台，否则看不到报错）。"""
    try:
        return _cmd_gui_run(open_browser=open_browser, serve_only=serve_only, elevated=elevated, tun_on=tun_on)
    except SystemExit:
        raise
    except Exception:
        import traceback
        try:
            os.makedirs(LOGS, exist_ok=True)
            with open(os.path.join(LOGS, 'gui.err.log'), 'a', encoding='utf-8') as f:
                f.write('\n[%s] cmd_gui 异常 elevated=%s tun_on=%s\n%s\n' % (
                    time.strftime('%Y-%m-%d %H:%M:%S'), elevated, tun_on, traceback.format_exc()))
        except Exception:
            pass
        return False


