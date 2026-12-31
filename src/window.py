# ---------------------------------------------------------------- 内嵌窗口缓存清理
# 控制台窗口历史上是 Edge --app + 独立 profile（run/edge-profile）；2026-12-18 起默认走自带
# WebView2 宿主，profile 在 run/ui-profile。这两个目录都会囤组件缓存（component_crx_cache /
# ProvenanceData 等，实测 439MB 且只增不减）。这里只清缓存类目录，保留 Default 与 Local State
# （localStorage 里的界面偏好、窗口设置）。
EDGE_PROFILE = os.path.join(RUN, 'edge-profile')
UI_PROFILE = os.path.join(RUN, 'ui-profile')
UI_PROFILES = (UI_PROFILE, EDGE_PROFILE)
_EDGE_ROOT_KEEP = {'Default', 'Local State'}          # profile 根目录下要保留的项
_EDGE_DEFAULT_KEEP = ('Cache', 'Code Cache', 'GPUCache', 'DawnCache', 'DawnGraphiteCache', 'DawnWebGPUCache',
                      'GraphiteDawnCache', 'GrShaderCache', 'ShaderCache', 'Service Worker',
                      'Shared Dictionary', 'optimization_guide_model_store', 'component_crx_cache')


def _dir_size(path):
    total = 0
    for dp, _dn, fn in os.walk(path):
        for f in fn:
            try:
                total += os.path.getsize(os.path.join(dp, f))
            except OSError:
                pass
    return total


def clean_edge_cache():
    """清理内嵌窗口（WebView2 宿主 / Edge --app）的缓存，只删缓存类目录，不碰 Default 的偏好与本地存储。
    返回 (释放字节, 清理前大小)。窗口正在运行时部分文件被锁，删不掉的自动跳过，下次再清。"""
    dirs = [d for d in UI_PROFILES if os.path.isdir(d)]
    if not dirs:
        return 0, 0
    before = sum(_dir_size(d) for d in dirs)

    def _rm(p):
        try:
            if os.path.isdir(p):
                shutil.rmtree(p, ignore_errors=True)
            elif os.path.exists(p):
                os.remove(p)
        except Exception:
            pass

    for root_dir in dirs:
        try:
            for name in os.listdir(root_dir):
                if name not in _EDGE_ROOT_KEEP:
                    _rm(os.path.join(root_dir, name))
        except Exception:
            pass
        dflt = os.path.join(root_dir, 'Default')
        for name in _EDGE_DEFAULT_KEEP:
            _rm(os.path.join(dflt, name))
    after = sum(_dir_size(d) for d in dirs)
    return max(0, before - after), before


def _quiet_edge_profile(user_data):
    """关掉控制台窗口的 Edge 登录与同步提示。
    2026-12-16 修：独立 profile 首启时 Edge 从 Windows 账户隐式登录并弹
    「我们现在正在你的所有设备上同步你的浏览数据」，挡住整个首页。
    控制台是工具窗口，不该带账户；写入 signin.allowed=false 并在启动参数里
    关掉 msImplicitSignin / 同步，双保险。写失败一律忽略，不影响开窗口。"""
    try:
        ls = os.path.join(user_data, 'Local State')
        data = {}
        if os.path.exists(ls):
            try:
                with open(ls, 'r', encoding='utf-8') as f:
                    data = json.load(f) or {}
            except Exception:
                data = {}
        data['signin'] = {'allowed': False, 'allowed_on_next_startup': False}
        sync = data.get('sync') or {}
        sync.update({'requested': False, 'keep_everything_synced': False})
        data['sync'] = sync
        with open(ls + '.tmp', 'w', encoding='utf-8') as f:
            json.dump(data, f)
        os.replace(ls + '.tmp', ls)

        dflt = os.path.join(user_data, 'Default')
        os.makedirs(dflt, exist_ok=True)
        pp = os.path.join(dflt, 'Preferences')
        pref = {}
        if os.path.exists(pp):
            try:
                with open(pp, 'r', encoding='utf-8') as f:
                    pref = json.load(f) or {}
            except Exception:
                pref = {}
        pref['signin'] = {'allowed': False, 'allowed_on_next_startup': False}
        pref['sync'] = {'requested': False, 'has_setup_completed': True}
        with open(pp + '.tmp', 'w', encoding='utf-8') as f:
            json.dump(pref, f)
        os.replace(pp + '.tmp', pp)
    except Exception:
        pass


def open_app_window(url):
    """开控制台窗口：优先自带 WebView2 宿主（进程名/图标都是 aiproxy），
    宿主不可用再退回 Edge --app + 独立 user-data-dir（WebView2 内核，无地址栏）。
    2026-12-15 加固：独立 --user-data-dir 使 Edge 起独立实例、窗口归自己进程持有——
    旧行为不带 user-data-dir 时 --app 被转发给日常 Edge 主实例（--single-argument 转发），
    窗口被主人浏览器持有、标题撞车冒充控制台（2026-12-15 实踩）；没有 Edge 就默认浏览器。"""
    import webbrowser
    cands = []
    size = str(cfg().get('window_size') or '1291,747')
    # ---- 首选：自带宿主 ----
    if ui_host_ready():
        try:
            w_s, h_s = (size.split(',') + ['747'])[:2]
            wx, wy = 159, 297
            try:
                pos = str(cfg().get('window_pos') or '159,297').split(',')
                wx, wy = int(pos[0]), int(pos[1])
            except Exception:
                pass
            profile = os.path.join(RUN, 'ui-profile')
            os.makedirs(profile, exist_ok=True)
            henv = os.environ.copy()
            henv['WEBVIEW2_USER_DATA_FOLDER'] = profile
            p = subprocess.Popen([UI_HOST, url, str(int(float(w_s))), str(int(float(h_s))), str(wx), str(wy)],
                                 cwd=os.path.dirname(UI_HOST), env=henv,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                                 creationflags=0x00000008 | 0x00000200)  # DETACHED | CREATE_NEW_PROCESS_GROUP
            wport = cfg().get('web_port') or 0

            def _grab_host(host_pid=p.pid):
                # 宿主自己持有窗口（不像 Edge --app 会转发），但 WebView2 初始化要 1-2 秒才出窗
                for _ in range(40):
                    time.sleep(0.25)
                    wins = console_windows()
                    if wins:
                        hwnd, wpid = wins[0]
                        for h2, _p2 in wins[1:]:
                            try:
                                ctypes.windll.user32.PostMessageW(h2, 0x0010, 0, 0)
                            except Exception:
                                pass
                        pidfile_write(EDGE_PID_PATH, wpid, kind='host', port=wport)
                        return
                pidfile_write(EDGE_PID_PATH, host_pid, kind='host', port=wport)
            threading.Thread(target=_grab_host, daemon=True).start()
            return UI_HOST
        except Exception:
            pass  # 宿主起不来就走下面的 Edge 老路
    for env in ('ProgramFiles(x86)', 'ProgramFiles', 'LOCALAPPDATA'):
        base = os.environ.get(env)
        if base:
            cands.append(os.path.join(base, 'Microsoft', 'Edge', 'Application', 'msedge.exe'))
    for exe in cands:
        if os.path.exists(exe):
            try:
                user_data = os.path.join(RUN, 'edge-profile')
                os.makedirs(user_data, exist_ok=True)
                _quiet_edge_profile(user_data)
                p = subprocess.Popen([exe, '--app=' + url, '--window-size=' + size, '--window-position=159,297',
                                      '--user-data-dir=' + user_data, '--no-first-run', '--no-default-browser-check',
                                      '--disable-sync', '--no-service-autorun', '--disable-background-mode',
                                      '--disable-features=msImplicitSignin,ImplicitSignin,msEdgeSyncPromo,msEdgeIdentityFeature',
                                      '--disable-promo-tabs', '--noerrdialogs'],
                                     cwd=os.path.dirname(exe),
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                                     creationflags=0x00000008 | 0x00000200)  # DETACHED | CREATE_NEW_PROCESS_GROUP
                # Edge 的 --app 启动器转发后自身立即退出，Popen 的 pid 不可信；
                # 轮询窗口，记录真正持有控制台窗口的 msedge 进程 pid。
                def _grab(launcher_pid=p.pid, wport=cfg().get('web_port') or 0):
                    # 独立实例通常由 launcher_pid 持有窗口；但同 profile 已有一个 Edge 进程时，
                    # --app 会被转发给旧进程开新窗口（新窗口 pid 是旧进程），msedge 又读不到 cmdline，
                    # 所以只要窗口属于 msedge（find/console_windows 已按标题+进程名过滤）就认。
                    # 多窗口时只留一个：其余用 WM_CLOSE 关掉（系统菜单的 SC_CLOSE 已删，WM_CLOSE 仍可关）。
                    for _ in range(40):
                        time.sleep(0.25)
                        wins = console_windows()
                        if wins:
                            hwnd, wpid = wins[0]
                            for h2, _p2 in wins[1:]:
                                try:
                                    ctypes.windll.user32.PostMessageW(h2, 0x0010, 0, 0)
                                except Exception:
                                    pass
                            _apply_window_geometry(hwnd)
                            pidfile_write(EDGE_PID_PATH, wpid, kind='edge', port=wport)
                            return
                    pidfile_write(EDGE_PID_PATH, launcher_pid, kind='edge-launcher', port=wport)
                threading.Thread(target=_grab, daemon=True).start()
                return exe
            except Exception:
                continue
    webbrowser.open(url)
    return ''


# ---------------------------------------------------------------- 系统托盘图标
_TRAY_WMICON_FLAG = 1
_TRAY_CALLBACK_MSG = 0x0400 + 0x7A1   # 托盘回调自定义消息号（WM_APP 区段），wndproc 据此收鼠标事件
_WM_COMMAND = 0x0111   # WM_COMMAND（原误写 0x0100=WM_KEYDOWN，托盘消息路径不生效）
_WM_RBUTTONUP = 0x0205
_WM_LBUTTONUP = 0x0202
_WM_DESTROY = 0x0002


class _NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_ulong), ("hWnd", ctypes.c_void_p),
                ("uID", ctypes.c_uint), ("uFlags", ctypes.c_uint),
                ("uCallbackMessage", ctypes.c_uint),
                ("hIcon", ctypes.c_void_p), ("szTip", ctypes.c_wchar * 128),
                ("dwState", ctypes.c_ulong), ("dwStateMask", ctypes.c_ulong),
                ("szInfo", ctypes.c_wchar * 256), ("uVersion", ctypes.c_uint),
                ("szInfoTitle", ctypes.c_wchar * 64), ("dwInfoFlags", ctypes.c_ulong)]


class _WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", ctypes.c_uint),
                ("lpfnWndProc", ctypes.c_void_p),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", ctypes.c_void_p),
                ("hIcon", ctypes.c_void_p),
                ("hCursor", ctypes.c_void_p),
                ("hbrBackground", ctypes.c_void_p),
                ("lpszMenuName", ctypes.c_wchar_p),
                ("lpszClassName", ctypes.c_wchar_p)]


class _TrayIcon:
    """Win32 系统托盘图标（纯 ctypes，无第三方依赖）。左键打开窗口，右键菜单。"""

    def __init__(self, icon_path, tooltip, menu_items=None, dynamic=None):
        from ctypes import wintypes, WINFUNCTYPE
        self.c = ctypes
        self.u = ctypes.windll.user32
        self.s = ctypes.windll.shell32
        self.icon_path = icon_path
        self.tooltip = tooltip
        self.menu_items = menu_items or []  # [(label, key), ...]；dynamic 为空时的静态菜单
        self.dynamic = dynamic              # 可选：每次右键/悬停刷新时现取 (tooltip, [(label, key, enabled), ...])
        self._tip = tooltip
        self.actions = {}
        self.hwnd = None
        self.hicon = None
        self.hmenu = None
        self._running = True
        self._quit = False
        # 64 位下句柄必须显式声明 restype/argtypes，否则被截断成 32 位
        PV, UINT, INT, WCHARP = ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_wchar_p
        self.u.LoadImageW.restype = PV
        self.u.LoadImageW.argtypes = [PV, WCHARP, UINT, INT, INT, UINT]
        self.u.LoadIconW.restype = PV
        self.u.LoadIconW.argtypes = [PV, PV]
        self.u.LoadCursorW.restype = PV
        self.u.LoadCursorW.argtypes = [PV, PV]
        self.u.CreateWindowExW.restype = PV
        self.u.CreateWindowExW.argtypes = [UINT, WCHARP, WCHARP, UINT, INT, INT, INT, INT, PV, PV, PV, PV]
        self.u.DestroyIcon.argtypes = [PV]
        self.u.DestroyIcon.restype = ctypes.c_bool
        self.u.DefWindowProcW.restype = ctypes.c_longlong
        self.u.DefWindowProcW.argtypes = [PV, UINT, ctypes.c_void_p, ctypes.c_void_p]
        self.u.RegisterClassW.restype = ctypes.c_ushort
        self.u.CreatePopupMenu.restype = PV
        self.u.AppendMenuW.restype = ctypes.c_bool
        self.u.AppendMenuW.argtypes = [PV, UINT, PV, WCHARP]
        self.u.TrackPopupMenu.restype = ctypes.c_bool
        self.u.TrackPopupMenu.argtypes = [PV, UINT, INT, INT, INT, PV, PV]
        self.u.DestroyMenu.argtypes = [PV]
        self.u.DestroyMenu.restype = ctypes.c_bool
        self.u.GetCursorPos.argtypes = [PV]
        self.u.GetCursorPos.restype = ctypes.c_bool
        self.u.SetForegroundWindow.argtypes = [PV]
        self.u.PostMessageW.argtypes = [PV, UINT, ctypes.c_void_p, ctypes.c_void_p]
        self.u.PostMessageW.restype = ctypes.c_bool
        self.u.PeekMessageW.argtypes = [PV, PV, UINT, UINT, UINT]
        self.u.PeekMessageW.restype = ctypes.c_bool
        self.u.DispatchMessageW.argtypes = [PV]
        self.u.TranslateMessage.argtypes = [PV]
        self.s.Shell_NotifyIconW.argtypes = [UINT, PV]
        self.s.Shell_NotifyIconW.restype = ctypes.c_bool
        self.u.TrackPopupMenu.restype = ctypes.c_int  # TPM_RETURNCMD：返回值=选中项 id
        WNDPROC = WINFUNCTYPE(ctypes.c_longlong, wintypes.HWND, wintypes.UINT,
                              wintypes.WPARAM, wintypes.LPARAM)
        self._wndproc_type = WNDPROC
        self._wndproc = self._wndproc_type(self._wndproc_impl)
        wc = _WNDCLASSW()
        wc.lpfnWndProc = ctypes.cast(self._wndproc, ctypes.c_void_p)
        wc.hInstance = ctypes.windll.kernel32.GetModuleHandleW(None)
        wc.lpszClassName = "aiproxyTray"
        wc.hCursor = self.u.LoadCursorW(None, 32512)
        wc.hIcon = self.u.LoadIconW(None, 32512)
        atom = self.u.RegisterClassW(ctypes.byref(wc))
        if not atom:
            raise OSError('RegisterClass 失败: %d' % ctypes.GetLastError())
        self._wc = wc

    def _refresh_tip(self):
        """刷新悬停提示：dynamic 提供者返回 (tooltip, items)，取 tooltip 写进托盘图标。"""
        if not self.dynamic or not self.hwnd:
            return
        try:
            tip, _items = self.dynamic()
        except Exception:
            return
        if not tip or tip == self._tip:
            return
        self._tip = tip
        try:
            nid = _NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
            nid.hWnd = self.hwnd
            nid.uID = 1
            nid.uFlags = 0x4  # NIF_TIP
            nid.szTip = str(tip)[:120]
            self.s.Shell_NotifyIconW(1, ctypes.cast(ctypes.byref(nid), ctypes.c_void_p))  # NIM_MODIFY=1
        except Exception:
            pass

    def balloon(self, title, text):
        """气泡通知（最小化到托盘时提示）。Windows 专注助手 / 通知关闭时可能不显示，不影响功能。"""
        try:
            if not self.hwnd:
                return
            nid = _NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
            nid.hWnd = self.hwnd
            nid.uID = 1
            nid.uFlags = 0x10  # NIF_INFO
            nid.szInfoTitle = str(title)[:60]
            nid.szInfo = str(text)[:240]
            nid.dwInfoFlags = 0x1  # NIIF_INFO
            self.s.Shell_NotifyIconW(1, ctypes.cast(ctypes.byref(nid), ctypes.c_void_p))
        except Exception:
            pass

    def _items(self):
        """当前菜单项：dynamic 现取（含状态/可用性），否则用静态列表。"""
        if self.dynamic:
            try:
                _tip, items = self.dynamic()
                if items:
                    return items
            except Exception:
                pass
        return self.menu_items or []

    def _wndproc_impl(self, hwnd, msg, wparam, lparam):
        if msg == _TRAY_CALLBACK_MSG:
            ev = lparam & 0xFFFF
            # 只认「抬起」事件：按下+抬起都监测会在右键菜单关闭后立刻又弹一次（双击左键同理重复触发）
            if ev == _WM_RBUTTONUP:            # 右键抬起 → 菜单
                self._show_menu(hwnd)
            elif ev == _WM_LBUTTONUP:          # 左键抬起 → 打开/恢复界面
                self._do_action('open')
            return 0
        if msg == 0x0113:                      # WM_TIMER：定时刷新悬停提示（内核状态）
            self._refresh_tip()
            return 0
        if msg == _WM_COMMAND:
            idx = int(wparam) - 1
            items = self._items()
            if 0 <= idx < len(items):
                self._do_action(items[idx][1])
            return 0
        if msg == _WM_DESTROY:
            self._running = False
            return 0
        return self.u.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _show_menu(self, hwnd):
        from ctypes import wintypes
        items = self._items()
        if self.dynamic:
            self._refresh_tip()
        hmenu = self.u.CreatePopupMenu()
        idmap = {}
        mid = 0
        for it in items:
            label, key = it[0], it[1]
            enabled = bool(it[2]) if len(it) > 2 else True
            mid += 1
            if key == '---':                   # 分隔线（MF_SEPARATOR=0x800）
                self.u.AppendMenuW(hmenu, 0x800, mid, None)
                continue
            flags = 0x0 if enabled else 0x3    # MF_STRING | (MF_GRAYED|MF_DISABLED)
            self.u.AppendMenuW(hmenu, flags, mid, label)
            idmap[mid] = key
        pt = wintypes.POINT()
        self.u.GetCursorPos(ctypes.byref(pt))
        # 经典三件套：SetForeground → Track → PostMessageWM_NULL，否则点别处菜单不消失
        self.u.SetForegroundWindow(hwnd)
        chosen = self.u.TrackPopupMenu(hmenu, 0x102, pt.x, pt.y, 0, hwnd, None)
        self.u.PostMessageW(hwnd, 0x0000, 0, 0)  # WM_NULL
        if chosen and chosen != -1 and int(chosen) in idmap:
            self._do_action(idmap[int(chosen)])
        self.u.DestroyMenu(hmenu)

    def _do_action(self, key):
        cb = self.actions.get(key)
        if cb:
            try:
                cb()
            except Exception:
                pass

    def _thread_body(self):
        """托盘线程：窗口创建、图标注册、消息泵必须全在同一线程——
        Windows 消息只进创建窗口线程的队列，跨线程泵永远收不到。"""
        from ctypes import wintypes
        CW = ctypes.c_wchar_p
        try:
            self.hicon = self.u.LoadImageW(None, self.icon_path, 1, 0, 0, 0x10)
        except Exception:
            self.hicon = 0
        if not self.hicon:
            self.hicon = self.u.LoadIconW(None, 32512)
        self.hwnd = self.u.CreateWindowExW(0, CW("aiproxyTray"), CW("aiproxy"), 0, 0, 0, 0, 0,
                                            None, None, self._wc.hInstance, None)
        if not self.hwnd:
            self._err = 'CreateWindow 失败: %d' % ctypes.GetLastError()
            return
        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = self.hwnd
        nid.uID = 1
        nid.uFlags = 0x1 | 0x2 | 0x4
        nid.uCallbackMessage = _TRAY_CALLBACK_MSG
        nid.hIcon = self.hicon
        nid.szTip = self.tooltip
        ok = self.s.Shell_NotifyIconW(0, ctypes.cast(ctypes.byref(nid), ctypes.c_void_p))
        if not ok:
            self._err = 'Shell_NotifyIcon 添加失败: %d' % ctypes.GetLastError()
            return
        self._ready.set()
        # 每 5s 刷一次悬停提示（内核运行/未运行），消息进本线程消息泵
        try:
            self.u.SetTimer.restype = ctypes.c_void_p
            self.u.SetTimer.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p]
            self.u.SetTimer(self.hwnd, ctypes.c_void_p(1), 5000, None)
        except Exception:
            pass
        msg = wintypes.MSG()
        while self._running and not self._quit:
            r = self.u.GetMessageW(ctypes.byref(msg), None, 0, 0)
            if r <= 0:  # WM_QUIT 或错误，退出泵
                break
            self.u.TranslateMessage(ctypes.byref(msg))
            self.u.DispatchMessageW(ctypes.byref(msg))

    def start(self):
        import threading
        self._ready = threading.Event()
        self._err = None
        self._thread = threading.Thread(target=self._thread_body, name='aiproxy-tray', daemon=True)
        self._thread.start()
        if not self._ready.wait(5):
            raise OSError('托盘启动超时: %s' % (self._err or 'unknown'))

    def stop(self):
        if self._quit:
            return
        self._quit = True
        try:
            if self.hwnd:
                nid = _NOTIFYICONDATAW()
                nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
                nid.hWnd = self.hwnd
                nid.uID = 1
                self.s.Shell_NotifyIconW(2, ctypes.cast(ctypes.byref(nid), ctypes.c_void_p))
                self.u.PostMessageW(self.hwnd, 0x0012, 0, 0)  # WM_QUIT → 泵退出
        except Exception:
            pass
        self._running = False


def _apply_window_geometry(hwnd):
    """按配置的 window_size（逻辑尺寸，与 Clash Verge 同语义）校正窗口，
    并在工作区内居中；屏幕装不下就按可用区收敛。"""
    from ctypes import wintypes
    if not hwnd:
        return False
    try:
        size = str(cfg().get('window_size') or '1291,747')
        w, h = [int(x) for x in size.split(',')]
    except Exception:
        w, h = 1291, 747
    try:
        u = ctypes.windll.user32
        # 工作区（已扣除任务栏）
        wa = wintypes.RECT()
        if not u.SystemParametersInfoW(0x0030, 0, ctypes.byref(wa), 0):
            wa.left, wa.top = 0, 0
            wa.right, wa.bottom = u.GetSystemMetrics(0), u.GetSystemMetrics(1)
        avail_w = max(400, wa.right - wa.left)
        avail_h = max(300, wa.bottom - wa.top)
        w = min(w, avail_w - 20)
        h = min(h, avail_h - 20)
        x = wa.left + max(0, (avail_w - w) // 2)
        y = wa.top + max(0, (avail_h - h) // 3)
        SWP_NOZORDER = 0x0004
        u.SetWindowPos(hwnd, 0, int(x), int(y), int(w), int(h), SWP_NOZORDER)
        # 校验：偏差过大就再硬设一次（部分 Edge 版本会自己重置窗口）
        r = wintypes.RECT()
        u.GetWindowRect(hwnd, ctypes.byref(r))
        if abs(r.left - x) > 24 or abs(r.right - r.left - w) > 24:
            u.MoveWindow(hwnd, int(x), int(y), int(w), int(h), True)
        return True
    except Exception:
        return False


def activate_edge_window():
    """打开或复用控制台窗口：已有控制台窗口就先激活并补写 edge.pid，找不到才新开一个。
    include_hidden 语义：被「最小化到托盘」隐藏的窗口同样复用并恢复显示（不重设几何，尊重用户挪过的位置）。
    多个控制台窗口（Edge 同 profile 转发 / 历史残留）只留一个，其余用 WM_CLOSE 关掉。"""
    wins = console_windows(include_hidden=True)
    if wins:
        hwnd, _wpid = wins[0]
        _wnm = _exe_name(_wpid)
        if _wpid and (is_ui_host(_wnm) or _wnm.startswith('msedge')):
            for h2, _p2 in wins[1:]:
                try:
                    if not ctypes.windll.user32.IsWindowVisible(h2):
                        continue                                        # 只收可见的重复窗口
                    ctypes.windll.user32.PostMessageW(h2, 0x0010, 0, 0)   # WM_CLOSE：关掉多余窗口
                except Exception:
                    pass
            try:
                u = ctypes.windll.user32
                hidden = not u.IsWindowVisible(hwnd)
                u.ShowWindow(hwnd, 5 if hidden else 9)   # SW_SHOW 显示隐藏窗口 / SW_RESTORE 还原最小化窗口
                u.SetForegroundWindow(hwnd)
                pidfile_write(EDGE_PID_PATH, _wpid, kind='edge', port=cfg().get('web_port') or 0)
                return True
            except Exception:
                pass
    pidfile_clear(EDGE_PID_PATH)
    try:
        open_app_window('http://127.0.0.1:%d/' % cfg()['web_port'])
    except Exception:
        pass
    return False


def _console_post(path, body=None, timeout=8):
    """向已运行的控制台进程发 POST（不走系统代理）；失败返回 None。"""
    try:
        req = urllib.request.Request(
            'http://127.0.0.1:%d%s' % (cfg()['web_port'], path),
            data=json.dumps(body or {}).encode('utf-8'),
            headers={'Content-Type': 'application/json'}, method='POST')
        with opener_direct().open(req, timeout=timeout) as r:
            raw = r.read()
            return json.loads(raw.decode('utf-8')) if raw else {}
    except Exception:
        return None


def activate_or_quit(open_browser=True):
    """单实例：已有可用控制台实例时，把它拉到前台并让本进程退出（返回 True）。
    2026-12-16：本进程马上要退出，不能自己开窗口——open_app_window 里的 _grab 线程会随进程结束而死，
    edge.pid 写不进去（后续双击重复开窗、托盘退出杀不掉窗口）。改为 POST /api/activate 交给常驻实例。
    三重确认不通过一律当残留，清记录后由本进程继续起服务。"""
    alive, _old_gui = gui_alive()
    if not alive:
        pidfile_clear(GUI_PID_PATH)
        return False
    if open_browser:
        if not isinstance(_console_post('/api/activate', {'start': True}), dict):
            activate_edge_window()
    return True


def restart_console(delay=2):
    """重启控制台进程（自更新后用）：先安排一个延时拉起新进程的任务，再退出当前进程；内核与代理端口不受影响。
    2026-12-16 修：宿主的 Job 不允许 CREATE_BREAKAWAY_FROM_JOB（实测 PermissionError/拒绝访问），直接 Popen 的
    延时 PowerShell 会随本进程一起被收走 → 控制台自重启后起不来（实测 gui=0、7899 不再监听）。
    改走 WMI Win32_Process.Create：新进程挂在 WmiPrvSE 下，天然不在本进程的 Job 里；WMI 不可用时退回原 Popen。
    2026-12-18：窗口改由 aiproxy.exe 宿主承载，重启前必须先给宿主发 WM_CLOSE ——
    否则新宿主起来看到旧窗口还活着就直接退出，页面留在已死的后端上一直转圈。
    2026-12-23 修：WM_CLOSE 只关窗，WebView2 宿主进程不保证退出（实测 host 进程在窗口关闭后
    仍存活），新宿主照样看到旧窗口而退出。改为发完 WM_CLOSE 后轮询宿主进程，几秒内没死就
    强制结束它——只杀宿主（aiproxy.exe）进程树，绝不动后端/内核。"""
    try:
        rec_e = pidfile_read(EDGE_PID_PATH) or {}
        wpid_e = int(rec_e.get('pid') or 0)
        if wpid_e:
            for hwnd, wpid in console_windows(include_hidden=True):
                if wpid != wpid_e:
                    continue
                ctypes.windll.user32.ShowWindow(hwnd, 5)   # 隐藏到托盘的先显示，否则收不到关窗
                ctypes.windll.user32.PostMessageW(hwnd, 0x0010, 0, 0)
        # 等宿主真正退出；不退出则强制结束（只结束宿主进程树，内核与代理不受影响）
        for _ in range(15):
            if not proc_alive(wpid_e):
                break
            time.sleep(0.2)
        if wpid_e and proc_alive(wpid_e):
            try:
                subprocess.call(['taskkill', '/PID', str(wpid_e), '/T', '/F'],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass
    except Exception as e:
        log_error('restart_console', e, '关闭旧控制台窗口失败（继续重启）')
    time.sleep(0.4)
    cmdl = os.path.join(ROOT, 'aiproxy.cmd')
    if os.path.exists(cmdl):
        target, args = 'cmd', '/c "%s"' % cmdl
    else:
        target, args = sys.executable, '"%s" gui' % os.path.join(ROOT, 'aiproxy.py')
    ps = ("Start-Sleep -Seconds %d; Start-Process -FilePath '%s' -ArgumentList '%s' -WorkingDirectory '%s'"
          % (int(delay), target, args.replace("'", "''"), ROOT.replace("'", "''")))
    kw = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    launched = False
    try:
        # 2026-12-16 实测：宿主把本进程挂在禁止 breakaway 的 Job 里，直接 Popen 的延时子进程会随本进程退出被一起收走。
        # 让资源管理器（explorer.exe，不属于本 Job）去起一个隐藏的 VBScript：等 2 秒 → 隐藏运行 aiproxy.cmd。
        # VBS 内容全 ASCII，用脚本自身目录定位，避免中文路径编码问题。
        vbs = os.path.join(ROOT, '_relaunch_console.vbs')
        with open(vbs, 'w', encoding='ascii') as f:
            f.write('Set fso = CreateObject("Scripting.FileSystemObject")\r\n'
                    'd = fso.GetParentFolderName(WScript.ScriptFullName)\r\n'
                    'WScript.Sleep %d\r\n'
                    'CreateObject("WScript.Shell").Run "cmd /c """ & d & "\\aiproxy.cmd""", 0, False\r\n'
                    % (int(delay) * 1000))
        subprocess.Popen(['explorer.exe', vbs], creationflags=0x00000008, **kw)
        launched = True
    except Exception:
        launched = False
    if not launched:
        try:
            subprocess.Popen(['powershell', '-NoProfile', '-WindowStyle', 'Hidden', '-Command', ps],
                             creationflags=0x00000008 | 0x00000200, **kw)
        except Exception as e:
            log_error('restart_console', e, '拉起新控制台进程失败')
    time.sleep(0.5)
    os._exit(0)


