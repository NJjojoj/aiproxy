# ---------------------------------------------------------------- 进程管理

def pid_alive(pid):
    if not pid:
        return False
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    try:
        code = ctypes.c_ulong()
        if k32.GetExitCodeProcess(h, ctypes.byref(code)) and code.value == 259:
            buf = ctypes.create_unicode_buffer(1024)
            n = ctypes.c_ulong(1024)
            if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
                return os.path.basename(buf.value).lower() == 'mihomo.exe'
            return True
        return False
    finally:
        k32.CloseHandle(h)


def proc_alive(pid):
    """通用进程存活检查（不限定可执行名，用于 gui / edge 进程）。"""
    if not pid:
        return False
    try:
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(k32.GetExitCodeProcess(h, ctypes.byref(code)) and code.value == 259)
        finally:
            k32.CloseHandle(h)
    except Exception:
        return False


def kill_proc(pid, tree=True):
    """强制结束进程（默认含进程树，tree=False 只杀自己），失败返回 False。"""
    if not pid or not proc_alive(pid):
        return False
    try:
        # 2026-12-18 诊断：谁在杀窗口进程（排查控制台无故消失）
        import traceback as _tb
        st = [f.name for f in _tb.extract_stack()[-4:-1]]
        print('[kill] pid=%s tree=%s by %s' % (pid, tree, ' <- '.join(st)))
    except Exception:
        pass
    try:
        cmd = ['taskkill', '/PID', str(pid), '/F'] + (['/T'] if tree else [])
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        return not proc_alive(pid)
    except Exception:
        return False


def _exe_name(pid):
    """取进程可执行文件名（小写），失败返回空串。仅需 PROCESS_QUERY_LIMITED_INFORMATION。"""
    if not pid:
        return ''
    try:
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, pid)
        if not h:
            return ''
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = ctypes.c_ulong(1024)
            if not k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return ''
            return os.path.basename(buf.value).lower()
        finally:
            k32.CloseHandle(h)
    except Exception:
        return ''


# ---- 控制台窗口宿主（2026-12-18）---------------------------------------------
# 界面从 msedge.exe --app 换成自带宿主后，2026-12-18 再进一步：宿主 exe 直接叫 aiproxy.exe，
# 双击就是它（任务管理器/任务栏里主程序就是 aiproxy），它负责起后端并开窗；后端 python 改名
# aiproxy-core.exe 跑在后台。python 自己（命令行模式）需要开窗时仍会用 UI_HOST 拉起宿主。
UI_HOST = os.path.join(ROOT, 'runtime', 'webview', 'aiproxy.exe')
CORE_EXE = os.path.join(ROOT, 'runtime', 'aiproxy-core.exe')


def is_ui_host(exe_name):
    """进程名是否属于控制台窗口宿主（新版 aiproxy.exe / 旧版 aiproxy-host.exe）。
    后端自己叫 aiproxy-core.exe，所以 'aiproxy.exe' 只会是宿主，不会误判。"""
    n = (exe_name or '').lower()
    return n == 'aiproxy.exe' or n.startswith('aiproxy-host') or n.startswith('aiproxy_host')


def webview2_version():
    """本机 WebView2 运行时版本，未安装返回空串（查注册表，两种安装范围都看）。"""
    try:
        import winreg
        key = r'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
        for root, path in ((winreg.HKEY_LOCAL_MACHINE, key),
                           (winreg.HKEY_LOCAL_MACHINE, key.replace('WOW6432Node\\', '')),
                           (winreg.HKEY_CURRENT_USER, key.replace('WOW6432Node\\', ''))):
            try:
                with winreg.OpenKey(root, path) as k:
                    pv = str(winreg.QueryValueEx(k, 'pv')[0] or '')
                    if pv and pv != '0.0.0.0':
                        return pv
            except OSError:
                continue
    except Exception:
        pass
    return ''


def ui_host_ready():
    """宿主可用 = 可执行文件在 + WebView2 运行时已安装。"""
    return os.path.exists(UI_HOST) and bool(webview2_version())


def port_listening(port, host='127.0.0.1', timeout=0.35):
    """本机端口是否有人在听：试连一次，不发任何业务数据。"""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


def pidfile_write(path, pid, kind='', port=0):
    """写结构化 pid 记录：pid + 进程名 + 端口 + 启动时间，供下次启动做三重确认。"""
    try:
        os.makedirs(RUN, exist_ok=True)
        rec = {'pid': int(pid), 'name': _exe_name(pid) or '', 'kind': kind,
               'port': int(port or 0), 'started': int(time.time())}
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(rec, f)
        return rec
    except Exception:
        return {}


def pidfile_read(path):
    """读 pid 记录，兼容旧的纯数字格式；读不到返回 {}。"""
    try:
        with open(path, 'r', encoding='utf-8') as f:
            raw = f.read().strip()
        if not raw:
            return {}
        if raw.startswith('{'):
            d = json.loads(raw)
            return d if isinstance(d, dict) else {}
        return {'pid': int(raw), 'name': '', 'port': 0}
    except Exception:
        return {}


def pidfile_clear(path):
    try:
        os.remove(path)
    except Exception:
        pass


def gui_alive():
    """控制台实例三重确认：pid 活 + 进程名是 python/pythonw + web_port 在听。
    返回 (是/否, pid)。任一不符即当残留记录，不误杀 PID 被复用的无关进程。"""
    rec = pidfile_read(GUI_PID_PATH)
    pid = int(rec.get('pid') or 0)
    if not pid or pid == os.getpid() or not proc_alive(pid):
        return False, 0
    nm = _exe_name(pid)
    if nm and not (nm.startswith('python') or nm.startswith('aiproxy')):
        return False, 0
    try:
        port = int(rec.get('port') or cfg().get('web_port') or 7899)
    except Exception:
        port = 7899
    if not port_listening(port):
        return False, 0
    return True, pid


def proc_cmdline(pid):
    """读 64 位进程命令行（ctypes + NtQueryInformationProcess，零依赖），失败返回 ''。
    用于区分 Edge --app 应用窗口（cmdline 带 --app=）与普通 Edge 标签页（标题撞车）。"""
    k32 = ctypes.windll.kernel32
    ntdll = ctypes.windll.ntdll
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, int(pid))
    if not h:
        return ''
    try:
        class _PBI(ctypes.Structure):
            _fields_ = [('Reserved1', ctypes.c_void_p),
                        ('PebBaseAddress', ctypes.c_void_p),
                        ('Reserved2', ctypes.c_void_p * 2),
                        ('UniqueProcessId', ctypes.c_void_p),
                        ('Reserved3', ctypes.c_void_p)]
        pbi = _PBI()
        retlen = ctypes.c_ulong()
        if ntdll.NtQueryInformationProcess(h, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(retlen)):
            return ''
        if not pbi.PebBaseAddress:
            return ''
        read = ctypes.c_size_t()
        rtl = ctypes.c_void_p()
        if not k32.ReadProcessMemory(h, ctypes.c_void_p(pbi.PebBaseAddress + 0x20),
                                     ctypes.byref(rtl), ctypes.sizeof(rtl), ctypes.byref(read)):
            return ''
        if not rtl.value:
            return ''
        class _US(ctypes.Structure):
            _fields_ = [('Length', ctypes.c_ushort), ('MaximumLength', ctypes.c_ushort), ('Buffer', ctypes.c_void_p)]
        us = _US()
        if not k32.ReadProcessMemory(h, ctypes.c_void_p(rtl.value + 0x70),
                                     ctypes.byref(us), ctypes.sizeof(us), ctypes.byref(read)):
            return ''
        if not us.Length or not us.Buffer:
            return ''
        buf = ctypes.create_unicode_buffer(us.Length // 2)
        if not k32.ReadProcessMemory(h, us.Buffer, buf, us.Length, ctypes.byref(read)):
            return ''
        return buf.value
    except Exception:
        return ''
    finally:
        k32.CloseHandle(h)


def console_windows(title_hint='aiproxy', include_hidden=False):
    """枚举所有控制台窗口，返回 [(hwnd, pid), ...]（按 EnumWindows 的 z 序，最上层在前）。
    Edge --app 启动器转发后自身立即退出，Popen 的 pid 不可信，只有窗口所属 PID 可信。
    2026-12-15 加固：窗口所属进程 cmdline 带 --app=（Edge --app 应用窗口特征）才算，
    排除标题撞车的普通 Edge 标签页（2026-12-15 实踩：旧标签页冒充控制台，页面假旧）；
    msedge 进程读不到 cmdline 时（拒绝 PROCESS_VM_READ）退回标题 + 进程名判定。
    include_hidden=True：把被「最小化到托盘」隐藏的窗口也算上（窗口守护 / 托盘恢复用）。"""
    from ctypes import wintypes
    hits = []
    try:
        u = ctypes.windll.user32
        EnumProc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)

        def cb(hwnd, lparam):
            if not include_hidden and not u.IsWindowVisible(hwnd):
                return True
            # 2026-12-18：WebView2 宿主会额外建一个 1×1 的隐藏辅助窗口，标题里也带 aiproxy，
            # 尺寸过小的直接跳过，免得激活/关闭时认错窗口。
            wr = wintypes.RECT()
            u.GetWindowRect(hwnd, ctypes.byref(wr))
            if (wr.right - wr.left) < 100 or (wr.bottom - wr.top) < 100:
                return True
            n = u.GetWindowTextLengthW(hwnd)
            if n <= 0:
                return True
            buf = ctypes.create_unicode_buffer(n + 1)
            u.GetWindowTextW(hwnd, buf, n + 1)
            if title_hint not in (buf.value or '').lower():
                return True
            pid = ctypes.c_ulong()
            if u.GetWindowThreadProcessId(hwnd, ctypes.byref(pid)) and pid.value:
                cl = proc_cmdline(pid.value) or ''
                nm = _exe_name(pid.value) or ''
                # 2026-12-18：控制台改成自带 WebView2 宿主（aiproxy-host.exe），它没有 --app= 参数，
                # 按进程名直接认；老路径（msedge --app）保持原判据。
                if is_ui_host(nm) or '--app=' in cl.lower():
                    hits.append((int(hwnd), int(pid.value)))
                elif not cl and nm.startswith('msedge'):
                    hits.append((int(hwnd), int(pid.value)))  # cmdline 读不到但确实是 msedge（拒绝 PROCESS_VM_READ）
            return True
        cb_ref = EnumProc(cb)
        u.EnumWindows(cb_ref, 0)
    except Exception:
        return []
    return hits


def find_console_window(title_hint='aiproxy', include_hidden=False):
    """按窗口标题找控制台窗口，返回 (hwnd, pid)；找不到返回 (0, 0)。"""
    hits = console_windows(title_hint, include_hidden)
    return hits[0] if hits else (0, 0)


def edge_alive():
    """控制台窗口三重确认：记录的 pid 活 + 进程名对本程序（WebView2 宿主 / msedge）+ 该 pid 确实持有控制台窗口。
    返回 (是/否, pid)。"""
    rec = pidfile_read(EDGE_PID_PATH)
    pid = int(rec.get('pid') or 0)
    if not pid or pid == os.getpid() or not proc_alive(pid):
        return False, 0
    nm = _exe_name(pid)
    if nm and not (is_ui_host(nm) or nm.startswith('msedge')):
        return False, 0
    _hwnd, wpid = find_console_window(include_hidden=True)
    if wpid != pid:
        return False, 0
    return True, pid


def take_over_old_instance():
    """单实例接管：确认旧控制台仍在跑（pid+进程名+端口三重确认）才接管，否则只清残留记录。
    返回 True 表示接管了旧实例。"""
    alive, old_gui = gui_alive()
    if not alive:
        # 残留记录（进程已退出或 PID 被复用）：直接清掉，不杀任何进程
        pidfile_clear(GUI_PID_PATH)
        e_alive, _e = edge_alive()
        if not e_alive:
            pidfile_clear(EDGE_PID_PATH)
        return False
    print('检测到已有控制台实例（pid %d），接管：关闭旧实例…' % old_gui)
    try:
        stop_core()
    except Exception:
        pass
    kill_proc(old_gui)
    e_alive2, old_edge = edge_alive()
    if e_alive2:
        kill_proc(old_edge)
    pidfile_clear(GUI_PID_PATH)
    pidfile_clear(EDGE_PID_PATH)
    time.sleep(1)
    return True


def read_pid():
    try:
        with open(PID_PATH, 'r', encoding='utf-8') as f:
            return int(f.read().strip())
    except Exception:
        return 0


def core_ready(timeout=3):
    r = api('GET', '/version', timeout=timeout)
    return 'version' in r


def is_running():
    return pid_alive(read_pid()) and core_ready(2)


def launch_detached():
    """脱树启动内核：先试 breakaway，再普通 detached，最后 WMI。"""
    os.makedirs(LOGS, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower()}
    env['NO_PROXY'] = '127.0.0.1,localhost'
    cmd = [CORE, '-d', RUN, '-f', CORE_CFG]
    # 日志轮转：按大小把 logs/ 下所有日志（含 mihomo.log）滚动保留最近若干份
    rotate_logs_dir()
    logf = open(LOG_PATH, 'ab')
    DETACHED, NEW_GROUP, BREAKAWAY = 0x00000008, 0x00000200, 0x01000000
    for flags in (DETACHED | NEW_GROUP | BREAKAWAY, DETACHED | NEW_GROUP):
        try:
            p = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                 cwd=RUN, env=env, creationflags=flags, close_fds=True)
            logf.close()
            time.sleep(0.5)
            if p.poll() is None or pid_alive(p.pid):
                return p.pid
        except OSError:
            continue
    logf.close()
    # WMI 兜底：由 WMI 服务创建进程，完全脱离当前进程树/作业
    ps = ("$p = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments "
          "@{CommandLine='\"%s\" -d \"%s\" -f \"%s\"'; CurrentDirectory=\"%s\"}; $p.ProcessId"
          % (CORE, RUN, CORE_CFG, RUN))
    out = subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True,
                         text=True, encoding='utf-8', errors='replace', timeout=30, creationflags=0x08000000)
    m = re.search(r'(\d+)\s*$', out.stdout.strip())
    if not m:
        msg = '内核启动失败（WMI）: %s %s' % (out.stdout.strip(), out.stderr.strip())
        log_error('launch_detached', msg=msg)
        raise RuntimeError(msg)
    return int(m.group(1))


def wait_ready(timeout=40):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if core_ready(2):
            return True
        time.sleep(0.5)
    return False


def elevated_kill(pid):
    """普通权限杀不掉的提权进程，用 UAC 提权 taskkill /T /F。成功返回 True。"""
    if not pid or not proc_alive(pid):
        return True
    try:
        se = ctypes.windll.shell32.ShellExecuteW
        se.restype = ctypes.c_void_p
        se.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                       ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
        r = se(None, "runas", "taskkill", "/PID %d /T /F" % pid, None, 0)
        if not r or int(r) <= 32:
            return False
        for _ in range(40):
            if not proc_alive(pid):
                return True
            time.sleep(0.25)
    except Exception:
        pass
    return not proc_alive(pid)


def stop_core(force=True):
    pid = read_pid()
    if not pid or not pid_alive(pid):
        try:
            os.remove(PID_PATH)
        except Exception:
            pass
        return False
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
    if h:
        k32.TerminateProcess(h, 0)
        k32.CloseHandle(h)
    for _ in range(20):
        if not pid_alive(pid):
            break
        time.sleep(0.2)
    if pid_alive(pid):
        # 内核可能以管理员权限启动（开 TUN 时），普通权限杀不掉 → 提权结束
        print('内核以更高权限运行，正在请求管理员权限结束…')
        if not elevated_kill(pid):
            print('结束内核失败：请在弹出的 UAC 窗口点“是”，或手动结束 mihomo.exe')
            return False
    try:
        os.remove(PID_PATH)
    except Exception:
        pass
    return True


# ---------------------------------------------------------------- 内核安装

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def ensure_core(update=False):
    c = cfg()
    if os.path.exists(CORE) and not update:
        if not c.get('core_sha256') or sha256_file(CORE) == c['core_sha256']:
            return True
    os.makedirs(BIN, exist_ok=True)
    zpath = os.path.join(BIN, CORE_ASSET)
    if os.path.exists(zpath) and os.path.getsize(zpath) == CORE_SIZE:
        print('[setup] 复用已下载的压缩包 %s' % CORE_ASSET)
    else:
        print('[setup] 下载内核 %s (%.1f MB) ...' % (CORE_ASSET, CORE_SIZE / 1048576))
        try:
            data, via = fetch_bytes(CORE_URL, timeout=45)
        except RuntimeError as e:
            print('[setup] 失败：', e)
            log_error('ensure_core', e, '内核下载失败')
            return False
        if len(data) < 1_000_000:
            print('[setup] 下载内容异常小：%d 字节' % len(data))
            log_error('ensure_core', msg='内核下载内容异常小：%d 字节' % len(data))
            return False
        with open(zpath, 'wb') as f:
            f.write(data)
        print('[setup] 已下载 %.1f MB（通道：%s）' % (len(data) / 1048576, via))
    with zipfile.ZipFile(zpath) as z:
        names = z.namelist()
        exe = [n for n in names if n.lower().endswith('.exe')]
        if not exe:
            print('[setup] 压缩包里没有 exe：', names)
            log_error('ensure_core', msg='内核压缩包里没有 exe：%s' % names)
            return False
        if os.path.exists(CORE):
            bak = CORE + '.bak'
            if os.path.exists(bak):
                os.remove(bak)
            os.replace(CORE, bak)
        with z.open(exe[0]) as src, open(CORE, 'wb') as dst:
            shutil.copyfileobj(src, dst)
    try:
        os.remove(zpath)
    except Exception:
        pass
    c['core_sha256'] = sha256_file(CORE)
    c['core_version'] = CORE_VERSION
    save_json(CONFIG_PATH, c)
    out = subprocess.run([CORE, '-v'], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=15,
                         creationflags=0x08000000, env={k: v for k, v in os.environ.items() if 'proxy' not in k.lower()})
    ver = (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else '?'
    print('[setup] 内核就位：%s  sha256=%s  版本：%s' % (CORE, c['core_sha256'][:16] + '…', ver))
    return True


def ensure_geo():
    """补齐 geosite.dat：已就位则跳过；缺失则下载到 run/，失败忽略（geo 非分流必需，不阻塞启动）。"""
    try:
        if os.path.exists(GEO_SITE_PATH) and os.path.getsize(GEO_SITE_PATH) > 1_000_000:
            return True
        os.makedirs(RUN, exist_ok=True)
        data, via = fetch_bytes(GEO_SITE_URL, timeout=25)
        if len(data) < 1_000_000:
            print('[setup] geosite 数据异常小，跳过')
            return False
        tmp = GEO_SITE_PATH + '.tmp'
        with open(tmp, 'wb') as f:
            f.write(data)
        os.replace(tmp, GEO_SITE_PATH)
        print('[setup] geosite.dat 已就位（%.1f MB，%s）' % (len(data) / 1048576, via))
        return True
    except Exception as e:
        print('[setup] geosite 补齐跳过：%s' % e)
        log_error('ensure_geo', e, 'geosite 补齐失败（忽略）')
        return False


def cmd_setup():
    ok = ensure_core()
    ensure_geo()
    for d in (RUN, LOGS, SUBS, WEB):
        os.makedirs(d, exist_ok=True)
    if not os.path.exists(RULES_PATH):
        write_default_rules()
    print('[setup] 目录：', ROOT)
    print('[setup] 端口：代理 %d  控制 API %d  控制台 %d' % (cfg()['port'], cfg()['api_port'], cfg()['web_port']))
    if not cfg()['subs']:
        print('[setup] 还没有订阅，先：python aiproxy.py sub add <url 或本地 yaml 路径> [名字]')
    return ok


