# ---------------------------------------------------------------- 控制台（Web，仿 Clash Verge 布局）

PAC_JS = """// aiproxy PAC：只有列表里的域名走代理，其余 DIRECT
var P = 'PROXY 127.0.0.1:%d; DIRECT';
var D = %s;
function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  for (var i = 0; i < D.length; i++) { if (host === D[i] || host.endsWith('.' + D[i])) return P; }
  return 'DIRECT';
}
"""

STATIC = {
    '/': ('index.html', 'text/html; charset=utf-8'),
    '/index.html': ('index.html', 'text/html; charset=utf-8'),
    '/app.css': ('app.css', 'text/css; charset=utf-8'),
    '/app.js': ('app.js', 'application/javascript; charset=utf-8'),
    '/favicon.svg': ('favicon.svg', 'image/svg+xml'),
    '/favicon.ico': ('favicon.svg', 'image/svg+xml'),
}

# 控制台会话级 CSRF token：启动时随机生成，注入首页 HTML 的 meta，POST/DELETE 需带 X-AIProxy-Token。
# 注意：自定义头/token 只是 CSRF/跨站防护，不是身份认证，不能替代真正的权限校验。
_CONSOLE_TOKEN = secrets.token_hex(16)


def _inject_console_token(body):
    try:
        if b'aiproxy-token' in body:
            return body
        meta = ('<meta name="aiproxy-token" content="%s">' % _CONSOLE_TOKEN).encode('utf-8')
        low = body.lower()
        i = low.find(b'<head>')
        if i >= 0:
            pos = i + len(b'<head>')
            return body[:pos] + meta + body[pos:]
        return meta + body
    except Exception:
        return body


def pac_text():
    port = cfg()['port']
    doms = []
    for ln in build_rules():
        if ln.startswith('DOMAIN-SUFFIX,') and ln.endswith(',' + GROUP):
            doms.append(ln.split(',')[1])
    return PAC_JS % (port, json.dumps(doms))


# 操作锁：start/stop/test/reload 这类长操作同一时间只跑一个；控制台显示「正在…」
_op_lock = threading.Lock()
BUSY = {'op': ''}
JOBS = {}
JOB_LOCK = threading.Lock()


def _busy(op):
    if _op_lock.acquire(blocking=False):
        BUSY['op'] = op
        return True
    return False


def _free():
    BUSY['op'] = ''
    _op_lock.release()


def run_job(op, fn):
    """后台跑一个长操作，stdout 进 JOBS[id].out；返回 job id，忙时返回 None。"""
    if not _busy(op):
        return None
    jid = '%d' % int(time.time() * 1000)
    j = {'id': jid, 'op': op, 'out': '', 'done': False, 'ok': None, 't0': time.time(), 't1': 0}
    with JOB_LOCK:
        JOBS[jid] = j
        for k in list(JOBS)[:-30]:
            JOBS.pop(k, None)

    def run():
        import io, contextlib

        class _Live(io.StringIO):
            def write(self, s):
                n = super().write(s)
                j['out'] = self.getvalue()[-30000:]
                return n

        try:
            with contextlib.redirect_stdout(_Live()):
                ok = fn()
            j['ok'] = bool(ok)
        except Exception as e:
            j['ok'] = False
            j['err'] = str(e)
            log_error('run_job:' + str(op), e, '后台作业异常')
        finally:
            j['done'] = True
            j['t1'] = time.time()
            _free()
            _pick_progress('', 0)
            # 2026-12-23 修：test 作业的 finally 里 save_state() 若写盘失败（权限/占用），
            # testing 会残留 True，面板一直显示「测速中」、再点测速被挡。这里兜底清一次，
            # 保证作业结束必清，不受 _test 内部写盘成败影响。
            try:
                with _STATE_LOCK:
                    _st = state()
                    if _st.get('testing'):
                        _st['testing'] = False
                        save_state()
            except Exception as e:
                log_error('run_job:' + str(op), e, '清理 testing 标记失败')
    threading.Thread(target=run, daemon=True).start()
    return jid


def core_mode():
    r = api('GET', '/configs', timeout=5)
    return r.get('mode', 'rule') if isinstance(r, dict) else 'rule'


def set_core_mode(mode):
    """rule / global / direct。global 时把 GLOBAL 组指向 AI 组，否则保持 AI 组自身。"""
    if mode not in ('rule', 'global', 'direct'):
        return {'error': 'bad mode'}
    r = api('PATCH', '/configs', {'mode': mode}, timeout=10)
    if r.get('error'):
        return r
    if mode == 'global':
        api('PUT', '/proxies/%s' % q('GLOBAL'), {'name': GROUP}, timeout=10)
    # 对标 Verge onChangeMode：模式切换断开全部连接，旧模式的直连/代理连接不残留
    close_all_connections()
    return {'ok': True, 'mode': mode}


def groups_payload():
    r = api('GET', '/proxies', timeout=10)
    out = []
    for name, p in (r.get('proxies') or {}).items():
        if name.startswith(VERIFY_GROUP_PREFIX):
            continue        # 并发验证用的内部选择组，不在代理页展示
        if p.get('type') in GROUP_TYPES:
            out.append({'name': name, 'type': p.get('type', ''), 'now': p.get('now', ''), 'all': p.get('all') or []})
    out.sort(key=lambda g: ({GROUP: 0, GROUP_AUTO: 1, GROUP_FB: 2, GROUP_G: 3, GROUP_G_AUTO: 4, GROUP_G_FB: 5}.get(g['name'], 9), g['name']))
    return out


def autostart_path():
    base = os.environ.get('APPDATA') or ''
    return os.path.join(base, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup', 'aiproxy.lnk') if base else ''


def autostart_enabled():
    p = autostart_path()
    return bool(p) and os.path.exists(p)


def set_autostart(on):
    """开机自启 = 在「启动」文件夹放一个指向 aiproxy.cmd 的快捷方式（用户在界面里显式打开才写）。"""
    p = autostart_path()
    if not p:
        return False, 'APPDATA 不可用'
    if not on:
        if os.path.exists(p):
            os.remove(p)
        return True, '已移除开机自启：%s' % p
    cmdl = os.path.join(ROOT, 'aiproxy.cmd')
    target = cmdl if os.path.exists(cmdl) else sys.executable
    args = '' if os.path.exists(cmdl) else (' "%s" gui' % os.path.join(ROOT, 'aiproxy.py'))
    ps = ("$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('%s'); "
          "$s.TargetPath = '%s'; $s.WorkingDirectory = '%s'; $s.Arguments = '%s'; "
          "$s.Description = 'aiproxy AI 代理'; $s.Save()") % (p, target, ROOT, args.strip())
    out = subprocess.run(['powershell', '-NoProfile', '-WindowStyle', 'Hidden', '-Command', ps], capture_output=True,
                         text=True, encoding='utf-8', errors='replace', timeout=30, creationflags=0x08000000)
    if out.returncode != 0 or not os.path.exists(p):
        return False, (out.stderr or '').strip()[:300] or '快捷方式写入失败'
    return True, '已设置开机自启：%s' % p


_STATUS_CACHE = {'t': 0.0, 'v': None}
STATUS_TTL = 1.2       # 秒；页面 2.5s 轮询一次，多个标签页/重复刷新时省掉重复的内核请求

_RULES_COUNT = {'key': None, 'n': 0}


def rules_count():
    """只为了给页面显示规则条数，别每次轮询都重读两个规则文件再拼 600 条字符串。
    规则文件或内核配置一变（mtime 变）才重算。"""
    try:
        key = (os.path.getmtime(RULES_PATH), os.path.getmtime(RULES_GOOGLE_PATH),
               os.path.getmtime(CORE_CFG) if os.path.exists(CORE_CFG) else 0)
    except Exception:
        return len(build_rules())
    if _RULES_COUNT['key'] != key:
        _RULES_COUNT['key'] = key
        _RULES_COUNT['n'] = len(build_rules())
    return _RULES_COUNT['n']


def status_invalidate():
    """任何会改变状态的 POST/DELETE 后调用，让下一次 /api/status 重新采。"""
    _STATUS_CACHE['t'] = 0.0


def _group_nows(names):
    """取各组当前节点（now）。
    2026-12-25 性能实测：GET /proxies 一次拿全表 197KB、5.9ms；改成每组各打 /proxies/<组> 并发，
    响应只 11KB + 27KB、2.4ms —— 只为拿 now 却拖 197KB 全表太亏。并发发，单组失败不影响其它组。"""
    out = {n: '' for n in names}

    def one(name):
        r = api('GET', '/proxies/%s' % q(name), timeout=10)
        return name, ((r.get('now') or '') if isinstance(r, dict) else '')
    try:
        with ThreadPoolExecutor(max_workers=len(names) or 1) as ex:
            for name, now in ex.map(one, names):
                if name in out:
                    out[name] = now
    except Exception:
        pass
    return out


def status_payload(fresh=False):
    if not fresh and _STATUS_CACHE['v'] is not None and time.time() - _STATUS_CACHE['t'] < STATUS_TTL:
        return _STATUS_CACHE['v']
    c = cfg()
    with _STATE_LOCK:
        st = copy.deepcopy(state())
    v = api('GET', '/version', timeout=3)
    running = 'version' in v and pid_alive(read_pid())
    now, nodes, mode = '', [], 'rule'
    gnow = ''
    if running:
        try:
            gnows = _group_nows((GROUP, GROUP_G))
            now, gnow = gnows[GROUP], gnows[GROUP_G]
            nodes = all_nodes()
            mode = core_mode()
        except Exception:
            pass
    en, sv, owner, ov = sysproxy_info()
    mine = '127.0.0.1:%d' % c['port']
    uptime = 0
    if running:
        try:
            uptime = int(time.time() - os.path.getmtime(PID_PATH))
        except Exception:
            pass
    traf = {'conns': 0, 'up_total': 0, 'down_total': 0, 'mem': 0}
    if running:
        try:
            cc = api('GET', '/connections', timeout=3)
            if isinstance(cc, dict) and 'connections' in cc:
                traf = {'conns': len(cc.get('connections') or []), 'up_total': int(cc.get('uploadTotal') or 0),
                        'down_total': int(cc.get('downloadTotal') or 0), 'mem': int(cc.get('memory') or 0)}
        except Exception:
            pass
    ai_geo_info = st.get('ai_geo_info') or {}
    ai_geo_stale = time.time() - int(st.get('ai_geo_time') or 0) > 300
    if running and (ai_geo_stale or geo_info_incomplete(ai_geo_info)):
        # 过期或只剩 IP/colo 时后台补探；归属不全时把重试限为 120 秒一次。
        refresh_ai_geo_bg(120 if geo_info_incomplete(ai_geo_info) else 20)
    out = {
        'running': running, 'version': v.get('version', ''), 'pid': read_pid() if running else 0,
        'traffic_stats': traf,
        'geo_info': st.get('geo_info') or {}, 'geo_time': st.get('geo_time', 0),
        'sys_info': {'os': platform.platform(), 'arch': platform.machine(), 'py': platform.python_version(), 'app': VERSION_LABEL},
        'admin': is_running_as_admin(),
        'port': c['port'], 'api_port': c['api_port'], 'web_port': c['web_port'],
        'selected': now, 'pinned': st.get('pinned', ''), 'backup': st.get('backup', []), 'bad': st.get('bad', {}),
        # 2026-12-23：AI 出口地区硬锁，界面用来显示「AI 出口锁：美国」
        'ai_lock': ai_lock_code(), 'ai_lock_label': ai_lock_label(ai_lock_code()) if ai_lock_code() else '',
        'ai_lock_ok': (not ai_lock_code()) or not lock_mismatch(st.get('ai_geo_info'), ai_lock_code()),
        'global_selected': gnow, 'global_pinned': st.get('global_pinned', ''), 'global_backup': st.get('global_backup', []),
        'bad_global': st.get('bad_global', {}),
        'global_verify': {k: list(v) for k, v in (st.get('global_verify') or {}).items()},
        'watch_global_ok': st.get('watch_global_ok', 0),
        'nodes_total': len(nodes), 'nodes_alive': sum(1 for n in nodes if n['alive']),
        'last_verify': {k: list(v) for k, v in (st.get('last_verify') or {}).items()},
        'claude_region': st.get('claude_region', ''),
        'exit_geo': st.get('exit_geo', ''),
        'ai_geo_info': st.get('ai_geo_info') or {}, 'ai_geo_time': st.get('ai_geo_time', 0), 'ai_exit_geo': st.get('ai_exit_geo', ''), 'ai_geo_node': st.get('ai_geo_node', ''),
        'testing': bool(st.get('testing')), 'last_test': st.get('last_test', 0),
        'pick_progress': pick_progress_snapshot(),
        'mode': mode, 'busy': BUSY['op'], 'uptime': uptime,
        'sysproxy': {'enabled': en, 'server': sv, 'owner': owner, 'mine': sv == mine, 'recorded': st.get('sysproxy') or 'off'},
        'tun': {'enabled': bool(c.get('tun_enabled')), 'stack': c.get('tun_stack') or 'system',
                'active': bool(c.get('tun_enabled') and running and is_running_as_admin())},
        'dns': {'nameserver': c.get('dns_nameserver') or [], 'fake_ip': bool(c.get('dns_fake_ip')),
                'fake_ip_domains': FAKE_IP_DOMAINS, 'default_nameserver': DNS_CN_DEFAULT,
                'respect_rules': True},
        'watch_interval': int(c.get('watch_interval', 300)),
        'stats_today': stats_today(), 'alerts': stats_alerts(),
        'watchdog_ok': st.get('watch_last_ok', 0), 'watchdog_bad': st.get('bad', {}),
        'watch_recheck': WATCH_RECHECK,
        'breaker': {'enabled': bool(c.get('breaker', True)), 'trips': _BREAKER['trips'],
                    'last_trip': int(_BREAKER['last_trip']), 'last_group': _BREAKER['last_reason'],
                    'fails': len(_BREAKER['events']), 'window': BREAKER_WINDOW},
        'autostart': autostart_enabled(), 'theme': c.get('theme', 'system'),
        'subs': [{'name': s['name'], 'url': s['url'], 'count': s.get('count', 0), 'cached': s.get('cached', '-'),
                  'enabled': s.get('enabled', True), 'via': s.get('via', ''), 'userinfo': s.get('userinfo') or {},
                  'health': s.get('health') or {}, 'auto_disabled': bool(s.get('auto_disabled')),
                  'disabled_reason': s.get('disabled_reason', '')} for s in c['subs']],
        'rules_count': rules_count(), 'root': ROOT, 'core_version': CORE_VERSION, 'app_version': VERSION,
        'app_label': VERSION_LABEL,
        'repo': REPO, 'repo_raw': REPO_RAW, 'repo_prog': REPO_PROG, 'sub_repo': SUB_REPO_RAW,
        'update': latest_release(),
        'settings': {k: c.get(k) for k in ('test_url', 'test_timeout', 'speed_url', 'log_level', 'exclude_types', 'exclude_types_allow_regions', 'exclude_regions', 'watch_interval',
                                            'port', 'api_port', 'web_port', 'theme', 'rule_sets', 'final', 'window_size',
                                            'close_action', 'cache_auto_clean', 'ai_region_lock', 'global_region_prefer')},
    }
    _STATUS_CACHE['t'] = time.time()
    _STATUS_CACHE['v'] = out
    return out


