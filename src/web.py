class _QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        import sys as _s
        et = _s.exc_info()[0]
        if et in (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            return  # 客户端断开是常态，不是故障
        log_error('http_server', _s.exc_info()[1], 'HTTP 请求处理异常')
        super().handle_error(request, client_address)


# 2026-12-18：改动类接口留一行访问日志。此前的「系统代理自己关了」只能靠排除法推：
# 托盘退出会连带停内核、stop 会多打「内核已停止」，两条都不符，最后才落到界面开关。
# 现在凡是会改状态、影响代理的 POST 都记一行，事后直接看是谁触发的。
API_AUDIT_PATHS = {
    '/api/sysproxy', '/api/window', '/api/start', '/api/stop', '/api/restart',
    '/api/restart-console', '/api/settings', '/api/mode', '/api/quit', '/api/pack',
    '/api/select', '/api/pin', '/api/subtoggle', '/api/update', '/api/reload',
}


class ConsoleHandler(http.server.BaseHTTPRequestHandler):
    server_version = 'aiproxy'

    def log_message(self, fmt, *args):
        pass

    def _send(self, data, ctype, code=200, extra=None, etag=None):
        # 2026-12-23 性能：/api/nodes 53KB、/api/groups 103KB、/api/rules 139KB 全是明文 JSON，
        # 页面每 6 秒拉一轮。gzip 后体积掉到 1/10 左右，解析同样快，网络与序列化开销都省。
        # 只压缩「会重复拉的大响应」，小响应加 gzip 头反而更慢。
        hdrs = dict(extra or {})
        raw_len = len(data)
        if code == 200 and raw_len >= 1024 and 'gzip' in (self.headers.get('Accept-Encoding') or '').lower():
            try:
                gz = gzip.compress(data, 6)
                if len(gz) < raw_len:
                    data = gz
                    hdrs['Content-Encoding'] = 'gzip'
            except Exception:
                pass
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        if etag:
            # 静态文件用 ETag + no-cache：浏览器每次带 If-None-Match 问一次，没改就 304（几十字节），
            # 改了立刻拿到新文件。原来是 no-store，app.js 111KB + app.css 66KB 每次开窗都重下。
            self.send_header('Cache-Control', 'no-cache')
            self.send_header('ETag', etag)
        else:
            self.send_header('Cache-Control', 'no-store')
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200):
        self._send(json.dumps(obj, ensure_ascii=False).encode('utf-8'), 'application/json; charset=utf-8', code)

    def _text(self, s, ctype='text/plain; charset=utf-8', code=200):
        self._send(s.encode('utf-8'), ctype, code)

    MAX_BODY = 8 * 1024 * 1024     # 控制台接口只收小 JSON；大 Content-Length 直接拒，别把内存读爆

    def _reject(self, code, obj):
        # 拒绝请求前把已到达的小请求体读掉：Windows 下未读完 body 直接关连接会触发 RST，
        # 客户端可能收不到 403 响应（CI Windows 实测 ConnectionAbortedError）。
        try:
            n = int(self.headers.get('Content-Length') or 0)
            if 0 < n <= self.MAX_BODY:
                self.rfile.read(n)
            elif n > self.MAX_BODY:
                self.close_connection = True
        except Exception:
            pass
        self._json(obj, code)

    def _guard(self, check_token=False):
        """控制台请求防护：
        - Host 头只认 127.0.0.1 / localhost（拦 DNS rebinding 与非本机 Host）；
        - Origin 若存在必须是 http(s)://127.0.0.1 或 localhost，且端口与 Host 一致；
        - Sec-Fetch-Site 为 cross-site 一律拒绝；
        - POST/DELETE 额外要求 X-AIProxy-Request: 1 与页面注入的会话级 X-AIProxy-Token。
        """
        host_raw = (self.headers.get('Host') or '').strip().lower()
        if not host_raw or '[' in host_raw:
            self._reject(403, {'error': 'bad host'})
            return False
        host, _, port = host_raw.partition(':')
        if host not in ('127.0.0.1', 'localhost'):
            self._reject(403, {'error': 'bad host'})
            return False
        org = (self.headers.get('Origin') or '').strip().lower()
        if org:
            try:
                ou = urllib.parse.urlparse(org)
                oh = ou.hostname or ''
                scheme = ou.scheme or ''
                op = str(ou.port or (443 if scheme == 'https' else 80))
            except Exception:
                oh, scheme, op = '', '', ''
            if scheme not in ('http', 'https') or oh not in ('127.0.0.1', 'localhost'):
                self._reject(403, {'error': 'bad origin'})
                return False
            hport = port or ('443' if scheme == 'https' else '80')
            if op != hport:
                self._reject(403, {'error': 'bad origin'})
                return False
        sfs = (self.headers.get('Sec-Fetch-Site') or '').strip().lower()
        if sfs == 'cross-site':
            self._reject(403, {'error': 'cross-site rejected'})
            return False
        if check_token:
            if (self.headers.get('X-AIProxy-Request') or '').strip() != '1':
                self._reject(403, {'error': 'missing request marker'})
                return False
            tok = (self.headers.get('X-AIProxy-Token') or '').strip()
            if not tok or not secrets.compare_digest(tok, _CONSOLE_TOKEN):
                self._reject(403, {'error': 'bad token'})
                return False
        return True

    def _body(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except Exception:
            n = 0
        if n < 0 or n > self.MAX_BODY:
            self._json({'error': 'body too large'}, 413)
            self.close_connection = True
            return None
        raw = self.rfile.read(n) if n else b''
        try:
            return json.loads(raw.decode('utf-8')) if raw else {}
        except Exception:
            return {}

    def _sse_relay(self, core_path, timeout=3600):
        """把内核的流式接口（/traffic、/logs）转成 SSE 给页面。"""
        c = cfg()
        req = urllib.request.Request('http://127.0.0.1:%d%s' % (c['api_port'], core_path),
                                     headers={'Authorization': 'Bearer ' + c['secret']})
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream; charset=utf-8')
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('Connection', 'keep-alive')
        self.send_header('X-Accel-Buffering', 'no')
        self.end_headers()
        try:
            with opener_direct().open(req, timeout=timeout) as r:
                for raw in r:
                    line = raw.strip()
                    if not line:
                        continue
                    self.wfile.write(b'data: ' + line + b'\n\n')
                    self.wfile.flush()
        except Exception as e:
            log_error('_sse_relay', e, 'SSE 转发异常：%s' % core_path)
        finally:
            self.close_connection = True

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        p, qs = u.path, urllib.parse.parse_qs(u.query)
        if not self._guard(check_token=False):
            return
        if p in STATIC:
            fn, ctype = STATIC[p]
            fp = os.path.join(WEB, fn)
            try:
                with open(fp, 'rb') as f:
                    body = f.read()
            except Exception as e:
                log_error('console_static', e, '读取静态文件失败：%s' % fn)
                self._text('缺少 %s' % fn, code=500)
                return
            if fn == 'index.html':
                # 每次打开页面注入当前会话 token；不缓存 HTML，避免控制台重启后拿到旧 token
                self._send(_inject_console_token(body), ctype)
                return
            # 静态资源走 ETag：app.js/app.css 每次开窗都拉一遍，没改就回 304
            tag = '"%s"' % hashlib.md5(body).hexdigest()[:16]
            if (self.headers.get('If-None-Match') or '').strip() == tag:
                self.send_response(304)
                self.send_header('ETag', tag)
                self.send_header('Cache-Control', 'no-cache')
                self.end_headers()
                return
            self._send(body, ctype, etag=tag)
        elif p == '/proxy.pac':
            self._send(pac_text().encode('utf-8'), 'application/x-ns-proxy-autoconfig')
        elif p == '/api/status':
            self._json(status_payload())
        elif p == '/api/dns-check':
            self._json(dns_check())
        elif p == '/api/env':
            self._json(env_payload())
        elif p == '/api/nodes':
            nodes = all_nodes() if is_running() else []
            nodes.sort(key=lambda x: (not x['alive'], x['delay'] or 99999))
            self._json({'nodes': nodes})
        elif p == '/api/custom':
            cl = load_custom_nodes()
            live = {}
            if is_running():
                # 自建节点在内核里是顶层 proxies（providers API 里的 default 组），all_nodes() 会跳过它，
                # 之前这里用 all_nodes() 建映射导致自建节点全部误显示为死节点；改为直接查 /proxies 全表。
                try:
                    r = api('GET', '/proxies', timeout=20)
                    for name, px in (r.get('proxies') or {}).items():
                        if not isinstance(px, dict) or px.get('type') in GROUP_TYPES:
                            continue
                        hist = px.get('history') or (px.get('extra') or {}).get('history') or []
                        last = hist[-1] if hist else {}
                        live[name] = {'alive': bool(px.get('alive', (px.get('extra') or {}).get('alive', False))),
                                      'delay': last.get('delay', 0) if isinstance(last, dict) else 0}
                except Exception:
                    live = {n['name']: n for n in all_nodes()}
            self._json({'nodes': [{'index': i, 'name': n['name'], 'type': n.get('type', ''),
                                   'server': n.get('server', ''), 'port': n.get('port', ''),
                                   'alive': bool(live.get(n['name'], {}).get('alive')),
                                   'delay': (live.get(n['name'], {}) or {}).get('delay')}
                                  for i, n in enumerate(cl)]})
        elif p == '/api/customclean':
            def _cc():
                return {'removed': cmd_custom_clean()}
            jid = run_job('customclean', _cc)
            self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
        elif p == '/api/groups':
            self._json({'groups': groups_payload() if is_running() else [], 'mode': core_mode() if is_running() else 'rule'})
        elif p == '/api/rules':
            r = api('GET', '/rules', timeout=10) if is_running() else {}
            self._json({'rules': (r.get('rules') or []) if isinstance(r, dict) else []})
        elif p == '/api/connections':
            r = api('GET', '/connections', timeout=10) if is_running() else {}
            self._json(r if isinstance(r, dict) else {})
        elif p == '/api/traffic':
            if is_running():
                self._sse_relay('/traffic')
            else:
                self._json({'error': 'not running'}, 503)
        elif p == '/api/logs':
            if is_running():
                lvl = (qs.get('level') or ['info'])[0]
                self._sse_relay('/logs?level=%s' % q(lvl))
            else:
                self._json({'error': 'not running'}, 503)
        elif p == '/api/log':
            src = (qs.get('source') or ['core'])[0]
            n_raw = (qs.get('n') or ['80'])[0]
            n = int(n_raw) if n_raw.isdigit() else 80
            if src == 'error':
                self._json({'log': tail_log(n, ERROR_LOG_PATH), 'source': 'error'})
            else:
                self._json({'log': tail_log(n), 'source': 'core'})
        elif p == '/api/rules-file':
            rp = RULES_GOOGLE_PATH if (qs.get('file') or [''])[0] == 'google' else RULES_PATH
            try:
                with open(rp, 'r', encoding='utf-8') as f:
                    self._text(f.read())
            except Exception as e:
                log_error('api_rules_file', e, '读取规则文件失败：%s' % rp)
                self._text(str(e), code=500)
        elif p == '/api/job':
            jid = (qs.get('id') or [''])[0]
            with JOB_LOCK:
                j = JOBS.get(jid)
                self._json(dict(j) if j else {'error': 'no such job'}, 200 if j else 404)
        elif p == '/api/delay':
            name = (qs.get('name') or [''])[0]
            self._json({'name': name, 'delay': delay_one(name) if name and is_running() else 0})
        elif p == '/api/manifest':
            m = repo_manifest(force='force' in qs)
            self._json({'repo': SUB_REPO_RAW, 'raw': SUB_REPO_RAW, 'manifest': m['data'], 'via': m['via'], 'err': m['err'],
                        'subs': [{'name': s['name'], 'url': s.get('url', '')} for s in cfg()['subs']]})
        elif p == '/api/verify':
            if not is_running():
                self._json({'error': 'not running'}, 503)
            else:
                if 'global' in qs:
                    tv = verify_targets('global')
                    one = (qs.get('only') or [''])[0]
                    if one:
                        tv = [t for t in tv if t[0] == one] or tv
                    res = verify_via_proxy(None, timeout=12, checks=tv, group='global')
                    new = verify_public(res)
                    with _STATE_LOCK:
                        st = state()
                        if one:      # 单测重测只更新这一项，别把其它目标的结果冲掉
                            merged = dict(st.get('global_verify') or {}) if isinstance(st.get('global_verify'), dict) else {}
                            merged.update(new)
                            st['global_verify'] = merged
                        else:
                            st['global_verify'] = new
                        st['watch_global_ok'] = int(time.time())
                        save_state()
                    self._json({'results': {k: list(v) for k, v in res.items() if not k.startswith('_')}, 'scope': 'global', 'ok': node_ok_for_global(res, tv)})
                else:
                    tv = verify_targets('ai')
                    one = (qs.get('only') or [''])[0]
                    if one:
                        tv = [t for t in tv if t[0] == one] or tv
                    res = verify_via_proxy(None, timeout=12, checks=tv)
                    new = verify_public(res)
                    with _STATE_LOCK:
                        st = state()
                        if one:      # 单测重测只更新这一项，别把其它目标的结果冲掉
                            merged = dict(st.get('last_verify') or {}) if isinstance(st.get('last_verify'), dict) else {}
                            merged.update(new)
                            st['last_verify'] = merged
                        else:
                            st['last_verify'] = new
                        st['last_test'] = int(time.time())
                        st['claude_region'] = res.get('_claude', '')
                        remember_geo(res, st)
                        remember_ai_geo(res, st)
                        save_state()
                        out_res = st['last_verify']
                        out_geo = st['exit_geo']
                        out_claude = st.get('claude_region', '')
                    self._json({'results': out_res, 'geo': out_geo,
                                'claude': out_claude, 'claude_note': res.get('_claude_note', '')})
        elif p == '/api/geo':
            if not is_running():
                self._json({'error': 'not running'}, 503)
            else:
                # 只刷新出口 IP 归属（控制台「IP 信息 → 刷新」）：不跑节点验证、不换节点、不动固定节点
                with GEO_REFRESH_LOCK:
                    _op = opener_proxy()
                    summary, info = geo_probe(_op, timeout=6)
                    # AI 组出口单独探一次（AI 站点走 AI 组，出口跟外网组不是一个）
                    ai_summary, ai_info = ai_exit_probe(_op, timeout=6)
                    with _STATE_LOCK:
                        if info:
                            remember_geo({'_geo': summary, '_geo_info': info})
                        if ai_info:
                            remember_ai_geo({'_ai_geo': ai_summary, '_ai_geo_info': ai_info})
                        if info or ai_info:
                            save_state()
                    if info or ai_info:
                        status_invalidate()
                with _STATE_LOCK:
                    st = copy.deepcopy(state())
                if info or ai_info:
                    self._json({'ok': True, 'geo': st.get('exit_geo', ''), 'geo_info': st.get('geo_info', {}), 'geo_time': st.get('geo_time', 0), 'ai_exit_geo': st.get('ai_exit_geo', ''), 'ai_geo_info': st.get('ai_geo_info', {}), 'ai_geo_time': st.get('ai_geo_time', 0)})
                else:
                    log_error('api_geo', msg='各数据源均无响应，出口归属刷新失败')
                    self._json({'ok': False, 'error': '各数据源均无响应', 'geo_info': st.get('geo_info', {}), 'geo_time': st.get('geo_time', 0)})
        elif p == '/api/targets':
            def _fmt_t(g):
                return [{'name': t[0], 'url': t[1], 'core': t[2]} for t in verify_targets(g)]
            self._json({'ai': _fmt_t('ai'), 'global': _fmt_t('global')})
        elif p == '/api/version':
            if 'force' in qs:                      # 「检查更新」强制刷新：等后台拉取完（最多 5s）再回
                latest_release(True)
                for _ in range(50):
                    if not _LATEST.get('checking'):
                        break
                    time.sleep(0.1)
            self._json({'app_version': VERSION, 'app_label': VERSION_LABEL, 'latest': latest_release(), 'repo_prog': REPO_PROG})
        else:
            self._json({'error': 'not found'}, 404)

    def do_DELETE(self):
        u = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(u.query)
        if not self._guard(check_token=True):
            return
        if u.path == '/api/connections':
            cid = (qs.get('id') or [''])[0]
            r = api('DELETE', '/connections' + ('/' + q(cid) if cid else ''), timeout=10)
            self._json({'ok': not r.get('error'), 'r': r})
            status_invalidate()
        else:
            self._json({'error': 'not found'}, 404)

    def do_POST(self):
        p = urllib.parse.urlparse(self.path).path
        if not self._guard(check_token=True):
            return
        b = self._body()
        if b is None:
            return
        try:
            if p in API_AUDIT_PATHS:
                brief = ''
                if isinstance(b, dict) and b:
                    brief = ' ' + ' '.join('%s=%s' % (k, b[k]) for k in list(b)[:4])
                print('[api] %s %s%s ← %s' % (time.strftime('%H:%M:%S'), p, brief, self.client_address[0]))
        except Exception:
            pass
        try:
            if p == '/api/activate':
                _LAST_ACTIVATE[0] = time.time()
                # 二次双击启动器：常驻实例负责开/激活窗口（它一直在，_grab 线程能把 edge.pid 写进去）；
                # 内核没在跑就顺手拉起（之前点过「停止内核」的用户双击图标即恢复代理）
                try:
                    activate_edge_window()
                except Exception:
                    pass
                started = False
                try:
                    if b.get('start') and not is_running():
                        started = bool(run_job('start', lambda: cmd_start()))
                except Exception:
                    pass
                self._json({'ok': True, 'running': is_running(), 'started': started})
            elif p == '/api/start':
                jid = run_job('start', lambda: cmd_start())
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/stop':
                jid = run_job('stop', cmd_stop)
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/restart':
                jid = run_job('restart', lambda: cmd_restart())
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/test':
                def _test():
                    with _STATE_LOCK:
                        st = state()
                        st['testing'] = True
                        save_state()
                    try:
                        scope = b.get('scope', 'both')
                        if scope == 'global':
                            return pick_global() is not None
                        if scope == 'ai':
                            return cmd_test(6, do_global=False)
                        return cmd_test(6, do_global=True)
                    finally:
                        with _STATE_LOCK:
                            st['testing'] = False
                            st['last_test'] = int(time.time())
                            save_state()
                        _pick_progress('', 0)
                jid = run_job('test', _test)
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/update':
                jid = run_job('update', lambda: cmd_update(apply=bool(b.get('apply', False))))
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/pack':
                jid = run_job('pack', cmd_pack)
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/restart-console':
                def _rc():
                    threading.Thread(target=restart_console, daemon=True).start()
                    return True
                jid = run_job('restart', _rc)
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/check':
                jid = run_job('check', lambda: cmd_check(quick='full' not in b))
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/reload':
                jid = run_job('reload', cmd_reload)
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/subupdate':
                only_nm = str(b.get('name') or '').strip()
                def _su():
                    ok = cmd_sub_update([only_nm] if only_nm else None)
                    if ok and is_running():
                        cmd_reload()
                    return ok
                jid = run_job('subupdate', _su)
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/subadd':
                def _sa():
                    nm = str(b.get('name') or '').strip() or None
                    orig = str(b.get('orig') or '').strip()
                    if orig and not nm:
                        nm = orig
                    if orig and nm and orig != nm:
                        names = [s['name'] for s in cfg()['subs']]
                        if orig in names and nm not in names:
                            cmd_sub_rm(orig)          # 编辑时改名：移除旧名条目，避免留下重复订阅
                    ok = cmd_sub_add(b.get('url', ''), nm)
                    if ok and is_running():
                        cmd_reload()
                    return ok
                jid = run_job('subadd', _sa)
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/subrm':
                jid = run_job('subrm', lambda: (cmd_sub_rm(b.get('name', '')), is_running() and cmd_reload(), True)[-1])
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/customadd':
                link = str(b.get('link', '')).strip()
                if not link:
                    self._json({'ok': False, 'error': '链接为空'})
                else:
                    def _ca():
                        n = cmd_custom_add(link, str(b.get('name', '')).strip() or None)
                        if n and is_running():
                            cmd_reload()
                        return n > 0
                    jid = run_job('customadd', _ca)
                    self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/customrm':
                ok = cmd_custom_rm(b.get('index'))
                if ok and is_running():
                    jid = run_job('reload', cmd_reload)
                    self._json({'ok': True, 'job': jid})
                else:
                    self._json({'ok': ok, 'error': '' if ok else '序号不存在'})
            elif p == '/api/subtoggle':
                def _st():
                    c = cfg()
                    for s in c['subs']:
                        if s['name'] == b.get('name'):
                            s['enabled'] = bool(b.get('enabled'))
                            if s['enabled']:
                                # 重新启用：清掉自动禁用标记与连续失败计数，下一轮更新重新计
                                s.pop('auto_disabled', None)
                                s.pop('disabled_reason', None)
                                h = s.get('health')
                                if isinstance(h, dict):
                                    h['fail_streak'] = 0
                    save_json(CONFIG_PATH, c)
                    if is_running():
                        return cmd_reload()
                    return True
                jid = run_job('subtoggle', _st)
                self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/repoadd':
                # 从订阅源仓库加一个文件（精选 / 全量 / 按国家）
                fn = str(b.get('file', '')).replace('..', '').strip('/')
                if not re.match(r'^[\w\-.]+\.ya?ml$', fn):
                    self._json({'ok': False, 'error': '文件名不合法'})
                else:
                    nm = b.get('name') or ('仓库-' + os.path.splitext(fn)[0].replace('clash-', ''))
                    jid = run_job('subadd', lambda: (cmd_sub_add(SUB_REPO_RAW + fn, nm), is_running() and cmd_reload(), True)[-1])
                    self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/delayall':
                if not is_running():
                    self._json({'ok': False, 'error': 'not running'})
                else:
                    jid = run_job('delay', lambda: (test_all_delays(), True)[-1])
                    self._json({'started': bool(jid), 'job': jid, 'busy': BUSY['op']})
            elif p == '/api/select':
                name = b.get('name', '')
                group = b.get('group') or GROUP
                r = select_node(name, group)
                if not select_ok(r):
                    self._json({'ok': False, 'error': r})
                else:
                    # 对标 Clash Verge auto_close_connection：切节点即断旧连接，
                    # 防 keep-alive 把流量继续挂在旧节点上
                    close_all_connections()
                    with _STATE_LOCK:
                        st = state()
                        if group == GROUP_G:
                            st['global_pinned'] = '' if name == GROUP_G_AUTO else name
                            st.setdefault('bad_global', {}).pop(name, None)
                        else:
                            if name in (GROUP_AUTO, GROUP_FB, 'DIRECT'):
                                st['pinned'] = '' if name == GROUP_AUTO else name
                            else:
                                st['pinned'] = name
                            st['bad'].pop(name, None)
                        save_state()
                        out_pinned = st.get('pinned', '')
                        out_gpinned = st.get('global_pinned', '')
                    self._json({'ok': True, 'pinned': out_pinned, 'global_pinned': out_gpinned})
            elif p == '/api/pin':
                # 手动固定：选用并立即验证
                if not _busy('pin'):
                    self._json({'ok': False, 'error': '另一个操作正在进行：' + BUSY['op']})
                else:
                    try:
                        ok = cmd_select(b.get('name', ''), b.get('group') or GROUP)
                    finally:
                        _free()
                    with _STATE_LOCK:
                        out_pinned = state().get('pinned', '')
                        out_gpinned = state().get('global_pinned', '')
                    self._json({'ok': ok, 'pinned': out_pinned, 'global_pinned': out_gpinned})
            elif p == '/api/mode':
                self._json(set_core_mode(b.get('mode', 'rule')))
            elif p == '/api/sysproxy':
                ok = cmd_sysproxy('on' if b.get('on') else 'off')
                self._json({'ok': ok, 'sysproxy': status_payload()['sysproxy']})
            elif p == '/api/autostart':
                ok, msg = set_autostart(bool(b.get('on')))
                self._json({'ok': ok, 'msg': msg, 'autostart': autostart_enabled()})
            elif p == '/api/tun-elevate':
                self._json(elevate_for_tun())
            elif p == '/api/settings':
                c = cfg()
                changed = []
                for k in ('watch_interval', 'test_url', 'log_level', 'theme'):
                    if k in b and b[k] != c.get(k):
                        c[k] = b[k]
                        changed.append(k)
                if 'breaker' in b:
                    ob = bool(c.get('breaker', True))
                    c['breaker'] = bool(b['breaker'])
                    if c['breaker'] != ob:
                        changed.append('breaker')
                if 'test_timeout' in b:
                    try:
                        ntt = max(1000, min(int(b['test_timeout']), 20000))
                        if ntt != c.get('test_timeout'):
                            c['test_timeout'] = ntt
                            changed.append('test_timeout')
                    except Exception:
                        pass
                if isinstance(b.get('speed_url'), str):
                    su = b['speed_url'].strip()
                    if (su.startswith('http://') or su.startswith('https://')) and su != c.get('speed_url'):
                        c['speed_url'] = su
                        changed.append('speed_url')
                for k in ('port', 'api_port', 'web_port'):
                    if k in b and int(b[k]) != c.get(k):
                        c[k] = int(b[k])
                        changed.append(k)
                if 'exclude_types' in b and isinstance(b['exclude_types'], list):
                    nt = [str(x) for x in b['exclude_types']]
                    if nt != list(c.get('exclude_types') or []):
                        c['exclude_types'] = nt
                        changed.append('exclude_types')
                if 'exclude_types_allow_regions' in b and isinstance(b['exclude_types_allow_regions'], list):
                    na = [str(x).upper() for x in b['exclude_types_allow_regions'] if ai_lock_pat(str(x).upper())]
                    if na != list(c.get('exclude_types_allow_regions') or []):
                        c['exclude_types_allow_regions'] = na
                        changed.append('exclude_types_allow_regions')
                if 'exclude_regions' in b and isinstance(b['exclude_regions'], list):
                    nr = [str(x) for x in b['exclude_regions'] if x in REGION_PAT]
                    if nr != list(c.get('exclude_regions') or []):
                        c['exclude_regions'] = nr
                        changed.append('exclude_regions')
                # AI 出口地区硬锁：只收 AI_POOLS 里有的两位码，空串 = 不锁。
                # 改了要重写内核配置并重载，否则 AUTO 组的 filter 还是旧的。
                if 'ai_region_lock' in b:
                    nlk = str(b['ai_region_lock'] or '').strip().upper()
                    if nlk and not ai_lock_pat(nlk):
                        nlk = ''
                    if nlk != str(c.get('ai_region_lock') or ''):
                        c['ai_region_lock'] = nlk
                        changed.append('ai_region_lock')
                # 外网组地区偏好：按顺序优先，只收 AI_POOLS 里有的两位码；空列表 = 不偏好。
                if 'global_region_prefer' in b:
                    raw = b['global_region_prefer']
                    if isinstance(raw, str):
                        raw = raw.split(',')
                    if isinstance(raw, list):
                        ng = []
                        for x in raw:
                            code = str(x).strip().upper()
                            if code and ai_lock_pat(code) and code not in ng:
                                ng.append(code)
                        if ng != list(c.get('global_region_prefer') or []):
                            c['global_region_prefer'] = ng
                            changed.append('global_region_prefer')
                if 'rule_sets' in b and isinstance(b['rule_sets'], dict):
                    rs = dict(c.get('rule_sets') or {})
                    for k in ('ai', 'global', 'reject'):
                        if k in b['rule_sets']:
                            rs[k] = bool(b['rule_sets'][k])
                    c['rule_sets'] = rs
                    changed.append('rule_sets')
                if 'final' in b and b['final'] in ('DIRECT', GROUP_G):
                    if c.get('final') != b['final']:
                        c['final'] = b['final']
                        changed.append('final')
                if 'window_size' in b and re.match(r'^\d{3,4},\d{3,4}$', str(b['window_size'])):
                    c['window_size'] = str(b['window_size'])
                    changed.append('window_size')
                # 界面关闭按钮行为（即时生效，不需重启）：ask / tray / quit_console / quit_all
                if 'close_action' in b and b['close_action'] in ('ask', 'tray', 'quit_console', 'quit_all'):
                    if c.get('close_action') != b['close_action']:
                        c['close_action'] = b['close_action']
                        changed.append('close_action')
                # 启动时自动清理内嵌浏览器缓存（即时生效，下次启动控制台时执行）
                if 'cache_auto_clean' in b and isinstance(b['cache_auto_clean'], bool):
                    if c.get('cache_auto_clean') != b['cache_auto_clean']:
                        c['cache_auto_clean'] = b['cache_auto_clean']
                        changed.append('cache_auto_clean')
                # TUN 模式开关：需管理员权限；运行中的内核直接热切换（PATCH /configs），不重启
                tun_live = None
                if 'tun_enabled' in b and isinstance(b['tun_enabled'], bool):
                    if b['tun_enabled'] and not is_running_as_admin():
                        self._json({'ok': False, 'need_admin': True, 'error': 'TUN 模式需要管理员权限'}, 403)
                        return
                    if c.get('tun_enabled') != b['tun_enabled']:
                        c['tun_enabled'] = b['tun_enabled']
                        changed.append('tun_enabled')
                        tun_live = c['tun_enabled']
                if 'tun_stack' in b and b['tun_stack'] in ('system', 'gvisor', 'mixed'):
                    if c.get('tun_stack') != b['tun_stack']:
                        c['tun_stack'] = b['tun_stack']
                        if c.get('tun_enabled'):
                            changed.append('tun_stack')
                # DNS 配置（支持纯 IP / [IPv6] / DoH https://… / DoT tls://… / quic:// / dhcp://；
                #  2026-12-18 修：原正则只认纯 IP 与方括号 IPv6，填 DoH 地址会被静默丢光；
                #  另修「清空自定义 DNS 不触发变更」——nn 为空时同样记入 changed，才能写盘+重启生效）
                if 'dns_nameserver' in b and isinstance(b['dns_nameserver'], list):
                    nn = [str(x) for x in b['dns_nameserver']
                          if x and re.match(r'^(\d+\.){3}\d+$|^\[.+\]$|^(https?|tls|quic|h3|dhcp)://\S+$', str(x).strip(), re.I)]
                    if nn != list(c.get('dns_nameserver') or []):
                        c['dns_nameserver'] = nn
                        changed.append('dns_nameserver')
                if 'dns_fake_ip' in b and isinstance(b['dns_fake_ip'], bool):
                    if c.get('dns_fake_ip') != b['dns_fake_ip']:
                        c['dns_fake_ip'] = b['dns_fake_ip']
                        changed.append('dns_fake_ip')
                save_json(CONFIG_PATH, c)
                # TUN 热切换：直接 PATCH 运行中的内核，免重启；关闭后 mihomo 自动拆掉虚拟网卡与路由
                if tun_live is not None and is_running():
                    try:
                        if tun_live:
                            api('PATCH', '/configs', {'tun': {'enable': True, 'stack': c.get('tun_stack') or 'system',
                                                              'dns-hijack': ['any:53', 'tcp://any:53'], 'strict-route': False}}, timeout=15)
                        else:
                            api('PATCH', '/configs', {'tun': {'enable': False}}, timeout=15)
                        changed.append('_tun_live')
                    except Exception as ex:
                        changed.append('_tun_live_failed:' + str(ex))
                if 'rule_sets' in changed or 'final' in changed or 'ai_region_lock' in changed:
                    jid = run_job('rules', lambda: cmd_reload() if is_running() else (build_core_config(), True)[-1])
                else:
                    jid = None
                need_restart = [k for k in changed if k in ('port', 'api_port', 'web_port', 'log_level', 'test_url', 'exclude_types', 'exclude_types_allow_regions', 'exclude_regions', 'tun_stack', 'dns_nameserver', 'dns_fake_ip')]
                if jid:
                    changed = [k for k in changed if k not in ('rule_sets', 'final', 'ai_region_lock')]
                self._json({'ok': True, 'changed': changed, 'restart_needed': bool(need_restart)})
            elif p == '/api/rules-file':
                text = str(b.get('text', ''))
                rp = RULES_GOOGLE_PATH if str(b.get('file', '')) == 'google' else RULES_PATH
                if not text.strip():
                    self._json({'ok': False, 'error': '规则文件不能为空'})
                else:
                    # G5（2026-12-31）：先离线校验规则语法；写盘后再用 mihomo -t 校验生成配置，
                    # 校验不过就回滚旧文件并重建配置，保证运行中的内核与磁盘规则一致。
                    ok_syn, errs, warns = validate_rules_text(text, with_warnings=True)
                    if not ok_syn:
                        self._json({'ok': False, 'error': '规则校验未通过：' + '；'.join(errs[:5]),
                                    'errors': errs[:20], 'warnings': warns[:20]})
                        return
                    os.makedirs(os.path.dirname(rp), exist_ok=True)
                    bak = rp + '.bak'
                    had_old = os.path.exists(rp)
                    old = ''
                    if had_old:
                        with open(rp, 'r', encoding='utf-8') as f:
                            old = f.read()
                        with open(bak, 'w', encoding='utf-8', newline='\n') as f:
                            f.write(old)
                    with open(rp, 'w', encoding='utf-8', newline='\n') as f:
                        f.write(text.replace('\r\n', '\n'))
                    cfg_ok = False
                    try:
                        build_core_config()
                        cfg_ok = validate_config()
                    except Exception as ex:
                        cfg_ok = False
                        log_error('rules-file', msg='配置校验异常：%s' % ex)
                    if not cfg_ok:
                        # 回滚：恢复旧内容（原本没有就删掉），并重建配置
                        try:
                            if had_old:
                                with open(rp, 'w', encoding='utf-8', newline='\n') as f:
                                    f.write(old)
                            else:
                                os.remove(rp)
                            build_core_config()
                        except Exception as ex:
                            log_error('rules-file', msg='回滚失败：%s' % ex)
                        self._json({'ok': False, 'error': '配置校验失败（mihomo -t），已回滚旧规则，未热重载'})
                        return
                    jid = run_job('rules', lambda: cmd_reload() if is_running() else True)
                    self._json({'ok': True, 'job': jid, 'backup': bak, 'warnings': warns[:20]})
            elif p == '/api/clearbad':
                with _STATE_LOCK:
                    st = state()
                    st['bad'] = {k: v for k, v in (st.get('bad') or {}).items() if k}
                    st['bad_global'] = {k: v for k, v in (st.get('bad_global') or {}).items() if k}
                    save_state()
                self._json({'ok': True})
            elif p == '/api/targets':
                # 验证目标增删改（照 Clash Verge test_list）：action=add|del|core，group=ai|global
                grp = b.get('group') if b.get('group') in ('ai', 'global') else 'ai'
                key = 'verify_global' if grp == 'global' else 'verify_ai'
                act = b.get('action') or 'add'
                name = str(b.get('name') or '').strip()
                url = str(b.get('url') or '').strip()
                cur = cfg().get(key)
                cur = [dict(t) for t in cur if isinstance(t, dict) and t.get('name') and t.get('url')] if isinstance(cur, list) else []
                if not cur:   # 从未自定义过 → 以内置表为底稿
                    cur = [{'name': t[0], 'url': t[1], 'core': t[2]} for t in verify_targets(grp)]
                if act == 'add':
                    if not name or not url.lower().startswith(('http://', 'https://')):
                        self._json({'ok': False, 'error': '名称或 URL 不合法（URL 需 http/https 开头）'})
                        return
                    if any(t.get('name') == name for t in cur):
                        self._json({'ok': False, 'error': '同名目标已存在'})
                        return
                    cur.append({'name': name, 'url': url, 'core': bool(b.get('core', False))})
                elif act == 'del':
                    if not name:
                        self._json({'ok': False, 'error': '缺少目标名'})
                        return
                    if len([t for t in cur if t.get('name') != name]) < 1:
                        self._json({'ok': False, 'error': '至少保留一个目标'})
                        return
                    cur = [t for t in cur if t.get('name') != name]
                    with _STATE_LOCK:
                        st = state()
                        (st['last_verify'] if grp == 'ai' else st.get('global_verify', {})).pop(name, None)
                        save_state()
                elif act == 'core':
                    hit = False
                    for t in cur:
                        if t.get('name') == name:
                            t['core'] = not bool(t.get('core'))
                            hit = True
                    if not hit:
                        self._json({'ok': False, 'error': '目标不存在'})
                        return
                else:
                    self._json({'ok': False, 'error': '未知 action'})
                    return
                c = cfg()
                c[key] = cur
                save_json(CONFIG_PATH, c)
                self._json({'ok': True, 'targets': cur})
            elif p == '/api/verify':
                if not is_running():
                    self._json({'ok': False, 'error': 'not running'})
                else:
                    grp = b.get('group') if b.get('group') in ('ai', 'global') else 'ai'
                    tv = verify_targets(grp)
                    if grp == 'ai':
                        res = verify_via_proxy(None, timeout=18, checks=tv)
                        with _STATE_LOCK:
                            st = state()
                            st['last_verify'] = verify_public(res)
                            st['claude_region'] = res.get('_claude', '')
                            remember_geo(res, st)
                            remember_ai_geo(res, st)
                            save_state()
                            out_results = st.get('last_verify')
                            out_geo = st.get('exit_geo', '')
                            out_claude = st.get('claude_region', '')
                    else:
                        res = verify_via_proxy(None, timeout=18, checks=tv, group='global')
                        with _STATE_LOCK:
                            st = state()
                            st['global_verify'] = verify_public(res)
                            st['watch_global_ok'] = int(time.time())
                            save_state()
                            out_results = st.get('global_verify')
                            out_geo = st.get('exit_geo', '')
                            out_claude = st.get('claude_region', '')
                    self._json({'ok': True, 'results': out_results,
                                'geo': out_geo,
                                'claude': out_claude, 'claude_note': res.get('_claude_note', '')})
            elif p == '/api/window':
                # 界面窗口控制：minimize 最小化到托盘（隐藏窗口，进程/内核继续）；
                # close_console 退出控制台（内核/代理继续）；quit_all 退出并停止代理；show 恢复显示窗口
                act = str(b.get('action') or '')
                if act == 'minimize':
                    ok = minimize_console_window()
                    self._json({'ok': ok, 'error': None if ok else '未找到控制台窗口'})
                elif act in ('close_console', 'quit_all'):
                    self._json({'ok': True})
                    # 先让响应发出去，再退出进程（quit_all 会关系统代理/停内核/收托盘）
                    def _bye(quit_all=(act == 'quit_all')):
                        time.sleep(0.35)
                        try:
                            _console_exit(quit_all)
                        except Exception:
                            os._exit(0)
                    threading.Thread(target=_bye, daemon=True).start()
                elif act == 'show':
                    self._json({'ok': bool(activate_edge_window())})
                else:
                    self._json({'ok': False, 'error': '未知 action'})
            elif p == '/api/cache-clean':
                # 手动清理内嵌 Edge 窗口缓存（设置页按钮）：返回释放字节与清理前后大小
                freed, before = clean_edge_cache()
                self._json({'ok': True, 'freed': freed, 'before': before, 'after': max(0, before - freed)})
            elif p == '/api/speed':
                n, kbps, ms = speed_via_proxy(speed_target(), max_bytes=2_000_000, timeout=15)
                self._json({'ok': n > 0, 'bytes': n, 'kbps': kbps, 'ms': ms})
            elif p == '/api/open':
                what = b.get('what', 'root')
                target = {'root': ROOT, 'logs': LOGS, 'run': RUN, 'rules': os.path.dirname(RULES_PATH)}.get(what, ROOT)
                os.startfile(target if os.path.isdir(target) else ROOT)
                self._json({'ok': True})
            else:
                self._json({'error': 'not found'}, 404)
        except Exception as e:
            log_error('console_POST:' + p, e, '接口处理异常')
            self._json({'ok': False, 'error': str(e)})
        finally:
            status_invalidate()     # 任何变更动作后让 /api/status 的短缓存立刻失效，页面下一次轮询看到新状态


