_REPO_MANIFEST = {'t': 0, 'data': None, 'via': '', 'err': ''}


def repo_manifest(force=False):
    """订阅源仓库的 manifest.json（更新时间 / 各国节点数 / 文件表），缓存 10 分钟。"""
    if not force and _REPO_MANIFEST['data'] and time.time() - _REPO_MANIFEST['t'] < 600:
        return _REPO_MANIFEST
    try:
        data, via = fetch_bytes(SUB_REPO_RAW + 'manifest.json', timeout=20, try_proxy=False)
        _REPO_MANIFEST.update({'t': time.time(), 'data': json.loads(data.decode('utf-8')), 'via': via, 'err': ''})
    except Exception as e:
        _REPO_MANIFEST.update({'t': time.time(), 'err': str(e)})
    return _REPO_MANIFEST


# ---------------------------------------------------------------- 程序自更新 / 打包

_LATEST = {'t': 0, 'data': None, 'via': '', 'err': '', 'checking': False}
UPDATE_FILES = ('aiproxy.py', 'aiproxy.cmd', 'README.md', '交付说明.md')   # 自更新只覆盖这些 + web/ tools/，不碰配置/订阅/规则/内核/运行时
UPDATE_DIRS = ('web', 'tools', 'runtime/webview')
BACKUP_DIR = os.path.join(ROOT, 'run', 'backup')


def _safe_extract_zip(zf, destination, max_files=20000,
                       max_file_size=512 * 1024 * 1024,
                       max_total_size=2 * 1024 * 1024 * 1024):
    """安全解压更新包；限制文件数/解压体积，并拒绝路径穿越及符号链接。"""
    root = os.path.realpath(destination)
    os.makedirs(root, exist_ok=True)
    infos = zf.infolist()
    if len(infos) > max_files:
        raise ValueError('更新包文件数量超过限制（最多 %d 个）' % max_files)
    total_size = 0
    actual_total_size = 0
    # 先扫描全部 ZIP 元数据，资源限制不通过时不创建任何解压文件。
    for info in infos:
        if info.file_size < 0 or info.file_size > max_file_size:
            raise ValueError('更新包单文件解压大小超过限制：%s' % info.filename[:160])
        total_size += info.file_size
        if total_size > max_total_size:
            raise ValueError('更新包总解压大小超过限制（最多 %d 字节）' % max_total_size)
    for info in infos:
        name = info.filename
        if not name or '\x00' in name:
            raise ValueError('更新包包含空路径或 NUL 字符')
        normalized = name.replace('\\', '/')
        if normalized.startswith('/') or (len(normalized) >= 2 and normalized[1] == ':'):
            raise ValueError('更新包包含绝对路径：%s' % name[:160])
        parts = normalized.split('/')
        if any(part in ('..', '.') for part in parts if part):
            raise ValueError('更新包包含路径穿越：%s' % name[:160])
        if ':' in normalized:
            raise ValueError('更新包包含盘符或 ADS 路径：%s' % name[:160])
        mode = (info.external_attr >> 16) & 0xFFFF
        if (mode & 0o170000) == 0o120000:
            raise ValueError('更新包不允许包含符号链接：%s' % name[:160])
        target = os.path.realpath(os.path.join(root, *[p for p in parts if p]))
        try:
            if os.path.commonpath((root, target)) != root:
                raise ValueError('更新包解压路径越界：%s' % name[:160])
        except ValueError:
            raise ValueError('更新包解压路径越界：%s' % name[:160])
        if info.is_dir() or normalized.endswith('/'):
            os.makedirs(target, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        written = 0
        with zf.open(info, 'r') as src, open(target, 'wb') as dst:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                actual_total_size += len(chunk)
                if written > max_file_size or actual_total_size > max_total_size:
                    raise ValueError('更新包实际解压数据超过资源限制：%s' % name[:160])
                dst.write(chunk)

def _copy_over(src, dst):
    """覆盖单个文件：目标被占用（正在运行的 exe/dll）时先改名让位，再把新文件写进去。
    Windows 允许重命名运行中的程序文件，但不允许直接覆盖，所以自更新必须先让位。"""
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    try:
        shutil.copy2(src, dst)
        return True
    except (PermissionError, OSError):
        pass
    try:
        if os.path.exists(dst):
            os.replace(dst, dst + '.old-' + time.strftime('%H%M%S'))
        shutil.copy2(src, dst)
        return True
    except Exception:
        return False


def _merge_tree(src_dir, dst_dir):
    """按文件合并目录；目录创建或文件复制失败均抛错，交由更新事务回滚。"""
    for base, _dirs, files in os.walk(src_dir):
        rel = os.path.relpath(base, src_dir)
        target = dst_dir if rel == '.' else os.path.join(dst_dir, rel)
        os.makedirs(target, exist_ok=True)
        for f in files:
            src = os.path.join(base, f)
            dst = os.path.join(target, f)
            if not _copy_over(src, dst):
                raise OSError('更新文件复制失败：%s' % os.path.relpath(src, src_dir))


def _latest_load(force):
    try:
        # 更新清单必须拿新鲜 raw：本机直连 raw 常被墙，先经本机代理取 raw；代理不通再回退通用 _fetch（CDN/镜像兜底）
        data, via = None, 'proxy'
        try:
            if is_running():
                req = urllib.request.Request(REPO_PROG + 'latest.json', headers={'User-Agent': 'clash-verge/v2 aiproxy/1.0'})
                with opener_proxy().open(req, timeout=15) as r:
                    data = r.read()
        except Exception:
            data = None
        if not data:
            data, via, _ = _fetch(REPO_PROG + 'latest.json', timeout=20, prefer_fresh=True)
        j = json.loads(data.decode('utf-8'))
        _LATEST.update({'t': time.time(), 'data': j, 'via': via, 'err': ''})
    except Exception as e:
        msg = str(e)
        if '404' in msg:
            msg = '仓库尚未发布更新清单（aiproxy/latest.json），暂无法检查更新；不影响订阅与代理功能'
        _LATEST.update({'t': time.time(), 'err': msg[:200]})
    _LATEST['checking'] = False


def _ver_key(v):
    """把 1.1.10 这类版本串转成可比较元组，非数字段按 0 处理。"""
    parts = []
    for seg in str(v or '').strip().lstrip('vV').split('.'):
        num = ''
        for ch in seg:
            if ch.isdigit():
                num += ch
            else:
                break
        parts.append(int(num) if num else 0)
    return tuple(parts) or (0,)


def ver_newer(remote, local):
    """远端是否真的比本地新。旧版本 / 同版本都返回 False，避免把降级当成更新。"""
    return _ver_key(remote) > _ver_key(local)

def latest_release(force=False):
    """程序自身发布信息（仓库 aiproxy/latest.json）。后台线程拉取，状态页永不因此卡住；缓存 30 分钟，失败 3 分钟后再试。"""
    ttl = 1800 if not _LATEST['err'] else 180
    if force or (time.time() - _LATEST['t'] > ttl and not _LATEST['checking']):
        _LATEST['checking'] = True
        threading.Thread(target=_latest_load, args=(force,), daemon=True).start()
    out = dict(_LATEST)
    d = out.get('data') or {}
    out['has_new'] = bool(d.get('version')) and ver_newer(d.get('version'), VERSION)
    return out


def _rollback_update(bk, added_files=None, added_dirs=None):
    """恢复更新前备份；任何恢复/清理失败均返回 False，禁止报告为完整回滚。"""
    def _log(message):
        try:
            print(message)
        except Exception:
            pass  # 控制台编码异常不能中断回滚流程

    def _log_err(exc, message):
        # 安全回归测试会用 AST 单独抽出本函数执行（命名空间无 log_error），此处缺失时静默跳过
        try:
            log_error('_rollback_update', exc, message)
        except Exception:
            pass
    ok = True
    for f in UPDATE_FILES:
        src = os.path.join(bk, f)
        dst = os.path.join(ROOT, f)
        try:
            if os.path.exists(src):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
            elif os.path.exists(dst):
                os.remove(dst)
        except Exception as e:
            ok = False
            _log('回滚恢复失败 %s：%s' % (f, e))
            _log_err(e, '回滚恢复失败 %s' % f)
    for d in UPDATE_DIRS:
        src = os.path.join(bk, d)
        dst = os.path.join(ROOT, d)
        if os.path.exists(src):
            try:
                if os.path.exists(dst):
                    shutil.rmtree(dst)
                shutil.copytree(src, dst)
            except Exception as e:
                ok = False
                _log('回滚恢复目录失败 %s：%s' % (d, e))
                _log_err(e, '回滚恢复目录失败 %s' % d)
    for p in (added_files or []):
        try:
            if os.path.exists(p):
                os.remove(p)
        except Exception as e:
            ok = False
            _log('回滚删除新增文件失败 %s：%s' % (p, e))
            _log_err(e, '回滚删除新增文件失败 %s' % p)
    for p in sorted(added_dirs or [], key=len, reverse=True):
        try:
            if os.path.isdir(p):
                shutil.rmtree(p)
        except Exception as e:
            ok = False
            _log('回滚删除新增目录失败 %s：%s' % (p, e))
            _log_err(e, '回滚删除新增目录失败 %s' % p)
    if not ok:
        _log('警告：自动回滚未能完整恢复，请保留备份目录并检查文件权限。')
    return ok


@log_errors
def cmd_update(apply=False):
    rel = latest_release(force=True)
    for _ in range(120):   # 等后台拉取结束（最多 60s）
        if not _LATEST['checking']:
            break
        time.sleep(0.5)
    rel = latest_release()
    if rel.get('err') or not rel.get('data'):
        print('取不到发布信息：%s' % (rel.get('err') or '空响应'))
        log_error('cmd_update', msg='取不到发布信息：%s' % (rel.get('err') or '空响应'))
        return False
    j = rel['data']
    new = str(j.get('version', ''))
    print('当前版本 %s，仓库最新 %s（%s）' % (VERSION, new or '?', rel.get('via') or ''))
    if j.get('notes'):
        print('更新说明：' + str(j['notes'])[:500])
    if not new or not ver_newer(new, VERSION):
        if new and new != VERSION:
            print('本机 %s 不比仓库 %s 旧，不做降级。' % (VERSION, new))
        else:
            print('已是最新。')
        return True
    if not apply:
        print('有新版：运行 aiproxy.py update 应用，或在控制台「设置」里点「更新程序」。')
        return True
    url = j.get('url') or (REPO_PROG + j.get('asset', ''))
    if not url:
        print('latest.json 没有 url / asset 字段')
        log_error('cmd_update', msg='latest.json 没有 url / asset 字段，放弃更新')
        return False
    print('下载 %s' % url)
    data, via, _ = _fetch(url, timeout=300)
    sha = str(j.get('sha256', '')).strip().lower()
    if not re.fullmatch(r'[0-9a-f]{64}', sha):
        print('latest.json 缺少有效的 sha256 字段，拒绝更新')
        log_error('cmd_update', msg='latest.json 缺少有效的 sha256 字段，拒绝更新')
        return False
    got = hashlib.sha256(data).hexdigest().lower()
    if got != sha:
        print('sha256 不符，放弃更新（期望 %s，实际 %s）' % (sha[:12], got[:12]))
        log_error('cmd_update', msg='更新包 sha256 不符（期望 %s，实际 %s）' % (sha[:12], got[:12]))
        return False
    print('已下载 %.0f KB（%s）' % (len(data) / 1024, via))
    tmp = os.path.join(RUN, 'update')
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp, exist_ok=True)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            _safe_extract_zip(z, tmp)
    except Exception as e:
        shutil.rmtree(tmp, ignore_errors=True)
        print('更新包解压失败，已拒绝应用：%s' % e)
        log_error('cmd_update', e, '更新包解压失败，已拒绝应用')
        return False
    # 压缩包可能带一层目录
    cand = tmp
    if not os.path.exists(os.path.join(tmp, 'aiproxy.py')):
        for d in os.listdir(tmp):
            if os.path.exists(os.path.join(tmp, d, 'aiproxy.py')):
                cand = os.path.join(tmp, d)
                break
    if not os.path.exists(os.path.join(cand, 'aiproxy.py')):
        print('压缩包里没有 aiproxy.py，放弃更新')
        log_error('cmd_update', msg='压缩包里没有 aiproxy.py，放弃更新')
        return False
    # 清单与包内版本对账：防止 latest.json 指向了旧包或错包
    try:
        with open(os.path.join(cand, 'aiproxy.py'), 'r', encoding='utf-8', errors='replace') as f:
            m = re.search(r"^VERSION\s*=\s*['\"]([^'\"]+)['\"]", f.read(), re.M)
        pkg_ver = m.group(1) if m else ''
    except Exception:
        pkg_ver = ''
    if pkg_ver.lstrip('vV') != new.lstrip('vV'):
        print('压缩包内 aiproxy.py 版本 %s 与清单版本 %s 不一致，放弃更新' % (pkg_ver or '未知', new))
        log_error('cmd_update', msg='压缩包内 aiproxy.py 版本 %s 与清单版本 %s 不一致' % (pkg_ver or '未知', new))
        return False
    # 备份旧版
    bk = os.path.join(BACKUP_DIR, 'aiproxy-%s-%s' % (VERSION, time.strftime('%Y%m%d-%H%M%S')))
    os.makedirs(bk, exist_ok=True)
    for f in UPDATE_FILES:
        if os.path.exists(os.path.join(ROOT, f)):
            shutil.copy2(os.path.join(ROOT, f), bk)
    for d in UPDATE_DIRS:
        if os.path.exists(os.path.join(ROOT, d)):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(bk, d))
    print('旧版已备份：%s' % bk)
    # 覆盖程序文件：记录本次新增的文件/目录，回滚时一并清掉（只恢复备份过的文件会把新版残留留在盘上）；
    # 任何复制失败都不静默跳过，直接回滚并报错。
    added_files, added_dirs = [], []
    try:
        for f in UPDATE_FILES:
            srcf = os.path.join(cand, f)
            if os.path.exists(srcf):
                dstf = os.path.join(ROOT, f)
                if not os.path.exists(dstf):
                    added_files.append(dstf)
                shutil.copy2(srcf, dstf)
        for d in UPDATE_DIRS:
            srcd = os.path.join(cand, d)
            if os.path.exists(srcd):
                dstd = os.path.join(ROOT, d)
                if not os.path.exists(dstd):
                    added_dirs.append(dstd)
                else:
                    for base, ds, fs in os.walk(srcd):
                        for fn in fs:
                            p = os.path.join(base, fn)
                            rel = os.path.relpath(p, srcd)
                            if not os.path.exists(os.path.join(dstd, rel)):
                                added_files.append(os.path.join(dstd, rel))
                _merge_tree(srcd, dstd)
    except Exception as e:
        print('复制新版文件失败，已回滚：%s' % e)
        log_error('cmd_update', e, '复制新版文件失败，已触发回滚')
        if not _rollback_update(bk, added_files, added_dirs):
            print('严重警告：自动回滚不完整，备份目录：%s' % bk)
            log_error('cmd_update', msg='自动回滚不完整，备份目录：%s' % bk)
        return False
    # 语法自检：新版编译不过就把旧版放回去
    out = subprocess.run([sys.executable, '-m', 'py_compile', os.path.join(ROOT, 'aiproxy.py')],
                         capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60)
    if out.returncode != 0:
        print('新版编译失败，已回滚：%s' % (out.stderr or '')[-400:])
        log_error('cmd_update', msg='新版编译失败，已回滚：%s' % (out.stderr or '')[-400:])
        _rollback_update(bk, added_files, added_dirs)
        return False
    shutil.rmtree(tmp, ignore_errors=True)
    print('已更新到 %s。重启控制台后生效（aiproxy.py gui）。' % new)
    # 更新完顺手刷一次订阅：新版可能改过源列表 / 解析逻辑，趁这次一并拉新并热重载
    try:
        print('程序更新完成，接着刷新订阅...')
        if cmd_sub_update():
            print('订阅已刷新')
            if is_running():
                cmd_reload()
                print('配置已热重载')
        else:
            print('订阅刷新失败（不影响程序更新，可稍后手动刷新）')
    except Exception as _e:
        print('订阅刷新异常（已忽略）：%s' % _e)
        log_error('cmd_update', _e, '更新后刷新订阅异常')
    return True


def release_notes(ver):
    """从 CHANGELOG.md 取当前版本的发布说明（## <ver> 小节，多行合并为一段）；取不到返回空串。"""
    try:
        with open(os.path.join(ROOT, 'CHANGELOG.md'), 'r', encoding='utf-8') as f:
            text = f.read()
    except Exception:
        return ''
    m = re.search(r'^##\s+\[?v?%s\]?(?=\s|$)[^\n]*\n(.*?)(?=^##\s|\Z)' % re.escape(str(ver)), text, re.M | re.S)
    if not m:
        return ''
    return ' '.join(ln.strip() for ln in m.group(1).strip().splitlines() if ln.strip())


PACK_ROOT_FILES = ('aiproxy.py', 'aiproxy.cmd', 'aiproxy.ico', '_relaunch_console.vbs',
                   'README.md', 'CHANGELOG.md', '交付说明.md', 'tw_nodes.yaml')
PACK_DIRS = ('rules', 'web', 'runtime', 'bin')
PACK_TOOL_FILES = ('auto_release.cmd', 'make_icon.py', 'reselect.ps1', 'restart-core-daily.ps1',
                   'runjob.ps1', 'rv_sync.py', 'shoot.ps1', 'smoke_test.py',
                   'subupdate-auto.ps1', 'subupdate-auto6h.ps1', 'ur_ensure.py', 'ur_sync.py',
                   'us-guard.ps1', 'uihost/UiHost.cs', 'uihost/shot.cs')
PACK_SKIP_DIRS = ('.WebView2', '__pycache__', '.git')


def cmd_pack():
    """打包发行件 dist\aiproxy-<ver>-win-x64.zip（按显式白名单打入程序 + runtime 运行时 + bin 内核 + 规则/页面/工具/文档，不含 run/ 配置与日志）+ latest.json，上传到仓库根目录即可供下载与自更新。"""
    dist = os.path.join(ROOT, 'dist')
    os.makedirs(dist, exist_ok=True)
    name = 'aiproxy-%s-win-x64.zip' % VERSION
    zp = os.path.join(dist, name)

    def _skip(fname):
        return fname.endswith('.pyc') or '.bak' in fname or '.old-' in fname

    def _add(z, rel):
        p = os.path.join(ROOT, rel.replace('/', os.sep))
        if os.path.isfile(p) and not _skip(os.path.basename(p)):
            z.write(p, 'aiproxy/' + rel)

    with zipfile.ZipFile(zp, 'w', zipfile.ZIP_DEFLATED) as z:
        for f in PACK_ROOT_FILES:
            _add(z, f)
        docs_dir = os.path.join(ROOT, 'docs')
        if os.path.isdir(docs_dir):
            for f in sorted(os.listdir(docs_dir)):
                if f.endswith('.md'):
                    _add(z, 'docs/' + f)
        for f in PACK_TOOL_FILES:
            _add(z, 'tools/' + f)
        for d in PACK_DIRS:
            base_dir = os.path.join(ROOT, d)
            if not os.path.isdir(base_dir):
                continue
            for base, ds, fs in os.walk(base_dir):
                # 跳过 WebView2 用户数据目录、Python 缓存与本地备份：运行期缓存含本机状态，备份文件不该进发行包
                ds[:] = [x for x in ds if x not in PACK_SKIP_DIRS and not x.endswith('.WebView2')]
                for f in sorted(fs):
                    if _skip(f):
                        continue
                    p = os.path.join(base, f)
                    z.write(p, 'aiproxy/' + os.path.relpath(p, ROOT).replace('\\', '/'))
    data = open(zp, 'rb').read()
    pkgp = os.path.join(ROOT, 'package.json')
    pkg = load_json(pkgp, {})
    if isinstance(pkg, dict) and pkg.get('version') != VERSION:
        pkg['version'] = VERSION
        save_json(pkgp, pkg)
    info = {
        'version': VERSION, 'asset': name, 'url': RELEASE_DL % (VERSION, name),
        'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data), 'time': time.strftime('%Y-%m-%d %H:%M:%S'),
        'notes': release_notes(VERSION),
    }
    if not info['notes']:
        print('提示：CHANGELOG.md 里没有 %s 的条目，latest.json 的 notes 为空' % VERSION)
    lj = os.path.join(dist, 'latest.json')
    with open(lj, 'w', encoding='utf-8') as f:
        json.dump(info, f, ensure_ascii=False, indent=2)
    print('已打包：%s（%d 字节，sha256 %s）' % (zp, len(data), info['sha256'][:16]))
    print('发布件：%s  → 附件上传到 GitHub Releases（%s），latest.json 提交到仓库 main' % (lj, info['url']))
    return True


def _gh_release_upload(version, zip_path, notes=''):
    """把发行包上传为 GitHub Releases 附件（P0-1：zip 不入库，仓库只留源码 + latest.json）。
    需要本机有 gh 命令行且已登录（gh auth login）。返回 (成功?, 说明)。
    已存在同名 Release 时用 --clobber 覆盖同名附件；否则新建 Release 并打 tag v<版本>。"""
    tag = 'v%s' % version
    title = 'V%s' % version
    # gh 查找顺序：AIPROXY_GH 环境变量 → PATH 里的 gh → 常见安装位置
    exe = os.environ.get('AIPROXY_GH') or shutil.which('gh')
    if not exe or not os.path.exists(exe):
        exe = ''
        for cand in (r'D:\Apps\gh-cli\gh.exe', os.path.join(os.environ.get('LOCALAPPDATA') or '', 'Programs', 'gh-cli', 'gh.exe')):
            if cand and os.path.exists(cand):
                exe = cand
                break
    if not exe:
        return False, '未找到 gh 命令行（装 GitHub CLI 并 gh auth login，或设 AIPROXY_GH 指向 gh.exe）'
    if not os.path.exists(zip_path):
        return False, '发行包不存在：%s' % zip_path
    repo = re.sub(r'^https?://github\.com/', '', REPO).strip('/')
    notesf = None
    try:
        if notes:
            notesf = os.path.join(RUN, 'release-notes.txt')
            with open(notesf, 'w', encoding='utf-8') as f:
                f.write(notes)
        view = subprocess.run([exe, 'release', 'view', tag, '--repo', repo], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60)
        if view.returncode == 0:
            up = subprocess.run([exe, 'release', 'upload', tag, zip_path, '--repo', repo, '--clobber'], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=600)
            if up.returncode != 0:
                return False, ((up.stderr or up.stdout or '').strip()[-300:] or 'upload 失败')
            return True, '附件已上传到 %s' % tag
        cmd = [exe, 'release', 'create', tag, zip_path, '--repo', repo, '--title', title, '--target', 'main']
        if notesf:
            cmd += ['--notes-file', notesf]
        else:
            cmd += ['--notes', title]
        cr = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=600)
        if cr.returncode != 0:
            return False, ((cr.stderr or cr.stdout or '').strip()[-300:] or 'release create 失败')
        return True, '已创建 Release %s 并上传附件' % tag
    except Exception as e:
        return False, str(e)


def cmd_release(push=True):
    """一键发版：打包自包含 zip + latest.json，把程序/说明/清单提交到 GitHub 仓库 main，
    发行包作为 GitHub Releases 附件上传（不入库）。用法：python aiproxy.py release [--no-push]"""
    if not release_notes(VERSION):
        print('CHANGELOG.md 缺少 %s 的条目，先补再发版' % VERSION)
        return False
    if not cmd_pack():
        return False
    dist = os.path.join(ROOT, 'dist')
    if not push:
        print('已打包（未推送）：%s' % dist)
        return True
    work = os.path.join(RUN, 'release-repo')
    try:
        if os.path.isdir(os.path.join(work, '.git')):
            subprocess.run(['git', '-C', work, 'fetch', 'origin', 'main'], check=True, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=180)
            subprocess.run(['git', '-C', work, 'reset', '--hard', 'origin/main'], check=True, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60)
        else:
            # 部分克隆 + 稀疏检出：不下载历史发行包（几十 MB），只取小文件，秒级完成
            shutil.rmtree(work, ignore_errors=True)
            os.makedirs(os.path.dirname(work), exist_ok=True)
            subprocess.run(['git', 'clone', '-q', '--filter=blob:none', '--no-checkout', REPO + '.git', work], check=True, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=300)
            subprocess.run(['git', '-C', work, 'sparse-checkout', 'init', '--cone'], check=True, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60)
            subprocess.run(['git', '-C', work, 'sparse-checkout', 'set', '--no-cone', '/*', '!/aiproxy-*.zip'], check=True, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60)
            subprocess.run(['git', '-C', work, 'checkout', '-q', 'main'], check=True, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120)
        subprocess.run(['git', '-C', work, 'config', 'user.name', 'NJjojoj'], check=True, capture_output=True)
        subprocess.run(['git', '-C', work, 'config', 'user.email', '161673075+NJjojoj@users.noreply.github.com'], check=True, capture_output=True)
        for f in ('aiproxy.py', 'README.md', 'CHANGELOG.md', 'package.json'):
            src = os.path.join(ROOT, f)
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(work, f))
        shutil.copy2(os.path.join(dist, 'latest.json'), os.path.join(work, 'latest.json'))
        st = subprocess.run(['git', '-C', work, 'status', '--porcelain'], capture_output=True, text=True, encoding='utf-8', errors='replace')
        if not (st.stdout or '').strip():
            print('仓库已是最新，无需提交')
            return True
        # P0-1：发行包不再入库（仓库只留源码 + latest.json），zip 作为 GitHub Releases 附件上传（见下方 _gh_release_upload）
        subprocess.run(['git', '-C', work, 'add', '--sparse', '--', 'aiproxy.py', 'README.md', 'CHANGELOG.md', 'package.json', 'latest.json'], check=True, capture_output=True)
        subprocess.run(['git', '-C', work, 'commit', '-q', '-m', 'release: aiproxy %s 自包含发行包' % VERSION], check=True, capture_output=True, text=True, encoding='utf-8', errors='replace')
        p = subprocess.run(['git', '-C', work, 'push', 'origin', 'main'], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=600)
        if p.returncode != 0:
            print('推送失败：%s' % ((p.stderr or p.stdout or '')[-400:]))
            return False
        print('已推送 %s 到 %s main' % (VERSION, REPO))
        # 上传发行包为 Release 附件（zip 不入库）
        ok, msg = _gh_release_upload(VERSION, os.path.join(dist, 'aiproxy-%s-win-x64.zip' % VERSION), release_notes(VERSION))
        print(('已上传发行包：%s' if ok else '发行包上传失败：%s') % msg)
        return ok
    except Exception as e:
        print('发版失败：%s' % e)
        log_error('cmd_release', e, '发版失败')
        return False


def env_payload():
    c = cfg()
    px = 'http://127.0.0.1:%d' % c['port']
    return {
        'proxy': px, 'socks': '127.0.0.1:%d' % c['port'],
        'pac': 'http://127.0.0.1:%d/proxy.pac' % c['web_port'],
        'ps': "$env:HTTP_PROXY='%s'; $env:HTTPS_PROXY='%s'" % (px, px),
        'cmd': 'set HTTP_PROXY=%s && set HTTPS_PROXY=%s' % (px, px),
        'git': 'git config --global http.https://github.com.proxy %s' % px,
    }


