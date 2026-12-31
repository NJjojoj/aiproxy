def speed_target():
    """下载测速目标：settings.speed_url 可改，留空/异常回落内置 Google 源。"""
    try:
        return cfg().get('speed_url') or SPEED_URL
    except Exception:
        return SPEED_URL

# ---------------------------------------------------------------- 工具函数

def load_json(p, default):
    try:
        with open(p, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return default


def save_json(p, obj):
    """原子写：临时名带 pid+线程号（原来固定 .tmp，多线程同时写同一文件会互相截断，
    一方 os.replace 会把另一方的半成品换上去），并加锁串行化，避免 state.json/config.json 写坏。"""
    os.makedirs(os.path.dirname(p) or '.', exist_ok=True)
    tmp = '%s.%d.%d.tmp' % (p, os.getpid(), threading.get_ident())
    with _SAVE_LOCK:
        try:
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(obj, f, ensure_ascii=False, indent=2)
            os.replace(tmp, p)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except Exception:
                    pass


_SAVE_LOCK = threading.Lock()


_cfg = None
def cfg():
    global _cfg
    if _cfg is None:
        c = load_json(CONFIG_PATH, {})
        merged = dict(DEFAULTS)
        merged.update(c)
        if not merged.get('subs'):
            merged['subs'] = [dict(s) for s in REPO_SUBS]
        else:
            # 迁移（1.1.17）：移除已废弃的内置默认源（名称 + URL 精确匹配；用户改过/自建的源不动），幂等
            kept, removed = [], []
            for s in merged['subs']:
                if any(s.get('name') == d['name'] and s.get('url') == d['url'] for d in DEPRECATED_SUBS):
                    removed.append(s.get('name'))
                else:
                    kept.append(s)
            if removed:
                merged['subs'] = kept
                print('[subs] 已移除废弃的内置默认订阅源：%s' % '、'.join(removed))
                save_json(CONFIG_PATH, merged)
            # 代码新增的默认订阅源补进已有配置（不覆盖、不重排用户已有源）；同名或同 URL 视为已存在，不重复补
            have = {s.get('name') for s in merged['subs']}
            have_url = {s.get('url') for s in merged['subs']}
            for s in REPO_SUBS:
                if s['name'] not in have and s['url'] not in have_url:
                    merged['subs'].append(dict(s, enabled=False))
        if not merged['secret']:
            merged['secret'] = secrets.token_hex(16)
            save_json(CONFIG_PATH, merged)
        _cfg = merged
    return _cfg


# 坏节点黑名单保留时长（秒）：超过该时长的失败记录自动释放，重新参与优选；
# 避免网络抖动 / 机场临时抽风被永久拉黑，恢复后不再被选中。
BAD_TTL = 1800

# 进池门槛（1.1.13）：候选节点要「连续 2 轮延迟测速存活」才进真实端点验证池。
# 免费源里大量节点只活一轮（抖动/临检后即死），先验它们浪费每轮优选的验证名额；
# 连续两轮都测得通的节点才值得花验证预算。达标池为空时回退全量（冷启动 / 新源首采不能死锁）。
STREAK_MIN = 2

# 自动清理失效节点（1.1.19）：全量测速连续 DEAD_PRUNE_ROUNDS 轮都不通的节点从池子里剔除
# （写回订阅缓存时按名字过滤），DEAD_PRUNE_TTL 秒后放回池子重新测一轮。
DEAD_PRUNE_ROUNDS = 2
DEAD_PRUNE_TTL = 21600
# 自动清理的兜底：本轮存活率低于该阈值（或 got 为空）视为测速自身失真，整轮跳过不记 streak；
# 候选节点逐个显式复测的超时（毫秒），复测通过即清 streak。
DEAD_PRUNE_MIN_ALIVE_RATE = 0.05
DEAD_PRUNE_RETEST_TIMEOUT = 10000


def _prune_bad(st):
    """剔除超过 BAD_TTL 的坏节点条目；非时间戳旧值保留。返回是否有改动。"""
    now = time.time()
    changed = False
    for bk in ('bad', 'bad_global'):
        b = st.get(bk)
        if not isinstance(b, dict):
            continue
        for k in [k for k, v in b.items() if isinstance(v, (int, float)) and now - v > BAD_TTL]:
            b.pop(k, None)
            changed = True
    # 自动清理的失效节点 TTL 到了就放回池子（下一轮测速重新判断）
    dp = st.get('dead_pruned')
    if isinstance(dp, dict):
        for k in [k for k, v in dp.items() if isinstance(v, (int, float)) and now - v > DEAD_PRUNE_TTL]:
            dp.pop(k, None)
            changed = True
    return changed


def _streak_update(st, key, alive_names):
    """记一轮延迟测速的存活连击：活节点计数 +1，缺席（这轮测死 / 被订阅移除）即清零重新计数。
    key 用 'alive_streak'（AI 组）/ 'alive_streak_global'（外网组），与 bad / bad_global 同一套 state 结构；
    两组候选集不同（AUTO 组排除 HK 等，PROXY-AUTO 组含全部节点），分开记避免互相清零。"""
    with _STATE_LOCK:
        hist = st.get(key)
        if not isinstance(hist, dict):
            hist = {}
        alive = set(alive_names)
        for name in alive:
            hist[name] = int(hist.get(name) or 0) + 1
        for name in [k for k in hist if k not in alive]:
            hist.pop(name, None)
        st[key] = hist
        save_state()
        return hist


def _streak_admit(st, key, alive):
    """进池门槛：连续 STREAK_MIN 轮存活的节点才进验证池；达标池为空时回退全量存活节点，
    冷启动 / 新源首采 / 全体刚抖动一轮时不会把优选锁死。返回 (入池节点, 是否启用门槛)。"""
    with _STATE_LOCK:
        hist = st.get(key)
        if not isinstance(hist, dict):
            hist = {}
        ready = [n for n in alive if int(hist.get(n['name']) or 0) >= STREAK_MIN]
    if ready:
        return ready, True
    return alive, False


_state = None
_state_mtime = 0.0
_STATE_LOCK = threading.RLock()   # 状态读-改-写全链路锁（可重入：state()/save_state() 内部也加锁）


def state():
    global _state, _state_mtime
    with _STATE_LOCK:
        # 多进程一致性：磁盘 state.json 被其他实例/命令行更新后（mtime 更新），内存缓存自动重载，避免界面一直显示旧固定节点/旧验证结果
        try:
            mt = os.path.getmtime(STATE_PATH)
        except Exception:
            mt = 0.0
        if _state is None or mt > _state_mtime:
            fresh = load_json(STATE_PATH, {'pinned': '', 'bad': {}, 'last_verify': {}, 'last_test': 0})
            if _state is None or not isinstance(fresh, dict):
                _state = fresh
            else:
                # 原地刷新：保持 _state 对象引用不变。若整个替换成新 dict，并发线程/闭包里
                # 早先取到的 st 会变成过期副本，之后 st[k]=v + save_state() 会被静默写丢
                # （2026-12-24 实测：pick_best 打印「已固定节点」但 pinned/last_test 未落盘）。
                _state.clear()
                _state.update(fresh)
            _state_mtime = mt
            # 空名脏 key 防御：早期版本曾把空名节点写进黑名单，读取时清掉
            for bk in ('bad', 'bad_global'):
                if isinstance(_state.get(bk), dict):
                    for k in [k for k in _state[bk] if not k]:
                        _state[bk].pop(k, None)
            # 过期坏节点自动释放（30 分钟），有改动则落盘并刷新 mtime
            if _prune_bad(_state):
                save_json(STATE_PATH, _state)
                try:
                    _state_mtime = os.path.getmtime(STATE_PATH)
                except Exception:
                    pass
        return _state


def save_state():
    # 合并写回：先取磁盘最新值，再用内存覆盖已知键——避免本进程缓存的旧 state 把
    # 其他实例/命令行刚写盘的键（如 global_pinned、last_verify）整份覆盖回去。
    global _state_mtime
    with _STATE_LOCK:
        disk = load_json(STATE_PATH, {})
        if isinstance(disk, dict):
            disk.update(state())
            save_json(STATE_PATH, disk)
        else:
            save_json(STATE_PATH, state())
        try:
            _state_mtime = os.path.getmtime(STATE_PATH)
        except Exception:
            pass


_opener_direct = None
_openers_proxy = {}
def opener_direct():
    global _opener_direct
    if _opener_direct is None:
        _opener_direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return _opener_direct


def opener_proxy(port=None):
    port = port or cfg()['port']
    op = _openers_proxy.get(port)
    if op is None:
        px = 'http://127.0.0.1:%d' % port
        op = urllib.request.build_opener(
            urllib.request.ProxyHandler({'http': px, 'https': px}))
        _openers_proxy[port] = op
    return op


