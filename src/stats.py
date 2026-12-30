# ---------------------------------------------------------------- 每日统计与阈值告警（2026-12-25 加）
STATS_PATH = os.path.join(RUN, 'stats.json')
STATS_KEEP_DAYS = 14


def _stats_load():
    d = load_json(STATS_PATH, {})
    return d if isinstance(d, dict) else {}


def stats_today():
    return _stats_load().get(time.strftime('%Y-%m-%d'), {})


def stats_record(**kw):
    """按天累计运行统计（存活数、通过率等）写 run/stats.json，保留最近 14 天。"""
    try:
        d = _stats_load()
        day = time.strftime('%Y-%m-%d')
        cur = d.get(day) if isinstance(d.get(day), dict) else {}
        cur.update(kw)
        cur['updated'] = int(time.time())
        d[day] = cur
        for k in sorted(d.keys())[:-STATS_KEEP_DAYS]:
            d.pop(k, None)
        save_json(STATS_PATH, d)
    except Exception as e:
        log_error('stats_record', e, '写入每日统计失败')


def stats_alerts():
    """阈值告警（方案 D3）：US 存活 <10 或 AI core 通过 <2 提示补源；外网 IP 敏感站通过 <2 也提示。
    1.1.16 修：US 存活改实时口径——直接数内核当前存活的 US 节点，不再读按天统计（统计停在
    凌晨旧值时告警会一直挂着不放，重启后不触发完整优选就永远不清）；AI 端点通过 / 敏感站通过
    仍用每日统计，但统计超过 2 小时没更新就不再告警（过期数据不吓人，等下一轮优选刷新）。"""
    out = []
    try:
        us = sum(1 for n in all_nodes() if n.get('alive') and name_in_region(n['name'], 'US'))
        if us < 10:
            out.append('US 存活节点仅 %d 个（<10），建议补充订阅源' % us)
    except Exception:
        pass
    t = stats_today()
    upd = int(t.get('updated') or 0)
    if upd and (time.time() - upd < 7200):
        ap = t.get('ai_core_pass')
        if isinstance(ap, int) and ap < 2:
            out.append('AI 端点通过节点仅 %d 个（<2），AI 组可能不稳' % ap)
        gp = t.get('global_sens_pass')
        if isinstance(gp, int) and gp < 2:
            out.append('外网 IP 敏感站通过节点仅 %d 个（<2），建议补充订阅源' % gp)
    return out


def global_region_prefer():
    """外网组地区偏好（config.global_region_prefer）：默认 HK/TW/JP/SG/US（HK 优先、US 兜底）；空列表 = 不偏好。"""
    val = cfg().get('global_region_prefer')
    if val is None:
        return ['HK', 'TW', 'JP', 'SG', 'US']
    if isinstance(val, str):
        val = [x.strip().upper() for x in val.split(',') if x.strip()]
    if not isinstance(val, list):
        return ['HK', 'TW', 'JP', 'SG', 'US']
    return [str(x).strip().upper() for x in val if str(x).strip()]


def _region_rank(name, prefer):
    """节点名在偏好列表里的顺序（0 最优先）；不在偏好里返回 len(prefer)。"""
    for i, code in enumerate(prefer or []):
        if name_in_region(name, code):
            return i
    return len(prefer or [])


def verify_targets(group='ai'):
    """运行时验证目标 [(name, url, core)]（照 Clash Verge test_list 模式可自定义）：
    config.verify_ai / verify_global 优先，空或缺省回退内置模板。
    core=True 的项参与节点可用性判定（优选 / 看门狗），其余项只在控制台展示。"""
    if group == 'global':
        key, default, default_core = 'verify_global', GLOBAL_VERIFY, True   # 外网组默认全部 core
    else:
        key, default, default_core = 'verify_ai', VERIFY, None              # AI 组默认前 3 项 core
    val = cfg().get(key)
    out = []
    if isinstance(val, list) and val:
        for t in val:
            if isinstance(t, dict) and t.get('name') and t.get('url'):
                out.append((str(t['name']), str(t['url']), bool(t.get('core'))))
        if out:
            return out
    for i, t in enumerate(default):
        n, u = t[0], t[1]
        if len(t) > 2:
            core = bool(t[2])
        else:
            core = default_core if default_core is not None else i < 3
        out.append((n, u, core))
    return out


def core_indices(group, checks=None):
    """core 项的下标列表；一个 core 都没有时退回前三项，保证优选/看门狗判定永远有依据。"""
    checks = checks if checks is not None else verify_targets(group)
    idx = [i for i, t in enumerate(checks) if t[2]]
    return idx or list(range(min(3, len(checks))))


def api(method, path, body=None, timeout=15):
    c = cfg()
    url = 'http://127.0.0.1:%d%s' % (c['api_port'], path)
    data = json.dumps(body).encode('utf-8') if body is not None else None
    req = urllib.request.Request(url, method=method, data=data, headers={
        'Authorization': 'Bearer ' + c['secret'], 'Content-Type': 'application/json'})
    try:
        with opener_direct().open(req, timeout=timeout) as r:
            raw = r.read()
            return json.loads(raw.decode('utf-8')) if raw else {}
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode('utf-8'))
        except Exception:
            return {'error': e.code}
    except Exception as e:
        return {'error': str(e)}


