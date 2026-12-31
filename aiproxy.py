#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
aiproxy — AI 专用轻量代理（mihomo / Clash Meta 内核）

设计原则
  1. AI 域名走 AI 组、常用外网站走外网组，其余流量一律 DIRECT（规则末尾 MATCH,DIRECT）。
  2. 只监听 127.0.0.1:7898（HTTP+SOCKS5 混合端口），不设系统代理、不改 DNS、不开 TUN。
  3. 零第三方依赖：配置以 JSON 发出（mihomo 的 YAML 解析器接受 JSON），节点信息走 REST API。
  4. 自动优选：延迟测速 → 真实端点（Muse/OpenAI/Anthropic/GitHub）验证 → 固定到可用节点。

用法
  python aiproxy.py setup            # 下载/校验内核，初始化
  python aiproxy.py sub add <url|路径> [名字]
  python aiproxy.py sub update       # 拉取全部订阅
  python aiproxy.py start            # 生成配置、拉起内核、优选节点
  python aiproxy.py status | stop | restart
  python aiproxy.py test [top N]     # 全节点测速 + 真实端点验证 + 固定最优
  python aiproxy.py nodes            # 列出节点与延迟
  python aiproxy.py select <节点名>  # 手动固定节点
  python aiproxy.py env              # 打印给应用用的代理环境变量
  python aiproxy.py check [--full]   # 实测矩阵：国内站点 直连/经代理、AI 站点 直连/经代理、速度、系统代理归属、监听
  python aiproxy.py sysproxy on|off|status  # 可选：把系统代理指向本工具（浏览器场景）；国内站点仍 DIRECT
  python aiproxy.py reload            # 改完 rules/ai-domains.txt 后热重载规则（不换节点、不断连接）
  python aiproxy.py release [--no-push]  # 一键发版：打包自包含 zip + latest.json 并推送 GitHub main
  python aiproxy.py gui              # 控制台（浏览器）+ 内核 + 节点看门狗（5 分钟一验，连续失败自动重选）
"""
import os, sys, json, time, re, io, base64, secrets, shutil, subprocess, threading, socket
import datetime
import urllib.request, urllib.parse, urllib.error, http.server, hashlib, zipfile, ctypes
import gzip, platform, zlib, copy, functools
from concurrent.futures import ThreadPoolExecutor, as_completed

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

if getattr(sys, 'frozen', False):
    # PyInstaller 打包后：资源（bin/web/rules/run/logs）随 exe 同目录分发，ROOT 指向 exe 所在目录
    ROOT = os.path.dirname(os.path.abspath(sys.executable))
else:
    ROOT = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(ROOT, 'bin')
RUN = os.path.join(ROOT, 'run')
LOGS = os.path.join(ROOT, 'logs')
WEB = os.path.join(ROOT, 'web')
# windowed（无控制台）打包模式下 sys.stdout 为 None，print 会崩；重定向到日志文件
if getattr(sys, 'frozen', False) and sys.stdout is None:
    os.makedirs(LOGS, exist_ok=True)
    _fh = open(os.path.join(LOGS, 'console.log'), 'a', encoding='utf-8')
    sys.stdout = _fh
    sys.stderr = _fh
SUBS = os.path.join(RUN, 'subs')
CORE = os.path.join(BIN, 'mihomo.exe')
CORE_CFG = os.path.join(RUN, 'config.json')
CONFIG_PATH = os.path.join(ROOT, 'config.json')
STATE_PATH = os.path.join(RUN, 'state.json')
VERIFY_CACHE_PATH = os.path.join(RUN, 'verify_cache.json')
PID_PATH = os.path.join(RUN, 'mihomo.pid')
GUI_PID_PATH = os.path.join(RUN, 'gui.pid')
EDGE_PID_PATH = os.path.join(RUN, 'edge.pid')
LOG_PATH = os.path.join(LOGS, 'mihomo.log')
ERROR_LOG_PATH = os.path.join(LOGS, 'error.log')
LOG_MAX_BYTES = 5 * 1024 * 1024
LOG_BACKUPS = 3
ERROR_LOG_MAX_BYTES = 5 * 1024 * 1024
ERROR_LOG_BACKUPS = 3
_LOG_IO_LOCK = threading.Lock()
GEO_SITE_PATH = os.path.join(RUN, 'geosite.dat')
RULES_PATH = os.path.join(ROOT, 'rules', 'ai-domains.txt')
RULES_GOOGLE_PATH = os.path.join(ROOT, 'rules', 'google-domains.txt')
# 生效顺序：主表（含国内直连例外）→ Google 专表
RULES_PATHS = [RULES_PATH, RULES_GOOGLE_PATH]

CORE_VERSION = 'v1.19.35'
CORE_ASSET = 'mihomo-windows-amd64-v1-%s.zip' % CORE_VERSION
CORE_SIZE = 22436760
CORE_URL = 'https://github.com/MetaCubeX/mihomo/releases/download/%s/%s' % (CORE_VERSION, CORE_ASSET)
# geosite 数据：规则均为域名后缀、不引用 geosite 规则集；该文件仅用于消除内核启动探测缺失的 GEO 噪音。
# 缺失不影响分流，故下载失败一律忽略，不阻塞启动。geoip 库体积大且规则未用 GEOIP，不下载。
GEO_SITE_URL = 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat'
MIRRORS = ['https://gh-proxy.com/', 'https://hk.gh-proxy.com/']

VERSION = '1.1.18'
VERSION_LABEL = 'V1.1.18 正式版'

# fake-ip 默认白名单（whitelist 模式：只有列在这里的域名拿 198.18.x.x，其余一律真实解析）
# 选取标准：中国大陆 / 港澳不在官方支持名单，且登录·注册阶段会核对出口地区或域名解析的 AI 站。
# 2026-12-18 逐个查过官方口径后确认（依据见各条注释）：
#   Muse(meta)  —— muse.ai 只在 49 个国家/地区 + 香港上架，中国大陆不在名单，登录要做「Continue with Meta」地区校验
#   OpenAI      —— chatgpt.com 支持名单不含中国大陆 / 香港 / 澳门；oaistatic、oaiusercontent 是它的登录与头像 CDN
#   Anthropic   —— Supported Regions 名单 185 个地区，不含中国大陆 / 香港 / 澳门；2026-04 起登录还要 Persona 实名
#   Google      —— 只保证 Gemini / AI Studio 网页能打开（走 AI 组），不再做 Gemini 单独可用性判定
# 故意没放：Perplexity（无官方国家名单，403 是 Cloudflare 挑战，假 IP 治不了）、
#   Grok/x.ai（xAI 未公布国家名单，按 IP 可用性算，要用再自行加）、Copilot（中国大陆排除但港澳可用）
# 追加格式：'+.example.com' 表示含全部子域（内核按 domain-suffix 匹配）。
FAKE_IP_DOMAINS = ['+.muse.ai',
                   '+.openai.com', '+.chatgpt.com', '+.oaistatic.com', '+.oaiusercontent.com',
                   '+.anthropic.com', '+.claude.ai',
                   '+.gemini.google.com', '+.aistudio.google.com', '+.generativelanguage.googleapis.com',
                   '+.antigravity.google', '+.antigravity.google.com']
# 2026-12-21 DNS 优化：国内 DoH 双活（阿里 + 腾讯），直连解析 / 节点域名解析 / DNS 自检共用一份定义
DNS_CN_DEFAULT = ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query']
# DNS 自检代表域名：AI 登录域名应回 fake-ip（198.18.0.0/16），国内 / 普通外网应回真实 IP
DNS_CHECK_DOMAINS = [('chatgpt.com', 'AI'), ('claude.ai', 'AI'), ('muse.ai', 'AI'),
                     ('www.baidu.com', '国内'), ('github.com', '外网')]

GROUP = 'AI'
GROUP_AUTO = 'AUTO'
GROUP_FB = 'FALLBACK'
GROUP_G = 'PROXY'              # 外网通用组（Google 搜索 / YouTube / GitHub / X / Reddit / Telegram …）
GROUP_G_AUTO = 'PROXY-AUTO'
GROUP_G_FB = 'PROXY-FALLBACK'
GROUP_MUSE = 'MUSE'            # @MUSE 规则标记：Muse 系域名；固定走 AI 组（US 锁定，出口 IP 稳定，见 build_rules）
# 地区池：节点名里出现该地区标识就归入 AI-<CODE> 组（只对订阅里真实存在的地区建组，避免空组）
# 用途：AI 想换国家时手动挑（地区池随订阅实况动态建组）
AI_POOLS = [
    ('JP', '日本', r'\bJP\b|Japan|日本|🇯🇵|Tokyo|Osaka'),
    ('SG', '新加坡', r'\bSG\b|Singapore|新加坡|🇸🇬'),
    ('TW', '台湾', r'\bTW\b|Taiwan|台湾|台灣|🇹🇼|Taipei'),
    ('KR', '韩国', r'\bKR\b|Korea|韩国|韓國|🇰🇷|Seoul'),
    ('HK', '香港', r'\bHK\b|Hong\s*Kong|香港|🇭🇰'),
    ('US', '美国', r'\bUS\b|United\s*States|美国|美國|🇺🇸|Los\s*Angeles|San\s*Jose|Seattle|Chicago|Atlanta|Columbus|Minneapolis|New\s*York|Reston|Phoenix|Santa\s*Clara|San\s*Francisco|Dallas|Miami'),
    ('CA', '加拿大', r'\bCA\b|Canada|加拿大|🇨🇦|Toronto|Montreal|Vancouver'),
    ('IT', '意大利', r'\bIT\b|Italy|意大利|🇮🇹|Milan'),
    ('DE', '德国', r'\bDE\b|Germany|德国|德國|🇩🇪|Frankfurt'),
    ('GB', '英国', r'\bGB\b|United\s*Kingdom|英国|🇬🇧|London'),
    ('FR', '法国', r'\bFR\b|France|法国|法國|🇫🇷|Paris'),
    ('NL', '荷兰', r'\bNL\b|Netherlands|荷兰|🇳🇱|Amsterdam'),
    ('CH', '瑞士', r'\bCH\b|Switzerland|瑞士|🇨🇭|Zurich'),
    ('SE', '瑞典', r'\bSE\b|Sweden|瑞典|🇸🇪|Stockholm'),
    ('FI', '芬兰', r'\bFI\b|Finland|芬兰|🇫🇮|Helsinki'),
    ('AU', '澳大利亚', r'\bAU\b|Australia|澳大利亚|澳洲|🇦🇺|Sydney'),
    ('ES', '西班牙', r'\bES\b|Spain|西班牙|🇪🇸|Madrid'),
    ('PL', '波兰', r'\bPL\b|Poland|波兰|🇵🇱|Warsaw'),
    ('AT', '奥地利', r'\bAT\b|Austria|奥地利|🇦🇹|Vienna'),
    ('BG', '保加利亚', r'\bBG\b|Bulgaria|保加利亚|🇧🇬|Sofia'),
    ('LT', '立陶宛', r'\bLT\b|Lithuania|立陶宛|🇱🇹|Vilnius'),
    ('RU', '俄罗斯', r'\bRU\b|Russia|俄罗斯|🇷🇺|Moscow'),
]
# 国内必直连（默认 MATCH,DIRECT 已兜底，这里再显式钉一遍关键站，防任何上游规则误命中）
CN_DIRECT_DOMAINS = [
    'cn', 'baidu.com', 'bdstatic.com', 'qq.com', 'gtimg.cn', 'qpic.cn', 'qlogo.cn', 'weixin.qq.com',
    'tencent.com', 'myqcloud.com', 'qcloud.com', 'taobao.com', 'tmall.com', 'alipay.com', 'alipayobjects.com',
    'alicdn.com', 'aliyun.com', 'aliyuncs.com', 'dingtalk.com', 'jd.com', '360buyimg.com', 'bilibili.com',
    'hdslb.com', 'bilivideo.com', 'douyin.com', 'douyinpic.com', 'bytedance.com', 'byteimg.com', 'zhihu.com',
    'zhimg.com', 'weibo.com', 'sinaimg.cn', '163.com', '126.net', 'netease.com', 'ximalaya.com', 'iqiyi.com',
    'youku.com', 'csdn.net', 'gitee.com', 'mi.com', 'xiaomi.com', 'huawei.com', 'hicloud.com', 'meituan.com',
    'pinduoduo.com', 'yangkeduo.com', 'kuaishou.com', 'ctrip.com', 'didiglobal.com', 'amap.com', 'wps.cn',
    'officeapps.live.com.cn', 'smzdm.com', 'zol.com.cn', 'cnbeta.com', 'ithome.com',
]
CN_DIRECT_CIDRS = [
    ('IP-CIDR', '127.0.0.0/8'), ('IP-CIDR', '10.0.0.0/8'), ('IP-CIDR', '172.16.0.0/12'),
    ('IP-CIDR', '192.168.0.0/16'), ('IP-CIDR', '100.64.0.0/10'), ('IP-CIDR', '169.254.0.0/16'),
    ('IP-CIDR6', '::1/128'), ('IP-CIDR6', 'fc00::/7'), ('IP-CIDR6', 'fe80::/10'),
]
# Telegram 官方 IP 段（https://core.telegram.org/resources/cidr.txt，2026-12-29 取）：
# 桌面端 / 手机端直连的是裸 IP（149.154.x.x 等），域名规则（telegram.org / t.me）管不到，
# 国内直连被墙 → 桌面端点「下一步」没反应。这里按 IP 段走外网组 PROXY。
TELEGRAM_CIDRS = [
    '91.108.56.0/22', '91.108.4.0/22', '91.108.8.0/22', '91.108.16.0/22', '91.108.12.0/22',
    '149.154.160.0/20', '91.105.192.0/23', '91.108.20.0/22', '185.76.151.0/24',
]
TELEGRAM_CIDRS6 = [
    '2001:b28:f23d::/48', '2001:b28:f23f::/48', '2001:67c:4e8::/48', '2001:b28:f23c::/48',
    '2a0a:f280::/32',
]
# 程序自身仓库（源码 / 发布包 / 自更新清单 latest.json + 程序包）
REPO = 'https://github.com/NJjojoj/aiproxy'
REPO_RAW = 'https://raw.githubusercontent.com/NJjojoj/aiproxy/main/'
REPO_PROG = REPO_RAW
# 发行包下载地址（P0-1：zip 不再入库，作为 GitHub Releases 附件发布；latest.json 的 url 指向这里）
RELEASE_DL = 'https://github.com/NJjojoj/aiproxy/releases/download/v%s/%s'
# 订阅源仓库（节点订阅产物，独立于程序仓库：多源聚合 → Actions 定时测活 → 单一全量订阅）
SUB_REPO_RAW = 'https://raw.githubusercontent.com/NJjojoj/clash-sub/main/'
# 2026-12-18 逐个实测（本机 7898 代理抓取）：HTTP 200 + 体量 + 节点数如下。
# 已 404 不再收录：aiboboxx/clashfree、mfuu/v2ray、vveg26/get_proxy、ndsdhyy/clash。
#   ermaozi     742KB / 180 节点（clash yaml，社区长期维护）
#   anaer/Sub   489KB / 1801 节点（超大池，杂节点多，默认关：全量测速很慢）
#   ripaojiedian 196KB / 31 节点
#   Pawdroid    8.7KB / 20 条（base64 分享链接，程序自动转 yaml）
#   freefq      6.7KB / 15 条（base64 分享链接）
# 公共免费源的公共风险：出口不可控、可能记录流量，只用来查资料/过流量，不要在上面登录重要账号。
# 2026-12-20 订阅源收口：只保留自家聚合源（clash-sub 已汇总 17 个上游）+ 本地台湾节点。
# 不再把 ermaozi / free18 / rip 等上游单独挂进程序：它们已被 clash-sub 聚合，重复挂会重复测速、放大节点池。
# 2026-12-25 二次收口（1.1.13）：
#   zhuhaiuk 确认在 clash-sub 聚合上游里（refresh.py SOURCES + manifest.json sources 均在），单独挂载纯属重复拉取测速，移除；
#   本地台湾节点 4 个实测全死（2026-12-25 TCP 测活：3 个连接超时、1 个域名已解析失败；当日早间内核测速 4→0），整个源删除；
#   Komeiji6 / oversizexl 经比对不在 clash-sub 聚合上游里（manifest sources 无此二源），此处本就未收录，待 clash-sub 收编后再议。
REPO_SUBS = [
    {'name': 'GitHub精选', 'url': SUB_REPO_RAW + 'clash-verified.yaml', 'enabled': True},
]
# 已废弃的内置默认订阅源（1.1.13 起不再默认挂载）：老配置里若仍留着与旧默认完全一致的条目，
# 加载配置时自动移除，避免继续重复拉取/测速。只按「名称 + URL」精确匹配，用户改过 URL 或自建的源一律保留。
DEPRECATED_SUBS = [
    {'name': '本地台湾节点', 'url': 'file:tw_nodes.yaml'},
]
# 订阅源健康与自动降级（1.1.17）：连续 SUB_FAIL_LIMIT 轮更新失败（拉取失败 / 内容损坏 / 0 节点）的源
# 自动禁用，避免每轮更新都白等超时；控制台可一键重新启用（重新启用会清零失败计数）。
SUB_FAIL_LIMIT = 3

# 节点名含这些地区码就不进 AI 池（Google/OpenAI/Anthropic 对香港出口返回 400 User location is not supported）
REGION_PAT = {
    'HK': r'\bHK\b|香港|Hong\s*Kong|🇭🇰',
    'MO': r'\bMO\b|澳门|Macao|Macau|🇲🇴',
    'RU': r'\bRU\b|俄罗斯|Russia|🇷🇺',
}
DEFAULTS = {
    'port': 7898, 'api_port': 9099, 'web_port': 7899,
    'secret': '', 'core_sha256': '', 'core_version': CORE_VERSION,
    'test_url': 'https://www.gstatic.com/generate_204',
    'test_timeout': 8000,      # 延迟测速超时（毫秒）：为 0/缺省时用此值；组件给显式 timeout 时以参数为准（2026-12-29：5s 会漏较慢 HK 节点，实测 5s 测 5 个 vs 8s 测 17 个）
    'speed_url': 'https://dl.google.com/android/repository/repository2-3.xml',   # 下载测速目标（可换任意可下载 URL）
    'subs': [dict(s) for s in REPO_SUBS],   # [{'name':..., 'url': 'file:...' | 'https://...', 'enabled': true, 'userinfo': {upload,download,total,expire}}]
    'dedupe_subs': True,                   # 跨订阅去重：按 subs 顺序先到先得，后面的源只保留前面没有的 (type, server, port)
    'sub_auto_disable': True,              # 订阅源连续 SUB_FAIL_LIMIT 轮更新失败/0 节点自动禁用（控制台可重新启用）
    'exclude_types': ['http', 'socks5'],
    # exclude_types 的地区放行名单（2026-12-29 主人定）：这些地区的节点即使类型在 exclude_types 里也保留，
    # 其他地区照旧排除。默认只对 HK/TW 放行 http/socks5，US 等池不受影响；空列表 = 全局排除（旧行为）。
    'exclude_types_allow_regions': ['HK', 'TW'],
    'exclude_regions': ['HK'],
    # AI 组出口地区硬锁（2026-12-23 主人定：AI 组出口固定美国，不许漂到其它国家）。
    # 空字符串 = 不锁（老行为：按延迟/吞吐自由优选）。填 ISO 两位码（'US'/'JP'…）时：
    #   1) AUTO/FALLBACK 组加 filter，内核层只在这些节点里跑 url-test；
    #   2) pick_best 只在名字命中该地区的存活节点里验，并按真实出口国家码复核，出口不是该国的直接否决。
    # 只按名字过滤不够：免费节点名写 US、出口却可能是别的国家，必须用 chatgpt.com trace 的实际出口复核。
    'ai_region_lock': 'US',
    # 外网组地区偏好（2026-12-25 加，2026-12-29 改 HK 优先）：按顺序优先验证/入选这些地区的节点，
    # 空列表 = 不偏好。只影响候选排序，不否决其它地区；HK 过不了核心站时按 sens/兜底地区自动回退。
    'global_region_prefer': ['HK', 'TW', 'JP', 'SG', 'US'],
    'theme': 'light',          # 新安装默认使用简约浅色界面；用户可在设置中切换深色/跟随系统
    'log_level': 'info',
    'rule_sets': {'ai': True, 'global': True, 'reject': False},   # 规则开关：AI 域名 / 外网通用域名 / 广告拦截
    'final': 'DIRECT',     # 都不命中时：DIRECT（国内直连，默认）或 PROXY（全局）
    'window_size': '1291,747',   # 控制台窗口尺寸（对齐 Clash Verge 实测 1291x747）
    # 界面右上角 ✕ 关闭按钮行为（同 Clash Verge 的「关闭时」选项）：
    # ask 每次询问 / tray 最小化到托盘 / quit_console 退出控制台（内核与代理继续）/ quit_all 退出并停止代理
    'close_action': 'ask',
    # 启动控制台时自动清理内嵌 Edge 窗口的缓存（run/edge-profile；保留 Default 里的界面偏好），防目录无限膨胀
    'cache_auto_clean': True,
    # 自动清理失效节点（1.1.19，Master 2026-12-30）：全量测速（外网组 PROXY-AUTO，含全部节点）连续
    # DEAD_PRUNE_ROUNDS 轮都不通的节点，写回订阅缓存时按名字剔除（mihomo 不再加载）；DEAD_PRUNE_TTL 秒后放回重测。
    'auto_prune_dead': True,
    'tun_enabled': False,      # TUN 模式：网络层虚拟网卡接管，所有应用免配置走代理（需管理员权限）
    # 允许局域网设备共用代理：2026-12-31 起废弃（Muse/ChatGPT 复核 P0：只监听 127.0.0.1），
    # 生成配置时强制 allow-lan=false / bind-address=127.0.0.1，此处仅保留键位兼容旧配置。
    'allow_lan': False,
    'tun_stack': 'system',     # TUN 协议栈：system / gvisor / mixed
    'dns_nameserver': [],      # 自定义 DNS（留空用默认）
    'dns_fake_ip': True,       # DNS fake-ip（减少连接延迟，Clash Verge 默认开）
    # 自定义验证目标（照 Clash Verge test_list 模式）：[{'name','url','core':bool}]，空/缺省用内置表
    'verify_ai': [],
    'verify_global': [],
}

VERIFY = [
    # 默认顺序按主人常用优先级：GitHub → 其余
    # 2026-12-26：Muse AI 移出 AI 组验证目标（muse.ai 已改走外网组 PROXY，外网组验证里保留非 core 观测项）
    ('GitHub', 'https://github.com/'),
    ('ChatGPT 网页', 'https://chatgpt.com/'),
    ('Claude 网页', 'https://claude.ai/'),
    # 2026-12-27：SenseNova 国际站（走 AI 组），core 参与节点判定
    ('SenseNova', 'https://sensenova.ai/', True),
    ('Google 204', 'https://www.gstatic.com/generate_204'),
]
VERIFY_CORE = [0, 1, 2]  # 已废弃：core 项改由 config.verify_ai 的 core 标志动态决定（core_indices('ai')），保留仅供旧脚本引用

CHECK_CN = [
    ('百度', 'https://www.baidu.com/'),
    ('B 站', 'https://www.bilibili.com/'),
    ('淘宝', 'https://www.taobao.com/'),
    ('微信', 'https://weixin.qq.com/'),
    ('阿里云', 'https://www.aliyun.com/'),
    ('DeepSeek', 'https://chat.deepseek.com/'),
    ('豆包', 'https://www.doubao.com/'),
    ('Kimi', 'https://kimi.moonshot.cn/'),
]
CHECK_AI = [
    # (名称, URL, 国内直连预期)  block=国内直连打不开  open=国内本来就能开
    ('Google 搜索', 'https://www.google.com/search?q=hello', 'block'),
    ('YouTube', 'https://www.youtube.com/', 'block'),
    ('OpenAI API', 'https://api.openai.com/v1/models', 'block'),
    ('ChatGPT', 'https://chatgpt.com/', 'block'),
    ('Anthropic API', 'https://api.anthropic.com/v1/models', 'block'),
    ('Claude', 'https://claude.ai/', 'block'),
    ('xAI API', 'https://api.x.ai/v1/models', 'block'),
    ('Grok', 'https://grok.com/', 'block'),
    ('Perplexity', 'https://www.perplexity.ai/', 'block'),
    ('Hugging Face', 'https://huggingface.co/', 'open'),
    ('GitHub', 'https://github.com/', 'open'),
    ('GitHub Copilot', 'https://copilot.microsoft.com/', 'open'),
]

# 外网通用站点（不属 AI，但国内打不开或很慢）：走 PROXY 组，不挑地区（香港节点也能用）
# 规则顺序：AI 文件规则在前 → 这份内置表在后 → MATCH,<final>；AI 专属域名（gemini/aistudio 等）仍命中 AI 组
GLOBAL_DOMAINS = [
    # Google 搜索 / 地图 / 商店 / 统计
    'google.com', 'google.com.hk', 'google.com.tw', 'google.co.jp', 'google.co.uk', 'google.de', 'google.fr',
    'google.it', 'google.es', 'google.ca', 'google.com.au', 'google.co.in', 'google.co.kr', 'google.com.sg',
    'google.nl', 'google.ch', 'google.at', 'google.be', 'google.se', 'google.no', 'google.dk', 'google.fi',
    'google.pl', 'google.pt', 'google.com.br', 'google.com.mx', 'google.com.ar', 'google.co.za', 'google.co.id',
    'google.com.vn', 'google.com.ph', 'google.com.my', 'google.co.th', 'google.com.tr', 'google.ru',
    'g.co', 'goo.gl', 'goo.gle', 'ggpht.com', 'gvt1.com', 'gvt2.com', 'gvt3.com', '1e100.net',
    'gstatic.com', 'googleapis.com', 'googleusercontent.com', 'recaptcha.net',
    'doubleclick.net', 'googleadservices.com', 'googlesyndication.com', 'googletagservices.com', '2mdn.net',
    # YouTube
    'youtube.com', 'youtu.be', 'ytimg.com', 'googlevideo.com', 'youtube-nocookie.com', 'youtubei.googleapis.com',
    # GitHub / 开发
    'github.com', 'githubusercontent.com', 'github.io', 'githubassets.com', 'github.dev', 'githubcloud.com',
    'ghcr.io', 'pkg.github.com', 'githubcopilot.com',
    # GitHub 下载专用子域：release 资产、代码归档、raw、头像、API
    'codeload.github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com',
    'raw.githubusercontent.com', 'avatars.githubusercontent.com', 'user-images.githubusercontent.com',
    'api.github.com', 'gist.github.com',
    'npmjs.com', 'pypi.org', 'pythonhosted.org',
    'docker.com', 'docker.io', 'gcr.io', 'quay.io', 'nvcr.io', 'k8s.io', 'registry.k8s.io',
    'jetbrains.com', 'sourcegraph.com', 'cursor.com', 'cursor.sh', 'windsurf.com', 'v0.dev', 'vercel.com',
    'stackoverflow.com', 'stackexchange.com', 'serverfault.com', 'superuser.com', 'medium.com', 'dev.to',
    # X / Twitter
    'x.com', 'twitter.com', 'twimg.com', 't.co',
    # 社交 / 社区 / 消息
    'reddit.com', 'redd.it', 'redditstatic.com', 'redditmedia.com', 'discord.com', 'discordapp.com', 'discordapp.net',
    'discord.gg', 'telegram.org', 't.me', 'telegram.me', 'facebook.com', 'fbcdn.net', 'instagram.com',
    'cdninstagram.com', 'whatsapp.com', 'threads.net', 'bsky.app', 'mastodon.social', 'tiktok.com',
    'tiktokcdn.com', 'twitcasting.tv', 'linkedin.com',
    # 推特/X 全套（X 重定向到 x.com，补全所有相关域）
    'tweetdeck.com', 'twitterinc.com', 'twittercommunity.com', 'blog.twitter.com', 'developer.twitter.com',
    'business.twitter.com', 'ads.twitter.com', 'help.twitter.com', 'analytics.twitter.com', 'pbs.twimg.com',
    'abs.twimg.com', 'ton.twitter.com', 's0.twimg.com', 's1.twimg.com', 's2.twimg.com', 's3.twimg.com',
    # 百科 / 资讯 / 文档
    'wikipedia.org', 'wikimedia.org', 'wiktionary.org', 'nytimes.com', 'bbc.com', 'bbc.co.uk', 'cnn.com',
    'theguardian.com', 'reuters.com', 'bloomberg.com', 'economist.com', 'wsj.com', 'washingtonpost.com',
    'arxiv.org', 'openreview.net', 'paperswithcode.com', 'semanticscholar.org', 'researchgate.net',
    'nature.com', 'sciencedirect.com', 'springer.com', 'ieee.org', 'acm.org', 'sci-hub.se', 'sci-hub.st',
    'archive.org', 'archiveofourown.org', 'imgur.com', 'giphy.com', 'tenor.com', 'pinterest.com',
    # 流媒体 / 游戏 / 商店
    'netflix.com', 'nflxvideo.net', 'nflximg.net', 'disneyplus.com', 'hulu.com', 'hbo.com', 'max.com',
    'primevideo.com', 'twitch.tv', 'ttvnw.net', 'jtvnw.net', 'spotify.com', 'scdn.co', 'soundcloud.com',
    'steamcommunity.com', 'steampowered.com', 'steamstatic.com', 'steam-chat.com',
    'steamcommunity-a.akamaihd.net.edgesuite.net', 'steamstore-a.akamaihd.net.edgesuite.net',
    'steamuserimages-a.akamaihd.net.edgesuite.net', 'epicgames.com', 'epicgames-download1.akamaized.net',
    'unrealengine.com', 'playstation.com',
    'xbox.com', 'nintendo.com', 'ea.com', 'origin.com', 'battle.net', 'riotgames.com',
    # 工具 / 云（国内有节点的 apple / microsoft / akamai / cloudfront 不放进来，免得拖慢国内访问）
    'dropbox.com', 'box.com', 'onedrive.live.com', 'zoom.us', 'notion.so', 'notion.site', 'airtable.com',
    'figma.com', 'canva.com', 'trello.com', 'atlassian.com', 'slack.com', 'zoom.com', 'calendly.com',
    'cloudflare.com', 'aws.amazon.com', 'azure.com', 'duckduckgo.com', 'brave.com', 'startpage.com', 'ecosia.org',
    # 视频 / 播客 / 图片
    'vimeo.com', 'dailymotion.com', 'vid.me', 'streamable.com', 'kick.com', 'rumble.com',
    'podcasts.google.com', 'overcast.fm', 'pocketcasts.com',
    # 博客 / CMS / 社区
    'tumblr.com', 'wordpress.com', 'blogger.com', 'amp.dev', '9gag.com', 'quote.xyz',
    'patreon.com', 'substack.com', 'getrevue.co', 'buymeacoffee.com',
    # 漫画 / 二次元 / 亚文化
    'pixiv.net', 'nicovideo.jp', 'niconico.jp', 'bangumi.tv', 'mhpub.tw',
    'e-hentai.org', 'exhentai.org', 'h-ruler.net', 'nhentai.net',
    # 搜索 / 翻译 / 工具
    'yandex.com', 'yandex.ru', 'baidu.com.sg', 'sogou.com', 'youdao.com',
    'deepl.com', 'linguee.com', 'reverso.net', 'grammarly.com', 'quillbot.com',
    'wolframalpha.com', 'wolfram.com', 'maps.google.com', 'earth.google.com',
    # 学术 / 论文
    'elsevier.com', 'wiley.com', 'tandfonline.com', 'jstor.org', 'doaj.org', 'unpaywall.org',
    'oceanseeks.com', 'scite.ai', 'connectedpapers.com',
    # 2026-12-15 主人实测：cloud-house 登录页国内直连很卡，走代理
    'cloud-house.com',
    # 2026-12-15 主人实测：Cloudflare 控制台（管理云服务器中转用），国内直连不稳，走代理
    'dash.cloudflare.com', 'one.dash.cloudflare.com',
]
GLOBAL_VERIFY = [
    ('Google 搜索', 'https://www.google.com/search?q=hello'),
    ('YouTube', 'https://www.youtube.com/'),
    ('GitHub', 'https://github.com/'),
    ('Telegram', 'https://telegram.org/'),
    # 2026-12-25：IP 敏感站（非 core，只计分不否决）：机房 IP 常被这些站拦验证码/登录墙，
    # 优选时通过项多的节点优先，面板也能看到外网组在这些站的实际表现。
    ('Reddit', 'https://www.reddit.com/', False),
    ('X', 'https://x.com/', False),
    ('Netflix', 'https://www.netflix.com/', False),
    ('Spotify', 'https://www.spotify.com/', False),
    # 2026-12-26：Muse AI 移到外网组（muse.ai 规则改 @PROXY，HK 也能连），非 core 只观测
    ('Muse AI', 'https://muse.ai/', False),
]
GLOBAL_CORE = [0, 1, 2, 3]   # 已废弃：core 项改由 config.verify_global 的 core 标志动态决定（core_indices('global')），保留仅供旧脚本引用
SPEED_URL = 'https://dl.google.com/android/repository/repository2-3.xml'


def _rotate_log(path, max_bytes=None, backups=None):
    """按大小轮转单个日志：path -> path.1 -> ... -> path.<backups>，超出份数的旧文件删除。
    未达阈值/文件不存在返回 False，发生轮转返回 True；任何 I/O 错误都吞掉，绝不抛异常。"""
    max_bytes = LOG_MAX_BYTES if max_bytes is None else max_bytes
    backups = LOG_BACKUPS if backups is None else backups
    try:
        if not os.path.exists(path) or os.path.getsize(path) < max_bytes:
            return False
        backups = max(0, int(backups))
        if backups == 0:
            os.remove(path)
            return True
        oldest = '%s.%d' % (path, backups)
        if os.path.exists(oldest):
            os.remove(oldest)
        for i in range(backups - 1, 0, -1):
            src = '%s.%d' % (path, i)
            if os.path.exists(src):
                os.replace(src, '%s.%d' % (path, i + 1))
        os.replace(path, path + '.1')
        return True
    except Exception:
        return False


def rotate_logs_dir(logs_dir=None, max_bytes=None, backups=None, skip=()):
    """把 logs/ 下所有达到阈值的日志（含 error.log、mihomo.log、gui.*.log、subupd.log 等）轮转。
    跳过已经是轮转备份的文件（*.1/*.2/...）与 skip 中的活动日志。返回实际轮转的文件名列表。"""
    d = logs_dir or LOGS
    max_bytes = LOG_MAX_BYTES if max_bytes is None else max_bytes
    backups = LOG_BACKUPS if backups is None else backups
    rotated = []
    skip = set(skip or ())
    try:
        names = sorted(os.listdir(d))
    except Exception:
        return rotated
    with _LOG_IO_LOCK:
        for name in names:
            if name in skip or re.search(r'\.\d+$', name):
                continue
            p = os.path.join(d, name)
            try:
                if not os.path.isfile(p):
                    continue
            except Exception:
                continue
            if _rotate_log(p, max_bytes, backups):
                rotated.append(name)
    return rotated


def log_error(func, exc=None, msg=''):
    """把异常/失败路径写入 logs/error.log：时间 + 函数名 + 消息 + 异常堆栈，并按大小轮转。
    写日志本身绝不能影响业务流程：任何错误都吞掉。"""
    try:
        os.makedirs(LOGS, exist_ok=True)
        now = time.strftime('%Y-%m-%d %H:%M:%S')
        text_msg = str(msg or '')
        if exc is not None and not text_msg:
            text_msg = str(exc)
        if not text_msg:
            text_msg = 'error'
        parts = ['===== %s [%s] %s' % (now, func, text_msg)]
        if exc is not None:
            if isinstance(exc, BaseException):
                tb = ''.join(__import__('traceback').format_exception(type(exc), exc, exc.__traceback__)).rstrip()
            else:
                tb = str(exc).rstrip()
            if tb:
                parts.append(tb)
        elif sys.exc_info()[0] is not None:
            tb = __import__('traceback').format_exc().rstrip()
            if tb:
                parts.append(tb)
        payload = '\n'.join(parts) + '\n'
        with _LOG_IO_LOCK:
            _rotate_log(ERROR_LOG_PATH, ERROR_LOG_MAX_BYTES, ERROR_LOG_BACKUPS)
            with open(ERROR_LOG_PATH, 'a', encoding='utf-8') as f:
                f.write(payload)
    except Exception:
        pass


def log_errors(fn):
    """装饰器：关键入口的未捕获异常写入 error.log 后继续抛出，不改变原行为。"""
    @functools.wraps(fn)
    def _wrapped(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as e:
            log_error(fn.__name__, e, '未捕获异常')
            raise
    return _wrapped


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


PROBE_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
# 2026-12-23 实测：Cloudflare 托管站（claude.ai / perplexity.ai）只认 UA 会返回 403 + "Just a moment" 质询页；
# 补上 sec-ch-ua 客户端提示头（同 Chrome 131）后同一节点直接 200。探测统一带这套头，别再单发 UA。
PROBE_HDR = {
    'User-Agent': PROBE_UA,
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    'Accept-Encoding': 'gzip, deflate',
    'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"Windows"',
    'Sec-Fetch-Dest': 'document',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-Site': 'none',
    'Sec-Fetch-User': '?1',
    'Upgrade-Insecure-Requests': '1',
}


def http_code(opener, url, timeout=8):
    """返回 (状态码, 毫秒)。连不上返回 (0, 毫秒)。"""
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers=PROBE_HDR)
        with opener.open(req, timeout=timeout) as r:
            r.read(4096)
            return _final_status(r.status), int((time.time() - t0) * 1000)
    except urllib.error.HTTPError as e:
        try:
            e.read(4096)
        except Exception:
            pass
        return _final_status(e.code), int((time.time() - t0) * 1000)
    except Exception:
        return 0, int((time.time() - t0) * 1000)


def _final_status(code):
    """1xx 是服务器先发的中间响应（如 103 Early Hints），不是最终结果。
    urllib 不会自动跳过 1xx，会把 103 当最终状态码返回——Muse(muse.ai) 就稳定回 103 再回 200，
    显示成 103 会让人误以为异常。1xx 已证明端点有回包，统一按 200 记。"""
    return 200 if code and 100 <= code < 200 else code


REGION_TEXT = {'ok': '可用', 'region': '✗ 被拒（400 User location is not supported）', '': '? 没回包'}


def http_code_body(opener, url, timeout=8):
    """同 http_code，但把回包前 4KB 一起返回（响应体用来区分「地区不支持」和「key 无效」）。"""
    t0 = time.time()
    body, code = b'', 0
    try:
        req = urllib.request.Request(url, headers=PROBE_HDR)
        with opener.open(req, timeout=timeout) as r:
            body = r.read(4096)
            code = r.status
            if (r.headers.get('Content-Encoding') or '').lower() == 'gzip':
                body = _gunzip_prefix(body)
    except urllib.error.HTTPError as e:
        body = e.read(4096)
        code = e.code
    except Exception:
        pass
    return code, int((time.time() - t0) * 1000), body.decode('utf-8', 'replace')


def _gunzip_prefix(raw):
    """截断的 gzip 流解不开就原样返回：只要状态码对了，正文取不到不影响判定。"""
    try:
        return gzip.decompress(raw)
    except Exception:
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            return d.decompress(raw)
        except Exception:
            return raw


# 出口 IP 归属：多数据源依次回退。全部经代理口访问（域名在 rules/ai-domains.txt 里走 AI 组），
# 查到的才是代理出口；不在规则表里的第三方域名会走直连，显示成国内宽带就错了。
# ip-api 免费版只有 http，但字段最全（含 proxy/hosting/mobile/reverse）；其余各家是 HTTPS 兜底。
GEO_SOURCES = [
    ('ip-api', 'http://ip-api.com/json/?fields=status,message,continent,continentCode,country,countryCode,region,regionCode,regionName,city,district,zip,lat,lon,timezone,offset,currency,isp,org,as,asname,reverse,mobile,proxy,hosting,query'),
    ('ipwho.is', 'https://ipwho.is/'),
    ('ip.sb', 'https://api.ip.sb/geoip'),
    ('freeipapi', 'https://free.freeipapi.com/api/v1/json'),
    ('ipapi.is', 'https://api.ipapi.is/'),
    ('ipinfo.io', 'https://ipinfo.io/json'),
]
# 统一后的字段（前端只认这一套；缺的写空串，不写 None）
GEO_FIELDS = ('query', 'ipVersion', 'continent', 'continentCode', 'country', 'countryCode',
              'regionName', 'regionCode', 'city', 'district', 'postal', 'latitude', 'longitude',
              'timezone', 'timezoneAbbr', 'utcOffset', 'isp', 'org', 'as', 'asFull', 'asn', 'asname',
              'domain', 'reverse', 'proxy', 'hosting', 'mobile', 'colo', 'cf_loc', 'source', 'sourceMs')
GEO_REFRESH_LOCK = threading.Lock()
# 国别两位码 → 中文名，仅用于面板文案（「美国 US」比光一个 US 好认）。
# 只收常用国家，其余码原样显示，不编造。
GEO_CN = {
    'US': '美国', 'CN': '中国', 'HK': '中国香港', 'TW': '中国台湾', 'MO': '中国澳门',
    'SG': '新加坡', 'JP': '日本', 'KR': '韩国', 'IN': '印度', 'ID': '印度尼西亚',
    'MY': '马来西亚', 'TH': '泰国', 'VN': '越南', 'PH': '菲律宾', 'AU': '澳大利亚',
    'NZ': '新西兰', 'GB': '英国', 'IE': '爱尔兰', 'DE': '德国', 'FR': '法国',
    'NL': '荷兰', 'BE': '比利时', 'CH': '瑞士', 'AT': '奥地利', 'SE': '瑞典',
    'NO': '挪威', 'DK': '丹麦', 'FI': '芬兰', 'PL': '波兰', 'CZ': '捷克',
    'RU': '俄罗斯', 'UA': '乌克兰', 'TR': '土耳其', 'IL': '以色列', 'AE': '阿联酋',
    'SA': '沙特阿拉伯', 'CA': '加拿大', 'MX': '墨西哥', 'BR': '巴西', 'AR': '阿根廷',
    'CL': '智利', 'CO': '哥伦比亚', 'ZA': '南非', 'NG': '尼日利亚', 'EG': '埃及',
    'MG': '马达加斯加', 'SY': '叙利亚', 'IR': '伊朗', 'PK': '巴基斯坦', 'BD': '孟加拉国',
}


def _geo_str(v):
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, (list, tuple)):
        return ' '.join(_geo_str(x) for x in v if x not in (None, ''))
    return '' if v is None else str(v).strip()


def _geo_offset(sec):
    """秒偏移 → UTC+08:00 这种写法；解析失败返回空串。"""
    try:
        n = int(float(sec))
    except Exception:
        return ''
    sign = '+' if n >= 0 else '-'
    n = abs(n)
    return 'UTC%s%02d:%02d' % (sign, n // 3600, (n % 3600) // 60)


def _geo_ipapi(j):
    if not isinstance(j, dict) or j.get('status') != 'success' or not j.get('query'):
        return {}
    as_full = _geo_str(j.get('as'))
    m = re.match(r'AS(\d+)', as_full)
    return {
        'query': j.get('query'), 'continent': j.get('continent'), 'continentCode': j.get('continentCode'),
        'country': j.get('country'), 'countryCode': j.get('countryCode'),
        'regionName': j.get('regionName'), 'regionCode': j.get('region'),
        'city': j.get('city'), 'district': j.get('district'), 'postal': j.get('zip'),
        'latitude': j.get('lat'), 'longitude': j.get('lon'),
        'timezone': j.get('timezone'), 'utcOffset': _geo_offset(j.get('offset')),
        'isp': j.get('isp'), 'org': j.get('org'), 'as': as_full, 'asFull': as_full,
        'asn': m.group(1) if m else '', 'asname': j.get('asname'), 'reverse': j.get('reverse'),
        'proxy': j.get('proxy'), 'hosting': j.get('hosting'), 'mobile': j.get('mobile'),
    }


def _geo_ipwhois(j):
    if not isinstance(j, dict) or j.get('success') is False or not j.get('ip'):
        return {}
    conn = j.get('connection') or {}
    tz = j.get('timezone') or {}
    asn = _geo_str(conn.get('asn'))
    org = _geo_str(conn.get('org'))
    return {
        'query': j.get('ip'), 'ipVersion': j.get('type'), 'continent': j.get('continent'),
        'continentCode': j.get('continent_code'), 'country': j.get('country'), 'countryCode': j.get('country_code'),
        'regionName': j.get('region'), 'regionCode': j.get('region_code'), 'city': j.get('city'),
        'postal': j.get('postal'), 'latitude': j.get('latitude'), 'longitude': j.get('longitude'),
        'timezone': tz.get('id'), 'timezoneAbbr': tz.get('abbr'),
        'utcOffset': ('UTC' + _geo_str(tz.get('utc'))) if tz.get('utc') else '',
        'isp': conn.get('isp'), 'org': org, 'asn': asn,
        'asFull': ('AS' + asn + ' ' + org).strip() if asn else org, 'domain': conn.get('domain'),
    }


def _geo_ipsb(j):
    if not isinstance(j, dict) or not j.get('ip'):
        return {}
    asn = _geo_str(j.get('asn'))
    asorg = _geo_str(j.get('asn_organization'))
    org = _geo_str(j.get('organization'))
    return {
        'query': j.get('ip'), 'continentCode': j.get('continent_code'), 'country': j.get('country'),
        'countryCode': j.get('country_code'), 'regionName': j.get('region'), 'regionCode': j.get('region_code'),
        'city': j.get('city'), 'latitude': j.get('latitude'), 'longitude': j.get('longitude'),
        'timezone': j.get('timezone'), 'utcOffset': _geo_offset(j.get('offset')),
        'isp': j.get('isp'), 'org': org or asorg, 'asn': asn,
        'asFull': ('AS' + asn + ' ' + (asorg or org)).strip() if asn else (asorg or org), 'asname': asorg,
    }


def _geo_freeipapi(j):
    if not isinstance(j, dict) or not j.get('ipAddress'):
        return {}
    asn = _geo_str(j.get('asn'))
    asorg = _geo_str(j.get('asnOrganization'))
    tzs = j.get('timeZones')
    tzs = tzs[0] if isinstance(tzs, list) and tzs else _geo_str(j.get('timeZone'))
    return {
        'query': j.get('ipAddress'), 'ipVersion': ('IPv' + _geo_str(j.get('ipVersion'))) if j.get('ipVersion') else '',
        'continent': j.get('continent'), 'continentCode': j.get('continentCode'),
        'country': j.get('countryName'), 'countryCode': j.get('countryCode'),
        'regionName': j.get('regionName'), 'regionCode': j.get('regionCode'), 'city': j.get('cityName'),
        'postal': j.get('zipCode'), 'latitude': j.get('latitude'), 'longitude': j.get('longitude'),
        'timezone': tzs, 'isp': asorg, 'org': asorg, 'asn': asn,
        'asFull': ('AS' + asn + ' ' + asorg).strip() if asn else asorg, 'asname': asorg,
        'proxy': j.get('isProxy'),
    }


def _geo_ipinfo(j):
    # ipinfo.io/json：无 status 字段，有 ip 即算成功；country 字段是两位 ISO 代码（如 TW），无 proxy/hosting/mobile 标记
    if not isinstance(j, dict) or not j.get('ip'):
        return {}
    loc = _geo_str(j.get('loc'))
    lat = lon = ''
    if loc and ',' in loc:
        lat, lon = loc.split(',', 1)
    as_full = _geo_str(j.get('org'))
    m = re.match(r'AS(\d+)', as_full)
    cc = _geo_str(j.get('country')).upper()
    return {
        'query': j.get('ip'), 'continent': j.get('continent'), 'continentCode': j.get('continent_code'),
        'country': '', 'countryCode': cc,
        'regionName': j.get('region'), 'regionCode': j.get('region_code'), 'city': j.get('city'),
        'postal': j.get('postal'), 'latitude': lat, 'longitude': lon,
        'timezone': j.get('timezone'), 'utcOffset': _geo_offset(j.get('utc_offset')),
        'isp': j.get('org'), 'org': j.get('org'), 'as': as_full, 'asFull': as_full,
        'asn': m.group(1) if m else '',
    }


def _geo_ipapiis(j):
    # api.ipapi.is：字段为 ip/city/region/country/lat/lon/timezone/company/asn；无 proxy 标记
    if not isinstance(j, dict) or not j.get('ip'):
        return {}
    as_full = _geo_str(j.get('asn'))
    m = re.match(r'AS(\d+)', as_full)
    return {
        'query': j.get('ip'), 'country': j.get('country'),
        'regionName': j.get('region'), 'regionCode': j.get('region_code'),
        'city': j.get('city'), 'latitude': j.get('lat'), 'longitude': j.get('lon'),
        'timezone': j.get('timezone'), 'isp': j.get('company'), 'org': j.get('company'),
        'as': as_full, 'asFull': as_full, 'asn': m.group(1) if m else '',
    }


GEO_PARSERS = {'ip-api': _geo_ipapi, 'ipwho.is': _geo_ipwhois, 'ip.sb': _geo_ipsb,
               'freeipapi': _geo_freeipapi, 'ipinfo.io': _geo_ipinfo, 'ipapi.is': _geo_ipapiis}


def _geo_norm(info, source, ms):
    """补齐统一字段：countryCode 大写、缺的字段写空串、标注数据源与耗时。"""
    info = {k: _geo_str(v) for k, v in info.items() if k in GEO_FIELDS}
    cc = (info.get('countryCode') or '').upper()
    if cc:
        info['countryCode'] = cc
    q = info.get('query') or ''
    if not info.get('ipVersion') and q:
        info['ipVersion'] = 'IPv6' if ':' in q else 'IPv4'
    if not info.get('as') and info.get('asFull'):
        info['as'] = info['asFull']
    if not info.get('asFull') and info.get('as'):
        info['asFull'] = info['as']
    info['source'] = source
    info['sourceMs'] = str(int(ms))
    return info


def merge_geo_info(old, new):
    """Merge one probe into stored IP details without blanking known fields.

    Same-IP results from a lower-priority provider only fill missing fields;
    otherwise city/timezone would flap between providers on every refresh.
    A higher-priority complete result may replace the previous provider.
    """
    old = old if isinstance(old, dict) else {}
    new = new if isinstance(new, dict) else {}
    old_q = _geo_str(old.get('query'))
    new_q = _geo_str(new.get('query'))
    same_ip = bool(new_q) and old_q == new_q
    priority = ('ip-api', 'ipwho.is', 'ip.sb', 'freeipapi', 'ipapi.is', 'ipinfo.io')
    ranks = {name: i for i, name in enumerate(priority)}
    old_rank = ranks.get(_geo_str(old.get('source')), 99)
    new_rank = ranks.get(_geo_str(new.get('source')), 99)
    new_preferred = not old or (new_rank <= old_rank and not geo_info_incomplete(new))
    old_first = same_ip and not new_preferred
    merged = {}
    for k in GEO_FIELDS:
        ov = _geo_str(old.get(k))
        nv = _geo_str(new.get(k))
        if k == 'colo':
            value = nv or (ov if same_ip else '')
        elif old_first:
            value = ov or nv
        else:
            value = nv or (ov if same_ip else '')
        if value:
            merged[k] = value
    return merged


def geo_info_incomplete(info):
    """Whether the response has no usable country/network details at all."""
    info = info if isinstance(info, dict) else {}
    has_country = bool(info.get('countryCode') or info.get('country'))
    has_detail = bool(info.get('city') or info.get('regionName') or info.get('isp') or info.get('org'))
    return not (_geo_str(info.get('query')) and has_country and has_detail)


def geo_probe(opener, timeout=8):
    """读一次出口 IP 的归属信息：按 GEO_SOURCES 顺序回退，第一个成功的为准。
    仅用于控制台展示（不参与节点判定）。返回 (文字摘要, 结构化信息)；全部失败返回 ('', {})。
    多源串行时用总时限兜底：单源 timeout 之外再封顶整体耗时，避免逐源挂起把总耗时成倍拉长。"""
    deadline = time.time() + max(timeout, 1) * 2
    for name, url in GEO_SOURCES:
        if time.time() >= deadline:
            break
        try:
            code, ms, body = http_code_body(opener, url, timeout)
        except Exception:
            continue
        if code != 200 or not body:
            continue
        try:
            info = _geo_norm(GEO_PARSERS[name](json.loads(body)), name, ms)
        except Exception:
            info = {}
        if not info.get('query'):
            continue
        cc = info.get('countryCode', '')
        # 标明归属组：这里是「外网通用组」出口（ip-api.com 在 rules/ai-domains.txt 里是 @PROXY），
        # 跟 AI 组出口不是同一个 IP；只写「出口 SG」会让主人以为 AI 组也在新加坡。
        return (exit_geo_text(info, '外网组') or '外网组出口 %s（按 IP 粗判）' % (cc or info['query'])), info
    return '', {}


def exit_geo_probe(opener, timeout=8):
    """兼容旧调用：只要文字摘要。"""
    return geo_probe(opener, timeout)[0]


# ---------------------------------------------------------------- 出口 IP 回显（AI 组真实出口）
# 2026-12-25 实测：chatgpt.com/cdn-cgi/trace 的 ip= 已改成返回 Cloudflare 任播地址
# （2a06:98c1:3101:: / 2606:4700:7:: / 104.18.32.0 / 2607:6bc0::），拿它去查归属会得到
# 「IP 归属 GB London / CA Montreal」这种与真实出口无关的国别，面板误报，且无法判断 IP 类型。
# 改成直接取回显出来的真实出口 IP，再按 IP 查归属：国别、机房/住宅、代理标记都对应真实出口。
ECHO_URLS = [
    'https://api.ipify.org',      # 纯文本，只回 IPv4
    'https://icanhazip.com',      # 纯文本，双栈
    'https://api64.ipify.org',    # 纯文本，双栈
    'http://myip.ipip.net',       # 纯文本带 ISP，IPv4
]
# 这三个域名在 rules/ai-domains.txt 里不带前缀 → 走 AI 组；ipify.org 的 AAAA 曾解析到内网地址，
# 所以只取 IPv4 文本回显，避免经代理口连到不可达的 IPv6 上。
IPV4_PAT = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b')
# 内网 / 回环 / CGNAT 段不算出口：命中就当这次没拿到，别把 192.168.x 写进面板
_PRIVATE_NETS = [
    (0x0A000000, 0xFF000000), (0xAC100000, 0xFFF00000), (0xC0A80000, 0xFFFF0000),
    (0x7F000000, 0xFF000000), (0x64400000, 0xFFC00000),
]


def _ip4_is_private(ip):
    try:
        a, b, c, d = (int(x) for x in ip.split('.'))
    except Exception:
        return True
    n = (a << 24) | (b << 16) | (c << 8) | d
    return any((n & mask) == net for net, mask in _PRIVATE_NETS)


def echo_exit_ip(opener, timeout=8):
    """经代理口取当前真实出口 IP（IPv4）；取不到返回空串。
    并发打各家回显站：pick_best 每个候选节点都要探一次，串行逐个试会把验节点时间翻倍。
    第一个有效结果为准（都是同一出口，谁先回都一样）。"""
    def one(url):
        try:
            code, _ms, body = http_code_body(opener, url, timeout)
        except Exception:
            return ''
        if code != 200 or not body:
            return ''
        m = IPV4_PAT.search(body)
        if not m:
            return ''
        ip = m.group(0)
        return '' if _ip4_is_private(ip) else ip
    # 2026-12-25 改：拿到第一个有效结果就返回，剩下的慢站直接取消，不等它们。
    # 原来用 with 块，退出时会 wait 全部线程——实测 api64.ipify.org 经代理 TLS 失败要拖 3 秒，
    # 而优选阶段每个候选节点都要探一次，白等的那几秒会累加到整轮优选上。
    ex = ThreadPoolExecutor(max_workers=len(ECHO_URLS))
    try:
        futs = [ex.submit(one, u) for u in ECHO_URLS]
        for f in as_completed(futs):
            try:
                ip = f.result()
            except Exception:
                ip = ''
            if ip:
                return ip
        return ''
    except Exception:
        return ''
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


_IP_GEO_CACHE = {}          # ip -> (时间戳, info)；同一出口 IP 10 分钟内不重复查归属
IP_GEO_CACHE_TTL = 600


def ip_geo_info(ip, timeout=8):
    """按指定 IP 查归属（走直连：这些站经 AI 组访问会超时，实测见 ai_exit_probe 说明）。
    2026-12-25：加 IP 级缓存。优选时多个候选节点常共用同一个出口 IP（同一机房/同一上游），
    每次重查归属要 0.5–3 秒，缓存后第 2 个起直接命中。"""
    if not ip:
        return {}
    hit = _IP_GEO_CACHE.get(ip)
    if hit and time.time() - hit[0] < IP_GEO_CACHE_TTL:
        return dict(hit[1])
    lookup = opener_direct()
    # 2026-12-25：多源并发取首个有效结果。原来串行回退，ip-api 一慢（实测 9.7s）就整段拖长；
    # 并发后谁先回用谁，冷缓存查询从 ~10s 降到 ~1-2s。
    def one(src):
        name, tpl = src
        try:
            code, ms, text = http_code_body(lookup, tpl % ip, timeout=timeout)
            if code != 200:
                return None
            g = _geo_norm(GEO_PARSERS[name](json.loads(text)), name, ms)
            if g.get('query') == ip and (g.get('countryCode') or g.get('isp') or g.get('org')):
                return g
        except Exception:
            return None
        return None
    ex = ThreadPoolExecutor(max_workers=len(AI_GEO_IP_SOURCES))
    try:
        futs = [ex.submit(one, s) for s in AI_GEO_IP_SOURCES]
        for f in as_completed(futs, timeout=max(timeout, 1) * 2):
            try:
                g = f.result()
            except Exception:
                g = None
            if g:
                _IP_GEO_CACHE[ip] = (time.time(), dict(g))
                return g
    except Exception:
        pass
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    return {}


def geo_region_text(cc, detail=''):
    """国别两位码 → 中文常用写法，用于面板文案；未知码原样返回。"""
    c = str(cc or '').upper()
    if not c:
        return ''
    cn = GEO_CN.get(c)
    return ('%s %s' % (cn, c)) if cn else c


def exit_geo_text(gi, group_label, code=''):
    """出口摘要：归属库国别为准（现在拿的是真实出口 IP，不再有任播误判），
    Cloudflare loc 不一致时括注出来。2026-12-25 前用 loc 优先，是因为旧 IP 来源是
    Cloudflare 任播地址、归属库不可信；换成回显真实 IP 后归属库才可信。"""
    gi = gi if isinstance(gi, dict) else {}
    cc, loc = exit_codes(gi)
    ip = gi.get('query') or ''
    if not cc and not loc and not ip:
        return ''
    parts = [geo_region_text(cc or loc) or ip]
    if cc and loc and cc != loc:
        parts.append('Cloudflare 判定 %s' % loc)
    elif not cc and loc:
        parts.append('Cloudflare 判定')
    detail = gi.get('city') or gi.get('isp') or gi.get('org') or ''
    if detail:
        # Cloudflare 网段：城市是 CF 边缘位置，不是落地机房位置，必须标出来
        if exit_cf_edge(gi) and gi.get('city'):
            detail += '（Cloudflare 边缘）'
        parts.append(detail)
    # 2026-12-25：带上 ASN。实测同一个「美国」出口，AS13335 是 Cloudflare WARP 落地，
    # AS31898 是 Oracle 机房，AS201106 是 Spartan Host；只看城市和「机房出口」三者无法区分。
    asn = str(gi.get('as') or gi.get('asname') or '').strip()
    if asn and asn not in detail:
        parts.append(asn[:32])
    kind = exit_residential(gi)
    if kind is not None:
        parts.append('住宅出口' if kind else '机房出口')
    txt = '%s出口 %s' % (group_label, ' · '.join(parts))
    if ip:
        txt += '（%s）' % ip
    if code:
        cc2, loc2 = exit_codes(gi)
        if any(e and e != code for e in (cc2, loc2)):
            txt += ' ← 与地区锁 %s 不符' % code
    return txt


AI_TRACE_URL = 'https://chatgpt.com/cdn-cgi/trace'
# 按指定 IP 查归属（AI 组出口的 IP 跟外网组不同，不能再用「查自己」的地址）
AI_GEO_IP_SOURCES = [
    ('ip-api', 'http://ip-api.com/json/%s?fields=status,message,continent,continentCode,country,countryCode,region,regionCode,regionName,city,district,zip,lat,lon,timezone,offset,currency,isp,org,as,asname,reverse,mobile,proxy,hosting,query'),
    ('ipwho.is', 'https://ipwho.is/%s'),
    ('ip.sb', 'https://api.ip.sb/geoip/%s'),
    ('ipapi.is', 'https://api.ipapi.is/?q=%s'),
    ('ipinfo.io', 'https://ipinfo.io/%s/json'),
]


def ai_geo_label(info):
    """AI 组出口摘要。
    2026-12-25 改口径：以前「国别以 Cloudflare loc 为准」，是因为 IP 来源是 trace 里的
    `ip=`，而它已改成返回 Cloudflare 任播地址（实测 2a06:98c1:3101:: 等），归属库查的是
    任播、不是节点真实出口，只能拿 loc 兜。现在改成用回显站取真实出口 IP 再查归属，
    归属库重新可信：国别以归属库为准，loc 不一致时括注，两个视角都留痕。"""
    return exit_geo_text(info, 'AI 组')


def ai_exit_probe(opener, timeout=8):
    """AI 组出口探测：取 AI 组真实出口 IP 并查归属。返回 (摘要, info)；
    失败返回 ('', {})，不覆盖上次结果。

    两步走：
    1) 经 AI 组打 chatgpt.com/cdn-cgi/trace，只取 loc/colo（AI 站点实际看到的国别与机房）。
       注意 trace 的 `ip=` 已是 Cloudflare 任播地址，不能拿去查归属（2026-12-25 实测）。
    2) 经 AI 组打出口 IP 回显站（rules/ai-domains.txt 里走 AI 组），拿真实出口 IP，
       再按该 IP 查归属 —— 归属查询本身走直连（这些站经 AI 代理会超时，见 2026-12-23 实测）。"""
    # 2026-12-25 改：trace 与回显站并发。两者互不依赖（trace 只要 loc/colo，IP 来自回显站），
    # 原来串行做要等 trace 先返回，逐节点验证时每次多花一个 RTT 段。
    trace = {}
    box = {}

    def do_trace():
        try:
            stc, _ms0, body = http_code_body(opener, AI_TRACE_URL, timeout=timeout)
            if stc == 200 and body:
                m = re.search(r'^colo=([A-Za-z0-9]+)\s*$', body, re.M)
                if m:
                    box['colo'] = m.group(1).upper()
                # Cloudflare 判给本站点的国别（两位码），AI 网站看到的就是它
                m = re.search(r'^loc=([A-Za-z]{2})\s*$', body, re.M)
                if m:
                    box['cf_loc'] = m.group(1).upper()
        except Exception:
            pass

    def do_echo():
        try:
            box['ip'] = echo_exit_ip(opener, timeout)
        except Exception:
            pass

    ths = [threading.Thread(target=do_trace, daemon=True), threading.Thread(target=do_echo, daemon=True)]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout + 2)
    trace = {'colo': box.get('colo', ''), 'cf_loc': box.get('cf_loc', '')}
    trace = {k: v for k, v in trace.items() if v}
    ip = box.get('ip', '')
    if not ip:
        return '', {}
    info = ip_geo_info(ip, timeout) or {'query': ip}
    if trace.get('colo'):
        info['colo'] = trace['colo']
    if trace.get('cf_loc'):
        info['cf_loc'] = trace['cf_loc']
    return ai_geo_label(info), info


def remember_ai_geo(res, st=None):
    """把 AI 组出口写进 state；这次没探到就保留上次结果，不覆盖成空。"""
    try:
        gi = res.get('_ai_geo_info') or {}
        if not (isinstance(gi, dict) and gi.get('query')):
            return
        # 2026-12-22：手动切节点后的完整验证也走这里；同步当前 AI.now，
        # 否则 ai_geo_time 很新时状态接口不会触发后台刷新，界面会长期显示旧节点名。
        node = ''
        try:
            node = api('GET', '/proxies/%s' % q(GROUP), timeout=3).get('now', '')
        except Exception:
            node = ''
        with _STATE_LOCK:
            st = st if st is not None else state()
            st['ai_geo_info'] = merge_geo_info(st.get('ai_geo_info'), gi)
            st['ai_geo_time'] = int(time.time())
            info = st['ai_geo_info']
            st['ai_exit_geo'] = ai_geo_label(info) or res.get('_ai_geo', '')
            if node:
                st['ai_geo_node'] = node
    except Exception as e:
        log_error('remember_ai_geo', e, '写入 AI 出口归属失败')


_AI_GEO_THROTTLE = {'t': 0.0}


def refresh_ai_geo_bg(min_interval=20):
    """后台刷新 AI 组出口（过期 / 切节点时调用），不阻塞接口。"""
    now_t = time.time()
    if now_t - _AI_GEO_THROTTLE.get('t', 0.0) < min_interval:
        return False
    _AI_GEO_THROTTLE['t'] = now_t

    def run():
        try:
            summary, info = ai_exit_probe(opener_proxy(), timeout=6)
            if not info:
                return
            node = ''
            try:
                node = api('GET', '/proxies/%s' % q(GROUP), timeout=3).get('now', '')
            except Exception:
                node = ''
            with _STATE_LOCK:
                st = state()
                remember_ai_geo({'_ai_geo': summary, '_ai_geo_info': info}, st)
                if node:
                    st['ai_geo_node'] = node
                save_state()
            status_invalidate()
        except Exception as e:
            log_error('refresh_ai_geo_bg', e, '后台刷新 AI 出口失败')
    threading.Thread(target=run, daemon=True).start()
    return True

def remember_geo(res, st=None):
    """把一次验证顺带拿到的出口归属写进 state；这次没探到就保留上次结果，不覆盖成空。"""
    try:
        with _STATE_LOCK:
            st = st if st is not None else state()
            gi = res.get('_geo_info') or {}
            if isinstance(gi, dict) and gi.get('query'):
                st['geo_info'] = merge_geo_info(st.get('geo_info'), gi)
                st['geo_time'] = int(time.time())
            if st.get('geo_info'):
                # 标注归属组：这条查的是「外网通用组」出口（ip-api.com 在 rules/ai-domains.txt 里是 @PROXY），
                # 与 AI 组出口是两个不同 IP。以前只写「出口 SG」，主人看面板以为 AI 也在新加坡。
                st['exit_geo'] = exit_geo_text(st['geo_info'], '外网组') or res.get('_geo')
            elif res.get('_geo'):
                st['exit_geo'] = res.get('_geo')
    except Exception as e:
        log_error('remember_geo', e, '写入出口归属失败')


CLAUDE_URL = 'https://claude.ai/'
# 带浏览器指纹头的请求：claude.ai 前的 Cloudflare 对裸 UA 也会拦，头不全就分不清「节点地区被拒」和「脚本被拦」
# 2026-12-23 实测：sec-ch-ua 缺 "Google Chrome";v="131" 一项就必被判 403「Just a moment」，
# 补全成真 Chrome 131 的完整客户端提示后，同一节点从 403 变 302 -> /login（可用）。
# 直接复用 PROBE_HDR，避免两套头各自漂移；Accept-Language 用 en-US 更贴近 Anthropic 支持区用户的浏览器。
CLAUDE_HDRS = dict(PROBE_HDR)
CLAUDE_TEXT = {'ok': '可用', 'region': '✗ 出口地区不在 Anthropic 支持范围', 'challenge': '✗ 被 Cloudflare 拦截', '': '? 没回包'}


def _curl_claude_code(timeout=15):
    """用系统 curl（Windows Schannel TLS）复核 claude.ai，返回 (状态码, 秒)。
    Cloudflare 拦的是 TLS 握手指纹：同一节点 Python/OpenSSL 拿 403 质询页，curl/Schannel 却直接 302 到 /login。
    2026-12-23 实测（节点 美国|非代理·原生|17）：urllib 403「Just a moment」，curl 302 -> /login。
    所以 Python 侧判到 challenge 时必须用 curl 复核一次，否则会把可用节点误标成被拦。
    连 curl 都不在就当没复核（返回 0），调用方维持原判。"""
    exe = shutil.which('curl') or shutil.which('curl.exe')
    if not exe:
        return 0, 0.0
    cmd = [exe, '-s', '--noproxy', '', '-x', 'http://127.0.0.1:%d' % cfg().get('port', 7898),
           '--max-time', str(timeout), '-o', 'NUL', '-w', '%{http_code}|%{time_total}']
    for k, v in CLAUDE_HDRS.items():
        cmd += ['-H', '%s: %s' % (k, v)]
    cmd.append(CLAUDE_URL)
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout + 5)
        out = (p.stdout or b'').decode('utf-8', 'replace').strip()
        code_s, _, sec_s = out.partition('|')
        return int(code_s or 0), float(sec_s or 0)
    except Exception:
        return 0, 0.0


def anthropic_probe(opener, timeout=10):
    """探测 claude.ai：返回 (状态, 说明, 状态码, 毫秒)。
    'ok' = 登录页可达；'region' = Anthropic 判出口为不支持地区（App unavailable in region）；
    'challenge' = 机房/风控 IP 被 Cloudflare 拦（真浏览器也多半过不去）；'' = 没回包。
    2026-12-16 实测：意大利 Milan 机房 IP 虽在支持清单里，仍判 region/challenge，必须当坏节点排除。"""
    t0 = time.time()
    code, body = 0, ''
    try:
        req = urllib.request.Request(CLAUDE_URL, headers=CLAUDE_HDRS)
        with opener.open(req, timeout=timeout) as r:
            code = r.status
            body = r.read(16384).decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        code = e.code
        try:
            body = e.read(16384).decode('utf-8', 'replace')
        except Exception:
            pass
    except Exception:
        return '', '', 0, int((time.time() - t0) * 1000)
    ms = int((time.time() - t0) * 1000)
    low = body.lower()
    if 'unavailable in region' in low or 'not available in your region' in low:
        return 'region', 'claude.ai %d 地区不可用' % code, code, ms
    if code in (403, 429, 503) and ('just a moment' in low or 'cf-chl' in low or 'challenge-platform' in low
                                    or 'enable javascript and cookies' in low or 'attention required' in low):
        # Python 的 OpenSSL 指纹会被 Cloudflare 拦，同一节点用 curl(Schannel) 往往直接放行 → 复核一次再下结论
        ccode, csec = _curl_claude_code(timeout=max(12, timeout))
        if ccode and ccode < 400:
            return 'ok', 'curl %d 复核通过（Python TLS 指纹被拦，非节点问题）' % ccode, ccode, int(csec * 1000)
        if ccode:
            return 'challenge', 'claude.ai %d Cloudflare 拦截（curl 复核 %d）' % (code, ccode), code, ms
        return 'challenge', 'claude.ai %d Cloudflare 拦截' % code, code, ms
    if code and code < 400:
        return 'ok', '', code, ms
    return '', 'claude.ai %d' % code, code, ms


def verify_public(results):
    """last_verify 只放 (状态码, 毫秒) 的条目，下划线开头的内部字段不进状态文件 / 控制台。"""
    return {k: list(v) for k, v in results.items() if not k.startswith('_')}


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


def _dns_udp_a(name, server, port, timeout=4.0):
    """向内核 DNS 监听口发一条原始 A 记录查询（UDP），返回 (rcode, [ip...])。不依赖 dnspython。"""
    import struct, random
    tid = random.randint(0, 65535)
    hdr = struct.pack('!HHHHHH', tid, 0x0100, 1, 0, 0, 0)
    qn = b''.join(bytes([len(p)]) + p.encode('ascii') for p in name.strip('.').split('.')) + b'\x00'
    pkt = hdr + qn + struct.pack('!HH', 1, 1)
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.settimeout(timeout)
    try:
        sk.sendto(pkt, (server, port))
        data, _ = sk.recvfrom(4096)
    finally:
        sk.close()
    if len(data) < 12:
        return -1, []
    _id, flags, qd, an, _ns, _ar = struct.unpack('!HHHHHH', data[:12])
    rcode = flags & 0x0F
    off = 12
    for _ in range(qd):                      # 跳过问题段（处理压缩指针）
        while True:
            if off >= len(data):
                return rcode, []
            ln = data[off]
            if ln == 0:
                off += 1
                break
            if ln & 0xC0 == 0xC0:
                off += 2
                break
            off += ln + 1
        off += 4
    ips = []
    for _ in range(an):
        while True:                          # 跳过 owner name
            if off >= len(data):
                return rcode, ips
            ln = data[off]
            if ln == 0:
                off += 1
                break
            if ln & 0xC0 == 0xC0:
                off += 2
                break
            off += ln + 1
        if off + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack('!HHIH', data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(rdata))
    return rcode, ips


def dns_check():
    """DNS 自检（2026-12-21 改）：直接向内核 DNS 监听口（127.0.0.1:api_port+1）发 UDP A 查询。
    不用控制器 /dns/query —— 那个接口绕开 fake-ip 池、永远回真实 IP，验证不了假 IP。
    预期：白名单里的 AI 域名回 198.18.x.x（fake-ip 生效），其余回真实 IP。"""
    c = cfg()
    host, port = '127.0.0.1', int(c['api_port']) + 1
    out = []
    for name, tag in DNS_CHECK_DOMAINS:
        try:
            rcode, ips = _dns_udp_a(name, host, port, timeout=4.0)
        except Exception:
            rcode, ips = -1, []
        fake = bool(ips) and all(ip.startswith('198.18.') or ip.startswith('198.19.') for ip in ips)
        out.append({'name': name, 'tag': tag, 'ips': ips[:4], 'fake': fake, 'ok': bool(ips), 'rcode': rcode})
    return {'ok': any(x['ok'] for x in out), 'port': port, 'items': out}


def q(s):
    return urllib.parse.quote(s, safe='')


def _fetch(url, timeout=30, try_proxy=True, prefer_fresh=False):
    """jsDelivr 优先（CDN 实测快且稳），再 gh-proxy 镜像，再直连，最后走本机代理。返回 (数据, 通道, 响应头)。
    prefer_fresh=True：直连 raw 优先（更新清单必须拿最新的，jsDelivr 对 @main 分支有缓存，刚发布会拿到旧版）。"""
    tries = []
    if 'raw.githubusercontent.com' in url:
        m = re.match(r'https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.*)$', url)
        cdn = ('https://cdn.jsdelivr.net/gh/%s/%s@%s/%s' % (m.group(1), m.group(2), m.group(3), m.group(4))) if m else None
        if prefer_fresh:
            tries.append(url)
            if cdn:
                tries.append(cdn)
            tries += [m2 + url for m2 in MIRRORS]
        else:
            if cdn:
                tries.append(cdn)
            tries += [m2 + url for m2 in MIRRORS]
            tries.append(url)
    else:
        tries.append(url)
    errors = []
    hdrs = {'User-Agent': 'clash-verge/v2 aiproxy/1.0'}
    # 非 raw 地址（如 GitHub Releases 附件 github.com/.../releases/download/...）直连常被墙，
    # 直连只给 15 秒，超时就转走本机代理，避免一次更新先干等几分钟
    direct_timeout = timeout if 'raw.githubusercontent.com' in url else min(timeout, 15)
    for i, u in enumerate(tries):
        try:
            req = urllib.request.Request(u, headers=hdrs)
            with opener_direct().open(req, timeout=direct_timeout) as r:
                data = r.read()
                if data:
                    return data, ('direct' if u == url else 'mirror'), dict(r.headers)
        except Exception as e:
            errors.append('%s: %s' % (u[:60], e))
    if try_proxy and is_running():
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with opener_proxy().open(req, timeout=timeout) as r:
                return r.read(), 'proxy', dict(r.headers)
        except Exception as e:
            errors.append('via proxy: %s' % e)
    raise RuntimeError('下载失败：' + ' | '.join(errors[-3:]))


def fetch_bytes(url, timeout=30, try_proxy=True):
    data, via, _ = _fetch(url, timeout, try_proxy)
    return data, via


def parse_userinfo(h):
    """机场订阅响应头 subscription-userinfo: upload=..; download=..; total=..; expire=..（字节 / unix 秒）"""
    raw = ''
    for k, v in (h or {}).items():
        if k.lower() == 'subscription-userinfo':
            raw = v
    out = {}
    for part in raw.split(';'):
        if '=' in part:
            k, v = part.split('=', 1)
            if v.strip().isdigit():
                out[k.strip().lower()] = int(v.strip())
    return out


def human_bytes(n):
    n = float(n or 0)
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024 or unit == 'TB':
            return '%.0f %s' % (n, unit) if unit == 'B' else '%.2f %s' % (n, unit)
        n /= 1024


def region_regex(codes):
    return '|'.join(REGION_PAT[x] for x in (codes or []) if x in REGION_PAT)


# ---------------------------------------------------------------- AI 出口地区硬锁
# 2026-12-23 主人定：AI 组出口固定美国。实现分两层，缺一层都锁不住：
#   1) 内核层：AUTO / FALLBACK 组加 filter，url-test 只在名字命中该地区的节点里选；
#   2) 程序层：pick_best 只在该地区的存活节点里逐个验，且用真实出口国家码复核。
# 只做第 1 层不够——免费节点名写 US、出口可能是 FR/DE，必须按 chatgpt.com trace 的出口 IP 判。

def ai_lock_code():
    """当前 AI 出口地区锁（ISO 两位码，大写）；空串表示不锁。"""
    try:
        v = str(cfg().get('ai_region_lock') or '').strip().upper()
    except Exception:
        return ''
    return v if v and ai_lock_pat(v) else ''


def ai_lock_pat(code):
    for c, label, pat in AI_POOLS:
        if c == code:
            return pat
    return ''


def ai_lock_label(code):
    for c, label, pat in AI_POOLS:
        if c == code:
            return label
    return code


def exit_country(gi):
    """一次出口探测结果里节点真实出口的国别：以归属库为准（现在 IP 来源是回显站取到的
    真实出口 IP，归属库定位可信），缺归属库才退回 Cloudflare loc。
    2026-12-24 时是 loc 优先，因为那时 IP 来自 trace 的任播地址；2026-12-25 换源后口径反过来。"""
    gi = gi if isinstance(gi, dict) else {}
    return str(gi.get('countryCode') or gi.get('cf_loc') or '').upper()


def exit_codes(gi):
    """返回 (归属库国别, Cloudflare loc)，都大写；没有的为空串。仅供展示/比对。"""
    gi = gi if isinstance(gi, dict) else {}
    return (str(gi.get('countryCode') or '').upper(), str(gi.get('cf_loc') or '').upper())


def lock_mismatch(gi, code):
    """出口与锁定地区不符：归属库国别与 Cloudflare loc 任一已知且不等于锁定地区 → 不符。
    两个源现在都对着真实出口（归属库查的是回显站取到的真实出口 IP，loc 是 Cloudflare
    按实际接入判的），任一不符都当不符 —— 主人要的是「AI 网站看到的也在该国」，
    宁可少一个候选，也不能放过「IP 注册 US、实际路由到欧洲」的节点。
    两个源都缺时才不否决（探不到不等于不符，交给端点验证兜）。"""
    if not code:
        return False
    cc, loc = exit_codes(gi)
    return any(e and e != code for e in (cc, loc))


def name_in_region(name, code):
    """节点名是否命中该地区（与地区池 AI-<CODE> 组用同一套正则，保证界面分组与实际筛选一致）。"""
    pat = ai_lock_pat(code)
    if not pat or not name:
        return False
    try:
        return bool(re.search(pat, str(name), re.I))
    except re.error:
        return False


# ---------------------------------------------------------------- 出口 IP 类型（机房 / 住宅）
# 2026-12-25 主人实测：Capy 免费档不只看国别，还看数据中心 IP——出口 loc=US 但
# 209.141.54.235（FranTech 机房，ip-api 标 proxy=true hosting=true）仍报 Region unsupported。
# 所以选节点时在「国别对」之上再叠一层「IP 类型」，住宅出口优先。
RESIDENTIAL_NAME_PAT = re.compile(r'住宅|Residential', re.I)


def node_is_residential(name):
    """自建住宅出口节点：名字带「住宅 / Residential」（run/custom_nodes.json 里人工标注，可信度高于地区码）。"""
    if not name:
        return False
    try:
        return bool(RESIDENTIAL_NAME_PAT.search(str(name)))
    except re.error:
        return False


def exit_cf_edge(gi):
    """出口是否落在 Cloudflare 自家网段（AS13335）。2026-12-25 实测：
    #64 的回显 IP 是 172.67.72.0 / 104.26.0.0，归属库报 Newark / San Francisco —— 那是 CF 边缘
    节点的位置，不是这台节点的机房位置；这类节点是 WARP 落地，城市不可当落地城市用。"""
    gi = gi if isinstance(gi, dict) else {}
    s = ' '.join(str(gi.get(k) or '') for k in ('as', 'asFull', 'asname', 'isp', 'org')).lower()
    return 'as13335' in s or 'cloudflare' in s


def exit_residential(gi):
    """出口 IP 是否住宅：ip-api 的 proxy 与 hosting 都为 false 才算住宅；
    这两字段没取到时（走了别的归属源）返回 None = 未知，既不当住宅优先也不否决。"""
    gi = gi if isinstance(gi, dict) else {}
    # 注意：探测结果经 _geo_norm → _geo_str 统一转成了字符串，这里拿到的是 'true'/'false' 而不是布尔，
    # 直接写 `is True` 会永远判不中（2026-12-25 实测踩过）。统一按字符串小写比对。
    def _flag(v):
        if v is True or v is False:
            return v
        s = str(v).strip().lower() if v is not None else ''
        return True if s == 'true' else (False if s == 'false' else None)
    p, h = _flag(gi.get('proxy')), _flag(gi.get('hosting'))
    if p is True or h is True:
        return False            # 任一项标了代理/机房即视为数据中心出口
    if p is False and h is False:
        return True
    return None                 # 字段缺失（别的归属源）→ 未知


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


# ---------------------------------------------------------------- 订阅

def _b64(s):
    s = s.strip().replace('-', '+').replace('_', '/')
    return base64.b64decode(s + '=' * (-len(s) % 4)).decode('utf-8', 'replace')


def _net_opts(net, host, path, sni):
    o = {}
    if net == 'ws':
        o['ws-opts'] = {'path': path or '/', 'headers': {'Host': host} if host else {}}
    elif net == 'grpc':
        o['grpc-opts'] = {'grpc-service-name': path or ''}
    elif net == 'h2':
        o['h2-opts'] = {'path': path or '/', 'host': [host] if host else []}
    elif net == 'http':
        o['http-opts'] = {'path': [path or '/'], 'headers': {'Host': [host]} if host else {}}
    return o


def parse_uri(line):
    """把单条分享链接转成 Clash 节点 dict；不认识的返回 None。"""
    line = line.strip()
    if '://' not in line:
        return None
    scheme, rest = line.split('://', 1)
    scheme = scheme.lower()
    name = urllib.parse.unquote(rest.split('#', 1)[1]) if '#' in rest else ''
    body = rest.split('#', 1)[0]
    try:
        if scheme == 'ss':
            if '@' not in body:
                dec = _b64(body)
                userinfo, hostport = dec.rsplit('@', 1)
            else:
                userinfo, hostport = body.rsplit('@', 1)
                try:
                    userinfo = _b64(userinfo)
                except Exception:
                    userinfo = urllib.parse.unquote(userinfo)
            qs = urllib.parse.parse_qs(urllib.parse.urlparse('ss://x' + ('?' + body.split('?', 1)[1] if '?' in body else '')).query)
            hostport = hostport.split('?')[0].split('/')[0]
            method, password = userinfo.split(':', 1)
            host, port = hostport.rsplit(':', 1)
            node = {'type': 'ss', 'server': host.strip('[]'), 'port': int(port), 'cipher': method,
                    'password': password, 'udp': True}
            plug = qs.get('plugin', [''])[0]
            if plug:
                parts = plug.split(';')
                kind = parts[0]
                opts = dict(p.split('=', 1) for p in parts[1:] if '=' in p)
                if kind == 'obfs':
                    node['plugin'] = 'obfs'
                    node['plugin-opts'] = {'mode': opts.get('obfs', 'http'), 'host': opts.get('obfs-host', '')}
                elif kind == 'v2ray-plugin':
                    node['plugin'] = 'v2ray-plugin'
                    po = {'mode': 'websocket', 'tls': opts.get('tls', '') in ('1', 'true'), 'host': opts.get('host', ''), 'path': opts.get('path', '/')}
                    if opts.get('mux', '') in ('1', 'true'):
                        po['mux'] = True
                    node['plugin-opts'] = po
                elif kind == 'shadow-tls':
                    node['plugin'] = 'shadow-tls'
                    node['plugin-opts'] = {'password': opts.get('password', ''), 'host': opts.get('host', ''), 'version': int(opts.get('version', '2'))}
        elif scheme == 'vmess':
            j = json.loads(_b64(body))
            node = {'type': 'vmess', 'server': j['add'], 'port': int(j['port']), 'uuid': j['id'],
                    'alterId': int(j.get('aid', 0) or 0), 'cipher': j.get('scy', 'auto'), 'udp': True}
            node['tls'] = str(j.get('tls', '')).lower() == 'tls'
            net = j.get('net', 'tcp')
            node['network'] = net
            sni = j.get('sni') or (j.get('host') if node['tls'] else '')
            if sni:
                node['servername'] = sni
            node.update(_net_opts(net, j.get('host', ''), j.get('path', ''), sni))
            if j.get('alpn'):
                node['alpn'] = str(j['alpn']).split(',')
            if j.get('fp'):
                node['client-fingerprint'] = j['fp']
            name = name or j.get('ps', '')
        elif scheme == 'vless':
            u = urllib.parse.urlparse(line)
            qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            sec = qs.get('security', 'none')
            node = {'type': 'vless', 'server': u.hostname, 'port': u.port or 443, 'uuid': u.username,
                    'udp': True, 'tls': sec in ('tls', 'reality')}
            if qs.get('flow'):
                node['flow'] = qs['flow']
            net = qs.get('type', 'tcp')
            node['network'] = net
            sni = qs.get('sni') or qs.get('host', '')
            if sni:
                node['servername'] = sni
            if sec == 'reality':
                node['reality-opts'] = {'public-key': qs.get('pbk', ''), 'short-id': qs.get('sid', '')}
            if qs.get('fp'):
                node['client-fingerprint'] = qs['fp']
            if qs.get('alpn'):
                node['alpn'] = qs['alpn'].split(',')
            node.update(_net_opts(net, qs.get('host', ''), qs.get('path', ''), sni))
            if not name:
                name = urllib.parse.unquote(u.fragment)
        elif scheme == 'trojan':
            u = urllib.parse.urlparse(line)
            qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            node = {'type': 'trojan', 'server': u.hostname, 'port': u.port or 443, 'password': urllib.parse.unquote(u.username or ''), 'udp': True}
            if qs.get('sni'):
                node['sni'] = qs['sni']
            if qs.get('allowInsecure') in ('1', 'true'):
                node['skip-cert-verify'] = True
            net = qs.get('type', 'tcp')
            node['network'] = net
            node.update(_net_opts(net, qs.get('host', ''), qs.get('path', ''), qs.get('sni', '')))
            if not name:
                name = urllib.parse.unquote(u.fragment)
        elif scheme == 'hysteria2' or scheme == 'hy2':
            u = urllib.parse.urlparse(line)
            qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            node = {'type': 'hysteria2', 'server': u.hostname, 'port': u.port or 443,
                    'password': urllib.parse.unquote(u.username or ''), 'udp': True}
            if qs.get('sni'):
                node['sni'] = qs['sni']
            if qs.get('insecure') in ('1', 'true'):
                node['skip-cert-verify'] = True
            if qs.get('obfs'):
                node['obfs'] = qs['obfs']
                node['obfs-password'] = qs.get('obfs-password', '')
            name = name or urllib.parse.unquote(u.fragment)
        elif scheme == 'tuic':
            u = urllib.parse.urlparse(line)
            qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            uuid_, pwd = (urllib.parse.unquote(u.username or '').split(':', 1) + [''])[:2]
            node = {'type': 'tuic', 'server': u.hostname, 'port': u.port or 443, 'uuid': uuid_, 'password': pwd, 'udp': True}
            if qs.get('sni'):
                node['sni'] = qs['sni']
            if qs.get('congestion_control'):
                node['congestion-controller'] = qs['congestion_control']
            if qs.get('alpn'):
                node['alpn'] = qs['alpn'].split(',')
            name = name or urllib.parse.unquote(u.fragment)
        else:
            return None
        node['name'] = (name or '%s %s:%s' % (scheme, node.get('server'), node.get('port'))).strip()
        return node
    except Exception:
        return None


def convert_share_links(text):
    nodes = []
    for line in text.splitlines():
        n = parse_uri(line)
        if n:
            nodes.append(n)
    return nodes



def _node_key_of(block):
    """从订阅节点块取 (type, server, port, 凭证, sni, tls) 作去重键；取不全返回 None。
    同一 server:port 上不同密码/认证/SNI/TLS 的节点是不同节点（如 hysteria 同机多配置），
    只按 (type, server, port) 去重会把可用节点误删。"""
    def _fld(name):
        m = re.search(r'["\']?%s["\']?\s*:\s*["\']?([^"\',\s}]+)' % re.escape(name), block)
        return m.group(1) if m else ''
    t = _fld('type').lower()
    srv = _fld('server')
    prt = _fld('port')
    if not srv or not prt:
        return None
    cred = _fld('password') or _fld('uuid') or _fld('auth-str') or _fld('auth_str')
    sni = _fld('sni') or _fld('servername')
    tls = '1' if re.search(r'["\']?tls["\']?\s*:\s*true', block, re.I) else '0'
    return (t, srv, prt, cred, sni, tls)


def _conf_field(block, name):
    m = re.search(r'(?<![\w-])["\']?%s["\']?\s*:\s*["\']?([^"\',\s}]+)' % re.escape(name), block)
    return m.group(1) if m else ''


def _conf_name(block):
    m = re.search(r'(?<![\w-])["\']?name["\']?\s*:\s*(["\'])(.*?)\1', block)
    if m:
        return m.group(2)
    m = re.search(r'(?<![\w-])["\']?name["\']?\s*:\s*([^\r\n,}]+)', block)
    return m.group(1).strip() if m else ''


def _exclude_type_allow_pat(c):
    """exclude_types 的地区放行正则（config.exclude_types_allow_regions）；空串 = 不放行。"""
    codes = c.get('exclude_types_allow_regions')
    if not isinstance(codes, list):
        codes = DEFAULTS.get('exclude_types_allow_regions') or []
    pats = []
    for code in codes:
        p = ai_lock_pat(str(code).upper())
        if p:
            pats.append('(?:%s)' % p)
    return '|'.join(pats)


def _node_type_excluded(ntype, name, c, allow_pat=None):
    """节点类型是否应被排除：在 exclude_types 里，且名字不命中放行地区。"""
    ex = {str(x).lower() for x in (c.get('exclude_types') or [])}
    if not ntype or str(ntype).lower() not in ex:
        return False
    if allow_pat is None:
        allow_pat = _exclude_type_allow_pat(c)
    if allow_pat and name and re.search(allow_pat, str(name), re.I):
        return False
    return True


def _filter_conf_text(text, c):
    """按 exclude_types + exclude_types_allow_regions 过滤 Clash YAML 的 proxies 条目。
    返回 (新文本, 删除数, 保留数)；无删除或结构不识别返回 (None, 0, 保留数/0)。"""
    ex = {str(x).lower() for x in (c.get('exclude_types') or [])}
    if not ex:
        return None, 0, 0
    allow_pat = _exclude_type_allow_pat(c)
    lines = text.splitlines(True)
    pi = None
    for i, ln in enumerate(lines):
        if re.match(r"^['\"]?proxies['\"]?\s*:\s*$", ln.rstrip('\r\n')):
            pi = i
            break
    if pi is None:
        return None, 0, 0
    head = lines[:pi + 1]
    j = pi + 1
    while j < len(lines):
        ln = lines[j]
        if ln.strip() and not _ITEM.match(ln) and _TOP_KEY.match(ln):
            break
        j += 1
    body, tail = lines[pi + 1:j], lines[j:]
    starts = [k for k, ln in enumerate(body) if _ITEM.match(ln)]
    if not starts:
        return None, 0, 0
    segs = []
    if starts[0] > 0:
        segs.append((False, body[:starts[0]]))
    for idx, st in enumerate(starts):
        en = starts[idx + 1] if idx + 1 < len(starts) else len(body)
        segs.append((True, body[st:en]))
    out, dropped, kept = [], 0, 0
    for is_item, blk in segs:
        if not is_item:
            out.extend(blk)
            continue
        txt = ''.join(blk)
        if _node_type_excluded(_conf_field(txt, 'type'), _conf_name(txt), c, allow_pat):
            dropped += 1
            continue
        kept += 1
        out.extend(blk)
    if dropped == 0:
        return None, 0, kept
    return ''.join(head + out + tail), dropped, kept


def _filter_sub_text(text, c):
    """过滤订阅缓存文本（Clash YAML 或 JSON {'proxies': [...]}）。返回 (新文本|None, 删除数, 保留数)。"""
    ex = {str(x).lower() for x in (c.get('exclude_types') or [])}
    if not ex:
        return None, 0, 0
    if text.lstrip().startswith('{'):
        try:
            d = json.loads(text)
        except Exception:
            d = None
        if isinstance(d, dict) and isinstance(d.get('proxies'), list):
            allow_pat = _exclude_type_allow_pat(c)
            kept, dropped = [], 0
            for n in d['proxies']:
                if isinstance(n, dict) and _node_type_excluded(n.get('type'), n.get('name'), c, allow_pat):
                    dropped += 1
                else:
                    kept.append(n)
            if dropped == 0:
                return None, 0, len(kept)
            d['proxies'] = kept
            return json.dumps(d, ensure_ascii=False), dropped, len(kept)
    return _filter_conf_text(text, c)


def _dead_pruned_names():
    """当前被自动清理剔除的节点名集合（TTL 内的）；过期条目已在 state() 的 _prune_bad 里释放。"""
    with _STATE_LOCK:
        dp = state().get('dead_pruned')
        return set(dp.keys()) if isinstance(dp, dict) else set()


def _filter_conf_text_names(text, names):
    """从 Clash YAML 文本的顶层 proxies: 列表里删掉名字在 names 里的条目。
    返回 (新文本|None, 删除数)；不依赖 YAML 库，块切分同 _filter_conf_text。"""
    if not names:
        return None, 0
    lines = text.splitlines(True)
    pi = None
    for i, ln in enumerate(lines):
        if re.match(r"^['\"]?proxies['\"]?\s*:\s*$", ln.rstrip('\r\n')):
            pi = i
            break
    if pi is None:
        return None, 0
    head = lines[:pi + 1]
    j = pi + 1
    while j < len(lines):
        ln = lines[j]
        if ln.strip() and not _ITEM.match(ln) and _TOP_KEY.match(ln):
            break
        j += 1
    body, tail = lines[pi + 1:j], lines[j:]
    starts = [k for k, ln in enumerate(body) if _ITEM.match(ln)]
    if not starts:
        return None, 0
    segs = []
    if starts[0] > 0:
        segs.append((False, body[:starts[0]]))
    for idx, st in enumerate(starts):
        en = starts[idx + 1] if idx + 1 < len(starts) else len(body)
        segs.append((True, body[st:en]))
    out, dropped = [], 0
    for is_item, blk in segs:
        if not is_item:
            out.extend(blk)
            continue
        if _conf_name(''.join(blk)) in names:
            dropped += 1
            continue
        out.extend(blk)
    if dropped == 0:
        return None, 0
    return ''.join(head + out + tail), dropped


def _filter_sub_text_names(text, names):
    """过滤订阅缓存文本（Clash YAML 或 JSON {'proxies': [...]}）里名字在 names 的节点。"""
    if not names:
        return None, 0
    if text.lstrip().startswith('{'):
        try:
            d = json.loads(text)
        except Exception:
            d = None
        if isinstance(d, dict) and isinstance(d.get('proxies'), list):
            kept = [n for n in d['proxies'] if not (isinstance(n, dict) and n.get('name') in names)]
            dropped = len(d['proxies']) - len(kept)
            if dropped == 0:
                return None, 0
            d['proxies'] = kept
            return json.dumps(d, ensure_ascii=False), dropped
    return _filter_conf_text_names(text, names)


def _sanitize_sub_file(path, c):
    """把已缓存订阅里被排除的节点（类型 + 地区规则 + 自动清理的失效节点）清掉，返回删除数。"""
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            text = f.read()
    except Exception:
        return 0
    dropped = 0
    if c.get('auto_prune_dead', True):
        pruned = _dead_pruned_names()
        if pruned:
            ft0, d0 = _filter_sub_text_names(text, pruned)
            if ft0 is not None and d0:
                text, dropped = ft0, dropped + d0
    ft, d1, kept = _filter_sub_text(text, c)
    if ft is not None and d1:
        text, dropped = ft, dropped + d1
    if dropped == 0:
        return 0
    try:
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
    except Exception:
        return 0
    return dropped


_TOP_KEY = re.compile(r"^['\"]?[A-Za-z_][\w-]*['\"]?\s*:")
_ITEM = re.compile(r"^\s*-\s+(?:['\"]?[A-Za-z_][\w-]*['\"]?\s*:|\{)")


def _dedupe_conf_text(text, gseen):
    """纯文本级跨源去重：只处理顶层 proxies: 下的列表条目，按 (type, server, port) 先到先得。
    不依赖 YAML 库（嵌入式运行时没有 PyYAML）。兼容 "- key:" 顶格与 "  - key:" 缩进两种写法。
    返回 (新文本, 跳过数, 保留数)；结构不识别返回 (None, 0, 0)，调用方原样保存。"""
    lines = text.splitlines(True)
    pi = None
    for i, ln in enumerate(lines):
        if re.match(r"^['\"]?proxies['\"]?\s*:\s*$", ln.rstrip('\r\n')):
            pi = i
            break
    if pi is None:
        return None, 0, 0
    head = lines[:pi + 1]
    j = pi + 1
    while j < len(lines):
        ln = lines[j]
        if ln.strip() and not _ITEM.match(ln) and _TOP_KEY.match(ln):
            break
        j += 1
    body, tail = lines[pi + 1:j], lines[j:]
    starts = [k for k, ln in enumerate(body) if _ITEM.match(ln)]
    if not starts:
        return None, 0, 0
    segs = []
    if starts[0] > 0:
        segs.append((False, body[:starts[0]]))
    for idx, st in enumerate(starts):
        en = starts[idx + 1] if idx + 1 < len(starts) else len(body)
        segs.append((True, body[st:en]))
    out, skipped, kept = [], 0, 0
    for is_item, blk in segs:
        if not is_item:
            out.extend(blk)
            continue
        key = _node_key_of(''.join(blk))
        if key is not None and key in gseen:
            skipped += 1
            continue
        if key is not None:
            gseen.add(key)
        kept += 1
        out.extend(blk)
    if skipped == 0:
        return None, 0, kept
    return ''.join(head + out + tail), skipped, kept


def _sub_yaml_check(text):
    """订阅内容（Clash YAML）语法预检：可选依赖 PyYAML，没装或非结构性错误返回 None（不拦）。
    只把 ParserError / ScannerError 这类结构性语法错误判为坏（False），避免误伤 mihomo
    私有关键字导致的其它解析异常。2026-12-24 实测：上游某次提供坏 YAML（节点 map 里
    孤立 `- h2` 列表项），旧逻辑照写覆盖缓存，mihomo 加载该 provider 整批失败（整源节点消失）。"""
    try:
        import yaml
    except Exception:
        return None
    try:
        yaml.safe_load(text)
        return True
    except Exception as e:
        if type(e).__name__ in ('ParserError', 'ScannerError'):
            msg = str(e).splitlines()[0][:160]
            print('    - YAML 语法错误：%s' % msg)
            return False
        return None


def normalize_subscription(data):
    """订阅内容 → 节点 dict 列表（Clash YAML 由内核解析，这里只处理 base64 分享链接格式）。"""
    text = data.decode('utf-8', 'replace') if isinstance(data, bytes) else data
    if re.search(r'(?m)^proxies\s*:', text) or '"proxies"' in text[:200]:
        return None  # 已是 Clash YAML/JSON，原样交给内核
    stripped = re.sub(r'\s+', '', text)
    try:
        decoded = base64.b64decode(stripped + '=' * (-len(stripped) % 4)).decode('utf-8', 'replace')
    except Exception:
        decoded = text
    nodes = convert_share_links(decoded)
    return nodes or None


CUSTOM_PATH = os.path.join(RUN, 'custom_nodes.json')


def load_custom_nodes():
    try:
        with open(CUSTOM_PATH, 'r', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, list) else []
    except Exception:
        return []


def save_custom_nodes(nodes):
    save_json(CUSTOM_PATH, nodes)


def _b64d(s):
    s = s.strip().replace('-', '+').replace('_', '/')
    s += '=' * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode('utf-8', 'replace')
    except Exception:
        return ''


def parse_share_link(link):
    """单条分享链接 -> mihomo proxy dict；解析失败返回 None。支持 ss / vmess / vless / trojan / hy2。"""
    link = (link or '').strip()
    if not link:
        return None
    import urllib.parse as _up
    try:
        if link.startswith('ss://'):
            body = link[5:]
            if '#' in body:
                body, tag = body.split('#', 1)
            else:
                tag = ''
            name = _up.unquote(tag) or '自建-SS'
            if '@' in body:
                userinfo, hostport = body.rsplit('@', 1)
                if userinfo and ':' not in userinfo:
                    dec = _b64d(userinfo)
                    userinfo = dec if ':' in dec else userinfo
                method, pwd = userinfo.split(':', 1) if ':' in userinfo else (userinfo, '')
            else:
                dec = _b64d(body)
                if not dec or '@' not in dec:
                    return None
                dec = dec.split('#', 1)[0]
                userinfo, hostport = dec.rsplit('@', 1)
                method, pwd = userinfo.split(':', 1) if ':' in userinfo else (userinfo, '')
            host, port = hostport.rsplit(':', 1)
            host = host.strip('[]')
            return {'name': name, 'type': 'ss', 'server': host, 'port': int(port), 'cipher': method, 'password': pwd}
        if link.startswith(('vmess://', 'vless://')):
            scheme, rest = link.split('://', 1)
            if scheme == 'vmess' and '@' not in rest.split('#')[0]:
                j = json.loads(_b64d(rest.split('#')[0]))
                p = {'name': j.get('ps') or ('自建-VMess'), 'type': 'vmess',
                     'server': j.get('add', ''), 'port': int(j.get('port', 0)),
                     'uuid': j.get('id', ''), 'alterId': int(j.get('aid', 0) or 0),
                     'cipher': j.get('scy') or j.get('security') or 'auto'}
                if str(j.get('tls', '')) in ('tls', 'True', '1'):
                    p['tls'] = True
                    if j.get('sni') or j.get('host'):
                        p['servername'] = j.get('sni') or j.get('host')
                net = j.get('net', '')
                if net in ('ws', 'h2', 'grpc', 'tcp'):
                    if net == 'ws':
                        p['network'] = 'ws'
                        ws = {'path': j.get('path') or '/'}
                        if j.get('host'):
                            ws['headers'] = {'Host': j['host']}
                        p['ws-opts'] = ws
                    elif net == 'grpc':
                        p['network'] = 'grpc'
                        p['grpc-opts'] = {'grpc-service-name': j.get('path') or ''}
                return p
            frag = ''
            if '#' in rest:
                rest, frag = rest.split('#', 1)
            qs = rest.split('?', 1)
            q = _up.parse_qs(qs[1]) if len(qs) > 1 else {}
            hostport = qs[0]
            ui = None
            if '@' in hostport:
                ui, hostport = hostport.rsplit('@', 1)
            host, port = hostport.rsplit(':', 1)
            host = host.strip('[]')
            p = {'name': _up.unquote(frag) or ('自建-' + scheme.upper()), 'type': scheme,
                 'server': host, 'port': int(port), 'uuid': _up.unquote(ui or '')}
            if scheme == 'vmess':
                p['cipher'] = 'auto'
                p['alterId'] = 0
            security = (q.get('type', ['tcp'])[0] or 'tcp')
            sni = _up.unquote(q.get('sni', [''])[0] or q.get('host', [''])[0] or '')
            if security in ('ws', 'httpupgrade', 'http'):
                net = {'http': 'http'}.get(security, security)
                p['network'] = net
                ws = {'path': _up.unquote(q.get('path', ['/'])[0])}
                if q.get('host'):
                    ws['headers'] = {'Host': _up.unquote(q['host'][0])}
                p['ws-opts'] = ws
            elif security == 'grpc':
                p['network'] = 'grpc'
                p['grpc-opts'] = {'grpc-service-name': _up.unquote(q.get('serviceName', [''])[0])}
            if q.get('security', [''])[0] == 'tls' or q.get('tls', [''])[0] == '1' or scheme == 'vless' and security in ('ws', 'grpc', 'tcp') and q.get('security', [''])[0] == 'tls':
                p['tls'] = True
            if sni:
                p['servername'] = sni
            if q.get('flow'):
                p['flow'] = q['flow'][0]
            if q.get('pbk'):
                p['reality-opts'] = {'public-key': q['pbk'][0],
                                      **({'short-id': q['sid'][0]} if q.get('sid') else {})}
            if q.get('fp'):
                p['client-fingerprint'] = q['fp'][0]
            return p
        if link.startswith('trojan://'):
            rest = link[9:]
            frag = ''
            if '#' in rest:
                rest, frag = rest.split('#', 1)
            ui, hostport = rest.split('@', 1)
            host, port = hostport.split('?')[0].rsplit(':', 1)
            q = _up.parse_qs(_up.urlparse('//' + rest).query)
            p = {'name': _up.unquote(frag) or '自建-Trojan', 'type': 'trojan',
                 'server': host.strip('[]'), 'port': int(port), 'password': _up.unquote(ui)}
            sni = q.get('sni', [''])[0] or q.get('peer', [''])[0]
            if sni:
                p['sni'] = _up.unquote(sni)
            if q.get('type', [''])[0] == 'ws':
                p['network'] = 'ws'
                p['ws-opts'] = {'path': _up.unquote(q.get('path', ['/'])[0])}
            return p
        if link.startswith(('hysteria2://', 'hy2://')):
            rest = link.split('://', 1)[1]
            frag = ''
            if '#' in rest:
                rest, frag = rest.split('#', 1)
            ui, hostport = rest.split('@', 1)
            host, port = hostport.split('?')[0].rsplit(':', 1)
            q = _up.parse_qs(_up.urlparse('//' + rest).query)
            p = {'name': _up.unquote(frag) or '自建-Hysteria2', 'type': 'hysteria2',
                 'server': host.strip('[]'), 'port': int(port), 'password': _up.unquote(ui)}
            if q.get('sni'):
                p['sni'] = _up.unquote(q['sni'][0])
            if q.get('insecure', ['0'])[0] in ('1', 'true'):
                p['skip-cert-verify'] = True
            return p
    except Exception as e:
        print('share link parse fail:', e)
    return None


def cmd_custom_add(link, name=None):
    nodes = load_custom_nodes()
    added = 0
    lines = [x.strip() for x in re.split(r'[\r\n]+', link or '') if x.strip()]
    for raw in lines:
        p = parse_share_link(raw)
        if not p:
            continue
        if name and len(lines) == 1:
            p['name'] = name
        base, k = p['name'], 2
        while any(n['name'] == p['name'] for n in nodes):
            p['name'] = '%s-%d' % (base, k)
            k += 1
        nodes.append(p)
        added += 1
    if added:
        save_custom_nodes(nodes)
    return added


def cmd_custom_rm(index):
    nodes = load_custom_nodes()
    try:
        i = int(index)
    except Exception:
        return False
    if 0 <= i < len(nodes):
        nodes.pop(i)
        save_custom_nodes(nodes)
        return True
    return False


def cmd_custom_clean():
    """一键清死节点：删除当前内核延迟测速未通过（alive=False 或查不到）的自建节点。
    判定口径：内核 url-test 对该节点测延迟无回包（超时/连接失败）即死；内核没在跑时不动，
    查不到的节点（未加载进内核）视为未验证也不动，避免误删。返回删除的名称列表。"""
    nodes = load_custom_nodes()
    if not is_running():
        return []
    try:
        r = api('GET', '/proxies', timeout=20)
        live = {name: px for name, px in (r.get('proxies') or {}).items() if isinstance(px, dict)}
    except Exception:
        return []
    kept, removed = [], []
    for n in nodes:
        px = live.get(n['name'])
        if px is None:
            kept.append(n)          # 内核里查不到：可能没加载，不误删
            continue
        alive = px.get('alive', (px.get('extra') or {}).get('alive', False))
        if alive:
            kept.append(n)
        else:
            removed.append(n['name'])
    if removed:
        save_custom_nodes(kept)
    return removed


def cmd_sub_add(url, name=None):
    c = cfg()
    if not name:
        name = os.path.splitext(os.path.basename(urllib.parse.urlparse(url).path))[0] or 'sub%d' % (len(c['subs']) + 1)
        name = re.sub(r'[^\w\-]+', '_', name)[:40]
    if not re.match(r'^[^\s/\\:*?"<>|]{1,64}$', name):
        print('订阅名非法（含空白或路径/Windows 非法字符）：', name)
        return False
    if url.startswith('file:') or not re.match(r'^https?://', url):
        p = url[5:] if url.startswith('file:') else url
        if not os.path.isabs(p):
            p = os.path.join(ROOT, p)
        if not os.path.exists(p):
            print('本地文件不存在：', p)
            return False
        # 放在程序目录下的文件用相对路径记录，整个目录搬走也不断
        rel = os.path.relpath(p, ROOT)
        url = 'file:' + (rel if not rel.startswith('..') else p)
    for s in c['subs']:
        if s['name'] == name:
            s['url'] = url
            break
    else:
        c['subs'].append({'name': name, 'url': url, 'enabled': True})
    save_json(CONFIG_PATH, c)
    print('已添加订阅 [%s] %s' % (name, url))
    return cmd_sub_update([name])


def _sub_health(s):
    """取订阅源的 health 字典（拷贝），没有则返回空字典。"""
    h = s.get('health')
    return dict(h) if isinstance(h, dict) else {}


def _sub_health_fail(s, reason, elapsed=0.0, auto_disable=True):
    """记录一次订阅源更新失败（拉取失败 / 内容损坏 / 0 节点）；连续 SUB_FAIL_LIMIT 次自动禁用。"""
    h = _sub_health(s)
    h['fail_streak'] = int(h.get('fail_streak', 0)) + 1
    h['last_err'] = reason
    h['last_fail'] = time.strftime('%Y-%m-%d %H:%M:%S')
    h['elapsed'] = round(elapsed, 1)
    s['health'] = h
    if auto_disable and h['fail_streak'] >= SUB_FAIL_LIMIT and s.get('enabled', True):
        s['enabled'] = False
        s['auto_disabled'] = True
        s['disabled_reason'] = '连续 %d 次更新失败：%s' % (h['fail_streak'], reason)
        print('    - 连续 %d 次失败，已自动禁用（控制台可重新启用）' % h['fail_streak'])
    return h


def _sub_health_ok(s, count, skipped, elapsed):
    """记录一次订阅源更新成功：清零失败计数，清掉自动禁用标记。"""
    h = _sub_health(s)
    h['last_ok'] = time.strftime('%Y-%m-%d %H:%M:%S')
    h['last_err'] = ''
    h['fail_streak'] = 0
    h['zero_streak'] = 0
    h['count'] = count
    h['dedupe_skipped'] = skipped
    h['elapsed'] = round(elapsed, 1)
    s['health'] = h
    s.pop('auto_disabled', None)
    s.pop('disabled_reason', None)
    return h


@log_errors
def cmd_sub_update(only=None):
    c = cfg()
    os.makedirs(SUBS, exist_ok=True)
    if not c['subs']:
        print('没有订阅源。')
        return False
    ok_any = False
    # 2026-12-20：跨订阅去重。各源之间重复率实测 58.7%（2233 条里仅 923 条唯一），
    # 重复节点会各自占用测速名额、拉长启动与看门狗遍历，且同一台机器被反复计入存活率。
    # 规则：按 config 里 subs 的顺序先到先得，后面的源只保留前面没有的 (type, server, port)。
    gseen, gdup = set(), 0
    dedupe_on = c.get('dedupe_subs', True)
    auto_disable = c.get('sub_auto_disable', True)
    for s in c['subs']:
        if only and s['name'] not in only:
            continue
        if not re.match(r'^[^\s/\\:*?"<>|]{1,64}$', s['name']):
            print('  ✗ %-20s 订阅名非法，跳过' % s['name'])
            continue
        if not s.get('enabled', True):
            continue
        t0 = time.time()
        hdrs = {}
        try:
            if s['url'].startswith('file:'):
                fp = s['url'][5:]
                if not os.path.isabs(fp):
                    fp = os.path.join(ROOT, fp)
                with open(fp, 'rb') as f:
                    data, via = f.read(), 'local'
            else:
                # 2026-12-18：订阅下载不再 prefer_fresh（订阅内容对几分钟的 CDN 缓存不敏感），
                # 走 jsDelivr → 镜像 的快路径；prefer_fresh 会先直连 raw，国内多半挂 40s×4 次才轮到代理，
                # 一次订阅更新能拖到好几分钟，期间 BUSY 把所有其它操作都拒了。
                data, via, hdrs = _fetch(s['url'], timeout=25, prefer_fresh=False)
        except Exception as e:
            print('  ✗ %-20s %s' % (s['name'], e))
            log_error('cmd_sub_update', e, '订阅 %s 拉取失败' % s['name'])
            _sub_health_fail(s, str(e), time.time() - t0, auto_disable)
            save_json(CONFIG_PATH, c)
            continue
        nodes = normalize_subscription(data)
        out = SUBS + os.sep + s['name'] + '.yaml'
        skipped_n = 0
        if nodes is None:
            txt = data.decode('utf-8', 'replace')
            if _sub_yaml_check(txt) is False:
                print('  ✗ %-20s 源内容 YAML 语法损坏，保留旧缓存不覆盖' % s['name'])
                log_error('cmd_sub_update', msg='订阅 %s 源内容 YAML 语法损坏，保留旧缓存' % s['name'])
                _sub_health_fail(s, '源内容 YAML 语法损坏', time.time() - t0, auto_disable)
                save_json(CONFIG_PATH, c)
                continue
            raw_cnt = len(re.findall(r'(?m)^\s*-?\s*[\'"]?type[\'"]?\s*:\s*[\'"]?\w+', txt))
            kind, cnt = 'clash-yaml', raw_cnt
            nt, skipped, kept = (None, 0, 0)
            if dedupe_on:
                nt, skipped, kept = _dedupe_conf_text(txt, gseen)
            if nt is not None and _sub_yaml_check(nt) is False:
                print('    - 去重后内容 YAML 异常，改用原内容写入')
                nt, skipped, kept = (None, 0, 0)
            base_text = nt if nt is not None else txt
            ft, fdrop, fkeep = _filter_sub_text(base_text, c)
            if ft is not None:
                if nt is not None:
                    nt = ft
                    kept = fkeep
                    cnt = fkeep
                else:
                    data = ft.encode('utf-8')
                    cnt = fkeep
                print('    - 按类型/地区过滤跳过 %d 条，保留 %d 条' % (fdrop, fkeep))
            elif nt is not None:
                cnt = kept
            if cnt == 0:
                print('  ✗ %-20s 返回 0 个节点，保留旧缓存不覆盖' % s['name'])
                log_error('cmd_sub_update', msg='订阅 %s 返回 0 个节点，保留旧缓存' % s['name'])
                _sub_health_fail(s, '返回 0 个节点', time.time() - t0, auto_disable)
                save_json(CONFIG_PATH, c)
                continue
            if nt is not None:
                gdup += skipped
                skipped_n = skipped
                with open(out, 'w', encoding='utf-8', newline='\n') as f:
                    f.write(nt)
                print('    - 跨源重复跳过 %d 条，保留 %d 条' % (skipped, kept))
            else:
                with open(out, 'wb') as f:
                    f.write(data)
        else:
            allow_pat = _exclude_type_allow_pat(c)
            nodes = [n for n in nodes if not _node_type_excluded(n.get('type'), n.get('name'), c, allow_pat)]
            seen, uniq = set(), []
            _dup = 0
            for n in nodes:
                key = (n['type'], n.get('server'), n.get('port'))
                if key in seen or (dedupe_on and key in gseen):
                    _dup += 1
                    continue
                seen.add(key)
                if dedupe_on:
                    gseen.add(key)
                uniq.append(n)
            if dedupe_on:
                gdup += _dup
                skipped_n = _dup
            cnt, kind = len(uniq), 'share-links'
            if cnt == 0:
                print('  ✗ %-20s 返回 0 个节点，保留旧缓存不覆盖' % s['name'])
                log_error('cmd_sub_update', msg='订阅 %s 返回 0 个节点，保留旧缓存' % s['name'])
                _sub_health_fail(s, '返回 0 个节点', time.time() - t0, auto_disable)
                save_json(CONFIG_PATH, c)
                continue
            names = {}
            for n in uniq:
                base = n['name']
                k = names.get(base, 0)
                names[base] = k + 1
                if k:
                    n['name'] = '%s (%d)' % (base, k + 1)
            with open(out, 'w', encoding='utf-8') as f:
                json.dump({'proxies': uniq}, f, ensure_ascii=False)
        elapsed = time.time() - t0
        s['cached'] = time.strftime('%Y-%m-%d %H:%M:%S')
        s['count'] = cnt
        s['via'] = via
        _sub_health_ok(s, cnt, skipped_n, elapsed)
        ui = parse_userinfo(hdrs)
        if ui:
            s['userinfo'] = ui
        save_json(CONFIG_PATH, c)
        ok_any = True
        print('  ✓ %-20s %4d 节点  %-12s %5.1fs  通道=%s' % (s['name'], cnt, kind, elapsed, via))
        if ui:
            used, total = ui.get('upload', 0) + ui.get('download', 0), ui.get('total', 0)
            exp = time.strftime('%Y-%m-%d', time.localtime(ui['expire'])) if ui.get('expire') else '-'
            print('     流量 %s / %s（%.1f%%）  到期 %s' % (
                human_bytes(used), human_bytes(total) if total else '不限', (used / total * 100) if total else 0, exp))
    if dedupe_on and gdup:
        print('  去重合计：跨源重复跳过 %d 条' % gdup)
    return ok_any


def cmd_sub_list():
    c = cfg()
    if not c['subs']:
        print('没有订阅源。')
        return
    for s in c['subs']:
        print('%s %-20s %s  节点=%s  缓存=%s' % ('✓' if s.get('enabled', True) else '✗', s['name'], s['url'], s.get('count', '?'), s.get('cached', '-')))


def cmd_sub_rm(name):
    c = cfg()
    if not re.match(r'^[^\s/\\:*?"<>|]{1,64}$', name):
        print('订阅名非法，不移除：', name)
        return False
    c['subs'] = [s for s in c['subs'] if s['name'] != name]
    save_json(CONFIG_PATH, c)
    try:
        os.remove(os.path.join(SUBS, name + '.yaml'))
    except Exception:
        pass
    print('已移除', name)


# ---------------------------------------------------------------- 规则与配置

DEFAULT_RULES = """# aiproxy 分流域名表
# ------------------------------------------------------------------
# 语法（每行一条，域名按后缀匹配，子域自动覆盖）：
#   域名             → 走 AI 组（默认；AI 组=AUTO 时自动选最快节点）
#   @DIRECT 域名     → 强制直连（国内能直连的服务，绝不出境）
#   @AI 域名        → 走 AI 组
#   @PROXY 域名      → 走外网通用组（Google 搜索 / YouTube / GitHub / Telegram 等）
#
# 重要：不在本文件里的域名一律直连（MATCH,DIRECT），国内网络不受影响。
# ------------------------------------------------------------------

# ---- 国内可达例外：强制直连（放最前） ----
@DIRECT google.cn
@DIRECT googleapis.cn
@DIRECT gstatic.cn
@DIRECT google-analytics-cn.com
@DIRECT googletagmanager-cn.com
@DIRECT www.googleapis.cn
@DIRECT translate.googleapis.cn
# grokai.org —— 2026-12-18 实测：独立资讯站（站方 disclaimer 明说与 xAI / Grok / X 无关），
# 国内直连可达（Hostinger 荷兰机房，12–20s），经当前 AUTO 节点 15s 超时打不开；
# 它不是按出口地区校验的 AI 服务，放直连最实用，开了系统代理也不至于打不开。
# 真要它在代理里走，把它改到本文件 §xAI/Grok 段写成 grokai.org（走 AI 组）即可。
@DIRECT grokai.org

# ---- 国内大模型平台：强制直连，绝不出境（海外国际版不在此列） ----
@DIRECT deepseek.com
@DIRECT deepseek.cn
@DIRECT moonshot.cn
@DIRECT bigmodel.cn
@DIRECT zhipuai.cn
@DIRECT chatglm.cn
@DIRECT minimaxi.com
@DIRECT minimax.chat
@DIRECT minimax.cn
# MiniMax 国际站（agent/account/platform/api.minimax.io）：Akamai 对内地出口一律 307 回 minimaxi.com，
# 签到与登录会全挂；走 AI 组出镜才回 200。2026-12-19 14:13 实测：直连 307 / 出镜 200
@PROXY minimax.io
@DIRECT stepfun.com
@DIRECT baichuan-ai.com
@DIRECT 01.ai
@DIRECT xfyun.cn
@DIRECT iflytek.com
@DIRECT volces.com
@DIRECT doubao.com
@DIRECT dashscope.aliyuncs.com
@DIRECT tongyi.aliyun.com
@DIRECT qianwen.aliyun.com
@DIRECT bailian.aliyun.com
# 腾讯混元 / 元宝 / 元器
@DIRECT hunyuan.tencent.com
@DIRECT yuanbao.tencent.com
@DIRECT yuanqi.tencent.com
# 百度文心一言 / 千帆
@DIRECT ernie.baidu.com
@DIRECT yiyan.baidu.com
@DIRECT wenxin.baidu.com
@DIRECT qianfan.baidu.com
# 快手可灵
@DIRECT klingai.com
@DIRECT klingai.kuaishou.com
# 字节即梦 / 剪映（国内直连）
@DIRECT jianying.com
# Kimi 国际域（moonshot.cn 已直连）
@DIRECT kimi.com

# ================= Gemini / Google（专组规则已拆分） =================
# Google / Gemini 的网页域名见同目录 google-domains.txt（已并入 @AI 组）
# 主表只保留非 Google 的 AI 站点；两个文件按 主表 → google 表 顺序生效

# ================= Google 基础设施（AI 组） =================
googleapis.com
googleusercontent.com
google.dev
g.co
goo.gle
ggpht.com
gvt1.com
gvt2.com
gvt3.com
measurement.com
app-measurement.com
crashlytics.com
firebaseio.com
withgoogle.com
@PROXY tensorflow.org
@PROXY kaggle.com
android.com
chromium.org
chrome.com
v8.dev
googlesource.com
recaptcha.net
colab.research.google.com

# ================= OpenAI =================
openai.com
chatgpt.com
api.openai.com
openai.azure.com
oaistatic.com
oaiusercontent.com
sora.com
openai.com.cdn.cloudflare.net

# ================= Codex 桌面端（OpenAI Codex CLI/桌面） =================
codex.com
codex.openai.com
codex-cloud-backend.chatgpt.com
auth.openai.com
sentinel.openai.com
bzr.openai.com
cdn.platform.openai.com

# ================= Anthropic / Claude =================
anthropic.com
claude.ai
claude.com
clau.de
claudeusercontent.com
anthropic.com.cdn.cloudflare.net
# Cloudflare 人机验证 + 特征开关（不过代理会卡在验证）
client-api.arkoselabs.com
challenges.cloudflare.com
events.statsigapi.net
featuregates.org
identrust.com
intercom.io
intercomcdn.com

# ================= xAI / Grok =================
x.ai
grok.com

# ================= Perplexity（全家桶：www / api / cdn / suggest / count / abby-edge） =================
perplexity.ai
pplx.ai

# ================= 其他主流 AI 服务 =================
# 2026-12-29 实测：mistral.ai HK 超时 / US 200 → 回 AI 组
mistral.ai
@PROXY lechat.io
meta.ai
# 2026-12-29 实测：llama.com HK 301 / US 301 → 外网组
@PROXY llama.com
metaaiusercontent.com
api.meta.ai
dev.meta.ai
# 2026-12-29 实测：api.groq.com HK 403 / US 200 → 回 AI 组（必须排在 @PROXY groq.com 之前，否则被父域截胡）
api.groq.com
@PROXY groq.com
@PROXY openrouter.ai
# 2026-12-29 实测：usemagpie.ai HK 200 / US 200 → 外网组
@PROXY usemagpie.ai
@PROXY together.ai
@PROXY together.xyz
@PROXY fireworks.ai
@PROXY deepinfra.com
@PROXY replicate.com
@PROXY replicate.delivery
@PROXY fal.ai
@PROXY fal.run
@PROXY modal.com
@PROXY huggingface.co
@PROXY hf.co
@PROXY civitai.com
@PROXY midjourney.com
@PROXY elevenlabs.io
@PROXY suno.com
@PROXY suno.ai
@PROXY runwayml.com
@PROXY stability.ai
@PROXY stable-diffusion.art
@PROXY leonardo.ai
@PROXY luma.ai
@PROXY pika.art
@PROXY krea.ai
@PROXY ideogram.ai
@PROXY gamma.app
@PROXY notion.so
@PROXY notion.site
@PROXY character.ai
@PROXY poe.com
quirion.com
@PROXY you.com
@PROXY phind.com
@PROXY devin.ai
@PROXY devin.com
@PROXY app.devin.ai
@PROXY api.devin.ai
# 2026-12-29 实测：replit.com HK 403 / US 200 → 回 AI 组
replit.com
@PROXY replit.dev
@PROXY v0.dev
@PROXY bolt.new
@PROXY lovable.dev
@PROXY manus.im
# 2026-12-29 实测：monica.im HK 超时 / US 200 → 回 AI 组
monica.im
@PROXY cohere.com
@PROXY cohere.ai

# ================= 编程 AI / 开发工具 =================
@PROXY githubcopilot.com
@PROXY api.githubcopilot.com
@PROXY copilot-proxy.githubusercontent.com
@PROXY copilot.microsoft.com
@PROXY copilot.cloud.microsoft
@PROXY sydney.bing.com
@PROXY grazie.ai
@PROXY jetbrains.ai
@PROXY cursor.com
@PROXY cursor.sh
@PROXY api2.cursor.sh
@PROXY codeium.com
@PROXY exafunction.com
@PROXY windsurf.com
@PROXY tabnine.com
@PROXY cody.ai
@PROXY ollama.com
# Simular / box：云端 AI 电脑（box.simular.ai、mcp.box.simular.ai、box-api、relay、api、platform）
# 2026-12-29 实测：simular.ai HK 301 / US 301 → 外网组
@PROXY simular.ai
# Sai API（Simular 计算机智能体 API 门户）
sai.work
# Agents Anywhere：连接 Codex / Claude Code / DeepSeek 的远程 Agent 工作台
# 2026-12-29 实测：agents-anywhere.com HK 301 / US 301 → 外网组
@PROXY agents-anywhere.com

# ================= 出口 IP 归属查询（aiproxy 控制台 IP 信息卡：主源 + HTTPS 回退，都必须走代理组，查到的才是代理出口） =================
@PROXY ip-api.com
@PROXY ipwho.is
@PROXY api.ip.sb
@PROXY free.freeipapi.com
@PROXY ipinfo.io
@PROXY api.ipapi.is

# ---- 其他 AI 平台 ----
# Hollow AI 工作台（projecthollow.com / api.projecthollow.com）与 soulstack.co.uk
# 2026-12-29 实测：直连 1.4~1.8s 很卡；走 AI 组（US）projecthollow 655ms / api 227ms / soulstack 714ms → 走 AI 组
projecthollow.com
# Hollow 的 API 域名（204.16.174.113）：2026-12-29 实测直连 10.5s（TLS 7.9s，很卡），走 AI 组 529ms → 走 AI 组
hollowapi.cv
soulstack.co.uk
# Hollow 注册页「Soulstack Verify」人机验证：前端调 Google Cloud Function
# https://europe-west1-soulstack-prod.cloudfunctions.net（216.239.36.54 谷歌 IP，国内直连超时 → 页面报 Couldn't reach Soulstack Verify）
# 2026-12-29 实测：直连 20s 超时；走 AI 组 762ms / PROXY 387ms → 走 AI 组
europe-west1-soulstack-prod.cloudfunctions.net
agnes-ai.com
# SenseNova（2026-12-27）：国内用国际站的 API——国际站域名出境才能访问，
# 国内域名（api.sensenova.cn / *.sensecore.cn）2026-12-27 实测直连可达，强制直连不绕路。
# 2026-12-29 实测：sensenova.ai HK 200 / US 200 → 改走外网组（HK 最快，仍出境）
@PROXY sensenova.ai
@DIRECT sensenova.cn
@DIRECT sensecore.cn

# Meta Muse 个人智能体（muse.ai）—— 2026-12-29 主人定：Muse 桌面端对出口 IP 变化敏感，不要来回切。
# HK 虽可用（muse.ai/api.muse.ai/applink.muse.ai/hatch.metaaivm.com/auth.meta.com 实测与 US 一致），
# 但免费 HK 节点几分钟就死、外网组一换节点出口 IP 就变、Muse 桌面端掉线；AI 组锁 US（pinned + 备用）更稳。
# @MUSE 固定走 AI 组（US），不再走 HK。
@MUSE muse.ai
# Meta 认证 / 图谱域（auth.meta.com、meta.graph.meta.com）—— 跟 muse.ai 同走 AI 组
@MUSE meta.com
# Meta 认证相关 CDN / 静态资源（2026-12-27 补：Muse 桌面端登录页会拉这些，直连被墙时页面缺资源卡白屏）
@MUSE meta-cdn.net
@MUSE fbcdn.net
@MUSE cdninstagram.com
# Muse VM 长连接网关（hatch.metaaivm.com，WebSocket）—— 同走 AI 组
@MUSE metaaivm.com
# 同名国内特赞 MuseAI（museailab.com / museai.cc / musedam.cc）：国内可达，强制直连不出境
@DIRECT museailab.com
@DIRECT museai.cc
@DIRECT musedam.cc
# 特赞配套后端（musetransfer / muselink / tezign 阿里云北京）：国内直连，避免被海外代理出口风控
@DIRECT musetransfer.com
@DIRECT muselink.cc
@DIRECT tezign.com
# Capy.ai —— 2026-12-25 02:50 实测：直连 200/3.23s，经 7898 出镜 200/1.88s；按主人要求加入 AI 组
capy.ai
# Capy 桌面客户端更新源（electron-updater generic provider，CloudFront）：直连不通、经代理 000/TLS 握手失败，2026-12-25 03:54 实测需走 PROXY 组
@PROXY d1lfowv2t69uz0.cloudfront.net

# Cloudflare Workers 订阅/API 域：2026-12-25 实测本地与内核 DNS 均被污染（阿里/腾讯 DoH 对 *.workers.dev 返回 Facebook 段 31.13.x / 185.60.x），只有经代理远端解析才拿得到真实 Cloudflare IP
@PROXY workers.dev
# 出口 IP 回显（自诊断用）：2026-12-25 加。chatgpt.com/cdn-cgi/trace 的 ip= 已改为返回 Cloudflare 任播地址
# （实测 2a06:98c1:3101:: / 2606:4700:7:: / 104.18.32.0 / 2607:6bc0::），不能再用来查节点真实出口 IP 与 IP 类型。
# 这三个回显站点走 AI 组，程序用它取真实出口 IP；不带 @ 前缀即默认 AI 组。
ipify.org
icanhazip.com
myip.ipip.net

# Sider AI 助手（sider.ai）：2026-12-25 主人反馈直连打不开（DNS 被污染到 63.176.x 超时），走 AI 组
sider.ai

# Discord（2026-12-28 主人定）：走台湾池 AI-TW（url-test 自动选最快 TW 节点；本机实测 TW 存活 1~2 个，最快 86ms）
@AI-TW discord.com
@AI-TW discordapp.com
@AI-TW discordapp.net
@AI-TW discord.gg

# tt2066.top（Master 2026-12-30）：ai.tt2066.top/model-plaza 直连返回 403，走 AI 组（硬锁美国）
tt2066.top

# developers.cloudflare.com（Master 2026-12-30 打不开）：经内核 DIRECT / PROXY 组（HK 节点）均 000 超时，走 AI 组（US 实测 3/3 200）
developers.cloudflare.com
"""  # 由 tools/build.py 从 rules/ai-domains.txt 注入


DEFAULT_GOOGLE_RULES = """# aiproxy Google / Gemini 专用域名表（从 ai-domains.txt 拆出）
# 语法同 ai-domains.txt：@AI 域名 → 走 Google 专组（默认最快，可单独锁地区池）
# 生效顺序：主表 @DIRECT 例外 → 本文件（@AI 先于 googleapis.com 等父域）→ 主表其余 AI 域名 → 内置通用表
# ------------------------------------------------------------------
@AI gemini.google.com
@AI aistudio.google.com
@AI generativelanguage.googleapis.com
@AI generativeai.google
@AI aiplatform.googleapis.com
@AI ai.google.dev
@AI makersuite.google.com
@AI bard.google.com
@AI cloudcode-pa.googleapis.com
@AI alkalimakersuite-pa.googleapis.com
@AI alkalimakersuite-pa.sandbox.google.com
@AI geller-pa.googleapis.com
@AI proactivebackend-pa.googleapis.com
@AI geminiweb-pa.clients6.google.com
@AI geminiweb-pa.clients.google.com
@AI notebooklm.google
@AI notebooklm-pa.googleapis.com
@AI deepmind.com
@AI deepmind.google
@AI google.ai
@AI apis.google.com
@AI accounts.google.com
@AI autopush-prod-dal-1.sandbox.google.com
# ---- 2026-12-18：Gemini 网页登录整站同出口（避免 Google 各域名落到不同节点，出口 IP 中途变化触发 /sorry 异常流量拦截）----
# 覆盖登录页、静态资源、验证码、账号中心、Google 主域及常见地区域
@AI google.com
@AI google.com.hk
@AI google.com.tw
@AI google.co.jp
@AI google.co.uk
@AI google.de
@AI google.com.sg
@AI gstatic.com
@AI googleusercontent.com
@AI googleapis.com
@AI ggpht.com
@AI gvt1.com
@AI gvt2.com
@AI recaptcha.net
@AI clients6.google.com
@AI clients.google.com
@AI accounts.youtube.com
@AI g.co

# ---- Google Antigravity（2026-12-31 官方 networking 文档 https://antigravity.google/docs/business/networking/）----
# 登录/授权、BYOID 的 auth.cloud.google，以及 App/CLI 自动更新域（run.app）；antigravity.google.com 已被 @AI google.com 覆盖
@AI antigravity.google
@AI auth.cloud.google
@AI antigravity-hub-auto-updater-974169037036.us-central1.run.app
@AI antigravity-cli-auto-updater-974169037036.us-central1.run.app
@AI antigravity-ide-auto-updater-974169037036.us-central1.run.app
"""  # 由 tools/build.py 从 rules/google-domains.txt 注入


def write_default_rules():
    """仅在规则文件不存在时写默认表；已存在的用户文件绝不覆盖（覆盖前先留 .bak）。

    返回 True 表示写了文件，False 表示文件已存在、未动。
    """
    os.makedirs(os.path.dirname(RULES_PATH), exist_ok=True)
    wrote = False
    if os.path.exists(RULES_PATH):
        # 用户已有自定义规则：只备份一份 .bak 供回滚，不覆盖
        try:
            shutil.copy2(RULES_PATH, RULES_PATH + '.bak')
        except OSError:
            pass
    else:
        with open(RULES_PATH, 'w', encoding='utf-8', newline='\n') as f:
            f.write(DEFAULT_RULES)
        wrote = True
    if not os.path.exists(RULES_GOOGLE_PATH):
        with open(RULES_GOOGLE_PATH, 'w', encoding='utf-8', newline='\n') as f:
            f.write(DEFAULT_GOOGLE_RULES)
        wrote = True
    return wrote


_DOMAIN_RE = re.compile(r'^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$')


def validate_rules_text(text, with_warnings=False):
    """校验规则文件文本（保存前预检，G5 + P0-3）。

    - error（阻止保存）：语法错误、未知策略组、非法域名、**同一域名指向不同组（冲突）**；
    - warning（允许保存但提示）：重复同组、**父域写在子域前面会掩蔽子域**、通配/整域过宽（如 google.com 之外还写了大量子域）。

    返回 (ok, errors)；with_warnings=True 时返回 (ok, errors, warnings)。
    """
    known = {GROUP, GROUP_AUTO, GROUP_FB, GROUP_G, GROUP_G_AUTO, GROUP_G_FB, GROUP_MUSE, 'DIRECT', 'REJECT'}
    errors = []
    warnings = []
    seen = {}   # domain -> (line, group)
    order = []  # (line, domain, group) 有效规则，按出现顺序
    for i, raw in enumerate((text or '').replace('\r\n', '\n').split('\n'), 1):
        ln = raw.strip()
        if not ln or ln.startswith('#'):
            continue
        if ln.startswith('@'):
            parts = ln[1:].split(' ', 1)
            if len(parts) != 2 or not parts[1].strip():
                errors.append('第 %d 行: @ 规则要写成「@组名 域名」' % i)
                continue
            g, d = parts[0].strip(), parts[1].strip()
            if g not in known and not g.startswith('AI-'):
                errors.append('第 %d 行: 未知策略组 %r' % (i, g))
                continue
            if g == GROUP_MUSE:
                g = GROUP   # build_rules 里 @MUSE 固定回落 AI 组，冲突判断按实际组算
        else:
            d, g = ln, GROUP
        if any(ch.isspace() for ch in d) or '/' in d or ':' in d:
            errors.append('第 %d 行: 域名非法（只写域名，不带协议/路径/空格）: %r' % (i, d))
            continue
        d = d.lower()
        if not _DOMAIN_RE.match(d):
            errors.append('第 %d 行: 域名格式不合法: %r' % (i, d))
            continue
        if d in seen:
            pl, pg = seen[d]
            if pg != g:
                errors.append('第 %d 行: 域名 %s 与第 %d 行冲突（%s vs %s）' % (i, d, pl, pg, g))
            else:
                warnings.append('第 %d 行: 域名 %s 与第 %d 行重复（同组 %s）' % (i, d, pl, g))
            continue
        seen[d] = (i, g)
        order.append((i, d, g))
    # 父域掩蔽子域：父域规则排在子域之前 → 子域永远不会被命中（DOMAIN-SUFFIX 先匹配先生效）。
    # 同组父子域掩蔽结果相同（都进同一个组），不算问题、不告警；只有不同组时才是真问题。
    for li, dom, g in order:
        for pi, pdom, pg in order:
            if pi >= li:
                break
            if dom != pdom and dom.endswith('.' + pdom) and pg != g:
                warnings.append('第 %d 行: 父域 %s（%s，第 %d 行）排在子域 %s（%s，第 %d 行）前面，会掩蔽子域'
                                % (pi, pdom, pg, pi, dom, g, li))
                break
    ok = len(errors) == 0
    if with_warnings:
        return ok, errors, warnings
    return ok, errors


REJECT_DOMAINS = [
    'ad.doubleclick.net', 'static.doubleclick.net', 'metrics.g.doubleclick.net', 'googleads.g.doubleclick.net',
    'pagead2.googlesyndication.com', 'pagead.l.google.com', 'adservice.google.com', 'www.googletagmanager.com',
    'adeventtracker.spotify.com', 'ads.yahoo.com', 'ad.atdmt.com', 'ad.doubleclick.com', 'ads.linkedin.com',
]


def available_pool_group_names():
    """当前订阅里真实有节点的地区池组名（如 AI-US）；build_core_config 与 build_rules 共用，
    保证 @AI-XX 规则不会引用不存在的组（mihomo 会因未知策略组校验失败）。"""
    try:
        names_low = [str(x) for x in sub_node_names()]
    except Exception:
        names_low = []
    out = set()
    for code, label, pat in AI_POOLS:
        try:
            hit = any(re.search(pat, nm, re.I) for nm in names_low)
        except re.error:
            hit = False
        if hit:
            out.add('AI-%s' % code)
    return out


def validate_ai_lock(conf=None):
    """AI 出口地区锁校验（P0，2026-12-31）：返回 (ok, errors)。
    - 内核只监听回环：allow-lan 必须 False、bind-address 必须 127.0.0.1；
    - 配了 ai_region_lock 时：AI 主组候选只能是「锁定地区池组 + AUTO + FALLBACK + 命中锁定地区的自建节点」，
      AUTO/FALLBACK 必须带 filter=锁定地区正则，且 AI 主组自身也带同样 filter。"""
    errors = []
    if conf is None:
        conf = build_core_config()
    if conf.get('allow-lan') is not False:
        errors.append('allow-lan 必须为 false（当前 %r）' % conf.get('allow-lan'))
    if str(conf.get('bind-address') or '') != '127.0.0.1':
        errors.append('bind-address 必须为 127.0.0.1（当前 %r）' % conf.get('bind-address'))
    lock = ai_lock_code()
    if not lock:
        return (not errors), errors
    pat = ai_lock_pat(lock)
    by_name = {g.get('name'): g for g in (conf.get('proxy-groups') or []) if isinstance(g, dict)}
    ai = by_name.get(GROUP) or {}
    allowed = {GROUP_AUTO, GROUP_FB, 'AI-%s' % lock}
    bad = [p for p in (ai.get('proxies') or []) if p not in allowed and not re.search(pat, str(p), re.I)]
    if bad:
        errors.append('AI 主组含非 %s 候选：%s' % (lock, '、'.join(map(str, bad[:8]))))
    if 'DIRECT' in (ai.get('proxies') or []):
        errors.append('AI 主组不应含 DIRECT')
    if str(ai.get('filter') or '') != pat:
        errors.append('AI 主组缺少 %s filter' % lock)
    for gname in (GROUP_AUTO, GROUP_FB):
        g = by_name.get(gname) or {}
        if str(g.get('filter') or '') != pat:
            errors.append('%s 组缺少 %s filter' % (gname, lock))
    return (not errors), errors


def build_rules():
    """规则顺序：私网直连 → REJECT（可选）→ 国内强制直连 → AI 文件规则（AI 组）
    → 内置外网通用表（PROXY 组）→ MATCH,<final>（默认 DIRECT，国内永不误走代理）。"""
    c = cfg()
    rs = c.get('rule_sets', {}) or {}
    rules = []
    # 1) 本机 / 内网 / 回环：永不进代理
    for kind, cidr in CN_DIRECT_CIDRS:
        rules.append('%s,%s,DIRECT,no-resolve' % (kind, cidr))
    # 2) 可选广告拦截
    if rs.get('reject', False):
        for d in REJECT_DOMAINS:
            rules.append('DOMAIN-SUFFIX,%s,REJECT' % d)
    # 3) 国内站点强制直连（.cn + 大厂主域），排在任何代理规则之前
    if rs.get('cn_direct', True):
        for d in CN_DIRECT_DOMAINS:
            rules.append('DOMAIN-SUFFIX,%s,DIRECT' % d)
    # 4) AI 分流域名
    if rs.get('ai', True):
        if not os.path.exists(RULES_PATH):
            write_default_rules()
        known = {GROUP, GROUP_AUTO, GROUP_FB, GROUP_G, GROUP_G_AUTO, GROUP_G_FB, GROUP_MUSE, 'DIRECT', 'REJECT'}
        # 2026-12-31（P1）：@AI-<地区> 引用的地区池组必须真实存在，否则 mihomo 校验会因未知策略组失败
        avail_pools = available_pool_group_names()

        def _read_rules(rp):
            if not os.path.exists(rp):
                return []
            with open(rp, 'r', encoding='utf-8') as f:
                return f.read().splitlines()

        _main = _read_rules(RULES_PATH)

        # 2027-01-01（P0-3）：同一区段内按域名后缀深度降序（子域先于父域），避免父域规则把子域掩蔽掉
        # （DOMAIN-SUFFIX 第一条命中生效）。稳定排序，深度相同的保持文件里的原顺序。
        def _rule_domain(line):
            s = line.strip()
            if s.startswith('@DIRECT '):
                return s[8:].strip()
            if s.startswith('@'):
                parts = s[1:].split(' ', 1)
                return parts[1].strip() if len(parts) == 2 else ''
            return s

        def _order(lines):
            body = [l for l in lines if l.strip() and not l.strip().startswith('#')]
            return sorted(body, key=lambda l: -_rule_domain(l).count('.'))

        # 顺序：主表 @DIRECT 例外（最先）→ Google 专表（@AI 必须先于 googleapis.com 等父域）
        #      → 主表其余 → 内置通用表
        _direct = _order([l for l in _main if l.strip().startswith('@DIRECT ')])
        _rest = _order([l for l in _main if not l.strip().startswith('@DIRECT ')])
        for ln in (_direct + _order(_read_rules(RULES_GOOGLE_PATH)) + _rest):
            ln = ln.strip()
            if not ln or ln.startswith('#'):
                continue
            if ln.startswith('@DIRECT '):
                rules.append('DOMAIN-SUFFIX,%s,DIRECT' % ln[8:].strip())
            elif ln.startswith('@'):
                # 自定义：@GROUP domain（组名必须是已知组或 AI-<地区> 池，否则回落 AI 组）
                parts = ln[1:].split(' ', 1)
                if len(parts) != 2:
                    continue
                g, d = parts[0].strip(), parts[1].strip()
                if g not in known and g not in avail_pools:
                    print('[rules] 未知策略组 %r（域名 %s）→ 回落 %s' % (g, d, GROUP))
                    g = GROUP
                # 2026-12-29 主人定：Muse 桌面端对出口 IP 变化敏感，不要来回切。HK 虽可用（muse.ai/api.muse.ai/
                # applink.muse.ai/hatch.metaaivm.com/auth.meta.com 实测与 US 一致），但免费 HK 节点几分钟就死，
                # 外网组一换节点出口 IP 就变、Muse 桌面端掉线；AI 组锁 US（pinned + 备用，存活 45 个）更稳。
                # 所以 @MUSE 固定回 AI 组（US），不再走 HK。
                if g == GROUP_MUSE:
                    g = GROUP
                rules.append('DOMAIN-SUFFIX,%s,%s' % (d, g))
            else:
                rules.append('DOMAIN-SUFFIX,%s,%s' % (ln, GROUP))
    # 4.5) Telegram 裸 IP（桌面端/手机端）：走外网组 PROXY（no-resolve：只匹配直接连 IP 的连接）
    if rs.get('telegram', True):
        for cidr in TELEGRAM_CIDRS:
            rules.append('IP-CIDR,%s,%s,no-resolve' % (cidr, GROUP_G))
        for cidr in TELEGRAM_CIDRS6:
            rules.append('IP-CIDR6,%s,%s,no-resolve' % (cidr, GROUP_G))
    # 5) 内置外网通用表
    if rs.get('global', True):
        for d in GLOBAL_DOMAINS:
            rules.append('DOMAIN-SUFFIX,%s,%s' % (d, GROUP_G))
    # 6) 有 geoip 数据时追加国内 IP 兜底（纯 IP 访问也能直连）
    if os.path.exists(os.path.join(RUN, 'geoip.metadb')) or os.path.exists(os.path.join(RUN, 'geoip.dat')):
        rules.append('GEOIP,CN,DIRECT')
    rules.append('MATCH,%s' % (c.get('final') or 'DIRECT'))
    return rules


def sub_node_names():
    """扫 run/subs/*.yaml 的 proxies: 段节点名 → 判断哪些地区池真的有节点（避免建空组）。
    只认 proxies 段：早期按行匹配 name: 会把 proxy-groups 里的组名当节点名，
    导致 AI_POOLS 正则命中组名、建出只含组名的空 url-test 组（2026-12-20 修复）。"""
    out = set()
    try:
        for fn in os.listdir(SUBS):
            if not fn.lower().endswith(('.yaml', '.yml')):
                continue
            try:
                with open(os.path.join(SUBS, fn), 'r', encoding='utf-8', errors='ignore') as f:
                    section = None
                    for ln in f:
                        s = ln.strip()
                        if not s or s.startswith('#'):
                            continue
                        if not ln[:1].isspace() and not s.startswith('-'):
                            section = s.split(':', 1)[0].strip().strip('\'"') if ':' in s else None
                            continue
                        if section != 'proxies':
                            continue
                        t = s.lstrip('- ').strip()
                        v = None
                        for key in ('name:', "'name':", '"name":'):
                            if t.startswith(key):
                                v = t[len(key):].strip().strip('\'"')
                                break
                        if v is None:
                            continue
                        if v:
                            out.add(v)
            except Exception as e:
                print('[subs] 解析失败 %s：%s' % (fn, e))
                continue
    except Exception:
        pass
    return sorted(out)


def build_core_config():
    c = cfg()
    os.makedirs(SUBS, exist_ok=True)
    providers, names = {}, []
    for s in c['subs']:
        if not s.get('enabled', True):
            continue
        if not re.match(r'^[^\s/\\:*?"<>|]{1,64}$', s['name']):
            print('[config] 订阅名非法（含空白或路径/Windows 非法字符）：%r，已跳过' % s['name'])
            continue
        p = os.path.join(SUBS, s['name'] + '.yaml')
        if not os.path.exists(p):
            continue
        dropped = _sanitize_sub_file(p, c)
        if dropped:
            print('[config] 订阅 %s 缓存中按类型/地区规则过滤 %d 条' % (s['name'], dropped))
        names.append(s['name'])
        prov = {
            'type': 'file',
            'path': 'subs/%s.yaml' % s['name'],
            'exclude-filter': r'(?i)到期|剩余|流量|过期|expire|traffic|官网|更新|订阅|防失联|急救|客服|群|频道|地址|获取|下次|有效期|剩余',
            'healthcheck': {'enable': True, 'lazy': True, 'url': c['test_url'], 'interval': 300},
        }
        # 有地区放行名单时，类型排除已在写订阅缓存时按节点名过滤（mihomo 的 exclude-type 无法按地区区分），
        # 这里不能再全局 exclude-type，否则 HK/TW 放行的 http/socks5 也会被内核挡掉。
        if not _exclude_type_allow_pat(c):
            prov['exclude-type'] = '|'.join(c['exclude_types'])
        providers[s['name']] = prov
    region = region_regex(c.get('exclude_regions')) if c.get('exclude_regions') else ''
    ai_extra = {'exclude-filter': region} if region else {}
    # AI 出口地区硬锁：给 AUTO / FALLBACK 加 filter，内核 url-test 只在该地区的节点里选。
    # 与地区池组用的是同一个正则（AI_POOLS），界面看到的 AI-<CODE> 分组就是锁定范围。
    lock = ai_lock_code()
    if lock:
        ai_extra['filter'] = ai_lock_pat(lock)
    customs = load_custom_nodes()
    custom_names = [n['name'] for n in customs]
    # 2026-12-31（P0，Muse/ChatGPT 复核）：AI 主组 select 候选收窄到「锁定地区」的路径。
    # 原来候选里带 PROXY-AUTO/PROXY-FALLBACK/PROXY/DIRECT 和所有 AI-<地区> 池，手动选或
    # 控制台切一下就绕过了美国锁；现在只留：锁定地区池组（如 AI-US）+ AUTO + FALLBACK +
    # 自建节点里名字命中锁定地区的。provider 节点仍通过 use+filter（ai_extra）暴露，固定节点照旧可用。
    pool_names = available_pool_group_names()
    pool_groups = []
    for code, label, pat in AI_POOLS:
        gname = 'AI-%s' % code
        if gname not in pool_names:
            continue
        pool_groups.append({
            'name': gname, 'type': 'url-test', 'use': names, 'filter': pat,
            'url': c['test_url'], 'interval': 300, 'tolerance': 80, 'lazy': True,
            # 2026-12-22 修复：地区池组不再套全局 exclude-filter。
            # 原来 exclude_regions=HK 时，AI-HK 组的 filter=HK 与 exclude-filter=HK 互相抵消，
            # 导致该组只剩 COMPATIBLE 的空组、永远选不了节点。exclude_regions 的语义是
            # 「AI 主组/AUTO/FALLBACK 自动优选时排除该地区」，不该连手动指定的地区池一起清空。
        })
    ai_candidates = list(custom_names) + [GROUP_AUTO, GROUP_FB]
    if lock:
        pat = ai_lock_pat(lock)
        bad_custom = [n for n in custom_names if not re.search(pat, n, re.I)]
        if bad_custom:
            print('[config] 自建节点未确认属 %s，已从 AI 组候选移除：%s' % (lock, '、'.join(bad_custom[:5])))
        ai_candidates = [n for n in custom_names if re.search(pat, n, re.I)] + [GROUP_AUTO, GROUP_FB]
        if ('AI-%s' % lock) in pool_names:
            ai_candidates.append('AI-%s' % lock)
    else:
        ai_candidates = list(custom_names) + [GROUP_AUTO, GROUP_FB] + [g['name'] for g in pool_groups]
    groups = [
        {'name': GROUP, 'type': 'select', 'proxies': ai_candidates, 'use': names, **ai_extra},
        {'name': GROUP_AUTO, 'type': 'url-test', 'proxies': custom_names, 'use': names, 'url': c['test_url'], 'interval': 300,
         'tolerance': 80, 'lazy': True, **ai_extra},
        {'name': GROUP_FB, 'type': 'fallback', 'proxies': custom_names, 'use': names, 'url': c['test_url'], 'interval': 300, 'lazy': True, **ai_extra},
        {'name': GROUP_G, 'type': 'select', 'proxies': custom_names + [GROUP_G_AUTO, GROUP_G_FB, GROUP_AUTO, 'DIRECT'], 'use': names},
        # 2026-12-23：外网组「选一个快节点就固定用」——url-test 间隔与容差都可配（config.json 的
        # g_interval / g_tolerance），默认 15 分钟 + 200ms 容差。间隔拉长、容差放大，节点就不会因为
        # 几十毫秒的抖动来回换；只有真不通（delay 超时）才会被换掉。想「一直自动测速选最快」就
        # 把 g_interval 调回 300、g_tolerance 调回 80。
        {'name': GROUP_G_AUTO, 'type': 'url-test', 'proxies': custom_names, 'use': names, 'url': c['test_url'],
         'interval': int(c.get('g_interval', 900)), 'tolerance': int(c.get('g_tolerance', 200)), 'lazy': True},
        {'name': GROUP_G_FB, 'type': 'fallback', 'proxies': custom_names, 'use': names, 'url': c['test_url'], 'interval': 300, 'lazy': True},
    ] + pool_groups
    # 并发验证通道：4 个独立 select 组 + 4 个仅监听 127.0.0.1 的 mixed 端口，
    # 优选时各通道自己选节点，不动 AI/PROXY 主组与固定节点。
    for i in range(VERIFY_LANES):
        groups.append({
            'name': '%s%d' % (VERIFY_GROUP_PREFIX, i + 1), 'type': 'select', 'hidden': True,
            'proxies': custom_names + ['DIRECT'], 'use': names,
        })
    listeners = [{'name': 'verify-%d' % (i + 1), 'type': 'mixed', 'port': p,
                  'listen': '127.0.0.1', 'proxy': '%s%d' % (VERIFY_GROUP_PREFIX, i + 1)}
                 for i, p in enumerate(verify_lane_ports()) if 0 < p < 65536]
    # Muse 专用 HK 组已取消（2026-12-27 晚，主人定）：订阅刷新后 HK 节点名全变、组成员悬空导致 Muse
    # 断连。2026-12-29 复测 HK 可用（muse.ai/api.muse.ai/applink.muse.ai/hatch.metaaivm.com/auth.meta.com
    # 与 US 一致），@MUSE 改走外网通用组（HK 优先、US 兜底），不再单独建 HK 组。
    conf = {
        'mixed-port': c['port'],
        # 2026-12-31（P0，Muse/ChatGPT 复核）：只监听回环。原来的 allow_lan 开关会把内核绑到
        # 0.0.0.0（实测本机 7898 曾监听 0.0.0.0），现在强制关闭、不再读取该开关。
        'allow-lan': False,
        'bind-address': '127.0.0.1',
        'mode': 'rule',
        'log-level': c['log_level'],
        'ipv6': False,
        'external-controller': '127.0.0.1:%d' % c['api_port'],
        'secret': c['secret'],
        'unified-delay': True,
        'tcp-concurrent': True,
        'find-process-mode': 'off',
        # 规则全部为域名后缀，不依赖 geo 库；关闭自动更新，避免启动时反复报
        # “找不到 GeoSite.dat / GeoIP.dat” 的噪音。本地若放入 geo 文件仍可被内核加载。
        'geo-auto-update': False,
        'geo-update-interval': 168,
        'geodata-loader': 'memconservative',
        'keep-alive-idle': 600,
        'keep-alive-interval': 15,
        'etag-support': True,
        'profile': {'store-selected': True, 'store-fake-ip': False},
        # 嗅探：纯 IP 连接从 TLS SNI/HTTP Host 还原域名参与分流（借鉴 Clash Verge Rev 默认配置）；
        # override-destination 关闭——只影响分流匹配，不重写目标，证书校验类应用不受干扰。
        'sniffer': {
            'enable': True,
            'force-dns-mapping': True,
            'parse-pure-ip': True,
            'override-destination': False,
            'sniff': {
                'TLS': {'ports': ['443', '8443']},
                'QUIC': {'ports': ['443', '8443']},
                'HTTP': {'ports': ['80', '8080-8880'], 'override-destination': False},
            },
        },
        'proxy-providers': providers,
        **({'proxies': customs} if customs else {}),
        'proxy-groups': groups,
        **({'listeners': listeners} if listeners else {}),
        'rules': build_rules(),
    }
    # TUN 模式：网络层虚拟网卡接管，所有应用（浏览器 / Electron / Python / Node）免配置自动走代理。
    # 比 WinINET 系统代理更可靠，不依赖每个应用读系统代理设置。需管理员权限启动 mihomo。
    if c.get('tun_enabled'):
        stack = c.get('tun_stack') or 'system'
        conf['tun'] = {
            'enable': True,
            'stack': stack,
            'dns-hijack': ['any:53', 'tcp://any:53'],
            'strict-route': False,
        }
    # DNS 配置（schema 对齐 mihomo config.go RawDNS，2026-12-15 源码研读）：
    # 旧写法 dns.fake-ip={enable:..} 是无效 schema（RawDNS 无此字段），等于 DNS 模块没开。
    # 现按源码：enhanced-mode=fake-ip + fake-ip-range + fake-ip-filter（排除 Windows 联网检测）。
    # nameserver 分流：国内域走阿里 DoH（直连快、不污染），代理域走 8.8.8.8 经内核出站；
    # proxy-server-nameserver 专解析节点服务器域名（直连，避免鸡生蛋）。
    # fake-ip 只罩住「登录 / 注册会被地区卡」的 AI 域名（whitelist 模式）：
    #   这些站点的登录页、验证码、注册流程会核对客户端解析结果与出口地区，走假 IP 交给代理解析更稳；
    #   其它站点（含内网、国内站、Windows 联网检测）一律真实解析，避免拿到 198.18.x.x 导致打不开。
    #   2026-12-18 改：原来 fake-ip 全局生效（只排除了 msft 几条），副作用大于收益。
    FAKE_IP_AI = FAKE_IP_DOMAINS
    dns = {
        'enable': True,
        'listen': '127.0.0.1:%d' % (c['api_port'] + 1),
        'ipv6': False,
        'enhanced-mode': 'fake-ip',
        'fake-ip-range': '198.18.0.1/16',
        'fake-ip-filter-mode': 'whitelist',   # 白名单：只有 fake-ip-filter 里的域名用假 IP
        'fake-ip-filter': FAKE_IP_AI,
        'default-nameserver': ['223.5.5.5', '119.29.29.29'],
        # 2026-12-21 DNS 优化（mihomo wiki「DNS 配置」）：
        #   nameserver            通用解析：国内 DoH 双活，直连快、不污染
        #   direct-nameserver     直连出口域名专用解析（与通用同一组国内 DoH）
        #   proxy-server-nameserver 只解析节点服务器域名（直连，避免鸡生蛋），由单点改双活
        #   respect-rules         DNS 上游连接本身也按规则路由：国内 DoH 命中 MATCH,DIRECT 直连
        'nameserver': list(DNS_CN_DEFAULT),
        'direct-nameserver': list(DNS_CN_DEFAULT),
        'proxy-server-nameserver': list(DNS_CN_DEFAULT),
        'respect-rules': True,
        'use-hosts': True,
        'use-system-hosts': True,
    }
    ns = c.get('dns_nameserver') or []
    if isinstance(ns, list) and ns:
        dns['nameserver'] = [str(x) for x in ns]
    if not c.get('dns_fake_ip'):
        dns['enhanced-mode'] = 'redir-host'
    conf['dns'] = dns
    # 2026-12-31（P0 启动保护）：AI 出口锁 / 只监听回环校验不过就拒绝写配置，避免带病热重载。
    _ok_lock, _errs_lock = validate_ai_lock(conf)
    if not _ok_lock:
        for e in _errs_lock:
            log_error('build_core_config', msg='安全校验失败：' + e)
        raise RuntimeError('配置安全校验失败：' + '；'.join(_errs_lock))
    os.makedirs(RUN, exist_ok=True)
    # 原子写入：先写临时文件再 os.replace，校验/写入中途失败不会留下半截配置（P1）
    tmp_cfg = CORE_CFG + '.tmp'
    with open(tmp_cfg, 'w', encoding='utf-8') as f:
        json.dump(conf, f, ensure_ascii=False, indent=1)
    os.replace(tmp_cfg, CORE_CFG)
    return conf


def validate_config():
    if not os.path.exists(CORE):
        print('内核不存在，先运行 setup')
        return False
    out = subprocess.run([CORE, '-t', '-d', RUN, '-f', CORE_CFG], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60,
                         cwd=RUN, creationflags=0x08000000,
                         env={k: v for k, v in os.environ.items() if 'proxy' not in k.lower()})
    txt = (out.stdout or '') + (out.stderr or '')
    if out.returncode != 0 or 'test failed' in txt.lower():
        print(txt.strip()[-1500:])
        print('配置校验失败')
        return False
    return True


# ---------------------------------------------------------------- 节点信息 / 优选

GROUP_TYPES = {'Direct', 'Reject', 'RejectDrop', 'Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay', 'Pass', 'Compatible'}


_ALL_NODES = {'t': 0.0, 'v': None}
ALL_NODES_TTL = 5.0     # 秒；/providers/proxies 实测 47–50ms。2026-12-25 由 2s 放宽到 5s：
                        # 页面 2.5s 轮询 + 代理页 6s 轮询，2s TTL 几乎每轮都要穿透一次内核；
                        # 切节点 / 测速完成后都会显式 all_nodes_invalidate()，不会读到旧值。


def all_nodes():
    """节点清单 + 每个节点最近一次延迟。2 秒内复用上次结果（延迟测完会 invalidate）。"""
    now = time.time()
    if _ALL_NODES['v'] is not None and now - _ALL_NODES['t'] < ALL_NODES_TTL:
        return list(_ALL_NODES['v'])
    r = api('GET', '/providers/proxies', timeout=20)
    nodes = []
    for pname, prov in (r.get('providers') or {}).items():
        if pname == 'default' or pname == GROUP or (prov.get('vehicleType') or '').lower() == 'compatible':
            continue
        for p in prov.get('proxies') or []:
            if p.get('type') in GROUP_TYPES:
                continue
            hist = p.get('history') or (p.get('extra') or {}).get('history') or []
            last = hist[-1] if hist else {}
            delay = last.get('delay', 0) if isinstance(last, dict) else 0
            alive = p.get('alive', (p.get('extra') or {}).get('alive', False))
            nodes.append({'name': p['name'], 'type': p['type'], 'alive': bool(alive), 'delay': delay, 'provider': pname})
    _ALL_NODES['t'], _ALL_NODES['v'] = now, nodes
    return list(nodes)


def all_nodes_invalidate():
    _ALL_NODES['t'] = 0.0


def delay_one(name, url=None, timeout=5000):
    r = api('GET', '/proxies/%s/delay?url=%s&timeout=%d' % (q(name), q(url or cfg()['test_url']), timeout), timeout=timeout / 1000 + 5)
    if 'delay' in r:
        return r['delay']
    return 0


def dead_prune_decide(names, alive, retest_ok, streak, pr, now,
                      rounds=DEAD_PRUNE_ROUNDS, min_rate=DEAD_PRUNE_MIN_ALIVE_RATE):
    """纯函数：根据一轮全量测速结果 + 候选节点显式复测结果，计算新的 dead_streak / dead_pruned。

    names: 本轮节点名列表；alive: 本轮 group delay 返回存活的名字集合；
    retest_ok: {name: bool} 显式 delay_one 复测结果（只对候选节点有值，True=复测通过）；
    streak / pr: 旧 state 字典（不原地修改）。
    返回 (new_streak, new_pr, newly, skipped)。skipped 非空表示本轮跳过（存活率异常低）。
    规则：存活率 < min_rate 或 alive 为空 → 整轮跳过；复测通过（或本轮存活且非候选）→ 清 streak；
    只有显式复测失败才累加 streak，连续 rounds 轮失败记入 dead_pruned。
    """
    names = [nm for nm in names if nm]
    alive_set = set(alive or ())
    retest = retest_ok or {}
    if not names or not alive_set or len(alive_set) / float(len(names)) < min_rate:
        return dict(streak or {}), dict(pr or {}), [], '存活率异常低'
    new_streak = {}
    new_pr = dict(pr or {})
    newly = []
    for nm in names:
        if nm in retest:
            ok = bool(retest[nm])
        else:
            ok = nm in alive_set
        if ok:
            continue
        cnt = int((streak or {}).get(nm) or 0) + 1
        new_streak[nm] = cnt
        if cnt >= rounds and nm not in new_pr:
            new_pr[nm] = now
            newly.append(nm)
    return new_streak, new_pr, newly, ''


def test_all_delays(workers=8, timeout=None, group=None):
    """优先走 /group/AUTO/delay：mihomo 自己并发测全部节点，一次返回 {name: delay}。
    实测本版本 provider 节点不在 /proxies/{name} 里（404），逐节点接口只作兜底。
    group：按哪个组测（AUTO 组已排除香港等地区；PROXY-AUTO 组含全部节点）。
    timeout：毫秒；None 时取 settings.test_timeout（默认 5000）。"""
    nodes = all_nodes()
    if not nodes:
        return []
    if not timeout:
        try:
            timeout = int(cfg().get('test_timeout') or 5000)
        except Exception:
            timeout = 5000
    timeout = max(1000, min(int(timeout), 20000))
    got = {}
    group_ok = False
    try:
        r = api('GET', '/group/%s/delay?url=%s&timeout=%d' % (q(group or GROUP_AUTO), q(cfg()['test_url']), timeout), timeout=150)
        got = {k: v for k, v in (r or {}).items() if isinstance(v, int) and v > 0}
        group_ok = True
    except Exception:
        got = {}
    # 补测只在「比上一轮明显变差」时触发，而不是无条件按比例触发：
    # 一次扫描对上千节点偏紧（实测 948 节点约 6 成测出），慢节点会被记成超时；
    # 但常态化补测会把一次手动测速从十几秒拖到几分钟，故以上一轮成功率为基准，
    # 掉 15 个百分点以上才用 9 秒再扫一轮并合并（取较快值）。
    rate = len(got) / float(len(nodes))
    try:
        with _STATE_LOCK:
            pc = state()
            prev_ok, prev_tot = int(pc.get('delay_ok') or 0), int(pc.get('delay_tot') or 0)
    except Exception:
        prev_ok, prev_tot = 0, 0
    prev_rate = (prev_ok / float(prev_tot)) if prev_tot else 0.0
    if group_ok and prev_rate >= 0.55 and rate < prev_rate - 0.15 and timeout < 9000:
        try:
            r2 = api('GET', '/group/%s/delay?url=%s&timeout=%d' % (q(group or GROUP_AUTO), q(cfg()['test_url']), 9000), timeout=300)
            for k, v in (r2 or {}).items():
                if isinstance(v, int) and v > 0 and (k not in got or v < got[k]):
                    got[k] = v
        except Exception:
            pass
    if group_ok:
        # group 接口返回后，provider 里的 history/alive 已被内核更新；重新读一遍拿准确状态。
        # 2026-12-25：TTL 放宽到 5 秒后这里必须显式失效，否则测速够快时会读到缓存里的旧 history。
        all_nodes_invalidate()
        try:
            fresh = {n['name']: n for n in all_nodes()}
        except Exception:
            fresh = {}
        for n in nodes:
            fn = fresh.get(n['name'], {})
            n['delay'] = got.get(n['name'], fn.get('delay', 0) if fn.get('alive') else 0)
            n['alive'] = n['name'] in got
    else:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(delay_one, n['name'], None, timeout): n for n in nodes}
            for f in as_completed(futs):
                n = futs[f]
                try:
                    n['delay'] = f.result()
                except Exception:
                    n['delay'] = 0
                n['alive'] = n['delay'] > 0
    nodes.sort(key=lambda x: (not x['alive'], x['delay'] or 99999))
    # 记下本轮成功率，作为下一轮「是否明显变差」的基准（只进 state，不进配置）
    try:
        with _STATE_LOCK:
            pc = state()
            pc['delay_ok'] = len(got) if group_ok else sum(1 for n in nodes if n['alive'])
            pc['delay_tot'] = len(nodes)
            save_state()
    except Exception as e:
        log_error('test_all_delays', e, '记录测速成功率失败')
    # 每日统计（2026-12-25 加）：按来源 / 地区记存活数，供控制台与阈值告警使用
    try:
        by_src, by_reg = {}, {}
        alive_n = [n for n in nodes if n['alive']]
        for n in alive_n:
            src = n.get('provider') or '?'
            by_src[src] = by_src.get(src, 0) + 1
            for code, _label, _pat in AI_POOLS:
                if name_in_region(n['name'], code):
                    by_reg[code] = by_reg.get(code, 0) + 1
                    break
        stats_record(alive_by_source=by_src, alive_by_region=by_reg,
                     alive_total=len(alive_n), nodes_total=len(nodes))
    except Exception:
        pass
    # 自动清理失效节点（1.1.19）：只有全量测速（PROXY-AUTO 组含全部节点）才计连续失败，避免只测了
    # AI 池（AUTO 组排除 HK 等）时把别的地区节点误判成死节点。连续 DEAD_PRUNE_ROUNDS 轮不通 →
    # 记入 dead_pruned，下次生成配置时从订阅缓存里剔除，TTL 到了自动放回重测。
    # 2027-01-01 修复误杀：group delay 一次没测到不代表节点死（150s 超时/并发限制下大量节点没测到就
    # 返回），候选节点必须逐个 delay_one 显式复测，复测失败才计 streak；本轮存活率异常低整轮跳过。
    if group_ok and group == GROUP_G_AUTO and cfg().get('auto_prune_dead', True):
        try:
            names = [n.get('name') or '' for n in nodes]
            alive = set(got.keys())
            with _STATE_LOCK:
                st = state()
                streak = st.get('dead_streak') if isinstance(st.get('dead_streak'), dict) else {}
                pr = st.get('dead_pruned') if isinstance(st.get('dead_pruned'), dict) else {}
            rate = len(alive) / float(len(names)) if names else 0.0
            if not alive or rate < DEAD_PRUNE_MIN_ALIVE_RATE:
                msg = '[自动清理] 本轮 group delay 存活率异常低（%d/%d），疑似测速失真，跳过计轮/剔除' % (len(alive), len(names))
                print(msg)
                log_error('test_all_delays', None, msg)
            else:
                # 候选：本轮不在 got 里的，或已有 streak 的（哪怕本轮在 got 里也要复测确认）
                cands = [nm for nm in names if nm and (nm not in alive or nm in streak)]
                retest_ok = {}
                if cands:
                    with ThreadPoolExecutor(max_workers=8) as ex:
                        futs = {ex.submit(delay_one, nm, None, DEAD_PRUNE_RETEST_TIMEOUT): nm for nm in cands}
                        for f in as_completed(futs):
                            nm = futs[f]
                            try:
                                retest_ok[nm] = f.result() > 0
                            except Exception:
                                retest_ok[nm] = False
                with _STATE_LOCK:
                    st = state()
                    streak = st.get('dead_streak') if isinstance(st.get('dead_streak'), dict) else {}
                    pr = st.get('dead_pruned') if isinstance(st.get('dead_pruned'), dict) else {}
                    new_streak, new_pr, newly, skipped = dead_prune_decide(
                        names, alive, retest_ok, streak, pr, time.time())
                    if skipped:
                        print('[自动清理] %s，跳过计轮/剔除' % skipped)
                    else:
                        st['dead_streak'] = new_streak
                        st['dead_pruned'] = new_pr
                        if newly:
                            st['dead_prune_pending'] = True
                            print('[自动清理] 连续 %d 轮显式复测不通的 %d 个节点已记入剔除名单（%d 小时后放回重测）'
                                  % (DEAD_PRUNE_ROUNDS, len(newly), DEAD_PRUNE_TTL // 3600))
                        save_state()
        except Exception as e:
            print('[自动清理] 记录失败（忽略）：%s' % e)
            log_error('test_all_delays', e, '自动清理记录失败')
    return nodes


def select_node(name, group=None):
    all_nodes_invalidate()      # 切节点后内核的 now/alive 立刻变，别让 2 秒缓存报旧值
    return api('PUT', '/proxies/%s' % q(group or GROUP), {'name': name}, timeout=10)


def select_ok(r):
    """mihomo 切换成功返回 HTTP 204 空体（api() 得 {}）；失败可能是 {'error':...}（请求异常/超时）
    或 HTTP 200 + {'message': 'Selector update error: proxy not exist'}（节点不在组里）。
    判定成功必须两个键都排除，否则不存在的节点会被误判成功。"""
    if r is False:
        return False
    if isinstance(r, dict):
        return not r.get('error') and not r.get('message')
    return True


def close_all_connections():
    """断开内核全部连接（对标 Verge auto_close_connection：切节点/切模式后旧 keep-alive
    连接仍挂在旧节点上，导致「换了节点但流量还走老的」）。失败静默，不影响切换本身。"""
    try:
        api('DELETE', '/connections', timeout=10)
    except Exception:
        pass
    return True


def current_selection(group=None):
    r = api('GET', '/proxies/%s' % q(group or GROUP), timeout=10)
    return r.get('now', ''), r


# ---------------------------------------------------------------- 优选进度（/api/status 展示）
PICK_PROGRESS = {'stage': '', 'percent': 0, 'group': ''}
_PICK_PROGRESS_LOCK = threading.Lock()


def _pick_progress(stage, percent, group='', lo=0, hi=100):
    try:
        pct = int(round(lo + (hi - lo) * max(0.0, min(100.0, float(percent))) / 100.0))
    except Exception:
        pct = 0
    pct = max(0, min(100, pct))
    with _PICK_PROGRESS_LOCK:
        PICK_PROGRESS['stage'] = stage or ''
        PICK_PROGRESS['percent'] = pct if stage else 0
        PICK_PROGRESS['group'] = group or ''


def pick_progress_snapshot():
    with _PICK_PROGRESS_LOCK:
        return dict(PICK_PROGRESS)


# ---------------------------------------------------------------- 并发验证通道（内核 listeners + VERIFY-i 选择组）
# 不碰 AI/PROXY 主组与固定节点：每个通道有独立的选择组和监听端口，4 路同时 select_node → verify。
VERIFY_LANES = 4
VERIFY_GROUP_PREFIX = 'VERIFY-'
VERIFY_PORT_OFFSET = 1000


def verify_lane_ports():
    try:
        base = int(cfg().get('port') or 7898) + VERIFY_PORT_OFFSET
    except Exception:
        base = 7898 + VERIFY_PORT_OFFSET
    return [base + i for i in range(VERIFY_LANES)]


def verify_lanes():
    """探测内核是否已加载并发验证监听器；可用返回 [(VERIFY-i, 端口), ...]，否则 []（回退串行）。"""
    if not pid_alive(read_pid()):
        return []
    ports = [p for p in verify_lane_ports() if p <= 65535]
    out = []
    for i, port in enumerate(ports):
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.25):
                out.append(('%s%d' % (VERIFY_GROUP_PREFIX, i + 1), port))
        except Exception:
            if i == 0:
                return []       # 第一个通道没起：内核尚未加载验证监听器，直接走串行
    return out


def verify_via_proxy(indices=None, timeout=12, checks=None, group='ai', light=False, port=None):
    """通过本机代理端口访问各检查项；AI 组走 AI 组代理，global 组走外网组。
    checks 可传 [(name, url)] 或 [(name, url, core)]；缺省用 verify_targets(group)（config 自定义优先）。
    light=True 用于优选阶段的候选筛查（2026-12-25 加）：只跑判定必需的项——
    全部检查项一次并发、失败不串行补测、不探外网组出口归属、不跑 claude.ai 指纹重探；
    AI 组仍探真实出口（地区锁判定要用）。完整验证留给最终入选节点。
    port 指定并发验证通道端口（默认主代理端口）。"""
    checks = [(t[0], t[1]) for t in (checks if checks is not None else verify_targets(group))]
    idx = list(indices if indices is not None else range(len(checks)))
    results = {}
    op = opener_proxy(port)

    def one(i):
        label, url = checks[i]
        results[label] = http_code(op, url, timeout)
    with ThreadPoolExecutor(max_workers=max(1, min(len(idx), 12))) as ex:
        list(ex.map(one, idx))
    # 并发打同一节点容易把慢站（多跳重定向的站点）挤成 0；失败的项串行补测一次再下结论
    retry = [i for i in idx if results.get(checks[i][0], (0, 0))[0] == 0]
    if retry and len(idx) > 1 and not light:
        for i in retry:
            label, url = checks[i]
            results[label] = http_code(op, url, max(timeout, 25))
    # 顺手记一次出口地区（只给控制台显示，不参与判定）
    if light:
        results['_geo'], results['_geo_info'] = '', {}
    else:
        results['_geo'], results['_geo_info'] = geo_probe(op, timeout)
    if group == 'ai':
        # AI 组出口另探一次：AI 站点走 AI 组，跟外网组的出口不是同一个
        results['_ai_geo'], results['_ai_geo_info'] = ai_exit_probe(op, timeout)
    # AI 组里带 Claude 目标时，用浏览器指纹头重探一次：地区被拒 / CF 拦截的节点不能用（403 不算「有回包」）。
    # 注意遍历完整 checks 而不是 idx：Claude 默认是 core=false，idx 里没有它，但判定仍要看它。
    if group == 'ai' and not light:
        for label, url in checks:
            if 'claude.ai' in url:
                cst, cnote, ccode, cms = anthropic_probe(op, timeout)
                results['_claude'], results['_claude_note'] = cst, cnote
                if ccode:
                    results[label] = (ccode, cms)
                break
    return results


def verify_chain_via_log(host_hint, timeout=4):
    """从内核日志里找最近一条到 host_hint 的连接走了哪条链。"""
    time.sleep(0.4)
    try:
        with open(LOG_PATH, 'rb') as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 200000))
            tail = f.read().decode('utf-8', 'replace')
    except Exception:
        return ''
    pat = re.compile(r'--> ([\w.\-\[\]:]*%s[\w.\-]*:\d+) match (.+?) using (.+)$' % re.escape(host_hint), re.M)
    m = None
    for m in pat.finditer(tail):
        pass
    return m.group(3).strip().strip('"') if m else ''


def node_ok_for_ai(results, checks=None):
    """core 项里最多差一项有回包（任何状态码都证明网络可达）。"""
    checks = checks if checks is not None else verify_targets('ai')
    codes = [results.get(checks[i][0], (0, 0))[0] for i in core_indices('ai', checks)]
    need = max(1, len(codes) - 1)   # core 项至少差一项有回包（1 项：必须过；3 项：≥2；4 项：≥3）
    # Claude 属非 core 项：Cloudflare 403 挑战是数据中心 IP 共性拦截，与其余 AI 可用性无必然关联，
    # 不否决节点；仅出口地区被拒(region)记为不可用。探测结果仍在控制台展示。
    claude_blocked = results.get('_claude') == 'region'
    return (not claude_blocked) and sum(1 for c in codes if c) >= need


_VERIFY_CACHE = {}   # (组, 节点名) -> (时间戳, ok, res)；10 分钟内同一节点不重复做真实端点验证
VERIFY_CACHE_TTL = 600
_VERIFY_CACHE_LOADED = [False]


def _verify_cache_load():
    """验证缓存落盘恢复（C1 优选提速的落盘部分）：进程重启（start-fast / 看门狗重选）后
    10 分钟内的验证结果仍然有效，候选节点不必重验一遍。坏文件静默忽略。"""
    if _VERIFY_CACHE_LOADED[0]:
        return
    _VERIFY_CACHE_LOADED[0] = True
    try:
        d = load_json(VERIFY_CACHE_PATH, {})
        now = time.time()
        for k, v in d.items():
            try:
                ts, ok, res = v
                if now - ts >= VERIFY_CACHE_TTL:
                    continue
                group, name = k.split('|', 1)
                _VERIFY_CACHE[(group, name)] = (ts, ok, dict(res))
            except Exception:
                continue
    except Exception:
        pass


def _verify_cache_flush():
    """把未过期的验证缓存写盘；res 里的 (code, ms) 元组转成列表，读回来照常按 [0] 取码。"""
    try:
        now = time.time()
        d = {}
        for (group, name), (ts, ok, res) in _VERIFY_CACHE.items():
            if now - ts < VERIFY_CACHE_TTL:
                d['%s|%s' % (group, name)] = [ts, ok, {rk: (list(rv) if isinstance(rv, tuple) else rv) for rk, rv in res.items()}]
        save_json(VERIFY_CACHE_PATH, d)
    except Exception:
        pass


_VERIFY_CACHE_LOCK = threading.Lock()


def _verify_cached(group, name, fn):
    _verify_cache_load()
    key = (group, name)
    with _VERIFY_CACHE_LOCK:
        hit = _VERIFY_CACHE.get(key)
        if hit and time.time() - hit[0] < VERIFY_CACHE_TTL:
            return hit[1], hit[2]
    ok, res = fn()
    with _VERIFY_CACHE_LOCK:
        _VERIFY_CACHE[key] = (time.time(), ok, res)
        _verify_cache_flush()
    return ok, res


@log_errors
def pick_best(top=6, verbose=True, by_speed=True, want=4, scan=30, progress_lo=0, progress_hi=100):
    """延迟排序 → 真实端点验证（≥3/4 有回包）→ 对通过的前几个测吞吐 → 固定最快且可用的 → 全量复验。
    候选按地区偏好 + 历史存活连击排序（住宅出口仍优先），最多验 scan 个节点；
    有并发验证通道时 4 路同时验证（独立选择组/端口，不碰 AI 主组与固定节点）。"""
    st = state()
    _pick_progress('测延迟', 0, 'AI 组', progress_lo, progress_hi)
    checks_ai = verify_targets('ai')
    cidx_ai = core_indices('ai', checks_ai)
    nodes = test_all_delays()
    _streak_update(st, 'alive_streak', [n['name'] for n in nodes if n['alive'] and n['name']])
    with _STATE_LOCK:
        bad_now = set((st.get('bad') or {}).keys())
    alive = [n for n in nodes if n['alive'] and n['name'] and n['name'] not in bad_now]
    # 2026-12-23 AI 出口地区硬锁（config.ai_region_lock，默认 US）：
    # 候选先按节点名筛到该地区；全池存活节点本来就少，这里不再受 top/scan 截断。
    # 免费节点名写 US、出口却是 FR/DE 的情况，靠下面逐节点的真实出口国家码复核兜住。
    lock = ai_lock_code()
    if lock:
        in_region = [n for n in alive if name_in_region(n['name'], lock)]
        if verbose:
            print('AI 出口地区锁：%s（%s），存活候选 %d 个属该地区（其余 %d 个跳过）'
                  % (ai_lock_label(lock), lock, len(in_region), len(alive) - len(in_region)))
        if not in_region:
            # 该地区的存活节点全在黑名单里：只清「该地区」的黑名单项，别把无关地区一起清掉
            with _STATE_LOCK:
                cleared = [k for k in list(st['bad']) if name_in_region(k, lock)]
                if cleared:
                    if verbose:
                        print('%s 的存活节点全在黑名单里（%d 项），清空该地区黑名单重试。' % (ai_lock_label(lock), len(cleared)))
                    for k in cleared:
                        st['bad'].pop(k, None)
                    save_state()
                    alive = [n for n in nodes if n['alive'] and n['name'] and n['name'] not in st['bad']]
                    in_region = [n for n in alive if name_in_region(n['name'], lock)]
        if not in_region:
            if verbose:
                print('订阅里没有存活的 %s 节点；AI 组留在 %s（内核层已按地区过滤，不会漂到别的国家）。'
                      % (ai_lock_label(lock), GROUP_AUTO))
            log_error('pick_best', msg='订阅里没有存活的 %s 节点，跳过 AI 组优选' % ai_lock_label(lock))
            return None
        alive = in_region
    if not alive and any(n['alive'] for n in nodes):
        if verbose:
            print('全部存活节点都在黑名单里，清空黑名单重试。')
        with _STATE_LOCK:
            st['bad'] = {}
            save_state()
            alive = [n for n in nodes if n['alive'] and n['name']]
    ready, gated = _streak_admit(st, 'alive_streak', alive)
    if gated and verbose:
        print('进池门槛：连续 %d 轮存活的 %d 个节点进验证池，其余 %d 个观察中（连续存活不足 %d 轮）。'
              % (STREAK_MIN, len(ready), len(alive) - len(ready), STREAK_MIN))
    if gated:
        alive = ready
    if verbose:
        print('节点延迟测试完成：%d 个总数，%d 个存活' % (len(nodes), len(alive)))
    prefer = global_region_prefer()
    with _STATE_LOCK:
        streak = dict(st.get('alive_streak') or {}) if isinstance(st.get('alive_streak'), dict) else {}
    cand = sorted(alive, key=lambda n: (
        (not node_is_residential(n['name'])) if lock else False,
        _region_rank(n['name'], prefer) if prefer else 0,
        -int(streak.get(n['name']) or 0)))
    if lock:
        # 住宅出口优先验、优先入选：Capy 等服务除国别还看数据中心 IP，机房 US 节点 loc=US 也会被拒。
        # 住宅节点排在前面；同类型内按地区偏好 → 历史存活连击 → 延迟排序；仍受 scan 上限约束。
        res_first = [n for n in cand if node_is_residential(n['name'])]
        if res_first and verbose:
            print('住宅出口节点 %d 个，优先验证（其余 %d 个排后）' % (len(res_first), len(cand) - len(res_first)))
    cand = cand[:max(top, scan)]
    if not cand:
        if verbose:
            print('没有存活节点。')
        log_error('pick_best', msg='没有存活节点，无法优选 AI 组')
        return None
    _pick_progress('验端点', 20, 'AI 组', progress_lo, progress_hi)
    lanes = verify_lanes() or [None]
    if verbose and lanes[0] is not None:
        print('真实端点验证并发：%d 路（%s）' % (len(lanes), '、'.join(l[0] for l in lanes)))
    passed = []
    verified = 0
    limit = max(1, min(len(cand), scan))

    def _verify_one(n, lane):
        lane_group, lane_port = lane if lane else (None, None)
        if lane:
            select_node(n['name'], lane_group)
        else:
            select_node(n['name'])

        def _do_verify():
            if lane:
                r = verify_via_proxy(cidx_ai, timeout=8, checks=checks_ai, light=True, port=lane_port)
            else:
                r = verify_via_proxy(cidx_ai, timeout=8, checks=checks_ai, light=True)
            if node_ok_for_ai(r, checks_ai):
                # light 路径省掉 claude.ai 指纹重探，但 AI 组的 Claude 地区否决不能省：
                # 候选过了 core 后再探一次，地区被拒的节点照旧否决（challenge 不否决，见 node_ok_for_ai）。
                for t in checks_ai:
                    if 'claude.ai' in t[1]:
                        op = opener_proxy(lane_port) if lane else opener_proxy()
                        cst, cnote, ccode, cms = anthropic_probe(op, 8)
                        r['_claude'], r['_claude_note'] = cst, cnote
                        if ccode:
                            r[t[0]] = (ccode, cms)
                        break
            return node_ok_for_ai(r, checks_ai), r
        ok, res = _verify_cached('ai', n['name'], _do_verify)
        if ok and '_claude' not in res and any('claude.ai' in t[1] for t in checks_ai):
            # 兼容旧缓存（light 路径早期版本未探 claude）：重验一次，地区被拒仍否决
            ok, res = _do_verify()
            with _VERIFY_CACHE_LOCK:
                _VERIFY_CACHE[('ai', n['name'])] = (time.time(), ok, res)
                _verify_cache_flush()
        gi = res.get('_ai_geo_info') or {}
        exit_cc, exit_loc = exit_codes(gi)
        exit_res = exit_residential(gi)
        reject = ''
        if lock:
            # 名字筛不掉「名写 US、出口却是 FR/DE」的节点，这里按真实出口复核：
            # 归属库国别（回显站取到的真实出口 IP 的归属）+ Cloudflare loc 任一已知且
            # 不等于锁定地区 → 否决（不写黑名单，是地区不符不是节点坏）。
            if lock_mismatch(gi, lock):
                reject = '与地区锁 %s 不符' % lock
                ok = False
        return ok, res, exit_cc, exit_loc, exit_res, reject

    stop = False
    for start in range(0, limit, len(lanes)):
        if stop or verified >= scan:
            break
        batch = []
        for j, n in enumerate(cand[start:start + len(lanes)]):
            if verified + len(batch) >= scan:
                break
            batch.append((n, lanes[j]))
        if not batch:
            break
        if len(batch) == 1:
            outs = [_verify_one(batch[0][0], batch[0][1])]
        else:
            with ThreadPoolExecutor(max_workers=len(batch)) as ex:
                futs = [ex.submit(_verify_one, n, lane) for n, lane in batch]
                outs = [f.result() for f in futs]
        for (n, _lane), (ok, res, exit_cc, exit_loc, exit_res, reject) in zip(batch, outs):
            verified += 1
            gi = res.get('_ai_geo_info') or {}
            line = '  %s %-36s %4dms  ' % ('✓' if ok else '✗', n['name'][:36], n['delay'])
            line += '  '.join('%s=%s' % (checks_ai[i][0].split(' ')[0], res.get(checks_ai[i][0], (0, 0))[0]) for i in cidx_ai)
            if res.get('_claude') in ('region', 'challenge'):
                line += '  ← Claude %s' % (res.get('_claude_note') or res.get('_claude'))
            if lock:
                parts = []
                if exit_cc:
                    parts.append(geo_region_text(exit_cc))
                if exit_loc and exit_loc != exit_cc:
                    parts.append('CF %s' % exit_loc)
                city = gi.get('city') or ''
                if city:
                    parts.append(city + '（CF 边缘）' if exit_cf_edge(gi) else city)
                # ASN 决定这个出口「是谁家的」：Cloudflare(AS13335) 是 WARP 落地，
                # Oracle/AWS/等是机房直出，住宅 ISP 才算家宽。只看城市分不出这些差别。
                asn = str(gi.get('as') or gi.get('asname') or gi.get('isp') or '').strip()
                if asn:
                    parts.append(asn[:28])
                if exit_res is not None:
                    parts.append('住宅' if exit_res else '机房')
                ip = gi.get('query') or ''
                if ip:
                    parts.append(ip)
                if reject:
                    parts.append(reject)      # 2026-12-25：否决原因并入出口行，原来重复打印两段「出口 …」
                line += '  ← 出口 %s' % (' · '.join(parts) if parts else '未知')
            if verbose:
                print(line)
            if ok:
                n['verify'] = {k: list(v) for k, v in res.items()}
                n['exit_cc'] = exit_cc or exit_loc
                n['res_exit'] = exit_res
                passed.append(n)
                with _STATE_LOCK:
                    st['bad'].pop(n['name'], None)
                if len(passed) >= want:
                    stop = True
                    break
            else:
                # 出口地区不符也进黑名单：这类节点名字写着 US、真实出口却是 SG/DE/ID/NL，
                # 延迟往往最低（实测 411 只有 73ms，排在候选第一位），不封就每轮优选都要先把它验一遍再否决。
                # 2026-12-25 实测 7 个候选里 3 个是这种。BAD_TTL(30 分钟) 到期自动释放，不会永久封杀。
                with _STATE_LOCK:
                    st['bad'][n['name']] = int(time.time())
                    save_state()
        _pick_progress('验端点', 20 + 60.0 * min(verified, limit) / limit, 'AI 组', progress_lo, progress_hi)
    stats_record(ai_core_pass=len(passed), ai_verified=verified)
    if not passed:
        # 退回自动选择
        select_node(GROUP_AUTO)
        with _STATE_LOCK:
            st['pinned'] = ''
            st['backup'] = []
            st['claude_region'] = ''
            save_state()
        log_error('pick_best', msg='验证了 %d 个节点都过不了 AI 端点验证，已切回 %s' % (verified, GROUP_AUTO))
        if verbose:
            print('验证了 %d 个节点都过不了 AI 端点验证（不可达或出口地区被拒），已切回 %s。' % (verified, GROUP_AUTO))
        return None
    chosen = passed[0]
    if by_speed and len(passed) > 1:
        _pick_progress('测吞吐', 82, 'AI 组', progress_lo, progress_hi)
        speed_n = min(3, len(passed))
        lanes_s = verify_lanes()
        if lanes_s:
            speed_batch = [(n, lanes_s[i]) for i, n in enumerate(passed[:min(speed_n, len(lanes_s))])]

            def _speed_one(n, lane):
                select_node(n['name'], lane[0])
                _, n['kbps'], _ = speed_via_proxy(speed_target(), max_bytes=1_500_000, timeout=10, port=lane[1])
                return n
            with ThreadPoolExecutor(max_workers=len(speed_batch)) as ex:
                futs = [ex.submit(_speed_one, n, lane) for n, lane in speed_batch]
                for f in futs:
                    f.result()
            for n in passed[:speed_n]:
                if verbose:
                    print('  吞吐 %-36s %5d KB/s' % (n['name'][:36], n.get('kbps', 0)))
        else:
            for si, n in enumerate(passed[:speed_n]):
                select_node(n['name'])
                _, n['kbps'], _ = speed_via_proxy(speed_target(), max_bytes=1_500_000, timeout=10)
                if verbose:
                    print('  吞吐 %-36s %5d KB/s' % (n['name'][:36], n['kbps']))
                _pick_progress('测吞吐', 82 + 10.0 * (si + 1) / speed_n, 'AI 组', progress_lo, progress_hi)
        _pick_progress('测吞吐', 92, 'AI 组', progress_lo, progress_hi)
        # 住宅出口排在机房出口前面：Capy 一类服务拒数据中心 IP，loc=US 的机房节点再快也用不了。
        # 同一类型内仍按吞吐→延迟排，行为与原来一致（不锁地区时 res_exit 恒为 None，排序完全不变）。
        passed.sort(key=lambda x: (x.get('res_exit') is not True, -x.get('kbps', 0), x['delay']))
        chosen = passed[0]
        select_node(chosen['name'])
    # 最终节点全量复验（6 个端点），结果进 status / 控制台
    _pick_progress('全量复验', 94, 'AI 组', progress_lo, progress_hi)
    full = verify_via_proxy(None, timeout=10)
    with _STATE_LOCK:
        st['last_verify'] = verify_public(full)
        st['claude_region'] = full.get('_claude', '')
        remember_geo(full, st)
        remember_ai_geo(full, st)
        st['pinned'] = chosen['name']
        st['backup'] = [n['name'] for n in passed[1:4]]   # passed 已按住宅优先重排，备用节点同样住宅优先
        save_state()
    _pick_progress('全量复验', 100, 'AI 组', progress_lo, progress_hi)
    if verbose:
        extra = ('  备用：%s' % '、'.join('%s(%dKB/s)' % (b['name'][:18], b['kbps']) for b in passed[1:4] if 'kbps' in b)) if by_speed and len(passed) > 1 else ''
        print('已固定节点：%s（%dms%s）%s  共验证 %d 个' % (chosen['name'], chosen['delay'],
              (', %d KB/s' % chosen['kbps']) if 'kbps' in chosen else '', extra, verified))
        if chosen.get('res_exit') is not None:
            print('出口 IP 类型：%s' % ('住宅（非数据中心）' if chosen['res_exit'] else '机房/数据中心'))
        # 2026-12-25：这里原来打 st['exit_geo']（外网组出口），AI 优选后显示「印度尼西亚 Batam」
        # 会让人误以为 AI 组走了印尼。两组分别打，文案本身已带「AI 组出口 / 外网组出口」前缀。
        for k in ('ai_exit_geo', 'exit_geo'):
            if st.get(k):
                print(st[k])
        if st.get('claude_region') in ('region', 'challenge'):
            print('注意：这个节点的 claude.ai 仍被拒/被 Cloudflare 拦（%s），订阅里没有更好的节点了。' % st['claude_region'])
    return chosen


def node_ok_for_global(results, checks=None):
    """外网通用站：core 项里最多差一项有回包（任何状态码都算可达）。"""
    checks = checks if checks is not None else verify_targets('global')
    codes = [results.get(checks[i][0], (0, 0))[0] for i in core_indices('global', checks)]
    return sum(1 for c in codes if c) >= max(1, len(codes) - 1)


def sens_ok(code):
    """IP 敏感站（Reddit / X / Netflix / Spotify）判定：只有 2xx/3xx 算真实可达；
    403/429/503 等拒绝/封禁/限流响应按未通过计（与 core 项「任何回包即可达」区分）。"""
    try:
        c = int(code or 0)
    except Exception:
        return False
    return 200 <= c < 400


@log_errors
def pick_global(top=8, verbose=True, by_speed=True, want=3, scan=12, progress_lo=0, progress_hi=100):
    """外网组优选：不挑地区（香港节点也能看 YouTube / Google 搜索），四项通用站 ≥3 有回包即可，对通过的前 3 个测吞吐选最快。"""
    st = state()
    _pick_progress('测延迟', 0, '外网组', progress_lo, progress_hi)
    checks_g = verify_targets('global')
    cidx_g = core_indices('global', checks_g)
    nodes = test_all_delays(group=GROUP_G_AUTO)
    _streak_update(st, 'alive_streak_global', [n['name'] for n in nodes if n['alive'] and n['name']])
    with _STATE_LOCK:
        bad_g_now = set((st.get('bad_global') or {}).keys())
    alive = [n for n in nodes if n['alive'] and n['name'] and n['name'] not in bad_g_now]
    if not alive and any(n['alive'] for n in nodes):
        if verbose:
            print('外网组全部存活节点都在黑名单里，清空黑名单重试。')
        with _STATE_LOCK:
            st['bad_global'] = {}
            save_state()
            alive = [n for n in nodes if n['alive'] and n['name']]
    ready, gated = _streak_admit(st, 'alive_streak_global', alive)
    if gated and verbose:
        print('外网组进池门槛：连续 %d 轮存活的 %d 个节点进验证池，其余 %d 个观察中（连续存活不足 %d 轮）。'
              % (STREAK_MIN, len(ready), len(alive) - len(ready), STREAK_MIN))
    if gated:
        alive = ready
    if verbose:
        print('外网组节点延迟测试完成：%d 个总数，%d 个存活' % (len(nodes), len(alive)))
    # 2026-12-25：地区偏好（config.global_region_prefer，默认 HK/TW/JP/SG/US，HK 优先、US 兜底）——
    # 偏好地区的存活节点按偏好顺序排前优先验证，其余地区排后兜底；只改顺序，不否决。
    # 同一地区内按历史存活连击（alive_streak_global）→ 延迟排序，最多验前 scan 个（≤30）。
    prefer = global_region_prefer()
    with _STATE_LOCK:
        streak_g = dict(st.get('alive_streak_global') or {}) if isinstance(st.get('alive_streak_global'), dict) else {}
    if alive:
        alive = sorted(alive, key=lambda n: (
            _region_rank(n['name'], prefer) if prefer else 0,
            -int(streak_g.get(n['name']) or 0)))
        pref_n = sum(1 for n in alive if prefer and _region_rank(n['name'], prefer) < len(prefer))
        if prefer and pref_n and verbose:
            print('外网组地区偏好：%s，优先验证 %d 个（其余 %d 个排后）'
                  % ('/'.join(prefer), pref_n, len(alive) - pref_n))
    cand = alive[:max(top, scan)]
    if not cand:
        if verbose:
            print('没有存活节点。')
        log_error('pick_global', msg='没有存活节点，无法优选外网组')
        return None
    _pick_progress('验端点', 20, '外网组', progress_lo, progress_hi)
    lanes = verify_lanes() or [None]
    if verbose and lanes[0] is not None:
        print('外网组真实端点验证并发：%d 路（%s）' % (len(lanes), '、'.join(l[0] for l in lanes)))
    sens_idx = [i for i in range(len(checks_g)) if i not in cidx_g]
    passed = []
    verified = 0
    limit = max(1, min(len(cand), scan))

    def _verify_one_g(n, lane):
        lane_group, lane_port = lane if lane else (None, None)
        if lane:
            select_node(n['name'], lane_group)
        else:
            select_node(n['name'], GROUP_G)

        def _do_verify_g():
            # 全部目标都跑（core + IP 敏感站），敏感站通过项用于入选排序
            if lane:
                r = verify_via_proxy(list(range(len(checks_g))), timeout=10, checks=checks_g, group='global', light=True, port=lane_port)
            else:
                r = verify_via_proxy(list(range(len(checks_g))), timeout=10, checks=checks_g, group='global', light=True)
            return node_ok_for_global(r, checks_g), r
        ok, res = _verify_cached('global', n['name'], _do_verify_g)
        n['sens'] = sum(1 for i in sens_idx if sens_ok(res.get(checks_g[i][0], (0, 0))[0]))
        return ok, res

    stop = False
    for start in range(0, limit, len(lanes)):
        if stop or verified >= scan:
            break
        batch = []
        for j, n in enumerate(cand[start:start + len(lanes)]):
            if verified + len(batch) >= scan:
                break
            batch.append((n, lanes[j]))
        if not batch:
            break
        if len(batch) == 1:
            outs = [_verify_one_g(batch[0][0], batch[0][1])]
        else:
            with ThreadPoolExecutor(max_workers=len(batch)) as ex:
                futs = [ex.submit(_verify_one_g, n, lane) for n, lane in batch]
                outs = [f.result() for f in futs]
        for (n, _lane), (ok, res) in zip(batch, outs):
            verified += 1
            line = '  %s %-36s %4dms  ' % ('✓' if ok else '✗', n['name'][:36], n['delay'])
            line += '  '.join('%s=%s' % (checks_g[i][0].split(' ')[0], res.get(checks_g[i][0], (0, 0))[0]) for i in cidx_g)
            if sens_idx:
                line += '  敏感站 %d/%d' % (n['sens'], len(sens_idx))
            if verbose:
                print(line)
            if ok:
                n['verify'] = {k: list(v) for k, v in res.items()}
                passed.append(n)
                with _STATE_LOCK:
                    st.setdefault('bad_global', {}).pop(n['name'], None)
                    save_state()
                if len(passed) >= want:
                    stop = True
                    break
            else:
                with _STATE_LOCK:
                    st.setdefault('bad_global', {})[n['name']] = int(time.time())
                    save_state()
        _pick_progress('验端点', 20 + 60.0 * min(verified, limit) / limit, '外网组', progress_lo, progress_hi)
    stats_record(global_sens_pass=sum(1 for n in passed if n.get('sens', 0) >= max(1, len(sens_idx) - 1)),
                 global_sens_total=len(passed), global_verified=verified)
    if not passed:
        select_node(GROUP_G_AUTO, GROUP_G)
        with _STATE_LOCK:
            st['global_pinned'] = ''
            st['global_backup'] = []
            save_state()
        log_error('pick_global', msg='验证了 %d 个节点都打不开外网通用站，%s 组已切回 %s' % (verified, GROUP_G, GROUP_G_AUTO))
        if verbose:
            print('验证了 %d 个节点都打不开外网通用站，%s 组已切回 %s。' % (verified, GROUP_G, GROUP_G_AUTO))
        return None
    chosen = passed[0]
    if by_speed and len(passed) > 1:
        _pick_progress('测吞吐', 82, '外网组', progress_lo, progress_hi)
        speed_n = min(3, len(passed))
        lanes_s = verify_lanes()
        if lanes_s:
            speed_batch = [(n, lanes_s[i]) for i, n in enumerate(passed[:min(speed_n, len(lanes_s))])]

            def _speed_one_g(n, lane):
                select_node(n['name'], lane[0])
                _, n['kbps'], _ = speed_via_proxy(speed_target(), max_bytes=1_500_000, timeout=10, port=lane[1])
                return n
            with ThreadPoolExecutor(max_workers=len(speed_batch)) as ex:
                futs = [ex.submit(_speed_one_g, n, lane) for n, lane in speed_batch]
                for f in futs:
                    f.result()
            for n in passed[:speed_n]:
                if verbose:
                    print('  吞吐 %-36s %5d KB/s' % (n['name'][:36], n.get('kbps', 0)))
        else:
            for si, n in enumerate(passed[:speed_n]):
                select_node(n['name'], GROUP_G)
                _, n['kbps'], _ = speed_via_proxy(speed_target(), max_bytes=1_500_000, timeout=10)
                if verbose:
                    print('  吞吐 %-36s %5d KB/s' % (n['name'][:36], n['kbps']))
                _pick_progress('测吞吐', 82 + 10.0 * (si + 1) / speed_n, '外网组', progress_lo, progress_hi)
        _pick_progress('测吞吐', 92, '外网组', progress_lo, progress_hi)
        # 偏好地区顺序优先（HK → TW → JP → SG → US）→ IP 敏感站通过项多优先 → 吞吐 → 延迟
        passed.sort(key=lambda x: (_region_rank(x['name'], prefer) if prefer else 0,
                                   -x.get('sens', 0), -x.get('kbps', 0), x['delay']))
        chosen = passed[0]
    select_node(chosen['name'], GROUP_G)
    with _STATE_LOCK:
        st['global_pinned'] = chosen['name']
        st['global_backup'] = [n['name'] for n in passed[1:3]]
        # 2026-12-25：把入选节点的验证结果写进 global_verify，首页/测试页的敏感站计数才跟优选一致
        if chosen.get('verify'):
            st['global_verify'] = verify_public(chosen['verify'])
        save_state()
    _pick_progress('全量复验', 100, '外网组', progress_lo, progress_hi)
    if verbose:
        extra = ('  备用：%s' % '、'.join('%s(%dKB/s)' % (b['name'][:18], b['kbps']) for b in passed[1:3] if 'kbps' in b)) if by_speed and len(passed) > 1 else ''
        print('外网组已固定节点：%s（%dms%s）%s  共验证 %d 个' % (chosen['name'], chosen['delay'],
              (', %d KB/s' % chosen['kbps']) if 'kbps' in chosen else '', extra, verified))
    return chosen


def pin_alive(name):
    """固定节点是否还在当前订阅里且内核判其存活。
    订阅刷新后节点名会变、旧节点会被整批剔除，旧固定名就成了死指向；
    2026-12-24 实测：09:10 订阅刷新把固定节点剔掉后，start 时无条件选回旧名，
    内核里 PROXY/AUTO 一直指着一个不存在的节点，代理实际断链。"""
    if not name:
        return False
    for n in all_nodes():
        if n['name'] == name:
            return bool(n['alive'])
    return False


def restore_pin(repair=True):
    """恢复固定节点；先校验固定名是否仍然存活，失效就退回自动选择并清掉固定记录，
    让调用方的 pick 环节重新优选一个（repair=False 时只退回、不指望后面重选）。
    2026-12-24 加：此前无条件选回旧名且忽略 select_node 的返回值，订阅刷新后
    固定节点被剔除即长期断链，界面还一直显示旧节点名。"""
    with _STATE_LOCK:
        st = state()
        cur = {k: (st.get(k) or '') for k in ('pinned', 'global_pinned')}
    got = ''
    touched = False
    for key, group, group_auto, label in (
            ('pinned', GROUP, GROUP_AUTO, 'AI 组'),
            ('global_pinned', GROUP_G, GROUP_G_AUTO, '外网组')):
        name = cur.get(key) or ''
        if not name:
            continue
        r = select_node(name, group)          # 先让内核实际选一次：all_nodes 缓存可能比内核旧
        # mihomo 对不存在的节点名返回 HTTP 200 + {'message': '...proxy not exist'}，不进 api() 的 error 分支，
        # 所以必须同时排除 'error' 与 'message' 两个键，否则失效固定名会被误判为成功、永远不会重选。
        if pin_alive(name) or select_ok(r):
            if key == 'pinned':
                got = name
            continue
        print('[固定节点] %s 固定节点 %r 已不在订阅里或不可用，退回 %s%s' % (
            label, name, group_auto, '（待重选）' if repair else ''))
        select_node(group_auto, group)
        with _STATE_LOCK:
            st[key] = ''
            save_state()
        touched = True
    return got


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


# ---------------------------------------------------------------- 入口

def main(argv):
    if not argv or argv[0] in ('-h', '--help', 'help'):
        print(__doc__)
        return 0
    cmd, args = argv[0], argv[1:]
    try:
        if cmd == 'setup':
            return 0 if cmd_setup() else 1
        if cmd == 'core-update':
            return 0 if ensure_core(update=True) else 1
        if cmd == 'sub':
            if not args:
                cmd_sub_list(); return 0
            if args[0] == 'add':
                if len(args) < 2:
                    print('用法：sub add <url|本地路径> [名字]'); return 2
                return 0 if cmd_sub_add(args[1], args[2] if len(args) > 2 else None) else 1
            if args[0] == 'update':
                return 0 if cmd_sub_update(args[1:] or None) else 1
            if args[0] == 'rm':
                if len(args) < 2:
                    print('用法：sub rm <名字>'); return 2
                cmd_sub_rm(args[1]); return 0
            if args[0] == 'list':
                cmd_sub_list(); return 0
            print('未知子命令'); return 2
        if cmd == 'start':
            return 0 if cmd_start(pick=True) else 1
        if cmd == 'start-fast':
            return 0 if cmd_start(pick=False) else 1
        if cmd == 'stop':
            return 0 if cmd_stop() else 1
        if cmd == 'restart':
            return 0 if cmd_restart() else 1
        if cmd == 'reload':
            return 0 if cmd_reload() else 1
        if cmd == 'status':
            return 0 if cmd_status() else 1
        if cmd == 'test':
            top = int(args[0]) if args and args[0].isdigit() else 6
            if '--global' in args:
                return 0 if (is_running() and pick_global() is not None) else 1
            return 0 if cmd_test(top) else 1
        if cmd == 'nodes':
            return 0 if cmd_nodes('--alive' in args) else 1
        if cmd == 'select':
            if not args:
                print('用法：select <节点名> [--global]'); return 2
            g = GROUP_G if '--global' in args else GROUP
            return 0 if cmd_select(' '.join(a for a in args if a != '--global'), g) else 1
        if cmd == 'update':
            return 0 if cmd_update(apply='--apply' in args) else 1
        if cmd == 'pack':
            return 0 if cmd_pack() else 1
        if cmd == 'release':
            return 0 if cmd_release(push='--no-push' not in args) else 1
        if cmd == 'restart-console':
            restart_console(); return 0
        if cmd == 'env':
            return 0 if cmd_env() else 1
        if cmd == 'check':
            return 0 if cmd_check(quick='--full' not in args) else 1
        if cmd == 'sysproxy':
            return 0 if cmd_sysproxy(args[0] if args else 'status') else 1
        if cmd == 'custom':
            if not args or args[0] == 'list':
                cl = load_custom_nodes()
                if not cl:
                    print('没有自建节点。添加：custom add <分享链接> [名称]')
                for i, n in enumerate(cl):
                    print('[%d] %s  %s://%s:%s' % (i, n['name'], n.get('type', '?'), n.get('server', '?'), n.get('port', '?')))
                return 0
            if args[0] == 'add':
                if len(args) < 2:
                    print('用法：custom add <分享链接（支持多行/空格分隔，ss/vmess/vless/trojan/hy2）> [名称]')
                    return 2
                n = cmd_custom_add(args[1], args[2] if len(args) > 2 else None)
                print('已添加 %d 个自建节点。' % n if n else '没有解析出任何节点（检查链接格式）。')
                if n and is_running():
                    cmd_reload()
                return 0 if n else 1
            if args[0] == 'rm':
                if len(args) < 2 or not args[1].isdigit():
                    print('用法：custom rm <序号（见 custom list）>')
                    return 2
                ok = cmd_custom_rm(int(args[1]))
                print('已删除。' if ok else '序号不存在。')
                if ok and is_running():
                    cmd_reload()
                return 0 if ok else 1
            print('用法：custom list | add <链接> [名称] | rm <序号>')
            return 2
        if cmd == 'log':
            print(tail_log(int(args[0]) if args and args[0].isdigit() else 40)); return 0
        if cmd == 'gui':
            return 0 if cmd_gui(open_browser='--no-browser' not in args, serve_only='--serve-only' in args,
                                elevated='--elevated' in args, tun_on='--tun-on' in args) else 1
        if cmd == 'gen':
            conf = build_core_config(); validate_config(); print('配置已生成：%s（%d 条规则）' % (CORE_CFG, len(conf['rules']))); return 0
        if cmd == 'pac':
            print(pac_text()); return 0
        print('未知命令，看 help'); return 2
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
