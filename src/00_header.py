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
# 2027-01-01（P0-2，Muse/Helium 复核）：DNS 分流名单 —— 这些域名（AI 登录域 + Google 登录）用境外 DoH
# 经 AI 组解析（nameserver-policy），避免国内 DoH 被抢答/污染导致登录失败或出口地区误判。
# 范围先收窄到登录/授权相关域；其余域名仍走国内 DoH。境外 DoH 只写境外上游（mihomo 并发查询，写国内会抢答）。
AI_DNS_POLICY_DOMAINS = [
    '+.accounts.google.com', '+.gemini.google.com', '+.aistudio.google.com',
    '+.generativelanguage.googleapis.com', '+.antigravity.google', '+.antigravity.google.com',
    '+.auth.cloud.google', '+.muse.ai', '+.openai.com', '+.chatgpt.com', '+.anthropic.com', '+.claude.ai',
]
AI_DNS_OVERSEAS = ['https://dns.google/dns-query#AI', 'https://cloudflare-dns.com/dns-query#AI']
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
    'dns_ai_policy': True,     # AI/Google 登录域走境外 DoH 经 AI 组解析（nameserver-policy，2027-01-01 加）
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


