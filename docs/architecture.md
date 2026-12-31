# 架构与配置

## 功能特性

- **双组分流**：`AI` 组（模型 / 编程工具）与外网通用组分别测速、分别固定节点。
- **真实端点优选**：延迟测速 → Gemini / OpenAI / Anthropic / GitHub 等真实端点复验 → 吞吐测试，固定最快且真能用的节点；不只看延迟。
- **看门狗自愈**：常驻看门狗按间隔复验当前节点，连续失败自动拉黑并重选；坏节点黑名单带 30 分钟 TTL，临时失败自动释放，不被永久拉黑。
- **节点供给质量（1.1.13）**：优选加进池门槛——连续 2 轮延迟测速存活的节点才进真实端点验证池（达标池为空自动回退全量，冷启动不锁死），AI 组与外网组分开计数；订阅源收口为 GitHub精选聚合单源（zhuhaiuk 已并入聚合，台湾本地源实测全灭删除）。
- **熔断快速切换（1.1.18）**：固定节点失联后不再等看门狗两轮（最长约 10 分钟）才换节点——新增熔断守护线程每 2 秒增量读内核日志，30 秒窗口内同组拨号失败 ≥6 条且涉及 ≥3 个站点时先经本机端口复核，复核仍不通立即「拉黑固定节点 → 备用池秒切 → 备用全灭才整轮优选」；看门狗 AI 组首次失败后 20 秒提前复查；首页新增「熔断」开关与触发次数。
- **订阅源健康与自动降级（1.1.17）**：加载配置时自动移除已废弃的内置默认源（按名称 + URL 精确匹配，自建/改过的源保留）；每个订阅源记录上次成功时间、耗时、去重跳过数、连续失败次数与错误原因，拉取失败 / 内容损坏 / 0 节点时保留旧缓存不覆盖；连续 3 轮失败或 0 节点自动禁用（`sub_auto_disable` 可关），控制台订阅页展示健康状态并可一键重新启用。
- **优选提速与监控（1.1.14）**：候选筛查改轻量验证（全部检查项一次并发、失败不串行补测、不探外网组出口、不跑 claude.ai 指纹重探），出口 IP 归属加 10 分钟缓存并改多源并发取首个结果；外网组新增 IP 敏感站验证（Reddit / X / Netflix / Spotify，只计分不否决）、地区偏好（默认 HK/TW/JP/SG/US，HK 优先、US 兜底，可配 `global_region_prefer`）与敏感站通过项优先排序；新增每日统计（按来源/地区存活数、AI 通过数、外网敏感站通过数，写 `run/stats.json` 保留 14 天）与阈值告警；首页按 Clash Verge 风格集中为一屏（主卡 + 外网组与今日统计 + 网站测试 + IP 信息 + 快速开关与 DNS + 接入方式）。
- **地区池分组**：按国家 / 地区拆分 url-test 池，可单独锁地区池；Google / Gemini 网页统一走 AI 组。
- **规则热重载**：`rules/` 两张域名表可在控制台编辑，`reload` 热生效，不换节点、不断连接。
- **订阅与自建节点**：支持订阅链接 / 本地 YAML；支持粘贴 `ss / vmess / vless / trojan / hysteria2` 分享链接作为自建节点，自建节点优先入选。详见 [subscriptions.md](subscriptions.md)。
- **Web 控制台**：首页 / 代理 / 订阅 / 连接 / 规则 / 日志 / 测试 / 设置，带离线兜底面板、日志级别筛选、连接排序、流量曲线。详见 [console.md](console.md)。
- **程序自更新**：读取根目录 `latest.json` 检查版本，下载更新包覆盖程序文件并自动备份旧版。详见 [update-and-release.md](update-and-release.md)。

## 规则维护

- `rules/ai-domains.txt`：主表，每行一个域名后缀（默认走 AI 组）；`@DIRECT 域名` 强制直连（放最前）；`@PROXY 域名` 走外网通用组。
- `rules/google-domains.txt`：Google / Gemini 专表，全部 `@AI 域名` → 走 AI 组。
- **生效顺序**：主表 `@DIRECT` 例外 → Google 专表 → 主表其余 AI 域名 → 内置通用表 → `MATCH,DIRECT`（`@AI` 必须排在 `googleapis.com` 等父域之前，否则会被父域截胡）。
- 改完 `aiproxy.cmd reload`（热重载，秒级）。

## 端口与配置

| 端口 | 用途 | 绑定 |
| --- | --- | --- |
| `7898` | 混合代理端口（HTTP + SOCKS5） | `127.0.0.1` |
| `7899` | Web 控制台 | `127.0.0.1` |
| `9099` | 内核控制 API（带 secret） | `127.0.0.1` |
| `9100` | 内核 DNS | `127.0.0.1` |

配置文件 `config.json`（端口 / secret / 订阅列表 / 排除类型 / 验证目标 / 看门狗间隔 / 主题等）由首次运行在程序目录生成，**包含本地 secret，不入库**。运行态（状态、订阅缓存、内核状态库、日志）位于 `run/`、`logs/`，均不入库。

## 源码目录结构

```
aiproxy/
├─ aiproxy.py             控制器（单文件发行产物，由 src/ 构建生成，零第三方依赖）
├─ src/                   控制器源码模块（按固定顺序拼回 aiproxy.py）
│  ├─ 00_header.py        文档字符串、导入、路径与全局常量
│  ├─ logging.py          日志轮转与错误日志
│  ├─ state.py            配置 / 状态读写与坏节点记录
│  ├─ verify.py           探测头、出口 IP / 地区探测与真实端点验证
│  ├─ stats.py            每日统计、阈值告警与验证目标
│  ├─ net.py              DNS 自检、HTTP 抓取与通用工具
│  ├─ node.py             AI 出口地区硬锁与出口类型判断
│  ├─ mihomo.py           进程管理、内核安装与 setup
│  ├─ subs.py             订阅解析、自建节点与订阅管理
│  ├─ rules.py            分流规则表、内核配置生成与校验
│  ├─ selection.py        节点测速、优选、并发验证与固定
│  ├─ commands.py         命令行子命令与系统代理
│  ├─ console.py          控制台静态资源、PAC、后台任务与状态缓存
│  ├─ update.py           自更新、打包与发版
│  ├─ web.py              控制台 HTTP 请求处理
│  ├─ window.py           内嵌窗口、托盘图标与窗口控制
│  ├─ watchdog.py         看门狗与熔断快速切换
│  ├─ gui.py              GUI 入口与窗口守护
│  └─ cli.py              main 入口
├─ aiproxy.cmd            Windows 启动器（无参 = 控制台；带参 = 透传命令）
├─ _relaunch_console.vbs  控制台重启辅助脚本
├─ aiproxy.ico            程序图标
├─ latest.json            自更新清单（版本 / 包 / 下载地址 → Releases 附件 / sha256 / 大小）
├─ rules/
│  ├─ ai-domains.txt      主表：AI 域名 + @DIRECT 例外
│  └─ google-domains.txt  Google / Gemini 专表（@AI 组）
├─ web/                   控制台前端（index.html / app.js / app.css / favicon）
├─ docs/                  项目文档（shots/ 为控制台截图）
└─ tools/                 构建与运维辅助脚本
   ├─ build.py            把 src/ 模块按固定顺序拼回 aiproxy.py（确定性构建）
   ├─ make_icon.py        生成程序图标（依赖 Pillow）
   ├─ runjob.ps1          轮询控制台后台任务
   └─ shoot.ps1           无头 Edge 截取控制台各页面
```

**改代码流程**：修改 `src/` 下对应模块 → 运行 `python tools/build.py` 重新生成根目录 `aiproxy.py` → 提交 `src/` 与生成的 `aiproxy.py`。构建是纯拼接、确定性的，同样输入产出逐字节相同的 `aiproxy.py`；`python tools/build.py --check` 可校验两者是否一致。`aiproxy.py` 仍是 PyInstaller 打包入口与自更新 `UPDATE_FILES` 中的单文件。

**不随源码入库的目录**（运行时 / 内核 / 发布产物）：`bin/`（内核）、`runtime/`（内置 Python 运行时）、`run/`（运行态与状态）、`logs/`、`config.json`（本地 secret）。

## 已知限制

- 免费节点吞吐低、存活率有限，个别节点对部分 Google 服务不稳定；要稳定请加付费订阅或自建节点。
- 优选会真实访问 OpenAI / Anthropic 等端点各一次（无 key 的 401 / 400 回包），仅用于判断可达性。
- 由别的进程启动的 `web_fetch` / `web_search` 类工具，需要该进程自己读到 `HTTPS_PROXY`；本工具不写全局环境变量。
- 不做流量分流之外的防检测、UDP 转发等；游戏 / 语音 UDP 不在本工具范围。
- 系统 Python 来自第三方工具自带解释器时，该工具升级 / 卸载可能更换路径；启动器按版本目录自动找最新，找不到就安装 Python 3.9+ 或设置 `AIPROXY_PYTHON`。
