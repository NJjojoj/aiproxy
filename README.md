# aiproxy · 私人专用 AI 专用分流代理（V1.1.18）

> 给 Gemini / OpenAI / Claude / Grok / Perplexity / HuggingFace / GitHub 等国内打不开的 AI 与开发者站点走代理，**其余流量一律直连**，国内网络零影响。
> 单文件 Python 控制器 + mihomo（Clash Meta）内核，零第三方依赖，只监听 `127.0.0.1`，默认不设系统代理、不改 DNS、不开 TUN。

[![Version](https://img.shields.io/badge/version-1.1.18-blue)]()
[![Core](https://img.shields.io/badge/mihomo-v1.19.35-green)]()
[![License](https://img.shields.io/badge/license-personal%20use-lightgrey)](#免责声明)

---

## 目录

- [功能特性](#功能特性)
- [前置要求](#前置要求)
- [快速开始](#快速开始)
- [给应用接入代理](#给应用接入代理)
- [命令清单](#命令清单)
- [节点来源与优选](#节点来源与优选)
- [规则维护](#规则维护)
- [端口与配置](#端口与配置)
- [源码目录结构](#源码目录结构)
- [打包与自更新](#打包与自更新)
- [借鉴与引用](#借鉴与引用)
- [已知限制](#已知限制)

---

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
- **订阅与自建节点**：支持订阅链接 / 本地 YAML；支持粘贴 `ss / vmess / vless / trojan / hysteria2` 分享链接作为自建节点，自建节点优先入选。
- **Web 控制台**：首页 / 代理 / 订阅 / 连接 / 规则 / 日志 / 测试 / 设置，带离线兜底面板、日志级别筛选、连接排序、流量曲线。
  - **首页仪表盘**（2026-12-20 起，按 Clash Verge 首页组织）：流量统计（累计上下行 / 活动连接 / 内存）、网站测试（AI 与外网通用站可达概览）、IP 信息（出口 IP 归属，多源回退 ip-api 主源 + ipwho.is / ip.sb / freeipapi / ipapi.is / ipinfo.io）、内核信息、系统信息，下接快速开关与接入方式。
  - **测试页**：AI 可用性验证、外网通用站验证（含优先项、黑名单、目标增删）、节点延迟测试（测全部延迟 / 智能优选）、出口地区粗判，均从首页迁入独立页面。
  - **界面排版（1.1.12）**：首页曲线/图例不再折行、出口信息两列对齐、快速开关整行收尾、接入方式失败可重试；测试页验证卡两列对齐、出口地区紧凑瓷砖；订阅页两列卡片 + 自建节点折叠展开；连接时长、日志时间/级别/正文解析、时间文案统一为可读中文。
- **程序自更新**：读取根目录 `latest.json` 检查版本，下载更新包覆盖程序文件并自动备份旧版。

## 前置要求

- Windows 10 / 11（x64）。
- 发布包已内置 Python 运行时（`runtime\`）与 mihomo 内核（`bin\mihomo.exe`），**无需另装 Python**，解压即用。
- 源码运行：需要本机 Python 3.9+（启动器按 `AIPROXY_PYTHON` 环境变量 → `py -3` → `python` 查找），并先运行 `python aiproxy.py setup` 下载内核（约 22 MB，GitHub / 镜像自动回退）。

## 快速开始

1. 到 [Releases](https://github.com/NJjojoj/aiproxy/releases) 下载最新版 `aiproxy-<版本>-win-x64.zip`（发行包不再入库，作为 Release 附件发布），解压到任意目录（路径不要含空格更稳）。
2. 双击 `aiproxy.cmd`（无参 = 控制台 + 内核 + 看门狗），自动拉起内核、优选节点并打开控制台 `http://127.0.0.1:7899/`。
3. 给应用填代理：`127.0.0.1:7898`（HTTP 与 SOCKS5 同端口）。

首次优选要测全部候选节点并做真实端点验证与吞吐测试，约 1.5–2 分钟；之后每次启动恢复上次固定节点，秒级上线。

## 给应用接入代理

**A. 命令级临时环境变量（推荐，最干净）** — 只对当前终端 / 进程生效：

```powershell
$env:HTTP_PROXY='http://127.0.0.1:7898'; $env:HTTPS_PROXY='http://127.0.0.1:7898'
# 跑你的 python / git / curl / npm ...
# 用完：Remove-Item Env:HTTP_PROXY, Env:HTTPS_PROXY
```

CMD：`set HTTP_PROXY=http://127.0.0.1:7898 && set HTTPS_PROXY=http://127.0.0.1:7898`（`aiproxy.cmd env` 会打印这两种写法）。

**B. 应用内代理设置** — 在 IDE / 客户端 / SDK 里填 HTTP 或 SOCKS5 代理 `127.0.0.1:7898`。例：Python `requests` 的 `proxies={'https':'http://127.0.0.1:7898'}`；`git config --global http.proxy http://127.0.0.1:7898`（用完 `--unset`）。

**C. PAC（浏览器场景）** — 浏览器代理设为自动配置 `http://127.0.0.1:7899/proxy.pac`：只有列表里的域名走代理，其余 DIRECT，国内站点不受影响。

**D. 系统代理（整台机器，可选）** — `aiproxy.cmd sysproxy on`：把系统代理指向 `127.0.0.1:7898` 并写绕过列表（localhost / 内网段）。规则末尾是 `MATCH,DIRECT`，国内站点照样直连；`sysproxy off` 或 `stop` 会还原。不推荐常开——浏览器之外的程序也会被塞代理。

## 命令清单

| 命令 | 作用 |
| --- | --- |
| `aiproxy.cmd`（无参） | 控制台 + 内核 + 看门狗，自动打开浏览器 |
| `aiproxy.cmd start` | 启动内核并重新优选节点（约 1.5–2 分钟） |
| `aiproxy.cmd start-fast` | 启动内核并恢复上次固定节点（秒级） |
| `aiproxy.cmd status` / `stop` / `restart` | 状态 / 停止 / 重启并重新优选 |
| `aiproxy.cmd test [N]` | 全节点测速 + 真实端点验证 + 吞吐测试 + 固定最优 |
| `aiproxy.cmd nodes [--alive]` | 列节点与延迟 |
| `aiproxy.cmd select <节点名>` | 手动固定某节点 |
| `aiproxy.cmd check [--full]` | 实测矩阵：国内站点直连 / 经代理、AI 站点经代理、速度、系统代理归属、TUN、监听端口 |
| `aiproxy.cmd reload` | 改完规则文件后热重载，不换节点不断连接 |
| `aiproxy.cmd sub add <url\|yaml路径> [名字]` / `sub update` / `sub list` / `sub rm <名字>` | 订阅管理 |
| `aiproxy.cmd custom list` / `custom add <分享链接> [名字]` / `custom rm <序号>` | 自建节点管理（`ss://` `vmess://` `vless://` `trojan://` `hysteria2://`） |
| `aiproxy.cmd env` | 打印给应用用的代理环境变量 |
| `aiproxy.cmd sysproxy on\|off\|status` | 系统代理开关；`status` 显示当前系统代理由谁设置 |
| `aiproxy.cmd log [N]` | 内核日志尾 |
| `aiproxy.cmd setup` / `core-update` | 下载校验内核 / 升级内核 |

## 节点来源与优选

- **节点源** = 订阅列表（配置里的 `subs`）+ 自建节点（`run/custom_nodes.json`）。
- **优先级**：自建 VPS 节点 > 付费订阅 > 免费源兜底。免费节点慢且不稳，仅作后备。
- **优选流程**：并发延迟测试 → 取延迟最低的候选逐个做真实端点验证 → 通过的候选各下载测吞吐 → 固定最快者 → 全量复验并记入状态。
- **失败处理**：失败节点记入黑名单（`run/state.json` 的 `bad`），下次优选跳过；黑名单条目带 30 分钟 TTL 自动过期。看门狗在控制台按间隔复验，连续 2 次失败自动换节点。
- **为什么不只看延迟**：实测延迟低的节点可能吞吐很差、甚至对部分 Google 站点超时，所以优选必须叠加真实端点回包与吞吐判断。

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
├─ aiproxy.py             控制器（单文件，零第三方依赖）
├─ aiproxy.cmd            Windows 启动器（无参 = 控制台；带参 = 透传命令）
├─ aiproxy.ico            程序图标
├─ latest.json            自更新清单（版本 / 包 / 下载地址 → Releases 附件 / sha256 / 大小）
├─ rules/
│  ├─ ai-domains.txt      主表：AI 域名 + @DIRECT 例外
│  └─ google-domains.txt  Google / Gemini 专表（@AI 组）
├─ web/                   控制台前端（index.html / app.js / app.css / favicon）
└─ tools/                 构建与运维辅助脚本
   ├─ make_icon.py        生成程序图标（依赖 Pillow）
   ├─ runjob.ps1          轮询控制台后台任务
   └─ shoot.ps1           无头 Edge 截取控制台各页面
```

**不随源码入库的目录**（运行时 / 内核 / 发布产物）：`bin/`（内核）、`runtime/`（内置 Python 运行时）、`run/`（运行态与状态）、`logs/`、`config.json`（本地 secret）。

## 打包与自更新

- 打包：在源码根目录执行 `python aiproxy.py pack`，生成发布 zip 与 `latest.json`（版本 / 包名 / 下载地址 / sha256 / 大小 / 更新说明）；`python aiproxy.py release` 会把 `latest.json` 等推到 main，并用 `gh release` 把 zip 上传为 GitHub Releases 附件（zip 不入库）。
- 自更新：客户端读取根目录 `latest.json`，比对版本后下载更新包，只覆盖程序文件与 `web/`、`tools/`，不碰配置、订阅、规则、内核与运行时；旧版自动备份。
- 自更新清单优先取新鲜 raw，避免 CDN 缓存旧版误报降级。

## 借鉴与引用

本工具在选型、交互与规则整理上参考了下列开源项目，特此说明（仅借鉴思路与做法，未直接复制其代码）：

### 内核（直接使用）

| 项目 | 关系 | 说明 |
| --- | --- | --- |
| [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) | 直接作为代理内核（v1.19.35） | 通过其 REST API（`/group/{g}/delay`、`/proxies/{g}` 等）做程序化测速、节点选择与固定；配置以 JSON 发出免去 YAML 依赖 |

### 对标与借鉴的同类客户端 / 工具

| 项目 | 借鉴点 | 未采用的原因 |
| --- | --- | --- |
| [clash-verge-rev/clash-verge-rev](https://github.com/clash-verge-rev/clash-verge-rev) | 订阅管理、规则可编辑、节点选用的交互，以及控制台布局与视觉；首页仪表盘借鉴其卡片划分：流量统计 / 网站测试 / IP 信息 / 内核信息 / 系统信息（验证细节另立「测试」页） | 面向全局翻墙、默认开系统代理 / TUN，取向与「不影响国内网络」相反，未采用其默认行为 |
| [2dust/v2rayN](https://github.com/2dust/v2rayN) | 分流规则独立成文件、可编辑 | 其 GUI 重、多内核，本工具只要 mihomo 单内核 |
| [chen08209/FlClash](https://github.com/chen08209/FlClash) | 轻量、单目录可搬迁 | 未引入 Flutter 运行时 |
| [mihomo-party-org/mihomo-party](https://github.com/mihomo-party-org/mihomo-party) | 同类 mihomo GUI 参考 | 同上，未采用其 Electron 重实现 |
| [SagerNet/sing-box](https://github.com/SagerNet/sing-box) | 新一代内核调研 | 无等价的节点选择 REST API，不适合程序化优选与固定 |
| [MatsuriDayo/nekoray](https://github.com/MatsuriDayo/nekoray) | Qt 客户端参考 | 未采用 Qt 依赖 |
| [sub-store-org/Sub-Store](https://github.com/sub-store-org/Sub-Store) | 多订阅源、URL 与本地文件皆可的订阅管理思路 | 不做订阅转换服务 |

### 规则集来源参考

| 项目 | 用途 |
| --- | --- |
| [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) | AI / 开发者域名规则扩充参考 |
| [ACL4SSR/ACL4SSR](https://github.com/ACL4SSR/ACL4SSR) | 分流规则分类与国内直连分类参考 |

## 已知限制

- 免费节点吞吐低、存活率有限，个别节点对部分 Google 服务不稳定；要稳定请加付费订阅或自建节点。
- 优选会真实访问 OpenAI / Anthropic 等端点各一次（无 key 的 401 / 400 回包），仅用于判断可达性。
- 由别的进程启动的 `web_fetch` / `web_search` 类工具，需要该进程自己读到 `HTTPS_PROXY`；本工具不写全局环境变量。
- 不做流量分流之外的防检测、UDP 转发等；游戏 / 语音 UDP 不在本工具范围。
- 系统 Python 来自第三方工具自带解释器时，该工具升级 / 卸载可能更换路径；启动器按版本目录自动找最新，找不到就安装 Python 3.9+ 或设置 `AIPROXY_PYTHON`。

## 免责声明

本仓库仅供个人学习、研究与自用。免费节点与订阅来源公开，可用性、稳定性与合规性由对应上游提供方负责；使用者应自行遵守所在地区法律法规及相关服务条款。仓库内不包含任何付费节点凭证、账号或密钥。

## 仓库文件说明

- `aiproxy.py`：主程序；`aiproxy.cmd`：Windows 启动入口。
- 发行包：见 GitHub Releases 附件（`aiproxy-<版本>-win-x64.zip`，不再入库）。
- `rules/`、`web/`、`tools/`、`docs/`：分流规则、本地页面、辅助工具与文档。
- 配套订阅仓库：[`NJjojoj/clash-sub`](https://github.com/NJjojoj/clash-sub)。

## 支持作者

这个项目免费开源，如果它帮你省了时间，欢迎打赏支持我继续维护和更新；打赏完全自愿，不影响任何功能。

**微信支付**：扫码即可

<img src="assets/donate-qr.jpg" alt="微信支付收款码" width="280">

- 爱发电：https://ifdian.net/a/Njduan
