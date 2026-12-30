# aiproxy · 私人专用 AI 专用分流代理（V1.1.18）

> 给 Gemini / OpenAI / Claude / Grok / Perplexity / HuggingFace / GitHub 等国内打不开的 AI 与开发者站点走代理，**其余流量一律直连**，国内网络零影响。
> 单文件 Python 控制器 + mihomo（Clash Meta）内核，零第三方依赖，只监听 `127.0.0.1`，默认不设系统代理、不改 DNS、不开 TUN。

[![Version](https://img.shields.io/badge/version-1.1.18-blue)]()
[![Core](https://img.shields.io/badge/mihomo-v1.19.35-green)]()
[![License](https://img.shields.io/badge/license-personal%20use-lightgrey)](#免责声明)

---

## 项目简介

- **双组分流**：`AI` 组（模型 / 编程工具，硬锁美国）与外网通用组 `PROXY` 分别测速、分别固定节点；规则末尾 `MATCH,DIRECT`，国内站点直连。
- **真实端点优选 + 看门狗自愈 + 熔断快速切换**：不只看延迟，叠加真实端点验证与吞吐测试；坏节点带 TTL 黑名单；固定节点失联时熔断先复核再秒切备用池。
- **订阅健康与自建节点**：订阅源记录健康状态、连续失败自动禁用；支持粘贴分享链接作为自建节点（优先入选）。
- **Web 控制台**：首页 / 代理 / 订阅 / 连接 / 规则 / 日志 / 测试 / 设置，只监听 `127.0.0.1`。
- **程序自更新**：读取 `latest.json` 下载更新包，校验 sha256 后覆盖程序文件并自动备份旧版。

完整功能特性、规则维护、端口与目录结构见 [docs/architecture.md](docs/architecture.md)。

## 快速开始

1. 到 [Releases](https://github.com/NJjojoj/aiproxy/releases) 下载最新版 `aiproxy-<版本>-win-x64.zip`（发行包不再入库，作为 Release 附件发布），解压到任意目录（路径不要含空格更稳）。
2. 双击 `aiproxy.cmd`（无参 = 控制台 + 内核 + 看门狗），自动拉起内核、优选节点并打开控制台 `http://127.0.0.1:7899/`。
3. 给应用填代理：`127.0.0.1:7898`（HTTP 与 SOCKS5 同端口）。

首次优选要测全部候选节点并做真实端点验证与吞吐测试，约 1.5–2 分钟；之后每次启动恢复上次固定节点，秒级上线。

- 发布包已内置 Python 运行时（`runtime\`）与 mihomo 内核（`bin\mihomo.exe`），**无需另装 Python**，解压即用。
- 源码运行：需要本机 Python 3.9+（启动器按 `AIPROXY_PYTHON` 环境变量 → `py -3` → `python` 查找），并先运行 `python aiproxy.py setup` 下载内核（约 22 MB，GitHub / 镜像自动回退）。

## 文档

| 文档 | 内容 |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | 功能特性、规则维护、端口与配置、源码目录结构、已知限制 |
| [docs/console.md](docs/console.md) | Web 控制台页面、首页仪表盘、测试页、界面截图 |
| [docs/usage.md](docs/usage.md) | 给应用接入代理（环境变量 / 应用内 / PAC / 系统代理）、命令清单 |
| [docs/subscriptions.md](docs/subscriptions.md) | 节点来源与优选、订阅源健康与自动降级、自建节点、配套订阅仓库 |
| [docs/update-and-release.md](docs/update-and-release.md) | 打包白名单、自更新、发版流程 |
| [docs/references.md](docs/references.md) | 借鉴与引用 |
| [CHANGELOG.md](CHANGELOG.md) | 版本更新日志 |
| [交付说明.md](交付说明.md) | 安装包交付与使用说明（随发布包分发） |

历史方案记录：[docs/节点优化与扩充方案-20261225.md](docs/节点优化与扩充方案-20261225.md)、[docs/熔断快速切换方案-20261227.md](docs/熔断快速切换方案-20261227.md)。

## 仓库文件说明

- `aiproxy.py`：主程序（由 `src/` 模块构建生成的单文件发行产物）；`aiproxy.cmd`：Windows 启动入口；`_relaunch_console.vbs`：控制台重启辅助脚本。
- `src/`：按职责拆分的源码模块；`tools/build.py`：按固定顺序把 `src/` 拼回根目录 `aiproxy.py`。
- 改代码流程：改 `src/<模块>.py` → 运行 `python tools/build.py` → 提交 `src/` 与生成的 `aiproxy.py`（`python tools/build.py --check` 可校验两者一致）。
- 发行包：见 GitHub Releases 附件（`aiproxy-<版本>-win-x64.zip`，不再入库）。
- `rules/`、`web/`、`tools/`、`docs/`：分流规则、本地页面、辅助工具与文档。
- 配套订阅仓库：[`NJjojoj/clash-sub`](https://github.com/NJjojoj/clash-sub)。

## 免责声明

本仓库仅供个人学习、研究与自用。免费节点与订阅来源公开，可用性、稳定性与合规性由对应上游提供方负责；使用者应自行遵守所在地区法律法规及相关服务条款。仓库内不包含任何付费节点凭证、账号或密钥。

## 支持作者

这个项目免费开源，如果它帮你省了时间，欢迎打赏支持我继续维护和更新；打赏完全自愿，不影响任何功能。

**微信支付**：扫码即可

<img src="assets/donate-qr.jpg" alt="微信支付收款码" width="280">

- 爱发电：https://ifdian.net/a/Njduan
