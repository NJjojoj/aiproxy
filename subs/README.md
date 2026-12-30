# subs · 订阅源说明

aiproxy 客户端在 `run/subs/` 下实际消费订阅源（每个源一个文件）。默认源 `GitHub精选` 由 `REPO_SUBS` 指向 clash-sub 仓库的 `clash-verified.yaml`，运行时通过 `/api/subupdate`（`tools/subupdate-auto.ps1` 定时调用）拉取并写入 `run/subs/`，不随源码入库。

> 2026-12-30（P0-1）：仓库里的归档副本 `GitHub精选.yaml` 已移除，`subs/*.yaml` 加入 `.gitignore`；节点池以运行时拉取为准。

> 2026-12-25 / 2026-12-26 调整：zhuhaiuk、本地台湾节点、Komeiji6、oversizexl 已并入 clash-sub 聚合上游或失活移除，aiproxy 默认只挂 GitHub精选 单源。

> 订阅源寿命以小时计，节点失效属正常现象；重跑 `tools/subupdate-auto.ps1` 或控制台「刷新订阅」即可。
