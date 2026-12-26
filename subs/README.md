# subs · aiproxy 订阅源归档

aiproxy 客户端在 `run/subs/` 下实际消费的订阅源（每个源一个文件）。更新方式：`tools/subupdate-auto.ps1` 调用控制台 `/api/subupdate` 拉取订阅源 → 测活 → 写入 `run/subs/`；此处为归档副本，便于复现节点池。

| 文件 | 节点数 | 说明 |
| --- | --- | --- |
| GitHub精选.yaml | ~464 | 唯一默认源：clash-sub 聚合产物（含加密 421 + 明文 43） |

> 2026-12-25 调整：zhuhaiuk 节点已全部并入 GitHub精选聚合（归档副本移除）；本地台湾节点 4 个实测全部失活，随 tw_nodes.yaml 一起删除。
>
> 2026-12-26 调整：Komeiji6、oversizexl 已并入 clash-sub 聚合上游，归档副本移除；aiproxy 默认只挂 GitHub精选 单源，老配置里残留的废弃内置默认源（本地台湾节点）加载时自动移除。

> 订阅源寿命以小时计，节点失效属正常现象；重跑 `tools/subupdate-auto.ps1` 即可刷新。
