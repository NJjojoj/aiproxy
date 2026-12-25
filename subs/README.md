# subs · aiproxy 分组订阅源

aiproxy 客户端 
un/subs/ 下实际消费的 5 个订阅源（每个源一个文件，按订阅方分组）。
更新方式：	ools/subupdate-auto.ps1 拉取订阅源 → 测活 → 写入 
un/subs/；此处为归档副本，便于复现节点池。

| 文件 | 节点数 | 说明 |
| --- | --- | --- |
| GitHub精选.yaml | ~492 | 全量可用节点（单一订阅，含加密 382 + 明文 47） |
| oversizexl.yaml | ~76 | oversize 源，Http/Shadowsocks 为主 |
| Komeiji6.yaml | ~62 | Komeiji6 源，AnyTLS/Vless |

> 2026-12-25 调整：zhuhaiuk 节点已全部并入 GitHub精选聚合（归档副本移除）；本地台湾节点 4 个实测全部失活，随 tw_nodes.yaml 一起删除。

> 订阅源寿命以小时计，节点失效属正常现象；重跑 	ools/subupdate-auto.ps1 即可刷新。