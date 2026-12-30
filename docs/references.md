# 借鉴与引用

本工具在选型、交互与规则整理上参考了下列开源项目，特此说明（仅借鉴思路与做法，未直接复制其代码）：

## 内核（直接使用）

| 项目 | 关系 | 说明 |
| --- | --- | --- |
| [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) | 直接作为代理内核（v1.19.35） | 通过其 REST API（`/group/{g}/delay`、`/proxies/{g}` 等）做程序化测速、节点选择与固定；配置以 JSON 发出免去 YAML 依赖 |

## 对标与借鉴的同类客户端 / 工具

| 项目 | 借鉴点 | 未采用的原因 |
| --- | --- | --- |
| [clash-verge-rev/clash-verge-rev](https://github.com/clash-verge-rev/clash-verge-rev) | 订阅管理、规则可编辑、节点选用的交互，以及控制台布局与视觉；首页仪表盘借鉴其卡片划分：流量统计 / 网站测试 / IP 信息 / 内核信息 / 系统信息（验证细节另立「测试」页） | 面向全局翻墙、默认开系统代理 / TUN，取向与「不影响国内网络」相反，未采用其默认行为 |
| [2dust/v2rayN](https://github.com/2dust/v2rayN) | 分流规则独立成文件、可编辑 | 其 GUI 重、多内核，本工具只要 mihomo 单内核 |
| [chen08209/FlClash](https://github.com/chen08209/FlClash) | 轻量、单目录可搬迁 | 未引入 Flutter 运行时 |
| [mihomo-party-org/mihomo-party](https://github.com/mihomo-party-org/mihomo-party) | 同类 mihomo GUI 参考 | 同上，未采用其 Electron 重实现 |
| [SagerNet/sing-box](https://github.com/SagerNet/sing-box) | 新一代内核调研 | 无等价的节点选择 REST API，不适合程序化优选与固定 |
| [MatsuriDayo/nekoray](https://github.com/MatsuriDayo/nekoray) | Qt 客户端参考 | 未采用 Qt 依赖 |
| [sub-store-org/Sub-Store](https://github.com/sub-store-org/Sub-Store) | 多订阅源、URL 与本地文件皆可的订阅管理思路 | 不做订阅转换服务 |

## 规则集来源参考

| 项目 | 用途 |
| --- | --- |
| [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) | AI / 开发者域名规则扩充参考 |
| [ACL4SSR/ACL4SSR](https://github.com/ACL4SSR/ACL4SSR) | 分流规则分类与国内直连分类参考 |
