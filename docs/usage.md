# 使用与命令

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
