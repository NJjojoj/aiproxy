# 打包、自更新与发版

## 打包

- 改过 `src/` 后先执行 `python tools/build.py` 重新生成根目录 `aiproxy.py`（`python tools/build.py --check` 可校验一致），再打包。
- 命令：在源码根目录执行 `python aiproxy.py pack`，生成 `dist\aiproxy-<版本>-win-x64.zip` 与 `dist\latest.json`（版本 / 包名 / 下载地址 / sha256 / 大小 / 更新说明）。
- 发版：`python aiproxy.py release` 会把 `latest.json` 等推到 main，并用 `gh release` 把 zip 上传为 GitHub Releases 附件（zip 不入库）；`--no-push` 只打包不推送。
- 自动发版脚本：`tools/auto_release.cmd` 在安装目录调用 `runtime\aiproxy-core.exe aiproxy.py release`，日志写 `logs\release.log`。

### 发布包白名单

`cmd_pack()` 采用显式白名单，只打入分发必需的文件，防止 `tests/`、`报告/`、`docs/shots/`、`.git/`、本地配置与缓存混入发行包：

- 根文件：`aiproxy.py`、`aiproxy.cmd`、`aiproxy.ico`、`_relaunch_console.vbs`、`README.md`、`CHANGELOG.md`、`交付说明.md`、`tw_nodes.yaml`（存在时）。
- `src/` 与 `tools/build.py` 是仓库内源码/构建脚本，不随发行包分发；发行包只带生成的单文件 `aiproxy.py`。
- 文档：`docs/*.md`（不含 `docs/shots/` 截图）。
- 目录：`rules/`、`web/`、`runtime/`、`bin/`（整目录，跳过 `.WebView2`、`__pycache__`、`*.pyc`、`*.bak*`、`*.old-*`）。
- `tools/` 白名单：`auto_release.cmd`、`make_icon.py`、`reselect.ps1`、`restart-core-daily.ps1`、`runjob.ps1`、`rv_sync.py`、`shoot.ps1`、`smoke_test.py`、`subupdate-auto.ps1`、`subupdate-auto6h.ps1`、`ur_ensure.py`、`ur_sync.py`、`us-guard.ps1`、`uihost/UiHost.cs`、`uihost/shot.cs`。

## 自更新

- 客户端读取根目录 `latest.json`，比对版本后下载更新包（校验 sha256），只覆盖程序文件与 `web/`、`tools/`，不碰配置、订阅、规则、内核与运行时；旧版自动备份，失败时恢复旧文件并删除本次新增文件。
- 更新完成后自动刷新一次订阅并热重载（新版改过源列表时不用再手动点）；更新判定改为版本比较，本地比仓库新时不再把降级当更新。
- 自更新清单优先取新鲜 raw，避免 CDN 缓存旧版误报降级。
- 发行包排除 WebView2 运行缓存与 `__pycache__`（1.1.3 起）。
