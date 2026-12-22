@echo off
rem AFS 走 aiproxy（7898）启动器 · 只设进程级环境变量，不改 AFS 本体、不开 TUN、不动系统设置
set "HTTPS_PROXY=http://127.0.0.1:7898"
set "HTTP_PROXY=http://127.0.0.1:7898"
set "ALL_PROXY=http://127.0.0.1:7898"
set "NO_PROXY=localhost,127.0.0.1,::1"
start "" "D:\Apps\AFS\AFS.exe" --proxy-server=127.0.0.1:7898