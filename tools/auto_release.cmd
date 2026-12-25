@echo off
setlocal
cd /d "%~dp0.."
if not exist logs mkdir logs
netstat -ano | findstr ":7898 " >nul && set HTTPS_PROXY=http://127.0.0.1:7898
netstat -ano | findstr ":7898 " >nul && set HTTP_PROXY=http://127.0.0.1:7898
echo [%date% %time%] auto release start >> logs\release.log
runtime\aiproxy-core.exe aiproxy.py release >> logs\release.log 2>&1
echo [%date% %time%] auto release exit=%errorlevel% >> logs\release.log
endlocal
