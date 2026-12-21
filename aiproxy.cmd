@echo off
setlocal
cd /d "%~dp0"
rem aiproxy launcher - finds Python 3.9+, then runs aiproxy.py
rem   no args -> console (web GUI) + core + watchdog
rem   args    -> passthrough: status ^| start ^| start-fast ^| stop ^| restart ^| test ^| check ^| reload ^| env ^| sysproxy status
rem   override-> set AIPROXY_PYTHON to a python.exe path
set "PY="
if exist "%~dp0runtime\python.exe" set "PY="%~dp0runtime\python.exe""
if defined AIPROXY_PYTHON set "PY="%AIPROXY_PYTHON%""
if not defined PY (
  py -3 -c "import sys" >nul 2>nul
  if not errorlevel 1 set "PY=py -3"
)
if not defined PY (
  python -c "import sys" >nul 2>nul
  if not errorlevel 1 set "PY=python"
)
if not defined PY (
  echo [aiproxy] Python 3.9+ not found. Install Python or set AIPROXY_PYTHON.
  pause
  exit /b 1
)
if "%~1"=="" (
  rem 2026-12-18：双击无参数 = 直接起主程序 runtime\webview\aiproxy.exe（WebView2 宿主），
  rem 它自己拉起后端 runtime\aiproxy-core.exe，全程没有 cmd/黑框；下面保留老回退链路。
  if exist "%~dp0runtime\webview\aiproxy.exe" (
    start "" "%~dp0runtime\webview\aiproxy.exe"
    exit /b 0
  )
  set "PYW="
  if exist "%~dp0runtime\aiproxy-core.exe" set "PYW="%~dp0runtime\aiproxy-core.exe""
  if not defined PYW if exist "%~dp0runtime\pythonw.exe" set "PYW="%~dp0runtime\pythonw.exe""
  if defined AIPROXY_PYTHON set "PYW="%AIPROXY_PYTHON%""
  if not defined PYW set "PYW=%PY%"
  start "" %PYW% aiproxy.py gui
  exit /b 0
)
rem args mode: kept OUTSIDE the parentheses block so %ERRORLEVEL% expands at run time (was always 0)
%PY% aiproxy.py %*
if errorlevel 1 echo [aiproxy] exit code %ERRORLEVEL%
endlocal
