# aiproxy 每日定时重启内核（计划任务调用，无参数，静默运行）
# 动作：POST /api/restart -> 等 job 完成 -> 校验内核运行 / AI 地区锁 / 固定节点 / 7898 代理可用 -> 写日志
# 控制台没开时退回命令行 restart（不依赖控制台）。
$ErrorActionPreference = 'SilentlyContinue'
$root = $env:AIPROXY_ROOT
if (-not $root) {
  $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
  $cand = Split-Path -Parent $scriptDir
  if (Test-Path (Join-Path $cand 'run\config.json')) { $root = $cand }
}
if (-not $root) {
  foreach ($p in @('D:\Apps\aiproxy')) {
    if (Test-Path (Join-Path $p 'run\config.json')) { $root = $p; break }
  }
}
if (-not $root) { $root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path) }
$cfgPath = Join-Path $root 'run\config.json'
$logPath = Join-Path $root 'logs\restart-daily.log'
$utf8 = New-Object System.Text.UTF8Encoding $false
$base = 'http://127.0.0.1:7899'

function Log($msg) {
  $line = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + ' ' + $msg + "`r`n"
  [System.IO.File]::AppendAllText($logPath, $line, $utf8)
}

if (-not (Test-Path $cfgPath)) { Log '失败：找不到 run\config.json'; exit 1 }
try {
  $sec = ([System.IO.File]::ReadAllText($cfgPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json).secret
} catch {
  Log ('失败：解析 run\config.json 出错 :: ' + $_.Exception.Message)
  exit 1
}
if (-not $sec) { Log '失败：run\config.json 里没有 secret'; exit 1 }
$hdr = @{ Authorization = 'Bearer ' + $sec; 'X-AIProxy-Request' = '1' }
try {
  $html = (Invoke-WebRequest -Uri ($base + '/') -UseBasicParsing -TimeoutSec 10).Content
  $m = [regex]::Match($html, 'name="aiproxy-token" content="([^"]+)"')
  if ($m.Success) { $hdr['X-AIProxy-Token'] = $m.Groups[1].Value }
} catch { }

function Get-Status {
  try { return Invoke-RestMethod -Uri ($base + '/api/status') -Headers $hdr -TimeoutSec 15 } catch { return $null }
}

$st0 = Get-Status
if (-not $st0) {
  $py = Join-Path $root 'runtime\python.exe'
  $pyScript = Join-Path $root 'aiproxy.py'
  if ((Test-Path $py) -and (Test-Path $pyScript)) {
    $env:PYTHONIOENCODING = 'utf-8'
    $o = (& $py $pyScript restart 2>&1 | Out-String).Trim()
    Log ('控制台不可达，改用命令行 restart :: ' + ($o -replace "`r?`n", ' / '))
  } else {
    Log '跳过：控制台不可达且找不到命令行入口'
    exit 2
  }
} else {
  $r = $null
  for ($try = 0; $try -lt 2; $try++) {
    try {
      $r = Invoke-RestMethod -Uri ($base + '/api/restart') -Method Post -Headers $hdr -ContentType 'application/json' -Body '{}' -TimeoutSec 30
      break
    } catch {
      $code = 0
      try { $code = [int]$_.Exception.Response.StatusCode } catch { }
      if ($try -eq 0 -and $code -eq 403) {
        try {
          $html = (Invoke-WebRequest -Uri ($base + '/') -UseBasicParsing -TimeoutSec 10).Content
          $m = [regex]::Match($html, 'name="aiproxy-token" content="([^"]+)"')
          if ($m.Success) { $hdr['X-AIProxy-Token'] = $m.Groups[1].Value }
        } catch { }
      } else {
        Log ('失败：/api/restart 调用出错 :: ' + $_.Exception.Message)
        exit 2
      }
    }
  }
  if (-not $r.started) {
    Log ('跳过：任务锁被占用 busy=' + $r.busy)
    exit 0
  }
  $jid = $r.job
  $done = $false
  for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Seconds 2
    try {
      $j = Invoke-RestMethod -Uri ($base + '/api/job?id=' + $jid) -Headers $hdr -TimeoutSec 20
    } catch { continue }
    if ($j.done) {
      $done = $true
      $tail = ($j.out -split "`n") | Where-Object { $_.Trim() -ne '' } | Select-Object -Last 2
      Log ('restart 完成 ok=' + $j.ok + ' job=' + $jid + ' :: ' + ($tail -join ' | '))
      break
    }
  }
  if (-not $done) { Log ('超时：约 120s 未完成 job=' + $jid) }
}

Start-Sleep -Seconds 2
$st = Get-Status
$running = $false
$lockOk = $false
$pinned = ''
if ($st) {
  $running = [bool]$st.running
  $lockOk = [bool]$st.ai_lock_ok
  $pinned = [string]$st.pinned
}
$code = ''
try {
  $code = (& curl.exe -s -o NUL -w '%{http_code}' -x 'http://127.0.0.1:7898' -m 8 'https://www.gstatic.com/generate_204' 2>$null | Out-String).Trim()
} catch { $code = 'ERR' }
$ok = ($running -and $lockOk -and $pinned -ne '' -and $code -eq '204')
Log ('校验 ' + $(if ($ok) { 'OK' } else { 'FAIL' }) + ' running=' + $running + ' ai_lock_ok=' + $lockOk + ' pinned=' + $pinned + ' proxy204=' + $code)
if ($ok) { exit 0 } else { exit 3 }
