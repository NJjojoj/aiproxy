# aiproxy 订阅自动更新（计划任务调用，无参数，静默运行）
# 读本机 config.json 的 secret -> POST /api/subupdate -> 轮询 job -> 追加一行 UTF-8 日志 -> 保活自愈
#
# 2026-12-22 修复：
#   1. 轮询完成判定原为 `if (-not $j.running)`，但 /api/job 返回的 job 对象字段是
#      id/op/out/done/ok/t0/t1 —— 根本没有 running 字段。原判断恒为真，脚本 sleep 5s 后
#      就提前退出（日志里大量「完成 ok= ::」空输出），subupdate 还在跑就去探测出口，
#      导致假 FAIL（如 2026-12-22 02:04 的 curl 35 TLS 报错）。现改为 `if ($j.done)`。
#   2. 轮询改为 3s 一次、最多 400s；job 输出为实时增长的日志，取最后 3 行非空行。
#   3. 只有 subupdate 真正成功（ok=true）才跑保活 ur_ensure.py；失败/超时则跳过保活并如实记失败。
#   4. secret 从 run\config.json 读（与 mihomo 控制器同源），用 ReadAllText+UTF8 显式解码，
#      避免 PowerShell 5.1 默认 ANSI 读取导致 JSON 解析失败。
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
$logPath = Join-Path $root 'logs\subupd.log'
$utf8 = New-Object System.Text.UTF8Encoding $false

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
  $html = (Invoke-WebRequest -Uri 'http://127.0.0.1:7899/' -UseBasicParsing -TimeoutSec 10).Content
  $m = [regex]::Match($html, 'name="aiproxy-token" content="([^"]+)"')
  if ($m.Success) { $hdr['X-AIProxy-Token'] = $m.Groups[1].Value }
} catch { }
$body = [System.Text.Encoding]::UTF8.GetBytes('{}')

$r = $null
for ($try = 0; $try -lt 2; $try++) {
  try {
    $r = Invoke-RestMethod -Uri 'http://127.0.0.1:7899/api/subupdate' -Method Post -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 30
    break
  } catch {
    $code = 0
    try { $code = [int]$_.Exception.Response.StatusCode } catch { }
    if ($try -eq 0 -and $code -eq 403) {
      try {
        $html = (Invoke-WebRequest -Uri 'http://127.0.0.1:7899/' -UseBasicParsing -TimeoutSec 10).Content
        $m = [regex]::Match($html, 'name="aiproxy-token" content="([^"]+)"')
        if ($m.Success) { $hdr['X-AIProxy-Token'] = $m.Groups[1].Value }
      } catch { }
    } else {
      Log ('失败：接口不可达（控制台没开？）:: ' + $_.Exception.Message)
      exit 2
    }
  }
}

if (-not $r.started) { Log ('跳过：任务锁被占用 busy=' + $r.busy); exit 0 }
$jid = $r.job
$code = $null
$jobOk = $null
for ($i = 0; $i -lt 134; $i++) {
  Start-Sleep -Seconds 3
  try {
    $j = Invoke-RestMethod -Uri ('http://127.0.0.1:7899/api/job?id=' + $jid) -Headers $hdr -TimeoutSec 20
  } catch { continue }
  # job 字段：id/op/out/done/ok/t0/t1 —— 完成看 done，不存在 running 字段
  if ($j.done) {
    $tail = ($j.out -split "`n") | Where-Object { $_.Trim() -ne '' } | Select-Object -Last 3
    Log ('完成 ok=' + $j.ok + ' job=' + $jid + ' :: ' + ($tail -join ' | '))
    $jobOk = $j.ok
    $code = 0
    break
  }
}
if ($code -eq $null) {
  Log ('超时：约 400s 未完成 job=' + $jid)
  $code = 3
}

# 订阅刷新后保活（2026-12-22 加；同日改策略）：重载会把 AI 组的选择打回订阅默认节点，
# 这里调 ur_ensure.py：同步/重建 URnetwork hosted 备用节点，把 AI 组钉到具体美国节点
# 🇺🇸 US Dallas 101ms #133（不是会漂移的 AI-US URLTest 池，也不是会轮换 IP 的 hosted），
# 系统代理交回 aiproxy，并实测出口必须是 loc=US（Muse 桌面端只认稳定的美国出口 IP）。
# 只有 subupdate 确实成功才做保活：更新还没完成时去探测出口会得到假 FAIL。
if ($code -eq 0 -and $jobOk -eq $true) {
  $py = 'D:\Apps\Python313\python.exe'
  $ens = Join-Path $root 'tools\ur_ensure.py'
  if (-not (Test-Path $ens)) {
    Log '保活失败：找不到 tools\ur_ensure.py'
  } elseif (-not (Test-Path $py)) {
    Log '保活失败：找不到 python'
  } else {
    $env:PYTHONIOENCODING = 'utf-8'
    try {
      $o = (& $py $ens 2>&1 | Out-String).Trim()
      if ($o -eq '') { $o = '(无输出)' }
      Log ('保活 :: ' + ($o -replace "`r?`n", ' / '))
      if ($o -notmatch 'loc=US' -or $o -match 'FAIL|not_us|create_failed|fallback_ur_pin|pin_node_missing') {
        Log ('保活警告：AI 组可能未钉在美国节点或出口不是 US，请检查 :: ' + ($o -replace "`r?`n", ' / '))
      }
    } catch {
      Log ('保活异常：' + $_.Exception.Message)
    }
  }
} else {
  Log ('跳过保活：subupdate 未成功（code=' + $code + ' ok=' + $jobOk + '），避免在热重载期间误判出口')
}
exit $code
