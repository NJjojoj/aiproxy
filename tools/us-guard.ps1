# aiproxy US 节点存活守卫（计划任务每 30 分钟调用）
# 规则（Master 2026-12-27）：US 存活 <10 就去补；目标 ≥20。
# 动作：US 告警出现 → POST /api/subupdate 刷新订阅 → 等任务结束 → POST /api/delayall 重新测速 → 记日志。
# 不触发时静默退出，不写日志。
$ErrorActionPreference = 'SilentlyContinue'
$root = 'D:\Apps\aiproxy'
$cfg = Join-Path $root 'config.json'
$log = Join-Path $root 'logs\us-guard.log'
$utf8 = New-Object System.Text.UTF8Encoding $false
$base = 'http://127.0.0.1:7899'

function Log($m) { [System.IO.File]::AppendAllText($log, (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + ' ' + $m + "`r`n", $utf8) }

try { $sec = (([System.IO.File]::ReadAllText($cfg, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json).secret } catch { Log 'FAIL: cannot read config.json'; exit 1 }
if (-not $sec) { Log 'FAIL: no secret'; exit 1 }
function Get-Hdr {
  $h = @{ Authorization = 'Bearer ' + $sec; 'X-AIProxy-Request' = '1' }
  try {
    $html = (Invoke-WebRequest -Uri ($base + '/') -UseBasicParsing -TimeoutSec 10).Content
    $m = [regex]::Match($html, 'name="aiproxy-token" content="([^"]+)"')
    if ($m.Success) { $h['X-AIProxy-Token'] = $m.Groups[1].Value }
  } catch { }
  return $h
}
function Post-Api($path) {
  $h = Get-Hdr
  for ($try = 0; $try -lt 2; $try++) {
    try {
      return Invoke-RestMethod -Uri ($base + $path) -Method Post -Headers $h -ContentType 'application/json' -Body '{}' -TimeoutSec 30
    } catch {
      $code = 0
      try { $code = [int]$_.Exception.Response.StatusCode } catch { }
      if ($try -eq 0 -and $code -eq 403) { $h = Get-Hdr } else { return $null }
    }
  }
  return $null
}
$hdr = Get-Hdr

function Get-Status { try { return Invoke-RestMethod -Uri ($base + '/api/status') -Headers $hdr -TimeoutSec 15 } catch { return $null } }

$st = Get-Status
if (-not $st) { exit 0 }          # 控制台没开，静默跳过
$need = $false
foreach ($a in @($st.alerts)) { if ($a -like '*US 存活节点*') { $need = $true } }
if (-not $need) { exit 0 }        # US 存活 ≥10，不动

$us = ''
try { $us = [string]$st.stats_today.alive_by_region.US } catch {}
Log ('US alert: US=' + $us + ' -> subupdate')

$r1 = Post-Api '/api/subupdate'
if ($r1 -and $r1.started) {
  for ($i = 0; $i -lt 60; $i++) { Start-Sleep -Seconds 2; $s = Get-Status; if ($s -and -not $s.busy) { break } }
  $r2 = Post-Api '/api/delayall'
  if ($r2 -and $r2.started) {
    for ($i = 0; $i -lt 80; $i++) { Start-Sleep -Seconds 3; $s2 = Get-Status; if ($s2 -and -not $s2.busy) { break } }
  }
}
$s3 = Get-Status
$us2 = ''; $still = $false
try { $us2 = [string]$s3.stats_today.alive_by_region.US } catch {}
foreach ($a in @($s3.alerts)) { if ($a -like '*US 存活节点*') { $still = $true } }
Log ('after refresh+delay: US=' + $us2 + ' alert=' + $still)
