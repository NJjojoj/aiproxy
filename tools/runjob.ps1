param([string]$Base = 'http://127.0.0.1:7899', [string]$Op = 'test', [int]$PollSec = 420)
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$hdr = @{ 'X-AIProxy-Request' = '1' }
try {
    $html = (Invoke-WebRequest -Uri ($Base + '/') -UseBasicParsing -TimeoutSec 10).Content
    $m = [regex]::Match($html, 'name="aiproxy-token" content="([^"]+)"')
    if ($m.Success) { $hdr['X-AIProxy-Token'] = $m.Groups[1].Value }
} catch { }
$r = Invoke-WebRequest -Uri ($Base + '/api/' + $Op) -Method Post -Headers $hdr -Body '{}' -ContentType 'application/json' -TimeoutSec 60 -UseBasicParsing
"start: $($r.Content)"
$j = $r.Content | ConvertFrom-Json
if (-not $j.job) { "no job (busy=$($j.busy))"; exit 1 }
$sw = [Diagnostics.Stopwatch]::StartNew()
while ($sw.Elapsed.TotalSeconds -lt $PollSec) {
    Start-Sleep -Seconds 5
    $q = Invoke-RestMethod -Uri ($Base + '/api/job?id=' + $j.job) -TimeoutSec 30
    if ($q.done) { "job done in $([int]$sw.Elapsed.TotalSeconds)s ok=$($q.ok)"; "---- output ----"; $q.output; break }
}
$st = Invoke-RestMethod -Uri ($Base + '/api/status') -TimeoutSec 20
"final: pinned=$($st.pinned) region=$($st.gemini_region) geo=$($st.exit_geo) alive=$($st.nodes_alive)/$($st.nodes_total) bad=$(@($st.bad.PSObject.Properties).Count)"
