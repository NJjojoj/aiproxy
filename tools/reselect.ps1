param(
    [string]$Base = 'http://127.0.0.1:7899',
    [string]$MagpieProviders = 'C:\Users\段\.config\magpie\providers.json',
    [switch]$NoKey,
    [int]$PollSec = 400
)
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$Hdr = @{ 'X-AIProxy-Request' = '1' }
try {
    $html = (Invoke-WebRequest -Uri ($Base + '/') -UseBasicParsing -TimeoutSec 10).Content
    $m = [regex]::Match($html, 'name="aiproxy-token" content="([^"]+)"')
    if ($m.Success) { $Hdr['X-AIProxy-Token'] = $m.Groups[1].Value }
} catch { }
function Post($path, $obj) {
    $j = $obj | ConvertTo-Json -Compress -Depth 5
    $r = Invoke-WebRequest -Uri ($Base + $path) -Method Post -Headers $Hdr -Body ([System.Text.Encoding]::UTF8.GetBytes($j)) -ContentType 'application/json; charset=utf-8' -TimeoutSec 60 -UseBasicParsing
    if ($r.Content) { return ($r.Content | ConvertFrom-Json) }
    return $null
}
# 1. 可选：把 magpie 里已有的 Gemini key 交给 aiproxy（只在本机用于出口地区精确验证）
if (-not $NoKey) {
    $key = ''
    if (Test-Path $MagpieProviders) {
        $j = [System.IO.File]::ReadAllText($MagpieProviders) | ConvertFrom-Json
        $key = ($j.providers | Where-Object { $_.id -eq 'google' } | Select-Object -First 1).key
    }
    if ($key) {
        $r = Post '/api/settings' @{ gemini_key = $key }
        "gemini_key set via /api/settings: ok=$($r.ok) len=$($key.Length)"
    } else { "no gemini key found in magpie config" }
}
# 2. 重载规则（ip-api.com 放行）
$rl = Post '/api/reload' @{}
"reload: " + ($rl | ConvertTo-Json -Compress -Depth 3)
Start-Sleep -Seconds 2
$st = Invoke-RestMethod -Uri ($Base + '/api/status') -TimeoutSec 20
"status: running=$($st.running) rules=$($st.rules_count) key_set=$($st.settings.gemini_key_set) busy=[$($st.busy)]"
# 3. 智能优选
$t = Post '/api/test' @{}
"test: " + ($t | ConvertTo-Json -Compress)
$id = $t.job
if ($id) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $PollSec) {
        Start-Sleep -Seconds 5
        $j = Invoke-RestMethod -Uri ($Base + '/api/job?id=' + $id) -TimeoutSec 20
        if ($j.done) { "job done in $([int]$sw.Elapsed.TotalSeconds)s ok=$($j.ok)"; "---- output ----"; $j.output; break }
    }
}
$st = Invoke-RestMethod -Uri ($Base + '/api/status') -TimeoutSec 20
"final: pinned=$($st.pinned) selected=$($st.selected) region=$($st.gemini_region) geo=$($st.exit_geo) alive=$($st.nodes_alive)/$($st.nodes_total) bad=$(@($st.bad.PSObject.Properties).Count)"
