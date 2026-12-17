param(
    [Parameter(Mandatory=$true)][string]$Edge,
    [Parameter(Mandatory=$true)][string]$OutDir,
    [Parameter(Mandatory=$true)][string]$WorkDir,
    [string]$Url = 'http://127.0.0.1:7899/',
    [string[]]$Pages = @('home','proxies','rules','subs','check','settings','logs'),
    [int]$TimeoutMs = 6000
)
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
foreach ($pg in $Pages) {
    $png = Join-Path $OutDir ("$pg.png")
    $err = Join-Path $WorkDir ("edge-err-$pg.txt")
    if (Test-Path $png) { Remove-Item $png -Force }
    $args = @(
        '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
        "--user-data-dir=$WorkDir\udd-$pg", '--window-size=1440,960', '--hide-scrollbars',
        "--timeout=$TimeoutMs", "--screenshot=$png",
        '--enable-logging=stderr', '--v=0', '--log-level=0',
        "$Url#$pg"
    )
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $Edge -ArgumentList $args -Wait -PassThru -RedirectStandardError $err -WindowStyle Hidden
    $ms = [int]$sw.Elapsed.TotalMilliseconds
    $size = 0; if (Test-Path $png) { $size = (Get-Item $png).Length }
    $errs = @(); if (Test-Path $err) { $errs = Select-String -Path $err -Pattern 'CONSOLE|SyntaxError|Uncaught' | ForEach-Object { $_.Line.Trim() } }
    "{0,-9} exit={1} {2,6}ms png={3,7}B console={4}" -f $pg, $p.ExitCode, $ms, $size, $errs.Count
    $errs | Select-Object -First 6 | ForEach-Object { "    " + $_ }
}
