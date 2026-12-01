<#
.SYNOPSIS
    Checks the layout at several display scalings: for each one a process of its own builds the windows with the
    text size multiplied (PSTERM_UI_SCALE, the way Windows hands out a larger font at 125, 150, ... percent), and
    reports captions that do not fit their control and windows larger than the screen.

.PARAMETER Scale
    The factors to try. Default 1.0, 1.25, 1.5, 1.75, 2.0, 2.5.

.PARAMETER ShotFolder
    Also save a picture of every window at every scale there.

.EXAMPLE
    powershell -NoProfile -File tests\Run-DpiTests.ps1
#>
[CmdletBinding()]
param([string]$Scale = '1.0,1.25,1.5,1.75,2.0,2.5', [string]$ShotFolder = '')

Set-StrictMode -Version Latest
$probe = Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'DpiProbe.ps1'
$exe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
if ($ShotFolder -and -not (Test-Path -LiteralPath $ShotFolder)) { New-Item -ItemType Directory -Path $ShotFolder -Force | Out-Null }

$failed = 0
Write-Host "`nPSTerm display scaling tests" -ForegroundColor Cyan
Write-Host ("-" * 60)
foreach ($s in ($Scale -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
    $env:PSTERM_UI_SCALE = $s
    $probeArgs = @('-NoProfile', '-STA', '-File', $probe)
    if ($ShotFolder) { $probeArgs += @('-ShotFolder', $ShotFolder) }
    $lines = @(& $exe @probeArgs 2>&1 | ForEach-Object { [string]$_ })
    Remove-Item Env:\PSTERM_UI_SCALE
    $results = @()
    $errors = @()
    foreach ($l in $lines) {
        if ($l.StartsWith('{')) { try { $results += ($l | ConvertFrom-Json) } catch { $errors += $l } } elseif ($l.Trim()) { $errors += $l }
    }
    $problems = @()
    if ($results.Count -lt 4) { $problems += "only $($results.Count) windows were reported ($($errors -join ' / '))" }
    foreach ($r in $results) {
        if (-not $r.FitsScreen) { $problems += "$($r.Window) is $($r.Width)x$($r.Height), larger than the screen" }
        foreach ($c in @($r.Clipped)) { if ($c) { $problems += "$($r.Window): $c" } }
    }
    if ($problems.Count -eq 0) { Write-Host ("  PASS  scale {0}: {1} windows, nothing cut off" -f $s, $results.Count) -ForegroundColor DarkGreen }
    else { $failed++; Write-Host ("  FAIL  scale {0}" -f $s) -ForegroundColor Red; foreach ($p in $problems) { Write-Host "        $p" -ForegroundColor Red } }
}
Write-Host ("-" * 60)
if ($failed -eq 0) { Write-Host 'All scales passed.' -ForegroundColor Green; exit 0 }
Write-Host "$failed scale(s) FAILED." -ForegroundColor Red
exit 1
