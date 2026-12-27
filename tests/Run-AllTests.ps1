<#
.SYNOPSIS
    Run every PSTerm test suite.

.DESCRIPTION
    Runs each suite in its own PowerShell process. That matters: the native core
    is compiled into the process and cannot be unloaded, so sharing one process
    between suites would hide a bug in the compile-and-cache path.

.PARAMETER BothEditions
    Also run everything under the other PowerShell edition, if it is installed.
    The core compiles against different reference assemblies on each, so a change
    can easily build on one and not the other.

.EXAMPLE
    powershell -NoProfile -File tests\Run-AllTests.ps1 -BothEditions
#>
[CmdletBinding()]
param(
    [switch]$BothEditions,
    # Only these suites (by name), for a CI machine that has no desktop for the Window suite.
    [string[]]$Only
)

Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$suites = @(
    @{ Name = 'Core';        Path = Join-Path $PSScriptRoot 'Run-Tests.ps1' }
    @{ Name = 'Profiles';    Path = Join-Path $PSScriptRoot 'Run-ProfileTests.ps1' }
    @{ Name = 'Integration'; Path = Join-Path $PSScriptRoot 'Run-IntegrationTests.ps1' }
    @{ Name = 'Device';      Path = Join-Path $PSScriptRoot 'Run-DeviceTests.ps1' }
    @{ Name = 'Plugins';     Path = Join-Path $PSScriptRoot 'Run-PluginTests.ps1' }
    @{ Name = 'Rollout';     Path = Join-Path $PSScriptRoot 'Run-RolloutTests.ps1' }
    @{ Name = 'Transfer';    Path = Join-Path $PSScriptRoot 'Run-TransferTests.ps1' }
    @{ Name = 'Tftp';        Path = Join-Path $PSScriptRoot 'Run-TftpTests.ps1' }
    # Builds the windows at several display scalings; needs a desktop.
    @{ Name = 'Display';     Path = Join-Path $PSScriptRoot 'Run-DpiTests.ps1' }
    # Builds and drives the real window, so it needs a desktop and an STA thread.
    @{ Name = 'Window';      Path = Join-Path $PSScriptRoot 'Run-UiTests.ps1'; Sta = $true }
)

function Get-Hosts {
    $result = @()
    $windowsPowerShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $windowsPowerShell) {
        $result += @{ Name = 'Windows PowerShell 5.1'; Exe = $windowsPowerShell }
    }
    $pwsh = (Get-Command pwsh -ErrorAction SilentlyContinue)
    if ($pwsh) { $result += @{ Name = 'PowerShell 7'; Exe = $pwsh.Source } }
    $result
}

# `powershell -File a.ps1 -Only A,B` passes one string, so split it.
if ($Only) { $Only = @($Only | ForEach-Object { $_ -split ',' }) }
if ($Only) { $suites = @($suites | Where-Object { $Only -contains $_.Name }) }

$hosts = if ($BothEditions) { Get-Hosts } else {
    @(@{ Name = "$($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)"
         Exe  = (Get-Process -Id $PID).Path })
}

$failed = 0
$ran = 0

foreach ($h in $hosts) {
    Write-Host ""
    Write-Host ("=" * 64) -ForegroundColor Cyan
    Write-Host " $($h.Name)" -ForegroundColor Cyan
    Write-Host ("=" * 64) -ForegroundColor Cyan

    foreach ($suite in $suites) {
        $ran++
        $hostArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass')
        if ($suite.ContainsKey('Sta')) { $hostArgs += '-STA' }
        # Kept, not thrown away: a failure that does not happen again on a second run would otherwise stay nameless.
        $output = @(& $h.Exe @hostArgs -File $suite.Path 2>&1 | ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE

        if ($code -eq 0) {
            Write-Host ("  {0,-14} PASS" -f $suite.Name) -ForegroundColor Green
        }
        else {
            $failed++
            Write-Host ("  {0,-14} FAIL  (exit {1})" -f $suite.Name, $code) -ForegroundColor Red
            # Each failed case with the lines that say why; a suite that died without one shows how it ended.
            $shown = @($output | Select-String -CaseSensitive -Pattern '^\s*FAIL' -Context 0, 2 | ForEach-Object { $_.Line; $_.Context.PostContext })
            if (-not $shown.Count) { $shown = @($output | Select-Object -Last 15) }
            foreach ($line in $shown) { Write-Host "      $line" -ForegroundColor Red }
        }
    }
}

Write-Host ""
Write-Host ("=" * 64)
if ($failed -eq 0) {
    Write-Host "All $ran suite run(s) passed." -ForegroundColor Green
    exit 0
}
Write-Host "$failed of $ran suite run(s) FAILED." -ForegroundColor Red
exit 1
