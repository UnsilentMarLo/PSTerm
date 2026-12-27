<#
.SYNOPSIS
    Remove the "downloaded from the internet" mark from PSTerm's own files.

.DESCRIPTION
    Windows marks files that came from a browser or a mail, and extracting a downloaded zip passes the mark
    on to every file in it. PowerShell then asks "Do you want to run this script?" or refuses. This removes
    the mark from the files in the folder this script is in - only there, and only when that folder holds
    PSTerm. It changes no PowerShell or Windows setting.

    This script carries the mark itself after a download, so start it like this:

        powershell -ExecutionPolicy Bypass -File "C:\Tools\PSTerm\Unblock-PSTerm.ps1"

    Where a company policy fixes the execution policy, run the one command it consists of by hand instead:

        Get-ChildItem -Recurse -LiteralPath "C:\Tools\PSTerm" | Unblock-File
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$folder = $PSScriptRoot
# Never run over whatever folder the script happens to have been copied to (Downloads, the desktop).
if (-not (Test-Path -LiteralPath (Join-Path $folder 'PSTerm.ps1')) -or -not (Test-Path -LiteralPath (Join-Path $folder 'src\version.txt'))) {
    Write-Host "Nothing was changed: '$folder' is not a PSTerm folder. Keep this script next to PSTerm.ps1." -ForegroundColor Yellow
    exit 1
}

$files = @(Get-ChildItem -LiteralPath $folder -Recurse -File -Force)
$marked = @($files | Where-Object { Get-Item -LiteralPath $_.FullName -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue })
$failed = @()
foreach ($file in $marked) {
    try { Unblock-File -LiteralPath $file.FullName } catch { $failed += $file.FullName }
}

if ($failed.Count) {
    Write-Host "$($failed.Count) file$(if ($failed.Count -ne 1) { 's' }) could not be unblocked:" -ForegroundColor Yellow
    $failed | ForEach-Object { Write-Host "  $_" }
    exit 1
}
Write-Host "Unblocked $($marked.Count) of $($files.Count) files in '$folder'. None are blocked now." -ForegroundColor Green
