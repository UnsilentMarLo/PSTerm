# The program files joined into one (build\New-PSTermProgramFile.ps1), which a release starts from.
# Dot-sourced by Run-PluginTests.ps1: the point that matters most is what a plugin's worker is handed.

Write-Host "`nThe joined program file" -ForegroundColor Yellow

$joinedCopy = Join-Path $sandbox 'joined'
[void](New-Item -ItemType Directory -Path $joinedCopy -Force)
Copy-Item -LiteralPath (Join-Path $root 'PSTerm.ps1') -Destination $joinedCopy
Copy-Item -LiteralPath (Join-Path $root 'src') -Destination $joinedCopy -Recurse
$joinedShell = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName

# Loads the copy as PSTerm.ps1 does, one by one or from the joined file, and says what came of it.
$joinedProbe = Join-Path $sandbox 'probe.ps1'
Set-Content -LiteralPath $joinedProbe -Encoding ASCII -Value @'
param([string]$Root, [string]$Copy, [switch]$Joined, [switch]$Nameless)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. (Join-Path $Copy 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $Root
$script:PSTermProgramLoaded = $false
$global:PSTermSourceRoot = Join-Path $Copy 'src'
if ($Nameless) { . ([scriptblock]::Create([System.IO.File]::ReadAllText((Join-Path $Copy 'src\program.ps1')))) }
elseif ($Joined) { . (Join-Path $Copy 'src\program.ps1') }
else {
    foreach ($match in [regex]::Matches((Get-Content -Raw -LiteralPath (Join-Path $Copy 'PSTerm.ps1')), '(?m)^\s*\. \(Get-PSTermProgramScript ''src\\([^'']+\.ps1)''\)')) {
        if ($match.Groups[1].Value -notin 'Bootstrap.ps1', 'program.ps1') { . (Join-Path $Copy ('src\' + $match.Groups[1].Value)) }
    }
}
"LOADED $script:PSTermProgramLoaded"
if ($Joined -and -not $script:PSTermProgramLoaded) { return }
"FOLDER $(Get-PSTermSourceFolder)"
Get-ChildItem Function:\ | Where-Object { $_.ScriptBlock.File -and $_.ScriptBlock.File.StartsWith($Copy) } | ForEach-Object { "F $($_.Name)" }
Get-PSTermWorkerFunctions | ForEach-Object { "W $($_.Name)" }
"NAMED $(@(Get-ChildItem Function:\ | Where-Object { $_.Name -like '*PSTerm*' -and $_.ScriptBlock.File -like '*program.ps1' }).Count)"
# A worker made as a plugin run makes it: its functions have to find the src folder by themselves.
$runspace = [runspacefactory]::CreateRunspace((New-PSTermWorkerState))
$runspace.Open()
$worker = [powershell]::Create(); $worker.Runspace = $runspace
"WORKER $($worker.AddScript('Get-PSTermVersion; (Get-PSTermDriver -Name arista-eos).name').Invoke() -join ' ')"
$worker.Dispose(); $runspace.Dispose()
'@

function Invoke-JoinedProbe {
    param([switch]$Joined, [switch]$Nameless)
    $more = @(); if ($Joined) { $more = @('-Joined') }
    if ($Nameless) { $more = @('-Joined', '-Nameless') }
    $out = @(& $joinedShell -NoProfile -ExecutionPolicy Bypass -File $joinedProbe -Root $root -Copy $joinedCopy @more 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0 -or -not ($out -match '^LOADED ')) { throw "the probe failed: $($out -join ' | ')" }
    $out
}

$joinedMade = & (Join-Path $root 'build\New-PSTermProgramFile.ps1') -Root $joinedCopy

Test-Case 'loaded from one file, a plugin worker gets the same functions as loaded one by one' {
    $single = @(Invoke-JoinedProbe)
    $one = @(Invoke-JoinedProbe -Joined)
    Assert-True ($one -contains 'LOADED True') 'the joined file was not used'
    foreach ($kind in 'F', 'W', 'FOLDER') {
        $a = @($single | Where-Object { $_ -like "$kind *" } | Sort-Object)
        $b = @($one | Where-Object { $_ -like "$kind *" } | Sort-Object)
        Assert-True ($a.Count -gt 0) "nothing of kind $kind"
        Assert-Equal ($a -join ';') ($b -join ';') "($kind)"
    }
    $worker = @($one | Where-Object { $_ -like 'W *' })
    Assert-True ($worker -contains 'W Invoke-PSTermCommand') 'the device functions are missing'
    foreach ($name in 'Save-PSTermProfiles', 'Import-PSTermProfiles', 'Set-PSTermCredential', 'Save-PSTermSettings', 'New-PSTermMainWindow', 'Install-PSTermUpdate', 'Resolve-PSTermDeviceLogin') {
        Assert-True ($worker -notcontains "W $name") "a plugin worker is handed $name"
    }
}

Test-Case 'loaded without a file name, as from a share, it works the same and nothing names the file' {
    $single = @(Invoke-JoinedProbe)
    $nameless = @(Invoke-JoinedProbe -Nameless)
    Assert-True ($nameless -contains 'LOADED True') 'the joined file was not used'
    Assert-True ($nameless -contains 'NAMED 0') (@($nameless -like 'NAMED *') -join '')
    foreach ($kind in 'W', 'FOLDER', 'WORKER') {
        $a = @($single | Where-Object { $_ -like "$kind *" } | Sort-Object)
        $b = @($nameless | Where-Object { $_ -like "$kind *" } | Sort-Object)
        Assert-True ($a.Count -gt 0) "nothing of kind $kind"
        Assert-Equal ($a -join ';') ($b -join ';') "($kind)"
    }
    Assert-True (@($nameless -like 'WORKER *')[0] -match '^WORKER \d+\.\d+\.\d+ \S') @($nameless -like 'WORKER *')[0]
    $env:PSTERM_AS_SHARE = '1'
    try {
        $out = @(& $joinedShell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $joinedCopy 'PSTerm.ps1') -NoWindow 2>&1 | ForEach-Object { "$_" })
        Assert-Equal 0 $LASTEXITCODE ($out -join ' | ')
        Assert-True ($out -match '^Program files\s*: from one file') ($out -join ' | ')
    }
    finally { $env:PSTERM_AS_SHARE = $null }
}

Test-Case 'the start opens none of the files that are joined' {
    $locks = New-Object System.Collections.Generic.List[System.IO.FileStream]
    try {
        $names = @([regex]::Matches((Get-Content -Raw -LiteralPath $joinedMade.Path), '(?m)^#region joined: (\S+)') | ForEach-Object { $_.Groups[1].Value })
        Assert-Equal $joinedMade.Files $names.Count
        foreach ($name in $names) { $locks.Add([System.IO.File]::Open((Join-Path (Join-Path $joinedCopy 'src') $name), 'Open', 'Read', 'None')) }
        $out = @(& $joinedShell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $joinedCopy 'PSTerm.ps1') -NoWindow 2>&1 | ForEach-Object { "$_" })
        Assert-Equal 0 $LASTEXITCODE ($out -join ' | ')
        Assert-True ($out -match '^Program files\s*: from one file') ($out -join ' | ')
    }
    finally { foreach ($lock in $locks) { $lock.Dispose() } }
}

Test-Case 'the joined file steps aside when a file beside it has changed' {
    Add-Content -LiteralPath (Join-Path $joinedCopy 'src\Ui\Theme.ps1') -Value '# changed'
    Assert-True ((Invoke-JoinedProbe -Joined) -contains 'LOADED False') 'a stale joined file was used'
    $out = @(& $joinedShell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $joinedCopy 'PSTerm.ps1') -NoWindow 2>&1 | ForEach-Object { "$_" })
    Assert-True ($out -match '^Program files\s*: one by one') ($out -join ' | ')
}

Test-Case 'the core is copied from src\Core.zip when it holds the listed files, else file by file' {
    $sources = @(Get-PSTermCoreSources -Root $joinedCopy)
    $listed = @(Get-ChildItem -LiteralPath (Join-Path $joinedCopy 'src\Core') -Filter '*.cs' -Recurse -File | Sort-Object FullName)
    Assert-Equal (($listed | ForEach-Object { $_.FullName }) -join ';') (($sources | ForEach-Object { $_.FullName }) -join ';') 'the listing'
    $locks = @($sources | ForEach-Object { [System.IO.File]::Open($_.FullName, 'Open', 'Read', 'None') })
    try { $copies = @(Copy-PSTermCoreSources -Sources $sources -Root $joinedCopy -Folder (Join-Path $sandbox 'core-zip')) }
    finally { foreach ($lock in $locks) { $lock.Dispose() } }    # locked above: they came from the zip
    Assert-Equal $sources.Count $copies.Count
    for ($i = 0; $i -lt $copies.Count; $i++) { Assert-Equal (Get-FileHash -LiteralPath $sources[$i].FullName).Hash (Get-FileHash -LiteralPath $copies[$i]).Hash $copies[$i] }

    Add-Content -LiteralPath $sources[0].FullName -Value '// changed'
    $sources = @(Get-PSTermCoreSources -Root $joinedCopy)
    $copies = @(Copy-PSTermCoreSources -Sources $sources -Root $joinedCopy -Folder (Join-Path $sandbox 'core-files'))
    Assert-True ((Get-Content -Raw -LiteralPath $copies[0]) -match '// changed') 'a stale zip was used'
}

Test-Case 'the start works with the module path of PowerShell 7, which Windows PowerShell cannot use' {
    # What Windows PowerShell inherits from a PowerShell 7 window: a security module made for the other edition.
    $fake = Join-Path $sandbox 'modules\Microsoft.PowerShell.Security'
    [void](New-Item -ItemType Directory -Path $fake -Force)
    Set-Content -LiteralPath (Join-Path $fake 'Microsoft.PowerShell.Security.psd1') -Value @'
@{ GUID = 'a94c8c7e-9810-47c0-b8af-65089c13a35a'; ModuleVersion = '7.0.0.0'; CompatiblePSEditions = @('Core'); PowerShellVersion = '3.0'
   RequiredAssemblies = 'Missing.dll'; CmdletsToExport = 'Get-ExecutionPolicy'; FunctionsToExport = @(); AliasesToExport = @() }
'@
    $before = $env:PSModulePath
    $env:PSModulePath = (Split-Path -Parent $fake) + ';' + $before
    try { $out = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $joinedCopy 'PSTerm.ps1') -NoWindow 2>&1 | ForEach-Object { $_ }) }
    finally { $env:PSModulePath = $before }
    Assert-Equal 0 $LASTEXITCODE ($out -join ' | ')
}
