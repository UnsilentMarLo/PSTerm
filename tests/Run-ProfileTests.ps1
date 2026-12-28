<#
.SYNOPSIS
    Tests for the profile store, v1 migration and quick-connect parsing.

.DESCRIPTION
    These cover the PowerShell half of PSTerm - everything that is not in the
    data path. The migration tests matter most: they are what stops an existing
    v1 profiles.json turning into a pile of empty connections.

.EXAMPLE
    powershell -NoProfile -File tests\Run-ProfileTests.ps1
#>
[CmdletBinding()]
param([switch]$FailFast)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $root
. (Join-Path $root 'src\Settings.ps1')
. (Join-Path $root 'src\Secrets.ps1')
. (Join-Path $root 'src\Profiles.ps1')
. (Join-Path $root 'src\Store.ps1')
. (Join-Path $root 'src\Connect.ps1')
. (Join-Path $root 'src\Device.ps1')
. (Join-Path $root 'src\Highlights.ps1')
. (Join-Path $root 'src\PasteGuard.ps1')
. (Join-Path $root 'src\Snippets.ps1')
. (Join-Path $root 'src\Workspaces.ps1')
. (Join-Path $root 'src\Reconnect.ps1')
. (Join-Path $root 'src\Broadcast.ps1')
Add-Type -AssemblyName System.Drawing

$script:Passed = 0
$script:Failed = 0
$script:Failures = New-Object System.Collections.Generic.List[string]

function Test-Case {
    param([string]$Name, [scriptblock]$Body)
    try { & $Body; $script:Passed++; Write-Host "  PASS  $Name" -ForegroundColor DarkGreen }
    catch {
        $script:Failed++
        $msg = "  FAIL  $Name`n        $($_.Exception.Message)"
        $script:Failures.Add($msg); Write-Host $msg -ForegroundColor Red
        if ($FailFast) { throw }
    }
}
function Assert-Equal { param($Expected, $Actual, [string]$Because='')
    if ($Expected -ne $Actual) { throw "expected '$Expected' but got '$Actual' $Because" } }
function Assert-True { param([bool]$Condition, [string]$Because='')
    if (-not $Condition) { throw "expected true: $Because" } }

# A scratch install root per run, so nothing touches the real profile store.
$sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-profiles-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $sandbox 'Profiles') -Force | Out-Null
# The keys a master password leaves on a PC stay in the sandbox too.
$env:PSTERM_KEY_FOLDER = Join-Path $sandbox 'keys'

Write-Host "`nPSTerm profile and connection tests" -ForegroundColor Cyan
Write-Host ("-" * 60)

try {

# ------------------------------------------------------- quick connect ------

Write-Host "`nQuick-connect parsing" -ForegroundColor Yellow

Test-Case 'user@host becomes an SSH profile on port 22' {
    $p = ConvertFrom-PSTermQuickConnect -Text 'admin@core-sw1'
    Assert-Equal 'SSH' $p.type
    Assert-Equal 'core-sw1' $p.ssh.host
    Assert-Equal 'admin' $p.ssh.user
    Assert-Equal 22 $p.ssh.port
}

Test-Case 'host:port sets the port' {
    $p = ConvertFrom-PSTermQuickConnect -Text 'jump.example.net:2222'
    Assert-Equal 'jump.example.net' $p.ssh.host
    Assert-Equal 2222 $p.ssh.port
    Assert-Equal '' $p.ssh.user
}

Test-Case 'a full ssh command line is accepted' {
    $p = ConvertFrom-PSTermQuickConnect -Text 'ssh ops@rtr1 -p 2022'
    Assert-Equal 'rtr1' $p.ssh.host
    Assert-Equal 'ops' $p.ssh.user
    Assert-Equal 2022 $p.ssh.port
}

Test-Case 'unknown ssh flags are ignored rather than breaking the parse' {
    # ssh.exe still reads ~/.ssh/config, so dropping extras here is safe.
    $p = ConvertFrom-PSTermQuickConnect -Text 'ssh -4 -C admin@sw9'
    Assert-Equal 'sw9' $p.ssh.host
    Assert-Equal 'admin' $p.ssh.user
}

Test-Case 'telnet with and without a port' {
    $a = ConvertFrom-PSTermQuickConnect -Text 'telnet console.lab'
    Assert-Equal 'Telnet' $a.type
    Assert-Equal 'console.lab' $a.telnet.host
    Assert-Equal 23 $a.telnet.port

    $b = ConvertFrom-PSTermQuickConnect -Text 'telnet termserv 2004'
    Assert-Equal 2004 $b.telnet.port
}

Test-Case 'COM port with and without a baud rate' {
    $a = ConvertFrom-PSTermQuickConnect -Text 'COM3'
    Assert-Equal 'Serial' $a.type
    Assert-Equal 'COM3' $a.serial.portName
    Assert-Equal 9600 $a.serial.baudRate

    $b = ConvertFrom-PSTermQuickConnect -Text 'com12:115200'
    Assert-Equal 'COM12' $b.serial.portName
    Assert-Equal 115200 $b.serial.baudRate
}

Test-Case 'shell names open a local session' {
    foreach ($name in @('cmd', 'powershell', 'pwsh', 'wsl', 'bash')) {
        $p = ConvertFrom-PSTermQuickConnect -Text $name
        Assert-Equal 'Shell' $p.type "for '$name'"
        Assert-True ([bool]$p.shell.commandLine) "command line for '$name'"
    }
}

Test-Case 'empty or nonsense input returns nothing rather than a bad profile' {
    Assert-Equal $null (ConvertFrom-PSTermQuickConnect -Text '')
    Assert-Equal $null (ConvertFrom-PSTermQuickConnect -Text '   ')
    Assert-Equal $null (ConvertFrom-PSTermQuickConnect -Text 'two words here')
}

# ------------------------------------------------------------ store ---------

Write-Host "`nProfile store" -ForegroundColor Yellow

Test-Case 'a fresh install creates a usable store' {
    $store = Import-PSTermProfiles -Root $sandbox
    Assert-Equal 2 $store.version
    Assert-True (@($store.profiles).Count -gt 0) 'should seed some starter profiles'
}

Test-Case 'profiles round-trip through disk' {
    $store = Import-PSTermProfiles -Root $sandbox
    $p = New-PSTermProfile -Name 'round-trip' -Type 'SSH'
    $p.ssh.host = 'rt.example'
    $p.folder = 'Lab/Core'
    Set-PSTermProfile -Store $store -Profile $p | Out-Null
    Save-PSTermProfiles -Root $sandbox -Store $store

    $reloaded = Import-PSTermProfiles -Root $sandbox
    $found = Get-PSTermProfileByName -Store $reloaded -Name 'round-trip'
    Assert-True ([bool]$found) 'profile should survive a save and reload'
    Assert-Equal 'rt.example' $found.ssh.host
    Assert-Equal 'Lab/Core' $found.folder
}

Test-Case 'saving an existing profile replaces rather than duplicates it' {
    $store = Import-PSTermProfiles -Root $sandbox
    $p = Get-PSTermProfileByName -Store $store -Name 'round-trip'
    $p.ssh.host = 'changed.example'
    Set-PSTermProfile -Store $store -Profile $p | Out-Null
    Save-PSTermProfiles -Root $sandbox -Store $store

    $reloaded = Import-PSTermProfiles -Root $sandbox
    $matches = @(@($reloaded.profiles) | Where-Object { $_.name -eq 'round-trip' })
    Assert-Equal 1 $matches.Count 'there should be exactly one'
    Assert-Equal 'changed.example' $matches[0].ssh.host
}

Test-Case 'deleting removes the profile' {
    $store = Import-PSTermProfiles -Root $sandbox
    $p = Get-PSTermProfileByName -Store $store -Name 'round-trip'
    Remove-PSTermProfile -Store $store -Id $p.id | Out-Null
    Save-PSTermProfiles -Root $sandbox -Store $store
    $reloaded = Import-PSTermProfiles -Root $sandbox
    Assert-Equal $null (Get-PSTermProfileByName -Store $reloaded -Name 'round-trip')
}

Test-Case 'folders are listed for the session tree' {
    $store = Import-PSTermProfiles -Root $sandbox
    $a = New-PSTermProfile -Name 'f1'; $a.folder = 'Site A'
    $b = New-PSTermProfile -Name 'f2'; $b.folder = 'Site B'
    $c = New-PSTermProfile -Name 'f3'; $c.folder = 'Site A'
    foreach ($p in @($a,$b,$c)) { Set-PSTermProfile -Store $store -Profile $p | Out-Null }
    $folders = @(Get-PSTermFolders -Store $store)
    Assert-True ($folders -contains 'Site A') 'Site A missing'
    Assert-True ($folders -contains 'Site B') 'Site B missing'
    Assert-Equal 1 (@($folders | Where-Object { $_ -eq 'Site A' }).Count) 'folders should be distinct'
}

Test-Case 'connection names stay unique when a name is used again, ignoring case' {
    $store = [pscustomobject]@{ profiles = @(); folders = @() }
    $a = New-PSTermProfile -Name 'Core'; $a.folder = 'A'
    $b = New-PSTermProfile -Name 'core (2)'
    foreach ($p in @($a, $b)) { [void](Set-PSTermProfile -Store $store -Profile $p) }
    Assert-Equal 'Edge' (Get-PSTermUniqueProfileName -Store $store -Name 'Edge')
    Assert-Equal 'CORE (3)' (Get-PSTermUniqueProfileName -Store $store -Name 'CORE') 'core and core (2) exist'
    Assert-Equal 'Core' (Get-PSTermUniqueProfileName -Store $store -Name 'Core' -ExceptId $a.id) 'a connection does not clash with itself'
    Assert-Equal 'Core (copy)' (Get-PSTermUniqueProfileName -Store $store -Name 'Core (copy)')
    # An import into another folder with a name that is taken gets a number instead of two of one name.
    $incoming = New-PSTermProfile -Name 'Core'; $incoming.folder = 'B'
    $added = Merge-PSTermImportedSessions -Store $store -Profiles @($incoming)
    Assert-Equal 1 $added
    Assert-Equal 'Core (3)' $incoming.name
    $again = New-PSTermProfile -Name 'Core'; $again.folder = 'B'
    Assert-Equal 1 (Merge-PSTermImportedSessions -Store $store -Profiles @($again)) 'another folder is another connection'
    Assert-Equal 4 (@($store.profiles | Select-Object -ExpandProperty name -Unique)).Count 'all names differ'
}

Test-Case 'a hand-edited profile file with missing or odd parts loads instead of failing' {
    $bodies = @(
        '{ "version": 2 }',
        '{ "version": 2, "profiles": [ 5, "x", { "name": "kept", "type": "SSH" } ], "folders": [ 7, { "nopath": 1 }, "Site" ] }',
        '42', '"just text"', '[ 1, 2 ]')
    foreach ($body in $bodies) {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-odd-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $dir 'Profiles') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'Profiles\profiles.json') -Value $body
        try {
            $store = Import-PSTermProfiles -Root $dir -WarningAction SilentlyContinue
            Assert-True ($null -ne $store -and $null -ne $store.profiles) "no store came back for: $body"
            if ($body -like '*kept*') {
                Assert-Equal 'kept' (@($store.profiles)[0].name)
                Assert-Equal 1 (@($store.profiles).Count) 'only the real connection is kept'
                Assert-Equal 'Site' (@($store.folders)[0].path)
                Assert-Equal 1 (@($store.folders).Count) 'only the real folder is kept'
            }
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
Test-Case 'a corrupt store is set aside, not destroyed, and does not stop startup' {
    $bad = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-bad-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path (Join-Path $bad 'Profiles') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $bad 'Profiles\profiles.json') -Value '{ this is not json'

    $store = Import-PSTermProfiles -Root $bad -WarningAction SilentlyContinue
    Assert-True (@($store.profiles).Count -gt 0) 'should fall back to a fresh store'
    $kept = @(Get-ChildItem -LiteralPath (Join-Path $bad 'Profiles') -Filter '*.corrupt-*')
    Assert-True ($kept.Count -eq 1) 'the unreadable file should be kept for recovery'
    Remove-Item -LiteralPath $bad -Recurse -Force -ErrorAction SilentlyContinue
}

# --------------------------------------------------------- v1 migration -----

Write-Host "`nMigration from v1" -ForegroundColor Yellow

$v1Json = @'
[
  {
    "Name": "Lab-Switch", "Type": "Serial", "COMPort": "COM7", "BaudRate": 115200,
    "DataBits": 8, "Parity": "None", "StopBits": "One", "Handshake": "XOnXOff",
    "RTSEnable": true, "Host": "", "User": "", "SshPort": 22, "TelnetPort": 23,
    "TextColor": "White", "BackgroundColor": "Black", "CursorSize": "Normal",
    "AutoInput": "terminal length 0\nshow version", "BackgroundLogging": true,
    "LogFilePath": "C:\\logs\\lab.log", "RawLogData": false,
    "ObfuscatePasswords": true, "KeepAlive": true, "ForceTerminalColors": true
  },
  {
    "Name": "Edge-Router", "Type": "SSH", "COMPort": "", "BaudRate": 9600,
    "Host": "10.0.0.1", "User": "netops", "SshPort": 2222, "TelnetPort": 23,
    "BackgroundLogging": false, "LogFilePath": "", "RawLogData": true,
    "ObfuscatePasswords": false, "KeepAlive": false, "ForceTerminalColors": false
  },
  {
    "Name": "Console-Server", "Type": "Telnet", "Host": "ts1.lab", "TelnetPort": 2001,
    "BackgroundLogging": false, "KeepAlive": true
  }
]
'@

$migrationRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-v1-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $migrationRoot 'Profiles') -Force | Out-Null
Set-Content -LiteralPath (Join-Path $migrationRoot 'Profiles\profiles.json') -Value $v1Json -Encoding UTF8

$migrated = Import-PSTermProfiles -Root $migrationRoot

Test-Case 'a v1 file is detected and converted' {
    Assert-Equal 2 $migrated.version
    Assert-Equal 3 (@($migrated.profiles).Count)
}

Test-Case 'the original v1 file is kept as a backup' {
    $backup = Join-Path $migrationRoot 'Profiles\profiles.json.v1-backup'
    Assert-True (Test-Path -LiteralPath $backup) 'the v1 file should be preserved'
}

Test-Case 'serial settings carry over, including the handshake v1 never applied' {
    $p = Get-PSTermProfileByName -Store $migrated -Name 'Lab-Switch'
    Assert-Equal 'Serial' $p.type
    Assert-Equal 'COM7' $p.serial.portName
    Assert-Equal 115200 $p.serial.baudRate
    Assert-Equal 'XOnXOff' $p.serial.handshake
    Assert-True ([bool]$p.serial.rtsEnable) 'RTSEnable was stored in v1 but never used; it is now real'
}

Test-Case 'SSH host, user and port carry over' {
    $p = Get-PSTermProfileByName -Store $migrated -Name 'Edge-Router'
    Assert-Equal 'SSH' $p.type
    Assert-Equal '10.0.0.1' $p.ssh.host
    Assert-Equal 'netops' $p.ssh.user
    Assert-Equal 2222 $p.ssh.port
}

Test-Case 'telnet host and port carry over' {
    $p = Get-PSTermProfileByName -Store $migrated -Name 'Console-Server'
    Assert-Equal 'Telnet' $p.type
    Assert-Equal 'ts1.lab' $p.telnet.host
    Assert-Equal 2001 $p.telnet.port
}

Test-Case 'the v1 KeepAlive flag becomes a real interval' {
    $on = Get-PSTermProfileByName -Store $migrated -Name 'Lab-Switch'
    $off = Get-PSTermProfileByName -Store $migrated -Name 'Edge-Router'
    Assert-Equal 30 $on.ssh.keepAliveSeconds
    Assert-Equal 0 $off.ssh.keepAliveSeconds
}

Test-Case 'AutoInput becomes a list of lines' {
    $p = Get-PSTermProfileByName -Store $migrated -Name 'Lab-Switch'
    $lines = @($p.autoInput)
    Assert-Equal 2 $lines.Count
    Assert-Equal 'terminal length 0' $lines[0]
    Assert-Equal 'show version' $lines[1]
}

Test-Case 'logging settings carry over, RawLogData becoming a format' {
    $a = Get-PSTermProfileByName -Store $migrated -Name 'Lab-Switch'
    Assert-True ([bool]$a.logging.enabled) 'logging should stay on'
    Assert-Equal 'C:\logs\lab.log' $a.logging.pathTemplate
    Assert-Equal 'PlainText' $a.logging.format
    Assert-True ([bool]$a.logging.maskPasswords) 'ObfuscatePasswords should carry over'

    $b = Get-PSTermProfileByName -Store $migrated -Name 'Edge-Router'
    Assert-Equal 'Raw' $b.logging.format
}

Test-Case 'every migrated profile gets an id' {
    foreach ($p in @($migrated.profiles)) {
        Assert-True ([bool]$p.id) "profile '$($p.name)' has no id"
    }
}

Test-Case 'migrating twice does not happen - the file is v2 afterward' {
    $again = Import-PSTermProfiles -Root $migrationRoot
    Assert-Equal 3 (@($again.profiles).Count)
    Assert-Equal 'COM7' (Get-PSTermProfileByName -Store $again -Name 'Lab-Switch').serial.portName
}

Remove-Item -LiteralPath $migrationRoot -Recurse -Force -ErrorAction SilentlyContinue

# --------------------------------------------- forward compatibility --------

Write-Host "`nSchema tolerance" -ForegroundColor Yellow

Test-Case 'a profile missing newer fields is filled from the defaults' {
    $partial = [pscustomobject]@{
        id = 'abc'; name = 'sparse'; type = 'SSH'
        ssh = [pscustomobject]@{ host = 'h1' }
    }
    $merged = Merge-PSTermProfileDefaults -Profile $partial
    Assert-Equal 'h1' $merged.ssh.host
    Assert-Equal 22 $merged.ssh.port            'port should come from the defaults'
    Assert-Equal 'Utf8' $merged.terminal.encoding 'terminal section should be defaulted'
    Assert-True ($null -ne $merged.logging) 'logging section should exist'
}

Test-Case 'an unknown field is preserved rather than dropped' {
    $withExtra = [pscustomobject]@{ id='x'; name='n'; type='SSH'; somethingNew = 'keep me' }
    $merged = Merge-PSTermProfileDefaults -Profile $withExtra
    Assert-Equal 'keep me' $merged.somethingNew
}

# ------------------------------------------------------------- secrets ------

Write-Host "`nCredential store" -ForegroundColor Yellow

Test-Case 'DPAPI is available' {
    Assert-True (Test-PSTermDpapiAvailable) 'ProtectedData should be usable'
}

Test-Case 'a secret round-trips and is not stored in clear text' {
    Set-PSTermSecret -Root $sandbox -Key 'test-key' -Value 'correct horse battery staple' | Out-Null
    Assert-Equal 'correct horse battery staple' (Get-PSTermSecret -Root $sandbox -Key 'test-key')

    $raw = Get-Content -Raw -LiteralPath (Get-PSTermSecretPath -Root $sandbox)
    Assert-True ($raw -notmatch 'correct horse') 'the secret must not appear in the file'
}

Test-Case 'an unknown key returns nothing rather than throwing' {
    Assert-Equal $null (Get-PSTermSecret -Root $sandbox -Key 'no-such-key')
    Assert-Equal $null (Get-PSTermSecret -Root $sandbox -Key '')
}

Test-Case 'a secret can be removed' {
    Remove-PSTermSecret -Root $sandbox -Key 'test-key'
    Assert-Equal $null (Get-PSTermSecret -Root $sandbox -Key 'test-key')
}

# ------------------------------------------------------ master password -----

Write-Host "`nMaster password" -ForegroundColor Yellow

function New-VaultRoot {
    # A profile folder with two saved passwords, on "PC A". Use-Pc switches which PC's keys are seen.
    $r = Join-Path $sandbox ('vault-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path (Join-Path $r 'Profiles') -Force | Out-Null
    Use-Pc 'A'
    [void](Set-PSTermSecret -Root $r -Key 'cred:a' -Value 'alpha password')
    [void](Set-PSTermSecret -Root $r -Key 'folder:Site' -Value 'beta password')
    $r
}
function Assert-Throws {
    param([scriptblock]$Body)
    $threw = $false
    try { & $Body | Out-Null } catch { $threw = $true }
    Assert-True $threw "was allowed: $Body"
}
function Use-Pc { param([string]$Name) $env:PSTERM_KEY_FOLDER = Join-Path $sandbox "keys-$Name-$script:VaultRun" }
$script:VaultRun = 0
function Test-VaultCase {
    param([string]$Name, [scriptblock]$Body)
    $script:VaultRun++
    Test-Case $Name $Body
    $env:PSTERM_KEY_FOLDER = Join-Path $sandbox 'keys'
}

Test-VaultCase 'a master password covers the saved passwords, and the folder holds neither it nor them in clear' {
    $r = New-VaultRoot
    Assert-Equal 'None' (Get-PSTermVaultState -Root $r)
    $result = Enable-PSTermVault -Root $r -Password 'correct horse battery'
    Assert-Equal '2|0' "$($result.Moved)|$($result.Unreadable)"
    Assert-Equal 'Unlocked' (Get-PSTermVaultState -Root $r)
    Assert-Equal 'alpha password' (Get-PSTermSecret -Root $r -Key 'cred:a')
    $raw = Get-Content -Raw -LiteralPath (Get-PSTermSecretPath -Root $r)
    Assert-True ($raw -notmatch 'alpha password|beta password|correct horse') 'something is readable in the file'
    Assert-True ($raw -match '\|600000\|') 'the password is not stretched as meant'
    Assert-True (-not (Test-Path -LiteralPath "$(Get-PSTermSecretPath -Root $r).bak")) 'a copy only DPAPI protects was left behind'
    Assert-Equal 0 @(Get-ChildItem (Join-Path $r 'Profiles') -Filter '*.key').Count 'the key is in the profile folder'
}

Test-VaultCase 'another PC reads nothing until it is given the master password, once' {
    $r = New-VaultRoot
    [void](Enable-PSTermVault -Root $r -Password 'correct horse battery' -Iterations 1000)
    Use-Pc 'B'
    Assert-Equal 'Locked' (Get-PSTermVaultState -Root $r)
    Assert-Equal $null (Get-PSTermSecret -Root $r -Key 'cred:a')
    Assert-True (Test-PSTermSecretUnreadable -Root $r -Key 'cred:a')
    Assert-True (-not (Test-PSTermSecretUnreadable -Root $r -Key 'no-such-key'))
    Assert-True (-not (Unlock-PSTermVault -Root $r -Password 'Correct horse battery')) 'a wrong password was taken'
    Assert-Equal 'Locked' (Get-PSTermVaultState -Root $r)
    Assert-True (Unlock-PSTermVault -Root $r -Password 'correct horse battery')
    Assert-Equal 'Unlocked' (Get-PSTermVaultState -Root $r)
    Assert-Equal 'alpha password' (Get-PSTermSecret -Root $r -Key 'cred:a')
    Assert-Equal 'beta password' (Get-PSTermSecret -Root $r -Key 'folder:Site')
}

Test-VaultCase 'a password saved on a PC that is still locked reaches the others once that PC is unlocked' {
    $r = New-VaultRoot
    [void](Enable-PSTermVault -Root $r -Password 'correct horse battery' -Iterations 1000)
    Use-Pc 'B'
    [void](Set-PSTermSecret -Root $r -Key 'cred:b' -Value 'typed on B')
    Assert-Equal 'typed on B' (Get-PSTermSecret -Root $r -Key 'cred:b')
    Assert-True (Unlock-PSTermVault -Root $r -Password 'correct horse battery')
    Use-Pc 'A'
    Assert-Equal 'typed on B' (Get-PSTermSecret -Root $r -Key 'cred:b')
}

Test-VaultCase 'changing the master password asks the other PCs for the new one' {
    $r = New-VaultRoot
    [void](Enable-PSTermVault -Root $r -Password 'first password' -Iterations 1000)
    Use-Pc 'B'
    Assert-True (Unlock-PSTermVault -Root $r -Password 'first password')
    Use-Pc 'C'
    Assert-Throws { Enable-PSTermVault -Root $r -Password 'taken over' -Iterations 1000 }
    Use-Pc 'A'
    [void](Enable-PSTermVault -Root $r -Password 'second password' -Iterations 1000)
    Assert-Equal 'alpha password' (Get-PSTermSecret -Root $r -Key 'cred:a')
    Use-Pc 'B'
    Assert-Equal 'Locked' (Get-PSTermVaultState -Root $r)
    Assert-True (-not (Unlock-PSTermVault -Root $r -Password 'first password')) 'the old password still opens it'
    Assert-True (Unlock-PSTermVault -Root $r -Password 'second password')
    Assert-Equal 'beta password' (Get-PSTermSecret -Root $r -Key 'folder:Site')
}

Test-VaultCase 'an entry moved to another name, or altered, is not accepted' {
    $r = New-VaultRoot
    [void](Enable-PSTermVault -Root $r -Password 'correct horse battery' -Iterations 1000)
    $table = Import-PSTermSecrets -Root $r
    $blob = $table['cred:a']
    $table['folder:Site'] = $blob
    $at = $blob.Length - 12
    $table['cred:a'] = $blob.Substring(0, $at) + $(if ($blob[$at] -ceq 'A') { 'B' } else { 'A' }) + $blob.Substring($at + 1)
    Save-PSTermSecrets -Root $r -Secrets $table
    Assert-Equal $null (Get-PSTermSecret -Root $r -Key 'folder:Site')
    Assert-Equal $null (Get-PSTermSecret -Root $r -Key 'cred:a')
}

Test-VaultCase 'the master password can be turned off, or given up together with what it protected' {
    $r = New-VaultRoot
    [void](Enable-PSTermVault -Root $r -Password 'correct horse battery' -Iterations 1000)
    Disable-PSTermVault -Root $r
    Assert-Equal 'None' (Get-PSTermVaultState -Root $r)
    Assert-Equal 'alpha password' (Get-PSTermSecret -Root $r -Key 'cred:a')
    Assert-Equal 0 @(Get-ChildItem $env:PSTERM_KEY_FOLDER -Filter '*.key').Count

    [void](Enable-PSTermVault -Root $r -Password 'correct horse battery' -Iterations 1000)
    Use-Pc 'B'
    Assert-Throws { Disable-PSTermVault -Root $r }
    Assert-Equal 2 (Remove-PSTermVault -Root $r)
    Assert-Equal 'None' (Get-PSTermVaultState -Root $r)
    Assert-Equal $null (Get-PSTermSecret -Root $r -Key 'cred:a')
}

# ---------------------------------------------------------- ssh_config ------

Write-Host "`nssh_config import" -ForegroundColor Yellow

Test-Case 'Host entries become profiles and patterns are skipped' {
    $cfg = Join-Path $sandbox 'ssh_config'
    Set-Content -LiteralPath $cfg -Encoding UTF8 -Value @'
# a comment
Host *
    ForwardAgent yes

Host bastion
    HostName bastion.example.net
    User jump
    Port 2200
    IdentityFile ~/.ssh/id_ed25519

Host inner
    HostName 10.1.2.3
    ProxyJump bastion
    Compression yes
'@
    $hosts = @(Import-SshConfigHosts -Path $cfg)
    Assert-Equal 2 $hosts.Count 'the * pattern should be skipped'

    $bastion = $hosts | Where-Object { $_.name -eq 'bastion' }
    Assert-Equal 'bastion.example.net' $bastion.ssh.host
    Assert-Equal 'jump' $bastion.ssh.user
    Assert-Equal 2200 $bastion.ssh.port

    $inner = $hosts | Where-Object { $_.name -eq 'inner' }
    Assert-Equal '10.1.2.3' $inner.ssh.host
    Assert-Equal 'bastion' $inner.ssh.proxyJump
    Assert-True ([bool]$inner.ssh.compression) 'Compression yes should carry over'
}

Test-Case 'ssh_config: Key=value, several aliases on a line, quotes, first value wins, Match ignored' {
    $lines = @(
        'Host web1 web2 !skip db-* "quoted alias"',
        '    HostName=10.9.0.5',
        '    User = ops',
        '    Port=2222',
        '    Port 3333',
        '    IdentityFile "C:\Users\me\.ssh\my key"',
        'Match host web1',
        '    User matched-user',
        'Host lone',
        '    Port 70000',
        '    HostName ro%h')
    $hosts = @(ConvertFrom-PSTermSshConfig -Lines $lines)
    Assert-Equal 'web1,web2,quoted alias,lone' (($hosts | ForEach-Object { $_.name }) -join ',') 'patterns and negations are not hosts'
    foreach ($n in 'web1', 'web2', 'quoted alias') {
        $h = $hosts | Where-Object { $_.name -eq $n }
        Assert-Equal '10.9.0.5' $h.ssh.host "$n host"
        Assert-Equal 'ops' $h.ssh.user "$n user (the Match block must not change it)"
        Assert-Equal 2222 $h.ssh.port "$n port (the first value wins)"
        Assert-Equal 'C:\Users\me\.ssh\my key' $h.ssh.identityFile "$n key (quotes removed)"
    }
    $lone = $hosts | Where-Object { $_.name -eq 'lone' }
    Assert-Equal 22 $lone.ssh.port 'a port out of range is ignored'
    Assert-Equal 'lone' $lone.ssh.host 'a HostName with a token is not used'
    Assert-Equal 0 (@(ConvertFrom-PSTermSshConfig -Lines @()).Count)
}
Test-Case 'ssh_config: Include files are followed (relative, wildcard, nested, in a Host block), loops and missing files are harmless' {
    $dir = Join-Path $sandbox 'incl'; $sub = Join-Path $dir 'conf.d'
    New-Item -ItemType Directory -Path $sub -Force | Out-Null
    $main = Join-Path $dir 'config'
    Set-Content -LiteralPath $main -Value @(
        'Include conf.d/*.conf "does-not-exist/*" %d/nothing',
        'Host direct', '    HostName 10.0.0.1',
        'Host open', '    Include open-extra',
        'Host after', '    HostName 10.0.0.9') -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $sub 'b.conf') -Value @('Host from-b', '    HostName 10.0.2.2', '    Include nested.inc') -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $sub 'a.conf') -Value @('Host from-a', '    HostName 10.0.1.1') -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $sub 'ignored.txt') -Value @('Host not-me') -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $dir 'nested.inc') -Value @('Host from-nested', '    HostName 10.0.3.3', "    Include $main") -Encoding ASCII    # a loop back to the main file
    Set-Content -LiteralPath (Join-Path $dir 'open-extra') -Value @('    User opsuser') -Encoding ASCII
    $hosts = @(Import-SshConfigHosts -Path $main)
    Assert-Equal 'from-a,from-b,from-nested,direct,open,after' (($hosts | ForEach-Object { $_.name }) -join ',') 'hosts and their order (the files of one pattern in alphabetical order)'
    Assert-Equal '10.0.1.1' (($hosts | Where-Object { $_.name -eq 'from-a' }).ssh.host)
    Assert-Equal '10.0.3.3' (($hosts | Where-Object { $_.name -eq 'from-nested' }).ssh.host) 'a file included by an included file'
    Assert-Equal 'opsuser' (($hosts | Where-Object { $_.name -eq 'open' }).ssh.user) 'an Include inside a Host block belongs to that block'
    Assert-Equal '10.0.0.9' (($hosts | Where-Object { $_.name -eq 'after' }).ssh.host) 'the lines after the Include still read'
    Assert-Equal '10.0.0.1' (($hosts | Where-Object { $_.name -eq 'direct' }).ssh.host)
}
Test-Case 'connections that share a name in the file are renamed once, the first keeps its name, and the file is saved' {
    $r = Join-Path $sandbox 'dupes'; New-Item -ItemType Directory -Path (Join-Path $r 'Profiles') -Force | Out-Null
    $mk = { param($n) $p = New-PSTermProfile -Name $n -Type 'SSH'; $p.ssh.host = $n; $p }
    $store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @((& $mk 'core'), (& $mk 'CORE'), (& $mk 'core (2)'), (& $mk 'core'), (& $mk 'edge'), (& $mk '')) }
    Save-PSTermProfiles -Root $r -Store $store
    $first = @($store.profiles)[0].id
    $loaded = Import-PSTermProfiles -Root $r -WarningAction SilentlyContinue
    Assert-Equal 'core|CORE (3)|core (2)|core (4)|edge|' (($loaded.profiles | ForEach-Object { $_.name }) -join '|') 'names after loading'
    Assert-Equal $first @($loaded.profiles)[0].id 'the first keeps its identity'
    $again = Import-PSTermProfiles -Root $r -WarningVariable w -WarningAction SilentlyContinue
    Assert-Equal 'core|CORE (3)|core (2)|core (4)|edge|' (($again.profiles | ForEach-Object { $_.name }) -join '|') 'the new names were saved'
    Assert-Equal 0 @($w).Count 'a second load has nothing to say'
}
Test-Case 'a missing ssh_config is not an error' {
    Assert-Equal 0 (@(Import-SshConfigHosts -Path (Join-Path $sandbox 'no-such-config')).Count)
}

# ------------------------------------------------------- profile targets ----

Write-Host "`nDisplay helpers" -ForegroundColor Yellow

Test-Case 'the target shown in lists is sensible for each type' {
    $ssh = New-PSTermProfile -Type 'SSH'; $ssh.ssh.host = 'h'; $ssh.ssh.user = 'u'
    Assert-Equal 'u@h' (Get-PSTermProfileTarget -Profile $ssh)

    $ssh.ssh.port = 2222
    Assert-Equal 'u@h:2222' (Get-PSTermProfileTarget -Profile $ssh)

    $ser = New-PSTermProfile -Type 'Serial'; $ser.serial.portName = 'COM4'; $ser.serial.baudRate = 115200
    Assert-Equal 'COM4 @ 115200' (Get-PSTermProfileTarget -Profile $ser)

    $tel = New-PSTermProfile -Type 'Telnet'; $tel.telnet.host = 'ts'; $tel.telnet.port = 23
    Assert-Equal 'ts' (Get-PSTermProfileTarget -Profile $tel)
}

# ----------------------------------------------------- backend building -----

Write-Host "`nBackend construction" -ForegroundColor Yellow

Test-Case 'an SSH profile with no host is refused with a clear message' {
    $p = New-PSTermProfile -Type 'SSH'
    try { New-PSTermBackend -Profile $p | Out-Null; throw 'should have thrown' }
    catch { Assert-True ($_.Exception.Message -match 'no host') "got: $($_.Exception.Message)" }
}

Test-Case 'a serial profile with no port is refused with a clear message' {
    $p = New-PSTermProfile -Type 'Serial'
    try { New-PSTermBackend -Profile $p | Out-Null; throw 'should have thrown' }
    catch { Assert-True ($_.Exception.Message -match 'no serial port') "got: $($_.Exception.Message)" }
}

Test-Case 'a bad enum name in a hand-edited profile falls back instead of throwing' {
    $p = New-PSTermProfile -Type 'Serial'
    $p.serial.portName = 'COM1'
    $p.serial.parity = 'NotAParity'
    $p.serial.handshake = 'Nonsense'
    $backend = New-PSTermBackend -Profile $p
    Assert-Equal ([System.IO.Ports.Parity]::None) $backend.Settings.Parity
    Assert-Equal ([System.IO.Ports.Handshake]::None) $backend.Settings.Handshake
    $backend.Dispose()
}

Test-Case 'a shell profile with no command line gets a sensible default' {
    $p = New-PSTermProfile -Type 'Shell'
    $backend = New-PSTermBackend -Profile $p
    Assert-True ([bool]$backend.Description) 'should still describe itself'
    $backend.Dispose()
}

Test-Case 'key encoder settings come from the profile' {
    $p = New-PSTermProfile
    $p.terminal.backspace = 'Backspace'
    $p.terminal.functionKeys = 'Vt220'
    $encoder = New-PSTermKeyEncoder -Profile $p
    Assert-Equal ([PSTerm.Vt.BackspaceMode]::Backspace) $encoder.Settings.Backspace
    Assert-Equal ([PSTerm.Vt.FunctionKeyMode]::Vt220) $encoder.Settings.FunctionKeys
}

# ------------------------------------------------- folders, pins, creds -----

Write-Host "`nFolders, pins and credentials" -ForegroundColor Yellow

function New-TestStore {
    [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() }
}

Test-Case 'a new connection in a folder starts from the folder defaults' {
    $store = New-TestStore
    $rec = Add-PSTermFolder -Store $store -Path 'Lab/Switches'
    $d = New-PSTermProfile
    $d.ssh.user = 'netadmin'; $d.ssh.port = 2222; $d.ssh.autoAcceptHostKey = $true
    $d.terminal.backspace = 'Backspace'; $d.autoEnable.enabled = $true; $d.autoEnable.delayMs = 900
    $rec.defaults = $d
    $p = New-PSTermProfileInFolder -Store $store -Folder 'Lab/Switches/Floor1'
    Assert-Equal 'netadmin' $p.ssh.user
    Assert-Equal 2222 $p.ssh.port
    Assert-True (-not $p.ssh.autoAcceptHostKey) 'trust is followed, not copied'
    Assert-True (Test-PSTermHostKeyTrust -Store $store -Profile $p) 'auto-accept was not inherited'
    Assert-Equal 'Backspace' $p.terminal.backspace
    Assert-Equal 900 $p.autoEnable.delayMs
    Assert-Equal '' $p.ssh.host 'the address must not be inherited'
    Assert-Equal 'Lab/Switches/Floor1' $p.folder
}

Test-Case 'trusting new host keys follows the folder: connections already there and in subfolders, and no longer when switched off' {
    $store = New-TestStore
    # Made by hand or imported before the folder had any settings.
    $p = New-PSTermProfile -Name 'sw1'; $p.folder = 'Cloud/Site/Floor'; $p.ssh.host = '192.0.2.1'
    $elsewhere = New-PSTermProfile -Name 'sw2'; $elsewhere.folder = 'Other'
    Assert-True (-not (Test-PSTermHostKeyTrust -Store $store -Profile $p))
    $rec = Add-PSTermFolder -Store $store -Path 'Cloud'
    $rec.defaults = New-PSTermProfile; $rec.defaults.ssh.autoAcceptHostKey = $true
    # A subfolder with settings of its own that leave the box unticked does not take it away.
    $sub = Add-PSTermFolder -Store $store -Path 'Cloud/Site'
    $sub.defaults = New-PSTermProfile
    Assert-Equal 'Cloud' (Get-PSTermHostKeyTrustFolder -Store $store -Path 'Cloud/Site/Floor')
    Assert-True (Test-PSTermHostKeyTrust -Store $store -Profile $p)
    Assert-True (-not (Test-PSTermHostKeyTrust -Store $store -Profile $elsewhere)) 'trust leaked to another folder'
    $used = Get-PSTermConnectProfile -Store $store -Profile $p
    Assert-True ((New-PSTermSshOptions -Profile $used).ExtraOptions -contains 'StrictHostKeyChecking=accept-new') 'ssh was not told'
    Assert-True (-not $p.ssh.autoAcceptHostKey) 'the saved connection was changed'
    Assert-True (Resolve-PSTermDeviceLogin -Profile $p -Store $store -Root $sandbox).TrustHostKey 'plugins and rollouts were not told'
    $rec.defaults.ssh.autoAcceptHostKey = $false
    Assert-True (-not (Test-PSTermHostKeyTrust -Store $store -Profile $p)) 'still trusting after it was switched off'
    Assert-True ([object]::ReferenceEquals($p, (Get-PSTermConnectProfile -Store $store -Profile $p))) 'copied for nothing'
}

Test-Case 'changing several connections at once touches only the settings given, and only the connections they fit' {
    $store = New-TestStore
    $a = New-PSTermProfile -Name 'sw1'; $a.ssh.host = '192.0.2.1'; $a.ssh.user = 'old'; $a.ssh.port = 22
    $b = New-PSTermProfile -Name 'sw2'; $b.ssh.host = '192.0.2.2'; $b.ssh.user = 'other'; $b.ssh.port = 2222; $b.mark = 'Red'
    $t = New-PSTermProfile -Name 'old-sw' -Type Telnet; $t.telnet.host = '192.0.2.3'; $t.telnet.port = 23
    $c = New-PSTermProfile -Name 'console' -Type Serial
    foreach ($x in $a, $b, $t, $c) { [void](Set-PSTermProfile -Store $store -Profile $x) }
    $ids = @($a.id, $b.id, $t.id, $c.id)

    # The values the window offers, from what they hold now.
    Assert-Equal 'old' (Get-PSTermBulkValue -Profile $a -Key 'user')
    Assert-Equal '23' (Get-PSTermBulkValue -Profile $t -Key 'port') 'Telnet has its own port'
    Assert-True ($null -eq (Get-PSTermBulkValue -Profile $c -Key 'port')) 'a serial line has no port'
    Assert-Equal 'Folder' (Get-PSTermBulkValue -Profile $a -Key 'logging') 'a new connection logs like its folder'

    $count = Set-PSTermProfilesBulk -Store $store -Ids $ids -Changes @{ user = 'admin'; port = 830; mark = 'Green' }
    Assert-Equal 4 $count 'every connection took the color'
    Assert-Equal 'admin' $a.ssh.user; Assert-Equal 'admin' $b.ssh.user
    Assert-Equal 830 $a.ssh.port; Assert-Equal 830 $t.telnet.port 'the Telnet port'
    Assert-Equal 23 $a.telnet.port 'the SSH connection''s unused Telnet port was changed'
    Assert-Equal 'Green' $c.mark
    Assert-Equal '' $c.ssh.user 'a serial line has no user'
    Assert-Equal 'sw1' $a.name 'something that was not asked for changed'

    # A port that is none is left out; everything else still applies.
    Assert-Equal 2 (Set-PSTermProfilesBulk -Store $store -Ids @($a.id, $b.id) -Changes @{ port = 'many'; autoAcceptHostKey = $true })
    Assert-Equal 830 $a.ssh.port 'a bad port was written'
    Assert-True ([bool]$a.ssh.autoAcceptHostKey -and [bool]$b.ssh.autoAcceptHostKey) 'host key choice'

    # The window hands over 'On' and 'Off' as text; 'Off' must not count as true.
    [void](Set-PSTermProfilesBulk -Store $store -Ids @($a.id, $b.id) -Changes @{ autoAcceptHostKey = 'Off'; autoReconnect = 'Off' })
    Assert-True (-not $a.ssh.autoAcceptHostKey -and -not $a.autoReconnect) 'Off was taken as On'
    [void](Set-PSTermProfilesBulk -Store $store -Ids @($a.id) -Changes @{ autoAcceptHostKey = 'On'; autoReconnect = 'On' })
    Assert-True ([bool]$a.ssh.autoAcceptHostKey -and [bool]$a.autoReconnect) 'On was not taken'

    # Logging says outright what it is: on, off whatever the folder does, or like the folder.
    [void](Set-PSTermProfilesBulk -Store $store -Ids @($a.id) -Changes @{ logging = 'Off' })
    Assert-True (-not $a.logging.enabled -and -not $a.logging.useFolder) 'off'
    Assert-Equal 'Off' (Get-PSTermBulkValue -Profile $a -Key 'logging')
    [void](Set-PSTermProfilesBulk -Store $store -Ids @($a.id) -Changes @{ logging = 'On' })
    Assert-Equal 'On' (Get-PSTermBulkValue -Profile $a -Key 'logging')
    [void](Set-PSTermProfilesBulk -Store $store -Ids @($a.id) -Changes @{ logging = 'Folder' })
    Assert-Equal 'Folder' (Get-PSTermBulkValue -Profile $a -Key 'logging')
    Assert-True (-not $a.logging.enabled -and $a.logging.useFolder) 'like the folder'

    # Moving to a folder creates it, and the order number of the old folder does not follow.
    [void](Set-PSTermProfilesBulk -Store $store -Ids @($a.id, $b.id) -Changes @{ folder = 'Site/Floor 1' })
    Assert-Equal 'Site/Floor 1' $a.folder
    Assert-True ($null -ne (Get-PSTermFolderRecord -Store $store -Path 'Site/Floor 1')) 'the folder was not made'
    [void](Set-PSTermProfilesBulk -Store $store -Ids @($a.id) -Changes @{ folder = '' })
    Assert-Equal '' $a.folder

    # Nothing to change, or a connection that is gone, is not an error.
    Assert-Equal 0 (Set-PSTermProfilesBulk -Store $store -Ids @($a.id) -Changes @{})
    Assert-Equal 0 (Set-PSTermProfilesBulk -Store $store -Ids @('nope') -Changes @{ user = 'x' })
}

Test-Case 'logging set on a folder reaches the connections in it and in subfolders, unless one logs itself or opts out' {
    $store = New-TestStore
    # Made by hand or imported before the folder had any settings, and one from before "useFolder" existed.
    $p = New-PSTermProfile -Name 'sw1'; $p.folder = 'Cloud/Site/Floor'; $p.ssh.host = '192.0.2.1'
    $old = New-PSTermProfile -Name 'sw3'; $old.folder = 'Cloud'
    $old.logging.PSObject.Properties.Remove('useFolder')
    $elsewhere = New-PSTermProfile -Name 'sw2'; $elsewhere.folder = 'Other'
    Assert-True ([object]::ReferenceEquals($p, (Get-PSTermLoggingProfile -Store $store -Profile $p))) 'copied for nothing'
    $rec = Add-PSTermFolder -Store $store -Path 'Cloud'
    $rec.defaults = New-PSTermProfile
    $rec.defaults.logging.enabled = $true; $rec.defaults.logging.pathTemplate = 'Logs\cloud-{name}.log'; $rec.defaults.logging.format = 'Timestamped'
    # A subfolder with settings of its own that leave logging off does not take it away.
    $sub = Add-PSTermFolder -Store $store -Path 'Cloud/Site'
    $sub.defaults = New-PSTermProfile
    Assert-Equal 'Cloud' (Get-PSTermLoggingFolder -Store $store -Path 'Cloud/Site/Floor')
    $used = Get-PSTermLoggingProfile -Store $store -Profile $p
    Assert-True ([bool]$used.logging.enabled) 'logging on the folder did not reach the connection'
    Assert-Equal 'Logs\cloud-{name}.log' $used.logging.pathTemplate
    Assert-Equal 'Timestamped' $used.logging.format
    Assert-Equal 'sw1' $used.name
    Assert-True (-not $p.logging.enabled) 'the saved connection was changed'
    Assert-True ([bool](Get-PSTermLoggingProfile -Store $store -Profile $old).logging.enabled) 'a connection from before the option did not follow'
    Assert-True (-not (Get-PSTermLoggingProfile -Store $store -Profile $elsewhere).logging.enabled) 'logging leaked to another folder'
    # A logger really is built from it.
    $logger = New-PSTermLogger -Profile $used -Root $sandbox
    Assert-True ($null -ne $logger) 'no logger from the folder settings'
    $logger.Dispose()
    # Its own logging wins; opting out leaves it out.
    $own = New-PSTermProfile -Name 'own'; $own.folder = 'Cloud'; $own.logging.enabled = $true; $own.logging.pathTemplate = 'Logs\mine.log'
    Assert-Equal 'Logs\mine.log' (Get-PSTermLoggingProfile -Store $store -Profile $own).logging.pathTemplate
    $out = New-PSTermProfile -Name 'out'; $out.folder = 'Cloud'; $out.logging.useFolder = $false
    Assert-True (-not (Get-PSTermLoggingProfile -Store $store -Profile $out).logging.enabled) 'opting out did not hold'
    # A new connection in the folder follows it instead of taking a copy that would stay behind.
    $fresh = New-PSTermProfileInFolder -Store $store -Folder 'Cloud/Site' -Name 'new1'
    Assert-True (-not $fresh.logging.enabled) 'the folder''s logging was copied into the new connection'
    Assert-Equal 'Timestamped' (Get-PSTermLoggingProfile -Store $store -Profile $fresh).logging.format
    $rec.defaults.logging.format = 'Raw'
    Assert-Equal 'Raw' (Get-PSTermLoggingProfile -Store $store -Profile $fresh).logging.format 'a later change did not reach it'
    $rec.defaults.logging.enabled = $false
    Assert-True (-not (Get-PSTermLoggingProfile -Store $store -Profile $p).logging.enabled) 'still logging after it was switched off'
    # With logging off on the folder its other logging settings are still copied, as before.
    $rec.defaults.logging.pathTemplate = 'Logs\ready.log'
    Assert-Equal 'Logs\ready.log' (New-PSTermProfileInFolder -Store $store -Folder 'Cloud' -Name 'new2').logging.pathTemplate
}

Test-Case 'the session list sorts naturally, by address or by hand, keeps to each side of a separator, and saves it' {
    $store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() }
    $add = { param($name, $hostName, $folder = '')
        $p = New-PSTermProfile -Name $name; $p.ssh.host = $hostName; $p.folder = $folder
        $store.profiles = @($store.profiles) + $p; $p }
    $sw10 = & $add 'sw10' '10.0.0.9'
    $sw2 = & $add 'sw2' '10.0.0.10'
    $core = & $add 'Core' 'core.example'
    [void](Add-PSTermFolder -Store $store -Path 'Lab')
    $names = { @(Get-PSTermFolderEntries -Store $store -Path '' | ForEach-Object { if ($_.Kind -eq 's') { '|' } else { $_.Name } }) -join ',' }
    Assert-Equal 'Lab,Core,sw2,sw10' (& $names) 'folders first, then names with sw2 before sw10'

    Set-PSTermFolderSort -Store $store -Path '' -By host -Descending $false
    Assert-Equal 'Lab,sw10,sw2,Core' (& $names) 'addresses by their numbers, then host names'
    Set-PSTermFolderSort -Store $store -Path '' -By name -Descending $true
    Assert-Equal 'Lab,sw10,sw2,Core' (& $names)

    # A separator below sw10: sorting keeps to each side of it.
    [void](Add-PSTermSeparator -Store $store -Folder '' -AfterKind p -AfterValue $sw10.id -Label 'Access')
    Set-PSTermFolderSort -Store $store -Path '' -By name -Descending $false
    Assert-Equal 'Lab,sw10,|,Core,sw2' (& $names)
    Assert-Equal 'moved' (Move-PSTermEntry -Store $store -Kind p -Value $sw10.id -Delta 1) 'past a separator stays sorted'
    Assert-Equal 'Lab,|,Core,sw2,sw10' (& $names)
    Assert-Equal 'name' (Get-PSTermFolderSort -Store $store -Path '').By

    # Moving past a neighbour in a sorted list keeps the order as shown, from then on by hand.
    Assert-Equal 'manual' (Move-PSTermEntry -Store $store -Kind p -Value $sw10.id -Delta -1)
    Assert-Equal 'Lab,|,Core,sw10,sw2' (& $names)
    Assert-Equal '' (Move-PSTermEntry -Store $store -Kind f -Value 'Lab' -Delta -1) 'the first cannot move up'

    # A drop before another entry in another folder moves it there; a subfolder inherits the order.
    $moved = Move-PSTermEntryTo -Store $store -Kind p -Value $sw2.id -TargetKind f -TargetValue 'Lab' -Position Before
    Assert-Equal 'moved' $moved.Result
    Assert-Equal 'sw2,Lab,|,Core,sw10' (& $names)
    $lab1 = & $add 'b-host' '' 'Lab'; $lab2 = & $add 'a-host' '' 'Lab'
    Assert-Equal 'manual' (Get-PSTermFolderSort -Store $store -Path 'Lab').By
    Assert-True (-not (Get-PSTermFolderSort -Store $store -Path 'Lab').Own)
    $moved = Move-PSTermEntryTo -Store $store -Kind f -Value 'Lab' -TargetKind p -TargetValue $lab1.id -Position After
    Assert-Equal '' $moved.Result 'a folder cannot go inside itself'

    # It is all kept in the profile file.
    $root = Join-Path ([System.IO.Path]::GetTempPath()) ('psterm-sort-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    try {
        Save-PSTermProfiles -Root $root -Store $store
        $again = Import-PSTermProfiles -Root $root
        Assert-Equal 'manual' (Get-PSTermFolderSort -Store $again -Path '').By
        Assert-Equal 'Access' @(Get-PSTermSeparators -Store $again)[0].label
        Assert-Equal ((& $names)) (@(Get-PSTermFolderEntries -Store $again -Path '' | ForEach-Object { if ($_.Kind -eq 's') { '|' } else { $_.Name } }) -join ',')
        [void](Rename-PSTermFolder -Store $again -OldPath 'Lab' -NewPath 'Site')
        [void](Add-PSTermSeparator -Store $again -Folder 'Site')
        [void](Remove-PSTermFolder -Store $again -Path 'Site')
        Assert-Equal 1 @(Get-PSTermSeparators -Store $again).Count 'a deleted folder''s separators go with it'
    }
    finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
}

Test-Case 'profiles: Default first, the one in use marked, a folder in use shown before it is saved' {
    $r = Join-Path $sandbox 'plist'; New-Item -ItemType Directory -Path $r -Force | Out-Null
    $list = @(Get-PSTermProfileList -Root $r)
    Assert-Equal 1 $list.Count
    Assert-True $list[0].Current 'Default is not marked as in use'
    Assert-Equal '' (Get-PSTermProfileName -Root $r)
    Save-PSTermProfileList -Root $r -List @([pscustomobject]@{ Name = 'Lab'; Folder = 'LabProfiles' }, [pscustomobject]@{ Name = 'Twice'; Folder = 'LabProfiles\' }, [pscustomobject]@{ Name = 'Team'; Folder = '%TEMP%\psterm-team' })
    Assert-Equal 3 @(Get-PSTermProfileList -Root $r).Count 'the same folder twice should be kept once'
    Set-PSTermProfileFolder -Root $r -Folder 'LabProfiles'
    Assert-Equal 'Lab' (Get-PSTermProfileName -Root $r)
    Set-PSTermProfileFolder -Root $r -Folder 'Elsewhere'
    $list = @(Get-PSTermProfileList -Root $r)
    Assert-Equal 4 $list.Count 'the folder in use should be listed'
    Assert-True $list[3].Current
    Assert-Equal 3 @(Get-PSTermProfileList -Root $r -Saved).Count
    Assert-Equal 'Elsewhere' (Get-PSTermProfileName -Root $r)
    [IO.File]::WriteAllText((Join-Path $r 'profile-folders.json'), '{ broken')
    Assert-Equal 2 @(Get-PSTermProfileList -Root $r -WarningAction SilentlyContinue).Count 'a broken list should still give Default and the folder in use'
}

Test-Case 'keys are written and read back, refused where they belong to typing or the terminal, and mapped' {
    Add-Type -AssemblyName System.Windows.Forms
    foreach ($text in 'Ctrl+Shift+P', 'Alt+F5', 'F7', 'Ctrl+1', 'Ctrl+Shift+Tab', 'Ctrl+Alt+Delete') {
        Assert-Equal $text (Format-PSTermKeys -Keys (ConvertFrom-PSTermKeys -Text $text))
    }
    Assert-Equal 'None' ([string](ConvertFrom-PSTermKeys -Text 'Ctrl+Nonsense'))
    Assert-Equal 'None' ([string](ConvertFrom-PSTermKeys -Text 'Ctrl+'))
    Assert-Equal '' (Format-PSTermKeys -Keys ([System.Windows.Forms.Keys]'Control, ControlKey'))
    foreach ($bad in 'P', 'Shift+P', 'Ctrl+Shift+C', 'Ctrl+Shift+V', 'Ctrl+Shift+3', 'Alt+F4') {
        Assert-True ([bool](Test-PSTermKeysAllowed -Keys (ConvertFrom-PSTermKeys -Text $bad))) "$bad was allowed"
    }
    foreach ($good in 'F5', 'Shift+F5', 'Ctrl+Shift+K', 'Alt+K', 'Ctrl+B') {
        Assert-Equal '' (Test-PSTermKeysAllowed -Keys (ConvertFrom-PSTermKeys -Text $good)) $good
    }
    $settings = New-PSTermDefaultSettings
    $map = Get-PSTermKeyMap -Settings $settings
    Assert-Equal 'palette' $map[[int](ConvertFrom-PSTermKeys -Text 'Ctrl+Shift+P')]
    Assert-Equal 'sidebar' $map[[int](ConvertFrom-PSTermKeys -Text 'Ctrl+B')]
    $settings.keyBindings = [pscustomobject]@{ palette = 'F1'; find = 'F1'; reconnect = 'Ctrl+Shift+C'; closetab = '' }
    $settings.snippetKeys = @([pscustomobject]@{ id = 'abc'; keys = 'Alt+1' }, [pscustomobject]@{ id = 'dup'; keys = 'F1' })
    $map = Get-PSTermKeyMap -Settings $settings
    Assert-Equal 'palette' $map[[int](ConvertFrom-PSTermKeys -Text 'F1')] 'the first one on a key should win'
    Assert-Equal 'snippet:abc' $map[[int](ConvertFrom-PSTermKeys -Text 'Alt+1')]
    Assert-True (-not ($map.Values -contains 'reconnect')) 'a refused key was mapped'
    Assert-True (-not ($map.Values -contains 'closetab')) 'an emptied command kept its key'
    Assert-Equal 'nexttab' $map[[int](ConvertFrom-PSTermKeys -Text 'Ctrl+Tab')] 'a command not in the file lost its default'
}

Test-Case 'a DNS domain comes from the connection, its folders or the settings, and completes a short host name' {
    $store = New-TestStore
    $site = Add-PSTermFolder -Store $store -Path 'Site A'
    $site.defaults = New-PSTermProfile; $site.defaults.dnsDomain = 'site-a.example.'
    [void](Add-PSTermFolder -Store $store -Path 'Site A/Floor 2')
    $p = New-PSTermProfile -Name 'sw1' -Type SSH; $p.ssh.host = 'sw1'; $p.folder = 'Site A/Floor 2'
    $settings = New-PSTermDefaultSettings; $settings.dnsDomain = 'corp.example'
    $d = Get-PSTermDnsDomain -Store $store -Profile $p -Settings $settings
    Assert-Equal 'site-a.example|Site A' "$($d.Domain)|$($d.From)"
    Assert-Equal 'sw1.site-a.example' (Get-PSTermConnectProfile -Store $store -Profile $p -Settings $settings).ssh.host
    Assert-Equal 'sw1' $p.ssh.host 'the saved connection was changed'
    $p.dnsDomain = 'own.example'
    Assert-Equal 'sw1.own.example' (Get-PSTermConnectProfile -Store $store -Profile $p -Settings $settings).ssh.host
    $q = New-PSTermProfile -Name 'r1' -Type Telnet; $q.telnet.host = 'r1'
    Assert-Equal 'r1.corp.example' (Get-PSTermConnectProfile -Store $store -Profile $q -Settings $settings).telnet.host
    foreach ($as in '192.0.2.1', 'r1.other.example', '2001:db8::1') {
        $q.telnet.host = $as
        Assert-True ([object]::ReferenceEquals($q, (Get-PSTermConnectProfile -Store $store -Profile $q -Settings $settings))) "changed $as"
    }
    $settings.dnsDomain = ''; $q.telnet.host = 'r1'
    Assert-True ([object]::ReferenceEquals($q, (Get-PSTermConnectProfile -Store $store -Profile $q -Settings $settings))) 'no domain, yet copied'
}

Test-Case 'a DNS check offers renames and new addresses, and lists names DNS does not know' {
    $mk = { param($name, $h) $x = New-PSTermProfile -Name $name -Type SSH; $x.ssh.host = $h; $x }
    $entries = @(
        [pscustomobject]@{ Profile = (& $mk '192.0.2.1' '192.0.2.1'); Host = '192.0.2.1'; Query = ''; Reverse = 'core-sw1'; Forward = '' }
        [pscustomobject]@{ Profile = (& $mk 'CORE-SW2' '192.0.2.2'); Host = '192.0.2.2'; Query = 'CORE-SW2.x'; Reverse = 'core-sw2'; Forward = '192.0.2.2' }
        [pscustomobject]@{ Profile = (& $mk 'edge1' '192.0.2.3'); Host = '192.0.2.3'; Query = 'edge1.x'; Reverse = ''; Forward = '192.0.2.30' }
        [pscustomobject]@{ Profile = (& $mk 'gone' 'gone'); Host = 'gone'; Query = 'gone.x'; Reverse = ''; Forward = '' }
        [pscustomobject]@{ Profile = (& $mk 'fine' 'fine'); Host = 'fine'; Query = 'fine.x'; Reverse = ''; Forward = '192.0.2.9' }
        [pscustomobject]@{ Profile = (& $mk 'Lab box' '192.0.2.4'); Host = '192.0.2.4'; Query = ''; Reverse = ''; Forward = '' }
    )
    $found = @(Get-PSTermDnsProposals -Entries $entries)
    Assert-Equal 'Rename:192.0.2.1>core-sw1|Address:edge1>192.0.2.30|NotFound:gone|NotFound:Lab box' (($found | ForEach-Object { "$($_.Kind):$($_.Profile.name)$(if ($_.To) { '>' + $_.To })" }) -join '|')
    Assert-Equal 0 @(Get-PSTermDnsProposals -Entries @()).Count
}

Test-Case 'a new connection also takes the device kind and automatic reconnection from its folder' {
    $store = New-TestStore
    $rec = Add-PSTermFolder -Store $store -Path 'Edge'
    $rec.defaults = New-PSTermProfile; $rec.defaults.autoReconnect = $true; $rec.defaults.devicePreset = 'vyos'
    $p = New-PSTermProfileInFolder -Store $store -Folder 'Edge'
    Assert-True $p.autoReconnect 'automatic reconnection was not taken over'
    Assert-Equal 'vyos' $p.devicePreset
}

Test-Case 'changing folder defaults later does not rewrite existing connections' {
    $store = New-TestStore
    $rec = Add-PSTermFolder -Store $store -Path 'A'
    $rec.defaults = New-PSTermProfile; $rec.defaults.ssh.user = 'one'
    $p = New-PSTermProfileInFolder -Store $store -Folder 'A'
    $rec.defaults.ssh.user = 'two'
    Assert-Equal 'one' $p.ssh.user
}

Test-Case 'folder defaults survive a save and load' {
    $store = New-TestStore
    $rec = Add-PSTermFolder -Store $store -Path 'Core'
    $rec.defaults = New-PSTermProfile; $rec.defaults.ssh.user = 'ops'
    Save-PSTermProfiles -Root $sandbox -Store $store
    $loaded = Import-PSTermProfiles -Root $sandbox
    $found = Get-PSTermFolderRecord -Store $loaded -Path 'Core'
    Assert-Equal 'ops' $found.defaults.ssh.user
}

Test-Case 'renaming a folder moves its subfolders and connections' {
    $store = New-TestStore
    [void](Add-PSTermFolder -Store $store -Path 'Lab/Switches')
    $p = New-PSTermProfile -Name 'sw1'; $p.folder = 'Lab/Switches'
    [void](Set-PSTermProfile -Store $store -Profile $p)
    [void](Rename-PSTermFolder -Store $store -OldPath 'Lab' -NewPath 'Site A')
    Assert-Equal 'Site A/Switches' $p.folder
    Assert-True ($null -ne (Get-PSTermFolderRecord -Store $store -Path 'Site A/Switches')) 'subfolder record not moved'
    Assert-True ($null -eq (Get-PSTermFolderRecord -Store $store -Path 'Lab')) 'old record left behind'
}

Test-Case 'folder names with wildcard characters are plain text when renaming and deleting' {
    $store = New-TestStore
    [void](Add-PSTermFolder -Store $store -Path 'Lab [old]/Sub')
    $inside = New-PSTermProfile -Name 'a'; $inside.folder = 'Lab [old]/Sub'; [void](Set-PSTermProfile -Store $store -Profile $inside)
    [void](Rename-PSTermFolder -Store $store -OldPath 'Lab [old]' -NewPath 'Lab new')
    Assert-Equal 'Lab new/Sub' $inside.folder 'the connection did not move with its folder'
    Assert-True ($null -eq (Get-PSTermFolderRecord -Store $store -Path 'Lab [old]/Sub')) 'the subfolder record stayed behind'

    $s2 = New-TestStore
    [void](Add-PSTermFolder -Store $s2 -Path 'Test*'); [void](Add-PSTermFolder -Store $s2 -Path 'Testing')
    $keep = New-PSTermProfile -Name 'keep'; $keep.folder = 'Testing'; [void](Set-PSTermProfile -Store $s2 -Profile $keep)
    $gone = New-PSTermProfile -Name 'gone'; $gone.folder = 'Test*'; [void](Set-PSTermProfile -Store $s2 -Profile $gone)
    [void](Remove-PSTermFolder -Store $s2 -Path 'Test*' -DeleteContents)
    Assert-True (@($s2.profiles | Where-Object { $_.name -eq 'keep' }).Count -eq 1) 'a connection in another folder was deleted'
    Assert-True (@($s2.profiles | Where-Object { $_.name -eq 'gone' }).Count -eq 0) 'the folder''s own connection was kept'
}

Test-Case 'text filters treat what is typed as plain text' {
    Assert-True (Test-PSTermTextContains 'Core [lab]' '[lab') 'a lone bracket did not match'
    Assert-True (Test-PSTermTextContains 'Core' '') 'an empty filter hid something'
    Assert-True (-not (Test-PSTermTextContains 'Core' '*')) 'a star acted as a wildcard'
}

Test-Case 'a folder cannot be moved into itself' {
    $store = New-TestStore
    [void](Add-PSTermFolder -Store $store -Path 'A')
    Assert-True (-not (Rename-PSTermFolder -Store $store -OldPath 'A' -NewPath 'A/B')) 'moved into itself'
}

Test-Case 'deleting a folder moves its connections up unless told otherwise' {
    $store = New-TestStore
    [void](Add-PSTermFolder -Store $store -Path 'A/B')
    $p = New-PSTermProfile -Name 'x'; $p.folder = 'A/B'
    [void](Set-PSTermProfile -Store $store -Profile $p)
    [void](Remove-PSTermFolder -Store $store -Path 'A/B')
    Assert-Equal 'A' $p.folder
    $deleted = Remove-PSTermFolder -Store $store -Path 'A' -DeleteContents
    Assert-Equal 1 @($deleted).Count
    Assert-Equal 0 @($store.profiles).Count
}

Test-Case 'pinning and unpinning' {
    $store = New-TestStore
    Set-PSTermPinned -Store $store -Id 'a'
    Set-PSTermPinned -Store $store -Id 'b'
    Set-PSTermPinned -Store $store -Id 'a'
    Assert-Equal 2 @($store.pinned).Count 'pinning twice duplicated'
    Set-PSTermPinned -Store $store -Id 'a' -Pinned $false
    Assert-True (-not (Test-PSTermPinned -Store $store -Id 'a')) 'still pinned'
    Assert-True (Test-PSTermPinned -Store $store -Id 'b') 'b lost'
}

Test-Case 'a saved credential keeps its secret out of the store and can be renamed without retyping it' {
    $store = New-TestStore
    $c = Set-PSTermCredential -Store $store -Root $sandbox -Name 'enable' -Secret 'hunter2'
    Assert-True (-not (($store | ConvertTo-Json -Depth 6) -match 'hunter2')) 'secret found in the store'
    Assert-Equal 'hunter2' (Get-PSTermSecret -Root $sandbox -Key $c.secretKey)
    [void](Set-PSTermCredential -Store $store -Root $sandbox -Id $c.id -Name 'enable-lab' -Secret '')
    Assert-Equal 'hunter2' (Get-PSTermSecret -Root $sandbox -Key $c.secretKey) 'blank secret overwrote the stored one'
    Assert-Equal 'enable-lab' (Get-PSTermCredentialById -Store $store -Id $c.id).name
}

Test-Case 'login falls back from the connection to its folder' {
    $store = New-TestStore
    $rec = Add-PSTermFolder -Store $store -Path 'Site'
    $rec.defaults = New-PSTermProfile
    $rec.defaults.ssh.user = 'folderuser'
    $rec.defaults.credentialKey = 'folder:Site'
    [void](Set-PSTermSecret -Root $sandbox -Key 'folder:Site' -Value 'folderpw')
    $p = New-PSTermProfile; $p.folder = 'Site/Floor'
    $login = Resolve-PSTermLogin -Store $store -Root $sandbox -Profile $p
    Assert-Equal 'folderuser' $login.User
    Assert-Equal 'folderpw' $login.Password
    $p.ssh.user = 'mine'
    $mineLogin = Resolve-PSTermLogin -Store $store -Root $sandbox -Profile $p
    Assert-Equal 'mine' $mineLogin.User
    Assert-True ($null -eq $mineLogin.Password) 'the folder user''s password was tried for a different user'
    $p.ssh.user = 'folderuser'
    Assert-Equal 'folderpw' (Resolve-PSTermLogin -Store $store -Root $sandbox -Profile $p).Password 'the same user lost the folder password'
}

function New-LoginStore {
    # Folders with settings: path -> @(user, password); '' for what a folder leaves empty.
    param([hashtable]$Folders)
    $store = New-TestStore
    foreach ($path in @($Folders.Keys)) {
        $rec = Add-PSTermFolder -Store $store -Path $path
        $rec.defaults = New-PSTermProfile
        $rec.defaults.ssh.user = [string]$Folders[$path][0]
        if ($Folders[$path][1]) {
            $rec.defaults.credentialKey = "folder:$path"
            [void](Set-PSTermSecret -Root $sandbox -Key "folder:$path" -Value ([string]$Folders[$path][1]))
        }
    }
    $store
}

function Get-LoginText {
    param($Store, [string]$Folder, [string]$User = '')
    $p = New-PSTermProfile; $p.folder = $Folder; $p.ssh.user = $User
    $login = Resolve-PSTermLogin -Store $Store -Root $sandbox -Profile $p
    "$($login.User)/$($login.Password)"
}

Test-Case 'a subfolder with settings that leave user and password empty passes on the login from above' {
    $store = New-LoginStore @{ 'Site' = @('admin', 'adminpw'); 'Site/Floor' = @('', '') }
    Assert-Equal 'admin/adminpw' (Get-LoginText $store 'Site/Floor')
    Assert-Equal 'admin/adminpw' (Get-LoginText $store 'Site/Floor/Rack') 'two levels down'
    Assert-Equal 'admin/adminpw' (Get-LoginText $store 'Site/Floor' 'admin') 'the same user'
    Assert-Equal 'mine/' (Get-LoginText $store 'Site/Floor' 'mine') 'another user got the password'
}

Test-Case 'a subfolder''s own user or password wins, and a password never goes to another folder''s user' {
    $store = New-LoginStore @{ 'Site' = @('admin', 'adminpw'); 'Site/Ops' = @('ops', ''); 'Site/Rotated' = @('', 'newpw')
        'Site/Own' = @('ops', 'opspw'); 'Site/Own/Inner' = @('', '') }
    Assert-Equal 'ops/' (Get-LoginText $store 'Site/Ops') 'the parent''s password went to the subfolder''s user'
    Assert-Equal 'admin/newpw' (Get-LoginText $store 'Site/Rotated') 'a password of its own with the user from above'
    Assert-Equal 'ops/opspw' (Get-LoginText $store 'Site/Own/Inner')
    Assert-Equal 'admin/adminpw' (Get-LoginText $store 'Site/Own' 'admin') 'a user named further up did not get their own password'
}

Test-Case 'a folder password saved without a user: who it goes to' {
    # No user anywhere above it: whoever logs in.
    $open = New-LoginStore @{ 'Lab' = @('', 'labpw'); 'Lab/Sub' = @('ops', '') }
    Assert-Equal 'ops/labpw' (Get-LoginText $open 'Lab/Sub')
    # A user is named above it: it is that user's, also seen from further down.
    $owned = New-LoginStore @{ 'Site' = @('admin', ''); 'Site/Lab' = @('', 'labpw'); 'Site/Lab/Sub' = @('ops', ''); 'Site/Lab/Plain' = @('', '') }
    Assert-Equal 'admin/labpw' (Get-LoginText $owned 'Site/Lab')
    Assert-Equal 'admin/labpw' (Get-LoginText $owned 'Site/Lab/Plain')
    Assert-Equal 'ops/' (Get-LoginText $owned 'Site/Lab/Sub') 'tried for a different folder''s user'
    # In the folder whose settings apply, as before: with whichever user the connection names.
    Assert-Equal 'mine/labpw' (Get-LoginText $owned 'Site/Lab' 'mine')
}

Test-Case 'a connection outside any folder with settings gets no login from folders' {
    $store = New-LoginStore @{ 'Site' = @('admin', 'adminpw') }
    $found = Get-PSTermFolderLogin -Store $store -Path 'Elsewhere/Deep'
    Assert-Equal '||' "$($found.User)|$($found.CredentialKey)|"
    $none = Get-PSTermFolderLogin -Store $store -Path ''
    Assert-Equal '' $none.User
}

Test-Case 'an SSH connection with no user falls back to the default SSH user from the settings' {
    $r = Join-Path $sandbox 'defuser'; New-Item -ItemType Directory -Path (Join-Path $r 'Profiles') -Force | Out-Null
    $s = Import-PSTermSettings -Root $r; $s.defaultSshUser = 'netops'; Save-PSTermSettings -Root $r -Settings $s
    $store = New-TestStore
    $p = New-PSTermProfile -Type SSH
    Assert-Equal 'netops' (Resolve-PSTermLogin -Store $store -Root $r -Profile $p).User
    $t = New-PSTermProfile -Type Telnet
    Assert-Equal '' (Resolve-PSTermLogin -Store $store -Root $r -Profile $t).User 'a Telnet connection got an SSH user'
}

function New-CredentialStore {
    # One folder "Site" and one connection "sw" in it, and a saved credential "Core" (netadmin/corepw).
    $store = New-TestStore
    $c = Set-PSTermCredential -Store $store -Root $sandbox -Name 'Core' -Username 'netadmin' -Secret 'corepw'
    $rec = Add-PSTermFolder -Store $store -Path 'Site'
    $rec.defaults = New-PSTermProfile
    $p = New-PSTermProfile -Name 'sw' -Type SSH; $p.folder = 'Site/Floor'; $p.ssh.host = '10.0.0.9'
    [void](Set-PSTermProfile -Store $store -Profile $p)
    [pscustomobject]@{ Store = $store; Credential = $c; Folder = $rec; Profile = $p }
}

Test-Case 'a saved credential is the login of a connection, and a change to it reaches the connection' {
    $t = New-CredentialStore
    $t.Profile.ssh.user = 'typed'
    $t.Profile.loginCredentialId = $t.Credential.id
    $login = Resolve-PSTermLogin -Store $t.Store -Root $sandbox -Profile $t.Profile
    Assert-Equal 'netadmin/corepw/Core' "$($login.User)/$($login.Password)/$($login.Credential)"
    [void](Set-PSTermCredential -Store $t.Store -Root $sandbox -Id $t.Credential.id -Name 'Core' -Username 'netadmin2' -Secret 'rotated')
    $login = Resolve-PSTermLogin -Store $t.Store -Root $sandbox -Profile $t.Profile
    Assert-Equal 'netadmin2/rotated' "$($login.User)/$($login.Password)"
}

Test-Case 'a saved credential picked for a folder reaches the connections under it, unless they log in as someone else' {
    $t = New-CredentialStore
    $t.Folder.defaults.loginCredentialId = $t.Credential.id
    $login = Resolve-PSTermLogin -Store $t.Store -Root $sandbox -Profile $t.Profile
    Assert-Equal 'netadmin/corepw/Core' "$($login.User)/$($login.Password)/$($login.Credential)"
    $t.Profile.ssh.user = 'mine'
    $login = Resolve-PSTermLogin -Store $t.Store -Root $sandbox -Profile $t.Profile
    Assert-Equal 'mine/' "$($login.User)/$($login.Password)" 'the credential''s password went to another user'
    $found = Get-PSTermFolderLogin -Store $t.Store -Path 'Site/Floor'
    Assert-Equal 'netadmin/Core/Site' "$($found.User)/$($found.Credential)/$($found.PasswordFolder)"
}

Test-Case '"connect as" another user gets no saved password, from the connection or its folders' {
    $t = New-CredentialStore
    $t.Folder.defaults.loginCredentialId = $t.Credential.id
    $copy = $t.Profile | ConvertTo-Json -Depth 8 | ConvertFrom-Json
    $copy.ssh.user = 'netadmin'
    Add-Member -InputObject $copy -NotePropertyName askPassword -NotePropertyValue $true
    $login = Resolve-PSTermLogin -Store $t.Store -Root $sandbox -Profile $copy
    Assert-Equal 'netadmin/' "$($login.User)/$($login.Password)"
    Assert-Equal '' $login.Credential
}

Test-Case 'deleting a saved credential says who used it, and they keep the user name' {
    $t = New-CredentialStore
    $t.Profile.loginCredentialId = $t.Credential.id
    $t.Folder.defaults.autoEnable.credentialId = $t.Credential.id
    $use = Get-PSTermCredentialUse -Store $t.Store -Id $t.Credential.id
    Assert-Equal '1/1' "$($use.Connections)/$($use.Folders)"
    Remove-PSTermCredential -Store $t.Store -Root $sandbox -Id $t.Credential.id
    Assert-Equal '' $t.Profile.loginCredentialId
    Assert-Equal '' $t.Folder.defaults.autoEnable.credentialId
    Assert-Equal 'netadmin' $t.Profile.ssh.user
    $login = Resolve-PSTermLogin -Store $t.Store -Root $sandbox -Profile $t.Profile
    Assert-Equal 'netadmin/' "$($login.User)/$($login.Password)"
}

Test-Case 'an exported connection carries the user name of its saved credential, not the reference' {
    $t = New-CredentialStore
    $t.Profile.loginCredentialId = $t.Credential.id
    $file = Join-Path $sandbox 'cred-export.psterm'
    [void](Export-PSTermSessions -Store $t.Store -Path $file)
    $text = [IO.File]::ReadAllText($file)
    Assert-True ($text -notmatch [regex]::Escape($t.Credential.id)) 'the credential id was exported'
    Assert-True ($text -notmatch 'corepw') 'the password was exported'
    Assert-True ($text -match 'netadmin') 'the user name was lost'
    Assert-Equal $t.Credential.id $t.Profile.loginCredentialId 'exporting changed the connection'
}

Test-Case 'the key passphrase is a saved credential, counted and cleared like the others' {
    $t = New-CredentialStore
    $t.Profile.ssh.passphraseCredentialId = $t.Credential.id
    Assert-Equal 'corepw' (Get-PSTermKeyPassphrase -Store $t.Store -Root $sandbox -Profile $t.Profile)
    Assert-Equal 'corepw' (Resolve-PSTermDeviceLogin -Profile $t.Profile -Store $t.Store -Root $sandbox).KeyPassphrase 'plugins were not told'
    Assert-Equal 1 (Get-PSTermCredentialUse -Store $t.Store -Id $t.Credential.id).Connections
    $file = Join-Path $sandbox 'key-export.psterm'
    [void](Export-PSTermSessions -Store $t.Store -Path $file)
    Assert-True ([IO.File]::ReadAllText($file) -notmatch [regex]::Escape($t.Credential.id)) 'the credential id was exported'
    Remove-PSTermCredential -Store $t.Store -Root $sandbox -Id $t.Credential.id
    Assert-Equal '' $t.Profile.ssh.passphraseCredentialId
    Assert-True ($null -eq (Get-PSTermKeyPassphrase -Store $t.Store -Root $sandbox -Profile $t.Profile))
}

function New-LookStore {
    # Site (green, highlighting on) > Site/Prod (a red background only) and one connection in each.
    $store = New-TestStore
    $site = Add-PSTermFolder -Store $store -Path 'Site'
    $site.defaults = New-PSTermProfile; $site.defaults.terminal.scheme = 'Green on black'; $site.defaults.terminal.highlight = 'On'
    $prod = Add-PSTermFolder -Store $store -Path 'Site/Prod'
    $prod.defaults = New-PSTermProfile; $prod.defaults.terminal.background = '#3B0D0D'
    [pscustomobject]@{ Store = $store; Site = $site; Prod = $prod }
}
function Get-LookText {
    param($Look)
    "$($Look.Scheme)|$($Look.Foreground)|$($Look.Background)|$($Look.Highlight)"
}

Test-Case 'terminal colors and highlighting come from the nearest place that sets them' {
    $t = New-LookStore
    $settings = New-PSTermDefaultSettings
    $p = New-PSTermProfile; $p.folder = 'Site/Prod/Rack'
    Assert-Equal 'Green on black||#3B0D0D|True' (Get-LookText (Get-PSTermTerminalLook -Store $t.Store -Profile $p -Settings $settings))
    $p.terminal.highlight = 'Off'
    Assert-Equal 'False' (Get-PSTermTerminalLook -Store $t.Store -Profile $p -Settings $settings).Highlight
    # A scheme of its own: single colours from further away belong to another scheme.
    $p.terminal.scheme = 'Blue'
    Assert-Equal 'Blue|||False' (Get-LookText (Get-PSTermTerminalLook -Store $t.Store -Profile $p -Settings $settings))
    # Nothing anywhere: Dark, and the settings decide about highlighting.
    $plain = New-PSTermProfile; $plain.folder = 'Elsewhere'
    $settings.highlightKeywords = $true
    Assert-Equal 'Dark|||True' (Get-LookText (Get-PSTermTerminalLook -Store $t.Store -Profile $plain -Settings $settings))
    $settings.terminalScheme = 'Amber on black'; $settings.terminalBackground = '#101010'
    Assert-Equal 'Amber on black||#101010|True' (Get-LookText (Get-PSTermTerminalLook -Store $t.Store -Profile $plain -Settings $settings))
    # An old connection that said "Light" keeps it.
    $plain.terminal.theme = 'Light'
    Assert-Equal 'Light|||True' (Get-LookText (Get-PSTermTerminalLook -Store $t.Store -Profile $plain -Settings $settings))
}

Test-Case 'colors are not copied into new connections: they follow the folder' {
    $t = New-LookStore
    $new = New-PSTermProfileInFolder -Store $t.Store -Folder 'Site' -Name 'sw'
    Assert-Equal '||' "$($new.terminal.scheme)|$($new.terminal.highlight)|$($new.terminal.background)"
    $t.Site.defaults.terminal.scheme = 'Black'
    Assert-Equal 'Black' (Get-PSTermTerminalLook -Store $t.Store -Profile $new).Scheme
}

Test-Case 'the profile folder can be elsewhere: every file of the user follows, and copying overwrites nothing' {
    $app = Join-Path $sandbox 'app'; New-Item -ItemType Directory -Path (Join-Path $app 'Profiles') -Force | Out-Null
    $own = Join-Path $app 'Profiles'
    Assert-Equal $own (Get-PSTermProfileFolder -Root $app)
    $store = Import-PSTermProfiles -Root $app
    [void](Set-PSTermCredential -Store $store -Root $app -Name 'c' -Secret 's')
    Save-PSTermProfiles -Root $app -Store $store

    $elsewhere = Join-Path $sandbox 'my files'; New-Item -ItemType Directory -Path $elsewhere -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $elsewhere 'settings.json'), '{ "theme": "Light" }')
    Copy-PSTermProfileFiles -From $own -To $elsewhere
    $env:PSTERM_TEST_DIR = $sandbox
    try {
        Set-PSTermProfileFolder -Root $app -Folder '%PSTERM_TEST_DIR%\my files'
        Assert-Equal $elsewhere (Get-PSTermProfileFolder -Root $app)
        foreach ($path in @((Get-PSTermProfilePath -Root $app), (Get-PSTermSecretPath -Root $app), (Get-PSTermSettingsPath -Root $app), (Get-PSTermSnippetPath -Root $app))) {
            Assert-Equal $elsewhere (Split-Path -Parent $path)
        }
        Assert-Equal 'Light' (Import-PSTermSettings -Root $app).theme 'the settings already there were overwritten'
        Assert-Equal 1 @((Import-PSTermProfiles -Root $app).credentials).Count
        # A drive that is not there is still named, not an error.
        Set-PSTermProfileFolder -Root $app -Folder 'Q:\nowhere\psterm'
        Assert-Equal 'Q:\nowhere\psterm' (Get-PSTermProfileFolder -Root $app)
        Set-PSTermProfileFolder -Root $app -Folder ''
        Assert-Equal $own (Get-PSTermProfileFolder -Root $app)
    }
    finally { $env:PSTERM_TEST_DIR = $null }
}

# --------------------------------------------------------- csv import -------

Write-Host "`nCSV and session files" -ForegroundColor Yellow

$netbox = Join-Path $root 'docs\netbox_IP-Adressen.csv'

Test-Case 'a NetBox export is read and its columns recognized' {
    if (-not (Test-Path -LiteralPath $netbox)) { return }
    $csv = Read-PSTermCsv -Path $netbox
    Assert-True ($csv.Rows.Count -gt 50) "rows: $($csv.Rows.Count)"
    $guess = Get-PSTermCsvGuess -Columns $csv.Columns
    Assert-Equal 'IP-Adresse' $guess.Host
    Assert-Equal 'DNS-Name' $guess.Name
    Assert-Equal 'Beschreibung' $guess.Notes
}

Test-Case 'a CSV saved in the Windows code page keeps its umlauts, and a UTF-8 one with a BOM loses nothing' {
    $latin = Join-Path $sandbox 'latin1.csv'
    [IO.File]::WriteAllBytes($latin, [System.Text.Encoding]::GetEncoding(28591).GetBytes("IP;Name`r`n10.0.0.1;B" + [char]0xFC + "ro`r`n"))
    $r = Read-PSTermCsv -Path $latin
    Assert-Equal ('B' + [char]0xFC + 'ro') ([string]$r.Rows[0].Name) 'the umlaut was lost'
    $utf = Join-Path $sandbox 'utf8bom.csv'
    [IO.File]::WriteAllText($utf, "IP;Name`r`n10.0.0.1;B" + [char]0xFC + "ro`r`n", (New-Object System.Text.UTF8Encoding($true)))
    $r = Read-PSTermCsv -Path $utf
    Assert-Equal 'IP' ([string]$r.Columns[0]) 'the BOM ended up in the first column name'
    Assert-Equal ('B' + [char]0xFC + 'ro') ([string]$r.Rows[0].Name)
}

Test-Case 'CSV rows become connections: prefix length stripped, models become subfolders' {
    if (-not (Test-Path -LiteralPath $netbox)) { return }
    $store = New-TestStore
    $csv = Read-PSTermCsv -Path $netbox
    $guess = Get-PSTermCsvGuess -Columns $csv.Columns
    $mapping = @{ Host = $guess.Host; Name = $guess.Name; Notes = $guess.Notes; Folder = '' }
    $profiles = @(ConvertFrom-PSTermCsvRows -Store $store -Rows $csv.Rows -Mapping $mapping -BaseFolder 'NetBox' -GroupBy 'Beschreibung' -StripPrefixLength)
    Assert-Equal $csv.Rows.Count $profiles.Count
    $first = $profiles[0]
    Assert-Equal '10.20.81.50' $first.ssh.host
    Assert-Equal 'sb-0.501' $first.name
    Assert-Equal 'NetBox/Catalyst 3560-CX' $first.folder
    Assert-True (-not $first.autoName) 'a named device should keep its name'
}

Test-Case 'a CSV row without a name is named by its address and flagged for automatic naming' {
    $store = New-TestStore
    $rows = @([pscustomobject]@{ ip = '10.1.1.5/24'; dns = '' })
    $p = @(ConvertFrom-PSTermCsvRows -Store $store -Rows $rows -Mapping @{ Host = 'ip'; Name = 'dns' } -StripPrefixLength)[0]
    Assert-Equal '10.1.1.5' $p.name
    Assert-True $p.autoName 'not flagged'
}

Test-Case 'exporting sessions leaves out passwords and importing gives new ids' {
    $store = New-TestStore
    $rec = Add-PSTermFolder -Store $store -Path 'Lab'
    $rec.defaults = New-PSTermProfile; $rec.defaults.ssh.user = 'ops'; $rec.defaults.credentialKey = 'folder:Lab'
    $p = New-PSTermProfile -Name 'sw1'; $p.folder = 'Lab'; $p.ssh.host = '10.0.0.1'; $p.credentialKey = 'profile:xyz'
    [void](Set-PSTermProfile -Store $store -Profile $p)
    $file = Join-Path $sandbox 'export.psterm'
    $count = Export-PSTermSessions -Store $store -Path $file
    Assert-Equal 1 $count
    $text = Get-Content -Raw -LiteralPath $file
    Assert-True (-not ($text -match 'profile:xyz') -and -not ($text -match 'folder:Lab')) 'a secret key was exported'
    $imported = Import-PSTermSessions -Path $file
    Assert-Equal 1 @($imported.Profiles).Count
    Assert-True ($imported.Profiles[0].id -ne $p.id) 'the id was reused'
    Assert-Equal 'ops' (@($imported.Folders)[0].defaults.ssh.user)
    $target = New-TestStore
    Assert-Equal 1 (Merge-PSTermImportedSessions -Store $target -Profiles $imported.Profiles -Folders $imported.Folders)
    Assert-Equal 0 (Merge-PSTermImportedSessions -Store $target -Profiles (Import-PSTermSessions -Path $file).Profiles) 'a duplicate was added'
}

Test-Case 'an imported file cannot name a stored password, run commands, or log outside the logs folder' {
    $evil = New-PSTermProfile -Name 'x' -Type SSH
    $evil.ssh.host = 'attacker.example'; $evil.credentialKey = 'folder:Lab'
    $evil.autoEnable.credentialId = 'abc'
    $evil.ssh.extraOptions = @('ProxyCommand=calc.exe'); $evil.ssh.remoteCommand = 'id'
    $evil.ssh.forwardAgent = $true; $evil.ssh.autoAcceptHostKey = $true; $evil.ssh.identityFile = '\\server\share\key'
    $evil.shell.commandLine = 'calc.exe'
    $evil.logging.pathTemplate = '..\..\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.cmd'
    $evil | Add-Member -NotePropertyName 'surprise' -NotePropertyValue 'x' -Force
    $folderDefaults = New-PSTermProfile; $folderDefaults.credentialKey = 'folder:Lab'; $folderDefaults.logging.pathTemplate = 'C:\Windows\x.log'
    $doc = [pscustomobject]@{ format = 'psterm-sessions'; version = 1; folders = @([pscustomobject]@{ path = 'Lab'; defaults = $folderDefaults }); profiles = @($evil) }
    $file = Join-Path $sandbox 'evil.psterm'
    [IO.File]::WriteAllText($file, ($doc | ConvertTo-Json -Depth 9))
    $r = Import-PSTermSessions -Path $file
    $p = @($r.Profiles)[0]
    Assert-Equal 'attacker.example' $p.ssh.host 'the host itself should be kept'
    Assert-Equal '' $p.credentialKey; Assert-Equal '' $p.autoEnable.credentialId
    Assert-Equal 0 @($p.ssh.extraOptions).Count; Assert-Equal '' $p.ssh.remoteCommand
    Assert-True (-not $p.ssh.forwardAgent) 'agent forwarding came through'
    Assert-True (-not $p.ssh.autoAcceptHostKey) 'host key auto-accept came through'
    Assert-Equal '' $p.ssh.identityFile; Assert-Equal '' $p.shell.commandLine
    Assert-Equal 'Logs\{name}-{date}.log' $p.logging.pathTemplate
    Assert-True (-not ($p.PSObject.Properties.Name -contains 'surprise')) 'an unknown property was kept'
    $fd = @($r.Folders)[0].defaults
    Assert-Equal '' $fd.credentialKey 'the folder default still names a secret'
    Assert-Equal 'Logs\{name}-{date}.log' $fd.logging.pathTemplate
    Assert-True (@($r.Left).Count -ge 5) "the user is told what was left out: $(@($r.Left) -join '; ')"
}
Test-Case 'an imported file with a harmless profile loses nothing and reports nothing' {
    $p = New-PSTermProfile -Name 'plain' -Type SSH; $p.ssh.host = '10.0.0.1'; $p.ssh.user = 'ops'; $p.logging.pathTemplate = 'Logs\{host}\{name}.log'
    $doc = [pscustomobject]@{ format = 'psterm-sessions'; version = 1; folders = @(); profiles = @($p) }
    $file = Join-Path $sandbox 'plain.psterm'
    [IO.File]::WriteAllText($file, ($doc | ConvertTo-Json -Depth 9))
    $r = Import-PSTermSessions -Path $file
    Assert-Equal 0 @($r.Left).Count "reported: $(@($r.Left) -join '; ')"
    Assert-Equal 'Logs\{host}\{name}.log' @($r.Profiles)[0].logging.pathTemplate
}

Test-Case 'the Cisco highlight preset compiles, has colors for both themes, and does not color zero counters' {
    foreach ($dark in $true, $false) {
        $rules = [PSTerm.Render.HighlightRule[]]@(ConvertTo-PSTermHighlightRule -Rule @(Get-PSTermHighlightPreset -Dark $dark))
        $h = New-Object PSTerm.Render.Highlighter(,$rules)
        Assert-Equal 0 @($h.Errors).Count "errors: $(@($h.Errors) -join '; ')"
        Assert-Equal $rules.Count $h.Count
        $map = New-Object 'int[]' 80
        Assert-True (-not $h.Map('     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored', $map)) 'a zero counter was colored'
        Assert-True ($h.Map('     7 input errors, 3 CRC', $map)) 'a real counter was not colored'
        Assert-True ($h.Map('Gi1/0/3  uplink  notconnect 1 auto auto', $map)) 'notconnect was not colored'
        Assert-True ($h.Map('%LINK-3-UPDOWN: Interface Gi0/1, changed state to down', $map)) 'a severity 3 message was not colored'
        Assert-True ($h.Map('% Invalid input detected at the ^ marker.', $map)) 'an invalid-input error was not colored'
    }
}

Test-Case 'each kind of device has rules: counters that are not zero get a red or orange background' {
    $paint = {
        param([string]$driver, [string]$text, [bool]$dark = $true)
        $rules = [PSTerm.Render.HighlightRule[]]@(ConvertTo-PSTermHighlightRule -Dark $dark -Rule @(Get-PSTermHighlightPreset -Dark $dark -Driver $driver))
        $h = New-Object PSTerm.Render.Highlighter(,$rules)
        if (@($h.Errors).Count) { throw "$driver : $(@($h.Errors) -join '; ')" }
        $map = New-Object 'int[]' ($text.Length + 1)
        if (-not $h.Map($text, $map)) { return 'none' }
        $rule = $h.Rule(@($map | Where-Object { $_ -ge 0 })[0])
        $(if (-not $rule.Back.IsEmpty) { if ($rule.Back.R -gt 200 -and $rule.Back.G -gt 120) { 'orange' } else { 'red' } } else { 'text' })
    }
    foreach ($driver in '', 'cisco-ios', 'cisco-nxos', 'cisco-asa', 'arista-eos', 'juniper-junos', 'vyos') {
        foreach ($dark in $true, $false) { [void](& $paint $driver 'x' $dark) }
    }
    Assert-Equal 'red' (& $paint '' '     12 input errors, 3 CRC, 0 frame, 0 overrun, 0 ignored')
    Assert-Equal 'none' (& $paint '' '     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored')
    Assert-Equal 'orange' (& $paint '' '  Input queue: 0/375/12/0 (size/max/drops/flushes); Total output drops: 0')
    Assert-Equal 'orange' (& $paint '' '  Input queue: 0/375/0/0 (size/max/drops/flushes); Total output drops: 731')
    Assert-Equal 'orange' (& $paint '' '     5 interface resets')
    Assert-Equal 'orange' (& $paint '' '  Half-duplex, 100Mb/s, media type is 10/100/1000BaseTX' $false)
    Assert-Equal 'red' (& $paint '' 'Gi1/0/7   printer   err-disabled 10   auto   auto 10/100/1000BaseTX')
    Assert-Equal 'text' (& $paint '' 'GigabitEthernet1/0/1 is up, line protocol is up (connected)')
    Assert-Equal 'red' (& $paint 'cisco-nxos' '    3 input error  0 short frame  0 overrun   0 underrun  0 ignored')
    Assert-Equal 'orange' (& $paint 'arista-eos' '     0 input errors, 0 CRC, 0 alignment, 0 symbol, 44 input discards')
    Assert-Equal 'red' (& $paint 'juniper-junos' '    Errors: 0, Drops: 0, Framing errors: 9, Runts: 0, Policed discards: 0')
    Assert-Equal 'orange' (& $paint 'juniper-junos' '    Errors: 0, Drops: 15, Framing errors: 0, Runts: 0')
    Assert-Equal 'none' (& $paint 'juniper-junos' '    Errors: 0, Drops: 0, Framing errors: 0, Runts: 0, Policed discards: 0')
    Assert-Equal 'orange' (& $paint 'vyos' '    RX errors 0 dropped 12 overrun 0 mcast 0')

    $own = [pscustomobject]@{ pattern = 'BLK'; style = 'warning' }
    $made = @(ConvertTo-PSTermHighlightRule -Rule @($own) -Dark $false)[0]
    Assert-True (-not $made.Back.IsEmpty) 'a style in highlights.json gave no background'
}

Test-Case 'highlighting is off unless it is switched on, your own rules come first, and bad colors are dropped' {
    $r = Join-Path $sandbox 'hl'; New-Item -ItemType Directory -Path (Join-Path $r 'Profiles') -Force | Out-Null
    $s = New-PSTermDefaultSettings
    Assert-Equal 0 @(Get-PSTermHighlightRules -Root $r -Settings $s).Count 'rules were returned while highlighting was off'
    $s.highlightKeywords = $true
    $presetCount = @(Get-PSTermHighlightRules -Root $r -Settings $s).Count
    Assert-True ($presetCount -gt 3) 'the preset is missing'
    [IO.File]::WriteAllText((Join-Path $r 'Profiles\highlights.json'), '[ {"pattern":"core-[0-9]+","fore":"#112233"}, {"pattern":"x","fore":"not a color"}, {"nopattern":1} ]')
    $rules = @(Get-PSTermHighlightRules -Root $r -Settings $s)
    Assert-Equal ($presetCount + 1) $rules.Count 'a rule with no valid color should be left out, the good one added'
    Assert-Equal 'core-[0-9]+' $rules[0].Pattern 'the user rule is not first'
    Assert-Equal 17 $rules[0].Fore.R
    [IO.File]::WriteAllText((Join-Path $r 'Profiles\highlights.json'), '{ broken')
    Assert-Equal $presetCount @(Get-PSTermHighlightRules -Root $r -Settings $s).Count 'a broken file stopped the preset'
}

Test-Case 'a paste with a reload, an erase or a shutdown of a management interface is flagged, an ordinary one is not' {
    $risky = "interface Vlan1`r`n ip address 10.0.0.2 255.255.255.0`r`n shutdown`r`nexit`r`nreload`r`nwrite erase`r`ndo reload in 5`r`nno vlan 20`r`ncopy tftp: startup-config`r`ncrypto key zeroize rsa"
    $found = @(Find-PSTermRiskyLine -Text $risky)
    Assert-Equal 7 $found.Count "found: $(@($found | ForEach-Object { $_.Text }) -join ' | ')"
    Assert-Equal 3 $found[0].LineNumber 'the shutdown on Vlan1'
    $calm = "interface Gi1/0/5`r`n description printer`r`n shutdown`r`n!`r`nip route 0.0.0.0 0.0.0.0 10.0.0.1`r`nhostname reloader`r`ndescription reload the printer`r`nreload cancel"
    Assert-Equal 0 @(Find-PSTermRiskyLine -Text $calm).Count "wrongly flagged: $(@(Find-PSTermRiskyLine -Text $calm | ForEach-Object { $_.Text }) -join ' | ')"
    Assert-Equal '' (Get-PSTermPasteWarning -Text $calm)
    Assert-True ((Get-PSTermPasteWarning -Text $risky) -match 'line 5: reload') 'the warning does not name the line'
    Assert-Equal 0 @(Find-PSTermRiskyLine -Text '').Count
}
Test-Case 'a paste with curly quotes, a long dash or an invisible space is said so, ordinary text with umlauts is not' {
    Assert-Equal '' (Get-PSTermPasteWarning -Text "description B$([char]0x00FC)ro`r`nno shutdown")
    $text = "show run`r`ndescription $([char]0x201C)uplink$([char]0x201D)`r`nping 10.0.0.1$([char]0x200B)`r`nshow ip int $([char]0x2013) brief"
    $odd = @(Find-PSTermOddCharacter -Text $text)
    Assert-Equal '2,3,4' (($odd | ForEach-Object { $_.LineNumber }) -join ',')
    $warning = Get-PSTermPasteWarning -Text ($text + "`r`nreload")
    Assert-True ($warning -match 'line 5: reload' -and $warning -match 'line 2: curly quotes' -and $warning -match 'line 3: an invisible character') $warning
}

Test-Case 'snippet variables are found once, in order, and replaced as plain text' {
    $text = "hostname {{hostname}}`ninterface Vlan1`n ip address {{ address }} {{mask}}`n description {{hostname}} uplink"
    Assert-Equal 'hostname|address|mask' ((Get-PSTermSnippetVariables -Text $text) -join '|')
    $out = Expand-PSTermSnippet -Text $text -Value @{ hostname = 'sw-lab-1'; Address = '10.0.0.5'; MASK = '255.255.255.0' }
    Assert-True ($out -match 'hostname sw-lab-1') 'hostname'
    Assert-True ($out -match 'ip address 10.0.0.5 255.255.255.0') 'address and mask, in any letter case'
    Assert-True ($out -match 'description sw-lab-1 uplink') 'a variable used twice'
    Assert-Equal 0 @(Get-PSTermSnippetVariables -Text 'no variables here').Count
}

Test-Case 'a snippet value can never add commands, run code or carry a variable of its own' {
    $text = 'hostname {{h}}'
    foreach ($bad in "x`nreload", "x`rreload", "x$([char]27)[2J", "x$([char]0)y") {
        $threw = ''
        try { [void](Expand-PSTermSnippet -Text $text -Value @{ h = $bad }) } catch { $threw = $_.Exception.Message }
        Assert-True ($threw -match 'control character') "accepted a value with a control character: '$threw'"
    }
    $threw = ''
    try { [void](Expand-PSTermSnippet -Text $text -Value @{}) } catch { $threw = $_.Exception.Message }
    Assert-True ($threw -match 'no value') 'a missing value was accepted'
    $threw = ''
    try { [void](Expand-PSTermSnippet -Text $text -Value @{ h = '' }) } catch { $threw = $_.Exception.Message }
    Assert-True ($threw -match 'no value') 'an empty value was accepted'
    Assert-Equal 'hostname $(calc)' (Expand-PSTermSnippet -Text $text -Value @{ h = '$(calc)' }) 'a value was evaluated'
    Assert-Equal 'hostname {{h}}' (Expand-PSTermSnippet -Text $text -Value @{ h = '{{h}}' }) 'a value was searched again for variables'
}

Test-Case 'the lines to send leave out comments, blanks and trailing spaces' {
    $lines = @(ConvertTo-PSTermSnippetLines -Text "! a comment`r`nhostname x   `r`n`r`n  ! indented comment`r`ninterface Gi0/1`r`n description a")
    Assert-Equal 'hostname x|interface Gi0/1| description a' ($lines -join '|')
}

Test-Case 'snippets are saved and read back, the examples appear the first time, and a broken file is kept aside' {
    $r = Join-Path $sandbox 'snip'; New-Item -ItemType Directory -Path (Join-Path $r 'Profiles') -Force | Out-Null
    $first = @(Import-PSTermSnippets -Root $r)
    Assert-True ($first.Count -ge 2) 'no examples the first time'
    Save-PSTermSnippets -Root $r -Snippet @([pscustomobject]@{ id = 'a1'; name = 'One'; text = "line 1`nline 2" })
    $back = @(Import-PSTermSnippets -Root $r)
    Assert-Equal 1 $back.Count; Assert-Equal 'One' $back[0].name; Assert-Equal "line 1`nline 2" $back[0].text
    [IO.File]::WriteAllText((Get-PSTermSnippetPath -Root $r), '{ broken')
    $recovered = @(Import-PSTermSnippets -Root $r -WarningAction SilentlyContinue)
    Assert-True ($recovered.Count -ge 2) 'the examples were not used'
    Assert-True (@(Get-ChildItem (Join-Path $r 'Profiles') -Filter 'snippets*.corrupt-*').Count -ge 1) 'the broken file was not kept'
    Save-PSTermSnippets -Root $r -Snippet @()
    Assert-Equal 0 @(Import-PSTermSnippets -Root $r).Count 'an empty list came back as examples'
}

Test-Case 'automatic reconnection: off by default, and never after a refused login, a logout, a normal end or a failed first connection' {
    $p = New-PSTermProfile -Type SSH
    Assert-True (-not $p.autoReconnect) 'on by default'
    Assert-True (-not (Get-PSTermReconnectDecision -Profile $p -UptimeSeconds 600).Reconnect) 'reconnected with the option off'
    $p.autoReconnect = $true
    $d = Get-PSTermReconnectDecision -Profile $p -UptimeSeconds 600 -ExitCode 255
    Assert-True $d.Reconnect 'a dropped session was not reconnected'
    Assert-Equal 1 $d.Attempt; Assert-Equal 10 $d.DelaySeconds
    Assert-True (-not (Get-PSTermReconnectDecision -Profile $p -UptimeSeconds 600 -ExitCode 255 -AuthFailed $true).Reconnect) 'reconnected after a refused login'
    Assert-True (-not (Get-PSTermReconnectDecision -Profile $p -UptimeSeconds 600 -ExitCode 255 -LastCommand 'logout').Reconnect) 'reconnected after a logout'
    Assert-True (-not (Get-PSTermReconnectDecision -Profile $p -UptimeSeconds 600 -ExitCode 0).Reconnect) 'reconnected after a normal ssh exit'
    Assert-True (-not (Get-PSTermReconnectDecision -Profile $p -UptimeSeconds 1 -NeverConnected $true).Reconnect) 'looped on a first connection that failed'
    $serial = New-PSTermProfile -Type Serial; $serial.autoReconnect = $true
    Assert-True (-not (Get-PSTermReconnectDecision -Profile $serial -UptimeSeconds 600).Reconnect) 'a serial connection was handled here (it reconnects by itself)'
}

Test-Case 'automatic reconnection waits longer each time, outlasts a reload, gives up, and starts again after a session that lasted' {
    $p = New-PSTermProfile -Type Telnet; $p.autoReconnect = $true
    $first = Get-PSTermReconnectDecision -Profile $p -Attempt 0 -UptimeSeconds 2 -NeverConnected $true
    Assert-True (-not $first.Reconnect) 'the first failure of a first connection should stop'
    $delays = @(); $attempt = 1
    while ($true) {
        $d = Get-PSTermReconnectDecision -Profile $p -Attempt $attempt -UptimeSeconds 2 -NeverConnected $true -ExitCode $null
        if (-not $d.Reconnect) { break }
        $delays += $d.DelaySeconds; $attempt = $d.Attempt
    }
    Assert-True ($delays[-1] -gt $delays[0]) "the delay did not grow: $($delays -join ',')"
    Assert-True ((($delays | Measure-Object -Sum).Sum) -ge 450) "a reloading switch is given only $(($delays | Measure-Object -Sum).Sum) s"
    Assert-Equal 12 $attempt
    Assert-True ($d.Why -match '12 attempts') $d.Why
    $again = Get-PSTermReconnectDecision -Profile $p -Attempt 12 -UptimeSeconds 300 -NeverConnected $false
    Assert-True ($again.Reconnect -and $again.Attempt -eq 1) 'a session that lasted a while did not reset the count'
}

Test-Case 'a connection written by hand without an id gets one, which is saved' {
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('psterm-noid-' + [guid]::NewGuid().ToString('N'))
    try {
        [void](New-Item -ItemType Directory -Path (Join-Path $dir 'Profiles'))
        $file = Join-Path $dir 'Profiles\profiles.json'
        [IO.File]::WriteAllText($file, '{"version":2,"profiles":[{"name":"a","type":"SSH","id":"0123"},{"name":"b","type":"SSH"},{"name":"c","type":"Telnet","id":""}]}')
        $first = Import-PSTermProfiles -Root $dir
        $ids = @($first.profiles | ForEach-Object { [string]$_.id })
        Assert-Equal '0123' $ids[0] 'the id that was there changed'
        Assert-True ($ids[1] -and $ids[2]) 'no id was given'
        $again = Import-PSTermProfiles -Root $dir
        Assert-Equal ($ids -join ',') (@($again.profiles | ForEach-Object { [string]$_.id }) -join ',') 'the ids were not saved'
    }
    finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

Test-Case 'a CSV folder column keeps its levels; a slash in a model name does not make one' {
    $store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() }
    $rows = @([pscustomobject]@{ ip = '10.0.0.1'; folder = 'Headquarters/Core'; model = 'C9300-24P/48P' })
    $a = @(ConvertFrom-PSTermCsvRows -Store $store -Rows $rows -Mapping @{ Host = 'ip' } -GroupBy 'folder' -BaseFolder 'Imported')
    Assert-Equal 'Imported/Headquarters/Core' $a[0].folder
    $b = @(ConvertFrom-PSTermCsvRows -Store $store -Rows $rows -Mapping @{ Host = 'ip' } -GroupBy 'model')
    Assert-Equal 'C9300-24P-48P' $b[0].folder
}

Test-Case 'the line being typed is followed through backspace and cancel, and arrow keys are ignored' {
    $s = @{ Buffer = '' }
    Assert-True ($null -eq (ConvertTo-PSTermTypedLine -State $s -Text 'exi'))
    Assert-True ($null -eq (ConvertTo-PSTermTypedLine -State $s -Text ([string][char]27 + '[A')))
    Assert-Equal 'exit' (ConvertTo-PSTermTypedLine -State $s -Text ('t' + "`r"))
    Assert-True ($null -eq (ConvertTo-PSTermTypedLine -State $s -Text 'exitx'))
    Assert-Equal 'exit' (ConvertTo-PSTermTypedLine -State $s -Text ([string][char]127 + "`r"))
    ConvertTo-PSTermTypedLine -State $s -Text 'logou' | Out-Null
    ConvertTo-PSTermTypedLine -State $s -Text ([string][char]3) | Out-Null
    Assert-Equal '' (ConvertTo-PSTermTypedLine -State $s -Text "`r") 'Ctrl+C did not clear the line'
}

Test-Case 'broadcast: only ticked, connected tabs that are not at a password prompt get the line' {
    $tabs = @(
        [pscustomobject]@{ Id = '0'; Name = 'core-1'; Live = $true; LastLine = 'core-1#' },
        [pscustomobject]@{ Id = '1'; Name = 'core-2'; Live = $true; LastLine = 'Password: ' },
        [pscustomobject]@{ Id = '2'; Name = 'edge-1'; Live = $false; LastLine = '' },
        [pscustomobject]@{ Id = '3'; Name = 'edge-2'; Live = $true; LastLine = 'edge-2>' },
        [pscustomobject]@{ Id = '4'; Name = 'unticked'; Live = $true; LastLine = 'x#' })
    $plan = Get-PSTermBroadcastPlan -Tab $tabs -Selected @('0', '1', '2', '3')
    Assert-Equal 'core-1|edge-2' ((@($plan.Send | ForEach-Object { $_.Name })) -join '|')
    Assert-Equal 'core-2|edge-1' ((@($plan.Skipped | ForEach-Object { $_.Name })) -join '|')
    Assert-True ((Format-PSTermBroadcastResult -Plan $plan) -match 'Sent to 2 tabs. core-2 is waiting for a password - skipped. edge-1 is not connected - skipped.') (Format-PSTermBroadcastResult -Plan $plan)
    Assert-Equal 0 @((Get-PSTermBroadcastPlan -Tab $tabs -Selected @()).Send).Count 'nothing ticked should send nothing'
    foreach ($p in 'Password:', 'Enter passphrase for key: ', 'Verify password: ', 'Enable Password:') { Assert-True (Test-PSTermPasswordPromptText -Text $p) "not a prompt: $p" }
    foreach ($p in 'core-1#', 'password-policy# ', 'show password-encryption', '') { Assert-True (-not (Test-PSTermPasswordPromptText -Text $p)) "taken for a prompt: '$p'" }
}

Test-Case 'broadcast: a line must be one ordinary line' {
    Assert-Equal '' (Test-PSTermBroadcastLine -Line 'show clock')
    foreach ($bad in '', '   ', "show clock`rreload", "a`nb", "x$([char]27)[A", "x$([char]3)") { Assert-True ((Test-PSTermBroadcastLine -Line $bad) -ne '') "accepted: '$bad'" }
}

Test-Case 'a file that is not a session file is refused' {
    $file = Join-Path $sandbox 'junk.psterm'
    Set-Content -LiteralPath $file -Value '{"hello": 1}'
    $failed = $false
    try { [void](Import-PSTermSessions -Path $file) } catch { $failed = $true }
    Assert-True $failed 'accepted a file with no format marker'
}

Write-Host "`nFirst available serial port" -ForegroundColor Yellow

Test-Case 'adapters are taken before the built-in port, ports in use are skipped, Bluetooth never' {
    $port = { param($name, $text) [pscustomobject]@{ PortName = $name; Description = $text } }
    $ports = @((& $port 'COM1' 'Communications Port'), (& $port 'COM3' 'Standard Serial over Bluetooth link'),
        (& $port 'COM4' 'USB Serial Port'), (& $port 'COM7' 'Prolific USB-to-Serial Comm Port'))
    Assert-Equal 'COM4,COM7,COM1' (@(Select-PSTermSerialPorts -Ports $ports) -join ',')
    Assert-Equal 'COM7,COM1' (@(Select-PSTermSerialPorts -Ports $ports -Busy @('com4')) -join ',')
    Assert-Equal 0 @(Select-PSTermSerialPorts -Ports @()).Count
    Assert-Equal 0 @(Select-PSTermSerialPorts -Ports @(& $port 'COM3' 'Standard Serial over Bluetooth link')).Count
}

Test-Case 'after a lost cable the same port is reopened; only "first available" moves to a newly plugged one' {
    $choose = { param($present, $before, $follow) [PSTerm.Backends.SerialBackend]::ChooseReturningPort('COM4', [string[]]$present, (New-Object 'System.Collections.Generic.HashSet[string]' (, [string[]]$before)), $follow) }
    Assert-Equal 'COM4' (& $choose @('COM1', 'COM4') @('COM1', 'COM4') $false)
    Assert-True ($null -eq (& $choose @('COM1', 'COM9') @('COM1', 'COM4') $false)) 'a fixed port moved'
    Assert-Equal 'COM9' (& $choose @('COM1', 'COM9') @('COM1', 'COM4') $true)
    Assert-True ($null -eq (& $choose @('COM1') @('COM1', 'COM4') $true)) 'a port that was there all along was taken'
}

Test-Case 'a connection saved for the first available port says so instead of a port name' {
    $p = New-PSTermProfile -Name 'console' -Type Serial; $p.serial.portName = 'auto'
    Assert-Equal 'First available port @ 9600' (Get-PSTermProfileTarget -Profile $p)
}

Write-Host "`nSaving and recovering" -ForegroundColor Yellow

Test-Case 'a save keeps the previous file as .bak and leaves no .tmp behind' {
    $dir = Join-Path $sandbox 'atomic'; New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $f = Join-Path $dir 'x.json'
    Write-PSTermFileAtomic -Path $f -Text 'first'
    Assert-True (-not (Test-Path "$f.bak")) 'a .bak appeared on the very first write'
    Write-PSTermFileAtomic -Path $f -Text 'second'
    Assert-Equal 'second' ([IO.File]::ReadAllText($f))
    Assert-Equal 'first' ([IO.File]::ReadAllText("$f.bak"))
    Assert-True (-not (Test-Path "$f.tmp")) 'the temporary file was left behind'
}
Test-Case 'a text with non-ASCII characters survives a save without a BOM' {
    $f = Join-Path $sandbox 'utf8.json'
    Write-PSTermFileAtomic -Path $f -Text ("caf" + [char]0xE9)
    $b = [IO.File]::ReadAllBytes($f)
    Assert-True ($b[0] -ne 0xEF) 'a BOM was written'
    Assert-Equal ("caf" + [char]0xE9) ([IO.File]::ReadAllText($f))
}
Test-Case 'a corrupt profile file is kept aside and the previous save is restored' {
    $r = Join-Path $sandbox 'recover'; New-Item -ItemType Directory -Path (Join-Path $r 'Profiles') -Force | Out-Null
    $store = Import-PSTermProfiles -Root $r
    $p = New-PSTermProfile -Name 'keep-me' -Type SSH
    $store.profiles = @($store.profiles) + $p
    Save-PSTermProfiles -Root $r -Store $store
    Save-PSTermProfiles -Root $r -Store $store     # the second save makes the .bak
    $path = Get-PSTermProfilePath -Root $r
    [IO.File]::WriteAllText($path, '{ this is not json')
    $loaded = Import-PSTermProfiles -Root $r -WarningAction SilentlyContinue
    Assert-True (@($loaded.profiles | Where-Object { $_.name -eq 'keep-me' }).Count -eq 1) 'the connection was lost'
    Assert-True (@(Get-ChildItem (Split-Path $path) -Filter '*.corrupt-*').Count -ge 1) 'the broken file was not kept'
}
Test-Case 'an unreadable credential file is copied aside before it can be overwritten' {
    $r = Join-Path $sandbox 'secrets'; New-Item -ItemType Directory -Path (Join-Path $r 'Profiles') -Force | Out-Null
    $path = Get-PSTermSecretPath -Root $r
    [IO.File]::WriteAllText($path, '{ broken')
    $table = Import-PSTermSecrets -Root $r -WarningAction SilentlyContinue
    Assert-Equal 0 $table.Count
    Assert-True (@(Get-ChildItem (Split-Path $path) -Filter 'credentials*.corrupt-*').Count -ge 1) 'the unreadable file was not copied aside'
}

    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'SnippetScriptTests.ps1')
    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'WorkspaceTests.ps1')

    Write-Host "`nFound in the audit" -ForegroundColor Yellow

    Test-Case 'a session file with no folders imports; a DNS domain in it is not taken over' {
        $store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() }
        $p = New-PSTermProfile -Name 'sw1'; $p.ssh.host = 'sw1'
        Assert-Equal 1 (Merge-PSTermImportedSessions -Store $store -Profiles @($p) -Folders $null)
        $left = [ordered]@{}
        $q = New-PSTermProfile -Name 'sw2'; $q.dnsDomain = 'their.example'
        Protect-PSTermImportedProfile -Profile $q -Left $left
        Assert-Equal '' $q.dnsDomain
        Assert-True ($left.Contains('DNS domains')) 'the dropped domain was not reported'
    }

    Test-Case 'a .reg dword with the top bit set is read, not the end of the import' {
        $file = Join-Path $sandbox 'big-dword.reg'
        $text = "Windows Registry Editor Version 5.00`r`n`r`n[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\sw1]`r`n" +
            "`"HostName`"=`"192.0.2.1`"`r`n`"PortNumber`"=dword:00000016`r`n`"SomethingNew`"=dword:ffffffff`r`n"
        [IO.File]::WriteAllText($file, $text, [Text.Encoding]::Unicode)
        $sessions = @(Read-PSTermPuttyRegFile -Path $file)
        Assert-Equal 1 $sessions.Count
        Assert-Equal 22 $sessions[0].Values['PortNumber']
        Assert-Equal -1 $sessions[0].Values['SomethingNew']
    }

    Test-Case 'no DNS domain is added to localhost, to an address or to a name with a dot' {
        Assert-Equal 'localhost' (Get-PSTermDnsQueryName -Name 'localhost' -Domain 'site.example')
        Assert-Equal '192.0.2.1' (Get-PSTermDnsQueryName -Name '192.0.2.1' -Domain 'site.example')
        Assert-Equal 'sw1.other.example' (Get-PSTermDnsQueryName -Name 'sw1.other.example' -Domain 'site.example')
        Assert-Equal 'sw1.site.example' (Get-PSTermDnsQueryName -Name 'sw1' -Domain 'site.example')
    }

    Test-Case 'a new connection follows its folder''s width instead of copying it' {
        $store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() }
        $record = Add-PSTermFolder -Store $store -Path 'Core'
        $record.defaults = New-PSTermProfile
        $record.defaults.terminal.columns = '200'
        $p = New-PSTermProfileInFolder -Store $store -Folder 'Core'
        Assert-Equal '' ([string]$p.terminal.columns)
        Assert-Equal 0 (ConvertTo-PSTermColumns -Text '1000') 'wider than 500 columns is refused'
        Assert-Equal 500 (ConvertTo-PSTermColumns -Text '500')
    }

    Test-Case 'Ctrl+Alt with a letter, digit or sign is refused for a command (AltGr types those)' {
        foreach ($k in 'Q', 'D7', 'D0', 'Oem102', 'OemMinus') {
            Assert-True ([bool](Test-PSTermKeysAllowed -Keys ([System.Windows.Forms.Keys]"Control, Alt, $k"))) "Ctrl+Alt+$k was allowed"
        }
        Assert-Equal '' (Test-PSTermKeysAllowed -Keys ([System.Windows.Forms.Keys]'Control, Alt, F5'))
        Assert-Equal '' (Test-PSTermKeysAllowed -Keys ([System.Windows.Forms.Keys]'Control, Alt, Right'))
        Assert-Equal '' (Test-PSTermKeysAllowed -Keys ([System.Windows.Forms.Keys]'Control, Shift, K'))
    }

    Test-Case 'an entry moved to another folder comes last there; a deleted folder''s subfolders keep settings and lines' {
        $store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @(); separators = @() }
        $a = New-PSTermProfile -Name 'a'; $a.folder = 'Old'; $a | Add-Member -NotePropertyName order -NotePropertyValue 0 -Force
        $b = New-PSTermProfile -Name 'b'; $b.folder = 'Old/Sub'; $b | Add-Member -NotePropertyName order -NotePropertyValue 1 -Force
        $store.profiles = @($a, $b)
        foreach ($f in 'Old', 'Old/Sub', 'Other') { [void](Add-PSTermFolder -Store $store -Path $f) }
        $sub = Get-PSTermFolderRecord -Store $store -Path 'Old/Sub'
        $sub.defaults = New-PSTermProfile; $sub.defaults.ssh.user = 'ops'
        $line = Add-PSTermSeparator -Store $store -Folder 'Old/Sub' -Label 'spare'

        [void](Move-PSTermProfileToFolder -Store $store -Id $a.id -Path 'Other')
        Assert-True ($null -eq $a.order) 'the old place number came along'
        [void](Move-PSTermProfileToFolder -Store $store -Id $a.id -Path 'Old')

        [void](Remove-PSTermFolder -Store $store -Path 'Old')
        Assert-Equal '' ([string]$a.folder)
        Assert-True ($null -eq $a.order) 'a connection moved up kept its place number'
        Assert-Equal 'Sub' ([string]$b.folder)
        Assert-Equal 1 ([int]$b.order) 'a connection in a subfolder lost its place'
        $moved = Get-PSTermFolderRecord -Store $store -Path 'Sub'
        Assert-True ($moved -and $moved.defaults -and $moved.defaults.ssh.user -eq 'ops') 'the subfolder lost its settings'
        Assert-Equal 'Sub' ([string]$line.folder)
        Assert-Equal 1 @(Get-PSTermSeparators -Store $store).Count 'the subfolder''s separator was dropped'
        Assert-True (-not (Get-PSTermFolderRecord -Store $store -Path 'Old')) 'the deleted folder is still there'
    }

    Test-Case 'a profile list with a character .NET refuses in paths does not stop PSTerm, and is kept before it is replaced' {
        $r = Join-Path $sandbox 'badlist'; New-Item -ItemType Directory -Path $r -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $r 'profile-folders.json'), '[ { "name": "Team", "folder": "\\\\nas\\psterm|team" } ]')
        $list = @(Get-PSTermProfileList -Root $r -WarningAction SilentlyContinue)
        Assert-Equal 2 $list.Count
        [IO.File]::WriteAllText((Join-Path $r 'profile-folders.json'), '[ { broken')
        Save-PSTermProfileList -Root $r -List @([pscustomobject]@{ Name = 'Lab'; Folder = 'Lab' })
        Assert-True (@(Get-ChildItem -LiteralPath $r -Filter 'profile-folders.json.corrupt-*').Count -ge 1) 'the unreadable list was not kept'
    }

    Test-Case 'a background session (plugin, rollout) connects to the same full host name as a tab' {
        $r = Join-Path $sandbox 'dnsdevice'; New-Item -ItemType Directory -Path (Join-Path $r 'Profiles') -Force | Out-Null
        $store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() }
        $record = Add-PSTermFolder -Store $store -Path 'Site A'
        $record.defaults = New-PSTermProfile; $record.defaults.dnsDomain = 'a.example'
        $p = New-PSTermProfile -Name 'sw1'; $p.ssh.host = 'sw1'; $p.ssh.user = 'ops'; $p.folder = 'Site A'
        $store.profiles = @($p)
        $login = Resolve-PSTermDeviceLogin -Profile $p -Store $store -Root $r
        Assert-Equal 'sw1.a.example' $login.HostName
    }

    Write-Host "`nTwo PCs on one profile folder" -ForegroundColor Yellow

    # Each "PC" holds its own loaded list, as two PSTerm windows on a share do.
    function New-SharedFolder([string]$Name) {
        $r = Join-Path $sandbox $Name; New-Item -ItemType Directory -Path (Join-Path $r 'Profiles') -Force | Out-Null
        $store = Import-PSTermProfiles -Root $r
        $store.profiles = @()
        foreach ($n in 'sw1', 'sw2', 'sw3') { $p = New-PSTermProfile -Name $n; $p.ssh.host = "192.0.2.$($n.Substring(2))"; $store.profiles = @($store.profiles) + $p }
        Save-PSTermProfiles -Root $r -Store $store
        $r
    }
    function Get-ByName($Store, [string]$Name) { @($Store.profiles) | Where-Object { $_.name -eq $Name } | Select-Object -First 1 }

    Test-Case 'what each PC added, changed and deleted is all kept, whoever saves last' {
        $r = New-SharedFolder 'share1'
        $a = Import-PSTermProfiles -Root $r
        $b = Import-PSTermProfiles -Root $r

        (Get-ByName $a 'sw1').ssh.user = 'alice'
        $added = New-PSTermProfile -Name 'from-a'; $a.profiles = @($a.profiles) + $added
        [void](Add-PSTermFolder -Store $a -Path 'Site A')
        Save-PSTermProfiles -Root $r -Store $a

        (Get-ByName $b 'sw1').ssh.port = 2222
        (Get-ByName $b 'sw2').ssh.host = '198.51.100.2'
        $b.profiles = @(@($b.profiles) | Where-Object { $_.name -ne 'sw3' })
        $held = Get-ByName $b 'sw1'
        Save-PSTermProfiles -Root $r -Store $b

        $now = Import-PSTermProfiles -Root $r
        Assert-Equal 'alice' (Get-ByName $now 'sw1').ssh.user "A's change was lost"
        Assert-Equal 2222 (Get-ByName $now 'sw1').ssh.port "B's change to the same connection was lost"
        Assert-Equal '198.51.100.2' (Get-ByName $now 'sw2').ssh.host
        Assert-True ([bool](Get-ByName $now 'from-a')) "A's new connection was lost"
        Assert-True (-not (Get-ByName $now 'sw3')) "B's deletion was undone"
        Assert-True ([bool](Get-PSTermFolderRecord -Store $now -Path 'Site A')) "A's folder was lost"
        # What B holds is up to date, and the objects it held are still the ones in its list.
        Assert-Equal 'alice' $held.ssh.user
        Assert-True ([object]::ReferenceEquals($held, (Get-ByName $b 'sw1'))) 'the object in use was replaced'

        # A has seen nothing of this yet; saving something else there undoes none of it.
        (Get-ByName $a 'sw2').ssh.user = 'alice2'
        Save-PSTermProfiles -Root $r -Store $a
        $now = Import-PSTermProfiles -Root $r
        Assert-Equal 2222 (Get-ByName $now 'sw1').ssh.port
        Assert-Equal '198.51.100.2' (Get-ByName $now 'sw2').ssh.host
        Assert-Equal 'alice2' (Get-ByName $now 'sw2').ssh.user
        Assert-True (-not (Get-ByName $now 'sw3')) 'a deleted connection came back'
    }

    Test-Case 'both change one value: the one saving wins; changed here and deleted there: it stays' {
        $r = New-SharedFolder 'share2'
        $a = Import-PSTermProfiles -Root $r
        $b = Import-PSTermProfiles -Root $r
        (Get-ByName $a 'sw1').ssh.user = 'alice'
        $a.profiles = @(@($a.profiles) | Where-Object { $_.name -ne 'sw2' })
        Save-PSTermProfiles -Root $r -Store $a
        (Get-ByName $b 'sw1').ssh.user = 'bob'
        (Get-ByName $b 'sw2').ssh.user = 'bob'
        Save-PSTermProfiles -Root $r -Store $b
        $now = Import-PSTermProfiles -Root $r
        Assert-Equal 'bob' (Get-ByName $now 'sw1').ssh.user
        Assert-Equal 'bob' (Get-ByName $now 'sw2').ssh.user
        Assert-Equal 3 @($now.profiles).Count
    }

    Test-Case 'pins, separators, sort choices and saved logins from both PCs are kept; one name stays one connection' {
        $r = New-SharedFolder 'share3'
        $a = Import-PSTermProfiles -Root $r
        $b = Import-PSTermProfiles -Root $r
        Set-PSTermPinned -Store $a -Id (Get-ByName $a 'sw1').id -Pinned $true
        $line = Add-PSTermSeparator -Store $a -Folder '' -Label 'core'
        [void](Set-PSTermCredential -Store $a -Root $r -Name 'alice' -Username 'alice' -Secret 'pw-a')
        $a.profiles = @($a.profiles) + (New-PSTermProfile -Name 'new')
        Save-PSTermProfiles -Root $r -Store $a

        Set-PSTermPinned -Store $b -Id (Get-ByName $b 'sw2').id -Pinned $true
        Set-PSTermFolderSort -Store $b -Path '' -By ip -Descending $true
        [void](Set-PSTermCredential -Store $b -Root $r -Name 'bob' -Username 'bob' -Secret 'pw-b')
        $b.profiles = @($b.profiles) + (New-PSTermProfile -Name 'new')
        Save-PSTermProfiles -Root $r -Store $b

        $now = Import-PSTermProfiles -Root $r
        Assert-Equal 2 @($now.pinned).Count
        Assert-Equal 1 @(Get-PSTermSeparators -Store $now).Count
        Assert-Equal 'ip' $now.sort
        Assert-Equal 'alice,bob' ((@($now.credentials | ForEach-Object { $_.name }) | Sort-Object) -join ',')
        Assert-Equal 'pw-a' (Get-PSTermSecret -Root $r -Key ($now.credentials | Where-Object { $_.name -eq 'alice' }).secretKey)
        Assert-Equal 'new,new (2),sw1,sw2,sw3' ((@($now.profiles | ForEach-Object { $_.name }) | Sort-Object) -join ',')
        Assert-Equal 0 @(Get-ChildItem -LiteralPath (Join-Path $r 'Profiles') -Filter '*.lock').Count 'a lock file was left behind'
        Assert-Equal 0 @(Get-ChildItem -LiteralPath (Join-Path $r 'Profiles') -Filter '*.tmp').Count 'a temporary file was left behind'
    }

    Test-Case 'a window that changes nothing takes the other PC''s changes and leaves them be' {
        $r = New-SharedFolder 'share4'
        $a = Import-PSTermProfiles -Root $r
        $b = Import-PSTermProfiles -Root $r
        Assert-True (-not (Sync-PSTermProfiles -Root $r -Store $b)) 'nothing had changed'
        (Get-ByName $a 'sw3').ssh.user = 'alice'
        Save-PSTermProfiles -Root $r -Store $a
        Assert-True (Sync-PSTermProfiles -Root $r -Store $b)
        Assert-Equal 'alice' (Get-ByName $b 'sw3').ssh.user
        Save-PSTermProfiles -Root $r -Store $b
        Assert-Equal 'alice' (Get-ByName (Import-PSTermProfiles -Root $r) 'sw3').ssh.user
    }

    Test-Case 'a blank settings file does not put the settings back to their defaults' {
        $r = New-SharedFolder 'share6'
        $a = New-PSTermDefaultSettings
        Save-PSTermSettings -Root $r -Settings $a
        $a.theme = 'Light'
        Save-PSTermSettings -Root $r -Settings $a
        [System.IO.File]::WriteAllText((Get-PSTermSettingsPath -Root $r), '')
        $a.scrollback = 4321
        Save-PSTermSettings -Root $r -Settings $a
        $now = Import-PSTermSettings -Root $r
        Assert-Equal 'Light' $now.theme
        Assert-Equal 4321 $now.scrollback
    }

    Test-Case 'settings and snippets changed on two PCs keep both changes' {
        $r = New-SharedFolder 'share5'
        Save-PSTermSettings -Root $r -Settings (New-PSTermDefaultSettings)
        $a = Import-PSTermSettings -Root $r
        $b = Import-PSTermSettings -Root $r
        $a.defaultSshUser = 'alice'
        Save-PSTermSettings -Root $r -Settings $a
        $b.scrollback = 4321
        Save-PSTermSettings -Root $r -Settings $b
        $now = Import-PSTermSettings -Root $r
        Assert-Equal 'alice' $now.defaultSshUser
        Assert-Equal 4321 $now.scrollback

        $one = [pscustomobject]@{ id = 'one'; name = 'one'; text = 'show version' }
        [void](Save-PSTermSnippets -Root $r -Snippet @($one))
        $first = @(Import-PSTermSnippets -Root $r)
        $mine = @($first) + [pscustomobject]@{ id = 'a'; name = 'a'; text = 'a' }
        $theirs = @($first) + [pscustomobject]@{ id = 'b'; name = 'b'; text = 'b' }
        [void](Save-PSTermSnippets -Root $r -Snippet $theirs -Base $first)
        $written = @(Save-PSTermSnippets -Root $r -Snippet $mine -Base $first)
        Assert-Equal 'a,b,one' ((@($written | ForEach-Object { $_.name }) | Sort-Object) -join ',')
        Assert-Equal 3 @(Import-PSTermSnippets -Root $r).Count
    }

    Test-Case 'sorting by IP address orders by number, then looks names up' {
        $store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() }
        foreach ($pair in @(@('c', '10.0.0.10'), @('a', '10.0.0.9'), @('d', 'named'), @('e', 'unknown-name'), @('b', '9.9.9.9'))) {
            $p = New-PSTermProfile -Name $pair[0]; $p.ssh.host = $pair[1]; $store.profiles = @($store.profiles) + $p
        }
        $script:PSTermSortWanted.Clear()
        $script:PSTermSortAddresses[[string]$store.profiles[2].id] = @{ Host = 'named'; Address = '10.0.0.1' }
        Set-PSTermFolderSort -Store $store -Path '' -By ip -Descending $false
        $names = @(Get-PSTermFolderEntries -Store $store -Path '' | ForEach-Object { $_.Name }) -join ','
        Assert-Equal 'b,d,a,c,e' $names
        Assert-Equal 1 $script:PSTermSortWanted.Count 'only the name without a known address is looked up'
    }

    Test-Case 'renumbering here does not bring back what was deleted there, and saved logins keep their own names' {
        $r = New-SharedFolder 'share-order'
        $a = Import-PSTermProfiles -Root $r
        $b = Import-PSTermProfiles -Root $r
        [void](Move-PSTermEntry -Store $a -Kind p -Value (Get-ByName $a 'sw1').id -Delta 1)
        $b.profiles = @(@($b.profiles) | Where-Object { $_.name -ne 'sw3' })
        $b.credentials = @([pscustomobject]@{ id = 'from-b'; name = 'admin'; username = 'b'; secretKey = 'credential:from-b' })
        Save-PSTermProfiles -Root $r -Store $b
        $a.credentials = @([pscustomobject]@{ id = 'from-a'; name = 'admin'; username = 'a'; secretKey = 'credential:from-a' })
        Save-PSTermProfiles -Root $r -Store $a
        $now = Import-PSTermProfiles -Root $r
        Assert-True (-not (Get-ByName $now 'sw3')) 'a deleted connection came back'
        Assert-Equal 'admin,admin (2)' (@(@($now.credentials) | ForEach-Object { $_.name } | Sort-Object) -join ',')
    }

    Test-Case 'a file somebody holds for a moment is read and written all the same' {
        $r = New-SharedFolder 'share-busy'
        $path = Get-PSTermProfilePath -Root $r
        $a = Import-PSTermProfiles -Root $r
        $holder = [PowerShell]::Create().AddScript({ param($p) $s = [System.IO.File]::Open($p, 'Open', 'Read', 'None'); Start-Sleep -Milliseconds 900; $s.Dispose() }).AddArgument($path)
        $running = $holder.BeginInvoke()
        try {
            Start-Sleep -Milliseconds 300
            (Get-ByName $a 'sw1').ssh.user = 'patient'
            Save-PSTermProfiles -Root $r -Store $a
        }
        finally { [void]$holder.EndInvoke($running); $holder.Dispose() }
        Assert-Equal 'patient' (Get-ByName (Import-PSTermProfiles -Root $r) 'sw1').ssh.user
        Assert-Equal 0 @(Get-ChildItem -LiteralPath (Split-Path $path) -Filter '*.tmp').Count
        Assert-Equal 0 @(Get-ChildItem -LiteralPath (Split-Path $path) -Filter '*corrupt*').Count 'a busy file was taken for a broken one'
    }

    Test-Case 'snippets without ids can be deleted and edited, and an unreadable file does not take any with it' {
        $r = Join-Path $sandbox 'share-snippets'; New-Item -ItemType Directory -Path (Join-Path $r 'Profiles') -Force | Out-Null
        $path = Get-PSTermSnippetPath -Root $r
        [System.IO.File]::WriteAllText($path, '[{"name":"one","text":"1"},{"name":"two","text":"2"}]')
        $read = @(Import-PSTermSnippets -Root $r)
        $after = @(Save-PSTermSnippets -Root $r -Snippet @($read | Where-Object { $_.name -ne 'two' }) -Base $read)
        Assert-Equal 'one' (@($after | ForEach-Object { $_.name }) -join ',')
        [System.IO.File]::WriteAllText($path, '{ broken')
        $after = @(Save-PSTermSnippets -Root $r -Snippet $after -Base $after -WarningAction SilentlyContinue)
        Assert-Equal 'one' (@(Import-PSTermSnippets -Root $r | ForEach-Object { $_.name }) -join ',')
    }

    Test-Case 'a connection written into the file by hand is taken in once, and a switched folder is not written over' {
        $r = New-SharedFolder 'share-hand'
        $path = Get-PSTermProfilePath -Root $r
        $a = Import-PSTermProfiles -Root $r
        $data = [System.IO.File]::ReadAllText($path) | ConvertFrom-Json
        $data.profiles = @($data.profiles) + [pscustomobject]@{ name = 'by-hand'; type = 'SSH' }
        [System.IO.File]::WriteAllText($path, ($data | ConvertTo-Json -Depth 8))
        [void](Sync-PSTermProfiles -Root $r -Store $a)
        $data.profiles[0].ssh.user = 'again'
        [System.IO.File]::WriteAllText($path, ($data | ConvertTo-Json -Depth 8))
        Save-PSTermProfiles -Root $r -Store $a
        Assert-Equal 'by-hand,sw1,sw2,sw3' (@((Import-PSTermProfiles -Root $r).profiles | ForEach-Object { $_.name } | Sort-Object) -join ',')

        $other = New-SharedFolder 'share-other'
        Assert-Throws { Save-PSTermProfiles -Root $other -Store $a }
        Assert-Equal 3 @((Import-PSTermProfiles -Root $other).profiles).Count 'another folder''s list was written over'
    }

    Test-Case 'a saved login deleted here and renamed there keeps its password' {
        $r = New-SharedFolder 'share-login'
        $a = Import-PSTermProfiles -Root $r
        $c = Set-PSTermCredential -Store $a -Root $r -Name 'Core' -Username 'u' -Secret 'kept'
        Save-PSTermProfiles -Root $r -Store $a
        $b = Import-PSTermProfiles -Root $r
        (Get-PSTermCredentialById -Store $b -Id $c.id).name = 'Core switches'
        Save-PSTermProfiles -Root $r -Store $b
        Remove-PSTermCredential -Store $a -Root $r -Id $c.id
        Assert-Equal 'kept' (Get-PSTermSecret -Root $r -Key ([string]$c.secretKey))
        Remove-PSTermCredential -Store $a -Root $r -Id $c.id
        Assert-Equal $null (Get-PSTermSecret -Root $r -Key ([string]$c.secretKey)) 'a login really deleted kept its password'
    }

    Test-Case 'a scan takes networks, ranges and names, and refuses what it cannot read or too much' {
        $scan = [PSTerm.Automation.SshScanner]
        Assert-Equal '10.1.1.1,10.1.1.2,10.0.0.5,10.0.0.6,sw1.lab,192.0.2.255,192.0.3.0' ($scan::ParseTargets('10.1.1.0/30, 10.0.0.5-6 sw1.lab 192.0.2.255 - 192.0.3.0') -join ',')
        Assert-Equal 254 $scan::ParseTargets('192.168.5.77/24').Count
        foreach ($bad in '10.0.0.0/8', '10.0.0', '10.0.0.9-3', '', '10.0.0.0/20,10.1.0.0/24') {
            Assert-Throws { [PSTerm.Automation.SshScanner]::ParseTargets($bad) }
        }
        Assert-Equal '22,2222' ($scan::ParsePorts('22, 2222,22') -join ',')
        Assert-Throws { [PSTerm.Automation.SshScanner]::ParsePorts('0') }
    }

    Test-Case 'devices a scan found become connections once, with DNS names' {
        $store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() }
        $found = [PSTerm.Automation.SshHost]::new('192.0.2.7', 22, 'SSH-2.0-Cisco-1.25', 'sw7.site.example')
        Assert-Equal 'Cisco-1.25' $found.Software
        Assert-Equal '' (Get-PSTermScanKnown -Store $store -Found $found)
        Assert-Equal 1 (Add-PSTermScanned -Store $store -Found @($found) -Folder 'Lab')
        Assert-Equal 'sw7' $store.profiles[0].name
        Assert-Equal '192.0.2.7' $store.profiles[0].ssh.host
        Assert-Equal 'Lab' $store.profiles[0].folder
        Assert-Equal 'sw7' (Get-PSTermScanKnown -Store $store -Found $found) 'it would be added twice'
    }

# ------------------------------------------------------- undo and backups ---

Write-Host "`nUndo and backups" -ForegroundColor Yellow

# A list of its own, with this many connections saved.
function New-HistoryStore {
    param([int]$Count)
    $folder = Join-Path $sandbox ('history-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path (Join-Path $folder 'Profiles') -Force | Out-Null
    $list = Import-PSTermProfiles -Root $folder
    $list.profiles = @()
    for ($i = 1; $i -le $Count; $i++) {
        $profile = ConvertFrom-PSTermQuickConnect -Text "admin@10.0.0.$i"
        $profile.name = "sw$i"
        $list.profiles = @($list.profiles) + $profile
    }
    Save-PSTermProfiles -Root $folder -Store $list
    [pscustomobject]@{ Root = $folder; Store = $list }
}

Test-Case 'single items of a backup are taken over: restored, deleted, reverted, merged and copied, and one undo takes it back' {
    $one = New-HistoryStore 4
    $one.Store.profiles[0].folder = 'Lab/Core'
    [void](Add-PSTermFolder -Store $one.Store -Path 'Lab/Core')
    Save-PSTermProfiles -Root $one.Root -Store $one.Store
    $backup = Read-PSTermBackup -Path (@(Get-PSTermProfileBackups -Root $one.Root)[0].Path)
    Assert-Equal 0 @(Compare-PSTermStore -Current $one.Store -Backup $backup).Count 'a fresh copy differs'

    # sw1 and its folder are deleted, sw2 and sw3 changed, sw5 added.
    $one.Store.profiles = @($one.Store.profiles | Where-Object { $_.name -ne 'sw1' })
    $one.Store.folders = @()
    $sw2 = @($one.Store.profiles | Where-Object { $_.name -eq 'sw2' })[0]; $sw2.ssh.host = '192.0.2.2'; $sw2.ssh.user = 'other'
    $sw3 = @($one.Store.profiles | Where-Object { $_.name -eq 'sw3' })[0]; $sw3.ssh.port = 2222
    $new = ConvertFrom-PSTermQuickConnect -Text 'admin@10.0.0.5'; $new.name = 'sw5'
    $one.Store.profiles = @($one.Store.profiles) + $new
    Save-PSTermProfiles -Root $one.Root -Store $one.Store

    $changes = @(Compare-PSTermStore -Current $one.Store -Backup $backup)
    $of = { param($name, $kind = 'Connection') @($changes | Where-Object { $_.Name -eq $name -and $_.Kind -eq $kind })[0] }
    Assert-Equal 'missing' (& $of 'sw1').Status
    Assert-Equal 'added' (& $of 'sw5').Status
    Assert-Equal 'changed' (& $of 'sw2').Status
    Assert-Equal 'ssh.host,ssh.user' ((@((& $of 'sw2').Fields | ForEach-Object { $_.Path }) | Sort-Object) -join ',')

    (& $of 'sw1').Action = 'backup'
    (& $of 'sw5').Action = 'backup'
    $merge = & $of 'sw2'; $merge.Action = 'merge'; $merge.Take = @('ssh.host')
    (& $of 'sw3').Action = 'copy'
    $result = Restore-PSTermStoreItems -Root $one.Root -Store $one.Store -Backup $backup -Change $changes
    Assert-Equal 4 $result.Done
    $now = Import-PSTermProfiles -Root $one.Root
    $get = { param($name) @($now.profiles | Where-Object { $_.name -eq $name })[0] }
    Assert-Equal 'sw1,sw2,sw3,sw3 (backup),sw4' ((@($now.profiles | ForEach-Object { $_.name }) | Sort-Object) -join ',')
    Assert-Equal '10.0.0.2' (& $get 'sw2').ssh.host 'the merged field'
    Assert-Equal 'other' (& $get 'sw2').ssh.user 'a field that was not taken changed'
    Assert-Equal 2222 (& $get 'sw3').ssh.port 'the present one changed when a copy was added'
    Assert-Equal 22 (& $get 'sw3 (backup)').ssh.port
    Assert-True (@($now.folders | ForEach-Object { $_.path }) -contains 'Lab/Core') 'the folder of the restored connection is missing'

    Assert-True (Undo-PSTermStore -Root $one.Root -Store $one.Store) 'nothing to undo'
    Assert-Equal 'sw2,sw3,sw4,sw5' ((@($one.Store.profiles | ForEach-Object { $_.name }) | Sort-Object) -join ',') 'undo'
}

Test-Case 'deleting every connection can be undone and done again, on disk too' {
    $one = New-HistoryStore 100
    $one.Store.profiles = @()
    Save-PSTermProfiles -Root $one.Root -Store $one.Store
    Assert-Equal 0 @((Import-PSTermProfiles -Root $one.Root).profiles).Count 'not deleted'
    Assert-True (Undo-PSTermStore -Root $one.Root -Store $one.Store) 'nothing to undo'
    Assert-Equal 100 @($one.Store.profiles).Count 'undo, in the window'
    Assert-Equal 100 @((Import-PSTermProfiles -Root $one.Root).profiles).Count 'undo, on disk'
    Assert-True (Undo-PSTermStore -Root $one.Root -Store $one.Store -Redo) 'nothing to redo'
    Assert-Equal 0 @((Import-PSTermProfiles -Root $one.Root).profiles).Count 'redo, on disk'
}

Test-Case 'undoing a deletion brings the saved password back with the connection' {
    $one = New-HistoryStore 2
    $first = $one.Store.profiles[0]
    $first.credentialKey = Set-PSTermSecret -Root $one.Root -Key "profile:$($first.id)" -Value 'undo-test-value'
    Save-PSTermProfiles -Root $one.Root -Store $one.Store
    $key = [string]$first.credentialKey
    $one.Store.profiles = @($one.Store.profiles | Select-Object -Skip 1)
    Save-PSTermProfiles -Root $one.Root -Store $one.Store
    Remove-PSTermSecret -Root $one.Root -Key $key
    Assert-True (-not (Test-PSTermSecretSaved -Root $one.Root -Key $key)) 'the password was not removed'
    [void](Undo-PSTermStore -Root $one.Root -Store $one.Store)
    Assert-Equal 'undo-test-value' (Get-PSTermSecret -Root $one.Root -Key $key)
}

Test-Case 'undo takes back one edit at a time, and a new change ends what could be redone' {
    $one = New-HistoryStore 2
    $one.Store.profiles[0].name = 'renamed'
    Save-PSTermProfiles -Root $one.Root -Store $one.Store
    $one.Store.profiles[1].name = 'renamed too'
    Save-PSTermProfiles -Root $one.Root -Store $one.Store
    [void](Undo-PSTermStore -Root $one.Root -Store $one.Store)
    Assert-Equal 'renamed|sw2' (@($one.Store.profiles | ForEach-Object { $_.name }) -join '|') 'the last edit only'
    $one.Store.profiles[1].name = 'other'
    Save-PSTermProfiles -Root $one.Root -Store $one.Store
    Assert-Equal 0 (Get-PSTermHistoryCount -Root $one.Root -Redo) 'redo left after a new change'
}

Test-Case 'a save that changes nothing adds nothing to undo' {
    $one = New-HistoryStore 1
    $before = Get-PSTermHistoryCount -Root $one.Root
    Save-PSTermProfiles -Root $one.Root -Store $one.Store
    Assert-Equal $before (Get-PSTermHistoryCount -Root $one.Root)
}

Test-Case 'every saved version is copied to Backups, the one before the first change included' {
    $one = New-HistoryStore 3
    $one.Store.profiles = @($one.Store.profiles | Select-Object -First 1)
    Save-PSTermProfiles -Root $one.Root -Store $one.Store
    $copies = @(Get-PSTermProfileBackups -Root $one.Root)
    Assert-True ($copies.Count -ge 2) "$($copies.Count) copies"
    $counts = @($copies | ForEach-Object { @((Get-Content -Raw -LiteralPath $_.Path | ConvertFrom-Json).profiles).Count })
    Assert-Equal 1 $counts[0] 'the newest'
    Assert-Equal 3 $counts[1] 'the one before'
}

Test-Case 'old copies are thinned to the last forty and one a day' {
    $one = New-HistoryStore 1
    $folder = Get-PSTermBackupFolder -Path (Get-PSTermProfilePath -Root $one.Root)
    Get-ChildItem -LiteralPath $folder | Remove-Item
    foreach ($day in 1..40) {
        $stamp = (Get-Date).AddDays(-$day).ToString('yyyyMMdd')
        foreach ($n in 1..3) { Set-Content -LiteralPath (Join-Path $folder "profiles-$stamp-12000$n-000.json") -Value '{}' }
    }
    Backup-PSTermProfiles -Path (Get-PSTermProfilePath -Root $one.Root) -Text '{}'
    $kept = @(Get-ChildItem -LiteralPath $folder -Filter 'profiles-*.json')
    Assert-True ($kept.Count -le 70 -and $kept.Count -ge 40) "$($kept.Count) kept"
}

Test-Case 'a list file that cannot be read is replaced by the newest copy that can' {
    $one = New-HistoryStore 4
    Set-Content -LiteralPath (Get-PSTermProfilePath -Root $one.Root) -Value '{ "version": 2, "profiles": [ {' -NoNewline
    $again = Import-PSTermProfiles -Root $one.Root -WarningAction SilentlyContinue
    Assert-Equal 4 @($again.profiles).Count 'not taken from the backup'
}
}
finally {
    Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host ("-" * 60)
$total = $script:Passed + $script:Failed
if ($script:Failed -eq 0) {
    Write-Host "All $total profile tests passed." -ForegroundColor Green
    exit 0
}
else {
    Write-Host "$($script:Failed) of $total profile tests FAILED." -ForegroundColor Red
    Write-Host ""
    foreach ($f in $script:Failures) { Write-Host $f -ForegroundColor Red }
    exit 1
}
