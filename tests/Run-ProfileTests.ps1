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

Test-Case 'migrating twice does not happen - the file is v2 afterwards' {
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
    catch { Assert-True ($_.Exception.Message -match 'COM port') "got: $($_.Exception.Message)" }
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

Test-Case 'a quick credential keeps its secret out of the store and can be renamed without retyping it' {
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

# --------------------------------------------------------- csv import -------

Write-Host "`nCSV and session files" -ForegroundColor Yellow

$netbox = Join-Path $root 'docs\netbox_IP-Adressen.csv'

Test-Case 'a NetBox export is read and its columns recognised' {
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

Test-Case 'the Cisco highlight preset compiles, has colours for both themes, and does not colour zero counters' {
    foreach ($dark in $true, $false) {
        $rules = [PSTerm.Render.HighlightRule[]]@(ConvertTo-PSTermHighlightRule -Rule @(Get-PSTermHighlightPreset -Dark $dark))
        $h = New-Object PSTerm.Render.Highlighter(,$rules)
        Assert-Equal 0 @($h.Errors).Count "errors: $(@($h.Errors) -join '; ')"
        Assert-Equal $rules.Count $h.Count
        $map = New-Object 'int[]' 80
        Assert-True (-not $h.Map('     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored', $map)) 'a zero counter was coloured'
        Assert-True ($h.Map('     7 input errors, 3 CRC', $map)) 'a real counter was not coloured'
        Assert-True ($h.Map('Gi1/0/3  uplink  notconnect 1 auto auto', $map)) 'notconnect was not coloured'
        Assert-True ($h.Map('%LINK-3-UPDOWN: Interface Gi0/1, changed state to down', $map)) 'a severity 3 message was not coloured'
        Assert-True ($h.Map('% Invalid input detected at the ^ marker.', $map)) 'an invalid-input error was not coloured'
    }
}

Test-Case 'highlighting is off unless it is switched on, your own rules come first, and bad colours are dropped' {
    $r = Join-Path $sandbox 'hl'; New-Item -ItemType Directory -Path (Join-Path $r 'Profiles') -Force | Out-Null
    $s = New-PSTermDefaultSettings
    Assert-Equal 0 @(Get-PSTermHighlightRules -Root $r -Settings $s).Count 'rules were returned while highlighting was off'
    $s.highlightKeywords = $true
    $presetCount = @(Get-PSTermHighlightRules -Root $r -Settings $s).Count
    Assert-True ($presetCount -gt 3) 'the preset is missing'
    [IO.File]::WriteAllText((Join-Path $r 'Profiles\highlights.json'), '[ {"pattern":"core-[0-9]+","fore":"#112233"}, {"pattern":"x","fore":"not a colour"}, {"nopattern":1} ]')
    $rules = @(Get-PSTermHighlightRules -Root $r -Settings $s)
    Assert-Equal ($presetCount + 1) $rules.Count 'a rule with no valid colour should be left out, the good one added'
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

Test-Case 'automatic reconnection gives up after five tries, waits longer, and starts again after a session that lasted' {
    $p = New-PSTermProfile -Type Telnet; $p.autoReconnect = $true
    $delays = @(); $attempt = 0
    for ($i = 0; $i -lt 5; $i++) {
        $d = Get-PSTermReconnectDecision -Profile $p -Attempt $attempt -UptimeSeconds 2 -NeverConnected $true -ExitCode $null
        if ($i -eq 0) { Assert-True (-not $d.Reconnect) 'the first failure of a first connection should stop' ; $attempt = 1; continue }
        Assert-True $d.Reconnect "attempt $($i + 1) was refused: $($d.Why)"
        $delays += $d.DelaySeconds; $attempt = $d.Attempt
    }
    Assert-True ($delays[-1] -gt $delays[0]) "the delay did not grow: $($delays -join ',')"
    $stop = Get-PSTermReconnectDecision -Profile $p -Attempt 5 -UptimeSeconds 2 -NeverConnected $true
    Assert-True (-not $stop.Reconnect) 'went on past five attempts'
    Assert-True ($stop.Why -match '5 attempts') $stop.Why
    $again = Get-PSTermReconnectDecision -Profile $p -Attempt 5 -UptimeSeconds 300 -NeverConnected $false
    Assert-True ($again.Reconnect -and $again.Attempt -eq 1) 'a session that lasted a while did not reset the count'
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
