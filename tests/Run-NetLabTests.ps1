<#
.SYNOPSIS
    PSTerm against a fake switch behind a real network: SSH and Telnet to the lab container.

.DESCRIPTION
    Opt-in, not part of Run-AllTests.ps1. It needs the lab container described in tests\Lab\README.md
    (a Debian container whose login shell is tests\Lab\fakeios.py, reachable by SSH and Telnet).

    What it adds to the unit tests: real TCP connections, the real ssh.exe through a pseudo-console,
    the real telnetd negotiating its options, a device that answers on its own time, that ignores
    Ctrl+C during a ping and that interrupts typing with log messages. What it does not prove: how a
    real Cisco IOS behaves. Run tests\Run-LabTests.ps1 against real switches for that.

    The user name and passwords are those of the throwaway lab account (admin / lab, enable lab).

.EXAMPLE
    powershell -NoProfile -STA -File tests\Run-NetLabTests.ps1 -Address 192.168.1.9
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Address,
    # The GNS3 server of the lab (tests\Lab\README.md): two FRRouting routers on Telnet consoles 5000 and 5001.
    # Without it only the fake switch is tested.
    [string]$GnsAddress = '',
    # A switch running real IOS XE in Cisco Modeling Labs (user lab / password lab / enable lab, Telnet and SSH on),
    # and a second device it can ping. Without -IosAddress the real-IOS section is skipped.
    [string]$IosAddress = '',
    [string]$IosPeer = '',
    # A Cisco ASAv in Cisco Modeling Labs (the file Fixtures NetLabAsa.ps1); without it the ASA section is skipped.
    [string]$AsaAddress = '',
    # A VyOS rolling release (the live ISO will do; user vyos / password vyos, SSH on); the file Fixtures NetLabVyos.ps1.
    [string]$VyosAddress = '',
    [string]$IosHostname = 'sw1',
    [string]$User = 'admin',
    [string]$Password = 'lab',
    [string]$EnableSecret = 'lab',
    # Only the tests whose name contains this text (while working on one section).
    [string]$Only = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { throw 'Run this with -STA.' }

$root = Split-Path -Parent $PSScriptRoot
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
. (Join-Path $root 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $root
foreach ($f in 'Settings', 'Secrets', 'Profiles', 'Store', 'Importers', 'CloudLmc', 'Connect', 'Device', 'DeviceParsers') { . (Join-Path $root "src\$f.ps1") }
[void](Test-PSTermDpapiAvailable)

$script:Passed = 0; $script:Failed = 0
$script:Failures = New-Object System.Collections.Generic.List[string]
function Test-Case {
    param([string]$Name, [scriptblock]$Body)
    if ($Only -and $Name -notlike "*$Only*") { return }
    try { & $Body; $script:Passed++; Write-Host "  PASS  $Name" -ForegroundColor DarkGreen }
    catch { $script:Failed++; $m = "  FAIL  $Name`n        $($_.Exception.Message)"; $script:Failures.Add($m); Write-Host $m -ForegroundColor Red }
}
function Assert-True { param($Condition, [string]$Because = '') if (-not $Condition) { throw "expected true: $Because" } }

$sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-netlab-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $sandbox 'Profiles') -Force | Out-Null
$store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() }
[void](Set-PSTermCredential -Store $store -Root $sandbox -Name 'lab login' -Username $User -Secret $Password)
[void](Set-PSTermCredential -Store $store -Root $sandbox -Name 'lab enable' -Secret $EnableSecret)

[void](Set-PSTermCredential -Store $store -Root $sandbox -Name 'ios login' -Username 'lab' -Secret 'lab')
[void](Set-PSTermCredential -Store $store -Root $sandbox -Name 'ios enable' -Secret 'lab')

function Open-IosDevice([string]$Type, [switch]$Enter, [string]$Address = '') {
    $addr = $(if ($Address) { $Address } else { $IosAddress })
    $p = New-PSTermProfile -Name "ios $Type" -Type $Type
    if ($Type -eq 'SSH') {
        $p.ssh.host = $addr
        $p.ssh.extraOptions = @("UserKnownHostsFile=$(Join-Path $sandbox 'known_hosts')", 'HostKeyAlgorithms=+ssh-rsa', 'KexAlgorithms=+diffie-hellman-group14-sha1')
    }
    else { $p.telnet.host = $addr }
    $a = @{ Profile = $p; Store = $store; Root = $sandbox; Credential = 'ios login'; EnableCredential = 'ios enable'; Enter = $Enter }
    if ($Type -eq 'SSH') { $a.AcceptHostKey = $true }
    Connect-PSTermDevice @a
}

function Open-Device([string]$Type, [switch]$Enter) {
    $p = New-PSTermProfile -Name "netlab $Type" -Type $Type
    if ($Type -eq 'SSH') {
        $p.ssh.host = $Address
        $p.ssh.extraOptions = @("UserKnownHostsFile=$(Join-Path $sandbox 'known_hosts')")
    }
    else { $p.telnet.host = $Address }
    $a = @{ Profile = $p; Store = $store; Root = $sandbox; Credential = 'lab login'; EnableCredential = 'lab enable'; Enter = $Enter }
    if ($Type -eq 'SSH') { $a.AcceptHostKey = $true }
    Connect-PSTermDevice @a
}

# ---- a terminal wired to a real connection, driven by feeding what a key press would send ------------

$ctrlC = [string][char]3; $abortKey = [string][char]0x1e   # Ctrl+C, and Ctrl+Shift+6 (Ctrl+^)

function Pump([int]$Ms) {
    $end = [DateTime]::UtcNow.AddMilliseconds($Ms)
    while ([DateTime]::UtcNow -lt $end) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 15 }
}
function Get-ScreenText($term) {
    $s = $term.Terminal.Screen
    $first = [Math]::Max(0, [int]$s.HistoryCount - 300)
    $last = [int]$s.HistoryCount + [int]$s.Rows - 1
    (($first..$last | ForEach-Object { $s.GetLineText($_).TrimEnd() }) -join "`n")
}
function Wait-ForText($term, [string]$Pattern, [int]$TimeoutMs = 15000) {
    $end = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    while ([DateTime]::UtcNow -lt $end) {
        Pump 100
        if ((Get-ScreenText $term) -match $Pattern) { return $true }
    }
    $false
}
function Open-Terminal {
    $p = New-PSTermProfile -Name 'netlab terminal' -Type 'Telnet'; $p.telnet.host = $Address
    $term = New-Object PSTerm.Render.TerminalControl
    $frm = New-Object System.Windows.Forms.Form; $frm.Width = 1000; $frm.Height = 700; $frm.Controls.Add($term); $term.Dock = 'Fill'; $frm.Show(); Pump 200
    $backend = New-PSTermBackend -Profile $p -Cols $term.Cols -Rows $term.Rows -User $User
    $decoder = New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)
    $session = New-Object PSTerm.TerminalSession($backend, $term, $term.Terminal, $decoder)
    $session.SynchronizingObject = $term
    $session.Connect()
    $ctx = [pscustomobject]@{ Form = $frm; Term = $term; Session = $session }
    Assert-True (Wait-ForText $term 'login:') 'no login prompt from telnetd'
    $session.Send("$User`r"); Assert-True (Wait-ForText $term 'Password:') 'no password prompt'
    $session.Send("$Password`r"); Assert-True (Wait-ForText $term 'Switch>') 'no Switch> prompt after login'
    $session.Send("enable`r"); Assert-True (Wait-ForText $term 'Password:\s*$') 'no enable password prompt'
    $session.Send("$EnableSecret`r"); Assert-True (Wait-ForText $term 'Switch#\s*$') 'no Switch# prompt after enable'
    $ctx
}
function Open-IosTerminal {
    # A Telnet terminal logged in to the real IOS XE switch and in privileged mode.
    $p = New-PSTermProfile -Name 'ios terminal' -Type 'Telnet'; $p.telnet.host = $IosAddress
    $term = New-Object PSTerm.Render.TerminalControl
    $frm = New-Object System.Windows.Forms.Form; $frm.Width = 1000; $frm.Height = 700; $frm.Controls.Add($term); $term.Dock = 'Fill'; $frm.Show(); Pump 200
    $backend = New-PSTermBackend -Profile $p -Cols $term.Cols -Rows $term.Rows -User 'lab'
    $decoder = New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)
    $session = New-Object PSTerm.TerminalSession($backend, $term, $term.Terminal, $decoder)
    $session.SynchronizingObject = $term
    $session.Connect()
    $ctx = [pscustomobject]@{ Form = $frm; Term = $term; Session = $session }
    Assert-True (Wait-ForText $term 'Username:') 'no Username: prompt from IOS'
    $session.Send("lab`r"); Assert-True (Wait-ForText $term 'Password:') 'no Password: prompt'
    $session.Send("lab`r"); Assert-True (Wait-ForText $term "$IosHostname[>#]\s*$") 'no prompt after login'
    # A user with privilege 15 lands in privileged mode at once; one with less has to say enable.
    if ((Get-ScreenText $term) -notmatch "$IosHostname#\s*$") {
        $session.Send("enable`r"); Assert-True (Wait-ForText $term 'Password:\s*$') 'no enable password prompt'
        $session.Send("lab`r"); Assert-True (Wait-ForText $term "$IosHostname#\s*$") 'no privileged prompt after enable'
    }
    $ctx
}
function Open-ConsoleTerminal([int]$Port) {
    # A Telnet console server line: no login, a shell prompt after an Enter.
    $p = New-PSTermProfile -Name "console $Port" -Type 'Telnet'; $p.telnet.host = $GnsAddress; $p.telnet.port = $Port
    $term = New-Object PSTerm.Render.TerminalControl
    $frm = New-Object System.Windows.Forms.Form; $frm.Width = 1000; $frm.Height = 700; $frm.Controls.Add($term); $term.Dock = 'Fill'; $frm.Show(); Pump 200
    $backend = New-PSTermBackend -Profile $p -Cols $term.Cols -Rows $term.Rows -User ''
    $decoder = New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)
    $session = New-Object PSTerm.TerminalSession($backend, $term, $term.Terminal, $decoder)
    $session.SynchronizingObject = $term
    $session.Connect()
    $ctx = [pscustomobject]@{ Form = $frm; Term = $term; Session = $session }
    Pump 1000; $session.Send("`r")
    Assert-True (Wait-ForText $term '/ #\s*$') "no shell prompt on console $Port"
    $ctx
}
function Close-Terminal($ctx) {
    try { $ctx.Session.Dispose() } catch { }
    try { $ctx.Form.Close(); $ctx.Form.Dispose() } catch { }
}

Write-Host "`nPSTerm network lab tests ($Address)" -ForegroundColor Cyan
Write-Host ("-" * 60)

try {
    foreach ($type in 'SSH', 'Telnet') {
        Write-Host "`n$type, through the device layer" -ForegroundColor Yellow
        Test-Case "$type logs in, enters privileged mode and runs a command" {
            $s = Open-Device $type -Enter
            try {
                Assert-True ($s.Mode -eq 'Privileged') "mode: $($s.Mode)"
                $r = Invoke-PSTermCommand $s 'show version | include uptime'
                Assert-True ($r.Succeeded -and $r.Lines.Count -eq 1 -and $r.Lines[0] -match 'uptime') "got: $($r.Lines -join ' | ')"
                $r = Invoke-PSTermCommand $s 'sh ip int br | i down'
                Assert-True ($r.Succeeded -and $r.Lines.Count -gt 5) "abbreviated command with a filter: $($r.Lines.Count) lines"
            }
            finally { Disconnect-PSTermDevice $s }
        }
        Test-Case "$type reports a refused command as an error" {
            $s = Open-Device $type
            try { Assert-True (-not (Invoke-PSTermCommand $s 'show nonsense').Succeeded) 'it succeeded' }
            finally { Disconnect-PSTermDevice $s }
        }
        Test-Case "$type answers the pager and returns the whole configuration" {
            $s = Open-Device $type -Enter
            try {
                $null = Invoke-PSTermCommand $s 'terminal length 24'
                $r = Invoke-PSTermCommand $s 'show running-config' -TimeoutSec 60
                Assert-True ($r.Succeeded -and $r.Text -notmatch 'More' -and $r.Lines[-1] -eq 'end' -and $r.Lines.Count -gt 200) "ok=$($r.Succeeded) lines=$($r.Lines.Count) last='$($r.Lines[-1])'"
            }
            finally { Disconnect-PSTermDevice $s }
        }
    }

    Write-Host "`nA read-only session (what every plugin gets)" -ForegroundColor Yellow
    Test-Case 'look-only commands and filters run; anything that changes the device is refused' {
        $p = New-PSTermProfile -Name 'netlab ro' -Type 'Telnet'; $p.telnet.host = $Address
        $login = Resolve-PSTermDeviceLogin -Profile $p -Store $store -Root $sandbox -Credential 'lab login'
        $driver = Get-PSTermDriver -Name 'cisco-ios' -Root $root
        $s = Open-PSTermDeviceSession -Profile $p -Login $login -Driver $driver -ReadOnly
        try {
            Assert-True ((Invoke-PSTermCommand $s 'show clock').Succeeded) 'show clock'
            Assert-True ((Invoke-PSTermCommand $s 'show interfaces status | inc connected').Succeeded) 'show | inc'
            foreach ($bad in 'reload', 'configure terminal', 'show version | redirect flash:x', "show clock`rreload") {
                $r = Invoke-PSTermCommand $s $bad
                Assert-True (-not $r.Succeeded) "'$bad' was sent to the device"
            }
        }
        finally { Disconnect-PSTermDevice $s }
    }

    Write-Host "`nThe terminal, over Telnet" -ForegroundColor Yellow
    Test-Case 'Ctrl+C alone does not stop a ping on this device; Ctrl+C with Ctrl+Shift+6 does' {
        $c = Open-Terminal
        try {
            $c.Session.Send("ping 10.0.0.1 repeat 100`r")
            Assert-True (Wait-ForText $c.Term '!!!') 'the ping never started'
            $running = $c.Term.GetType().GetMethod('CommandLooksRunning', [System.Reflection.BindingFlags]'NonPublic,Instance')
            Assert-True ($running.Invoke($c.Term, $null)) 'a ping that is printing looked like a prompt'
            $c.Session.Send($ctrlC)                                  # what Ctrl+C sent before the fix
            Pump 2500
            Assert-True ((Get-ScreenText $c.Term) -notmatch 'Success rate') 'Ctrl+C alone ended the ping, so this device is not like IOS'
            $c.Session.Send(($ctrlC + $abortKey))                          # what Ctrl+C sends now while something is printing
            Assert-True (Wait-ForText $c.Term 'Success rate' 6000) 'the ping went on after Ctrl+C and Ctrl+Shift+6'
            Assert-True (Wait-ForText $c.Term 'Switch#\s*$' 4000) 'no prompt after the ping'
            Assert-True (-not $running.Invoke($c.Term, $null)) 'the prompt looked like a running command'
        }
        finally { Close-Terminal $c }
    }
    Test-Case 'a paced paste is not lost when the device interrupts it with log messages' {
        $c = Open-Terminal
        try {
            $c.Session.Send("terminal monitor`r"); Pump 300
            $c.Session.Send("configure terminal`r"); Assert-True (Wait-ForText $c.Term '\(config\)#') 'no config mode'
            $lines = (1..30 | ForEach-Object { "description paste-line-$_" }) -join "`r"
            $c.Session.SendPaced($lines + "`r", 1)
            $end = [DateTime]::UtcNow.AddSeconds(90)
            while ($c.Session.IsPacing -and [DateTime]::UtcNow -lt $end) { Pump 200 }
            Assert-True (-not $c.Session.IsPacing) 'the paste did not finish in 90 seconds'
            $c.Session.Send("end`r"); Assert-True (Wait-ForText $c.Term 'Switch#\s*$') 'no prompt after end'
            $c.Session.Send("terminal length 0`r"); Pump 300
            $c.Session.Send("show running-config | include paste-line`r"); Pump 2500
            $text = Get-ScreenText $c.Term
            $missing = @(1..30 | Where-Object { $text -notmatch "description paste-line-$_(\s|$)" })
            Assert-True ($missing.Count -eq 0) "lines missing on the device: $($missing -join ', ')"
            Assert-True ($text -match '%LINK-3-UPDOWN') 'the device never interrupted (the test proved nothing)'
        }
        finally { Close-Terminal $c }
    }
    Test-Case 'the session notices when the device drops the connection (reload)' {
        $c = Open-Terminal
        try {
            $c.Session.Send("reload`r"); Assert-True (Wait-ForText $c.Term 'confirm') 'no reload question'
            $c.Session.Send("`r")
            $end = [DateTime]::UtcNow.AddSeconds(15)
            while (-not $c.Session.HasClosed -and [DateTime]::UtcNow -lt $end) { Pump 100 }
            Assert-True $c.Session.HasClosed 'the session still thinks it is connected'
        }
        finally { Close-Terminal $c }
    }

    if ($IosAddress) {
        foreach ($type in 'Telnet', 'SSH') {
            Write-Host "`nReal IOS XE over $type, through the device layer" -ForegroundColor Yellow
            Test-Case "$type logs in, enters privileged mode, and the prompt, mode and a command are right" {
                $s = Open-IosDevice $type -Enter
                try {
                    Assert-True ($s.Mode -eq 'Privileged') "mode: $($s.Mode)"
                    Assert-True ($s.Prompt -eq "$IosHostname#") "prompt: $($s.Prompt)"
                    $r = Invoke-PSTermCommand $s 'show version | include uptime'
                    Assert-True ($r.Succeeded -and $r.Lines.Count -eq 1 -and $r.Lines[0] -match 'uptime') "got: $($r.Lines -join ' | ')"
                }
                finally { Disconnect-PSTermDevice $s }
            }
            Test-Case "$type reports a refused command with IOS's own words" {
                $s = Open-IosDevice $type
                try {
                    $r = Invoke-PSTermCommand $s 'show nonsense'
                    Assert-True ((-not $r.Succeeded) -and $r.Error -match 'Invalid input') "succeeded=$($r.Succeeded) error='$($r.Error)'"
                }
                finally { Disconnect-PSTermDevice $s }
            }
            Test-Case "$type answers the pager and returns the whole configuration" {
                $s = Open-IosDevice $type -Enter
                try {
                    $null = Invoke-PSTermCommand $s 'terminal length 10'
                    $r = Invoke-PSTermCommand $s 'show running-config' -TimeoutSec 60
                    Assert-True ($r.Succeeded -and $r.Text -notmatch 'More' -and $r.Lines[-1] -eq 'end' -and $r.Lines.Count -gt 40) "ok=$($r.Succeeded) lines=$($r.Lines.Count) last='$($r.Lines[-1])'"
                }
                finally { Disconnect-PSTermDevice $s }
            }
        }

        Write-Host "`nReal IOS XE: a read-only session (what every plugin gets)" -ForegroundColor Yellow
        Test-Case 'every filter form IOS accepts runs and filters; changes are refused before they reach the device' {
            $p = New-PSTermProfile -Name 'ios ro' -Type 'Telnet'; $p.telnet.host = $IosAddress
            $login = Resolve-PSTermDeviceLogin -Profile $p -Store $store -Root $sandbox -Credential 'ios login' -EnableCredential 'ios enable'
            $s = Open-PSTermDeviceSession -Profile $p -Login $login -Driver (Get-PSTermDriver -Name 'cisco-ios' -Root $root) -ReadOnly -Enter
            try {
                $all = (Invoke-PSTermCommand $s 'show ip interface brief').Lines.Count
                Assert-True ($all -ge 5) "show ip interface brief gave $all lines"
                foreach ($f in 'sh ip int br | i Vlan', 'show ip interface brief | inc Vlan', 'show ip interface brief | include Vlan', 'show ip interface brief | begin Vlan',
                               'show ip interface brief | exclude unassigned', 'show running-config | section interface Vlan1', 'show ip interface brief | count Eth') {
                    $r = Invoke-PSTermCommand $s $f
                    Assert-True ($r.Succeeded -and $r.Lines.Count -ge 1) "'$f' -> succeeded=$($r.Succeeded) lines=$($r.Lines.Count) error='$($r.Error)'"
                    if ($f -notmatch 'count|section') { Assert-True ($r.Lines.Count -lt $all) "'$f' did not filter ($($r.Lines.Count) of $all lines)" }
                }
                foreach ($bad in 'reload', 'configure terminal', 'show running-config | redirect flash:x', 'show running-config | append flash:x', "show clock`rreload") {
                    $r = Invoke-PSTermCommand $s $bad
                    Assert-True (-not $r.Succeeded -and $r.Error -match 'Refused') "'$bad' was not refused: $($r.Error)"
                }
            }
            finally { Disconnect-PSTermDevice $s }
        }

        Write-Host "`nReal IOS XE: configuration" -ForegroundColor Yellow
        Test-Case 'a configuration is applied, seen in the running configuration, and taken out again' {
            $s = Open-IosDevice 'Telnet' -Enter
            try {
                $r = Send-PSTermConfig -Session $s -Line @('interface Loopback77', 'description psterm-lab-test', 'ip address 10.77.77.1 255.255.255.255')
                Assert-True ($r.Applied -eq 3 -and -not $r.Failed) "applied=$($r.Applied) failed=$($r.Failed) error=$($r.Error)"
                Assert-True ((Invoke-PSTermCommand $s 'show running-config interface Loopback77').Text -match 'psterm-lab-test') 'the change is not in the running configuration'
                $r = Send-PSTermConfig -Session $s -Line @('no interface Loopback77')
                Assert-True ($r.Applied -eq 1 -and -not $r.Failed) "undo: applied=$($r.Applied) failed=$($r.Failed) error=$($r.Error)"
            }
            finally { Disconnect-PSTermDevice $s }
        }
        Test-Case 'a refused line stops the run, the earlier lines stay, and the session is left out of configuration mode' {
            $s = Open-IosDevice 'Telnet' -Enter
            try {
                $r = Send-PSTermConfig -Session $s -Line @('interface Loopback78', 'description first', 'bogus thing', 'description never')
                Assert-True ($r.Applied -eq 2 -and $r.Failed -eq 'bogus thing') "applied=$($r.Applied) failed=$($r.Failed)"
                Assert-True (-not $r.StillInConfigMode) 'the session was left in configuration mode'
                $null = Send-PSTermConfig -Session $s -Line @('no interface Loopback78')
            }
            finally { Disconnect-PSTermDevice $s }
        }

        Write-Host "`nReal IOS XE: the terminal" -ForegroundColor Yellow
        Write-Host "`nReal IOS XE: plugins" -ForegroundColor Yellow
        # Loaded here, at script level: window event handlers run outside a test case's scope and would not see functions defined inside it.
        foreach ($f in 'Version', 'Update', 'Shortcuts', 'DeviceParsersNet', 'TextFsm', 'Compliance', 'Topology', 'Highlights', 'PasteGuard', 'Snippets', 'Workspaces', 'SnippetScript', 'Reconnect', 'Broadcast', 'Plugins', 'Rollout', 'RolloutRun') { . (Join-Path $root "src\$f.ps1") }
        foreach ($f in 'Theme', 'Dialogs', 'Tools', 'CloudUi', 'UpdateUi', 'PluginDialog', 'SnippetBar', 'Workspaces', 'SessionTree', 'PortsAndNames', 'Connections', 'Tabs', 'MainWindow') { . (Join-Path $root "src\Ui\$f.ps1") }
        # An unhandled exception in a window would otherwise open a modal dialog and stop the run for good.
        try { [System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::ThrowException) } catch { }
        function Invoke-LabPlugin([string]$Id, [hashtable]$Values = @{}, [string[]]$Addresses = @($IosAddress, $IosPeer)) {
            $pl = Get-PSTermPlugin -Root $sandbox -Id $Id | Select-Object -First 1
            if ($pl.Problem) { throw "plugin $Id cannot run: $($pl.Problem)" }
            $targets = @(); $i = 0
            foreach ($a in $Addresses) { if (-not $a) { continue }; $i++; $t = New-PSTermProfile -Name "lab$i" -Type 'Telnet'; $t.telnet.host = $a; $targets += $t }
            $run = Start-PSTermPluginRun -Plugin $pl -Target $targets -Store $store -Root $sandbox -Parameter $Values -Credential 'ios login' -EnableCredential 'ios enable'
            $end = [DateTime]::UtcNow.AddSeconds(180)
            while (-not $run.Done -and [DateTime]::UtcNow -lt $end) { [void](Update-PSTermPluginRun -Run $run); Start-Sleep -Milliseconds 300 }
            Assert-True $run.Done "plugin $Id did not finish"
            $bad = @($run.Hosts | Where-Object { $_.Status -ne 'OK' })
            Assert-True ($bad.Count -eq 0) "plugin $Id failed on $(($bad | ForEach-Object { "$($_.Target): $($_.Error)" }) -join '; ')"
            $run
        }
        Test-Case 'cdp-topology sees both neighbors of the switch, with the names and ports IOS shows' {
            $run = Invoke-LabPlugin 'cdp-topology' @{} @($IosAddress)
            $rows = @($run.Rows)
            Assert-True ($rows.Count -ge 2) "rows: $($rows.Count)"
            Assert-True (@($rows | Where-Object { $_.RemoteDevice -like 'sw2*' -and $_.RemotePort -match 'Ethernet0/0' -and $_.LocalPort -match 'Ethernet0/1' }).Count -eq 1) 'the link to sw2 is missing or wrong'
        }
        Test-Case 'config-backup saves the running configuration of every switch' {
            $dir = Join-Path $sandbox 'backups'
            $run = Invoke-LabPlugin 'config-backup' @{ Folder = $dir }
            foreach ($r in @($run.Rows)) { Assert-True (Test-Path -LiteralPath $r.File) "no file: $($r.File)"; Assert-True ([int]$r.Lines -gt 30) "only $($r.Lines) lines" }
            Assert-True ((Get-Content -Raw -LiteralPath @($run.Rows)[0].File) -match '(?m)^end\s*$') 'the saved configuration does not end with end'
            $again = Invoke-LabPlugin 'config-backup' @{ Folder = $dir }
            Assert-True (@($again.Rows | Where-Object { $_.Status -eq 'unchanged' }).Count -eq @($again.Rows).Count) 'a second backup of an unchanged switch was not "unchanged"'
        }
        Test-Case 'config-drift: a real switch is "same" as its copy, "drifted" after a change (with the block), "same" again after it is undone' {
            $dir = Join-Path $sandbox 'drift-backups'
            [void](Invoke-LabPlugin 'config-backup' @{ Folder = $dir } @($IosAddress))
            $same = Invoke-LabPlugin 'config-drift' @{ Folder = $dir } @($IosAddress)
            $row = @($same.Rows)[0]
            Assert-True ($row.Status -eq 'same') "status $($row.Status): $($row.Changes)"
            $s = Open-IosDevice 'Telnet' -Enter
            try {
                $r = Send-PSTermConfig -Session $s -Line @('interface Loopback79', 'description psterm-drift-test')
                Assert-True ($r.Applied -eq 2 -and -not $r.Failed) "applied=$($r.Applied) failed=$($r.Failed) error=$($r.Error)"
                $moved = Invoke-LabPlugin 'config-drift' @{ Folder = $dir } @($IosAddress)
                $row = @($moved.Rows)[0]
                Assert-True ($row.Status -eq 'drifted' -and $row.Added -ge 2) "status $($row.Status) added $($row.Added): $($row.Changes)"
                Assert-True ($row.Changes -match 'psterm-drift-test \[interface Loopback79\]') $row.Changes
                Assert-True (@(Get-ChildItem -LiteralPath $dir -Recurse -Filter '*.cfg').Count -eq 1) 'the drift check saved a copy'
            }
            finally {
                $null = Send-PSTermConfig -Session $s -Line @('no interface Loopback79')
                Disconnect-PSTermDevice $s
            }
            $back = Invoke-LabPlugin 'config-drift' @{ Folder = $dir } @($IosAddress)
            Assert-True (@($back.Rows)[0].Status -eq 'same') "after the undo: $(@($back.Rows)[0].Changes)"
        }
        Test-Case 'compliance-check, run-commands, interface-health, device-health and inventory all run and return rows' {
            Assert-True (@((Invoke-LabPlugin 'compliance-check').Rows | Where-Object { $_.Result -eq 'Fail' -and $_.Rule -eq 'password-encryption' }).Count -ge 1) 'the missing service password-encryption was not found'
            $rc = Invoke-LabPlugin 'run-commands' @{ Commands = "show clock`nshow version | include uptime" }
            Assert-True (@($rc.Rows | Where-Object { $_.Line -match 'uptime is' }).Count -eq 2) 'run-commands did not return the uptime of both switches'
            Assert-True (@((Invoke-LabPlugin 'interface-health').Rows).Count -ge 8) 'interface-health'
            Assert-True (@((Invoke-LabPlugin 'device-health').Rows).Count -eq 2) 'device-health'
            Assert-True (@((Invoke-LabPlugin 'inventory').Rows | Where-Object { $_.Version -eq '26.02.1' }).Count -eq 2) 'inventory'
        }
        Test-Case 'find-endpoint follows an IP address through ARP to its port and names an uplink as one' {
            $run = Invoke-LabPlugin 'find-endpoint' @{ Search = $IosPeer } @($IosAddress)
            $row = @($run.Rows | Select-Object -First 1)[0]
            Assert-True ($null -ne $row) "$IosPeer was not found on $IosAddress"
            Assert-True ($row.Kind -match '^uplink to sw2') "the port toward sw2 was called '$($row.Kind)'"
        }
        Test-Case 'a ping runs until Ctrl+Shift+6: Ctrl+C alone does not stop it, the pair does' {
            $c = Open-IosTerminal
            try {
                $target = $(if ($IosPeer) { $IosPeer } else { '127.0.0.1' })
                $c.Session.Send("ping $target repeat 100000 timeout 1`r")
                Assert-True (Wait-ForText $c.Term '!!!!' 20000) 'the ping never started'
                $running = $c.Term.GetType().GetMethod('CommandLooksRunning', [System.Reflection.BindingFlags]'NonPublic,Instance')
                Assert-True ($running.Invoke($c.Term, $null)) 'a ping that is printing looked like a prompt'
                $c.Session.Send($ctrlC); Pump 3000
                Assert-True ((Get-ScreenText $c.Term) -notmatch 'Success rate') 'Ctrl+C alone ended the ping on real IOS'
                $c.Session.Send($ctrlC + $abortKey)
                Assert-True (Wait-ForText $c.Term 'Success rate' 10000) 'the ping went on after Ctrl+C and Ctrl+Shift+6'
                Assert-True (Wait-ForText $c.Term "$IosHostname#\s*$" 5000) 'no prompt after the ping'
                Assert-True (-not $running.Invoke($c.Term, $null)) 'the prompt looked like a running command'
            }
            finally { Close-Terminal $c }
        }
        Test-Case 'a paced paste goes through while the device interrupts it with log messages' {
            $c = Open-IosTerminal
            $flapper = $null
            try {
                $c.Session.Send("terminal length 0`r"); Pump 400
                $c.Session.Send("terminal monitor`r"); Pump 400
                $c.Session.Send("configure terminal`r"); Assert-True (Wait-ForText $c.Term '\(config\)#') 'no configuration mode'
                $lines = New-Object System.Collections.Generic.List[string]
                foreach ($n in 1..80) { $lines.Add("ip route 10.50.$n.0 255.255.255.0 Null0") }
                $lines.Add('end')
                # A second session takes a cabled interface down and up every two seconds, so the log messages arrive all the way through.
                $flapper = Open-IosTerminal
                $flapper.Session.Send("configure terminal`r"); Pump 400
                $flapper.Session.Send("interface Ethernet0/2`r"); Pump 400
                $c.Session.SendPaced(($lines -join "`r") + "`r", 1)
                $end = [DateTime]::UtcNow.AddSeconds(180); $next = [DateTime]::UtcNow.AddSeconds(1); $down = $false
                while ($c.Session.IsPacing -and [DateTime]::UtcNow -lt $end) {
                    Pump 200
                    if ([DateTime]::UtcNow -ge $next) { $flapper.Session.Send($(if ($down) { "no shutdown`r" } else { "shutdown`r" })); $down = -not $down; $next = [DateTime]::UtcNow.AddSeconds(2) }
                }
                Assert-True (-not $c.Session.IsPacing) 'the paste did not finish in 180 seconds'
                $flapper.Session.Send("no shutdown`r"); Pump 400
                Assert-True (Wait-ForText $c.Term "$IosHostname#\s*$" 15000) 'no prompt after the paste'
                $c.Session.Send("show running-config | include ip route 10.50`r"); Pump 5000
                $text = Get-ScreenText $c.Term
                $missing = @(1..80 | Where-Object { $text -notmatch "ip route 10\.50\.$_\.0 255\.255\.255\.0 Null0" })
                Assert-True ($missing.Count -eq 0) "routes missing on the device: $($missing -join ', ')"
                $messages = ([regex]::Matches($text, '%(LINK|LINEPROTO)-')).Count
                Assert-True ($messages -ge 3) "the device interrupted only $messages times (the test proved little)"
            }
            finally {
                try {
                    if ($flapper) { $flapper.Session.Send("no shutdown`rend`r"); Pump 400; Close-Terminal $flapper }
                    $c.Session.Send("configure terminal`r"); Pump 400
                    $c.Session.Send((((1..80 | ForEach-Object { "no ip route 10.50.$_.0 255.255.255.0 Null0" }) -join "`r") + "`rend`r")); Pump 6000
                } catch { }
                Close-Terminal $c
            }
        }
        Write-Host "`nReal IOS XE: rollouts" -ForegroundColor Yellow
        $rollTargets = @(); $ri = 0
        foreach ($a in @($IosAddress, $IosPeer)) { if (-not $a) { continue }; $ri++; $t = New-PSTermProfile -Name "roll$ri" -Type 'Telnet'; $t.telnet.host = $a; $rollTargets += $t }
        function Invoke-LabRollout($Plan, [string]$Mode, [hashtable]$Extra = @{}) {
            $splat = @{ Plan = $Plan; Mode = $Mode; Store = $store; Root = $sandbox; Credential = 'ios login'; EnableCredential = 'ios enable'; TimeoutSec = 240 }
            foreach ($k in $Extra.Keys) { $splat[$k] = $Extra[$k] }
            Invoke-PSTermRollout @splat
        }
        function Get-LabInterface([string]$Address, [string]$Name) {
            $s = Open-IosDevice 'Telnet' -Enter -Address $Address
            try { (Invoke-PSTermCommand $s "show running-config interface $Name").Text } finally { Disconnect-PSTermDevice $s }
        }
        Test-Case 'rollout: dry run, then apply with a canary, on two real IOS XE switches: lines arrive, the timer is canceled, the audit log has them' {
            # Whatever an earlier, interrupted run left behind would make the dry run say "already there".
            foreach ($a in @($IosAddress, $IosPeer)) {
                $s = Open-IosDevice 'Telnet' -Enter -Address $a
                try { $null = Send-PSTermConfig -Session $s -Line @('no interface Loopback88', 'no interface Loopback89') } finally { Disconnect-PSTermDevice $s }
            }
            $csvText = "Host,descr,ip`nroll1,rollout-one,10.88.0.1`nroll2,rollout-two,10.88.0.2"
            $plan = New-PSTermRolloutPlan -Template "interface Loopback88`n description {{descr}}`n ip address {{ip}} 255.255.255.255" -Row @(ConvertFrom-PSTermRolloutTable -Text $csvText) -Profile $rollTargets
            Assert-True $plan.CanBeApplied "plan: $(@($plan.Problems) -join '; ') $(@($plan.Items | ForEach-Object { $_.Problems }) -join '; ')"
            $dry = Invoke-LabRollout $plan 'DryRun'
            Assert-True (@($dry.Hosts | Where-Object { $_.Status -eq 'OK' }).Count -eq 2) "dry run: $(($dry.Hosts | ForEach-Object { "$($_.Target)=$($_.Status) $($_.Error)" }) -join '; ')"
            Assert-True (@($dry.Rows | Where-Object { $_.State -eq 'new' }).Count -eq 6) 'every line should be new on a fresh switch'
            Assert-True ((Get-LabInterface $IosAddress 'Loopback88') -notmatch 'rollout-one') 'the dry run changed the switch'
            $r = Invoke-LabRollout $plan 'Apply' @{ Confirmed = $true; CanaryCount = 1; RollbackMinutes = 3 }
            Assert-True (@($r.Hosts | Where-Object { $_.Status -eq 'OK' }).Count -eq 2) "apply: $(($r.Hosts | ForEach-Object { "$($_.Target)=$($_.Status) $($_.Error)" }) -join '; ')"
            Assert-True ($r.Hosts[0].Stage -eq 'Canary' -and $r.Hosts[1].Stage -eq 'Rest') 'stages'
            Assert-True ($r.Hosts[0].Result -match 'configuration \+\d+') "no diff reported: $($r.Hosts[0].Result)"
            Assert-True ((Get-LabInterface $IosAddress 'Loopback88') -match 'description rollout-one' -and (Get-LabInterface $IosPeer 'Loopback88') -match 'description rollout-two') 'the lines are not on the switches'
            foreach ($a in @($IosAddress, $IosPeer)) {
                $s = Open-IosDevice 'Telnet' -Enter -Address $a
                try { Assert-True ((Invoke-PSTermCommand $s 'show reload').Text -match 'No reload is scheduled') "a reload timer is still running on $a" } finally { Disconnect-PSTermDevice $s }
            }
            $audit = @(Get-Content -LiteralPath (Get-PSTermRolloutAuditPath -Root $sandbox)) -join "`n"
            Assert-True ($audit -match 'description rollout-two' -and $audit -match 'apply-end') 'audit log incomplete'
            $again = Invoke-LabRollout $plan 'DryRun'
            Assert-True (@($again.Rows | Where-Object { $_.State -eq 'present' }).Count -ge 4) "a second dry run should find the lines present: $(($again.Rows | ForEach-Object { "$($_.Line)=$($_.State)" }) -join '; ')"
        }
        Test-Case 'rollout: a refused line on the canary stops everything, and the second switch is untouched' {
            $csvText = "Host,descr`nroll1,x`nroll2,y"
            $plan = New-PSTermRolloutPlan -Template "interface Loopback89`n description {{descr}}`n bogus command here" -Row @(ConvertFrom-PSTermRolloutTable -Text $csvText) -Profile $rollTargets
            $plan.DryRunHash = $plan.Hash   # the dry run itself does not know a command is bogus; the apply must cope
            $r = Invoke-LabRollout $plan 'Apply' @{ Confirmed = $true; CanaryCount = 1; RollbackMinutes = 3 }
            Assert-True ($r.Hosts[0].Status -eq 'Failed' -and $r.Hosts[1].Status -eq 'Skipped') "hosts: $(($r.Hosts | ForEach-Object { "$($_.Target)=$($_.Status)" }) -join '; ')"
            Assert-True ((Get-LabInterface $IosPeer 'Loopback89') -notmatch 'description') 'the second switch was touched'
            foreach ($a in @($IosAddress, $IosPeer)) {
                $s = Open-IosDevice 'Telnet' -Enter -Address $a
                try {
                    Assert-True ((Invoke-PSTermCommand $s 'show reload').Text -match 'No reload is scheduled') "a reload timer is left on $a"
                    $null = Send-PSTermConfig -Session $s -Line @('no interface Loopback89', 'no interface Loopback88')
                }
                finally { Disconnect-PSTermDevice $s }
            }
        }
        Test-Case 'a tab with automatic reconnection opens the SSH session again by itself after the switch reloads' {
            # Keys and configuration have to survive the reload.
            $s = Open-IosDevice 'Telnet' -Enter
            try {
                # IOL starts with the boot bits at zero, and then refuses "reload" from anything but the console.
                $r = Send-PSTermConfig -Session $s -Line @('config-register 0x2102')
                Assert-True ($r.Applied -eq 1) "config-register was refused: $($r.Failed)"
                [void](Invoke-PSTermCommand $s 'write memory' -TimeoutSec 60)
            }
            finally { Disconnect-PSTermDevice $s }

            $wroot = Join-Path $sandbox 'window'; New-Item -ItemType Directory -Path (Join-Path $wroot 'Profiles') -Force | Out-Null
            $form = New-PSTermMainWindow -Root $wroot
            try {
                $form.Show(); Pump 800
                $state = $form.Tag
                $p = New-PSTermProfile -Name 'reload-me' -Type 'SSH'
                $p.ssh.host = $IosAddress; $p.ssh.user = 'lab'; $p.ssh.autoAcceptHostKey = $true; $p.autoReconnect = $true
                $p.ssh.extraOptions = @("UserKnownHostsFile=$(Join-Path $sandbox 'known_hosts_window')", 'HostKeyAlgorithms=+ssh-rsa', 'KexAlgorithms=+diffie-hellman-group14-sha1')
                [void](Set-PSTermSecret -Root $wroot -Key "profile:$($p.id)" -Value 'lab'); $p.credentialKey = "profile:$($p.id)"
                [void](Set-PSTermProfile -Store $state.Store -Profile $p)
                $tab = New-PSTermSessionTab -State $state -Profile $p
                $screen = { Get-ScreenText $tab.Control }
                $deadline = [DateTime]::UtcNow.AddSeconds(40)
                while ([DateTime]::UtcNow -lt $deadline -and (& $screen) -notmatch "$IosHostname[>#]\s*$") { Pump 200 }
                Assert-True ((& $screen) -match "$IosHostname[>#]\s*$") "the tab never reached the switch: $((& $screen) -replace '\s+', ' ')"

                $tab.Session.Send("reload`r")
                Assert-True (Wait-ForText $tab.Control 'confirm|Save\?' 15000) "no reload question: $((& $screen) -replace '\s+', ' ')"
                $tab.Session.Send("`r")
                Assert-True (Wait-ForText $tab.Control 'Reconnecting in \d+ s \(attempt 1 of 5\)' 30000) "the tab did not announce a reconnection: $((& $screen) -replace '\s+', ' ')"

                # The switch takes about a minute to start again; the tab tries up to five times.
                $deadline = [DateTime]::UtcNow.AddSeconds(240)
                $back = $false
                while ([DateTime]::UtcNow -lt $deadline) {
                    Pump 500
                    $text = & $screen
                    $afterDrop = $text.Substring([Math]::Max(0, $text.LastIndexOf('Reconnecting in')))
                    if ($afterDrop -match "$IosHostname[>#]\s*$" -and $tab.Item.State -eq [PSTerm.Render.TabState]::Connected) { $back = $true; break }
                    if ($text -match 'did not come back after') { break }
                }
                Assert-True $back "the tab did not come back: $((& $screen) -replace '\s+', ' ')"
                $tab.Session.Send("show clock`r")
                Assert-True (Wait-ForText $tab.Control 'UTC' 10000) 'the reconnected session does not answer'
            }
            finally {
                # Close the tabs first: closing the window with a live tab asks a question, and nobody is there to answer it.
                try { while ($state.TabStrip.Count -gt 0) { Close-PSTermTab -State $state -Index 0 -Force } } catch { }
                try { $form.Close(); $form.Dispose() } catch { }
            }
        }
        Test-Case 'the session notices when the device closes the connection (exit)' {
            $c = Open-IosTerminal
            try {
                $c.Session.Send("exit`r")
                $end = [DateTime]::UtcNow.AddSeconds(15)
                while (-not $c.Session.HasClosed -and [DateTime]::UtcNow -lt $end) { Pump 100 }
                Assert-True $c.Session.HasClosed 'the session still thinks it is connected'
            }
            finally { Close-Terminal $c }
        }
    }

    if ($AsaAddress) { . (Join-Path $PSScriptRoot 'Fixtures' | Join-Path -ChildPath 'NetLabAsa.ps1') }
    if ($VyosAddress) { . (Join-Path $PSScriptRoot 'Fixtures' | Join-Path -ChildPath 'NetLabVyos.ps1') }
    . (Join-Path $PSScriptRoot 'Fixtures' | Join-Path -ChildPath 'NetLabTransfer.ps1')

    if ($GnsAddress) {
        Write-Host "`nGNS3: two FRRouting routers behind Telnet console ports" -ForegroundColor Yellow
        Test-Case 'both consoles give a shell, and vtysh answers with the router name' {
            foreach ($port in 5000, 5001) {
                $c = Open-ConsoleTerminal $port
                try {
                    $c.Session.Send("vtysh -c 'show version' | head -2`r")
                    Assert-True (Wait-ForText $c.Term 'FRRouting .* \(frr\d\)') "vtysh did not answer on console $port"
                }
                finally { Close-Terminal $c }
            }
        }
        Test-Case 'the link between the routers carries traffic' {
            $a = Open-ConsoleTerminal 5000; $b = Open-ConsoleTerminal 5001
            try {
                foreach ($x in @(@($a, '10.99.0.1'), @($b, '10.99.0.2'))) {
                    $x[0].Session.Send("ip addr flush dev eth0; ip addr add $($x[1])/24 dev eth0; ip link set eth0 up`r"); Pump 800
                }
                $a.Session.Send("ping -c 3 10.99.0.2`r")
                Assert-True (Wait-ForText $a.Term '3 packets transmitted, 3 (packets )?received' 20000) 'the ping across the link got no answers'
            }
            finally { Close-Terminal $a; Close-Terminal $b }
        }
        Test-Case 'Ctrl+C (with the Ctrl+Shift+6 that is sent along while something prints) stops a ping on a shell console' {
            $a = Open-ConsoleTerminal 5000; $b = Open-ConsoleTerminal 5001
            try {
                $b.Session.Send("ip addr flush dev eth0; ip addr add 10.99.0.2/24 dev eth0; ip link set eth0 up`r")
                $a.Session.Send("ip addr flush dev eth0; ip addr add 10.99.0.1/24 dev eth0; ip link set eth0 up`r"); Pump 800
                $a.Session.Send("ping 10.99.0.2`r")
                Assert-True (Wait-ForText $a.Term '64 bytes from' 15000) 'the ping never answered'
                $a.Session.Send($ctrlC + $abortKey)
                Assert-True (Wait-ForText $a.Term 'packets transmitted' 8000) 'the ping went on after Ctrl+C'
                Assert-True (Wait-ForText $a.Term '/ #\s*$' 4000) 'no prompt after the ping'
            }
            finally { Close-Terminal $a; Close-Terminal $b }
        }
    }
}
finally {
    Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ("-" * 60)
if ($script:Failed -eq 0) { Write-Host "All $($script:Passed) network lab tests passed." -ForegroundColor Green; exit 0 }
Write-Host "$($script:Failed) of $($script:Passed + $script:Failed) network lab tests FAILED." -ForegroundColor Red
exit 1
