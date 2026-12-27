<#
.SYNOPSIS
    Tests for driving devices from code: DeviceSession, the drivers and the safe-apply and
    backup helpers - against a simulated IOS device, so no hardware is needed.

.DESCRIPTION
    Run-LabTests.ps1 repeats the important ones against real switches.

.EXAMPLE
    powershell -NoProfile -File tests\Run-DeviceTests.ps1
#>
[CmdletBinding()]
param([switch]$FailFast)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $root
foreach ($f in 'Settings', 'Secrets', 'Profiles', 'Store', 'Importers', 'CloudLmc', 'Connect', 'Device', 'Version', 'Update', 'Shortcuts') { . (Join-Path $root "src\$f.ps1") }

$core = [PSTerm.Vt.TerminalEmulator].Assembly.Location
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\FakeIosDevice.cs')
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\FakeVendorDevice.cs')

$script:Passed = 0; $script:Failed = 0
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
function Assert-True { param($Condition, [string]$Because = '') if (-not $Condition) { throw "expected true: $Because" } }
function Assert-Equal { param($Expected, $Actual, [string]$Because = '') if ($Expected -ne $Actual) { throw "expected '$Expected' but got '$Actual' $Because" } }

function New-Device {
    param([switch]$Login, [switch]$Open, [int]$StartDelayMs = 0)
    $device = New-Object FakeIosDevice
    if ($Login) { $device.RequireLoginPassword = $true }
    $device.StartDelayMs = $StartDelayMs      # must be known before Connect: that is when the device starts talking
    $driver = Get-PSTermDriver -Name 'cisco-ios'
    $session = New-Object PSTerm.Automation.DeviceSession($device, $driver, [PSTerm.Vt.TerminalEncoding]::Utf8)
    $session.Connect()
    if ($Open) {
        $problem = $session.Open($null, $(if ($Login) { 'loginpw' } else { $null }), 'enablepw', $true, 10000)
        if ($problem) { throw "setup: $problem" }
    }
    [pscustomobject]@{ Device = $device; Session = $session }
}

Write-Host "`nPSTerm device tests" -ForegroundColor Cyan
Write-Host ("-" * 60)

Write-Host "`nDrivers" -ForegroundColor Yellow

Test-Case 'the Cisco driver loads and carries its patterns' {
    $d = Get-PSTermDriver -Name 'cisco-ios'
    Assert-Equal 'cisco-ios' $d.Name
    Assert-True ('lab-sw#' -match $d.PromptPattern) 'a privileged prompt did not match'
    Assert-True ('lab-sw(config-if)#' -match $d.PromptPattern) 'a config prompt did not match'
    Assert-True ('% Invalid input' -match $d.ErrorPattern) 'the error pattern'
    Assert-Equal 'terminal length 0' $d.DisablePagerCommand
}

Test-Case 'IOS lines that start with a percent sign are errors, except the plain information IOS prints that way' {
    $d = Get-PSTermDriver -Name 'cisco-ios'
    foreach ($err in "% Invalid input detected at '^' marker.", '% Incomplete command.', '% Ambiguous command:  "sh"', '% Access denied', '% Bad IP address', "% Please answer 'yes' or 'no'.") {
        Assert-True ($err -match $d.ErrorPattern) "not seen as an error: $err"
    }
    # Real IOS XE output while generating a key, and the hints that follow a weak password.
    foreach ($info in '% The key modulus size is 2048 bits', '% Generating 2048 bit RSA keys, keys will be non-exportable...', '% Warning: Password is same as username or username reversed', "% Use 'show aaa common-criteria policy name aaa_default_policy' to view the default policy criteria", '% Key pair was generated at: 15:10:11 UTC Nov 26 2026') {
        Assert-True ($info -notmatch $d.ErrorPattern) "seen as an error: $info"
    }
    # The built-in default of the core says the same, for drivers that do not name a pattern.
    $default = (New-Object PSTerm.Automation.DeviceDriver).ErrorPattern
    Assert-True ('% The key modulus size is 2048 bits' -notmatch $default -and '% Invalid input' -match $default) 'the default pattern differs from the driver'
}

Test-Case 'an unknown driver is refused by name' {
    $failed = $false
    try { [void](Get-PSTermDriver -Name 'no-such-vendor') } catch { $failed = $_.Exception.Message -match 'no-such-vendor' }
    Assert-True $failed 'no clear error'
}

Write-Host "`nLogin" -ForegroundColor Yellow

Test-Case 'logs in, enters privileged mode and knows the mode from the prompt' {
    $t = New-Device -Login -Open
    Assert-Equal 'Privileged' $t.Session.Mode
    Assert-Equal 'sw1#' $t.Session.Prompt
    Assert-Equal 'loginpw|enable|enablepw' ($t.Device.Sent -join '|')
    $t.Session.Dispose()
}

Test-Case 'the saved key passphrase answers ssh''s question, also for a Windows path, and only once' {
    $device = New-Object FakeIosDevice
    $device.KeyPassphrase = 'open sesame'
    $session = New-Object PSTerm.Automation.DeviceSession($device, (Get-PSTermDriver -Name 'cisco-ios'), [PSTerm.Vt.TerminalEncoding]::Utf8)
    $session.Connect()
    $session.KeyPassphrase = 'open sesame'
    $problem = $session.Open($null, $null, 'enablepw', $true, 10000)
    Assert-Equal '' $problem
    Assert-Equal 'open sesame|enable|enablepw' ($device.Sent -join '|')
    $session.Dispose()

    $device = New-Object FakeIosDevice
    $device.KeyPassphrase = 'open sesame'
    $session = New-Object PSTerm.Automation.DeviceSession($device, (Get-PSTermDriver -Name 'cisco-ios'), [PSTerm.Vt.TerminalEncoding]::Utf8)
    $session.Connect()
    $session.KeyPassphrase = 'wrong'
    $problem = $session.Open($null, $null, '', $false, 8000)
    Assert-True ($problem -match 'passphrase was refused') "problem: '$problem'"
    Assert-Equal 1 @($device.Sent).Count 'the passphrase was sent more than once'
    $session.Dispose()
}

Test-Case 'a refused password is reported and is not tried again' {
    $t = New-Device -Login
    $problem = $t.Session.Open($null, 'wrong', 'enablepw', $true, 8000)
    Assert-True ($problem -match 'refused') "problem: '$problem'"
    Assert-Equal 1 @($t.Device.Sent).Count 'the password was sent more than once'
    $t.Session.Dispose()
}

Test-Case 'a device that takes seconds to check a password is waited for, not reported as refusing it' {
    # A RADIUS or TACACS+ server in the way: the password prompt stays on the screen until the answer comes.
    $t = New-Device -Login
    $t.Device.AuthDelayMs = 1800
    $problem = $t.Session.Open($null, 'loginpw', 'enablepw', $true, 15000)
    Assert-Equal '' $problem 'a slow login was reported as a failure'
    Assert-Equal 'Privileged' $t.Session.Mode
    Assert-Equal 'loginpw|enable|enablepw' ($t.Device.Sent -join '|') 'a password was sent more than once'
    $t.Session.Dispose()
}

Test-Case 'a network device that is slow to show its first prompt is not woken with an Enter that would become an empty user name' {
    $t = New-Device -Login -StartDelayMs 1500
    $t.Session.WakeAfterMs = 4000; $t.Session.WakeEveryMs = 4000     # what the connection code sets for SSH and Telnet
    $problem = $t.Session.Open($null, 'loginpw', 'enablepw', $true, 15000)
    Assert-Equal '' $problem
    Assert-Equal 'loginpw|enable|enablepw' ($t.Device.Sent -join '|') 'an Enter was sent before the device had said anything'
    $t.Session.Dispose()
}

Test-Case 'a silent serial console is still woken with an Enter after a short silence' {
    $t = New-Device -StartDelayMs 2500                               # says nothing for a while, as a console does
    $problem = $t.Session.Open($null, $null, $null, $false, 15000)
    Assert-Equal '' $problem
    Assert-True (@($t.Device.Sent) -contains '') 'the console was never woken'
    $t.Session.Dispose()
}

Test-Case 'a console that shows only a log line, with no prompt redrawn, is woken with an Enter' {
    # Found on a real Catalyst 9200: a session opened just after a change sees %SYS-5-CONFIG_I and nothing else,
    # because IOS prints it after the prompt and does not draw the prompt again.
    $t = New-Device -StartDelayMs 600000                             # says nothing of its own but the log line
    $t.Session.WakeAfterMs = 700; $t.Session.WakeEveryMs = 700
    $t.Device.Emit("`r`n*Dec 21 08:22:39.673: %SYS-5-CONFIG_I: Configured from console by console")     # the cursor stays on that line
    $problem = $t.Session.Open($null, $null, $null, $false, 15000)
    Assert-Equal '' $problem 'a lone log line was taken for the prompt'
    Assert-True (@($t.Device.Sent) -contains '') 'the console was never woken'
    $t.Session.Dispose()
}

Test-Case 'a question for a one-time code is reported as a second factor, and the password is not sent again' {
    foreach ($question in 'Verification code: ', 'Enter PASSCODE: ', 'Duo two-factor login. Passcode or option (1-3): ') {
        $t = New-Device -Login
        $t.Device.SecondFactorQuestion = $question
        $problem = $t.Session.Open($null, 'loginpw', 'enablepw', $true, 8000)
        Assert-True ($problem -match 'second factor') "'$question' gave: '$problem'"
        Assert-Equal 'loginpw' ($t.Device.Sent -join '|') 'something was typed at the one-time code question'
        $t.Session.Dispose()
    }
}

Test-Case 'a login that asks for a password nobody supplied says so' {
    $t = New-Device -Login
    $problem = $t.Session.Open($null, $null, $null, $false, 8000)
    Assert-True ($problem -match 'none is saved') "problem: '$problem'"
    $t.Session.Dispose()
}

Write-Host "`nRunning commands" -ForegroundColor Yellow

Test-Case 'a command returns its output without the echo or the prompt' {
    $t = New-Device -Open
    $r = $t.Session.Invoke('show version', 8000)
    Assert-True $r.Succeeded 'not successful'
    Assert-Equal 2 $r.Lines.Count "lines: $($r.Lines -join ' | ')"
    Assert-True ($r.Lines[0] -like 'Cisco IOS*') $r.Lines[0]
    Assert-Equal 'sw1#' $r.Prompt
    $t.Session.Dispose()
}

Test-Case 'a refused command is reported as an error, with the device''s words' {
    $t = New-Device -Open
    $r = $t.Session.Invoke('show nonsense there', 8000)
    $r = $t.Session.Invoke('frobnicate', 8000)
    Assert-True (-not $r.Succeeded) 'reported success'
    Assert-True ($r.Error -match 'Invalid input') $r.Error
    $t.Session.Dispose()
}

Test-Case 'the pager is answered, and neither it nor the erase debris reach the output' {
    $t = New-Device -Open
    $t.Device.PageLength = 24
    $r = $t.Session.Invoke('show running-config', 20000)
    Assert-True $r.Succeeded "timedOut=$($r.TimedOut)"
    Assert-True ($r.Text -notmatch 'More') 'the pager prompt is in the output'
    Assert-Equal 'Building configuration...' $r.Lines[0]
    Assert-Equal 'end' $r.Lines[-1]
    Assert-Equal 85 $r.Lines.Count 'every line, once'
    $t.Session.Dispose()
}

Test-Case 'a command that never finishes returns what there is, flagged, instead of hanging' {
    $t = New-Device -Open
    $t.Device.Hostname = 'sw1'
    $started = [Diagnostics.Stopwatch]::StartNew()
    # The device is told to stay silent after the echo by leaving it in a question state.
    $null = $t.Session.Invoke('reload in 5', 300)
    Assert-True ($started.ElapsedMilliseconds -lt 6000) 'it did not give up'
    $t.Session.Dispose()
}

Test-Case 'a console message that follows the prompt does not hide it' {
    $t = New-Device -Open
    $null = $t.Session.Invoke('reload cancel', 8000)
    Start-Sleep -Milliseconds 400                 # the banner arrives after the prompt
    Assert-Equal 'sw1#' $t.Session.Prompt
    $r = $t.Session.Invoke('show version', 8000)
    Assert-True $r.Succeeded 'the next command failed after the banner'
    $t.Session.Dispose()
}

Test-Case 'a log message that arrives without a redrawn prompt does not stop the next command' {
    $t = New-Device -Open
    $t.Device.Syslog('Nov 17 15:00:00.000: %LINK-3-UPDOWN: Interface Gi0/1, changed state to up', $false)
    Start-Sleep -Milliseconds 300
    $r = $t.Session.Invoke('show version', 10000)
    Assert-True $r.Succeeded "timedOut=$($r.TimedOut)"
    $t.Session.Dispose()
}

Write-Host "`nApplying configuration" -ForegroundColor Yellow

Test-Case 'a dry run sends nothing' {
    $t = New-Device -Open
    $before = @($t.Device.Sent).Count
    $r = Send-PSTermConfig -Session $t.Session -Line @('hostname x', 'interface gi0/1') -DryRun
    Assert-Equal $before @($t.Device.Sent).Count
    Assert-Equal 2 @($r.Sent).Count
    $t.Session.Dispose()
}

Test-Case 'configuration is applied, and the session ends outside configuration mode' {
    $t = New-Device -Open
    $r = Send-PSTermConfig -Session $t.Session -Line @('interface gi0/1', 'description uplink')
    Assert-Equal 2 $r.Applied
    Assert-True ($null -eq $r.Failed) 'a line failed'
    Assert-Equal 'Privileged' $t.Session.Mode
    $t.Session.Dispose()
}

Test-Case 'the first refused line stops the run and later lines are not sent' {
    $t = New-Device -Open
    $r = Send-PSTermConfig -Session $t.Session -Line @('interface gi0/1', 'bogus thing', 'description never')
    Assert-Equal 1 $r.Applied
    Assert-Equal 'bogus thing' $r.Failed
    Assert-True ($t.Device.Sent -notcontains 'description never') 'a line after the failure was sent'
    $t.Session.Dispose()
}

Test-Case 'a device that refuses to enter configuration mode is not sent the lines, and the timer is taken off' {
    $t = New-Device -Open
    $t.Device.Refuse = 'configure terminal'
    $failed = ''
    try { [void](Send-PSTermConfig -Session $t.Session -Line @('hostname x') -Safe -RollbackMinutes 2) } catch { $failed = $_.Exception.Message }
    Assert-True ($failed -match 'configuration mode') "no error, or the wrong one: '$failed'"
    Assert-True ($t.Device.Sent -notcontains 'hostname x') 'the line was sent in exec mode'
    Assert-True (-not $t.Device.ReloadArmed) 'the timer was left running'
    $t.Session.Dispose()
}

Test-Case 'a device that does not leave configuration mode is reported, and nothing is saved' {
    $t = New-Device -Open
    $t.Device.Refuse = 'end'
    $r = Send-PSTermConfig -Session $t.Session -Line @('description x') -Save
    Assert-True $r.StillInConfigMode 'not noticed'
    Assert-True (-not $r.Saved) 'saved while still in configuration mode'
    Assert-True ($r.Error -match 'configuration mode') $r.Error
    $t.Session.Dispose()
}

Test-Case 'a blank line in a pasted block is skipped instead of refusing the whole block' {
    $t = New-Device -Open
    $r = Send-PSTermConfig -Session $t.Session -Line @('interface gi0/1', '', 'description x')
    Assert-Equal 2 $r.Applied
    $t.Session.Dispose()
}

Test-Case 'safe apply: the timer is armed, answers "no" to saving, and is canceled when the change is fine' {
    $t = New-Device -Open
    $t.Device.Dirty = $true                         # unsaved changes make IOS ask "Save?"
    $r = Send-PSTermConfig -Session $t.Session -Line @('interface gi0/1', 'description ok') -Safe -RollbackMinutes 3 -Verify { $true }
    Assert-Equal 2 $r.Applied
    Assert-True (-not $r.RolledBack) 'rolled back'
    Assert-True (-not $t.Device.ReloadArmed) 'the timer was left running'
    Assert-True ($t.Device.Sent -contains 'no') 'the save question was not answered no'
    Assert-True ($t.Device.Sent -notcontains 'yes') 'saved without being asked to'
    $t.Session.Dispose()
}

Test-Case 'the rollback timer outlasts a long change: every 20 lines add a minute, up to an hour' {
    Assert-Equal 5 (Get-PSTermRollbackMinutes -Lines 3 -Requested 5)
    Assert-Equal 5 (Get-PSTermRollbackMinutes -Lines 19 -Requested 5)
    Assert-Equal 6 (Get-PSTermRollbackMinutes -Lines 20 -Requested 5)
    Assert-Equal 10 (Get-PSTermRollbackMinutes -Lines 100 -Requested 5)
    Assert-Equal 60 (Get-PSTermRollbackMinutes -Lines 5000 -Requested 5)
    $t = New-Device -Open
    $lines = @(1..45 | ForEach-Object { "description line $_" })
    $r = Send-PSTermConfig -Session $t.Session -Line (@('interface gi0/1') + $lines) -Safe -RollbackMinutes 3 -Verify { $true }
    Assert-Equal 5 $r.RollbackMinutes 'the timer was not lengthened for 46 lines'
    $t.Session.Dispose()
}

Test-Case 'safe apply: when the way in is gone the timer is left running' {
    $t = New-Device -Open
    $r = Send-PSTermConfig -Session $t.Session -Line @('hostname broken') -Safe -RollbackMinutes 1 -Verify { $false }
    Assert-True $r.RolledBack 'not reported'
    Assert-True $t.Device.ReloadArmed 'the timer was canceled'
    $t.Session.Dispose()
}

Test-Case 'safe apply: a refused line cancels the timer, since the device is plainly still there' {
    $t = New-Device -Open
    $r = Send-PSTermConfig -Session $t.Session -Line @('bogus') -Safe -RollbackMinutes 2
    Assert-Equal 'bogus' $r.Failed
    Assert-True (-not $t.Device.ReloadArmed) 'the timer was left running'
    $t.Session.Dispose()
}

Test-Case '-Save writes the configuration only after a clean, verified change' {
    $t = New-Device -Open
    $r = Send-PSTermConfig -Session $t.Session -Line @('hostname renamed') -Safe -Verify { $true } -Save
    Assert-True $r.Saved 'not saved'
    Assert-True (-not $t.Device.Dirty) 'the device still reports unsaved changes'
    $t.Session.Dispose()

    $t = New-Device -Open
    $r = Send-PSTermConfig -Session $t.Session -Line @('bogus') -Save
    Assert-True (-not $r.Saved) 'a failed change was saved'
    $t.Session.Dispose()
}

Test-Case 'a session that is not in privileged mode refuses to configure' {
    $t = New-Device
    Start-Sleep -Milliseconds 400
    $failed = $false
    try { [void](Send-PSTermConfig -Session $t.Session -Line @('hostname x')) } catch { $failed = $_.Exception.Message -match 'privileged' }
    Assert-True $failed 'it carried on in user mode'
    $t.Session.Dispose()
}

Write-Host "`nPasting into a console" -ForegroundColor Yellow

function New-PasteSession {
    $device = New-Object FakeIosDevice
    $term = New-Object PSTerm.Vt.TerminalEmulator(120, 40, 1000)
    $sink = New-Object PSTerm.EmulatorSink($term)
    $session = New-Object PSTerm.TerminalSession($device, $sink, $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
    $session.Connect()
    Start-Sleep -Milliseconds 400
    [pscustomobject]@{ Device = $device; Session = $session }
}

function Wait-NotPacing($session, [int]$ms = 20000) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($session.IsPacing -and $sw.ElapsedMilliseconds -lt $ms) { Start-Sleep -Milliseconds 50 }
    Start-Sleep -Milliseconds 300
}

Test-Case 'a paced paste holds the next line back until a slow command has finished' {
    $t = New-PasteSession
    $t.Session.SendPaced("show version`rslow`rshow version`r")
    Wait-NotPacing $t.Session
    $sent = @($t.Device.Sent)
    Assert-Equal 'show version|slow|show version' ($sent -join '|')
    $gap = $t.Device.ReceivedTicks[2] - $t.Device.ReceivedTicks[1]
    Assert-True ($gap -ge 1300) "the line behind a 1.5 s command followed after only $gap ms"
    $t.Session.Dispose()
}

Test-Case 'an unpaced paste sends the lines at once (the contrast)' {
    $t = New-PasteSession
    $t.Session.Send("show version`rslow`rshow version`r")
    Start-Sleep -Milliseconds 600
    $gap = $t.Device.ReceivedTicks[2] - $t.Device.ReceivedTicks[1]
    Assert-True ($gap -lt 500) "gap was $gap ms"
    $t.Session.Dispose()
}

Test-Case 'a switch prompt is told from a shell prompt, so Auto pacing knows which paste to feed slowly' {
    $t = New-PasteSession
    Assert-True ($t.Session.LooksLikeNetworkDevice()) 'the switch prompt was not recognized'
    $t.Device.Syslog('*Dec  1 2026 10:53:42.518: %AAAA-4-CLI_DEPRECATED: WARNING: type 0 password', $false)
    Start-Sleep -Milliseconds 300
    Assert-True ($t.Session.LooksLikeNetworkDevice()) 'a log message hid the prompt above it'
    $t.Device.Syslog('admin@web01:~$ ', $false)
    Start-Sleep -Milliseconds 300
    Assert-True (-not $t.Session.LooksLikeNetworkDevice()) 'a shell prompt was taken for a switch'
    $t.Session.Dispose()
}

Test-Case 'serial port names: each once, and only those the system still has a device for' {
    $present = [Predicate[string]]{ param($n) $n -ne 'COM9' }
    $names = [PSTerm.Backends.SerialBackend]::Normalize([string[]]@('COM3', 'com3', 'COM9', 'COM10', ' COM3 ', ''), $present)
    Assert-Equal 'COM3|COM10' ($names -join '|')
    $none = [PSTerm.Backends.SerialBackend]::Normalize([string[]]@(), $present)
    Assert-Equal 0 @($none).Count
    $failing = [Predicate[string]]{ param($n) throw 'lookup failed' }
    Assert-Equal 'COM4' (([PSTerm.Backends.SerialBackend]::Normalize([string[]]@('COM4'), $failing)) -join '|')
    Assert-True (@([PSTerm.Backends.SerialBackend]::GetPortNames()).Count -ge 0) 'GetPortNames failed'
}

Test-Case 'closing a session in the background returns at once, and the transport is still closed' {
    $t = New-PasteSession
    $t.Device.DisposeDelayMs = 1500
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $t.Session.DisposeInBackground()
    $returned = $sw.ElapsedMilliseconds
    Assert-True ($returned -lt 500) "the caller waited $returned ms"
    Assert-True (-not $t.Device.Released) 'the slow close was done on the caller''s thread'
    Assert-True ([PSTerm.TerminalSession]::WaitForTeardowns(8000)) 'the teardown did not finish'
    Assert-True $t.Device.Released 'the transport was not closed'
    $t.Session.Dispose()
}

Test-Case 'every line of a paced paste arrives, once and in order' {
    $t = New-PasteSession
    $block = (1..25 | ForEach-Object { "show version $_" }) -join "`r"
    $t.Session.SendPaced($block + "`r")
    Wait-NotPacing $t.Session
    $expected = (1..25 | ForEach-Object { "show version $_" }) -join '|'
    Assert-Equal $expected (@($t.Device.Sent) -join '|')
    $t.Session.Dispose()
}

Test-Case 'a paced paste can be stopped, and stops after the line in flight' {
    $t = New-PasteSession
    $t.Session.SendPaced((1..8 | ForEach-Object { 'slow' }) -join "`r")
    Start-Sleep -Milliseconds 400
    $t.Session.CancelPaced()
    Wait-NotPacing $t.Session 8000
    Assert-True (-not $t.Session.IsPacing) 'still pacing'
    Assert-True (@($t.Device.Sent).Count -lt 8) "all $(@($t.Device.Sent).Count) lines went out"
    $t.Session.Dispose()
}

Test-Case 'text without a line break is sent as it is' {
    $t = New-PasteSession
    $t.Session.SendPaced('show')
    Start-Sleep -Milliseconds 300
    Assert-True (-not $t.Session.IsPacing) 'a single line started a paced run'
    $t.Session.Dispose()
}

Test-Case 'a paced paste in blocks sends a block together and waits for the device between blocks' {
    $t = New-PasteSession
    $t.Session.SendPaced("show version`rshow version`rslow`rshow version`rshow version`rshow version`r", 3)
    Wait-NotPacing $t.Session
    $sent = @($t.Device.Sent)
    Assert-Equal 6 $sent.Count 'every line arrives'
    $ticks = @($t.Device.ReceivedTicks)
    Assert-True (($ticks[2] - $ticks[0]) -lt 600) "the first block was not sent together ($($ticks[2] - $ticks[0]) ms)"
    Assert-True (($ticks[3] - $ticks[2]) -ge 1300) "the second block did not wait for the slow command ($($ticks[3] - $ticks[2]) ms)"
    Assert-True (($ticks[5] - $ticks[3]) -lt 600) 'the second block was not sent together'
    $t.Session.Dispose()
}

Test-Case 'a log message of the device''s own, in any of its usual forms, does not stall a paced paste' {
    $forms = @(
        '*Nov 18 16:20:53.817: %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up',
        '000123: *Nov 18 2026 16:20:53.817 UTC: %SYS-5-CONFIG_I: Configured from console by console',
        'Nov 18 16:20:53 UTC: %LINEPROTO-5-UPDOWN: Line protocol on Interface Vlan1, changed state to up',
        '*Mar  1 00:01:02.003: %SYS-5-RESTART: System restarted',
        '%LINK-3-UPDOWN: Interface GigabitEthernet0/2, changed state to down',
        # Longer than the screen is wide, so the message wraps and its second row starts mid-sentence.
        '*Dec  1 10:36:48.399 UTC: %AAAA-4-CLI_DEPRECATED: WARNING: Command has been added to the configuration using a type 0 password. However, recommended to migrate to strong type-6 encryption'
    )
    foreach ($form in $forms) {
        $t = New-PasteSession
        $t.Device.MessageText = $form
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $t.Session.SendPaced("show version`rmsg`rshow version`rshow version`r")
        Wait-NotPacing $t.Session 30000
        Assert-Equal 4 @($t.Device.Sent).Count "lines that arrived for: $form"
        Assert-True ($sw.Elapsed.TotalSeconds -lt 12) "the paste waited $([int]$sw.Elapsed.TotalSeconds) s behind: $form"
        $t.Session.Dispose()
    }
}

Test-Case 'the noise pattern recognizes the forms of a log line, and not ordinary output' {
    $rx = New-Object System.Text.RegularExpressions.Regex((New-Object PSTerm.Automation.DeviceDriver).NoisePattern)
    foreach ($yes in '*Nov 18 16:20:53.817: %SYS-5-X: y', '000123: *Nov 18 2026 16:20:53.817 UTC: %SYS-5-X: y', 'Nov 18 16:20:53 CET: %LINK-3-UPDOWN: x', '*.Nov 18 16:20:53.817: %X-1-Y: z', '%LINK-3-UPDOWN: x', '*** shutdown ***') { Assert-True $rx.IsMatch($yes) "not recognized: $yes" }
    foreach ($no in 'sw1#show version', 'Cisco IOS Software, Version 15.2(7)E3', 'Nov 18 is a date', '% Invalid input detected at marker.', 'GigabitEthernet0/1 is up') { Assert-True (-not $rx.IsMatch($no)) "taken for noise: $no" }
}

Test-Case 'a paced paste does not answer the device''s question with its next line' {
    $t = New-PasteSession
    $t.Session.SendPaced("show version`rconfirm-me`rshow version`rshow version`r")
    Wait-NotPacing $t.Session
    Assert-Equal 'show version|confirm-me' (@($t.Device.Sent) -join '|') 'the paste went on into [confirm]'
    $t.Session.Dispose()
}

Test-Case 'a paste waiting behind one that stopped at a question is not sent, one behind a good one is' {
    $t = New-PasteSession
    $t.Session.SendPaced("show version`rconfirm-me`rshow version`r")
    $t.Session.SendPaced("show clock`rshow users`r")
    Wait-NotPacing $t.Session
    Assert-Equal 'show version|confirm-me' (@($t.Device.Sent) -join '|') 'the waiting paste was typed into the question'
    $t.Session.Dispose()

    $t = New-PasteSession
    $t.Session.SendPaced("show version`rslow`r")
    $t.Session.SendPaced("show clock`r")
    $t.Session.SendPaced("show users`rshow version`r")
    Wait-NotPacing $t.Session
    Assert-Equal 'show version|slow|show clock|show users|show version' (@($t.Device.Sent) -join '|') 'the waiting pastes, in their order'
    $t.Session.Dispose()
}

Test-Case 'a canceled paste takes the waiting one with it' {
    $t = New-PasteSession
    $t.Session.SendPaced("slow`rslow`rslow`r")
    $t.Session.SendPaced("show clock`r")
    Start-Sleep -Milliseconds 100
    $t.Session.CancelPaced()
    Wait-NotPacing $t.Session
    Assert-True (@($t.Device.Sent) -notcontains 'show clock') (@($t.Device.Sent) -join '|')
    $t.Session.Dispose()
}

Test-Case 'only an invitation to go on counts as asking for Return' {
    $term = New-Object PSTerm.Vt.TerminalEmulator(80, 10, 100)
    $session = New-Object PSTerm.TerminalSession((New-Object FakeIosDevice), (New-Object PSTerm.EmulatorSink($term)), $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
    foreach ($line in 'Press RETURN to get started!', 'Please press Enter to activate this console.', 'Press any key to continue') {
        $term.Write("`r`n$line"); Assert-True ($session.AsksForReturn()) $line
    }
    foreach ($line in 'Press any key to stop autoboot: 3', 'Press enter to interrupt the boot', 'Press any key to enter setup') {
        $term.Write("`r`n$line"); Assert-True (-not $session.AsksForReturn()) "Enter would be pressed into: $line"
    }
    $session.Dispose()
}

Test-Case 'a paced paste goes on into a question when the next line can only be an answer' {
    $t = New-PasteSession
    $t.Session.SendPaced("confirm-me`ry`rshow version`r")
    Wait-NotPacing $t.Session
    Assert-Equal 'confirm-me|y|show version' (@($t.Device.Sent) -join '|')
    $t.Session.Dispose()
}

Test-Case 'a paced paste stops at a line the device refuses' {
    $t = New-PasteSession
    $t.Device.Refuse = 'interface Gi9/9'
    $t.Session.SendPaced("show version`rinterface Gi9/9`rshutdown`r")
    Wait-NotPacing $t.Session
    Assert-Equal 'show version|interface Gi9/9' (@($t.Device.Sent) -join '|')
    $t.Session.Dispose()
}

Test-Case 'the refusal forms of Junos, MikroTik, Huawei, FortiOS and AOS-CX are recognized' {
    foreach ($said in @(
            "show version a`r`n                  ^`r`nsyntax error.`r`n",
            "set system host-nam x`r`n                      ^`r`nsyntax error, expecting <command>.`r`n",
            "show i`r`n         ^`r`n'i' is ambiguous.`r`nPossible completions:`r`n",
            "shwo`r`n^`r`nunknown command.`r`n",
            "bad command name this (line 1 column 1)`r`n",
            "$([char]27)[32mexpected end of command (line 1 column 9)$([char]27)[0m`r`n",
            "syntax error (line 1 column 3)`r`n",
            "input does not match any value of interface`r`n",
            "failure: dns name does not exist`r`n",
            "display boot-loader`r`n                            ^`r`nError: Unrecognized command found at '^' position.`r`n",
            "Error:Wrong parameter found at '^' position.`r`n",
            "Command parse error before 'test'`r`nCommand fail. Return code -61`r`n",
            "command parse error before 'collector-ip'`r`n",
            "Unknown action 0`r`n",
            "Invalid input: systemctl`r`n",
            "% Command incomplete.`r`n",
            "% Invalid input detected at '^' marker.`r`n")) {
        Assert-True ([PSTerm.TerminalSession]::IsRefusal($said, 'a line')) "not a refusal: $said"
    }
}

Test-Case 'ordinary output and echoed lines are not taken for a refusal' {
    foreach ($said in @(
            "Dec  1 10:00:00 gw mgd[1]: UI_CMDLINE_READ_LINE: syntax error.`r`n",
            "syntax error.`r`n",                                                  # Junos prints a caret line first
            "  description unknown command.`r`n",
            "Last error: syntax error (line 1 column 3) in script`r`n",
            "Error: 3 packets dropped at position 4`r`n",
            "Command fail counter 0`r`n",
            "  Unknown action 0 packets`r`n",
            "Invalid input packets: 0`r`n",
            "FortiOS command parse error before 'x' seen 3 times`r`n",
            "GigabitEthernet0/1 input errors 0, no such item`r`n",
            "         ^`r`nTotal: 5`r`n")) {
        Assert-True (-not [PSTerm.TerminalSession]::IsRefusal($said, 'show log')) "taken for a refusal: $said"
    }
    # A pasted line that reads like an error is its own echo.
    Assert-True (-not [PSTerm.TerminalSession]::IsRefusal("failure: none yet`r`n", "failure: none yet`r"))
    Assert-True (-not [PSTerm.TerminalSession]::IsRefusal("% Invalid input`r`n", "banner 100% Invalid input`r"))
}

Test-Case 'a paced paste stops at a line refused in the Junos or Huawei way' {
    foreach ($answer in "        ^`nsyntax error.", "           ^`nError: Unrecognized command found at '^' position.", "bad command name x (line 1 column 1)") {
        $t = New-PasteSession
        $t.Device.Canned['set nonsense'] = $answer
        $t.Session.SendPaced("show version`rset nonsense`rshow version`r")
        Wait-NotPacing $t.Session
        Assert-Equal 'show version|set nonsense' (@($t.Device.Sent) -join '|') "after: $answer"
        $t.Session.Dispose()
    }
}

Test-Case 'the prompts of Junos, MikroTik, Huawei and FortiGate count for pacing and for waiting' {
    $term = New-Object PSTerm.Vt.TerminalEmulator(100, 10, 100)
    $session = New-Object PSTerm.TerminalSession((New-Object FakeIosDevice), (New-Object PSTerm.EmulatorSink($term)), $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
    foreach ($line in 'netops@mx1> ', 'netops@mx1# ', '[admin@MikroTik] > ', '[admin@MikroTik] /ip/address> ', '[admin@MikroTik] <SAFE> ', '<HUAWEI>', 'HRP_M<FW_A>', '[HUAWEI]', '[~HUAWEI-GigabitEthernet0/0/1]', '[*HUAWEI]', 'FGT # ', 'FGT (global) # ', 'FortiGate-60F (interface) # ', 'sw1(config-if)#') {
        $term.Write("`r`n$line")
        Assert-True ($session.LooksLikeNetworkDevice()) "no pacing at: $line"
        Assert-True ([PSTerm.TerminalSession]::IsCommandPromptLine($line)) "not a prompt: $line"
    }
    foreach ($line in 'admin@web01:~$ ', 'root@web01:~# ', 'user@host ~ % ', 'PS C:\> ', '[OK]', '[confirm]', '[edit]', '<html>', '<br>', 'Port number [22]:') {
        $term.Write("`r`n$line")
        Assert-True (-not $session.LooksLikeNetworkDevice()) "taken for a network device: $line"
    }
    Assert-True (-not [PSTerm.TerminalSession]::IsCommandPromptLine('[edit]')) 'the Junos [edit] line was taken for a prompt'
    $session.Dispose()
}

Test-Case 'banner text, which has no prompt after each line, is not held up or taken for a question' {
    $t = New-PasteSession
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $t.Session.SendPaced("banner motd ^`rWho goes there?`rAuthorised staff only:`r^`rshow version`r")
    Wait-NotPacing $t.Session 30000
    Assert-Equal 5 @($t.Device.Sent).Count 'lines that arrived'
    Assert-True ($sw.Elapsed.TotalSeconds -lt 10) "the banner took $([int]$sw.Elapsed.TotalSeconds) s"
    $t.Session.Dispose()
}

Test-Case 'a command prompt is told from a login, a password and a question' {
    $prompts = 'Router>', 'sw1#', 'sw1(config-if)#', 'ciscoasa/ctx# ', '<HUAWEI>', '[HUAWEI]', '[HUAWEI-GigabitEthernet0/0/1]', 'user@host:~$ ', '[root@host ~]# ', 'root@host:~/my dir# ', 'user@host ~ % ', 'C:\Users\me>', 'PS C:\Program Files> ', '[admin@MikroTik] > ', 'FGT # ', '$ ', 'vyos@vyos# '
    foreach ($line in $prompts) { Assert-True ([PSTerm.TerminalSession]::IsCommandPromptLine($line)) "not a prompt: $line" }
    $others = 'Password:', 'Username: ', 'login: ', 'Enter passphrase for key ''x'': ', 'Proceed with reload? [confirm]', '[confirm]', '[y/n]', '[yes/no]', 'Are you sure (y/n)', 'Destination filename [startup-config]?', 'How many bits in the modulus [512]: ', '########', '***', ' 45%', 'Press RETURN to get started.', ''
    foreach ($line in $others) { Assert-True (-not [PSTerm.TerminalSession]::IsCommandPromptLine($line)) "taken for a prompt: $line" }
    foreach ($line in 'Password:', 'Proceed with reload? [confirm]', '[confirm]', 'Destination filename [startup-config]?', 'How many bits in the modulus [512]: ') { Assert-True ([PSTerm.TerminalSession]::IsQuestionLine($line)) "not a question: $line" }
    foreach ($line in 'sw1#', '[HUAWEI]', 'Building configuration...', '--More--') { Assert-True (-not [PSTerm.TerminalSession]::IsQuestionLine($line)) "taken for a question: $line" }
}

# ---- commands sent after connecting (the window's own timer, without the window)
Add-Type -AssemblyName System.Windows.Forms
. (Join-Path $root 'src\Ui\Connections.ps1')

function Wait-Pumping([int]$ms, [scriptblock]$Until) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $ms) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 30
        if ($Until -and (& $Until)) { return }
    }
}

function New-AutoInputTab($session, [string]$type) {
    [pscustomobject]@{ Session = $session; Closed = $false; Profile = [pscustomobject]@{ type = $type } }
}

Test-Case 'commands after connecting are not typed into the password prompt, or while the password is checked' {
    $device = New-Object FakeIosDevice
    $device.RequireLoginPassword = $true
    $device.AuthDelayMs = 2000
    $term = New-Object PSTerm.Vt.TerminalEmulator(120, 40, 1000)
    $session = New-Object PSTerm.TerminalSession($device, (New-Object PSTerm.EmulatorSink($term)), $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
    $session.Connect()
    Start-PSTermAutoInput -Tab (New-AutoInputTab $session 'SSH') -Lines @('show clock', 'show users')
    Wait-Pumping 6000
    Assert-Equal 0 @($device.Sent).Count 'something was typed at the password prompt'
    $session.Send("loginpw`r")
    Wait-Pumping 1500
    Assert-Equal 1 @($device.Sent).Count 'something was typed while the password was checked'
    Wait-Pumping 6000 { @($device.Sent).Count -ge 3 }
    Assert-Equal 'loginpw|show clock|show users' (@($device.Sent) -join '|')
    $session.Dispose()
}

Test-Case 'a silent serial console is woken with one Enter, then sent the commands at its prompt' {
    $device = New-Object FakeIosDevice
    $device.StartDelayMs = 600000      # says nothing of its own
    $term = New-Object PSTerm.Vt.TerminalEmulator(120, 40, 1000)
    $session = New-Object PSTerm.TerminalSession($device, (New-Object PSTerm.EmulatorSink($term)), $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
    $session.Connect()
    Start-PSTermAutoInput -Tab (New-AutoInputTab $session 'Serial') -Lines @('show clock')
    Wait-Pumping 9000 { @($device.Sent).Count -ge 2 }
    Assert-Equal '|show clock' (@($device.Sent) -join '|')
    $session.Dispose()
}

Test-Case 'a local shell takes the commands at any quiet line, and gets no Enter of its own' {
    $term = New-Object PSTerm.Vt.TerminalEmulator(80, 10, 100)
    $device = New-Object FakeIosDevice
    $device.StartDelayMs = 600000
    $session = New-Object PSTerm.TerminalSession($device, (New-Object PSTerm.EmulatorSink($term)), $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
    $session.Connect()
    $term.Write('~ ' + [char]0x276F + ' ')
    Start-PSTermAutoInput -Tab (New-AutoInputTab $session 'Shell') -Lines @('git status')
    Wait-Pumping 3000 { @($device.Sent).Count -ge 1 }
    Assert-Equal 'git status' (@($device.Sent) -join '|')
    $session.Dispose()
}

Test-Case 'commands after connecting are given up, not typed blind, when no prompt appears' {
    $device = New-Object FakeIosDevice
    $device.RequireLoginPassword = $true
    $term = New-Object PSTerm.Vt.TerminalEmulator(120, 40, 1000)
    $session = New-Object PSTerm.TerminalSession($device, (New-Object PSTerm.EmulatorSink($term)), $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
    $session.Connect()
    Start-PSTermAutoInput -Tab (New-AutoInputTab $session 'Telnet') -Lines @('show clock') -GiveUpMs 2000
    Wait-Pumping 3000
    $session.Send("loginpw`r")
    Wait-Pumping 2000
    Assert-Equal 'loginpw' (@($device.Sent) -join '|')
    $session.Dispose()
}

Test-Case 'a session counts as logged in at a command prompt, not at the password prompt' {
    $device = New-Object FakeIosDevice
    $device.RequireLoginPassword = $true
    $term = New-Object PSTerm.Vt.TerminalEmulator(120, 40, 1000)
    $session = New-Object PSTerm.TerminalSession($device, (New-Object PSTerm.EmulatorSink($term)), $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
    $session.Connect()
    Start-Sleep -Milliseconds 600
    Assert-True (-not $session.LooksLoggedIn(1000)) 'logged in at Password:'
    Assert-True (-not $session.LooksLoggedIn(60000)) 'logged in at Password: after a minute'
    $session.Send("loginpw`r")
    Start-Sleep -Milliseconds 700
    Assert-True ($session.LooksLoggedIn(1000)) 'not logged in at the prompt'
    $session.Dispose()
}

Test-Case 'a block size of zero or less means line by line' {
    $t = New-PasteSession
    $t.Session.SendPaced("show version`rslow`rshow version`r", 0)
    Wait-NotPacing $t.Session
    $ticks = @($t.Device.ReceivedTicks)
    Assert-True (($ticks[2] - $ticks[1]) -ge 1300) 'a line was not held back'
    $t.Session.Dispose()
}

Write-Host "`nConfiguration copies" -ForegroundColor Yellow

$dir = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-backup-" + [guid]::NewGuid().ToString('N'))
try {
    Test-Case 'a backup leaves out the lines that change by themselves' {
        $t = New-Device -Open
        $config = @(Get-PSTermRunningConfig -Session $t.Session)
        Assert-True (-not ($config -match '^Building configuration')) 'a volatile line was kept'
        Assert-True (-not ($config -match '^Current configuration')) 'a volatile line was kept'
        Assert-True ($config -contains 'hostname sw1') 'the configuration is missing'
        $t.Session.Dispose()
    }

    Test-Case 'two backups: no change is reported as none, a change as exactly what moved' {
        $t = New-Device -Open
        $first = Save-PSTermConfigBackup -Session $t.Session -Folder $dir -Name 'sw1'
        Assert-True (Test-Path -LiteralPath $first.Path) 'no file written'
        Assert-True ($null -eq $first.Previous) 'a first backup claims a predecessor'
        Start-Sleep -Milliseconds 1100                # file names carry the second
        $same = Save-PSTermConfigBackup -Session $t.Session -Folder $dir -Name 'sw1'
        Assert-True (-not $same.Changed) "reported a change: +$($same.Added.Count) -$($same.Removed.Count)"
        $null = Send-PSTermConfig -Session $t.Session -Line @('hostname sw1-new')
        Start-Sleep -Milliseconds 1100
        $changed = Save-PSTermConfigBackup -Session $t.Session -Folder $dir -Name 'sw1'
        Assert-True $changed.Changed 'the change was not seen'
        Assert-True ($changed.Added -contains 'hostname sw1-new') "added: $($changed.Added -join ' | ')"
        Assert-True ($changed.Removed -contains 'hostname sw1') "removed: $($changed.Removed -join ' | ')"
        $t.Session.Dispose()
    }

    Test-Case 'a name that is not a legal file name is made into one' {
        $t = New-Device -Open
        $b = Save-PSTermConfigBackup -Session $t.Session -Folder $dir -Name 'core/sw:1'
        Assert-True (Test-Path -LiteralPath $b.Path) 'no file'
        $t.Session.Dispose()
    }

    Write-Host "`nRead-only sessions and log messages" -ForegroundColor Yellow

    Test-Case 'a read-only session sends only commands that look' {
        $t = New-Device -Open
        $t.Session.MakeReadOnly()
        Assert-True $t.Session.ReadOnly 'flag'
        foreach ($bad in 'configure terminal', 'hostname x', 'write memory', 'reload', 'erase startup-config', 'copy running-config tftp:', 'show version | redirect flash:x', 'show version | tee flash:x', "show version$([char]13)reload") {
            $r = $t.Session.Invoke($bad, 3000)
            Assert-True ($r.Error -match 'Refused') "'$bad' was not refused"
        }
        foreach ($good in 'show version', 'sh version', 'terminal length 0', 'ping 10.0.0.1', 'show running-config | include hostname') {
            $r = $t.Session.Invoke($good, 8000)
            Assert-True ($r.Error -notmatch 'Refused') "'$good' was refused: $($r.Error)"
        }
        $sent = $t.Device.Sent
        foreach ($bad in 'configure terminal', 'hostname x', 'write memory', 'reload') { Assert-True ($sent -notcontains $bad) "the device was sent '$bad'" }
        $raw = $false; try { $t.Session.SendRaw("reload`r") } catch { $raw = $true }
        Assert-True $raw 'SendRaw worked'
        $t.Session.Dispose()
    }
    Test-Case 'read-only is decided by what is allowed, so abbreviations and control characters do not get through' {
        $t = New-Device -Open
        $s = $t.Session
        foreach ($bad in 'show version | redi flash:x', 'show version | red flash:x', 'show version | t flash:x', 'show version | a flash:x',
                         'show run | include x | redirect flash:y', 'show run |redirect flash:y', "show version$([char]8)$([char]8)reload",
                         "show version$([char]127)x", "show$([char]9)version", "show version$([char]0x0430)", 'show version |', 'show run | format flash:x') {
            Assert-True (-not $s.CommandIsReadOnly($bad)) "'$bad' counted as read-only"
        }
        foreach ($good in 'show version', 'sh run | i hostname', 'show run | section interface', 'show run | exclude !', 'show run | begin line', 'show run | count', 'show run | inc a | exc b', 'ping 10.1.1.1', 'traceroute 10.1.1.1', 'terminal length 0', 'dir flash:') {
            Assert-True ($s.CommandIsReadOnly($good)) "'$good' was not accepted"
        }
        $s.Dispose()
    }
    Test-Case 'a session that is not read-only still sends everything' {
        $t = New-Device -Open
        Assert-True (-not $t.Session.ReadOnly) 'it was read-only'
        Assert-True ($t.Session.Invoke('configure terminal', 5000).Error -notmatch 'Refused') 'refused'
        $t.Session.Dispose()
    }
    Test-Case 'a log message among the output is noticed' {
        $t = New-Device -Open
        $t.Device.Canned['show clock'] = "10:00:00 UTC`n*Nov 17 10:00:00.123: %SYS-5-CONFIG_I: Configured from console by console`nmore"
        $r = $t.Session.Invoke('show clock', 8000)
        Assert-True $r.NoiseSeen 'not noticed'
        $t.Device.Canned['show uptime'] = "up 3 days"
        Assert-True (-not $t.Session.Invoke('show uptime', 8000).NoiseSeen) 'noticed where there was none'
        $t.Session.Dispose()
    }
    Test-Case 'a configuration copy that saw a log message is taken again, and refused if it keeps happening' {
        $t = New-Device -Open
        $t.Device.Canned['show running-config'] = "hostname sw1`ninterface Gi0/1`n*Nov 17 10:00:00.123: %LINK-3-UPDOWN: Interface Gi0/1, changed state to up`nend"
        $failed = $false
        try { [void](Get-PSTermRunningConfig -Session $t.Session) } catch { $failed = ($_.Exception.Message -match 'log messages') }
        Assert-True $failed 'a corrupted copy was accepted'
        Assert-True (@($t.Device.Sent | Where-Object { $_ -eq 'show running-config' }).Count -eq 4) 'it was not tried four times'
        $t.Device.Canned['show running-config'] = "hostname sw1`ninterface Gi0/1`nend"
        Assert-Equal 3 @(Get-PSTermRunningConfig -Session $t.Session).Count
        $t.Session.Dispose()
    }}
finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }

. (Join-Path $PSScriptRoot 'Fixtures\CommitModelTests.ps1')
. (Join-Path $PSScriptRoot 'Fixtures\TextFsmTests.ps1')
. (Join-Path $PSScriptRoot 'Fixtures\SshNegotiationTests.ps1')
. (Join-Path $PSScriptRoot 'Fixtures\ConfigDiffTests.ps1')
. (Join-Path $PSScriptRoot 'Fixtures\ImportTests.ps1')
. (Join-Path $PSScriptRoot 'Fixtures\MRemoteNGTests.ps1')
. (Join-Path $PSScriptRoot 'Fixtures\CloudTests.ps1')
. (Join-Path $PSScriptRoot 'Fixtures\UpdateTests.ps1')
. (Join-Path $PSScriptRoot 'Fixtures\HostKeyChangeTests.ps1')
. (Join-Path $PSScriptRoot 'Fixtures\ModuleTests.ps1')

Write-Host "`nCopying a file to a device" -ForegroundColor Yellow

$copyFile = Join-Path ([System.IO.Path]::GetTempPath()) "pst-copy-$([Guid]::NewGuid().ToString('N')).bin"
[System.IO.File]::WriteAllText($copyFile, 'abc')      # MD5 900150983cd24fb0d6963f7d28e17f72
$copyName = Split-Path -Leaf $copyFile
$copyProfile = New-PSTermProfile -Name 'sw'; $copyProfile.ssh.host = '10.0.0.2'; $copyProfile.ssh.localForwards = @('1:h:2')
$copyLogin = [pscustomobject]@{ User = 'admin'; Password = 'pw'; HostName = ''; TrustHostKey = $false }

function Invoke-TestCopy {
    <# A device that answers from a table; what it was asked and what was uploaded are recorded. #>
    param([hashtable]$Answers, [string]$Prompt = 'sw1#', [string]$Destination = 'flash:')
    $seen = @{ Commands = (New-Object System.Collections.ArrayList); Uploads = (New-Object System.Collections.ArrayList) }
    $open = {
        # A closure takes the locals of where it is made, so the ones the method needs are made local here.
        $seen = $seen; $Answers = $Answers
        $s = [pscustomobject]@{ Prompt = $Prompt }
        $s | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }
        $s | Add-Member -MemberType ScriptMethod -Name Invoke -Value {
            param($command, $ms, $confirm, $yesno)
            [void]$seen.Commands.Add($command)
            $key = @($Answers.Keys | Where-Object { $command -like "$_*" })[0]
            [pscustomobject]@{ Succeeded = $true; TimedOut = $false; Error = ''; Lines = @($(if ($key) { $Answers[$key] })) }
        }.GetNewClosure()
        $s
    }.GetNewClosure()
    $upload = { param($options, $path, $remote) [void]$seen.Uploads.Add("$($options.User)@$($options.Host) $remote") }.GetNewClosure()
    $problem = ''; $result = $null
    try { $result = Copy-PSTermDeviceFile -Profile $copyProfile -Login $copyLogin -Driver (Get-PSTermDriver -Name 'cisco-ios') -Path $copyFile -Destination $Destination -OpenSession $open -Upload $upload }
    catch { $problem = $_.Exception.Message }
    [pscustomobject]@{ Result = $result; Problem = $problem; Commands = @($seen.Commands); Uploads = @($seen.Uploads) }
}
$md5Line = 'verify /md5 (flash:/x) = 900150983cd24fb0d6963f7d28e17f72'
$dirFree = @('Directory of flash:/', '    1  drw-        4096  Oct 14 2021 10:00:00 +00:00  .installer', '1000000 bytes total (5000 bytes free)')
$scpOn = @('ip scp server enable')

Test-Case 'a file is copied after the space and the SCP server are checked, then verified' {
    $r = Invoke-TestCopy -Answers @{ 'dir' = $dirFree; 'show running-config' = $scpOn; 'verify /md5' = @('.....Done!', $md5Line) }
    Assert-Equal '' $r.Problem
    Assert-Equal "admin@10.0.0.2 flash:/$copyName" ($r.Uploads -join ',')
    Assert-True ($r.Result.Copied -and $r.Result.Md5 -eq '900150983cd24fb0d6963f7d28e17f72') $r.Result.Message
    Assert-Equal "dir flash:|show running-config | include ip scp server|verify /md5 flash:/$copyName" ($r.Commands -join '|')
}
Test-Case 'a file already there with the same size is only verified' {
    $listing = $dirFree + "    2  -rw-           3   Dec 1 2026 10:00:00 +00:00  $copyName"
    $r = Invoke-TestCopy -Answers @{ 'dir' = $listing; 'verify /md5' = @($md5Line) }
    Assert-True (-not $r.Problem -and -not $r.Result.Copied -and $r.Uploads.Count -eq 0) "$($r.Problem) $($r.Uploads)"
}
Test-Case 'nothing is copied without room, without the SCP server, or from an unprivileged prompt' {
    $r = Invoke-TestCopy -Answers @{ 'dir' = @('100 bytes total (2 bytes free)') }
    Assert-True ($r.Problem -match 'Not enough space' -and $r.Uploads.Count -eq 0) $r.Problem
    $r = Invoke-TestCopy -Answers @{ 'dir' = $dirFree; 'show running-config' = @() }
    Assert-True ($r.Problem -match 'ip scp server enable' -and $r.Uploads.Count -eq 0) $r.Problem
    $r = Invoke-TestCopy -Answers @{ 'dir' = $dirFree } -Prompt 'sw1>'
    Assert-True ($r.Problem -match 'privileged' -and $r.Commands.Count -eq 0) $r.Problem
}
Test-Case 'a checksum that differs is reported, and a destination that is not one is refused' {
    $r = Invoke-TestCopy -Answers @{ 'dir' = $dirFree; 'show running-config' = $scpOn; 'verify /md5' = @('verify /md5 (flash:/x) = 00000000000000000000000000000000') }
    Assert-True ($r.Problem -match 'damaged') $r.Problem
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-TestCopy -Answers @{} -Destination ('flash:' + ('a' * 40) + ' x')
    Assert-True ($r.Problem -match 'not a place' -and $clock.Elapsed.TotalSeconds -lt 5) "$($r.Problem) after $([int]$clock.Elapsed.TotalSeconds) s"
    $r = Invoke-TestCopy -Answers @{} -Destination 'flash: ; reload'
    Assert-True ($r.Problem -match 'not a place' -and $r.Commands.Count -eq 0) $r.Problem
}
Test-Case 'through a jump host the device password answers only a question that names the device' {
    foreach ($case in @(@('lab@jump.example', $false), @('lab@sw.example', $true))) {
        # cmd stands in for scp: it asks as ssh does and says what it was given.
        $line = 'cmd.exe /v /c "set /p x=' + $case[0] + '''s password: & echo got !x!"'
        $scp = New-Object PSTerm.Automation.ScpUpload($line, 'device-secret', '', 'sw.example')
        try {
            $scp.Start()
            $clock = [System.Diagnostics.Stopwatch]::StartNew()
            while (-not $scp.Done -and $clock.ElapsedMilliseconds -lt 8000) { Start-Sleep -Milliseconds 50 }
            Start-Sleep -Milliseconds 300
            if ($case[1]) { Assert-True ($scp.Output -match 'got device-secret') "not answered: $($scp.Output) $($scp.Problem)" }
            else { Assert-True ($scp.Problem -match 'was not sent' -and $scp.Output -notmatch 'device-secret') "$($scp.Problem) $($scp.Output)" }
        }
        finally { $scp.Dispose() }
    }
}
Remove-Item -LiteralPath $copyFile -Force

. (Join-Path $PSScriptRoot 'Fixtures\VendorDriverTests.ps1')
. (Join-Path $PSScriptRoot 'Fixtures\FeatureTests.ps1')

Write-Host ""
Write-Host ("-" * 60)
$total = $script:Passed + $script:Failed
if ($script:Failed -eq 0) { Write-Host "All $total device tests passed." -ForegroundColor Green; exit 0 }
Write-Host "$($script:Failed) of $total device tests FAILED." -ForegroundColor Red
Write-Host ""
foreach ($f in $script:Failures) { Write-Host $f -ForegroundColor Red }
exit 1
