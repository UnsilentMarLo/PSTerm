<#
.SYNOPSIS
    Tests for rollouts: the table of values, the plan, the gate in front of every write, the dry run,
    the canary, the audit log - against simulated devices.

.EXAMPLE
    powershell -NoProfile -File tests\Run-RolloutTests.ps1
#>
[CmdletBinding()]
param([switch]$FailFast)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $root
foreach ($f in 'Settings', 'Secrets', 'Profiles', 'Store', 'Importers', 'Connect', 'Device', 'DeviceParsers', 'DeviceParsersNet', 'TextFsm', 'Compliance', 'PasteGuard', 'Snippets', 'Plugins', 'Rollout', 'RolloutRun') { . (Join-Path $root "src\$f.ps1") }
[void](Test-PSTermDpapiAvailable)

$core = [PSTerm.Vt.TerminalEmulator].Assembly.Location
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\FakeIosDevice.cs')
$fx = Join-Path $PSScriptRoot 'Fixtures\ios'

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
function Assert-Throws { param([scriptblock]$Body, [string]$Like, [string]$Because = '') $m = $null; try { & $Body } catch { $m = $_.Exception.Message }; if ($null -eq $m) { throw "expected an error $Because" }; if ($Like -and $m -notlike $Like) { throw "expected an error like '$Like' but got '$m'" } }

$sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-roll-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $sandbox 'Profiles') -Force | Out-Null
$store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() }

. (Join-Path $PSScriptRoot 'Fixtures\New-FakeSwitchFactory.ps1')
# A switch whose own configuration grows with what is sent to it (the canned running-config is left out).
function New-Factory { param([string]$FailFor = '', [switch]$OneLoginOnly)
    $text = New-FakeSwitchFactoryText -FixtureDir $fx -Mutate 'if ($k -eq ''show running-config'') { continue }' -FailFor $FailFor
    if ($OneLoginOnly) {
        $guard = '$k2 = ''psterm-open-'' + $Profile.name; $n2 = [int][AppDomain]::CurrentDomain.GetData($k2); [AppDomain]::CurrentDomain.SetData($k2, $n2 + 1); if ($n2 -ge 1) { throw ''simulated: cannot log in again'' }'
        $text = $text -replace '(?m)^(param\(.*\))\r?$', ('$1' + "`n" + $guard)
    }
    # Keep the FIRST session of a device (the one that is changed); the second login that checks the way in must not replace it.
    $text = $text.Replace("[AppDomain]::CurrentDomain.SetData('psterm-test-device-' + `$name, `$d)", "if (-not [AppDomain]::CurrentDomain.GetData('psterm-test-device-' + `$name)) { [AppDomain]::CurrentDomain.SetData('psterm-test-device-' + `$name, `$d) }")
    $text
}
function Reset-Fakes { foreach ($n in 'sw-a', 'sw-b', 'sw-c') { [AppDomain]::CurrentDomain.SetData('psterm-test-device-' + $n, $null); [AppDomain]::CurrentDomain.SetData('psterm-open-' + $n, $null) } }
function New-Device { param([string]$Name, [string]$Address = '')
    $p = New-PSTermProfile -Name $Name -Type 'Telnet'
    $p.telnet.host = $(if ($Address) { $Address } else { "$Name.example.net" })
    $p
}
function Get-Fake($name) { [AppDomain]::CurrentDomain.GetData('psterm-test-device-' + $name) }
function Sent($name) { $d = Get-Fake $name; if ($d) { @($d.Sent) } else { @() } }
function Read-Audit { $p = Get-PSTermRolloutAuditPath -Root $sandbox; if (Test-Path -LiteralPath $p) { @(Get-Content -LiteralPath $p -Encoding UTF8) } else { @() } }

$devices = @((New-Device 'sw-a' '10.0.0.1'), (New-Device 'sw-b' '10.0.0.2'), (New-Device 'sw-c' '10.0.0.3'))
$template = "interface GigabitEthernet0/1`n description {{descr}}`n ip address {{ip}} 255.255.255.0"
$csv = "Host,descr,ip`nsw-a,uplink-a,192.0.2.1`nsw-b,uplink-b,192.0.2.2`nsw-c,uplink-c,192.0.2.3"

Write-Host "`nPSTerm rollout tests" -ForegroundColor Cyan
Write-Host ("-" * 60)

try {
    Write-Host "`nThe table of values" -ForegroundColor Yellow

    Test-Case 'comma, semicolon and tab separated tables are read the same way' {
        foreach ($sep in ',', ';', "`t") {
            $rows = @(ConvertFrom-PSTermRolloutTable -Text (("Host{0}ip`nsw-a{0}1.1.1.1`nsw-b{0}2.2.2.2" -f $sep)))
            Assert-Equal 2 $rows.Count "separator '$sep'"
            Assert-Equal '2.2.2.2' $rows[1].ip
        }
    }
    Test-Case 'a quoted cell may hold the separator' {
        $rows = @(ConvertFrom-PSTermRolloutTable -Text "Host,descr`nsw-a,`"core, floor 2`"")
        Assert-Equal 'core, floor 2' $rows[0].descr
    }
    Test-Case 'a heading that is not a variable name, or appears twice, is refused with a clear message' {
        Assert-Throws { [void](ConvertFrom-PSTermRolloutTable -Text "Host,my ip`nsw-a,1") } '*not a usable variable name*'
        Assert-Throws { [void](ConvertFrom-PSTermRolloutTable -Text "Host,ip,ip`nsw-a,1,2") } '*twice*'
    }
    Test-Case 'a table with only a heading has no rows' {
        Assert-Equal 0 @(ConvertFrom-PSTermRolloutTable -Text 'Host,ip').Count
        Assert-Equal 0 @(ConvertFrom-PSTermRolloutTable -Text '').Count
    }

    Write-Host "`nThe plan" -ForegroundColor Yellow

    Test-Case 'every row becomes the exact lines for its device' {
        $plan = New-PSTermRolloutPlan -Template $template -Row @(ConvertFrom-PSTermRolloutTable -Text $csv) -Profile $devices
        Assert-True $plan.CanBeApplied "problems: $($plan.Problems -join '; ') / $(@($plan.Items | ForEach-Object { $_.Problems }) -join '; ')"
        Assert-Equal 3 $plan.Items.Count
        Assert-Equal 3 @($plan.Items[1].Lines).Count
        Assert-Equal ' description uplink-b' $plan.Items[1].Lines[1]
        Assert-Equal ' ip address 192.0.2.2 255.255.255.0' $plan.Items[1].Lines[2]
        Assert-Equal 'sw-b' $plan.Items[1].Target
        Assert-True (-not $plan.DryRunHash) 'a new plan is not dry-run'
    }
    Test-Case 'a row names its device by connection name or by address' {
        $plan = New-PSTermRolloutPlan -Template 'hostname {{name}}' -Row @(ConvertFrom-PSTermRolloutTable -Text "Host`n10.0.0.2`nSW-C") -Profile $devices
        Assert-True $plan.CanBeApplied ($plan.Items | ForEach-Object { $_.Problems })
        Assert-Equal 'sw-b' $plan.Items[0].Target; Assert-Equal 'sw-c' $plan.Items[1].Target
        Assert-Equal 'hostname sw-b' $plan.Items[0].Lines[0]
    }
    Test-Case 'a cell is plain text: PowerShell in it is never run, and a line break in it is refused' {
        $plan = New-PSTermRolloutPlan -Template 'description {{descr}}' -Row @(ConvertFrom-PSTermRolloutTable -Text "Host,descr`nsw-a,`$(Get-Date)") -Profile $devices
        Assert-Equal 'description $(Get-Date)' $plan.Items[0].Lines[0]
        $bad = New-PSTermRolloutPlan -Template 'description {{descr}}' -Row @([pscustomobject]@{ Host = 'sw-a'; descr = "x`nreload" }) -Profile $devices
        Assert-True (-not $bad.CanBeApplied) 'a value with a line break was accepted'
        Assert-True ((@($bad.Items[0].Problems) -join ' ') -like '*line break*') 'no explanation'
    }
    Test-Case 'what is wrong is said: unknown device, repeated device, missing column, unknown variable' {
        $plan = New-PSTermRolloutPlan -Template 'description {{nope}}' -Row @(ConvertFrom-PSTermRolloutTable -Text "Host,descr`nsw-a,x`nsw-a,y`nghost,z") -Profile $devices
        Assert-True (-not $plan.CanBeApplied) 'applied'
        Assert-True ((@($plan.Problems) -join ' ') -like '*{{nope}}*') 'unknown variable not named'
        Assert-True ((@($plan.Items[1].Problems) -join ' ') -like '*already in row 1*') 'repeat not found'
        Assert-True ((@($plan.Items[2].Problems) -join ' ') -like '*No saved connection*') 'unknown device not found'
        $noCol = New-PSTermRolloutPlan -Template 'x' -Row @([pscustomobject]@{ foo = 'a' }) -Profile $devices
        Assert-True ((@($noCol.Problems) -join ' ') -like '*Host, Device, Target or Name*') 'no target column'
    }
    Test-Case 'reload, erase and delete are not allowed in a rollout; a risky line is a warning' {
        foreach ($l in 'reload', 'reload in 5', 'Reload', 'rel in 5', 'relo', 'do reload', 'write erase', 'wr er', 'wr erase', 'erase startup-config', 'era nvram:', 'delete flash:x', 'del flash:x', 'format flash:', 'crypto key zeroize rsa', 'cry k z rsa', 'copy tftp: startup-config', 'cop run start', 'co tftp: startup-config') {
            $p = New-PSTermRolloutPlan -Template $l -Row @([pscustomobject]@{ Host = 'sw-a' }) -Profile $devices
            Assert-True (-not $p.CanBeApplied) "'$l' was allowed"
        }
        foreach ($ok in 'redundancy', 'write memory', 'wr', 'interface Loopback9', 'ip route 0.0.0.0 0.0.0.0 10.0.0.1', 'copy running-config tftp:', 'description reload-me', 'hostname relay1') {
            $p = New-PSTermRolloutPlan -Template $ok -Row @([pscustomobject]@{ Host = 'sw-a' }) -Profile $devices
            Assert-True $p.CanBeApplied "'$ok' was refused: $(@($p.Items[0].Problems) -join ' ')"
        }
        $w = New-PSTermRolloutPlan -Template 'no vlan 20' -Row @([pscustomobject]@{ Host = 'sw-a' }) -Profile $devices
        Assert-True $w.CanBeApplied 'a warning stopped the plan'
        Assert-True (@($w.Items[0].Warnings).Count -ge 1) 'no warning for removing a VLAN'
    }
    Test-Case 'the hash changes with any line, device or order' {
        $rows = @(ConvertFrom-PSTermRolloutTable -Text $csv)
        $a = New-PSTermRolloutPlan -Template $template -Row $rows -Profile $devices
        $b = New-PSTermRolloutPlan -Template $template -Row $rows -Profile $devices
        Assert-Equal $a.Hash $b.Hash 'same input, different hash'
        $c = New-PSTermRolloutPlan -Template ($template + "`n no shutdown") -Row $rows -Profile $devices
        Assert-True ($a.Hash -ne $c.Hash) 'a new line did not change the hash'
        $d = New-PSTermRolloutPlan -Template $template -Row @($rows[1], $rows[0], $rows[2]) -Profile $devices
        Assert-True ($a.Hash -ne $d.Hash) 'a new order did not change the hash'
    }

    Test-Case 'a row with more fields than the heading is refused, not silently shifted' {
        Assert-Throws { [void](ConvertFrom-PSTermRolloutTable -Text "Host,Desc,Vlan`nR1,Uplink to A, B,10") } '*more fields*'
        $ok = @(ConvertFrom-PSTermRolloutTable -Text "Host,Desc,Vlan`nR1,`"Uplink to A, B`",10")
        Assert-Equal 'Uplink to A, B' $ok[0].Desc; Assert-Equal '10' $ok[0].Vlan
    }
    Test-Case '{{host}} is the bare address, and two connections to one address are one device' {
        $p = New-PSTermRolloutPlan -Template 'logging host {{host}}' -Row @([pscustomobject]@{ Host = 'sw-a' }) -Profile $devices
        Assert-Equal 'logging host 10.0.0.1' $p.Items[0].Lines[0]
        $alt = New-Device 'sw-a-alt' '10.0.0.1'
        $dup = New-PSTermRolloutPlan -Template 'hostname x' -Row @(ConvertFrom-PSTermRolloutTable -Text "Host`nsw-a`nsw-a-alt") -Profile @($devices + $alt)
        Assert-True (-not $dup.CanBeApplied) 'one device twice was accepted'
        Assert-True ((@($dup.Items[1].Problems) -join ' ') -like '*same device*row 1*') ($dup.Items[1].Problems -join ' ')
    }
    Test-Case 'end and do are not allowed in a rollout: they would leave configuration mode' {
        foreach ($l in 'end', 'do show clock', 'do write') {
            $p = New-PSTermRolloutPlan -Template $l -Row @([pscustomobject]@{ Host = 'sw-a' }) -Profile $devices
            Assert-True (-not $p.CanBeApplied) "'$l' was allowed"
        }
    }

    Write-Host "`nIs a line already there?" -ForegroundColor Yellow

    Test-Case 'lines are read in their block; "no" lines are present when the thing is already absent' {
        $running = @('hostname core', '!', 'interface GigabitEthernet0/1', ' description old', ' shutdown', '!', 'interface GigabitEthernet0/2', ' description keep', ' no shutdown', '!', 'ntp server 10.0.0.9')
        $s = @(Get-PSTermRolloutLineState -Running $running -Line @('hostname core', 'interface GigabitEthernet0/1', ' description old', ' description new', ' no shutdown', 'interface GigabitEthernet0/2', ' description old', ' no shutdown', 'interface GigabitEthernet0/9', ' description x', 'ntp server 10.0.0.9', 'ntp server 10.0.0.10'))
        $by = { param($i) $s[$i].State }
        $expect = 'present', 'present', 'present', 'new', 'new', 'present', 'new', 'present', 'new', 'new', 'present', 'new'
        for ($i = 0; $i -lt $expect.Count; $i++) { Assert-Equal $expect[$i] (& $by $i) "line $i ('$($s[$i].Line)')" }
    }

    Write-Host "`nThe gate in front of every write" -ForegroundColor Yellow

    Test-Case 'apply is refused without a dry run, without permission, and after the plan changed' {
        $plan = New-PSTermRolloutPlan -Template $template -Row @(ConvertFrom-PSTermRolloutTable -Text $csv) -Profile $devices
        Assert-Throws { [void](Start-PSTermRollout -Plan $plan -Mode Apply -Store $store -Root $sandbox -Confirmed -SessionFactory (New-Factory)) } '*dry run*' 'no dry run'
        $plan.DryRunHash = $plan.Hash
        Assert-Throws { [void](Start-PSTermRollout -Plan $plan -Mode Apply -Store $store -Root $sandbox -SessionFactory (New-Factory)) } '*permission*' 'no confirmation'
        $plan.Items[0].Lines = @('hostname sneaky')
        Assert-Throws { [void](Start-PSTermRollout -Plan $plan -Mode Apply -Store $store -Root $sandbox -Confirmed -SessionFactory (New-Factory)) } '*changed after it was made*' 'edited plan'
        Assert-Equal 0 @(Read-Audit | Where-Object { $_ -match 'apply-start' }).Count
    }
    Test-Case 'a plan with a problem cannot be run at all, not even as a dry run' {
        $plan = New-PSTermRolloutPlan -Template 'x {{nope}}' -Row @(ConvertFrom-PSTermRolloutTable -Text "Host,a`nsw-a,1") -Profile $devices
        Assert-Throws { [void](Start-PSTermRollout -Plan $plan -Mode DryRun -Store $store -Root $sandbox -SessionFactory (New-Factory)) } '*problems*'
    }

    Write-Host "`nThe dry run" -ForegroundColor Yellow

    $plan = New-PSTermRolloutPlan -Template $template -Row @(ConvertFrom-PSTermRolloutTable -Text $csv) -Profile $devices
    Reset-Fakes
    Test-Case 'a dry run reads every device, sends nothing that changes it, and stamps the plan' {
        $r = Invoke-PSTermRollout -Plan $plan -Mode DryRun -Store $store -Root $sandbox -SessionFactory (New-Factory)
        Assert-Equal 3 @($r.Hosts | Where-Object { $_.Status -eq 'OK' }).Count "hosts: $(($r.Hosts | ForEach-Object { "$($_.Target)=$($_.Status) $($_.Error)" }) -join '; ')"
        Assert-Equal 9 @($r.Rows).Count
        Assert-True (@($r.Rows | Where-Object { $_.State -eq 'new' }).Count -ge 3) 'everything should be new on a fresh switch'
        foreach ($n in 'sw-a', 'sw-b', 'sw-c') {
            Assert-True (@(Sent $n | Where-Object { $_ -match '^(configure|interface|description|ip address|hostname|reload|write)' }).Count -eq 0) "$n was sent something that changes it: $((Sent $n) -join ' | ')"
        }
        Assert-Equal $plan.Hash $plan.DryRunHash 'the plan was not stamped'
        Assert-True ((@(Read-Audit) -join "`n") -match 'dry-run-end\t3 of 3 devices OK') 'no audit line for the dry run'
    }
    Test-Case 'a dry run in which a device did not answer does not unlock the apply' {
        $p2 = New-PSTermRolloutPlan -Template $template -Row @(ConvertFrom-PSTermRolloutTable -Text $csv) -Profile $devices
        $r = Invoke-PSTermRollout -Plan $p2 -Mode DryRun -Store $store -Root $sandbox -SessionFactory (New-Factory -FailFor 'sw-b')
        Assert-Equal 'Failed' (@($r.Hosts | Where-Object { $_.Target -eq 'sw-b' })[0].Status)
        Assert-True (-not $p2.DryRunHash) 'stamped although a device failed'
    }

    Write-Host "`nApply" -ForegroundColor Yellow

    Reset-Fakes
    Test-Case 'apply: the canary goes first, then the rest; each device is changed, checked and recorded' {
        $r = Invoke-PSTermRollout -Plan $plan -Mode Apply -Store $store -Root $sandbox -Confirmed -CanaryCount 1 -SessionFactory (New-Factory)
        Assert-Equal 3 @($r.Hosts | Where-Object { $_.Status -eq 'OK' }).Count "hosts: $(($r.Hosts | ForEach-Object { "$($_.Target)=$($_.Status) $($_.Error)" }) -join '; ')"
        Assert-Equal 'Canary' $r.Hosts[0].Stage; Assert-Equal 'Rest' $r.Hosts[1].Stage
        Assert-True ($r.Runs[0].Finished -le $r.Runs[1].Started) 'the rest started before the canary finished'
        foreach ($n in 'sw-a', 'sw-b', 'sw-c') {
            $sent = @(Sent $n)
            Assert-True ($sent -contains 'description uplink-' + $n.Substring(3) -or ($sent -join '|') -match "description uplink-$($n.Substring(3))") "$n did not get its own description: $($sent -join ' | ')"
            Assert-True ($sent -contains 'reload cancel') "${n}: the rollback timer was not cancelled"
            Assert-True (-not (Get-Fake $n).ReloadArmed) "${n}: the timer is still running"
        }
        Assert-True ((@($r.Hosts)[0].Result) -match '3 of 3 lines applied') "summary: $($r.Hosts[0].Result)"
        Assert-True ((@($r.Hosts)[0].Result) -match 'configuration \+2 / -0') "the diff of the two copies: $($r.Hosts[0].Result)"
        $audit = @(Read-Audit) -join "`n"
        Assert-True ($audit -match 'apply-start') 'no start line'
        Assert-True ($audit -match 'device sw-a \[Canary\]') 'no canary line'
        Assert-True ($audit -match 'description uplink-b') 'the lines sent are not in the audit log'
        Assert-True ($audit -match 'apply-end\t3 of 3 devices OK') 'no end line'
        Assert-Equal 2 @(Get-ChildItem -LiteralPath (Join-Path $r.BackupFolder 'sw-a') -Filter '*.cfg').Count 'before and after copies'
    }
    Test-Case 'apply: a canary that fails stops the rollout and the other devices are never touched' {
        $p3 = New-PSTermRolloutPlan -Template $template -Row @(ConvertFrom-PSTermRolloutTable -Text $csv) -Profile $devices
        $p3.DryRunHash = $p3.Hash
        foreach ($n in 'sw-a', 'sw-b', 'sw-c') { [AppDomain]::CurrentDomain.SetData('psterm-test-device-' + $n, $null) }
        $r = Invoke-PSTermRollout -Plan $p3 -Mode Apply -Store $store -Root $sandbox -Confirmed -CanaryCount 1 -SessionFactory (New-Factory -FailFor 'sw-a')
        Assert-Equal 'Failed' $r.Hosts[0].Status
        Assert-Equal 'Skipped' $r.Hosts[1].Status; Assert-Equal 'Skipped' $r.Hosts[2].Status
        Assert-True ($r.Halted -like '*canary*') 'halt not explained'
        Assert-Equal 0 @(Sent 'sw-b').Count 'sw-b was touched'
        Assert-Equal 0 @(Sent 'sw-c').Count 'sw-c was touched'
        Assert-True ((@(Read-Audit) -join "`n") -match 'HALTED') 'the halt is not in the audit log'
    }
    Test-Case 'apply: a plan edited while the canary runs is not sent to the rest' {
        $p8 = New-PSTermRolloutPlan -Template $template -Row @(ConvertFrom-PSTermRolloutTable -Text $csv) -Profile $devices
        $p8.DryRunHash = $p8.Hash
        Reset-Fakes
        $ro = Start-PSTermRollout -Plan $p8 -Mode Apply -Store $store -Root $sandbox -Confirmed -CanaryCount 1 -SessionFactory (New-Factory)
        $p8.Items[1].Lines = @('hostname sneaky')     # after the approval, before the second stage starts
        $r = Wait-PSTermRollout -Rollout $ro
        Assert-Equal 'OK' $r.Hosts[0].Status "canary: $($r.Hosts[0].Error)"
        Assert-Equal 'Skipped' $r.Hosts[1].Status
        Assert-True ($r.Halted -like '*plan changed*') "halt: $($r.Halted)"
        Assert-Equal 0 @(Sent 'sw-b').Count 'the edited line reached a device'
    }
    Test-Case 'apply: a line the device refuses is reported, later lines are not sent, the timer is cancelled' {
        $p4 = New-PSTermRolloutPlan -Template "interface GigabitEthernet0/1`n bogus thing`n description never" -Row @([pscustomobject]@{ Host = 'sw-a' }) -Profile $devices
        $p4.DryRunHash = $p4.Hash
        [AppDomain]::CurrentDomain.SetData('psterm-test-device-sw-a', $null)
        $r = Invoke-PSTermRollout -Plan $p4 -Mode Apply -Store $store -Root $sandbox -Confirmed -CanaryCount 0 -SessionFactory (New-Factory)
        Assert-Equal 'Failed' $r.Hosts[0].Status
        Assert-True ($r.Hosts[0].Error -like "*bogus thing*") "error: $($r.Hosts[0].Error)"
        Assert-True ((@(Sent 'sw-a') -join '|') -notmatch 'description never') 'a line after the refused one was sent'
        Assert-True (-not (Get-Fake 'sw-a').ReloadArmed) 'the timer was left running'
    }
    Test-Case 'apply: when the device cannot be logged in to again, the timer is left to bring it back and the failure is loud' {
        $p5 = New-PSTermRolloutPlan -Template 'description changed' -Row @([pscustomobject]@{ Host = 'sw-a' }) -Profile $devices
        $p5.DryRunHash = $p5.Hash
        [AppDomain]::CurrentDomain.SetData('psterm-test-device-sw-a', $null)
        [AppDomain]::CurrentDomain.SetData('psterm-open-sw-a', $null)
        $r = Invoke-PSTermRollout -Plan $p5 -Mode Apply -Store $store -Root $sandbox -Confirmed -CanaryCount 0 -SessionFactory (New-Factory -OneLoginOnly)
        Assert-Equal 'Failed' $r.Hosts[0].Status
        Assert-True ($r.Hosts[0].Error -like '*rollback timer*') "error: $($r.Hosts[0].Error)"
        Assert-True (Get-Fake 'sw-a').ReloadArmed 'the timer was cancelled although the way in was gone'
    }
    Test-Case 'apply is not started when the audit log cannot be written' {
        $p6 = New-PSTermRolloutPlan -Template 'description x' -Row @([pscustomobject]@{ Host = 'sw-c' }) -Profile $devices
        $p6.DryRunHash = $p6.Hash
        $blocked = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-roll-ro-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $blocked -Force | Out-Null
        # A directory where the log file should be makes every write fail.
        New-Item -ItemType Directory -Path (Join-Path $blocked 'Logs\audit.log') -Force | Out-Null
        [AppDomain]::CurrentDomain.SetData('psterm-test-device-sw-c', $null)
        try {
            Assert-Throws { [void](Start-PSTermRollout -Plan $p6 -Mode Apply -Store $store -Root $blocked -Confirmed -SessionFactory (New-Factory)) } '*audit log*'
            Assert-Equal 0 @(Sent 'sw-c').Count 'a device was touched although the audit log was not writable'
        }
        finally { Remove-Item -LiteralPath $blocked -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Test-Case 'secrets in the lines are masked in the audit log' {
        $p7 = New-PSTermRolloutPlan -Template 'username bob secret 9 TopSecretValue' -Row @([pscustomobject]@{ Host = 'sw-b' }) -Profile $devices
        $p7.DryRunHash = $p7.Hash
        [AppDomain]::CurrentDomain.SetData('psterm-test-device-sw-b', $null)
        $r7 = Invoke-PSTermRollout -Plan $p7 -Mode Apply -Store $store -Root $sandbox -Confirmed -CanaryCount 0 -SessionFactory (New-Factory)
        $audit = @(Read-Audit) -join "`n"
        Assert-True ($audit -notmatch 'TopSecretValue') 'a secret reached the audit log'
        $logs = @(Get-ChildItem -LiteralPath (Join-Path (Join-Path $sandbox 'Logs') 'rollouts') -Filter '*.log' -File -ErrorAction SilentlyContinue | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName })
        Assert-True ($logs.Count -gt 0) 'no run log was written'
        Assert-True (($logs -join "`n") -notmatch 'TopSecretValue') 'a secret reached the run log'
        Assert-True ((@($r7.Rows | ForEach-Object { $_.Line }) -join "`n") -notmatch 'TopSecretValue') 'a secret is in the result rows'
        Assert-True ((@($r7.Hosts | ForEach-Object { $_.Error }) -join "`n") -notmatch 'TopSecretValue') 'a secret is in the error of a device'
    }
}
finally {
    Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ("-" * 60)
Write-Host ("{0} passed, {1} failed" -f $script:Passed, $script:Failed) -ForegroundColor $(if ($script:Failed) { 'Red' } else { 'Green' })
if ($script:Failed -gt 0) { exit 1 }
exit 0
