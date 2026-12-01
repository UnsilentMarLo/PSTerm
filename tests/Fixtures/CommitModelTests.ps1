# Dot-sourced by Run-DeviceTests.ps1 (it uses that script's Test-Case and asserts): devices with a candidate configuration
# and a commit that has a timer (the vyos driver, against a simulated device; the real one is in NetLabVyos.ps1).
Write-Host "`nCandidate configuration with commit-confirm (vyos, juniper-junos, arista-eos, cisco-nxos)" -ForegroundColor Yellow

Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $root 'tests\Fixtures\FakeCommitDevice.cs')
foreach ($f in 'DeviceParsers', 'PasteGuard', 'Snippets', 'Rollout') { . (Join-Path $root "src\$f.ps1") }

function New-CommitDevice {
    $device = New-Object FakeCommitDevice
    $session = New-Object PSTerm.Automation.DeviceSession($device, (Get-PSTermDriver -Name 'vyos'), [PSTerm.Vt.TerminalEncoding]::Utf8)
    $session.Connect()
    $problem = $session.Open($null, $null, $null, $true, 10000)
    if ($problem) { throw "setup: $problem" }
    [pscustomobject]@{ Device = $device; Session = $session }
}

Test-Case 'every driver file loads, every key is a known setting and every pattern is a valid expression' {
    $names = @(Get-PSTermDriverList | ForEach-Object { $_.Name })
    foreach ($n in 'cisco-ios', 'cisco-asa', 'vyos', 'juniper-junos', 'arista-eos', 'cisco-nxos') { Assert-True ($names -contains $n) "driver $n is missing" }
    foreach ($n in $names) {
        $path = Join-Path (Join-Path $root 'src\Drivers') "$n.json"
        $data = Get-Content -Raw -LiteralPath $path -Encoding UTF8 | ConvertFrom-Json
        $driver = Get-PSTermDriver -Name $n
        foreach ($prop in ($data.PSObject.Properties | Where-Object { $_.Name -ne 'description' })) {
            $field = $driver.GetType().GetField(($prop.Name.Substring(0, 1).ToUpperInvariant() + $prop.Name.Substring(1)))
            Assert-True ($null -ne $field) "$n.json has the unknown key '$($prop.Name)'"
            if ($prop.Name -like '*Pattern') { try { [void][regex]::new([string]$prop.Value) } catch { throw "$n.json: $($prop.Name) is not a valid expression: $($_.Exception.Message)" } }
        }
        Assert-True ($driver.RollbackModel -in 'reload', 'commit', 'none') "$n has the rollback model '$($driver.RollbackModel)'"
        if ($driver.RollbackModel -eq 'commit') { Assert-True ($driver.CommitConfirmedCommand -and $driver.ConfirmCommitCommand -and $driver.DiscardCommand) "$n lacks a commit setting" }
        if ($driver.RollbackModel -eq 'reload') { Assert-True ($driver.ReloadInCommand -match '\{minutes\}' -and $driver.ReloadCancelCommand) "$n lacks the reload timer commands" }
    }
}

Test-Case 'commit model: safe apply commits with the timer, answers its question yes, confirms and leaves configuration mode' {
    $t = New-CommitDevice
    $r = Send-PSTermConfig -Session $t.Session -Line @('set system host-name lab1', 'set interfaces dummy dum1 address 10.1.1.1/32') -Safe -RollbackMinutes 3 -Verify { $true }
    Assert-Equal 2 $r.Applied
    Assert-True ($r.Committed -and -not $r.RolledBack -and -not $r.TimerStillArmed -and -not $r.Discarded) "result: committed=$($r.Committed) rolledback=$($r.RolledBack) $($r.Error)"
    Assert-True ($t.Device.Received -contains 'commit-confirm 3') "the timer was not armed: $($t.Device.Received -join ' | ')"
    Assert-True (-not $t.Device.ConfirmPending) 'the commit was left unconfirmed'
    Assert-Equal 2 $t.Device.Committed.Count
    Assert-Equal 'Privileged' $t.Session.Mode
    $t.Session.Dispose()
}

Test-Case 'commit model: a refused line leaves the device as it was - nothing is committed, the candidate is dropped' {
    $t = New-CommitDevice
    $r = Send-PSTermConfig -Session $t.Session -Line @('set system host-name lab1', 'set bogus thing', 'set interfaces dummy dum1 address 10.1.1.1/32') -Safe -RollbackMinutes 3 -Verify { $true }
    Assert-Equal 'set bogus thing' $r.Failed
    Assert-True ($r.Discarded -and -not $r.Committed) 'it committed or did not say that it dropped the lines'
    Assert-Equal 0 $t.Device.Committed.Count
    Assert-True ($t.Device.Received -notcontains 'commit-confirm 3' -and $t.Device.Received -notcontains 'commit') 'a commit was sent'
    Assert-Equal 'Privileged' $t.Session.Mode
    Assert-True (-not $r.StillInConfigMode) 'still in configuration mode'
    $t.Session.Dispose()
}

Test-Case 'commit model: when the way in is gone the change is committed but never confirmed, so the device takes it back' {
    $t = New-CommitDevice
    $r = Send-PSTermConfig -Session $t.Session -Line @('set system host-name lab1') -Safe -RollbackMinutes 2 -Verify { $false }
    Assert-True $r.RolledBack 'not reported'
    Assert-True $t.Device.ConfirmPending 'the confirmation was sent although the check failed'
    Assert-True ($t.Device.Received -notcontains 'confirm') 'confirm was sent'
    $t.Session.Dispose()
}

Test-Case 'commit model: without -Safe it is a plain commit, and -Save saves from configuration mode before leaving it' {
    $t = New-CommitDevice
    $r = Send-PSTermConfig -Session $t.Session -Line @('set system host-name lab1') -Save
    Assert-True ($r.Committed -and $r.Saved) "committed=$($r.Committed) saved=$($r.Saved) $($r.Error)"
    Assert-True ($t.Device.Received -contains 'commit' -and $t.Device.Received -notmatch 'commit-confirm') 'wrong commit command'
    Assert-Equal 1 $t.Device.SavedLines.Count
    Assert-Equal 'Privileged' $t.Session.Mode
    $t.Session.Dispose()
}

Test-Case 'commit model: a dry run sends nothing, and the timer is lengthened for a long change like on IOS' {
    $t = New-CommitDevice
    $r = Send-PSTermConfig -Session $t.Session -Line @('set system host-name lab1') -DryRun
    Assert-Equal 0 $t.Device.Received.Count
    $lines = @(1..60 | ForEach-Object { "set interfaces dummy dum$_ address 10.1.$_.1/32" })
    $r = Send-PSTermConfig -Session $t.Session -Line $lines -Safe -RollbackMinutes 3 -Verify { $true }
    Assert-Equal 6 $r.RollbackMinutes
    Assert-True ($t.Device.Received -contains 'commit-confirm 6') 'the timer was not lengthened'
    $t.Session.Dispose()
}

Test-Case 'a device with no rollback timer refuses -Safe, with the reason, before touching it' {
    $t = New-CommitDevice
    $nx = Get-PSTermDriver -Name 'cisco-nxos'
    $fake = [pscustomobject]@{ Driver = $nx; Mode = 'Privileged' }
    $failed = ''
    try { [void](Send-PSTermConfig -Session $fake -Line @('hostname x') -Safe) } catch { $failed = $_.Exception.Message }
    Assert-True ($failed -match 'no rollback timer') "message: $failed"
    $t.Session.Dispose()
}

Test-Case 'the lines a rollout refuses depend on the device: delete is a normal line on VyOS, commit is not' {
    $mk = { param($preset) $p = New-PSTermProfile -Name "n-$preset" -Type 'Telnet'; $p.telnet.host = '10.0.0.1'; $p.devicePreset = $preset; $p }
    $row = @(ConvertFrom-PSTermRolloutTable -Text "Host,x`nn-vyos,1")
    $vy = New-PSTermRolloutPlan -Template "delete interfaces dummy dum{{x}}`nset system host-name a" -Row $row -Profile @(& $mk 'vyos')
    Assert-True $vy.CanBeApplied "vyos plan: $(@($vy.Items[0].Problems) -join '; ')"
    $vy2 = New-PSTermRolloutPlan -Template "set system host-name a`ncommit" -Row $row -Profile @(& $mk 'vyos')
    Assert-True (-not $vy2.CanBeApplied -and (@($vy2.Items[0].Problems) -join ' ') -match 'commit') 'commit was accepted on vyos'
    $vy3 = New-PSTermRolloutPlan -Template "run reboot" -Row $row -Profile @(& $mk 'vyos')
    Assert-True (-not $vy3.CanBeApplied) 'run reboot was accepted on vyos'
    $row2 = @(ConvertFrom-PSTermRolloutTable -Text "Host,x`nn-cisco-ios,1")
    $ios = New-PSTermRolloutPlan -Template "delete flash:x{{x}}" -Row $row2 -Profile @(& $mk 'cisco-ios')
    Assert-True (-not $ios.CanBeApplied) 'delete was accepted on IOS'
}
