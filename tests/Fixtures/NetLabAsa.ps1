# Dot-sourced by Run-NetLabTests.ps1 inside its main try block when -AsaAddress is given: a Cisco ASAv in
# Cisco Modeling Labs (user labadmin / password psterm-lab-1, enable psterm-lab-1, Telnet on its management interface).
Write-Host "`nReal Cisco ASA: the cisco-asa driver" -ForegroundColor Yellow

foreach ($f in 'DeviceParsers', 'DeviceParsersNet', 'TextFsm', 'Compliance', 'PasteGuard', 'Snippets', 'Plugins', 'Rollout', 'RolloutRun') { . (Join-Path (Join-Path $root 'src') "$f.ps1") }
[void](Set-PSTermCredential -Store $store -Root $sandbox -Name 'asa login' -Username 'labadmin' -Secret 'psterm-lab-1')
[void](Set-PSTermCredential -Store $store -Root $sandbox -Name 'asa enable' -Secret 'psterm-lab-1')
function Open-AsaDevice {
    $p = New-PSTermProfile -Name 'asa' -Type 'Telnet'; $p.telnet.host = $AsaAddress; $p.devicePreset = 'cisco-asa'
    # No -DriverName: the connection says what it is.
    Connect-PSTermDevice -Profile $p -Store $store -Root $sandbox -Credential 'asa login' -EnableCredential 'asa enable' -Enter
}

Test-Case 'asa: login (Username and Password), enable, pager off, and a command that fails is reported as such' {
    $s = Open-AsaDevice
    try {
        Assert-True ($s.Driver.Name -eq 'cisco-asa') "driver: $($s.Driver.Name)"
        Assert-True ($s.Mode -eq 'Privileged') "mode: $($s.Mode)"
        $r = Invoke-PSTermCommand $s 'show running-config'
        Assert-True ($r.Succeeded -and @($r.Lines).Count -gt 50) "lines: $(@($r.Lines).Count)"
        Assert-True (-not (@($r.Lines) -match 'More')) 'the pager showed'
        $bad = Invoke-PSTermCommand $s 'bogus command'
        Assert-True (-not $bad.Succeeded -and $bad.Error -match 'Invalid input') "error: $($bad.Error)"
    }
    finally { Disconnect-PSTermDevice $s }
}
Test-Case 'asa: safe apply arms and cancels the reload timer, a refused line stops the run, a backup leaves out the volatile lines' {
    $s = Open-AsaDevice
    try {
        $r = Send-PSTermConfig -Session $s -Line @('object network psterm-test', ' host 10.99.99.1') -Safe -RollbackMinutes 3 -Verify { $true }
        Assert-True ($r.Applied -eq 2 -and -not $r.Failed -and -not $r.RolledBack -and -not $r.TimerStillArmed) "applied=$($r.Applied) failed=$($r.Failed) $($r.Error)"
        Assert-True ((Invoke-PSTermCommand $s 'show reload').Text -match 'No reload is scheduled') 'the reload timer was left running'
        $bad = Send-PSTermConfig -Session $s -Line @('object network psterm-test', ' bogus thing', ' description never')
        Assert-True ($bad.Failed -match 'bogus thing' -and $bad.Applied -eq 1) "failed='$($bad.Failed)' applied=$($bad.Applied)"
        $cfg = @(Get-PSTermRunningConfig -Session $s)
        Assert-True (-not ($cfg -match '^Cryptochecksum') -and -not ($cfg -match '^: Saved')) 'volatile lines were kept'
        Assert-True (($cfg -join "`n") -match 'object network psterm-test') 'the change is not in the configuration'
        $null = Send-PSTermConfig -Session $s -Line @('no object network psterm-test')
    }
    finally { Disconnect-PSTermDevice $s }
}
Test-Case 'asa: a rollout runs on it with its own driver (dry run, then apply with the check by a second login)' {
    $p = New-PSTermProfile -Name 'asa-roll' -Type 'Telnet'; $p.telnet.host = $AsaAddress; $p.devicePreset = 'cisco-asa'
    $plan = New-PSTermRolloutPlan -Template "object network {{obj}}`n host {{ip}}" -Row @(ConvertFrom-PSTermRolloutTable -Text "Host,obj,ip`nasa-roll,psterm-roll,10.99.99.2") -Profile @($p)
    Assert-True $plan.CanBeApplied "plan: $(@($plan.Items[0].Problems) -join '; ')"
    $common = @{ Store = $store; Root = $sandbox; Credential = 'asa login'; EnableCredential = 'asa enable'; TimeoutSec = 300 }
    $dry = Invoke-PSTermRollout -Plan $plan -Mode DryRun @common
    Assert-True ($dry.Hosts[0].Status -eq 'OK') "dry run: $($dry.Hosts[0].Error)"
    $r = Invoke-PSTermRollout -Plan $plan -Mode Apply -Confirmed -CanaryCount 0 -RollbackMinutes 3 @common
    Assert-True ($r.Hosts[0].Status -eq 'OK') "apply: $($r.Hosts[0].Error) $($r.Hosts[0].Result)"
    $s = Open-AsaDevice
    try {
        Assert-True ((Invoke-PSTermCommand $s 'show running-config object network').Text -match '(?s)psterm-roll\s+host 10.99.99.2') 'the object is not on the ASA'
        Assert-True ((Invoke-PSTermCommand $s 'show reload').Text -match 'No reload is scheduled') 'a reload timer is left'
        $null = Send-PSTermConfig -Session $s -Line @('no object network psterm-roll')
    }
    finally { Disconnect-PSTermDevice $s }
}
