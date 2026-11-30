# Dot-sourced by Run-NetLabTests.ps1 inside its main try block when -VyosAddress is given: a VyOS rolling release (the
# live ISO is enough) with SSH on, user vyos / password vyos. It has a candidate configuration and a commit with a
# timer (commit-confirm), which is the model of Junos and of EOS sessions too.
Write-Host "`nReal VyOS: the vyos driver (candidate configuration, commit-confirm)" -ForegroundColor Yellow

foreach ($f in 'DeviceParsers', 'DeviceParsersNet', 'TextFsm', 'Compliance', 'PasteGuard', 'Snippets', 'Plugins', 'Rollout', 'RolloutRun') { . (Join-Path (Join-Path $root 'src') "$f.ps1") }
[void](Set-PSTermCredential -Store $store -Root $sandbox -Name 'vyos login' -Username 'vyos' -Secret 'vyos')
function Open-VyosDevice {
    $p = New-PSTermProfile -Name 'vyos' -Type 'SSH'; $p.ssh.host = $VyosAddress; $p.devicePreset = 'vyos'
    $p.ssh.extraOptions = @("UserKnownHostsFile=$(Join-Path $sandbox 'known_hosts_vyos')")
    Connect-PSTermDevice -Profile $p -Store $store -Root $sandbox -Credential 'vyos login' -Enter -AcceptHostKey
}
function Clear-VyosLab {
    $s = Open-VyosDevice
    try { $null = Send-PSTermConfig -Session $s -Line @('delete interfaces dummy dum77', 'delete interfaces dummy dum78', 'delete interfaces dummy dum79') } finally { Disconnect-PSTermDevice $s }
}
Clear-VyosLab

Test-Case 'vyos: login without an enable step, the pager is off, and a command that fails is reported as such' {
    $s = Open-VyosDevice
    try {
        Assert-True ($s.Driver.Name -eq 'vyos') "driver: $($s.Driver.Name)"
        Assert-True ($s.Mode -eq 'Privileged') "mode: $($s.Mode)"
        $r = Invoke-PSTermCommand $s 'show version'
        Assert-True ($r.Succeeded -and $r.Text -match 'VyOS') "version: $($r.Text)"
        $bad = Invoke-PSTermCommand $s 'bogus command'
        Assert-True (-not $bad.Succeeded -and $bad.Error -match 'Invalid command') "error: $($bad.Error)"
    }
    finally { Disconnect-PSTermDevice $s }
}
Test-Case 'vyos: safe apply commits with commit-confirm, confirms after the check, and leaves the device out of configuration mode' {
    $s = Open-VyosDevice
    try {
        $r = Send-PSTermConfig -Session $s -Line @('set interfaces dummy dum77 address 10.77.77.1/32', 'set interfaces dummy dum77 description psterm-test') -Safe -RollbackMinutes 3 -Verify { $true }
        Assert-True ($r.Applied -eq 2 -and $r.Committed -and -not $r.RolledBack -and -not $r.TimerStillArmed -and -not $r.StillInConfigMode) "applied=$($r.Applied) committed=$($r.Committed) $($r.Error)"
        Assert-True ($s.Mode -eq 'Privileged') "mode: $($s.Mode)"
        Assert-True ((Invoke-PSTermCommand $s 'show configuration commands').Text -match 'dum77 address') 'the change is not in the configuration'
        # nothing is waiting for a confirmation any more
        $null = $s.Invoke('configure', 10000)
        Assert-True (($s.Invoke('confirm', 10000).Text) -match 'No confirm pending') 'a commit is still waiting for its confirmation'
        $null = $s.Invoke('exit', 10000)
    }
    finally { Disconnect-PSTermDevice $s }
}
Test-Case 'vyos: a refused line leaves the device as it was, and the session is back outside configuration mode' {
    $s = Open-VyosDevice
    try {
        $r = Send-PSTermConfig -Session $s -Line @('set interfaces dummy dum78 address 10.78.78.1/32', 'set bogus thing', 'set system host-name never') -Safe -RollbackMinutes 3 -Verify { $true }
        Assert-True ($r.Failed -eq 'set bogus thing' -and $r.Discarded -and -not $r.Committed -and -not $r.StillInConfigMode) "failed='$($r.Failed)' discarded=$($r.Discarded) committed=$($r.Committed) still=$($r.StillInConfigMode) $($r.Error)"
        Assert-True ($s.Mode -eq 'Privileged') "mode: $($s.Mode)"
        Assert-True ((Invoke-PSTermCommand $s 'show configuration commands').Text -notmatch 'dum78|never') 'a line of the refused block is in the configuration'
    }
    finally { Disconnect-PSTermDevice $s }
}
Test-Case 'vyos: when the check fails the commit is left unconfirmed (the device reboots to its saved configuration by itself)' {
    $s = Open-VyosDevice
    try {
        $r = Send-PSTermConfig -Session $s -Line @('set interfaces dummy dum79 address 10.79.79.1/32') -Safe -RollbackMinutes 3 -Verify { $false }
        Assert-True ($r.RolledBack -and $r.Committed) "rolledback=$($r.RolledBack) committed=$($r.Committed)"
        # the timer really is running: a confirmation now says so, and stops it, so that this test does not reboot the lab
        Assert-True (($s.Invoke('confirm', 10000).Text) -match 'Reboot timer stopped') 'no commit was waiting for its confirmation'
        $null = Send-PSTermConfig -Session $s -Line @('delete interfaces dummy dum79') -DryRun
        $null = $s.Invoke('exit', 10000)
        $null = Send-PSTermConfig -Session $s -Line @('delete interfaces dummy dum79')
    }
    finally { Disconnect-PSTermDevice $s }
}
Test-Case 'vyos: -Save saves from configuration mode, and a backup copy is the list of set commands' {
    $s = Open-VyosDevice
    try {
        $r = Send-PSTermConfig -Session $s -Line @('set interfaces dummy dum77 description psterm-test2') -Save
        Assert-True ($r.Committed -and $r.Saved) "committed=$($r.Committed) saved=$($r.Saved) $($r.Error)"
        $cfg = @(Get-PSTermRunningConfig -Session $s)
        Assert-True ($cfg.Count -gt 5 -and ($cfg -join "`n") -match "dum77 description 'psterm-test2'") 'the copy lacks the change'
    }
    finally { Disconnect-PSTermDevice $s }
}
Test-Case 'vyos: a rollout runs on it with its own driver (dry run, then apply with the check by a second login), and delete is an ordinary line there' {
    $p = New-PSTermProfile -Name 'vyos-roll' -Type 'SSH'; $p.ssh.host = $VyosAddress; $p.devicePreset = 'vyos'
    $p.ssh.extraOptions = @("UserKnownHostsFile=$(Join-Path $sandbox 'known_hosts_vyos')")
    $plan = New-PSTermRolloutPlan -Template "delete interfaces dummy dum77`nset interfaces dummy dum78 address {{ip}}" -Row @(ConvertFrom-PSTermRolloutTable -Text "Host,ip`nvyos-roll,10.78.78.2/32") -Profile @($p) -Root $sandbox
    Assert-True $plan.CanBeApplied "plan: $(@($plan.Items[0].Problems) -join '; ')"
    $common = @{ Store = $store; Root = $sandbox; Credential = 'vyos login'; TimeoutSec = 300; AcceptHostKey = $true }
    $dry = Invoke-PSTermRollout -Plan $plan -Mode DryRun @common
    Assert-True ($dry.Hosts[0].Status -eq 'OK') "dry run: $($dry.Hosts[0].Error)"
    $r = Invoke-PSTermRollout -Plan $plan -Mode Apply -Confirmed -CanaryCount 0 -RollbackMinutes 3 @common
    Assert-True ($r.Hosts[0].Status -eq 'OK') "apply: $($r.Hosts[0].Error) $($r.Hosts[0].Result)"
    $s = Open-VyosDevice
    try {
        $text = (Invoke-PSTermCommand $s 'show configuration commands').Text
        Assert-True ($text -match "dum78 address '10.78.78.2/32'" -and $text -notmatch 'dum77 address') "the change is not as planned: $text"
    }
    finally { Disconnect-PSTermDevice $s }
    Clear-VyosLab
}
