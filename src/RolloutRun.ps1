<#
.SYNOPSIS
    Rollouts, the running half: the dry run and the apply, with canary hosts, a rollback timer on
    every device, a check by logging in again, and an audit log.

.DESCRIPTION
    Both modes run on the plugin host's machinery (a runspace pool, one worker per device, a
    per-device time limit, abandoning a stuck session), so a rollout window behaves like a plugin
    window. What differs:

      dry run   a read-only session; reads the running configuration; says for each line whether it
                is already there. When every device answered, the plan is stamped as dry-run.
      apply     only for a plan whose dry run is current (Assert-PSTermRolloutMayApply) and only with
                -Confirmed, which the window passes after asking. Before anything is written the audit
                log must be writable. Each device: copy of the configuration, Send-PSTermConfig -Safe
                (reload timer armed first), check by opening a SECOND session, save, copy again - the
                difference between the two copies is the change. The canary hosts go first; the rest
                only start when every canary is clean, otherwise the rollout halts and says so.

    The audit log (Logs\audit.log) is append-only text: when, who, which rollout, what happened, and
    every line sent to every device (secrets masked). It is not switched off by any setting.
#>

Set-StrictMode -Version Latest

# =============================================================================
# The audit log
# =============================================================================

function Get-PSTermRolloutAuditPath {
    param([Parameter(Mandatory)][string]$Root)
    Join-Path (Join-Path $Root 'Logs') 'audit.log'
}

function Write-PSTermRolloutAudit {
    <#
    .SYNOPSIS
        Add one line to the audit log. Throws when it cannot, because a change that cannot be recorded
        must not be made.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Event,
        [string]$Detail = ''
    )

    $path = Get-PSTermRolloutAuditPath -Root $Root
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    # A connection name can come from an imported file: no tab or line break of it may start a field or a line of its own.
    $clean = (($Detail -replace "[\x00-\x1f\x7f]+", ' | ')).Trim()
    $Id = ($Id -replace "[\x00-\x1f\x7f]+", ' ')
    $Event = ($Event -replace "[\x00-\x1f\x7f]+", ' ')
    $line = ("{0}`t{1}@{2}`t{3}`t{4}`t{5}" -f (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture), [Environment]::UserName, [Environment]::MachineName, $Id, $Event, $clean) + "`r`n"

    $last = $null
    for ($try = 1; $try -le 4; $try++) {
        try { [System.IO.File]::AppendAllText($path, $line, (New-Object System.Text.UTF8Encoding($false))); return }
        catch { $last = $_.Exception.Message; Start-Sleep -Milliseconds (100 * $try) }
    }
    throw "The audit log '$path' could not be written ($last)."
}

# =============================================================================
# What runs in each worker thread
# =============================================================================

$script:PSTermRolloutWorker = @'
param($Ctx)
$ErrorActionPreference = 'Stop'
$session = $null
$rows = $null
try {
    if ($Ctx.Cancelled) { $Ctx.Status = 'Canceled'; return }
    $Ctx.StartTick = [long]([System.Diagnostics.Stopwatch]::GetTimestamp() / ([System.Diagnostics.Stopwatch]::Frequency / 1000.0))
    $Ctx.Status = 'Running'

    $open = {
        param($login, $publish)
        if ($Ctx.Factory) { & ([scriptblock]::Create($Ctx.Factory)) $Ctx.Profile $login $Ctx.Driver }
        elseif ($publish) {
            Open-PSTermDeviceSession -Profile $Ctx.Profile -Login $login -Driver $Ctx.Driver -Enter -AcceptHostKey:$Ctx.AcceptHostKey -TimeoutSec $Ctx.ConnectTimeoutSec -Publish $Ctx
        }
        else {
            Open-PSTermDeviceSession -Profile $Ctx.Profile -Login $login -Driver $Ctx.Driver -Enter -AcceptHostKey:$Ctx.AcceptHostKey -TimeoutSec $Ctx.ConnectTimeoutSec
        }
    }

    $session = & $open $Ctx.Login $true
    # A dry run only looks: the engine refuses anything else, whatever the code below does.
    if ($Ctx.DryRun) { $session.MakeReadOnly() }
    $Ctx.Session = $session
    if ($session.Mode -eq 'User') { throw 'The session is not in privileged mode (enable).' }

    $name = [string]$Ctx.TargetInfo.Name
    $rows = New-Object System.Collections.Generic.List[object]

    if ($Ctx.DryRun) {
        $config = @(Get-PSTermRunningConfig -Session $session)
        $states = @(Get-PSTermRolloutLineState -Running $config -Line $Ctx.Lines)
        foreach ($s in $states) { $rows.Add([pscustomobject][ordered]@{ Target = $name; Line = $s.Line; State = $s.State; Context = $s.Context }) }
        $Ctx.Result = [pscustomobject]@{
            Lines = $states.Count
            New = @($states | Where-Object { $_.State -eq 'new' }).Count
            Present = @($states | Where-Object { $_.State -eq 'present' }).Count
            Applied = 0; Failed = ''; RolledBack = $false; Saved = $false; Added = 0; Removed = 0; Before = ''; After = ''
        }
    }
    else {
        # The configuration as it is now: the way back, and one half of the "what changed" diff.
        $before = Save-PSTermConfigBackup -Session $session -Folder $Ctx.BackupFolder -Name $name

        $verify = $null
        if ($Ctx.VerifyAgain) {
            $verify = {
                # The only real proof that the way in still works: a NEW login, as a person would make.
                $second = $null
                try {
                    $second = & $open $Ctx.VerifyLogin $false
                    $r = $second.Invoke([string]$second.Driver.VerifyCommand, 15000)
                    return [bool]$r.Succeeded
                }
                catch { return $false }
                finally { if ($second) { try { $second.Dispose() } catch { } } }
            }.GetNewClosure()
        }

        $cfg = @{ Session = $session; Line = $Ctx.Lines; Safe = [bool]$Ctx.Safe; RollbackMinutes = [int]$Ctx.RollbackMinutes; Save = [bool]$Ctx.Save }
        if ($verify) { $cfg['Verify'] = $verify }
        $res = Send-PSTermConfig @cfg

        $after = $null
        if (-not $res.RolledBack) {
            try { $after = Save-PSTermConfigBackup -Session $session -Folder $Ctx.BackupFolder -Name $name } catch { }
        }
        $sent = @($res.Sent)
        foreach ($l in $Ctx.Lines) {
            $state = $(if ($sent -contains $l) { 'sent' } elseif ($res.Failed -eq $l) { 'refused' } else { 'not sent' })
            $rows.Add([pscustomobject][ordered]@{ Target = $name; Line = (@(Protect-PSTermConfigText -Line @([string]$l)))[0]; State = $state; Context = '' })
        }
        $Ctx.Result = [pscustomobject]@{
            Lines = @($Ctx.Lines).Count; New = 0; Present = 0
            Applied = [int]$res.Applied; Failed = [string]$res.Failed; RolledBack = [bool]$res.RolledBack; Saved = [bool]$res.Saved
            Added = $(if ($after) { @($after.Added).Count } else { 0 }); Removed = $(if ($after) { @($after.Removed).Count } else { 0 })
            Before = [string]$before.Path; After = $(if ($after) { [string]$after.Path } else { '' })
        }

        if ($res.Failed) { $shown = (@(Protect-PSTermConfigText -Line @([string]$res.Failed)))[0]; throw "The device refused '$shown': $($res.Error)" }
        if ($res.StillInConfigMode) { throw 'The device was left in configuration mode.' }
        if ($res.TimerStillArmed) { throw $res.Error }
        if ($res.RolledBack) { throw 'The device could not be reached again after the change. The rollback timer was left running: it reloads to its saved configuration by itself.' }
        if ($Ctx.Save -and -not $res.Saved) { throw 'The change was applied but could not be saved (write memory failed).' }
    }
    $Ctx.Rows = $rows.ToArray()
    $Ctx.Status = 'OK'
}
catch {
    $Ctx.Error = $_.Exception.Message
    $Ctx.Status = 'Failed'
    # What was done before the failure is still reported.
    if ($rows -and @($Ctx.Rows).Count -eq 0) { $Ctx.Rows = $rows.ToArray() }
}
finally {
    if ($session) {
        try { $Ctx.Commands = $session.SentCommands } catch { }
        try { $session.Dispose() } catch { }
    }
    $Ctx.EndTick = [long]([System.Diagnostics.Stopwatch]::GetTimestamp() / ([System.Diagnostics.Stopwatch]::Frequency / 1000.0))
    $Ctx.Finished = $true
}
'@

# =============================================================================
# One stage = one run of the plugin host's machinery
# =============================================================================

function Start-PSTermRolloutStage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Rollout,
        [Parameter(Mandatory)][object[]]$Item,
        [Parameter(Mandatory)][string]$Name
    )

    $o = $Rollout.Options
    $drivers = @{}
    $dry = ($Rollout.Mode -eq 'DryRun')
    $timeout = $(if ($o.TimeoutSec -gt 0) { $o.TimeoutSec } elseif ($dry) { 180 } else { 600 })

    # What can fail for the whole stage fails before the first device is touched: a driver that is missing, and the
    # audit entry that says which lines are about to be sent to which device (an entry that cannot be written stops it).
    foreach ($it in @($Item)) {
        $presetName = Get-PSTermProfilePreset -Profile $it.Profile -Default $o.Driver
        if (-not $drivers.ContainsKey($presetName)) { $drivers[$presetName] = Get-PSTermDriver -Name $presetName -Root $Rollout.Root }
    }
    if (-not $dry) {
        foreach ($it in @($Item)) {
            $planned = @(Protect-PSTermConfigText -Line @($it.Lines | ForEach-Object { [string]$_ }))
            Write-PSTermRolloutAudit -Root $Rollout.Root -Id $Rollout.Id -Event ("device-start {0} [{1}]" -f $it.Target, $Name) -Detail (('rollback timer ' + $(if ($o.Safe) { "$(Get-PSTermRollbackMinutes -Lines @($it.Lines).Count -Requested ([int]$o.RollbackMinutes)) min" } else { 'OFF' }) + '; about to send: ') + ($planned -join ' ; '))
        }
    }

    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($fn in (Get-PSTermWorkerFunctions)) {
        $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($fn.Name, $fn.ScriptBlock.ToString())))
    }
    # The functions are made again from their text, so they cannot find the src folder (the templates are there) by themselves.
    $iss.Variables.Add((New-Object System.Management.Automation.Runspaces.SessionStateVariableEntry('PSTermSourceRoot', $(if ($PSScriptRoot) { $PSScriptRoot } else { $global:PSTermSourceRoot }), 'The src folder of PSTerm')))
    $pool = [runspacefactory]::CreateRunspacePool(1, [Math]::Min([int]$o.ThrottleLimit, [Math]::Max(1, @($Item).Count)), $iss, $Host)
    $pool.Open()

    $jobs = New-Object System.Collections.Generic.List[object]
    foreach ($it in @($Item)) {
        $job = [pscustomobject]@{
            Target = [string]$it.Target; Status = 'Queued'; Error = ''; Rows = @(); Commands = @()
            Seconds = 0.0; Done = $false; PS = $null; Handle = $null; Ctx = $null; Item = $it
        }
        $jobs.Add($job)

        # Each device is spoken to in its own family's terms (prompts, pager, save and rollback commands).
        $driver = $drivers[(Get-PSTermProfilePreset -Profile $it.Profile -Default $o.Driver)]
        $login = $null; $verifyLogin = $null
        try {
            $login = Resolve-PSTermDeviceLogin -Profile $it.Profile -Store $Rollout.Store -Root $Rollout.Root -Credential $o.Credential -EnableCredential $o.EnableCredential
            $verifyLogin = Resolve-PSTermDeviceLogin -Profile $it.Profile -Store $Rollout.Store -Root $Rollout.Root -Credential $o.Credential -EnableCredential $o.EnableCredential
        }
        catch { $job.Status = 'Failed'; $job.Error = $_.Exception.Message; $job.Done = $true; continue }

        $ctx = [hashtable]::Synchronized(@{
            Profile = $it.Profile; Login = $login; VerifyLogin = $verifyLogin; Driver = $driver
            AcceptHostKey = [bool]$o.AcceptHostKey; ConnectTimeoutSec = [Math]::Min(60, $timeout)
            Factory = [string]$o.SessionFactory; Lines = [string[]]@($it.Lines); DryRun = $dry
            Safe = [bool]$o.Safe; RollbackMinutes = [int]$o.RollbackMinutes; Save = [bool]$o.Save; VerifyAgain = [bool]$o.VerifyAgain
            BackupFolder = [string]$Rollout.BackupFolder
            TargetInfo = [pscustomobject]@{ Name = [string]$it.Target }
            Status = 'Queued'; StartTick = 0; EndTick = 0; Finished = $false; Error = ''; Cancelled = $false
            Rows = @(); Commands = @(); Session = $null; Result = $null
        })
        $ps = [powershell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript($script:PSTermRolloutWorker).AddArgument($ctx)
        $job.Ctx = $ctx; $job.PS = $ps
        $job.Handle = $ps.BeginInvoke()
    }

    $plugin = [pscustomobject]@{
        Id = $(if ($dry) { 'rollout-dry-run' } else { 'rollout' }); Title = "Rollout $($Rollout.Id) - $Name"
        Version = ''; Hash = [string]$Rollout.Plan.Hash; Access = $(if ($dry) { 'read' } else { 'write' }); Topology = $false
        MaskLog = $true
        AccessNote = $(if ($dry) { 'the session refuses anything that is not a look-only command' } else { 'WRITE: configuration lines are sent, under a rollback timer when Safe is on' })
    }
    [pscustomobject]@{
        Plugin = $plugin; Jobs = $jobs.ToArray(); Pool = $pool; Parameter = @{ Stage = $Name; Rollout = $Rollout.Id; PlanHash = [string]$Rollout.Plan.Hash }
        TimeoutSec = $timeout; Started = Get-Date; Finished = $null; Done = $false; Cancelled = $false
        Rows = @(); Hosts = @(); LogPath = ''; LogFolder = [string]$Rollout.LogFolder
    }
}

# =============================================================================
# The rollout: dry run, or apply in stages
# =============================================================================

function Start-PSTermRollout {
    <#
    .SYNOPSIS
        Start a dry run or an apply of a plan and return at once. Call Update-PSTermRollout (a timer
        does) or Wait-PSTermRollout to carry it on.
    .PARAMETER Mode
        DryRun reads and compares. Apply changes devices: it needs a plan with a current dry run and
        -Confirmed.
    .PARAMETER CanaryCount
        Apply only: how many devices go first. The rest only start when all of them came out clean.
    .PARAMETER Safe
        Arm a reload timer on each device before the first line (on by default). Turning it off is
        possible and is recorded in the audit log.
    .PARAMETER SessionFactory
        Test hook, as for plugins.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Plan,
        [Parameter(Mandatory)][ValidateSet('DryRun', 'Apply')][string]$Mode,
        [Parameter(Mandatory)]$Store,
        [Parameter(Mandatory)][string]$Root,
        [string]$Credential = '',
        [string]$EnableCredential = '',
        [ValidateRange(1, 64)][int]$ThrottleLimit = 5,
        [ValidateRange(0, 64)][int]$CanaryCount = 1,
        [ValidateRange(2, 60)][int]$RollbackMinutes = 5,
        [bool]$Safe = $true,
        [switch]$Save,
        [bool]$VerifyAgain = $true,
        [switch]$Confirmed,
        [switch]$AcceptHostKey,
        [int]$TimeoutSec = 0,
        [string]$SessionFactory = '',
        [string]$Driver = 'cisco-ios',
        [string]$LogFolder = ''
    )

    if (-not (Test-PSTermRolloutPlanValid -Plan $Plan)) { throw 'The plan has problems; fix every row first.' }
    $items = @($Plan.Items)

    if ($Mode -eq 'Apply') {
        Assert-PSTermRolloutMayApply -Plan $Plan
        if (-not $Confirmed) { throw 'An apply needs the permission of the person at the keyboard (-Confirmed).' }
    }

    $id = (Get-Date).ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
    if (-not $LogFolder) { $LogFolder = Join-Path (Join-Path $Root 'Logs') 'rollouts' }
    $backupFolder = Join-Path (Join-Path $LogFolder $id) 'configs'

    $options = [pscustomobject]@{
        Credential = $Credential; EnableCredential = $EnableCredential; ThrottleLimit = $ThrottleLimit; CanaryCount = $CanaryCount
        RollbackMinutes = $RollbackMinutes; Safe = $Safe; Save = [bool]$Save; VerifyAgain = $VerifyAgain; AcceptHostKey = [bool]$AcceptHostKey
        TimeoutSec = $TimeoutSec; SessionFactory = $SessionFactory; Driver = $Driver
    }

    # The audit comes first: a change that cannot be recorded is not made.
    if ($Mode -eq 'Apply') {
        $total = (@($items | ForEach-Object { @($_.Lines).Count }) | Measure-Object -Sum).Sum
        Write-PSTermRolloutAudit -Root $Root -Id $id -Event 'apply-start' -Detail ("plan {0}; {1} devices; {2} lines; canary {3}; throttle {4}; rollback timer {5}; verify by login {6}; save {7}" -f $Plan.Hash.Substring(0, 12), $items.Count, $total, $CanaryCount, $ThrottleLimit, $(if ($Safe) { "$RollbackMinutes min" } else { 'OFF' }), $VerifyAgain, [bool]$Save)
        if (-not $Safe) { Write-PSTermRolloutAudit -Root $Root -Id $id -Event 'warning' -Detail 'the rollback timer is switched off for this rollout' }
    }
    else {
        Write-PSTermRolloutAudit -Root $Root -Id $id -Event 'dry-run-start' -Detail ("plan {0}; {1} devices" -f $Plan.Hash.Substring(0, 12), $items.Count)
    }

    $stages = New-Object System.Collections.Generic.List[object]
    if ($Mode -eq 'Apply' -and $CanaryCount -gt 0 -and $CanaryCount -lt $items.Count) {
        $stages.Add([pscustomobject]@{ Name = 'Canary'; Items = @($items | Select-Object -First $CanaryCount) })
        $stages.Add([pscustomobject]@{ Name = 'Rest'; Items = @($items | Select-Object -Skip $CanaryCount) })
    }
    else { $stages.Add([pscustomobject]@{ Name = $(if ($Mode -eq 'Apply') { 'All' } else { 'Dry run' }); Items = $items }) }

    $rollout = [pscustomobject]@{
        Id = $id; Plan = $Plan; Mode = $Mode; Options = $options; Store = $Store; Root = $Root
        LogFolder = $LogFolder; BackupFolder = $backupFolder
        Stages = $stages.ToArray(); StageIndex = 0; Run = $null; Runs = (New-Object System.Collections.Generic.List[object])
        Started = Get-Date; Finished = $null; Done = $false; Cancelled = $false; Halted = ''
        Hosts = @(); Rows = @(); LogPaths = @(); AuditError = ''
    }
    $rollout.Run = Start-PSTermRolloutStage -Rollout $rollout -Item $stages[0].Items -Name $stages[0].Name
    $rollout
}

function Get-PSTermRolloutSummary {
    # One line that says how a device went, for the table of devices.
    param($Job, [string]$Mode)
    $r = $(if ($Job.Ctx) { $Job.Ctx.Result } else { $null })
    if (-not $r) { return '' }
    if ($Mode -eq 'DryRun') { return ('{0} new, {1} already there' -f $r.New, $r.Present) }
    $text = ('{0} of {1} lines applied' -f $r.Applied, $r.Lines)
    if ($r.Saved) { $text += ', saved' }
    if ($r.Added -or $r.Removed) { $text += (', configuration +{0} / -{1} lines' -f $r.Added, $r.Removed) }
    if ($r.RolledBack) { $text += ', ROLLBACK TIMER LEFT RUNNING' }
    $text
}

function Complete-PSTermRolloutStage {
    # Bookkeeping when a stage's run has finished: audit lines, the log, the rows.
    param($Rollout)

    $run = $Rollout.Run
    $stage = $Rollout.Stages[$Rollout.StageIndex]
    [void]$Rollout.Runs.Add($run)
    if ($run.LogPath) { $Rollout.LogPaths += $run.LogPath }
    foreach ($job in $run.Jobs) {
        $lines = @($job.Commands | ForEach-Object { $_ })
        $masked = @(Protect-PSTermConfigText -Line @($lines | ForEach-Object { [string]$_ }))
        $detail = ('{0}; {1} s; {2}' -f $job.Status, $job.Seconds, (Get-PSTermRolloutSummary -Job $job -Mode $Rollout.Mode))
        if ($job.Error) { $detail += '; error: ' + (@(Protect-PSTermConfigText -Line @([string]$job.Error)))[0] }
        if ($masked.Count -gt 0) { $detail += '; sent: ' + ($masked -join ' ; ') }
        try { Write-PSTermRolloutAudit -Root $Rollout.Root -Id $Rollout.Id -Event ("device {0} [{1}]" -f $job.Target, $stage.Name) -Detail $detail }
        catch { $Rollout.AuditError = $_.Exception.Message }
    }
}

function Complete-PSTermRollout {
    param($Rollout, [string]$Halted = '')

    $hosts = New-Object System.Collections.Generic.List[object]
    $rows = New-Object System.Collections.Generic.List[object]
    $i = 0
    foreach ($run in $Rollout.Runs) {
        $stage = $Rollout.Stages[$i]; $i++
        foreach ($job in $run.Jobs) {
            $hosts.Add([pscustomobject][ordered]@{
                Target = $job.Target; Stage = $stage.Name; Status = $job.Status
                Result = (Get-PSTermRolloutSummary -Job $job -Mode $Rollout.Mode); Seconds = $job.Seconds; Error = $job.Error
            })
            if (@($job.Rows).Count -gt 0) { $rows.AddRange([object[]]@($job.Rows)) }
        }
    }
    # Devices that never started because a canary failed or the rollout was stopped.
    for ($s = $i; $s -lt $Rollout.Stages.Count; $s++) {
        foreach ($it in $Rollout.Stages[$s].Items) {
            $hosts.Add([pscustomobject][ordered]@{ Target = [string]$it.Target; Stage = $Rollout.Stages[$s].Name; Status = 'Skipped'; Result = ''; Seconds = 0.0; Error = $(if ($Halted) { $Halted } else { 'The rollout was stopped before this device.' }) })
        }
    }
    $Rollout.Hosts = $hosts.ToArray()
    $Rollout.Rows = $rows.ToArray()
    $Rollout.Halted = $Halted
    $Rollout.Finished = Get-Date
    $Rollout.Done = $true

    $allOk = (@($Rollout.Hosts | Where-Object { $_.Status -ne 'OK' }).Count -eq 0)
    if ($Rollout.Mode -eq 'DryRun' -and $allOk -and -not $Rollout.Cancelled) {
        # The stamp that unlocks Apply: this exact plan, read from every device, nothing wrong.
        $Rollout.Plan.DryRunHash = $Rollout.Plan.Hash
        $Rollout.Plan.DryRunAt = Get-Date
    }
    $event = $(if ($Rollout.Mode -eq 'Apply') { 'apply-end' } else { 'dry-run-end' })
    $ok = @($Rollout.Hosts | Where-Object { $_.Status -eq 'OK' }).Count
    try { Write-PSTermRolloutAudit -Root $Rollout.Root -Id $Rollout.Id -Event $event -Detail ("{0} of {1} devices OK{2}" -f $ok, @($Rollout.Hosts).Count, $(if ($Halted) { "; HALTED: $Halted" } elseif ($Rollout.Cancelled) { '; stopped by the user' } else { '' })) }
    catch { $Rollout.AuditError = $_.Exception.Message }
}

function Update-PSTermRollout {
    <#
    .SYNOPSIS
        Carry the rollout on: collect what finished, start the next stage when the canary was clean,
        stop at a failed canary. Cheap enough for a timer. Returns the rollout.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Rollout)

    if ($Rollout.Done) { return $Rollout }
    $run = $Rollout.Run
    [void](Update-PSTermPluginRun -Run $run)
    if (-not $run.Done) { return $Rollout }

    Complete-PSTermRolloutStage -Rollout $Rollout
    $bad = @($run.Jobs | Where-Object { $_.Status -ne 'OK' })
    $last = ($Rollout.StageIndex -ge $Rollout.Stages.Count - 1)

    if ($last) { Complete-PSTermRollout -Rollout $Rollout; return $Rollout }
    if ($Rollout.Cancelled) { Complete-PSTermRollout -Rollout $Rollout; return $Rollout }
    if ($bad.Count -gt 0) {
        $names = (@($bad | Select-Object -First 3 | ForEach-Object { $_.Target }) -join ', ')
        Complete-PSTermRollout -Rollout $Rollout -Halted "the canary ($names) reported errors, so the other devices were not touched"
        return $Rollout
    }

    if ($Rollout.AuditError) {
        Complete-PSTermRollout -Rollout $Rollout -Halted "the audit log could not be written ($($Rollout.AuditError))"
        return $Rollout
    }
    # The plan is looked at again before the next stage: what was approved is what is sent, however long the canary took.
    if ($Rollout.Mode -eq 'Apply') {
        try { Assert-PSTermRolloutMayApply -Plan $Rollout.Plan }
        catch { Complete-PSTermRollout -Rollout $Rollout -Halted "the plan changed while the canary ran ($($_.Exception.Message))"; return $Rollout }
    }

    $Rollout.StageIndex++
    $next = $Rollout.Stages[$Rollout.StageIndex]
    try { $Rollout.Run = Start-PSTermRolloutStage -Rollout $Rollout -Item $next.Items -Name $next.Name }
    catch {
        Complete-PSTermRollout -Rollout $Rollout -Halted "the next stage could not be started: $($_.Exception.Message)"
    }
    $Rollout
}

function Wait-PSTermRollout {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Rollout, [scriptblock]$OnProgress, [int]$PollMilliseconds = 100)
    while (-not $Rollout.Done) {
        [void](Update-PSTermRollout -Rollout $Rollout)
        if ($OnProgress) { & $OnProgress $Rollout }
        if (-not $Rollout.Done) { Start-Sleep -Milliseconds $PollMilliseconds }
    }
    $Rollout
}

function Stop-PSTermRollout {
    <#
    .SYNOPSIS
        Stop a rollout. Devices not yet started are not started; a device in the middle of its change is
        let go - with Safe on, its reload timer then brings it back to the saved configuration.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Rollout)
    $Rollout.Cancelled = $true
    if ($Rollout.Run -and -not $Rollout.Run.Done) { $Rollout.Run.Cancelled = $true }
    [void](Update-PSTermRollout -Rollout $Rollout)
}

function Invoke-PSTermRollout {
    <#
    .SYNOPSIS
        Run a dry run or an apply and wait for it. Hosts says how each device went, Rows what was
        compared or sent.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Plan,
        [Parameter(Mandatory)][ValidateSet('DryRun', 'Apply')][string]$Mode,
        [Parameter(Mandatory)]$Store,
        [Parameter(Mandatory)][string]$Root,
        [string]$Credential = '',
        [string]$EnableCredential = '',
        [int]$ThrottleLimit = 5,
        [int]$CanaryCount = 1,
        [int]$RollbackMinutes = 5,
        [bool]$Safe = $true,
        [switch]$Save,
        [bool]$VerifyAgain = $true,
        [switch]$Confirmed,
        [switch]$AcceptHostKey,
        [int]$TimeoutSec = 0,
        [string]$SessionFactory = '',
        [string]$Driver = 'cisco-ios',
        [string]$LogFolder = '',
        [scriptblock]$OnProgress
    )
    $splat = @{}
    foreach ($key in $PSBoundParameters.Keys) { if ($key -ne 'OnProgress') { $splat[$key] = $PSBoundParameters[$key] } }
    $ro = Start-PSTermRollout @splat
    Wait-PSTermRollout -Rollout $ro -OnProgress $OnProgress
}
