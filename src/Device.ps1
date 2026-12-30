<#
.SYNOPSIS
    Driving network devices from code: connect, run commands, read the result, push
    configuration safely, and keep dated copies of a configuration.

.DESCRIPTION
    These are the functions a plugin or a script uses. They sit on DeviceSession in the
    compiled core, which works the same over a serial port, Telnet and SSH, so a script
    does not care how it reached the device.

    Nothing here touches a window. A session can run beside the terminal tabs, or with no
    window at all.
#>

Set-StrictMode -Version Latest

# Comparing two copies of a configuration (by block) is used by the backup below.
. (Join-Path $PSScriptRoot 'ConfigDiff.ps1')
. (Join-Path $PSScriptRoot 'ChangeCheck.ps1')
. (Join-Path $PSScriptRoot 'DeviceCopy.ps1')

function Get-PSTermDriver {
    <#
    .SYNOPSIS
        Load a device driver by name. Drivers are JSON files; one placed in a Drivers
        folder next to PSTerm.ps1 overrides the built-in one of the same name.
    #>
    [CmdletBinding()]
    param([string]$Name = 'cisco-ios', [string]$Root = '')

    $candidates = @()
    if ($Root) { $candidates += (Join-Path $Root "Drivers\$Name.json") }
    $candidates += (Join-Path $(if ($PSScriptRoot) { $PSScriptRoot } else { $global:PSTermSourceRoot }) "Drivers\$Name.json")

    $path = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $path) { throw "There is no device driver called '$Name'." }

    $data = Get-Content -Raw -LiteralPath $path -Encoding UTF8 | ConvertFrom-Json
    $driver = New-Object PSTerm.Automation.DeviceDriver
    foreach ($prop in $data.PSObject.Properties) {
        $field = $driver.GetType().GetField(($prop.Name.Substring(0, 1).ToUpperInvariant() + $prop.Name.Substring(1)))
        if ($field -and $field.FieldType -eq [string]) { $field.SetValue($driver, [string]$prop.Value) }
    }
    $driver
}

function Get-PSTermDriverList {
    <#
    .SYNOPSIS
        The device drivers there are (built in and in a Drivers folder next to PSTerm.ps1): Name and Description.
    #>
    [CmdletBinding()]
    param([string]$Root = '')

    $seen = @{}
    $folders = @()
    if ($Root) { $folders += (Join-Path $Root 'Drivers') }
    $folders += (Join-Path $(if ($PSScriptRoot) { $PSScriptRoot } else { $global:PSTermSourceRoot }) 'Drivers')
    foreach ($folder in $folders) {
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        foreach ($f in (Get-ChildItem -LiteralPath $folder -Filter '*.json' -File | Sort-Object Name)) {
            $name = [System.IO.Path]::GetFileNameWithoutExtension($f.Name)
            if ($seen.ContainsKey($name) -or $name -notmatch '^[A-Za-z0-9_-]+$') { continue }
            $seen[$name] = $true
            $description = $name
            try { $d = Get-Content -Raw -LiteralPath $f.FullName -Encoding UTF8 | ConvertFrom-Json; if ($d.PSObject.Properties['description'] -and $d.description) { $description = [string]$d.description } } catch { }
            [pscustomobject]@{ Name = $name; Description = $description }
        }
    }
}

function Get-PSTermProfilePreset {
    <#
    .SYNOPSIS
        The driver name a connection is set up for; the default (Cisco IOS) when it names none, and for a file
        saved before the setting existed.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Profile, [string]$Default = 'cisco-ios')
    $p = $Profile.PSObject.Properties['devicePreset']
    if ($p -and [string]$p.Value -match '^[A-Za-z0-9_-]+$') { return [string]$p.Value }
    $Default
}

# What the editor shows for a local program that is not set up as any kind of network device.
$script:PSTermNotADevice = 'Not a network device'

function Test-PSTermCiscoProfile {
    <#
    .SYNOPSIS
        Whether the connection's device type is one of Cisco's. A local shell is none unless one was chosen
        for it (an ssh or plink command line to a switch); other connections that name none are Cisco IOS.
    #>
    param([Parameter(Mandatory)]$Profile)

    $named = [string]$(if ($Profile.PSObject.Properties['devicePreset']) { $Profile.devicePreset })
    if ([string]$Profile.type -eq 'Shell' -and -not $named) { return $false }
    (Get-PSTermProfilePreset -Profile $Profile) -like 'cisco-*'
}

function Connect-PSTermDevice {
    <#
    .SYNOPSIS
        Open a session to a device and get it to a usable prompt.
    .PARAMETER Profile
        A connection profile (SSH, Telnet or Serial).
    .PARAMETER Credential
        The name of a saved credential to log in with: its user name and password are used.
        Without it the profile's own user and password (or its folder's) are used.
    .PARAMETER EnableCredential
        The name of a saved credential holding the enable password.
    .PARAMETER Enter
        Enter privileged mode after login.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Profile,
        [Parameter(Mandatory)]$Store,
        [Parameter(Mandatory)][string]$Root,
        [string]$Credential = '',
        [string]$EnableCredential = '',
        # Empty: the device type the connection is set up for.
        [string]$DriverName = '',
        [switch]$Enter,
        [switch]$AcceptHostKey,
        [int]$TimeoutSec = 30
    )

    $login = Resolve-PSTermDeviceLogin -Profile $Profile -Store $Store -Root $Root -Credential $Credential -EnableCredential $EnableCredential
    if (-not $DriverName) { $DriverName = Get-PSTermProfilePreset -Profile $Profile }
    $driver = Get-PSTermDriver -Name $DriverName -Root $Root
    Open-PSTermDeviceSession -Profile $Profile -Login $login -Driver $driver -Enter:$Enter -AcceptHostKey:$AcceptHostKey -TimeoutSec $TimeoutSec
}

function Resolve-PSTermDeviceLogin {
    <#
    .SYNOPSIS
        Work out the user name, password and enable password for a device from the
        profile, its folder and the named saved credentials. Nothing is typed anywhere
        yet; the result goes to Open-PSTermDeviceSession.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Profile,
        [Parameter(Mandatory)]$Store,
        [Parameter(Mandatory)][string]$Root,
        [string]$Credential = '',
        [string]$EnableCredential = ''
    )

    $login = Resolve-PSTermLogin -Store $Store -Root $Root -Profile $Profile
    $user = [string]$login.User
    $password = $login.Password

    if ($Credential) {
        $cred = @($Store.credentials) | Where-Object { $_.name -eq $Credential } | Select-Object -First 1
        if (-not $cred) { throw "There is no saved credential called '$Credential'." }
        if ($cred.username) { $user = [string]$cred.username }
        $password = Get-PSTermSecret -Root $Root -Key ([string]$cred.secretKey)
        # A credential whose secret cannot be read (another Windows account, a damaged store) must say so;
        # quietly using the connection's own password instead would try the wrong one on every device.
        if ($null -eq $password -and [string]$cred.secretKey) { throw "The password of the credential '$Credential' could not be read." }
    }

    $enablePassword = $null
    if ($EnableCredential) {
        $e = @($Store.credentials) | Where-Object { $_.name -eq $EnableCredential } | Select-Object -First 1
        if (-not $e) { throw "There is no saved credential called '$EnableCredential'." }
        $enablePassword = Get-PSTermSecret -Root $Root -Key ([string]$e.secretKey)
    }
    # Looked up here, where the store is: the session may be opened in a worker thread that has none.
    $passphrase = Get-PSTermKeyPassphrase -Store $Store -Root $Root -Profile $Profile
    # The host as a tab would connect to it: a short name completed with the connection's or folder's DNS domain.
    $hostName = ''
    try {
        $settings = $(if ($Root) { Import-PSTermSettings -Root $Root } else { $null })
        $connect = Get-PSTermConnectProfile -Store $Store -Profile $Profile -Settings $settings
        $hostName = switch ($Profile.type) { 'SSH' { [string]$connect.ssh.host } 'Telnet' { [string]$connect.telnet.host } default { '' } }
    }
    catch { }
    [pscustomobject]@{ User = $user; Password = $password; EnablePassword = $enablePassword; KeyPassphrase = $passphrase; TrustHostKey = (Test-PSTermHostKeyTrust -Store $Store -Profile $Profile); HostName = $hostName }
}

function Get-PSTermDeviceProfile {
    <#
    .SYNOPSIS
        The profile as this login connects: the full host name, and the host key trusted when that was asked for.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Profile, [Parameter(Mandatory)]$Login, [switch]$AcceptHostKey)

    if ($Login.PSObject.Properties['HostName'] -and $Login.HostName) {
        $current = switch ($Profile.type) { 'SSH' { [string]$Profile.ssh.host } 'Telnet' { [string]$Profile.telnet.host } default { '' } }
        if ($current -and $current -ne $Login.HostName) {
            $Profile = Copy-PSTermObject -Value $Profile
            if ($Profile.type -eq 'SSH') { $Profile.ssh.host = [string]$Login.HostName } else { $Profile.telnet.host = [string]$Login.HostName }
        }
    }
    if ($Profile.type -eq 'SSH') {
        if (-not [string]$Login.User) { throw "No user name is known for '$($Profile.name)'." }
        if ($AcceptHostKey -or ($Login.PSObject.Properties['TrustHostKey'] -and $Login.TrustHostKey)) { $Profile = Copy-PSTermObject -Value $Profile; $Profile.ssh.autoAcceptHostKey = $true }
    }
    $Profile
}

function Open-PSTermDeviceSession {
    <#
    .SYNOPSIS
        Open a device session with an already-resolved login. Also what the plugin host
        runs in its worker threads, which is why it takes the driver and the login as
        objects instead of looking them up.
    .PARAMETER ReadOnly
        Make the session refuse every command that is not a look-only command. Done before
        anything else can be sent, and it cannot be undone.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Profile,
        [Parameter(Mandatory)]$Login,
        [Parameter(Mandatory)]$Driver,
        [switch]$Enter,
        [switch]$AcceptHostKey,
        [switch]$ReadOnly,
        [int]$TimeoutSec = 30,
        # A table the session is put in as soon as it exists, so whoever started this can close
        # it while it is still logging in (the plugin host does, on a timeout or Stop).
        [hashtable]$Publish
    )

    $user = [string]$Login.User
    $Profile = Get-PSTermDeviceProfile -Profile $Profile -Login $Login -AcceptHostKey:$AcceptHostKey
    # RouterOS takes login options after the user name ("admin+ct": plain text, no terminal questions).
    if ($Driver.LoginSuffix -and $user -and -not $user.Contains('+')) { $user += $Driver.LoginSuffix }

    # A wide virtual screen, so a long line is not broken by the pseudo-console.
    $backend = New-PSTermBackend -Profile $Profile -Cols 250 -Rows 60 -User $user -NoForwards
    $encoding = if ($Profile.type -eq 'Serial') { [PSTerm.Vt.TerminalEncoding]::Latin1 } else { [PSTerm.Vt.TerminalEncoding]::Utf8 }
    $session = $null
    try {
        $session = New-Object PSTerm.Automation.DeviceSession($backend, $Driver, $encoding)
        if ($ReadOnly) { $session.MakeReadOnly() }
        if ($Login.PSObject.Properties['KeyPassphrase']) { $session.KeyPassphrase = [string]$Login.KeyPassphrase }
        # Only a serial console is woken after a fraction of a second of silence. A network device that is
        # slow to show its login prompt would take that Enter for an empty user name.
        if ($Profile.type -ne 'Serial') { $session.WakeAfterMs = 4000; $session.WakeEveryMs = 4000 }
        # ssh runs in a pseudo-console, which starts a new line with an absolute cursor move, not a line break.
        # It was created 60 rows high just above.
        if ($Profile.type -eq 'SSH') { $session.ScreenRows = 60 }
        if ($Publish) { $Publish['Session'] = $session }

        $session.Connect()
        $problem = $session.Open($user, $Login.Password, $Login.EnablePassword, [bool]$Enter, $TimeoutSec * 1000)
        if ($problem) { throw "Could not log in to '$($Profile.name)': $problem" }
        $session.DisablePager()
    }
    catch {
        # Whatever went wrong, the ssh process or the serial port is not left open behind the error.
        if ($session) { try { $session.Dispose() } catch { } }
        else { try { $backend.Dispose() } catch { } }
        throw
    }
    $session
}
function Get-PSTermSessionHostname {
    <#
    .SYNOPSIS
        The device's own name, read from its prompt: "lab-core#" and "lab-core(config-if)#" are "lab-core".
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Session)
    $p = [string]$Session.Prompt
    # LANCOM LCOS "root@name:/path >" (test mode: "[Test]root@...") and LCOS SX "(name) #".
    if ($p -match '^(?:\[Test\])?[^@\s\[]*@([^:\s>]*):/[^>]*>\s*$') { return $Matches[1].Trim() }
    if ($p -match '^\(([^()]+)\)\s*(\([^()]*\)\s*)?[>#]\s*$') { return $Matches[1].Trim() }
    # MikroTik "[admin@name] >" and Huawei "<name>" or "[~name]".
    if ($p -match '^\[[^\]@]+@([^\]]+)\]') { return $Matches[1].Trim() }
    if ($p -match '^\s*(?:HRP_[MSA])?[<\[][~*]?([^<>\[\]]+)[>\]]\s*$') { return $Matches[1].Trim() }
    $p = $p -replace '\(.*\)\s*[>#]\s*$', '' -replace '\s*[>#]\s*$', ''
    $p.Trim()
}

function Disconnect-PSTermDevice {
    param([Parameter(Mandatory)]$Session)
    try { $Session.Dispose() } catch { }
}

function Invoke-PSTermCommand {
    <#
    .SYNOPSIS
        Run one or more commands and return their results.
    .OUTPUTS
        One result per command: Command, Lines, Text, Prompt, Error, TimedOut, Succeeded.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Session,
        [Parameter(Mandatory, ValueFromPipeline)][string[]]$Command,
        [int]$TimeoutSec = 30,
        [switch]$Confirm,
        # What to answer a "[yes/no]" question with, when -Confirm is given.
        [ValidateSet('no', 'yes')][string]$YesNo = 'no',
        [switch]$ThrowOnError,
        # Also parse the output into a table with the bundled TextFSM templates (ntc-templates), for the platform of the
        # session's driver. The result then has Rows (one object per record) and Template (its file name); Rows is empty
        # and Template is empty when no template knows the command.
        [switch]$Parse,
        [string]$Root = ''
    )
    process {
        foreach ($c in $Command) {
            $result = $Session.Invoke($c, $TimeoutSec * 1000, [bool]$Confirm, $YesNo)
            if ($ThrowOnError -and -not $result.Succeeded) {
                $why = if ($result.TimedOut) { 'it did not finish' } else { $result.Error }
                throw "'$c' failed: $why"
            }
            if ($Parse) {
                $rows = @()
                $templateName = ''
                $platform = [string]$Session.Driver.Platform
                if ($result.Succeeded -and $platform) {
                    $template = Find-PSTermTextFsmTemplate -Platform $platform -Command $c -Root $Root
                    if ($template) {
                        $templateName = (@($template) | ForEach-Object { Split-Path -Leaf $_ }) -join ':'
                        $rows = @(ConvertFrom-PSTermTextFsmSet -TemplatePath @($template) -Text $result.Text)
                    }
                }
                $result = $result | Add-Member -NotePropertyName Rows -NotePropertyValue $rows -PassThru |
                    Add-Member -NotePropertyName Template -NotePropertyValue $templateName -PassThru -Force
            }
            $result
        }
    }
}

function Get-PSTermRollbackMinutes {
    <#
    .SYNOPSIS
        How long the rollback timer has to run for a block of this many lines.
    .DESCRIPTION
        The timer starts before the first line, so it also has to cover the time the lines take. The minutes asked for
        are the time left for checking the result; every 20 lines add a minute (3 seconds a line), up to an hour. A
        timer shorter than the change itself would reload the device in the middle of it.
    #>
    [CmdletBinding()]
    param([int]$Lines, [int]$Requested = 5)
    [int][Math]::Min(60, [Math]::Max($Requested, 1) + [Math]::Floor([Math]::Max($Lines, 0) * 3 / 60))
}

function Send-PSTermConfigCommit {
    <#
    .SYNOPSIS
        Send-PSTermConfig for devices that work with a candidate configuration (Junos, VyOS, EOS sessions).
    .DESCRIPTION
        The lines go into the candidate. Only when all of them were accepted is it committed, and with -Safe it is
        committed with a timer: unless it is confirmed in time the device takes the change back by itself. A refused
        line therefore leaves the device exactly as it was (the candidate is thrown away), which is stricter than on
        IOS, where the lines before the refused one are already in force.
    #>
    [CmdletBinding()]
    param($Session, [string[]]$Clean, $Result, [switch]$Safe, [int]$RollbackMinutes, [scriptblock]$Verify, [switch]$Save)

    $driver = $Session.Driver
    $enter = ([string]$driver.ConfigureCommand) -replace '\{id\}', ([guid]::NewGuid().ToString('N').Substring(0, 6))
    $r = $Session.Invoke($enter, 10000)
    if (-not $r.Succeeded -or $Session.Mode -notmatch 'Config') {
        throw "The device did not enter configuration mode: $(if ($r.TimedOut) { 'it did not answer' } else { $r.Error })"
    }

    foreach ($text in $Clean) {
        $r = $Session.Invoke($text, 20000, $true)
        if (-not $r.Succeeded) {
            $Result.Failed = $text
            $Result.Error = if ($r.TimedOut) { 'The device did not answer.' } else { $r.Error }
            break
        }
        $Result.Applied++
        $Result.Sent += $text
    }

    $leave = {
        if ($Session.Mode -match 'Config') {
            $x = $Session.Invoke($driver.EndConfigCommand, 10000, $true)
            if (-not $x.Succeeded -or $Session.Mode -match 'Config') { $null = $Session.Invoke($driver.EndConfigCommand, 10000, $true) }
        }
        if ($Session.Mode -match 'Config') {
            $Result.StillInConfigMode = $true
            if (-not $Result.Error) { $Result.Error = 'The device is still in configuration mode.' }
        }
    }

    if ($null -ne $Result.Failed) {
        # Nothing was committed: the candidate is dropped and the device is as it was.
        $null = $Session.Invoke($driver.DiscardCommand, 15000, $true)
        if ($Session.Mode -match 'Config' -and [string]$driver.ExitDiscardCommand) { $null = $Session.Invoke($driver.ExitDiscardCommand, 15000, $true) }
        & $leave
        $Result.Discarded = $true
        return $Result
    }

    $minutes = $RollbackMinutes
    if ($Safe) {
        $minutes = Get-PSTermRollbackMinutes -Lines $Clean.Count -Requested $RollbackMinutes
        $Result.RollbackMinutes = $minutes
        $cmd = ([string]$driver.CommitConfirmedCommand) -replace '\{minutes\}', $minutes -replace '\{hhmmss\}', ('{0:00}:{1:00}:00' -f [Math]::Floor($minutes / 60), ($minutes % 60))
    }
    else { $cmd = [string]$driver.CommitCommand }

    # A question such as VyOS's "Proceed? [Y/n]" before a commit with a timer is answered yes: it is the command asked for.
    $r = $Session.Invoke($cmd, 60000, $true, 'yes')
    if (-not $r.Succeeded) {
        $Result.Failed = $cmd
        $Result.Error = if ($r.TimedOut) { 'The device did not answer the commit.' } else { $r.Error }
        $null = $Session.Invoke($driver.DiscardCommand, 15000, $true)
        & $leave
        $Result.Discarded = $true
        return $Result
    }
    $Result.Committed = $true

    if ($Safe) {
        $healthy = $true
        if ($Verify) { try { $healthy = [bool](& $Verify) } catch { $healthy = $false } }
        if ($healthy) {
            $c = $Session.Invoke($driver.ConfirmCommitCommand, 30000, $true)
            if (-not $c.Succeeded) {
                $Result.TimerStillArmed = $true
                $Result.Error = (@($Result.Error, "The change could NOT be confirmed and the device will take it back in $minutes minutes: $($c.Error)") | Where-Object { $_ }) -join ' '
            }
        }
        else {
            # Not confirmed on purpose: the timer runs out and the device returns to the configuration it had.
            $Result.RolledBack = $true
            return $Result
        }
    }

    $saveHere = ($Save -and -not $Result.TimerStillArmed -and [string]$driver.SaveCommand -and $driver.SaveMode -eq 'config')
    if ($saveHere) {
        $r = $Session.Invoke($driver.SaveCommand, 60000, $true, 'yes')
        $Result.Saved = $r.Succeeded
        if (-not $r.Succeeded -and -not $Result.Error) { $Result.Error = "The configuration could not be saved: $(if ($r.TimedOut) { 'the device did not answer' } else { $r.Error })" }
    }

    & $leave

    if ($Save -and -not $saveHere -and -not $Result.StillInConfigMode -and -not $Result.TimerStillArmed) {
        if ([string]$driver.SaveCommand) {
            $r = $Session.Invoke($driver.SaveCommand, 60000, $true, 'yes')
            $Result.Saved = $r.Succeeded
        }
        else { $Result.Saved = $true }     # the commit is the save (Junos)
    }
    $Result
}

function Send-PSTermConfig {
    <#
    .SYNOPSIS
        Apply configuration lines, optionally under a rollback timer.
    .DESCRIPTION
        Without -Safe the lines are simply applied and the session is left out of
        configuration mode.

        With -Safe the device is told to reload in a few minutes before anything is
        changed. If the change leaves it reachable (-Verify returns $true, or no check
        was given) the reload is cancelled and, with -Save, the configuration is written.
        If -Verify says the way in is gone, nothing cancels the timer: the device
        reloads and comes back with its saved configuration. That only protects a change
        that has not been saved yet - which is why the save comes last.

        The first line the device refuses stops the run, so a half-applied block is
        reported rather than carried on past. The timer is cancelled in that case,
        because the device is plainly still reachable.
    .OUTPUTS
        Applied (lines accepted), Failed (the line that was refused, or $null), Error,
        RolledBack (timer left running), Saved, Sent.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Session,
        [Parameter(Mandatory)][AllowEmptyString()][string[]]$Line,
        [switch]$Safe,
        [int]$RollbackMinutes = 5,
        [scriptblock]$Verify,
        [switch]$Save,
        [switch]$DryRun
    )

    $driver = $Session.Driver
    if ($driver.IsLookOnly) { throw "PSTerm's driver for this kind of device ($($driver.Name)) only reads: it cannot send configuration. Make the change in a tab." }
    $result = [pscustomobject]@{ Applied = 0; Failed = $null; Error = ''; RolledBack = $false; Saved = $false; Sent = @(); TimerStillArmed = $false; StillInConfigMode = $false; RollbackMinutes = 0; Committed = $false; Discarded = $false }

    $clean = @($Line | ForEach-Object { $_.TrimEnd() } | Where-Object { $_ -and -not $_.TrimStart().StartsWith('!') })
    if ($DryRun) { $result.Sent = $clean; return $result }

    if ($Session.Mode -eq 'User') { throw 'The session is not in privileged mode.' }

    if ($Safe -and $driver.RollbackModel -eq 'none') {
        throw "The driver '$($driver.Name)' has no rollback timer: this kind of device cannot undo a change by itself when the way in is lost. Turn the rollback timer off for it (the change is then recorded as unprotected), or use a device type that has one."
    }
    if ($driver.RollbackModel -eq 'commit') {
        return (Send-PSTermConfigCommit -Session $Session -Clean $clean -Result $result -Safe:$Safe -RollbackMinutes $RollbackMinutes -Verify $Verify -Save:$Save)
    }

    $armed = $false
    if ($Safe) {
        $RollbackMinutes = Get-PSTermRollbackMinutes -Lines $clean.Count -Requested $RollbackMinutes
        $result.RollbackMinutes = $RollbackMinutes
        $r = $Session.Invoke(($driver.ReloadInCommand -replace '\{minutes\}', $RollbackMinutes), 15000, $true)
        if (-not $r.Succeeded) { throw "The rollback timer could not be armed: $($r.Error)" }
        $armed = $true
    }

    $r = $Session.Invoke($driver.ConfigureCommand, 10000)
    if (-not $r.Succeeded -or $Session.Mode -notmatch 'Config') {
        # Not in configuration mode: the lines would run as ordinary commands. Nothing was changed, so
        # a timer that was armed is taken off again.
        if ($armed) { $null = $Session.Invoke($driver.ReloadCancelCommand, 10000, $true) }
        throw "The device did not enter configuration mode: $(if ($r.TimedOut) { 'it did not answer' } else { $r.Error })"
    }
    foreach ($text in $clean) {
        $r = $Session.Invoke($text, 20000, $true)
        if (-not $r.Succeeded) {
            $result.Failed = $text
            $result.Error = if ($r.TimedOut) { 'The device did not answer.' } else { $r.Error }
            break
        }
        $result.Applied++
        $result.Sent += $text
    }
    # Leaving configuration mode is checked, not assumed: the reload timer is cancelled with a command
    # that only works outside it.
    $r = $Session.Invoke($driver.EndConfigCommand, 10000)
    if (-not $r.Succeeded -or $Session.Mode -match 'Config') { $r = $Session.Invoke($driver.EndConfigCommand, 10000) }
    if ($Session.Mode -match 'Config') {
        $result.StillInConfigMode = $true
        if (-not $result.Error) { $result.Error = 'The device is still in configuration mode.' }
    }

    if ($armed) {
        $healthy = ($null -eq $result.Failed -and -not $result.StillInConfigMode)
        if ($healthy -and $Verify) { try { $healthy = [bool](& $Verify) } catch { $healthy = $false } }
        if ($healthy -or $null -ne $result.Failed) {
            $cancel = $Session.Invoke($driver.ReloadCancelCommand, 10000, $true)
            if (-not $cancel.Succeeded) {
                # The device may still reload by itself: said loudly, never only in a flag nobody reads.
                $result.TimerStillArmed = $true
                $result.Error = (@($result.Error, "The rollback timer ($RollbackMinutes minutes) could NOT be canceled and may still reload the device: $($cancel.Error)") | Where-Object { $_ }) -join ' '
            }
        }
        else {
            $result.RolledBack = $true
        }
    }

    if ($Save -and -not $result.RolledBack -and $null -eq $result.Failed -and -not $result.StillInConfigMode) {
        $r = $Session.Invoke($driver.SaveCommand, 60000, $true, 'yes')
        $result.Saved = $r.Succeeded
    }
    $result
}

# =============================================================================
# Configuration copies
# =============================================================================

function Get-PSTermRunningConfig {
    <#
    .SYNOPSIS
        The running configuration without the lines that change by themselves
        (timestamps, byte counts), so two copies differ only where the configuration did.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Session, [string[]]$Volatile)

    # A log message the device prints while the configuration scrolls by can cut a line in two,
    # so a copy that saw one is taken again. A configuration never contains such a line itself.
    $result = $null
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        $result = $Session.Invoke($Session.Driver.ShowConfigCommand, 120000)
        if (-not $result.Succeeded) { throw "$($Session.Driver.ShowConfigCommand) failed: $(if ($result.TimedOut) { 'it did not finish' } else { $result.Error })" }
        if (-not $result.NoiseSeen) { break }
        if ($attempt -eq 4) { throw 'The device kept printing log messages into the configuration, so no clean copy could be taken. Try again in a moment.' }
        Start-Sleep -Milliseconds 1500
    }

    # A device whose refusals are not known could answer with an error text: that is no configuration.
    $marker = [string]$Session.Driver.ConfigMarkerPattern
    if ($marker -and $result.Text -notmatch $marker) {
        $first = @($result.Lines | Where-Object { $_.Trim() } | Select-Object -First 1)
        throw "$($Session.Driver.ShowConfigCommand) did not print a configuration$(if ($first.Count) { ": $($first[0].Trim())" } else { '.' })"
    }

    # What changes by itself is the driver's to say: an ASA has other lines than IOS.
    if (-not $Volatile) { $Volatile = @([string]$Session.Driver.VolatileConfigPattern) }
    $lines = @($result.Lines | Where-Object {
        $line = $_
        -not ($Volatile | Where-Object { $_ -and $line -match $_ })
    })
    # FortiOS encrypts a stored password anew for every listing: a placeholder, so copies can be compared.
    $value = [string]$Session.Driver.VolatileValuePattern
    if ($value) { $lines = @($lines | ForEach-Object { $_ -replace $value, '<differs-each-time>' }) }
    $lines
}

function Save-PSTermConfigBackup {
    <#
    .SYNOPSIS
        Write the running configuration to a dated file and say how it differs from the
        previous copy.
    .OUTPUTS
        Path, Changed, Added, Removed, Changes, DiffText, Previous. A line counts as the same only in its own block, and noise that changes on
        every look (clock stamps, byte counts) is ignored (see ConfigDiff.ps1).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Session, [Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$Name)

    $safeName = $Name -replace '[\\/:*?"<>|]', '_'
    $dir = Join-Path $Folder $safeName
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }

    $config = @(Get-PSTermRunningConfig -Session $Session)
    if ($config.Count -lt 3) { throw 'The configuration that came back is too short to be a configuration.' }

    $previous = Get-ChildItem -LiteralPath $dir -Filter '*.cfg' -File | Sort-Object Name | Select-Object -Last 1
    $path = Join-Path $dir ("{0}-{1}.cfg" -f $safeName, ((Get-Date).ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)))
    [System.IO.File]::WriteAllLines($path, $config, (New-Object System.Text.UTF8Encoding($false)))

    $changes = @()
    if ($previous) {
        $old = @(Get-Content -LiteralPath $previous.FullName -Encoding UTF8)
        $changes = @(Compare-PSTermConfig -Old $old -New $config)
    }
    $added = @($changes | Where-Object { $_.Change -eq 'Added' } | ForEach-Object { $_.Line })
    $removed = @($changes | Where-Object { $_.Change -eq 'Removed' } | ForEach-Object { $_.Line })
    [pscustomobject]@{
        Path     = $path
        Changed  = ($added.Count + $removed.Count) -gt 0
        Added    = $added
        Removed  = $removed
        # The same changes with the block each one is in (Path), and as text to read.
        Changes  = $changes
        DiffText = (Format-PSTermConfigDiff -Change $changes)
        Previous = if ($previous) { $previous.FullName } else { $null }
    }
}
