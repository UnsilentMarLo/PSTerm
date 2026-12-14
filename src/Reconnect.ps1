<#
.SYNOPSIS
    When a dropped SSH or Telnet connection may be opened again by itself, and when it must not be.

.DESCRIPTION
    A switch that reloads, a link that flaps or an idle timeout ends a session that was fine a moment
    ago, and the next thing wanted is the same session again. A connection with "Reconnect
    automatically" set is therefore opened again after a short wait - but never in the cases where
    trying again does harm:

      * the device refused the login (a wrong or expired password tried repeatedly locks the account),
      * the user logged out themselves (exit, logout, quit) or the session ended normally,
      * the first connection of a tab failed (that is a mistake in the settings, not a drop),
      * too many attempts in a row have failed.

    The decision is a pure function of what is known about the session that ended, so it can be tested
    without a window. The window carries it out (MainWindow.ps1, Start-PSTermAutoReconnect).
#>

Set-StrictMode -Version Latest

function Get-PSTermReconnectDecision {
    <#
    .SYNOPSIS
        Whether to reconnect, why not if not, and how long to wait.
    .PARAMETER Attempt
        How many automatic attempts in a row have already been made for this tab.
    .PARAMETER UptimeSeconds
        How long the session that has just ended was connected. A session that lasted a minute or more
        was a real one, so the count of failed attempts starts again.
    .PARAMETER NeverConnected
        The session ended before it was ever connected.
    .PARAMETER LastCommand
        The last line the user typed; a logout command means the user wanted the session to end.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Profile,
        [int]$Attempt = 0,
        [double]$UptimeSeconds = 0,
        [bool]$NeverConnected = $false,
        $ExitCode = $null,
        [bool]$AuthFailed = $false,
        [string]$LastCommand = '',
        [int]$MaxAttempts = 12,
        [int]$BaseDelaySeconds = 10
    )

    $no = { param($why) [pscustomobject]@{ Reconnect = $false; Why = $why; Attempt = $Attempt; DelaySeconds = 0; Of = $MaxAttempts } }

    $enabled = $Profile.PSObject.Properties['autoReconnect'] -and [bool]$Profile.autoReconnect
    if (-not $enabled -or [string]$Profile.type -notin @('SSH', 'Telnet')) { return (& $no 'Automatic reconnection is off for this connection.') }

    if ($AuthFailed) { return (& $no 'The device refused the login, so it is not tried again (that could lock the account).') }
    if ($LastCommand.Trim() -match '^(exit|logout|quit)$') { return (& $no 'You logged out.') }

    if ($UptimeSeconds -ge 60) { $Attempt = 0 }
    if ($NeverConnected -and $Attempt -eq 0) { return (& $no 'The connection could not be made in the first place.') }
    if (-not $NeverConnected -and $null -ne $ExitCode -and [int]$ExitCode -eq 0 -and [string]$Profile.type -eq 'SSH') { return (& $no 'The session ended normally.') }
    if ($Attempt -ge $MaxAttempts) { return (& $no "It did not come back after $MaxAttempts attempts.") }

    $next = $Attempt + 1
    # Quick at first for a flapping link, then once a minute: a switch can take five minutes and more to reload.
    $delay = $BaseDelaySeconds * $(if ($next -le 2) { 1 } elseif ($next -le 4) { 2 } elseif ($next -le 6) { 3 } else { 6 })
    [pscustomobject]@{ Reconnect = $true; Why = ''; Attempt = $next; DelaySeconds = [Math]::Max(1, $delay); Of = $MaxAttempts }
}

function ConvertTo-PSTermTypedLine {
    <#
    .SYNOPSIS
        Keeps track of the line being typed: feed it what was typed, get back the line that was completed
        by Enter (or $null). Backspace removes a character; escape sequences (arrows) are ignored.
    .PARAMETER State
        A hashtable with a Buffer string, carried from call to call.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$State, [AllowEmptyString()][string]$Text)

    $done = $null
    if ($Text.Length -gt 0 -and $Text[0] -eq [char]27) { return $null }   # (StartsWith with a control character is culture-sensitive on PowerShell 7: it ignores it)
    foreach ($ch in $Text.ToCharArray()) {
        if ($ch -eq "`r" -or $ch -eq "`n") { $done = [string]$State.Buffer; $State.Buffer = '' }
        elseif ($ch -eq [char]8 -or $ch -eq [char]127) { if ($State.Buffer.Length -gt 0) { $State.Buffer = $State.Buffer.Substring(0, $State.Buffer.Length - 1) } }
        elseif ($ch -eq [char]3 -or $ch -eq [char]21) { $State.Buffer = '' }
        elseif ([int]$ch -ge 32) { $State.Buffer += $ch }
    }
    $done
}
