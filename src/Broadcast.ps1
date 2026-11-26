<#
.SYNOPSIS
    Send one typed line to several tabs at once - for configuring a stack or a rack through its consoles.

.DESCRIPTION
    This is the part of broadcasting that can go wrong, so it is kept narrow and visible:

      * it is a window you open on purpose, and only the tabs you tick receive anything,
      * what is sent is one line at a time, typed into the box - never keystrokes forwarded from a tab,
      * a tab that is not connected, or whose cursor is at a password prompt, is skipped and the
        result says so (a line meant as a command must not become somebody's password),
      * a line that can interrupt service (reload, erase, ...) says so before it is sent.

    The functions here only decide; the window sends (Tools.ps1, Show-PSTermBroadcastDialog).
#>

Set-StrictMode -Version Latest

function Test-PSTermPasswordPromptText {
    <#
    .SYNOPSIS
        True when the text (the last line on a terminal) is a password prompt.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    $Text.TrimEnd() -match '(password|passphrase|passcode|secret)[^:\r\n]*:\s*$'
}

function Test-PSTermBroadcastLine {
    <#
    .SYNOPSIS
        An empty string when the line may be sent, otherwise why not: one line, not empty, nothing but
        printable characters (a line break or an escape would send more than was shown).
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Line)
    if ([string]::IsNullOrWhiteSpace($Line)) { return 'There is nothing to send.' }
    if ($Line -match '[\x00-\x1f\x7f]') { return 'Only one line of ordinary characters can be sent.' }
    ''
}

function Get-PSTermBroadcastPlan {
    <#
    .SYNOPSIS
        Which of the ticked tabs get the line and which are skipped, and why.
    .PARAMETER Tab
        Objects with Id, Name, Live (connected) and LastLine (the text at the cursor).
    .PARAMETER Selected
        The ids of the ticked tabs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Tab,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Selected
    )

    $send = @(); $skipped = @()
    foreach ($t in $Tab) {
        if ($Selected -notcontains [string]$t.Id) { continue }
        if (-not $t.Live) { $skipped += [pscustomobject]@{ Name = [string]$t.Name; Why = 'is not connected' }; continue }
        if (Test-PSTermPasswordPromptText -Text ([string]$t.LastLine)) { $skipped += [pscustomobject]@{ Name = [string]$t.Name; Why = 'is waiting for a password' }; continue }
        $send += $t
    }
    [pscustomobject]@{ Send = $send; Skipped = $skipped }
}

function Format-PSTermBroadcastResult {
    <#
    .SYNOPSIS
        The sentence shown after a send: how many tabs got the line, and which were skipped.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Plan)
    $sent = @($Plan.Send).Count
    $text = "Sent to $sent tab$(if ($sent -ne 1) { 's' })."
    foreach ($s in @($Plan.Skipped)) { $text += " $($s.Name) $($s.Why) - skipped." }
    $text
}
