<#
.SYNOPSIS
    Spots the lines in a paste that can take a device out of service, so the confirmation can say so.

.DESCRIPTION
    Pasting several lines runs every one of them as it arrives, so a stray "reload" or "write erase" in
    a block copied from a document is acted on at once. This only reads text: it matches whole commands
    at the start of a line (as typed at a prompt, with an optional "do " in front), never words inside
    other lines, and it never blocks anything - it makes the question that is already asked more exact.
#>

Set-StrictMode -Version Latest

function Find-PSTermRiskyLine {
    <#
    .SYNOPSIS
        The lines of a paste that reload, erase, delete or format something, remove a VLAN, wipe keys,
        overwrite the startup configuration or shut down a management interface.
    .OUTPUTS
        Objects with LineNumber (1-based), Text and Reason, in the order they occur.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)

    if ([string]::IsNullOrEmpty($Text)) { return }

    # Each: a pattern for the whole trimmed line, and what to tell the user.
    $rules = @(
        @{ Rx = '^(do\s+)?reload\b(?!\s+cancel)'; Why = 'reloads the device' }
        @{ Rx = '^(do\s+)?(write\s+erase|erase\s+(startup-config|nvram:|flash:|/all)|erase\b)'; Why = 'erases the configuration or storage' }
        @{ Rx = '^(do\s+)?(delete|format|squeeze)\b'; Why = 'deletes or formats files' }
        @{ Rx = '^(do\s+)?copy\s+\S+\s+startup-config\b'; Why = 'overwrites the startup configuration' }
        @{ Rx = '^no\s+vlan\b'; Why = 'removes a VLAN' }
        @{ Rx = '^crypto\s+key\s+zeroize\b'; Why = 'deletes the device''s keys' }
        @{ Rx = '^(do\s+)?(clear\s+(arp|ip\s+route|mac\s+address-table)\b|clear\s+configuration)'; Why = 'clears tables the network is using' }
    )
    $management = '^(Vlan\d+|Management\S*|Mgmt\S*|MGMT\S*|FastEthernet0|GigabitEthernet0/0|Gi0/0|Fa0)$'

    $interface = ''
    $number = 0
    foreach ($raw in ($Text -split "`r`n|`n|`r")) {
        $number++
        $line = $raw.Trim()
        if (-not $line -or $line.StartsWith('!')) { continue }

        if ($line -match '^interface\s+(\S+)') { $interface = $Matches[1]; continue }
        if ($line -match '^(exit|end)$' -or $line -match '^(router|line|vlan)\s') { $interface = '' }

        foreach ($rule in $rules) {
            if ($line -match $rule.Rx) {
                [pscustomobject]@{ LineNumber = $number; Text = $line; Reason = $rule.Why }
                break
            }
        }
        if ($interface -and $line -match '^shutdown\b' -and $interface -match $management) {
            [pscustomobject]@{ LineNumber = $number; Text = $line; Reason = "shuts down $interface, which may be the way you are connected" }
        }
    }
}

function Get-PSTermPasteWarning {
    <#
    .SYNOPSIS
        The sentence to add to the paste question, or an empty string when nothing looks risky.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text, [int]$Show = 4)

    $found = @(Find-PSTermRiskyLine -Text $Text)
    if ($found.Count -eq 0) { return '' }
    $lines = @($found | Select-Object -First $Show | ForEach-Object { "  line $($_.LineNumber): $($_.Text)  ($($_.Reason))" })
    $more = $(if ($found.Count -gt $Show) { "`r`n  and $($found.Count - $Show) more" } else { '' })
    "Careful - this paste contains commands that can interrupt service:`r`n" + ($lines -join "`r`n") + $more
}
