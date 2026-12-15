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

function Find-PSTermOddCharacter {
    <#
    .SYNOPSIS
        Lines with characters that look like ordinary ones, or like nothing, but are not: curly quotes,
        long dashes, non-breaking and invisible spaces. Documents and chat programs put them in.
    .OUTPUTS
        Objects with LineNumber (1-based) and What.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)

    if ([string]::IsNullOrEmpty($Text)) { return }
    $kinds = @(
        @{ Rx = '[\u2018\u2019\u201A\u201C\u201D\u201E]'; What = 'curly quotes' }
        @{ Rx = '[\u2013\u2014\u2212]'; What = 'a long dash instead of a hyphen' }
        @{ Rx = '[\u00A0\u202F\u2007]'; What = 'a non-breaking space' }
        @{ Rx = '[\u200B-\u200F\u2060\u00AD\uFEFF\u202A-\u202E\u2066-\u2069]'; What = 'an invisible character' }
    )
    $number = 0
    foreach ($line in ($Text -split "`r`n|`n|`r")) {
        $number++
        $found = @($kinds | Where-Object { $line -match $_.Rx } | ForEach-Object { $_.What })
        if ($found.Count) { [pscustomobject]@{ LineNumber = $number; What = $found -join ', ' } }
    }
}

function Get-PSTermPasteWarning {
    <#
    .SYNOPSIS
        The sentence to add to the paste question, or an empty string when nothing looks risky.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text, [int]$Show = 4)

    $parts = @()
    $found = @(Find-PSTermRiskyLine -Text $Text)
    if ($found.Count) {
        $lines = @($found | Select-Object -First $Show | ForEach-Object { "  line $($_.LineNumber): $($_.Text)  ($($_.Reason))" })
        $more = $(if ($found.Count -gt $Show) { "`r`n  and $($found.Count - $Show) more" } else { '' })
        $parts += "Careful - this paste contains commands that can interrupt service:`r`n" + ($lines -join "`r`n") + $more
    }
    $odd = @(Find-PSTermOddCharacter -Text $Text)
    if ($odd.Count) {
        $lines = @($odd | Select-Object -First $Show | ForEach-Object { "  line $($_.LineNumber): $($_.What)" })
        $more = $(if ($odd.Count -gt $Show) { "`r`n  and $($odd.Count - $Show) more lines" } else { '' })
        $parts += "Some characters are not the ones they look like, and a device may refuse or misread them:`r`n" + ($lines -join "`r`n") + $more
    }
    $parts -join "`r`n`r`n"
}
