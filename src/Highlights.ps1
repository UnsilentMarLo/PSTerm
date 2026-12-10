<#
.SYNOPSIS
    Keyword highlighting for the terminal: the Cisco preset, and the user's own rules.

.DESCRIPTION
    The terminal paints a few words in colour (down, err-disabled, % Invalid input, error counters
    that are not zero, ...) while it draws a row. Nothing is added to the text itself, so copying,
    searching and logging are unaffected.

    Your own rules go in Profiles\highlights.json, a list that is tried before the preset:

        [ { "pattern": "core-\\d+", "fore": "#6bc7ff" },
          { "pattern": "MAINTENANCE", "fore": "#000000", "back": "#ffd54a", "ignoreCase": false },
          { "pattern": "\\bSTP BLK\\b", "style": "warning" } ]

    Colours are #RRGGBB. A style (problem, warning, bad, caution, good, info) gives colours that suit a dark
    or a light terminal. A rule with a pattern that is not a valid regular expression is skipped.
#>

Set-StrictMode -Version Latest

function Get-PSTermHighlightStyle {
    <#
    .SYNOPSIS
        The colours of a named style, for a dark or a light terminal: problem and warning are backgrounds
        (red and orange, for counters and states that need looking at), bad, caution and good are text.
    #>
    param([string]$Name, [bool]$Dark = $true)
    switch ($Name) {
        'problem' { if ($Dark) { @{ fore = '#ffffff'; back = '#b3261e' } } else { @{ fore = '#ffffff'; back = '#d32f2f' } } }
        'warning' { if ($Dark) { @{ fore = '#000000'; back = '#e8a33d' } } else { @{ fore = '#000000'; back = '#ffb74d' } } }
        'bad' { @{ fore = $(if ($Dark) { '#ff6b6b' } else { '#c62828' }) } }
        'caution' { @{ fore = $(if ($Dark) { '#ffb347' } else { '#a85a00' }) } }
        'good' { @{ fore = $(if ($Dark) { '#6bd68a' } else { '#1b7f3a' }) } }
        'info' { @{ fore = $(if ($Dark) { '#6bc7ff' } else { '#0b62a8' }) } }
        default { $null }
    }
}

function Get-PSTermHighlightPreset {
    <#
    .SYNOPSIS
        The built-in rules for a family of devices (a driver name; '' is Cisco IOS) as plain objects
        (pattern, fore, back, ignoreCase), in colours that read well on a dark or a light terminal.
    .DESCRIPTION
        Counters that are not zero get a background: red for errors (CRC, runts, input errors, ...),
        orange for drops and resets. States get coloured text: down in red, up and connected in green.
    #>
    [CmdletBinding()]
    param([bool]$Dark = $true, [string]$Driver = '')

    # Counters as "<n> <name>" (Cisco, Arista) and as "<name>: <n>" (Junos); n is never 0.
    $before = { param([string[]]$names) '\b[1-9]\d* (' + ($names -join '|') + ')\b' }
    $after = { param([string[]]$names) '\b(' + ($names -join '|') + '): ?[1-9]\d*' }

    $rules = switch -Regex ($Driver) {
        '^juniper' {
            @(
                ,@('^(error|syntax error|unknown command)[^\r\n]*', 'problem', $true)
                ,@('\b(Physical link is Down|Link is Down|down)\b', 'bad', $true)
                ,@((& $after @('Errors', 'Framing errors', 'Runts', 'Giants', 'Policed discards', 'L3 incompletes', 'L2 channel errors', 'L2 mismatch timeouts', 'FIFO errors', 'Resource errors', 'Collisions', 'HS link CRC errors', 'MTU errors', 'CRC/Align errors', 'Code violations', 'Bit errors', 'Errored blocks')), 'problem', $false)
                ,@((& $after @('Drops', 'Bucket drops', 'Aged packets', 'Carrier transitions', 'Input DA rejects', 'Input SA rejects')), 'warning', $false)
                ,@('\bHalf-duplex\b', 'warning', $true)
                ,@('\b(Physical link is Up|Link is Up|up)\b', 'good', $true)
            )
        }
        '^vyos' {
            @(
                ,@('^(Invalid command|Incomplete command|Configuration path)[^\r\n]*', 'problem', $true)
                ,@('\bu/D\b|\bstate DOWN\b|\bNO-CARRIER\b', 'bad', $false)
                ,@('\b(errors|dropped|overruns?|carrier|collisions?) [1-9]\d*', 'warning', $true)
                ,@('\bu/u\b|\bstate UP\b', 'good', $false)
            )
        }
        default {
            # Cisco IOS, IOS XE, NX-OS and ASA, and Arista EOS, which reads the same.
            @(
                ,@('% (Invalid input|Incomplete command|Ambiguous command|Unknown command|Invalid command)[^\r\n]*', 'problem', $true)
                ,@('%[A-Z0-9_]+-[0-3]-[A-Z0-9_]+', 'problem', $false)
                ,@('%[A-Z0-9_]+-4-[A-Z0-9_]+', 'warning', $false)
                ,@('\b(err-disabled|errdisabled|err-disable)\b', 'problem', $true)
                ,@((& $before @('input errors?', 'CRC(/FCS)?', 'frame', 'overrun', 'underruns?', 'runts', 'giants', 'output errors?', 'collisions?', 'late collisions?', 'babbles?', 'lost carrier', 'no carrier', 'alignment', 'symbol', 'abort', 'short frame', 'output buffer failures', 'jabber')), 'problem', $true)
                ,@((& $before @('ignored', 'throttles', 'interface resets', 'deferred', 'input discards?', 'output discards?', 'no buffer', 'unknown protocol drops', 'output buffers swapped out')), 'warning', $true)
                ,@('\b(Total output drops|output drops): [1-9]\d*', 'warning', $true)
                ,@('\bInput queue: \d+/\d+/([1-9]\d*/\d+|\d+/[1-9]\d*)', 'warning', $true)
                ,@('\b(a-)?half(-duplex)?\b', 'warning', $true)
                ,@('\b(notconnect|administratively down|down|disabled)\b', 'bad', $true)
                ,@('\b(connected|line protocol is up|up)\b', 'good', $true)
            )
        }
    }
    foreach ($rule in $rules) {
        $colours = Get-PSTermHighlightStyle -Name $rule[1] -Dark $Dark
        $made = [pscustomobject]@{ pattern = $rule[0]; fore = $colours.fore; ignoreCase = [bool]$rule[2] }
        if ($colours.ContainsKey('back')) { $made | Add-Member -NotePropertyName back -NotePropertyValue $colours.back }
        $made
    }
}

function Read-PSTermHighlightFile {
    <#
    .SYNOPSIS
        The rules in Profiles\highlights.json; nothing when there is no file, and the reason on the
        warning stream when there is one that cannot be read.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)

    $path = [System.IO.Path]::Combine((Get-PSTermProfileFolder -Root $Root), 'highlights.json')
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    try {
        $data = Get-Content -Raw -LiteralPath $path -Encoding UTF8 | ConvertFrom-Json
        @($data | Where-Object { $_ -and $_.PSObject.Properties['pattern'] -and $_.pattern })
    }
    catch {
        Write-Warning "highlights.json could not be read and is ignored: $($_.Exception.Message)"
        @()
    }
}

function ConvertTo-PSTermHighlightRule {
    <#
    .SYNOPSIS
        Plain rule objects -> the terminal's HighlightRule objects. A colour that is not #RRGGBB is left out.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rule, [bool]$Dark = $true)

    $colour = {
        param($text)
        if ($text -and [string]$text -match '^#[0-9a-fA-F]{6}$') { [System.Drawing.ColorTranslator]::FromHtml([string]$text) } else { [System.Drawing.Color]::Empty }
    }
    # (Variable names are not case sensitive: the loop variable must not be called $rule.)
    foreach ($spec in $Rule) {
        $made = New-Object PSTerm.Render.HighlightRule
        $made.Pattern = [string]$spec.pattern
        $style = $(if ($spec.PSObject.Properties['style'] -and $spec.style) { Get-PSTermHighlightStyle -Name ([string]$spec.style).ToLowerInvariant() -Dark $Dark })
        if ($style) { $made.Fore = & $colour $style.fore; if ($style.ContainsKey('back')) { $made.Back = & $colour $style.back } }
        if ($spec.PSObject.Properties['fore'] -and $spec.fore) { $made.Fore = & $colour $spec.fore }
        if ($spec.PSObject.Properties['back'] -and $spec.back) { $made.Back = & $colour $spec.back }
        if ($spec.PSObject.Properties['ignoreCase']) { $made.IgnoreCase = [bool]$spec.ignoreCase }
        if ($made.Fore.IsEmpty -and $made.Back.IsEmpty) { continue }
        $made
    }
}

function Get-PSTermHighlightRules {
    <#
    .SYNOPSIS
        Everything the terminal should paint for one tab: the user's rules, then the preset for the kind of device.
        Nothing at all when highlighting is off.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Settings, [bool]$Dark = $true,
        # A connection or folder that decides for itself; $null = what the settings say.
        $On = $null,
        # The connection's device driver (cisco-ios, juniper-junos, ...); '' is Cisco IOS.
        [string]$Driver = '')

    if ($null -eq $On) { $On = $Settings.PSObject.Properties['highlightKeywords'] -and [bool]$Settings.highlightKeywords }
    if (-not $on) { return @() }
    $own = @(Read-PSTermHighlightFile -Root $Root -WarningAction SilentlyContinue)
    @(ConvertTo-PSTermHighlightRule -Dark $Dark -Rule @($own + @(Get-PSTermHighlightPreset -Dark $Dark -Driver $Driver)))
}
