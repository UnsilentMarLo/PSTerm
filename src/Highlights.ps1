<#
.SYNOPSIS
    Keyword highlighting for the terminal: the Cisco preset, and the user's own rules.

.DESCRIPTION
    The terminal paints a few words in colour (down, err-disabled, % Invalid input, error counters
    that are not zero, ...) while it draws a row. Nothing is added to the text itself, so copying,
    searching and logging are unaffected.

    Your own rules go in Profiles\highlights.json, a list that is tried before the preset:

        [ { "pattern": "core-\\d+", "fore": "#6bc7ff" },
          { "pattern": "MAINTENANCE", "fore": "#000000", "back": "#ffd54a", "ignoreCase": false } ]

    Colours are #RRGGBB. A rule with a pattern that is not a valid regular expression is skipped.
#>

Set-StrictMode -Version Latest

function Get-PSTermHighlightPreset {
    <#
    .SYNOPSIS
        The Cisco preset as plain objects (pattern, fore, ignoreCase), in the colours that read well
        on a dark or a light terminal.
    #>
    [CmdletBinding()]
    param([bool]$Dark = $true)

    $red = $(if ($Dark) { '#ff6b6b' } else { '#c62828' })
    $amber = $(if ($Dark) { '#ffb347' } else { '#a85a00' })
    $green = $(if ($Dark) { '#6bd68a' } else { '#1b7f3a' })

    @(
        [pscustomobject]@{ pattern = '% (Invalid input|Incomplete command|Ambiguous command|Unknown command)[^\r\n]*'; fore = $red; ignoreCase = $true }
        [pscustomobject]@{ pattern = '%[A-Z0-9_]+-[0-3]-[A-Z0-9_]+'; fore = $red; ignoreCase = $false }
        [pscustomobject]@{ pattern = '%[A-Z0-9_]+-4-[A-Z0-9_]+'; fore = $amber; ignoreCase = $false }
        [pscustomobject]@{ pattern = '\b(err-disabled|notconnect|administratively down|down)\b'; fore = $red; ignoreCase = $true }
        [pscustomobject]@{ pattern = '\b[1-9]\d* (input errors|CRC|output errors|collisions|late collisions?|runts|giants|overrun|ignored|frame)\b'; fore = $red; ignoreCase = $true }
        [pscustomobject]@{ pattern = '\b(a-)?half\b'; fore = $amber; ignoreCase = $true }
        [pscustomobject]@{ pattern = '\b(connected|line protocol is up)\b'; fore = $green; ignoreCase = $true }
    )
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
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rule)

    $colour = {
        param($text)
        if ($text -and [string]$text -match '^#[0-9a-fA-F]{6}$') { [System.Drawing.ColorTranslator]::FromHtml([string]$text) } else { [System.Drawing.Color]::Empty }
    }
    # (Variable names are not case sensitive: the loop variable must not be called $rule.)
    foreach ($spec in $Rule) {
        $made = New-Object PSTerm.Render.HighlightRule
        $made.Pattern = [string]$spec.pattern
        if ($spec.PSObject.Properties['fore']) { $made.Fore = & $colour $spec.fore }
        if ($spec.PSObject.Properties['back']) { $made.Back = & $colour $spec.back }
        if ($spec.PSObject.Properties['ignoreCase']) { $made.IgnoreCase = [bool]$spec.ignoreCase }
        if ($made.Fore.IsEmpty -and $made.Back.IsEmpty) { continue }
        $made
    }
}

function Get-PSTermHighlightRules {
    <#
    .SYNOPSIS
        Everything the terminal should paint for one tab: the user's rules, then the Cisco preset.
        Nothing at all when highlighting is off.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Settings, [bool]$Dark = $true,
        # A connection or folder that decides for itself; $null = what the settings say.
        $On = $null)

    if ($null -eq $On) { $On = $Settings.PSObject.Properties['highlightKeywords'] -and [bool]$Settings.highlightKeywords }
    if (-not $on) { return @() }
    $own = @(Read-PSTermHighlightFile -Root $Root -WarningAction SilentlyContinue)
    @(ConvertTo-PSTermHighlightRule -Rule @($own + @(Get-PSTermHighlightPreset -Dark $Dark)))
}
