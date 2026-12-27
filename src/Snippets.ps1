<#
.SYNOPSIS
    Snippets: named blocks of commands with {{variables}}, sent to the active tab on request.

.DESCRIPTION
    A snippet is text, one command per line, in which {{name}} marks a value that is asked for when
    the snippet is used - for example the host name and management address of a switch that has just
    come out of its box:

        hostname {{hostname}}
        interface Vlan1
         ip address {{address}} {{mask}}

    Substitution is plain text replacement. A value is never evaluated, a value that holds a line
    break or any other control character is refused (it would add commands the preview did not show),
    and a variable with no value is an error rather than an empty string. {{name}} and {{host}} are
    filled in from the connection of the tab the snippet is sent to.

    Snippets are kept in snippets.json in the profile folder (Profiles).
#>

Set-StrictMode -Version Latest

$script:PSTermSnippetVariable = '\{\{\s*([A-Za-z][A-Za-z0-9_-]*)\s*\}\}'

function Get-PSTermSnippetVariables {
    <#
    .SYNOPSIS
        The distinct variable names a snippet uses, in the order they first appear.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)

    $seen = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    foreach ($m in [regex]::Matches($Text, $script:PSTermSnippetVariable)) {
        $name = $m.Groups[1].Value
        if (-not ($seen | Where-Object { $_ -eq $name })) { $seen.Add($name) }
    }
    @($seen)
}

function Expand-PSTermSnippet {
    <#
    .SYNOPSIS
        The snippet's text with every {{variable}} replaced by its value.
    .PARAMETER Value
        Values by variable name (names are not case sensitive).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [hashtable]$Value = @{})

    $values = @{}
    foreach ($key in $Value.Keys) { $values[([string]$key).ToLowerInvariant()] = $Value[$key] }

    foreach ($name in (Get-PSTermSnippetVariables -Text $Text)) {
        $k = $name.ToLowerInvariant()
        if (-not $values.ContainsKey($k) -or $null -eq $values[$k] -or [string]$values[$k] -eq '') {
            throw "The variable '$name' has no value."
        }
        if ([string]$values[$k] -match '[\x00-\x1f\x7f]') {
            throw "The value of '$name' contains a line break or another control character, which is not allowed."
        }
    }

    # One pass over the text: a value is never searched for further variables.
    [regex]::Replace($Text, $script:PSTermSnippetVariable, { param($m) [string]$values[$m.Groups[1].Value.ToLowerInvariant()] })
}

function ConvertTo-PSTermSnippetLines {
    <#
    .SYNOPSIS
        The lines to send: trailing blanks removed, empty lines and comment lines (starting with !) dropped.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    @(($Text -split "`r`n|`n|`r") | ForEach-Object { $_.TrimEnd() } | Where-Object { $_.Trim() -and -not $_.TrimStart().StartsWith('!') })
}

function Get-PSTermSnippetPath {
    param([Parameter(Mandatory)][string]$Root)
    [System.IO.Path]::Combine((Get-PSTermProfileFolder -Root $Root), 'snippets.json')
}

function New-PSTermSampleSnippets {
    $samples = @(
        [pscustomobject]@{ id = ''; name = 'Show interface status'; text = "terminal length 0`nshow interfaces status" }
        [pscustomobject]@{ id = ''; name = 'Day 0: name and management address'; text = "! A switch out of its box: a name and an address to reach it by.`nhostname {{hostname}}`ninterface Vlan1`n ip address {{address}} {{mask}}`n no shutdown`nexit`nip default-gateway {{gateway}}" }
        [pscustomobject]@{ id = ''; name = 'Label this connection'; text = "! {{name}} ({{host}})" }
    )
    # The same id each time they are asked for (and on a Mac): a button or a key can be put on an example
    # before there is a snippets.json.
    foreach ($sample in $samples) { $sample.id = Get-PSTermContentId -Text "$($sample.name)`n$($sample.text)`n1" }
    $samples
}

function Get-PSTermPinnedSnippets {
    <# The snippets that have a button on the bar, in the order of the buttons. -Pinned: the ids from the settings. #>
    param([AllowEmptyCollection()][AllowNull()][object[]]$Snippet, [AllowEmptyCollection()][AllowNull()][object[]]$Pinned)

    $taken = @{}
    foreach ($id in @($Pinned)) {
        if (-not $id -or $taken.ContainsKey([string]$id)) { continue }
        $taken[[string]$id] = $true
        $one = @($Snippet | Where-Object { $_ -and $_.id -eq $id }) | Select-Object -First 1
        if ($one) { $one }
    }
}

function Edit-PSTermSnippetPins {
    <#
    .SYNOPSIS
        The ids of the buttons after pinning, unpinning or moving one. -Existing: the ids of the snippets there
        are, so that a button moves past one whose snippet is not there (that one's pin is kept).
    #>
    param(
        [AllowEmptyCollection()][AllowNull()][object[]]$Pinned,
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][ValidateSet('Pin', 'Unpin', 'Left', 'Right')][string]$Action,
        [AllowEmptyCollection()][AllowNull()][object[]]$Existing
    )

    $list = @($Pinned | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique)
    switch ($Action) {
        'Pin'   { if ($list -notcontains $Id) { $list += $Id } }
        'Unpin' { $list = @($list | Where-Object { $_ -ne $Id }) }
        default {
            $shown = @($list | Where-Object { -not $Existing -or @($Existing) -contains $_ })
            $at = [Array]::IndexOf([string[]]$shown, $Id)
            $to = $at + $(if ($Action -eq 'Left') { -1 } else { 1 })
            if ($at -ge 0 -and $to -ge 0 -and $to -lt $shown.Count) {
                $a = [Array]::IndexOf([string[]]$list, $Id)
                $b = [Array]::IndexOf([string[]]$list, [string]$shown[$to])
                $list[$a] = [string]$shown[$to]
                $list[$b] = $Id
            }
        }
    }
    $list
}

function Import-PSTermSnippets {
    <#
    .SYNOPSIS
        The saved snippets (a few examples the first time). A file that cannot be read is kept aside and
        the examples are used, so the next save cannot destroy it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)

    $path = Get-PSTermSnippetPath -Root $Root
    if (-not (Test-Path -LiteralPath $path)) { return @(New-PSTermSampleSnippets) }
    try { $raw = Read-PSTermFileText -Path $path }
    catch {
        Write-Warning "snippets.json could not be opened: $($_.Exception.Message)"
        return @(New-PSTermSampleSnippets)
    }
    try {
        if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
        @(ConvertFrom-PSTermSnippetText -Text $raw)
    }
    catch {
        $kept = Keep-PSTermUnreadableFile -Path $path
        Write-Warning "snippets.json could not be read ($($_.Exception.Message))$(if ($kept) { "; it was kept as '$kept'" })."
        @(New-PSTermSampleSnippets)
    }
}

function ConvertFrom-PSTermSnippetText {
    <# The snippets in a snippets.json text. One without an id gets the same one every time it is read. #>
    param([Parameter(Mandatory)][string]$Text)
    $data = $Text | ConvertFrom-Json
    $seen = @{}
    foreach ($entry in @($data | Where-Object { $_ -and $_.PSObject.Properties['name'] -and $_.PSObject.Properties['text'] })) {
        $id = $(if ($entry.PSObject.Properties['id']) { [string]$entry.id } else { '' })
        if (-not $id) {
            $content = "$($entry.name)`n$($entry.text)"
            $seen[$content] = 1 + [int]$seen[$content]
            $id = Get-PSTermContentId -Text "$content`n$($seen[$content])"
        }
        [pscustomobject]@{ id = $id; name = [string]$entry.name; text = [string]$entry.text }
    }
}

function Save-PSTermSnippets {
    <#
    .SYNOPSIS
        Save the snippets. With -Base (the list as the caller read it), what another PC on the same folder
        saved since then is kept, and the list as written is returned.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Snippet, [AllowEmptyCollection()][object[]]$Base)
    $path = Get-PSTermSnippetPath -Root $Root
    $lock = Lock-PSTermFile -Path $path
    try {
        $list = @($Snippet)
        if ($PSBoundParameters.ContainsKey('Base') -and (Test-Path -LiteralPath $path)) {
            # Read strictly: the examples that stand in for an unreadable file must not be merged with.
            $text = Read-PSTermFileText -Path $path
            if (-not [string]::IsNullOrWhiteSpace($text)) {
                try {
                    $theirs = @(ConvertFrom-PSTermSnippetText -Text $text)
                    $list = Merge-PSTermRecords -Base @($Base) -Mine $list -Theirs $theirs -Key 'id'
                }
                catch { [void](Keep-PSTermUnreadableFile -Path $path) }
            }
        }
        Write-PSTermFileAtomic -Path $path -Text (ConvertTo-Json -InputObject @($list) -Depth 4)
        if ($PSBoundParameters.ContainsKey('Base')) { $list }
    }
    finally { if ($lock) { $lock.Dispose() } }
}
