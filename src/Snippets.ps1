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
    @(
        [pscustomobject]@{ id = [guid]::NewGuid().ToString('N'); name = 'Show interface status'; text = "terminal length 0`nshow interfaces status" }
        [pscustomobject]@{ id = [guid]::NewGuid().ToString('N'); name = 'Day 0: name and management address'; text = "! A switch out of its box: a name and an address to reach it by.`nhostname {{hostname}}`ninterface Vlan1`n ip address {{address}} {{mask}}`n no shutdown`nexit`nip default-gateway {{gateway}}" }
        [pscustomobject]@{ id = [guid]::NewGuid().ToString('N'); name = 'Label this connection'; text = "! {{name}} ({{host}})" }
    )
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
    try {
        $raw = Get-Content -Raw -LiteralPath $path -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
        $data = $raw | ConvertFrom-Json
        @($data | Where-Object { $_ -and $_.PSObject.Properties['name'] -and $_.PSObject.Properties['text'] } | ForEach-Object {
            [pscustomobject]@{
                id   = $(if ($_.PSObject.Properties['id'] -and $_.id) { [string]$_.id } else { [guid]::NewGuid().ToString('N') })
                name = [string]$_.name
                text = [string]$_.text
            }
        })
    }
    catch {
        $kept = Keep-PSTermUnreadableFile -Path $path
        Write-Warning "snippets.json could not be read ($($_.Exception.Message))$(if ($kept) { "; it was kept as '$kept'" })."
        @(New-PSTermSampleSnippets)
    }
}

function Save-PSTermSnippets {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Snippet)
    $json = ConvertTo-Json -InputObject @($Snippet) -Depth 4
    Write-PSTermFileAtomic -Path (Get-PSTermSnippetPath -Root $Root) -Text $json
}
