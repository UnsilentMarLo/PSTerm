# The version of PSTerm: one line in src\version.txt, which the build, the release workflow, the About box and the
# installation check all read, so there is one place to change it.

function Get-PSTermVersion {
    <#
    .SYNOPSIS
        The version of this copy of PSTerm (for example 2.0.0), or an empty string when the file is missing.
    #>
    [CmdletBinding()]
    param()
    $here = $PSScriptRoot
    if (-not $here) { $v = Get-Variable -Name PSTermSourceRoot -Scope Global -ErrorAction SilentlyContinue; if ($v) { $here = [string]$v.Value } }
    if (-not $here) { return '' }
    $file = Join-Path $here 'version.txt'
    if (-not (Test-Path -LiteralPath $file)) { return '' }
    $text = ([System.IO.File]::ReadAllText($file)).Trim()
    if ($text -match '^\d+\.\d+\.\d+$') { $text } else { '' }
}

function Get-PSTermSourceFolder {
    <# The src folder. Asked for here, in a file that lies in it: the window's files lie one folder further down
       when loaded one by one, and not when loaded from the joined file. Code loaded without a file name (from a
       share, and in the worker threads) has no folder of its own and is told it in $global:PSTermSourceRoot. #>
    if ($PSScriptRoot) { return $PSScriptRoot }
    $v = Get-Variable -Name PSTermSourceRoot -Scope Global -ErrorAction SilentlyContinue
    if ($v) { [string]$v.Value } else { '' }
}
