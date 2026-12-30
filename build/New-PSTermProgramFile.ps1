<#
.SYNOPSIS
    Join PSTerm's program files into one, src\program.ps1.

.DESCRIPTION
    On a file share every file that is opened takes its time: where one open takes a second, the fifty program
    files PSTerm.ps1 loads are most of a minute or more of a start. A release therefore also carries them joined
    into one file. The single files stay, and are what is edited: the joined file compares their sizes at each
    start and steps aside when one is not the file it was made from. A git checkout has no joined file.

    What is joined, and in which order, is read from the load list in PSTerm.ps1.

.PARAMETER Root
    The folder that holds PSTerm.ps1 and src.

.EXAMPLE
    .\build\New-PSTermProgramFile.ps1 -Root .\dist\PSTerm
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Root)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Root = (Get-Item -LiteralPath $Root).FullName
$source = Join-Path $Root 'src'
$sizes = [ordered]@{}     # name below src -> size of the file the text was taken from
$parts = New-Object System.Collections.Generic.List[string]
$owners = [ordered]@{}    # function name -> the file it comes from

function Add-Part {
    param([string]$Name)
    if ($sizes.Contains($Name)) { return }
    $path = Join-Path $source $Name
    $text = [System.IO.File]::ReadAllText($path) -replace '(?ms)^# SIG # Begin signature block.*\z', ''
    $folder = Split-Path -Parent $Name

    # A file that loads another one (beside itself): that one goes in first, and the line that loads it goes.
    $nested = '(?m)^\. \(Join-Path \$PSScriptRoot ''([^''\\]+\.ps1)''\)[^\r\n]*'
    foreach ($match in [regex]::Matches($text, $nested)) {
        Add-Part -Name $(if ($folder) { Join-Path $folder $match.Groups[1].Value } else { $match.Groups[1].Value })
    }
    $text = [regex]::Replace($text, $nested, '# (joined above: $1)')

    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors)
    if (@($errors).Count) { throw "src\$Name does not parse: $(@($errors)[0].Message)" }
    foreach ($function in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $owners[($function.Name -replace '^(global|script):', '')] = $Name
    }

    $sizes[$Name] = (Get-Item -LiteralPath $path).Length
    $parts.Add("#region joined: $Name`r`n" + (($text -replace "`r?`n", "`r`n").TrimEnd()) + "`r`n#endregion`r`n")
}

# Bootstrap.ps1 is not joined: it loads the compiled core, which has to be there before the rest.
$launcher = [System.IO.File]::ReadAllText((Join-Path $Root 'PSTerm.ps1'))
$names = @([regex]::Matches($launcher, '(?m)^\s*\. \(Get-PSTermProgramScript ''src\\([^'']+\.ps1)''\)') |
    ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -notin 'Bootstrap.ps1', 'program.ps1' })
if ($names.Count -lt 20) { throw "PSTerm.ps1 lists only $($names.Count) program files: the load list was not read." }
foreach ($name in $names) { Add-Part -Name $name }

$quote = { param($value) "'" + ([string]$value).Replace("'", "''") + "'" }
$sizeLines = @($sizes.Keys | ForEach-Object { '        {0} = {1}' -f (& $quote $_), $sizes[$_] })
$ownerLines = @($owners.Keys | ForEach-Object { '    {0} = {1}' -f (& $quote $_), (& $quote $owners[$_]) })
$folders = @($sizes.Keys | ForEach-Object { Split-Path -Parent $_ } | Sort-Object -Unique)
$folderList = @($folders | ForEach-Object { & $quote $_ }) -join ', '

$head = @"
<#
    Made by build\New-PSTermProgramFile.ps1 from the files beside it: do not edit this one.
    PSTerm.ps1 loads it in place of those files, because opening one file is much quicker than opening
    fifty on a slow file share. It steps aside when one of them is no longer the size it was made from.
#>
# Loaded without a file name (from a share), the src folder is what PSTerm.ps1 says it is.
`$here = `$(if (`$PSScriptRoot) { `$PSScriptRoot } else { `$global:PSTermSourceRoot })
`$fits = & {
    `$made = @{
$($sizeLines -join "`r`n")
    }
    `$found = @{}
    foreach (`$folder in $folderList) {
        `$path = `$(if (`$folder) { Join-Path `$here `$folder } else { `$here })
        # One look at the folder gives every size, without opening a file.
        foreach (`$file in (New-Object System.IO.DirectoryInfo `$path).GetFiles('*.ps1')) {
            `$found[`$(if (`$folder) { "`$folder\`$(`$file.Name)" } else { `$file.Name })] = `$file.Length
        }
    }
    foreach (`$name in `$made.Keys) { if (`$found[`$name] -ne `$made[`$name]) { `$script:PSTermProgramStale = `$name; return `$false } }
    `$true
}
if (-not `$fits) { return }

# Which file each function comes from: what a plugin's worker may be given goes by that.
`$script:PSTermProgramFile = `$PSCommandPath
`$script:PSTermProgramSources = @{
$($ownerLines -join "`r`n")
}

"@

# The core's sources in one file as well, for a share: see Copy-PSTermCoreSources.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$coreZip = Join-Path $source 'Core.zip'
if (Test-Path -LiteralPath $coreZip) { Remove-Item -LiteralPath $coreZip -Force }
[System.IO.Compression.ZipFile]::CreateFromDirectory((Join-Path $source 'Core'), $coreZip)

$out = Join-Path $source 'program.ps1'
$text = ($head -replace "`r?`n", "`r`n") + "`r`n" + ($parts -join "`r`n") + "`r`n`$script:PSTermProgramLoaded = `$true`r`n"
[System.IO.File]::WriteAllText($out, $text, (New-Object System.Text.UTF8Encoding $false))

$tokens = $null; $errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($out, [ref]$tokens, [ref]$errors)
if (@($errors).Count) { throw "The joined file does not parse: line $(@($errors)[0].Extent.StartLineNumber): $(@($errors)[0].Message)" }
[pscustomobject]@{ Path = $out; Files = $sizes.Count; Functions = $owners.Count; Bytes = (Get-Item -LiteralPath $out).Length }
