# A TextFSM interpreter, so that the output of a show command can become a table. TextFSM is the template language the
# ntc-templates project (about 980 templates for Cisco, Juniper, Arista, HP, Fortinet, Palo Alto and many more) is
# written in; Netmiko, Ansible and Nornir use the same templates. The templates are shipped packed in Templates\ntc\ntc.zip
# (see the NOTICE there) and are only read, never downloaded.
#
# Supported: Value lines with the options Filldown, Fillup, Required, List and Key; states with rules; the line
# operations Next, Continue and Error; the record operations Record, NoRecord, Clear and Clearall; the states Start,
# End and EOF; ${Name} and $$ in rule patterns; Python's (?P<name>...) group syntax (rewritten for .NET).
# Not supported: the Python-only regular expression constructs that .NET does not have (the shipped templates use none).
#
# Matching uses a timeout, like the rest of PSTerm, so a template cannot hang on a long output.

# Plugins run these functions in worker threads that do not have this file's variables, so nothing here keeps state in
# a variable defined at the top of the file: the timeout is a function and the caches are made when first needed.
function Get-PSTermTextFsmTimeout { [TimeSpan]::FromSeconds(1) }

function Get-PSTermTextFsmCache {
    param([Parameter(Mandatory)][string]$Name)
    $v = Get-Variable -Name $Name -Scope Script -ErrorAction SilentlyContinue
    if (-not $v) { Set-Variable -Name $Name -Scope Script -Value @{}; $v = Get-Variable -Name $Name -Scope Script }
    $v.Value
}

function Get-PSTermTextFsmFolder {
    <#
    .SYNOPSIS
        The folder with the bundled templates (and their index file). A Templates\ntc folder next to PSTerm.ps1 (-Root)
        is looked at first, so templates can be added or replaced there.
    #>
    [CmdletBinding()]
    param([string]$Root)
    $candidates = @()
    if ($Root) { $candidates += (Join-Path $Root 'Templates\ntc') }
    # A plugin runs this in a worker thread, where the function has no file: the host leaves the src folder in a variable.
    $here = $PSScriptRoot
    if (-not $here) { $v = Get-Variable -Name PSTermSourceRoot -Scope Global -ErrorAction SilentlyContinue; if ($v) { $here = [string]$v.Value } }
    if ($here) { $candidates += (Join-Path $here 'Templates\ntc') }
    foreach ($c in $candidates) { if (Test-Path -LiteralPath $c -PathType Container) { return $c } }
    $null
}

function ConvertTo-PSTermTextFsmTemplate {
    <#
    .SYNOPSIS
        Read the text of a TextFSM template. The result is what ConvertFrom-PSTermTextFsm -Template takes.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)

    $values = New-Object System.Collections.ArrayList
    $byName = @{}
    $lines = @($Text -split "\r?\n")
    $i = 0
    $n = $lines.Count

    while ($i -lt $n) {
        $line = $lines[$i]
        if ($line -match '^\s*$' -or $line -match '^\s*#') { $i++; continue }
        if ($line -notmatch '^Value\s') { break }
        $m = [regex]::Match($line, '^Value\s+(?:(\S+)\s+)?(\w+)\s+(\(.*\))\s*$')
        if (-not $m.Success) { throw "Template line $($i + 1): not a valid Value line: $line" }
        $options = @()
        if ($m.Groups[1].Success) { $options = @($m.Groups[1].Value -split ',') }
        foreach ($o in $options) {
            if ($o -notin 'Filldown', 'Fillup', 'Required', 'List', 'Key') { throw "Template line $($i + 1): unknown Value option '$o'" }
        }
        $name = $m.Groups[2].Value
        if ($byName.ContainsKey($name)) { throw "Template line $($i + 1): the Value '$name' is defined twice" }
        $pattern = $m.Groups[3].Value -replace '\(\?P<', '(?<'
        $sub = @([regex]::Matches($pattern.Substring(1), '\(\?<(\w+)>') | ForEach-Object { $_.Groups[1].Value })
        $v = [pscustomobject]@{
            Name = $name; Pattern = $pattern; Filldown = ($options -contains 'Filldown'); Fillup = ($options -contains 'Fillup')
            Required = ($options -contains 'Required'); List = ($options -contains 'List'); Key = ($options -contains 'Key')
            SubNames = $sub; Index = $values.Count
        }
        [void]$values.Add($v)
        $byName[$name] = $v
        $i++
    }
    if ($values.Count -eq 0) { throw 'The template defines no Value.' }

    $states = [ordered]@{}
    $current = $null
    for (; $i -lt $n; $i++) {
        $line = $lines[$i]
        if ($line -match '^\s*$') { $current = $null; continue }
        if ($line -match '^\s*#') { continue }
        if ($line -match '^\S') {
            $name = $line.Trim()
            if ($name -notmatch '^\w+$') { throw "Template line $($i + 1): not a state name: $line" }
            if ($states.Contains($name)) { throw "Template line $($i + 1): the state '$name' is defined twice" }
            $current = New-Object System.Collections.ArrayList
            $states[$name] = $current
            continue
        }
        if ($null -eq $current) { throw "Template line $($i + 1): a rule outside a state: $line" }
        $body = $line.Trim()
        $action = ''
        $am = [regex]::Match($body, '^(.*)\s->(.*)$')
        if ($am.Success) { $body = $am.Groups[1].Value.TrimEnd(); $action = $am.Groups[2].Value.Trim() }

        $lineOp = 'Next'; $recordOp = ''; $newState = ''; $message = ''
        if ($action) {
            if ($action -match '^Error(?:\s+(.*))?$') { $lineOp = 'Error'; if ($Matches[1]) { $message = $Matches[1].Trim('"', "'") } }
            else {
                $tokens = @($action -split '\s+')
                $first = $tokens[0]
                $rest = @($tokens | Select-Object -Skip 1)
                if ($first -match '^(Continue|Next)(?:\.(Clear|Clearall|Record|NoRecord))?$') {
                    $lineOp = $Matches[1]; if ($Matches[2]) { $recordOp = $Matches[2] }
                    if ($rest.Count -gt 0) { $newState = $rest[0] }
                }
                elseif ($first -match '^(Clear|Clearall|Record|NoRecord)$') {
                    $recordOp = $first
                    if ($rest.Count -gt 0) { $newState = $rest[0] }
                }
                else { $newState = $first }
            }
        }
        if ($lineOp -eq 'Continue' -and $newState) { throw "Template line $($i + 1): Continue cannot change the state" }

        # ${Name} -> the named group, $$ -> $, as Python's string.Template does it.
        $used = New-Object System.Collections.ArrayList
        $pattern = [regex]::Replace($body, '\$(?:(\$)|\{(\w+)\}|(\w+))', [System.Text.RegularExpressions.MatchEvaluator] {
                param($mm)
                if ($mm.Groups[1].Success) { return '$' }
                $vn = if ($mm.Groups[2].Success) { $mm.Groups[2].Value } else { $mm.Groups[3].Value }
                if (-not $byName.ContainsKey($vn)) { throw "Template line $($i + 1): the rule uses the unknown Value '$vn'" }
                $p = $byName[$vn].Pattern
                [void]$used.Add($vn)
                '(?<' + $vn + '>' + $p.Substring(1)
            })
        $pattern = $pattern -replace '\(\?P<', '(?<' -replace '\(\?P=(\w+)\)', '\k<$1>'
        # Python reads {,4} as {0,4}; .NET would take it literally.
        $pattern = $pattern -replace '(?<!\\)\{,(\d+)\}', '{0,$1}'
        try { $rx = New-Object System.Text.RegularExpressions.Regex(('\A(?:' + $pattern + ')'), [System.Text.RegularExpressions.RegexOptions]::None, (Get-PSTermTextFsmTimeout)) }
        catch { throw "Template line $($i + 1): the pattern is not valid here: $($_.Exception.Message)" }
        [void]$current.Add([pscustomobject]@{ Regex = $rx; LineOp = $lineOp; RecordOp = $recordOp; NewState = $newState; Message = $message; Text = $body; Used = @($used | Select-Object -Unique) })
    }

    if (-not $states.Contains('Start')) { throw 'The template has no Start state.' }
    foreach ($s in $states.Keys) {
        if ($s -eq 'End' -and $states[$s].Count -gt 0) { throw 'The End state must not have rules.' }
        foreach ($r in $states[$s]) {
            if ($r.NewState -and $r.NewState -notin 'End', 'EOF' -and -not $states.Contains($r.NewState)) {
                throw "The state '$s' goes to the unknown state '$($r.NewState)'."
            }
        }
    }
    [pscustomobject]@{ Values = @($values); States = $states }
}

function Clear-PSTermTextFsmRecord {
    param($Ctx, [switch]$All)
    foreach ($v in $Ctx.Values) {
        if ($v.Filldown -and -not $All) { continue }
        $Ctx.Cur[$v.Index] = $(if ($v.List) { New-Object System.Collections.ArrayList } else { $null })
    }
}

function Test-PSTermTextFsmEmpty { param($x) ($null -eq $x) -or ($x -is [System.Collections.ArrayList] -and $x.Count -eq 0) -or ($x -is [string] -and $x -eq '') }

function Add-PSTermTextFsmRecord {
    param($Ctx)
    $values = $Ctx.Values
    foreach ($v in $values) {
        if ($v.Required -and (Test-PSTermTextFsmEmpty $Ctx.Cur[$v.Index])) { Clear-PSTermTextFsmRecord $Ctx; return }
    }
    $rec = New-Object object[] $values.Count
    $empty = 0
    foreach ($v in $values) {
        $x = $Ctx.Cur[$v.Index]
        if ($x -is [System.Collections.ArrayList]) {
            if ($x.Count -eq 0) { $empty++ }
            $rec[$v.Index] = $x.ToArray()
        }
        elseif ($null -eq $x) { $empty++; $rec[$v.Index] = '' }
        else { $rec[$v.Index] = $x }
    }
    if ($empty -eq $values.Count) { Clear-PSTermTextFsmRecord $Ctx; return }
    [void]$Ctx.Rows.Add($rec)
    Clear-PSTermTextFsmRecord $Ctx
}

function Get-PSTermTextFsmTemplate {
    <#
    .SYNOPSIS
        Read a template file (and keep the result until the file changes).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $source = Get-PSTermTextFsmSource -Path $Path
    $cache = Get-PSTermTextFsmCache -Name PSTermTextFsmCache
    $hit = $cache[$source.Path]
    if ($hit -and $hit.Stamp -eq $source.Stamp) { return $hit.Template }
    $template = ConvertTo-PSTermTextFsmTemplate -Text (Read-PSTermTextFsmFile -Path $source.Path)
    $cache[$source.Path] = @{ Stamp = $source.Stamp; Template = $template }
    $template
}

# The bundled templates are packed into ntc.zip: almost a thousand small files made copying, moving and updating
# PSTerm slow, above all on a share. A template or index is still named by the path it would have in that folder
# (...\Templates\ntc\cisco_ios_show_version.textfsm); a file that is really there is used before the packed one.
function Get-PSTermTextFsmArchive {
    <# The files packed in a folder's ntc.zip as name -> text, read in one go and kept; nothing without that file. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Folder)
    if (-not $Folder) { return $null }
    $zip = New-Object System.IO.FileInfo ([System.IO.Path]::Combine($Folder, 'ntc.zip'))
    if (-not $zip.Exists) { return $null }
    $cache = Get-PSTermTextFsmCache -Name PSTermTextFsmArchiveCache
    $stamp = "$($zip.LastWriteTimeUtc.Ticks)|$($zip.Length)"
    $hit = $cache[$zip.FullName]
    if ($hit -and $hit.Stamp -eq $stamp) { return $hit }
    if (-not ('System.IO.Compression.ZipArchive' -as [type])) { Add-Type -AssemblyName System.IO.Compression }
    $files = @{}
    $memory = New-Object System.IO.MemoryStream (, [System.IO.File]::ReadAllBytes($zip.FullName))
    $archive = New-Object System.IO.Compression.ZipArchive ($memory, [System.IO.Compression.ZipArchiveMode]::Read)
    try {
        foreach ($entry in $archive.Entries) {
            $reader = New-Object System.IO.StreamReader ($entry.Open())
            try { $files[$entry.FullName] = $reader.ReadToEnd() } finally { $reader.Dispose() }
        }
    }
    finally { $archive.Dispose() }
    $hit = @{ Stamp = $stamp; Files = $files }
    $cache[$zip.FullName] = $hit
    $hit
}

function Get-PSTermTextFsmSource {
    <#
    .SYNOPSIS
        Where a template or index file comes from: its full path and a stamp that changes when it does. Nothing when
        there is no such file, neither on its own nor packed.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $file = New-Object System.IO.FileInfo $full
    if ($file.Exists) { return @{ Path = $full; Stamp = [string]$file.LastWriteTimeUtc.Ticks } }
    $packed = Get-PSTermTextFsmArchive -Folder ([System.IO.Path]::GetDirectoryName($full))
    if ($packed -and $packed.Files.ContainsKey([System.IO.Path]::GetFileName($full))) { return @{ Path = $full; Stamp = $packed.Stamp } }
    $null
}

function Test-PSTermTextFsmFile {
    param([Parameter(Mandatory)][string]$Path)
    $null -ne (Get-PSTermTextFsmSource -Path $Path)
}

function Read-PSTermTextFsmFile {
    <# The text of a template or index file, from the file itself or from the ntc.zip of its folder. #>
    param([Parameter(Mandatory)][string]$Path)
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ([System.IO.File]::Exists($full)) { return [System.IO.File]::ReadAllText($full) }
    $packed = Get-PSTermTextFsmArchive -Folder ([System.IO.Path]::GetDirectoryName($full))
    $name = [System.IO.Path]::GetFileName($full)
    if (-not $packed -or -not $packed.Files.ContainsKey($name)) { throw "There is no template file '$full'." }
    $packed.Files[$name]
}

function Remove-PSTermLooseTemplates {
    <#
    .SYNOPSIS
        An update only adds and replaces files, so the single template files of an older version stay behind the new
        ntc.zip. Take them away: only the ones that are packed in it, and only in the src folder. Returns how many.
    #>
    param([Parameter(Mandatory)][string]$Root)
    try {
        $folder = [System.IO.Path]::Combine($Root, 'src\Templates\ntc')
        # One look on every start; the rest only once, after an update.
        if (-not [System.IO.File]::Exists([System.IO.Path]::Combine($folder, 'index'))) { return 0 }
        if (Test-Path -LiteralPath (Join-Path $Root '.git')) { return 0 }    # a clone is git's to tidy
        $packed = Get-PSTermTextFsmArchive -Folder $folder
        if (-not $packed) { return 0 }
        $removed = 0
        # The index last: while it is there, the next start carries on with what is left.
        foreach ($name in @($packed.Files.Keys | Where-Object { $_ -ne 'index' }) + 'index') {
            $path = [System.IO.Path]::Combine($folder, $name)
            if (-not [System.IO.File]::Exists($path)) { continue }
            [System.IO.File]::Delete($path)    # a folder this user cannot change ends it at the first file
            $removed++
        }
        $removed
    }
    catch { 0 }
}

function ConvertFrom-PSTermTextFsm {
    <#
    .SYNOPSIS
        Parse text (the output of a command) with a TextFSM template into one object per record.
    .DESCRIPTION
        The properties are the template's Value names (as the template writes them, usually in capitals; property names
        are not case-sensitive in PowerShell). A List value is an array. A template that does not match leaves the result
        empty; that is not an error, because it is how "not this kind of output" shows up.
    .EXAMPLE
        ConvertFrom-PSTermTextFsm -TemplatePath .\cisco_ios_show_version.textfsm -Text $r.Text
    .EXAMPLE
        $t = ConvertTo-PSTermTextFsmTemplate (Get-Content -Raw $file); ConvertFrom-PSTermTextFsm -Template $t -Text $text
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path')][string]$TemplatePath,
        [Parameter(Mandatory, ParameterSetName = 'Text')][string]$TemplateText,
        [Parameter(Mandatory, ParameterSetName = 'Object')]$Template,
        [Parameter(Mandatory)][AllowEmptyString()][AllowNull()][string[]]$Text,
        # Property names in lower case, as Netmiko gives them.
        [switch]$Lowercase
    )
    if ($PSCmdlet.ParameterSetName -eq 'Path') { $Template = Get-PSTermTextFsmTemplate -Path $TemplatePath }
    elseif ($PSCmdlet.ParameterSetName -eq 'Text') { $Template = ConvertTo-PSTermTextFsmTemplate -Text $TemplateText }

    $lines = New-Object System.Collections.Generic.List[string]
    # Split like Python's splitlines: a final line break does not make one more (empty) line.
    foreach ($chunk in $Text) {
        if ($null -eq $chunk -or $chunk -eq '') { continue }
        $parts = @($chunk -split "\r\n|\n|\r")
        $count = $parts.Count
        if ($count -gt 0 -and $parts[$count - 1] -eq '') { $count-- }
        for ($k = 0; $k -lt $count; $k++) { $lines.Add($parts[$k]) }
    }

    $values = $Template.Values
    $states = $Template.States
    $byName = @{}
    foreach ($v in $values) { $byName[$v.Name] = $v }
    $ctx = @{ Values = $values; Cur = (New-Object object[] $values.Count); Rows = (New-Object System.Collections.ArrayList) }
    Clear-PSTermTextFsmRecord $ctx -All
    $stateName = 'Start'
    $slow = @{}

    foreach ($line in $lines) {
        if ($stateName -eq 'End' -or $stateName -eq 'EOF') { break }
        foreach ($rule in $states[$stateName]) {
            if ($slow.ContainsKey($rule.Text)) { continue }
            # A rule that gets stuck on a line (some templates have nested quantifiers, which the .NET Framework of Windows
            # PowerShell backtracks over for ever) counts as "does not match", and is not tried again in this run.
            try { $m = $rule.Regex.Match($line) }
            catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $slow[$rule.Text] = $true; continue }
            if (-not $m.Success) { continue }
            # Every Value the rule names is assigned, as Python's TextFSM does it: one that did not take part in the match
            # (an optional group) becomes empty, in a List an empty entry is added.
            foreach ($vn in $rule.Used) {
                $v = $byName[$vn]
                $g = $m.Groups[$vn]
                $val = $(if ($g.Success) { $g.Value } else { '' })
                if ($v.List) {
                    if ($v.SubNames.Count -gt 0) {
                        $d = [ordered]@{}
                        foreach ($sn in $v.SubNames) { $sg = $m.Groups[$sn]; $d[$sn] = $(if ($sg.Success) { $sg.Value } else { '' }) }
                        [void]$ctx.Cur[$v.Index].Add([pscustomobject]$d)
                    }
                    else { [void]$ctx.Cur[$v.Index].Add($val) }
                }
                else {
                    $ctx.Cur[$v.Index] = $(if ($g.Success) { $val } else { $null })
                    if ($v.Fillup -and $val -ne '') {
                        # Fillup: copy the value up the finished rows until one that has this column filled.
                        for ($r = $ctx.Rows.Count - 1; $r -ge 0; $r--) {
                            $prev = $ctx.Rows[$r][$v.Index]
                            if ($prev -is [string] -and $prev -eq '') { $ctx.Rows[$r][$v.Index] = $val } else { break }
                        }
                    }
                }
            }
            switch ($rule.RecordOp) {
                'Record' { Add-PSTermTextFsmRecord $ctx }
                'Clear' { Clear-PSTermTextFsmRecord $ctx }
                'Clearall' { Clear-PSTermTextFsmRecord $ctx -All }
            }
            if ($rule.LineOp -eq 'Error') {
                if ($rule.Message) { throw "The template stopped on this line (state $stateName): $($rule.Message): $line" }
                throw "The template stopped on this line (state $stateName): $line"
            }
            if ($rule.NewState) { $stateName = $rule.NewState }
            if ($rule.LineOp -ne 'Continue') { break }
        }
    }
    # What is left at the end of the text is a record too, unless the template says what to do (an EOF state) or ended.
    if ($stateName -ne 'End' -and -not $states.Contains('EOF')) { Add-PSTermTextFsmRecord $ctx }

    $names = @($values | ForEach-Object { if ($Lowercase) { $_.Name.ToLowerInvariant() } else { $_.Name } })
    foreach ($row in $ctx.Rows) {
        $o = [ordered]@{}
        for ($k = 0; $k -lt $names.Count; $k++) { $o[$names[$k]] = $row[$k] }
        [pscustomobject]$o
    }
}

function ConvertFrom-PSTermTextFsmSet {
    <#
    .SYNOPSIS
        Parse text with several templates and put the results side by side: the first template gives the rows, every
        further one adds columns to the rows that have the same Key values (or, when it has no Key, to the rows in the
        same order). This is how the index of ntc-templates combines templates (a:b:c).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$TemplatePath,
        [Parameter(Mandatory)][AllowEmptyString()][AllowNull()][string[]]$Text,
        [switch]$Lowercase
    )
    $rows = @(ConvertFrom-PSTermTextFsm -TemplatePath $TemplatePath[0] -Text $Text -Lowercase:$Lowercase)
    for ($t = 1; $t -lt $TemplatePath.Count; $t++) {
        $template = Get-PSTermTextFsmTemplate -Path $TemplatePath[$t]
        $more = @(ConvertFrom-PSTermTextFsm -Template $template -Text $Text -Lowercase:$Lowercase)
        if ($more.Count -eq 0) { continue }
        $keys = @($template.Values | Where-Object { $_.Key } | ForEach-Object { if ($Lowercase) { $_.Name.ToLowerInvariant() } else { $_.Name } })
        $extra = @($more[0].PSObject.Properties.Name | Where-Object { -not ($rows.Count -gt 0 -and $rows[0].PSObject.Properties[$_]) })
        for ($r = 0; $r -lt $rows.Count; $r++) {
            $source = $null
            if ($keys.Count -eq 0) { if ($r -lt $more.Count) { $source = $more[$r] } }
            else {
                foreach ($candidate in $more) {
                    $same = $true
                    foreach ($k in $keys) { if ([string]$rows[$r].$k -ne [string]$candidate.$k) { $same = $false; break } }
                    if ($same) { $source = $candidate; break }
                }
            }
            foreach ($c in $extra) { Add-Member -InputObject $rows[$r] -NotePropertyName $c -NotePropertyValue $(if ($source) { $source.$c } else { '' }) -Force }
        }
    }
    $rows
}

function Get-PSTermTextFsmIndex {
    <#
    .SYNOPSIS
        Read the index file of a template folder: which template parses which command on which platform.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Folder)
    $source = Get-PSTermTextFsmSource -Path (Join-Path $Folder 'index')
    if (-not $source) { return @() }
    $file = $source.Path
    $stamp = $source.Stamp
    $cache = Get-PSTermTextFsmCache -Name PSTermTextFsmIndexCache
    $hit = $cache[$file]
    if ($hit -and $hit.Stamp -eq $stamp) { return $hit.Rows }
    $rows = New-Object System.Collections.ArrayList
    $header = $true
    foreach ($line in ((Read-PSTermTextFsmFile -Path $file) -split "\r?\n")) {
        if ($line -match '^\s*(#|$)') { continue }
        if ($header) { $header = $false; continue }
        $f = @($line -split ',\s*', 4)
        if ($f.Count -lt 4) { continue }
        # abc[[xyz]] is a command that may be shortened: abc(x(y(z)?)?)?
        $command = [regex]::Replace($f[3].Trim(), '\[\[(.+?)\]\]', [System.Text.RegularExpressions.MatchEvaluator] {
                param($mm)
                $word = $mm.Groups[1].Value
                '(' + (($word.ToCharArray() | ForEach-Object { [string]$_ }) -join '(') + (')?' * $word.Length)
            })
        try {
            $rx = @{
                Host = New-Object System.Text.RegularExpressions.Regex(('\A(?:' + $f[1].Trim() + ')'), 'IgnoreCase', (Get-PSTermTextFsmTimeout))
                Platform = New-Object System.Text.RegularExpressions.Regex(('\A(?:' + $f[2].Trim() + ')'), 'IgnoreCase', (Get-PSTermTextFsmTimeout))
                Command = New-Object System.Text.RegularExpressions.Regex(('\A(?:' + $command + ')'), 'IgnoreCase', (Get-PSTermTextFsmTimeout))
            }
        }
        catch { continue }
        [void]$rows.Add([pscustomobject]@{ Templates = @($f[0].Trim() -split ':');  Platform = $f[2].Trim(); HostRegex = $rx.Host; PlatformRegex = $rx.Platform; CommandRegex = $rx.Command })
    }
    $cache[$file] = @{ Stamp = $stamp; Rows = $rows }
    $rows
}

function Find-PSTermTextFsmTemplate {
    <#
    .SYNOPSIS
        The template that parses a command on a platform, or nothing.
    .DESCRIPTION
        Platform is the ntc-templates name (cisco_ios, cisco_nxos, juniper_junos, arista_eos, ...); a driver names its
        platform in its JSON file. The command may be abbreviated the way the device accepts it ("sh ver").
    .OUTPUTS
        The full path of the template file; several paths when the index says that more than one template is needed (the
        first gives the rows, the others add columns to them: see ConvertFrom-PSTermTextFsmSet).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Platform,
        [Parameter(Mandatory)][string]$Command,
        [string]$Hostname = '',
        [string]$Root,
        [string]$Folder
    )
    if (-not $Folder) { $Folder = Get-PSTermTextFsmFolder -Root $Root }
    if (-not $Folder) { return $null }
    $cmd = ($Command.Trim() -replace '\s+', ' ')
    foreach ($row in (Get-PSTermTextFsmIndex -Folder $Folder)) {
        try {
            if (-not $row.PlatformRegex.IsMatch($Platform)) { continue }
            if (-not $row.CommandRegex.IsMatch($cmd)) { continue }
            if ($Hostname -and -not $row.HostRegex.IsMatch($Hostname)) { continue }
        }
        catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { continue }
        $paths = @($row.Templates | ForEach-Object { Join-Path $Folder $_ })
        if (@($paths | Where-Object { -not (Test-PSTermTextFsmFile -Path $_) }).Count -eq 0) { return $paths }
    }
    $null
}

function ConvertFrom-PSTermCommandOutput {
    <#
    .SYNOPSIS
        Parse the output of a show command into a table, using the bundled templates.
    .DESCRIPTION
        Takes the result of Invoke-PSTermCommand (or text and the command that made it) and the driver's platform.
        Returns the rows, or nothing when no template knows the command (the caller decides what to say: guessing would
        hand out wrong data).
    .EXAMPLE
        $r = Invoke-PSTermCommand $session 'show version'
        ConvertFrom-PSTermCommandOutput -Result $r -Platform $session.Driver.Platform
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Result')]$Result,
        [Parameter(Mandatory, ParameterSetName = 'Text')][string]$Text,
        [Parameter(Mandatory, ParameterSetName = 'Text')][string]$Command,
        [Parameter(Mandatory)][string]$Platform,
        [string]$Root,
        [switch]$Lowercase
    )
    if ($PSCmdlet.ParameterSetName -eq 'Result') { $Text = [string]$Result.Text; $Command = [string]$Result.Command }
    $template = Find-PSTermTextFsmTemplate -Platform $Platform -Command $Command -Root $Root
    if (-not $template) { return }
    ConvertFrom-PSTermTextFsmSet -TemplatePath @($template) -Text $Text -Lowercase:$Lowercase
}
