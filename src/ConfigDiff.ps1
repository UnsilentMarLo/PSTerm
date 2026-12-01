# Compares two copies of a device configuration the way a person reads them: by block. A line is only "the same" in its
# own block (a "no shutdown" under one interface is not the "no shutdown" under another), and the order of the lines
# counts where order is meaning (an access list), not where it is not (the interfaces of a switch).
#
# Pure functions over text; nothing here touches a device.

function Get-PSTermConfigNoisePattern {
    <#
    .SYNOPSIS
        Lines that change on every look without the configuration having changed (clock stamps, byte counts, "last changed"
        comments). The default of the comparison, so that a copy taken a minute later does not differ.
    #>
    [CmdletBinding()]
    param()
    @(
        '^\s*!\s*(Last configuration change|NVRAM config last updated|No configuration change since last restart|Time:)'
        '^\s*Building configuration'
        '^\s*Current configuration\s*:'
        '^\s*ntp clock-period'
        '^\s*!\s*Last commit'
        '^\s*##\s*Last (commit|changed)'
        '^\s*:\s*(Saved|Written by|Last configuration change)'
        '^\s*Using \d+ out of \d+ bytes'
        '^\s*Load for five secs'
        '^\s*Cryptochecksum:'
    )
}

function ConvertTo-PSTermConfigTree {
    <#
    .SYNOPSIS
        Read a configuration as a tree by indentation: a line with the more indented lines below it as its children.
    .DESCRIPTION
        Separator and comment lines that only hold "!" are dropped, as are blank lines and what -IgnorePattern matches.
        Each node has Text (trimmed), Indent and Children.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Line,
        [string[]]$IgnorePattern = @()
    )
    $ignore = @($IgnorePattern | Where-Object { $_ } | ForEach-Object { New-Object System.Text.RegularExpressions.Regex($_, 'IgnoreCase', [TimeSpan]::FromSeconds(1)) })
    $root = [pscustomobject]@{ Text = ''; Indent = -1; Children = (New-Object System.Collections.ArrayList) }
    $stack = New-Object System.Collections.Generic.List[object]
    $stack.Add($root)
    foreach ($raw in $Line) {
        if ($null -eq $raw) { continue }
        $l = $raw.TrimEnd()
        if ($l.Trim().Length -eq 0 -or $l -match '^\s*!\s*$') { continue }
        $skip = $false
        foreach ($rx in $ignore) { try { if ($rx.IsMatch($l)) { $skip = $true; break } } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { } }
        if ($skip) { continue }
        $indent = $l.Length - $l.TrimStart().Length
        while ($stack.Count -gt 1 -and $stack[$stack.Count - 1].Indent -ge $indent) { $stack.RemoveAt($stack.Count - 1) }
        $node = [pscustomobject]@{ Text = $l.Trim(); Indent = $indent; Children = (New-Object System.Collections.ArrayList) }
        [void]$stack[$stack.Count - 1].Children.Add($node)
        $stack.Add($node)
    }
    $root
}

# The longest common subsequence of two lists of text, as pairs of indexes. Above a million cells the table would be
# unreasonable for a configuration: then only what is the same by text, in any order, counts as the same.
function Get-PSTermConfigCommon {
    param([string[]]$Old, [string[]]$New)
    $pairs = New-Object System.Collections.ArrayList
    $n = $Old.Count; $m = $New.Count
    if ($n -eq 0 -or $m -eq 0) { return , @() }
    if ([long]$n * $m -gt 1000000) {
        $pool = @{}
        for ($j = 0; $j -lt $m; $j++) { if (-not $pool.ContainsKey($New[$j])) { $pool[$New[$j]] = New-Object System.Collections.Generic.Queue[int] }; $pool[$New[$j]].Enqueue($j) }
        for ($i = 0; $i -lt $n; $i++) {
            if ($pool.ContainsKey($Old[$i]) -and $pool[$Old[$i]].Count -gt 0) { [void]$pairs.Add(@($i, $pool[$Old[$i]].Dequeue())) }
        }
        return , @($pairs)
    }
    # lengths[i][j] = length of the common subsequence of Old[i..] and New[j..]
    $len = New-Object 'int[,]' ($n + 1), ($m + 1)
    for ($i = $n - 1; $i -ge 0; $i--) {
        $i1 = $i + 1
        for ($j = $m - 1; $j -ge 0; $j--) {
            $j1 = $j + 1
            if ($Old[$i] -ceq $New[$j]) { $len[$i, $j] = $len[$i1, $j1] + 1 }
            else {
                $down = $len[$i1, $j]; $right = $len[$i, $j1]
                $len[$i, $j] = $(if ($down -ge $right) { $down } else { $right })
            }
        }
    }
    $i = 0; $j = 0
    while ($i -lt $n -and $j -lt $m) {
        if ($Old[$i] -ceq $New[$j]) { [void]$pairs.Add(@($i, $j)); $i++; $j++ }
        else {
            $i1 = $i + 1; $j1 = $j + 1
            if ($len[$i1, $j] -ge $len[$i, $j1]) { $i++ } else { $j++ }
        }
    }
    , @($pairs)
}

function Add-PSTermConfigWhole {
    # A whole node (and what is below it) as added or removed lines.
    param($Node, [string]$Change, [string[]]$Path, $Out)
    [void]$Out.Add([pscustomobject]@{ Change = $Change; Path = @($Path); Line = $Node.Text; Depth = $Path.Count })
    foreach ($c in $Node.Children) { Add-PSTermConfigWhole -Node $c -Change $Change -Path (@($Path) + $Node.Text) -Out $Out }
}

function Compare-PSTermConfigNode {
    param($Old, $New, [string[]]$Path, $Out)
    $oldKids = @($Old.Children); $newKids = @($New.Children)
    $isBlock = { param($n) $n.Children.Count -gt 0 }

    # Blocks (a line with lines under it) are matched by their header, in any order.
    $newBlocks = @{}
    foreach ($k in $newKids) { if (& $isBlock $k) { if (-not $newBlocks.ContainsKey($k.Text)) { $newBlocks[$k.Text] = New-Object System.Collections.Generic.Queue[object] }; $newBlocks[$k.Text].Enqueue($k) } }
    $matchedNew = New-Object 'System.Collections.Generic.HashSet[object]'
    $pairs = New-Object System.Collections.ArrayList
    $oldOnly = New-Object System.Collections.ArrayList
    foreach ($k in $oldKids) {
        if ((& $isBlock $k) -and $newBlocks.ContainsKey($k.Text) -and $newBlocks[$k.Text].Count -gt 0) {
            $partner = $newBlocks[$k.Text].Dequeue()
            [void]$matchedNew.Add($partner)
            [void]$pairs.Add(@($k, $partner))
        }
        elseif (& $isBlock $k) { [void]$oldOnly.Add($k) }
    }

    # Single lines are matched in order, within this level.
    $oldLeaves = @($oldKids | Where-Object { -not (& $isBlock $_) })
    $newLeaves = @($newKids | Where-Object { -not (& $isBlock $_) })
    $common = Get-PSTermConfigCommon -Old @($oldLeaves | ForEach-Object { $_.Text }) -New @($newLeaves | ForEach-Object { $_.Text })
    $oldSeen = @{}; $newSeen = @{}
    foreach ($p in $common) { $oldSeen[[int]$p[0]] = $true; $newSeen[[int]$p[1]] = $true }
    for ($i = 0; $i -lt $oldLeaves.Count; $i++) { if (-not $oldSeen.ContainsKey($i)) { [void]$Out.Add([pscustomobject]@{ Change = 'Removed'; Path = @($Path); Line = $oldLeaves[$i].Text; Depth = $Path.Count }) } }
    foreach ($o in $oldOnly) { Add-PSTermConfigWhole -Node $o -Change 'Removed' -Path $Path -Out $Out }
    for ($j = 0; $j -lt $newLeaves.Count; $j++) { if (-not $newSeen.ContainsKey($j)) { [void]$Out.Add([pscustomobject]@{ Change = 'Added'; Path = @($Path); Line = $newLeaves[$j].Text; Depth = $Path.Count }) } }
    foreach ($k in $newKids) { if ((& $isBlock $k) -and -not $matchedNew.Contains($k)) { Add-PSTermConfigWhole -Node $k -Change 'Added' -Path $Path -Out $Out } }
    foreach ($pair in $pairs) { Compare-PSTermConfigNode -Old $pair[0] -New $pair[1] -Path (@($Path) + $pair[0].Text) -Out $Out }
}

function Compare-PSTermConfig {
    <#
    .SYNOPSIS
        What changed between two copies of a configuration, by block.
    .DESCRIPTION
        Each change is one line that was Added or Removed, with the Path of the blocks it sits in (for example
        "interface GigabitEthernet1/0/1"). A block that is only in one copy is reported line by line, header first.
        A line that moved to another block is a removal there and an addition here; a line that moved within an access
        list is a removal and an addition too, because the order of those lines is their meaning.
    .PARAMETER IgnorePattern
        Lines to leave out of both copies. The default leaves out what changes on every look (Get-PSTermConfigNoisePattern).
    .OUTPUTS
        Change, Path, Line, Depth.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Old,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$New,
        [string[]]$IgnorePattern = (Get-PSTermConfigNoisePattern)
    )
    $out = New-Object System.Collections.ArrayList
    $a = ConvertTo-PSTermConfigTree -Line $Old -IgnorePattern $IgnorePattern
    $b = ConvertTo-PSTermConfigTree -Line $New -IgnorePattern $IgnorePattern
    Compare-PSTermConfigNode -Old $a -New $b -Path @() -Out $out
    , @($out) | ForEach-Object { $_ }
}

function Format-PSTermConfigDiff {
    <#
    .SYNOPSIS
        The changes of Compare-PSTermConfig as text: each block's name once, its removed lines with "-" and added with "+".
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Change = @())
    $lines = New-Object System.Collections.ArrayList
    $context = @()
    foreach ($c in $Change) {
        if ($null -eq $c) { continue }
        $path = @($c.Path)
        # the names of the blocks this line sits in, unless the lines before it already showed them
        $i = 0
        while ($i -lt $context.Count -and $i -lt $path.Count -and $context[$i] -ceq $path[$i]) { $i++ }
        for (; $i -lt $path.Count; $i++) { [void]$lines.Add(('  ' * $i) + '  ' + $path[$i]) }
        $mark = $(if ($c.Change -eq 'Added') { '+' } else { '-' })
        [void]$lines.Add(('  ' * $path.Count) + $mark + ' ' + $c.Line)
        # a line that opens a block is the context of the lines that follow it
        $context = @($path) + $c.Line
    }
    @($lines)
}

# =============================================================================
# The saved copies (Save-PSTermConfigBackup writes <folder>\<device>\<device>-yyyyMMdd-HHmmss.cfg)
# =============================================================================

function Get-PSTermBackupDevice {
    <#
    .SYNOPSIS
        The devices that have saved copies in a backup folder: Name, Copies and Latest (the time of the newest copy).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Folder)
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return @() }
    foreach ($dir in @(Get-ChildItem -LiteralPath $Folder -Directory | Sort-Object Name)) {
        $copies = @(Get-ChildItem -LiteralPath $dir.FullName -Filter '*.cfg' -File)
        if ($copies.Count -eq 0) { continue }
        [pscustomobject]@{ Name = $dir.Name; Copies = $copies.Count; Latest = ($copies | Sort-Object Name | Select-Object -Last 1).LastWriteTime }
    }
}

function Get-PSTermBackupCopy {
    <#
    .SYNOPSIS
        The saved copies of one device, newest first: Label (date and time, to choose from), Path, Name and Time.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$Device)
    $dir = Join-Path $Folder $Device
    # The device name is a folder name from the listing above: it never leaves the backup folder.
    if ($Device -match '[\/]' -or -not (Test-Path -LiteralPath $dir -PathType Container)) { return @() }
    foreach ($file in @(Get-ChildItem -LiteralPath $dir -Filter '*.cfg' -File | Sort-Object Name -Descending)) {
        $time = $file.LastWriteTime
        if ($file.BaseName -match '-(?<stamp>\d{8}-\d{6})$') {
            $parsed = [datetime]::MinValue
            if ([datetime]::TryParseExact($Matches['stamp'], 'yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$parsed)) { $time = $parsed }
        }
        [pscustomobject]@{ Label = $time.ToString('yyyy-MM-dd HH:mm:ss'); Path = $file.FullName; Name = $file.Name; Time = $time }
    }
}

function Compare-PSTermBackupCopy {
    <#
    .SYNOPSIS
        How two saved copies differ: Changes (with the block of each), DiffText, Added, Removed and Blocks (how many blocks changed).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$OldPath, [Parameter(Mandatory)][string]$NewPath, [long]$MaxBytes = 8MB)
    foreach ($p in $OldPath, $NewPath) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "'$p' does not exist." }
        if ((Get-Item -LiteralPath $p).Length -gt $MaxBytes) { throw "'$p' is larger than $([int]($MaxBytes / 1MB)) MB; that is not a configuration." }
    }
    $old = @(Get-Content -LiteralPath $OldPath -Encoding UTF8)
    $new = @(Get-Content -LiteralPath $NewPath -Encoding UTF8)
    $changes = @(Compare-PSTermConfig -Old $old -New $new)
    # The blocks that changed inside (a changed line of the top level is in no block).
    $blocks = @($changes | ForEach-Object { if (@($_.Path).Count -gt 0) { [string]@($_.Path)[0] } } | Where-Object { $_ } | Select-Object -Unique)
    [pscustomobject]@{
        Changes  = $changes
        DiffText = (@(Format-PSTermConfigDiff -Change $changes) -join "`r`n")
        Added    = @($changes | Where-Object { $_.Change -eq 'Added' }).Count
        Removed  = @($changes | Where-Object { $_.Change -eq 'Removed' }).Count
        Blocks   = $blocks.Count
    }
}
