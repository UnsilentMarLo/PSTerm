<#
.SYNOPSIS
    Application settings, stored next to the profiles so the install stays portable.
#>

Set-StrictMode -Version Latest

function Write-PSTermFileAtomic {
    <#
    .SYNOPSIS
        Replace a file so that a crash or a full disk cannot leave half a file behind: the text is written
        to a temporary file next to it and swapped in. The file that was there is kept as '<name>.bak'.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string]$Text)

    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    # Named for this PC and process: two writing to one share must not use the same temporary file.
    $temp = "$Path.$([Environment]::MachineName)-$PID.tmp"
    [System.IO.File]::WriteAllText($temp, $Text, (New-Object System.Text.UTF8Encoding($false)))
    # Another PC (or a virus scanner) may have the file open for a moment: tried again for a few seconds.
    $until = [DateTime]::UtcNow.AddSeconds(5)
    while ($true) {
        try {
            if ([System.IO.File]::Exists($Path)) {
                # Unlike Move-Item -Force this is one operation that keeps the old file until the new one is in place.
                [System.IO.File]::Replace($temp, $Path, "$Path.bak", $true)
            }
            else {
                [System.IO.File]::Move($temp, $Path)
            }
            return
        }
        catch {
            if ([DateTime]::UtcNow -ge $until) {
                try { [System.IO.File]::Delete($temp) } catch { }
                throw
            }
            Start-Sleep -Milliseconds 80
        }
    }
}

function Read-PSTermFileText {
    <#
    .SYNOPSIS
        A file's text, read so that another PC can replace it meanwhile. A file that is held by someone is
        tried again for a few seconds; then it fails, which is not the same as a file that cannot be understood.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $until = [DateTime]::UtcNow.AddSeconds(3)
    while ($true) {
        try {
            $stream = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]'ReadWrite, Delete'))
            try {
                $reader = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::UTF8, $true)
                return $reader.ReadToEnd()
            }
            finally { $stream.Dispose() }
        }
        catch {
            if ([DateTime]::UtcNow -ge $until) { throw }
            Start-Sleep -Milliseconds 80
        }
    }
}

# ---- two PCs on one profile folder ----------------------------------------------------
# PSTerm holds the connection list in memory and writes it whole. With the profile folder on a share, the PC
# that saved last wrote over everything another had changed. So what a file held when it was read is
# remembered, and a save merges: what this PSTerm changed since then, on top of what is in the file now.
# Where both changed the same value, the one saving wins.

function Set-PSTermLoaded {
    <# Remember what a file held when this object was read from it, or written to it. #>
    param([Parameter(Mandatory)]$Object, [Parameter(Mandatory)][string]$Path, [AllowEmptyString()][string]$Text)
    if (-not (Test-Path variable:script:PSTermLoaded)) { $script:PSTermLoaded = [System.Runtime.CompilerServices.ConditionalWeakTable[System.Object, System.Object]]::new() }
    [void]$script:PSTermLoaded.Remove($Object)
    $script:PSTermLoaded.Add($Object, [pscustomobject]@{ Path = $Path; Text = $Text })
}

function Get-PSTermLoaded {
    param([Parameter(Mandatory)]$Object)
    if (-not (Test-Path variable:script:PSTermLoaded)) { return $null }
    $found = $null
    if ($script:PSTermLoaded.TryGetValue($Object, [ref]$found)) { $found } else { $null }
}

function Get-PSTermContentId {
    <# An id made from a text, for a record that has none: the same text, the same id. #>
    param([Parameter(Mandatory)][string]$Text)
    $hash = [System.Security.Cryptography.SHA256]::Create()
    try { -join ($hash.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))[0..15] | ForEach-Object { $_.ToString('x2') }) }
    finally { $hash.Dispose() }
}

function Lock-PSTermFile {
    <#
    .SYNOPSIS
        Hold '<file>.lock' while a file is read and written again, so two PCs do not do it at once. Returns
        the lock (dispose it), or $null when it could not be had: the save then goes ahead without.
    #>
    param([Parameter(Mandatory)][string]$Path, [int]$TimeoutMilliseconds = 5000)
    $folder = [System.IO.Path]::GetDirectoryName($Path)
    if ($folder -and -not [System.IO.Directory]::Exists($folder)) { return $null }
    $until = [DateTime]::UtcNow.AddMilliseconds($TimeoutMilliseconds)
    while ($true) {
        try {
            return [System.IO.FileStream]::new("$Path.lock", [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None, 1, [System.IO.FileOptions]::DeleteOnClose)
        }
        catch {
            if ([DateTime]::UtcNow -ge $until) { return $null }
            Start-Sleep -Milliseconds 100
        }
    }
}

function ConvertTo-PSTermTree {
    <# A copy made of plain JSON values, so that three states of a file compare like with like. #>
    param($Value)
    if ($null -eq $Value) { return $null }
    $copy = ConvertTo-Json -InputObject $Value -Depth 16 -Compress | ConvertFrom-Json
    , $copy
}

function Test-PSTermSameValue {
    <# The same value, however it is written: 22 and "22", nothing and "", properties in any order. -Ignore: a property left out of the comparison. #>
    param($A, $B, [string]$Ignore = '')
    $emptyA = $null -eq $A -or ($A -is [string] -and -not $A) -or ($A -is [array] -and $A.Count -eq 0)
    $emptyB = $null -eq $B -or ($B -is [string] -and -not $B) -or ($B -is [array] -and $B.Count -eq 0)
    if ($emptyA -or $emptyB) { return ($emptyA -and $emptyB) }
    if ($A -is [array] -or $B -is [array]) {
        if ($A -isnot [array] -or $B -isnot [array] -or $A.Count -ne $B.Count) { return $false }
        for ($i = 0; $i -lt $A.Count; $i++) { if (-not (Test-PSTermSameValue $A[$i] $B[$i])) { return $false } }
        return $true
    }
    if ($A -is [System.Management.Automation.PSCustomObject] -or $B -is [System.Management.Automation.PSCustomObject]) {
        if ($A -isnot [System.Management.Automation.PSCustomObject] -or $B -isnot [System.Management.Automation.PSCustomObject]) { return $false }
        # Written the same way, they are the same: much faster than looking at every property.
        if ((ConvertTo-Json -InputObject $A -Depth 16 -Compress) -ceq (ConvertTo-Json -InputObject $B -Depth 16 -Compress)) { return $true }
        $names = @{}
        foreach ($p in $A.PSObject.Properties) { $names[$p.Name] = $true }
        foreach ($p in $B.PSObject.Properties) { $names[$p.Name] = $true }
        if ($Ignore) { $names.Remove($Ignore) }
        foreach ($name in $names.Keys) {
            $x = $A.PSObject.Properties[$name]; $y = $B.PSObject.Properties[$name]
            if (-not (Test-PSTermSameValue $(if ($x) { , $x.Value }) $(if ($y) { , $y.Value }))) { return $false }
        }
        return $true
    }
    [string]$A -ceq [string]$B
}

function Merge-PSTermValue {
    <# One value of three states: what was read (Base), what this PSTerm has (Mine), what the file has now (Theirs). #>
    param($Base, $Mine, $Theirs)
    if (Test-PSTermSameValue $Mine $Base) { return , $Theirs }
    if (Test-PSTermSameValue $Theirs $Base) { return , $Mine }
    if ($Mine -isnot [System.Management.Automation.PSCustomObject] -or $Theirs -isnot [System.Management.Automation.PSCustomObject]) { return , $Mine }

    # Both changed an object: property by property.
    $result = [ordered]@{}
    $names = @($Mine.PSObject.Properties | ForEach-Object { $_.Name }) + @($Theirs.PSObject.Properties | ForEach-Object { $_.Name }) | Select-Object -Unique
    foreach ($name in $names) {
        $m = $Mine.PSObject.Properties[$name]; $t = $Theirs.PSObject.Properties[$name]
        $b = $(if ($Base -is [System.Management.Automation.PSCustomObject]) { $Base.PSObject.Properties[$name] })
        if ($m -and $t) { $result[$name] = Merge-PSTermValue $(if ($b) { , $b.Value }) $m.Value $t.Value }
        elseif ($m) { if (-not ($b -and (Test-PSTermSameValue $m.Value $b.Value))) { $result[$name] = $m.Value } }
        elseif (-not ($b -and (Test-PSTermSameValue $t.Value $b.Value))) { $result[$name] = $t.Value }
    }
    [pscustomobject]$result
}

function Merge-PSTermRecords {
    <#
    .SYNOPSIS
        A list of records told apart by one property (connections by id, folders by path): added and deleted
        records on either side count, one both kept is merged field by field, and one deleted on one side but
        changed on the other stays.
    #>
    param([AllowNull()][object[]]$Base, [AllowNull()][object[]]$Mine, [AllowNull()][object[]]$Theirs, [Parameter(Mandatory)][string]$Key)

    $index = {
        param($list)
        $map = @{}
        foreach ($record in @($list)) { if ($record -and $record.PSObject.Properties[$Key]) { $map[[string]$record.$Key] = $record } }
        $map
    }
    $b = & $index $Base
    $t = & $index $Theirs
    $taken = @{}
    $result = New-Object System.Collections.ArrayList
    foreach ($m in @($Mine)) {
        if (-not $m -or -not $m.PSObject.Properties[$Key]) { continue }
        $id = [string]$m.$Key
        if ($taken.ContainsKey($id)) { continue }
        $taken[$id] = $true
        if ($t.ContainsKey($id)) { [void]$result.Add((Merge-PSTermValue $b[$id] $m $t[$id])) }
        elseif (-not ($b.ContainsKey($id) -and (Test-PSTermSameValue $m $b[$id]))) { [void]$result.Add($m) }
    }
    foreach ($theirRecord in @($Theirs)) {
        if (-not $theirRecord -or -not $theirRecord.PSObject.Properties[$Key]) { continue }
        $id = [string]$theirRecord.$Key
        if ($taken.ContainsKey($id)) { continue }
        $taken[$id] = $true
        if (-not ($b.ContainsKey($id) -and (Test-PSTermSameValue $theirRecord $b[$id]))) { [void]$result.Add($theirRecord) }
    }
    , $result.ToArray()
}

function Set-PSTermFromTree {
    <# Bring an object in memory up to a merged state, in place: what holds on to it (a tab) keeps working. #>
    param([Parameter(Mandatory)]$Target, [Parameter(Mandatory)]$Source)
    foreach ($p in $Source.PSObject.Properties) {
        $have = $Target.PSObject.Properties[$p.Name]
        if (-not $have) { $Target | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value }
        elseif (Test-PSTermSameValue $have.Value $p.Value) { continue }
        elseif ($have.Value -is [System.Management.Automation.PSCustomObject] -and $p.Value -is [System.Management.Automation.PSCustomObject]) { Set-PSTermFromTree -Target $have.Value -Source $p.Value }
        else { $have.Value = $p.Value }
    }
}

function Keep-PSTermUnreadableFile {
    <#
    .SYNOPSIS
        Copy a file that could not be read to '<name>.corrupt-<time>', so that going on with an empty
        replacement (and saving it) does not destroy the only copy. Returns the new path, or '' when it failed.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $copy = "$Path.corrupt-$((Get-Date).ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture))"
    try { Copy-Item -LiteralPath $Path -Destination $copy -Force -ErrorAction Stop; return $copy } catch { return '' }
}

function Get-PSTermProfileFolder {
    <#
    .SYNOPSIS
        The folder with the user's own files: connections, credentials, settings, snippets, highlights.
    .DESCRIPTION
        'Profiles' beside the program, unless profile-location.txt beside it names another folder (its
        first line that is not a # comment; %variables% are expanded, a relative path counts from the
        program's folder).
    #>
    param([Parameter(Mandatory)][string]$Root)

    $pointer = [System.IO.Path]::Combine($Root, 'profile-location.txt')
    if ([System.IO.File]::Exists($pointer)) {
        foreach ($line in [System.IO.File]::ReadAllLines($pointer)) {
            $text = $line.Trim().Trim('"')
            if (-not $text -or $text.StartsWith('#')) { continue }
            # Combine, not Join-Path: the latter fails for a drive that is not there right now.
            return [System.IO.Path]::Combine($Root, [System.Environment]::ExpandEnvironmentVariables($text))
        }
    }
    [System.IO.Path]::Combine($Root, 'Profiles')
}

function Set-PSTermProfileFolder {
    <# Point PSTerm at another folder for the user's files. '' = back to 'Profiles' beside the program. #>
    param([Parameter(Mandatory)][string]$Root, [AllowEmptyString()][string]$Folder = '')

    $pointer = [System.IO.Path]::Combine($Root, 'profile-location.txt')
    if (-not $Folder.Trim()) {
        if ([System.IO.File]::Exists($pointer)) { [System.IO.File]::Delete($pointer) }
        return
    }
    $text = "# Where PSTerm keeps connections, credentials, settings and snippets (Menu > Settings).`r`n" +
        "# Delete this file to use the Profiles folder beside PSTerm again.`r`n$($Folder.Trim())`r`n"
    [System.IO.File]::WriteAllText($pointer, $text, (New-Object System.Text.UTF8Encoding($true)))
}

function Get-PSTermProfileList {
    <#
    .SYNOPSIS
        The profile folders to switch between (Menu > Profile): Name and Folder, as typed (%variables% and
        paths relative to PSTerm's folder are kept). 'Default', the Profiles folder beside PSTerm, comes first.
    .DESCRIPTION
        The list is kept in profile-folders.json beside PSTerm, like profile-location.txt, so it goes with the
        program. Current marks the one in use; one in use that is not on the list is added to what is
        returned, unless -Saved.
    #>
    param([Parameter(Mandatory)][string]$Root, [switch]$Saved)

    $list = New-Object System.Collections.ArrayList
    [void]$list.Add([pscustomobject]@{ Name = 'Default'; Folder = '' })
    $path = [System.IO.Path]::Combine($Root, 'profile-folders.json')
    if ([System.IO.File]::Exists($path)) {
        try {
            # Into a variable first: Windows PowerShell passes a JSON array down the pipeline as one item.
            $data = [System.IO.File]::ReadAllText($path) | ConvertFrom-Json
            foreach ($entry in @($data)) {
                if ($entry -and $entry.PSObject.Properties['folder'] -and ([string]$entry.folder).Trim()) {
                    $name = $(if ($entry.PSObject.Properties['name'] -and ([string]$entry.name).Trim()) { ([string]$entry.name).Trim() } else { @(([string]$entry.folder).Trim().TrimEnd('\', '/') -split '[\\/]')[-1] })
                    [void]$list.Add([pscustomobject]@{ Name = $name; Folder = ([string]$entry.folder).Trim() })
                }
            }
        }
        catch { Write-Warning "profile-folders.json could not be read: $($_.Exception.Message)" }
    }
    $current = (Get-PSTermProfileFolder -Root $Root).TrimEnd('\')
    $found = $false
    foreach ($entry in $list) {
        $isCurrent = -not $found -and (Resolve-PSTermProfileFolderText -Root $Root -Folder $entry.Folder).TrimEnd('\') -eq $current
        if ($isCurrent) { $found = $true }
        $entry | Add-Member -NotePropertyName Current -NotePropertyValue $isCurrent
    }
    # A folder set in Settings or by hand that is not on the list yet.
    if (-not $found -and -not $Saved) { [void]$list.Add([pscustomobject]@{ Name = (Split-Path -Leaf $current); Folder = $current; Current = $true }) }
    @($list)
}

function Resolve-PSTermProfileFolderText {
    <# A profile folder as typed -> the full path ('' is the Profiles folder beside PSTerm). #>
    param([Parameter(Mandatory)][string]$Root, [AllowEmptyString()][string]$Folder)
    $text = $Folder.Trim().Trim('"')
    if (-not $text) { return [System.IO.Path]::Combine($Root, 'Profiles') }
    $expanded = [System.Environment]::ExpandEnvironmentVariables($text)
    # A character Windows PowerShell's .NET refuses in a path (| < > "), from a hand-edited list: kept as text,
    # so it matches nothing instead of stopping PSTerm from starting.
    try { [System.IO.Path]::Combine($Root, $expanded) } catch { $expanded }
}

function Save-PSTermProfileList {
    <# Keep the list of profile folders (Default is not written: it is always there). #>
    param([Parameter(Mandatory)][string]$Root, [AllowEmptyCollection()][object[]]$List)
    $seen = @{}
    $entries = @(foreach ($entry in $List) {
            if (-not $entry -or -not ([string]$entry.Folder).Trim()) { continue }
            $key = (Resolve-PSTermProfileFolderText -Root $Root -Folder ([string]$entry.Folder)).TrimEnd('\').ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            [pscustomobject]@{ name = [string]$entry.Name; folder = ([string]$entry.Folder).Trim() }
        })
    $path = [System.IO.Path]::Combine($Root, 'profile-folders.json')
    # A list that cannot be read (a typo made by hand) was read as Default alone: keep a copy before it is replaced.
    if ([System.IO.File]::Exists($path)) {
        try { [void]([System.IO.File]::ReadAllText($path) | ConvertFrom-Json -ErrorAction Stop) }
        catch { [void](Keep-PSTermUnreadableFile -Path $path) }
    }
    [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject @($entries) -Depth 3), (New-Object System.Text.UTF8Encoding($false)))
}

function Get-PSTermProfileName {
    <# The name of the profile in use: '' for Default, so the window title stays plain. #>
    param([Parameter(Mandatory)][string]$Root)
    $current = @(Get-PSTermProfileList -Root $Root -WarningAction SilentlyContinue | Where-Object { $_.Current })[0]
    $(if ($current -and $current.Folder) { [string]$current.Name } else { '' })
}

function Copy-PSTermProfileFiles {
    <#
    .SYNOPSIS
        Copy the user's files to another profile folder. A file that is already there is left as it is.
    #>
    param([Parameter(Mandatory)][string]$From, [Parameter(Mandatory)][string]$To)

    if (-not (Test-Path -LiteralPath $To)) { New-Item -ItemType Directory -Path $To -Force -ErrorAction Stop | Out-Null }
    foreach ($name in 'profiles.json', 'credentials.dat', 'settings.json', 'snippets.json', 'highlights.json', 'workspaces.json') {
        $source = [System.IO.Path]::Combine($From, $name)
        $target = [System.IO.Path]::Combine($To, $name)
        if ([System.IO.File]::Exists($source) -and -not [System.IO.File]::Exists($target)) { [System.IO.File]::Copy($source, $target) }
    }
}

function Get-PSTermSettingsPath {
    param([Parameter(Mandatory)][string]$Root)
    [System.IO.Path]::Combine((Get-PSTermProfileFolder -Root $Root), 'settings.json')
}

function New-PSTermDefaultSettings {
    [pscustomobject]@{
        version          = 1
        theme            = 'Dark'
        fontFamily       = 'Consolas'
        fontSize         = 10.5
        scrollback       = 10000
        copyOnSelect     = $true
        # Text a device sends in a colour the background swallows (black on a dark terminal) is lightened or darkened.
        keepReadable     = $true
        # A right click in the terminal: CopyOrPaste, CopyAndPaste, Paste or Menu.
        rightClick       = 'CopyOrPaste'
        # Columns of a terminal whose connection and folders set none: 'Fit' (the window), or a number.
        terminalColumns  = 'Fit'
        confirmOnClose   = $true
        # Pasting several lines into a shell runs every one of them at once.
        confirmMultilinePaste = $true
        defaultLogFolder = 'Logs'
        # Where a brand-new profile starts, so house style only has to be set once.
        defaultBackspace = 'Delete'
        defaultEncoding  = 'Utf8'
        # Used when a connection (and its folder) names no SSH user. Empty means
        # ask, which is safer than letting ssh quietly use the Windows account name.
        defaultSshUser   = ''
        # Offer serial ports in the session list as soon as an adapter is plugged in.
        detectSerialPorts = $true
        detectedPortBaud = 9600
        # Feed a pasted block to the device a few lines at a time, waiting for the answer
        # each time: Off, Serial, All, or Auto (the default): a console, or a session whose prompt
        # looks like a switch's or router's, because those print log messages into a pasted block.
        pacePaste        = 'Auto'
        # How many lines go out together when pacing is on: 1 is line by line.
        pacePasteLines   = 1
        # Paint a few words in colour as they are drawn (down, err-disabled, % Invalid input, ...).
        highlightKeywords = $false
        # When each line arrived, at its right end.
        showLineTimes = $false
        # Tell screen readers about new output of the terminal in use.
        announceOutput = $false
        # Terminal colours of connections that set none, and whose folders set none: a scheme name and,
        # beside it, single colours as #RRGGBB. '' = the scheme's.
        terminalScheme     = ''
        terminalForeground = ''
        terminalBackground = ''
        terminalCursor     = ''
        # Own interface colours for the dark and the light theme, as #RRGGBB. '' = PSTerm's.
        uiDarkBackground   = ''
        uiDarkSurface      = ''
        uiDarkText         = ''
        uiDarkAccent       = ''
        uiLightBackground  = ''
        uiLightSurface     = ''
        uiLightText        = ''
        uiLightAccent      = ''
        # Ask GitHub once a day whether there is a newer release. Nothing but the question is sent.
        checkForUpdates  = $true
        sidebarVisible   = $true
        sidebarWidth     = 310
        # Folders folded away in the session list, as the list's own tags ("f:Site/Floor").
        collapsedFolders = @()
        pluginDeviceWidth = 236
        # Open the sessions again that were open when PSTerm was closed.
        reopenSessions   = $false
        # Those sessions, in tab order: @{ id } for a saved connection, @{ profileJson } for one typed in.
        lastSessions     = @()
        # DNS domain for short host names, for connections and folders that set none. '' = Windows' own search list.
        dnsDomain        = ''
        # Keys for commands: command -> keys as written in Settings ("Ctrl+Shift+P"; '' = none). Missing ones have
        # their default (Get-PSTermKeyActions).
        keyBindings      = [pscustomobject]@{}
        # Snippets on keys: @{ id; keys }.
        snippetKeys      = @()
        # The bar of snippet buttons under the terminals, and the snippets pinned to it (their ids, in the
        # order of the buttons).
        snippetBarVisible = $false
        snippetButtons   = @()
        # How many tabs show at once: Single, Columns (two side by side), Rows (two, one above the other) or Grid (four).
        paneLayout       = 'Single'
        # The Connect to bar above the toolbar. Without it its Menu button moves into the toolbar.
        showQuickBar     = $true
        # Toolbar buttons taken off it, and commands of the menu that were put on it (their keys).
        # The toolbar as arranged by hand: its rows ({icons,text,areas,names,items}; "#Name" in items starts an
        # area) and the buttons taken off it. Empty: the standard toolbar.
        toolbarLayout    = @()
        toolbarRemoved   = @()
        # A list of the saved workspaces beside the terminals.
        workspaceSidebar = $false
        workspaceWidth   = 210
    }
}

# =============================================================================
# Keys
# =============================================================================

function Get-PSTermKeyActions {
    <# The commands that can be put on a key, in the order Settings lists them: Name, Label and the default keys. #>
    @(
        @{ Name = 'palette'; Label = 'Command palette'; Default = 'Ctrl+Shift+P' }
        @{ Name = 'quickconnect'; Label = 'Go to Connect to box'; Default = 'Ctrl+Shift+T' }
        @{ Name = 'search'; Label = 'Search connection list'; Default = 'Ctrl+Shift+S' }
        @{ Name = 'newconnection'; Label = 'New connection'; Default = '' }
        @{ Name = 'duplicate'; Label = 'Duplicate tab'; Default = '' }
        @{ Name = 'reconnect'; Label = 'Reconnect'; Default = 'Ctrl+Shift+R' }
        @{ Name = 'closetab'; Label = 'Close tab'; Default = 'Ctrl+Shift+W' }
        @{ Name = 'nexttab'; Label = 'Next tab'; Default = 'Ctrl+Tab' }
        @{ Name = 'prevtab'; Label = 'Previous tab'; Default = 'Ctrl+Shift+Tab' }
        @{ Name = 'find'; Label = 'Find'; Default = 'Ctrl+Shift+F' }
        @{ Name = 'clearscrollback'; Label = 'Clear scrollback'; Default = 'Ctrl+Shift+L' }
        @{ Name = 'prevcommand'; Label = 'Scroll to command before'; Default = 'Ctrl+Shift+Up' }
        @{ Name = 'nextcommand'; Label = 'Scroll to command after'; Default = 'Ctrl+Shift+Down' }
        @{ Name = 'copyoutput'; Label = 'Copy last command''s output'; Default = '' }
        @{ Name = 'break'; Label = 'Send break'; Default = '' }
        @{ Name = 'broadcast'; Label = 'Broadcast'; Default = '' }
        @{ Name = 'snippets'; Label = 'Snippets menu'; Default = '' }
        @{ Name = 'sidebar'; Label = 'Show or hide connection list'; Default = 'Ctrl+B' }
        @{ Name = 'layoutsingle'; Label = 'Layout: one tab'; Default = '' }
        @{ Name = 'layoutcolumns'; Label = 'Layout: two side by side'; Default = '' }
        @{ Name = 'layoutrows'; Label = 'Layout: two, one above the other'; Default = '' }
        @{ Name = 'layoutgrid'; Label = 'Layout: four'; Default = '' }
        @{ Name = 'nextpane'; Label = 'Next pane'; Default = '' }
        @{ Name = 'splitright'; Label = 'Split pane right'; Default = '' }
        @{ Name = 'splitdown'; Label = 'Split pane down'; Default = '' }
        @{ Name = 'closepane'; Label = 'Close pane'; Default = '' }
        @{ Name = 'paneleft'; Label = 'Go to pane on left'; Default = '' }
        @{ Name = 'paneright'; Label = 'Go to pane on right'; Default = '' }
        @{ Name = 'paneup'; Label = 'Go to pane above'; Default = '' }
        @{ Name = 'panedown'; Label = 'Go to pane below'; Default = '' }
        @{ Name = 'settings'; Label = 'Settings'; Default = '' }
    ) | ForEach-Object { [pscustomobject]$_ }
}

function Format-PSTermKeys {
    <# Keys (with modifiers) as Settings writes them: "Ctrl+Shift+P", "Alt+F5", "Ctrl+1". Nothing for a modifier alone. #>
    param([System.Windows.Forms.Keys]$Keys)
    $code = $Keys -band [System.Windows.Forms.Keys]::KeyCode
    if ($code -in @([System.Windows.Forms.Keys]::None, [System.Windows.Forms.Keys]::ControlKey, [System.Windows.Forms.Keys]::ShiftKey, [System.Windows.Forms.Keys]::Menu,
            [System.Windows.Forms.Keys]::LControlKey, [System.Windows.Forms.Keys]::RControlKey, [System.Windows.Forms.Keys]::LShiftKey, [System.Windows.Forms.Keys]::RShiftKey,
            [System.Windows.Forms.Keys]::LMenu, [System.Windows.Forms.Keys]::RMenu, [System.Windows.Forms.Keys]::LWin, [System.Windows.Forms.Keys]::RWin)) { return '' }
    $parts = @()
    if ($Keys -band [System.Windows.Forms.Keys]::Control) { $parts += 'Ctrl' }
    if ($Keys -band [System.Windows.Forms.Keys]::Shift) { $parts += 'Shift' }
    if ($Keys -band [System.Windows.Forms.Keys]::Alt) { $parts += 'Alt' }
    $name = [string]$code
    if ($name -match '^D(\d)$') { $name = $Matches[1] }
    ($parts + $name) -join '+'
}

function ConvertFrom-PSTermKeys {
    <# "Ctrl+Shift+P" back to Keys; None when it cannot be read. #>
    param([string]$Text)
    $keys = [System.Windows.Forms.Keys]::None
    $parts = @(([string]$Text).Split('+') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if (-not $parts.Count) { return $keys }
    foreach ($part in @($parts | Select-Object -First ($parts.Count - 1))) {
        switch -regex ($part) {
            '^(Ctrl|Control)$' { $keys = $keys -bor [System.Windows.Forms.Keys]::Control }
            '^Shift$' { $keys = $keys -bor [System.Windows.Forms.Keys]::Shift }
            '^Alt$' { $keys = $keys -bor [System.Windows.Forms.Keys]::Alt }
            default { return [System.Windows.Forms.Keys]::None }
        }
    }
    $last = $parts[-1]
    if ($last -match '^\d$') { $last = "D$last" }
    $code = [System.Windows.Forms.Keys]::None
    if ($last -match '^(Control|ControlKey|Shift|ShiftKey|Alt|Menu|None)$' -or -not [Enum]::TryParse($last, $true, [ref]$code)) { return [System.Windows.Forms.Keys]::None }
    $keys -bor $code
}

function Test-PSTermKeysAllowed {
    <# '' when the keys can carry a command or a snippet, else why not. #>
    param([System.Windows.Forms.Keys]$Keys)
    $code = $Keys -band [System.Windows.Forms.Keys]::KeyCode
    $mods = $Keys -band [System.Windows.Forms.Keys]::Modifiers
    if ($code -eq [System.Windows.Forms.Keys]::None) { return 'no key was pressed' }
    $isF = $code -ge [System.Windows.Forms.Keys]::F1 -and $code -le [System.Windows.Forms.Keys]::F24
    if ($mods -eq [System.Windows.Forms.Keys]::None -and -not $isF) { return 'a key without Ctrl or Alt is needed for typing' }
    if ($mods -eq [System.Windows.Forms.Keys]::Shift -and -not $isF) { return 'Shift alone types capitals' }
    $ctrlShift = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift
    if ($mods -eq $ctrlShift -and $code -in @([System.Windows.Forms.Keys]::C, [System.Windows.Forms.Keys]::V)) { return 'Ctrl+Shift+C and V copy and paste in the terminal' }
    if ($mods -eq $ctrlShift -and $code -ge [System.Windows.Forms.Keys]::D1 -and $code -le [System.Windows.Forms.Keys]::D9) { return 'Ctrl+Shift+1 to 9 go to a tab' }
    if ($mods -eq [System.Windows.Forms.Keys]::Alt -and $code -eq [System.Windows.Forms.Keys]::F4) { return 'Alt+F4 closes the window' }
    # AltGr arrives as Ctrl+Alt: on many keyboards Ctrl+Alt with a letter, a digit or a punctuation key types
    # @ { [ ] } \ | or the euro sign, which the terminal must get.
    $ctrlAlt = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Alt
    if (($mods -band $ctrlAlt) -eq $ctrlAlt) {
        $types = ($code -ge [System.Windows.Forms.Keys]::A -and $code -le [System.Windows.Forms.Keys]::Z) -or
            ($code -ge [System.Windows.Forms.Keys]::D0 -and $code -le [System.Windows.Forms.Keys]::D9) -or
            ($code -ge [System.Windows.Forms.Keys]::Oem1 -and $code -le [System.Windows.Forms.Keys]::Oem102) -or
            $code -in @([System.Windows.Forms.Keys]::Oemplus, [System.Windows.Forms.Keys]::Oemcomma, [System.Windows.Forms.Keys]::OemMinus, [System.Windows.Forms.Keys]::OemPeriod)
        if ($types) { return 'Ctrl+Alt with a letter, digit or sign is AltGr, which types characters such as @ and |' }
    }
    ''
}

function Get-PSTermKeyText {
    <# The keys a command is on now ("Ctrl+Shift+W"), or '' when it has none: for menus and hints. #>
    param([Parameter(Mandatory)]$Settings, [Parameter(Mandatory)][string]$Action)
    $map = Get-PSTermKeyMap -Settings $Settings
    foreach ($keys in $map.Keys) { if ($map[$keys] -eq $Action) { return (Format-PSTermKeys -Keys ([System.Windows.Forms.Keys][int]$keys)) } }
    ''
}

function Get-PSTermKeyMap {
    <#
    .SYNOPSIS
        Keys -> what they do: a command's name, or "snippet:<id>". Keys that cannot be read or are not allowed
        are left out; where two share keys, the first in Settings' order wins.
    #>
    param([Parameter(Mandatory)]$Settings)

    $map = @{}
    $own = $(if ($Settings.PSObject.Properties['keyBindings'] -and $Settings.keyBindings) { $Settings.keyBindings } else { [pscustomobject]@{} })
    foreach ($action in Get-PSTermKeyActions) {
        $text = $(if ($own.PSObject.Properties[$action.Name]) { [string]$own.($action.Name) } else { $action.Default })
        $keys = ConvertFrom-PSTermKeys -Text $text
        if ($keys -eq [System.Windows.Forms.Keys]::None -or (Test-PSTermKeysAllowed -Keys $keys)) { continue }
        if (-not $map.ContainsKey([int]$keys)) { $map[[int]$keys] = $action.Name }
    }
    foreach ($entry in @($(if ($Settings.PSObject.Properties['snippetKeys']) { $Settings.snippetKeys } else { @() }))) {
        if (-not $entry -or -not $entry.PSObject.Properties['id'] -or -not $entry.PSObject.Properties['keys']) { continue }
        $keys = ConvertFrom-PSTermKeys -Text ([string]$entry.keys)
        if ($keys -eq [System.Windows.Forms.Keys]::None -or (Test-PSTermKeysAllowed -Keys $keys)) { continue }
        if (-not $map.ContainsKey([int]$keys)) { $map[[int]$keys] = "snippet:$($entry.id)" }
    }
    $map
}

function Import-PSTermSettings {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)

    $path = Get-PSTermSettingsPath -Root $Root

    if (-not (Test-Path -LiteralPath $path)) {
        $defaults = New-PSTermDefaultSettings
        Set-PSTermLoaded -Object $defaults -Path $path -Text ''
        return $defaults
    }

    try { $raw = Read-PSTermFileText -Path $path }
    catch {
        # Defaults for now. Saved later, only what was changed goes on top of the file.
        Write-Warning "Settings could not be opened and defaults are used for now: $($_.Exception.Message)"
        $defaults = New-PSTermDefaultSettings
        Set-PSTermLoaded -Object $defaults -Path $path -Text ''
        return $defaults
    }
    try {
        $settings = ConvertTo-PSTermSettingsData -Text $raw
        Set-PSTermLoaded -Object $settings -Path $path -Text $raw
        return $settings
    }
    catch {
        $kept = Keep-PSTermUnreadableFile -Path $path
        Write-Warning "Settings could not be read and defaults will be used: $($_.Exception.Message)$(if ($kept) { " The file was kept as '$kept'." })"
        return (New-PSTermDefaultSettings)
    }
}

function ConvertTo-PSTermSettingsData {
    <# The settings a settings.json text stands for: what it holds, over the defaults ('' = just the defaults). #>
    param([AllowEmptyString()][string]$Text)
    $defaults = New-PSTermDefaultSettings
    if ([string]::IsNullOrWhiteSpace($Text)) { return $defaults }
    $data = $Text | ConvertFrom-Json
    # Merge over the defaults so a file written by an older build still loads.
    foreach ($prop in $data.PSObject.Properties) {
        if ($defaults.PSObject.Properties.Name -contains $prop.Name) {
            $defaults.($prop.Name) = $prop.Value
        }
    }
    $defaults
}

function Save-PSTermSettings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)]$Settings
    )

    $path = Get-PSTermSettingsPath -Root $Root
    $lock = Lock-PSTermFile -Path $path
    try {
        $loaded = Get-PSTermLoaded -Object $Settings
        if ($loaded -and $loaded.Path -eq $path -and [System.IO.File]::Exists($path)) {
            $disk = Read-PSTermFileText -Path $path
            if ($disk -cne $loaded.Text -and -not [string]::IsNullOrWhiteSpace($disk)) {
                # Changed since it was read: put what was changed here on top of it. (A blank file, cut off
                # while it was written, is not every setting put back to its default.)
                try {
                    $merged = Merge-PSTermValue (ConvertTo-PSTermTree (ConvertTo-PSTermSettingsData -Text $loaded.Text)) (ConvertTo-PSTermTree $Settings) (ConvertTo-PSTermTree (ConvertTo-PSTermSettingsData -Text $disk))
                    Set-PSTermFromTree -Target $Settings -Source $merged
                }
                catch { [void](Keep-PSTermUnreadableFile -Path $path) }
            }
        }
        $text = $Settings | ConvertTo-Json -Depth 5
        Write-PSTermFileAtomic -Path $path -Text $text
        Set-PSTermLoaded -Object $Settings -Path $path -Text $text
    }
    finally { if ($lock) { $lock.Dispose() } }
}
