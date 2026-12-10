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
    $temp = "$Path.tmp"
    [System.IO.File]::WriteAllText($temp, $Text, (New-Object System.Text.UTF8Encoding($false)))
    if ([System.IO.File]::Exists($Path)) {
        # Unlike Move-Item -Force this is one operation that keeps the old file until the new one is in place.
        [System.IO.File]::Replace($temp, $Path, "$Path.bak", $true)
    }
    else {
        [System.IO.File]::Move($temp, $Path)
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
    foreach ($name in 'profiles.json', 'credentials.dat', 'settings.json', 'snippets.json', 'highlights.json') {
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
        # How many tabs show at once: Single, Columns (two side by side), Rows (two, one above the other) or Grid (four).
        paneLayout       = 'Single'
    }
}

# =============================================================================
# Keys
# =============================================================================

function Get-PSTermKeyActions {
    <# The commands that can be put on a key, in the order Settings lists them: Name, Label and the default keys. #>
    @(
        @{ Name = 'palette'; Label = 'Command palette'; Default = 'Ctrl+Shift+P' }
        @{ Name = 'quickconnect'; Label = 'Go to the connect bar'; Default = 'Ctrl+Shift+T' }
        @{ Name = 'newconnection'; Label = 'New connection'; Default = '' }
        @{ Name = 'duplicate'; Label = 'Duplicate the tab'; Default = '' }
        @{ Name = 'reconnect'; Label = 'Reconnect'; Default = 'Ctrl+Shift+R' }
        @{ Name = 'closetab'; Label = 'Close the tab'; Default = 'Ctrl+Shift+W' }
        @{ Name = 'nexttab'; Label = 'Next tab'; Default = 'Ctrl+Tab' }
        @{ Name = 'prevtab'; Label = 'Previous tab'; Default = 'Ctrl+Shift+Tab' }
        @{ Name = 'find'; Label = 'Find'; Default = 'Ctrl+Shift+F' }
        @{ Name = 'clearscrollback'; Label = 'Clear the scrollback'; Default = 'Ctrl+Shift+L' }
        @{ Name = 'break'; Label = 'Send break'; Default = '' }
        @{ Name = 'broadcast'; Label = 'Broadcast'; Default = '' }
        @{ Name = 'snippets'; Label = 'Snippets menu'; Default = '' }
        @{ Name = 'sidebar'; Label = 'Show or hide the session list'; Default = 'Ctrl+B' }
        @{ Name = 'layoutsingle'; Label = 'Layout: one tab'; Default = '' }
        @{ Name = 'layoutcolumns'; Label = 'Layout: two side by side'; Default = '' }
        @{ Name = 'layoutrows'; Label = 'Layout: two, one above the other'; Default = '' }
        @{ Name = 'layoutgrid'; Label = 'Layout: four'; Default = '' }
        @{ Name = 'nextpane'; Label = 'Next pane'; Default = '' }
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
    $defaults = New-PSTermDefaultSettings

    if (-not (Test-Path -LiteralPath $path)) { return $defaults }

    try {
        $raw = Get-Content -Raw -LiteralPath $path -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return $defaults }
        $data = $raw | ConvertFrom-Json

        # Merge over the defaults so a file written by an older build still loads.
        foreach ($prop in $data.PSObject.Properties) {
            if ($defaults.PSObject.Properties.Name -contains $prop.Name) {
                $defaults.($prop.Name) = $prop.Value
            }
        }
        return $defaults
    }
    catch {
        $kept = Keep-PSTermUnreadableFile -Path $path
        Write-Warning "Settings could not be read and defaults will be used: $($_.Exception.Message)$(if ($kept) { " The file was kept as '$kept'." })"
        return $defaults
    }
}

function Save-PSTermSettings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)]$Settings
    )

    $path = Get-PSTermSettingsPath -Root $Root
    Write-PSTermFileAtomic -Path $path -Text ($Settings | ConvertTo-Json -Depth 5)
}
