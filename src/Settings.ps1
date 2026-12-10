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
    }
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
