<#
.SYNOPSIS
    Folders with default settings, pinned connections, saved credentials, and
    importing and exporting sessions.

.DESCRIPTION
    Builds on the profile store in Profiles.ps1. Everything here works on the store
    object in memory; callers save it with Save-PSTermProfiles.

    Passwords never enter the store. A password is an entry in the DPAPI file
    (Secrets.ps1) under a key - "profile:<id>", "folder:<path>" or "cred:<id>" -
    and the store holds only the key.
#>

Set-StrictMode -Version Latest

# =============================================================================
# Folders
# =============================================================================

function Test-PSTermPathBelow {
    <#
    .SYNOPSIS
        True when a folder path lies inside another one ("Lab/Core" is below "Lab"). Plain string
        comparison: folder names are free text, and -like would read the [ ] * ? in them as wildcards.
    #>
    param([AllowNull()][string]$Path, [AllowNull()][string]$Parent)
    if ([string]::IsNullOrEmpty($Path) -or [string]::IsNullOrEmpty($Parent)) { return $false }
    $Path.StartsWith($Parent + '/', [System.StringComparison]::OrdinalIgnoreCase)
}

function Test-PSTermTextContains {
    <#
    .SYNOPSIS
        Case-insensitive "contains" for text the user typed into a filter box (no wildcard meaning).
    #>
    param([AllowNull()][string]$Text, [AllowNull()][string]$Needle)
    if ([string]::IsNullOrEmpty($Needle)) { return $true }
    if ($null -eq $Text) { return $false }
    $Text.IndexOf($Needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
}

function Get-PSTermFolderRecord {
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Path)
    # A loop, not a pipeline: the session list asks this for every folder each time it is built.
    foreach ($record in @($Store.folders)) { if ($record -and $record.path -eq $Path) { return $record } }
}

function Split-PSTermFolderPath {
    param([string]$Path)
    @($Path -split '[\\/]' | Where-Object { $_ })
}

function Join-PSTermFolderPath {
    param([string[]]$Segments)
    (@($Segments) | Where-Object { $_ }) -join '/'
}

function Get-PSTermParentFolder {
    param([string]$Path)
    $segments = @(Split-PSTermFolderPath -Path $Path)
    if ($segments.Count -le 1) { return '' }
    Join-PSTermFolderPath -Segments $segments[0..($segments.Count - 2)]
}

function Get-PSTermAllFolderPaths {
    <#
    .SYNOPSIS
        Every folder that exists: recorded ones, ones profiles sit in, and all of
        their ancestors, so "Lab/Switches" implies "Lab".
    #>
    param([Parameter(Mandatory)]$Store)

    $set = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    # Many connections share a folder, and the session list asks on every rebuild: take each path apart once.
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $add = {
        param([string]$p)
        if (-not $p -or -not $seen.Add($p)) { return }
        $acc = ''
        foreach ($seg in $p.Split([char[]]'\/', [System.StringSplitOptions]::RemoveEmptyEntries)) {
            if ($acc) { $acc = "$acc/$seg" } else { $acc = $seg }
            [void]$set.Add($acc)
        }
    }
    foreach ($f in @($Store.folders)) { & $add ([string]$f.path) }
    foreach ($p in @($Store.profiles)) { if ($p.folder) { & $add ([string]$p.folder) } }
    @($set)
}

function Add-PSTermFolder {
    <#
    .SYNOPSIS
        Make sure a folder (and its parents) exists as a record.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Path)

    $Path = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $Path)
    if (-not $Path) { return $null }

    $acc = @()
    foreach ($seg in (Split-PSTermFolderPath -Path $Path)) {
        $acc += $seg
        $current = Join-PSTermFolderPath -Segments $acc
        if (-not (Get-PSTermFolderRecord -Store $Store -Path $current)) {
            $Store.folders = @(@($Store.folders) + [pscustomobject]@{ path = $current; defaults = $null })
        }
    }
    Get-PSTermFolderRecord -Store $Store -Path $Path
}

function Rename-PSTermFolder {
    <#
    .SYNOPSIS
        Rename or move a folder, taking its subfolders and connections with it.
    #>
    param(
        [Parameter(Mandatory)]$Store,
        [Parameter(Mandatory)][string]$OldPath,
        [Parameter(Mandatory)][string]$NewPath
    )

    $OldPath = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $OldPath)
    $NewPath = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $NewPath)
    if (-not $OldPath -or $OldPath -eq $NewPath) { return $false }

    # A folder cannot be moved into itself.
    if (Test-PSTermPathBelow -Path $NewPath -Parent $OldPath) { return $false }

    $remap = {
        param([string]$p)
        if ($p -eq $OldPath) { return $NewPath }
        if (Test-PSTermPathBelow -Path $p -Parent $OldPath) { return $NewPath + $p.Substring($OldPath.Length) }
        $p
    }

    [void](Add-PSTermFolder -Store $Store -Path $OldPath)
    # A folder that moves to another parent comes last there until it is placed.
    $moved = (Get-PSTermParentFolder -Path $OldPath) -ne (Get-PSTermParentFolder -Path $NewPath)
    foreach ($f in @($Store.folders)) {
        if ($moved -and [string]$f.path -eq $OldPath -and $f.PSObject.Properties['order']) { $f.order = $null }
        $f.path = & $remap ([string]$f.path)
    }
    foreach ($p in @($Store.profiles)) { if ($p.folder) { $p.folder = & $remap ([string]$p.folder) } }
    foreach ($s in @(Get-PSTermSeparators -Store $Store)) { if ($s.folder) { $s.folder = & $remap ([string]$s.folder) } }
    if ($NewPath) { [void](Add-PSTermFolder -Store $Store -Path $NewPath) }

    # Two records can now share a path; keep the one that carries defaults.
    $seen = @{}
    $kept = @()
    foreach ($f in @($Store.folders | Sort-Object { [bool]$_.defaults } -Descending)) {
        $key = ([string]$f.path).ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $kept += $f
    }
    $Store.folders = $kept
    $true
}

function Remove-PSTermFolder {
    <#
    .SYNOPSIS
        Delete a folder. Its connections move up to the parent unless -DeleteContents.
    .OUTPUTS
        The ids of any connections deleted with it.
    #>
    param(
        [Parameter(Mandatory)]$Store,
        [Parameter(Mandatory)][string]$Path,
        [switch]$DeleteContents
    )

    $Path = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $Path)
    $parent = Get-PSTermParentFolder -Path $Path
    $deleted = @()

    $inside = {
        param([string]$p)
        $p -eq $Path -or (Test-PSTermPathBelow -Path $p -Parent $Path)
    }

    if ($DeleteContents) {
        $deleted = @(@($Store.profiles) | Where-Object { & $inside ([string]$_.folder) } | ForEach-Object { [string]$_.id })
        $Store.profiles = @(@($Store.profiles) | Where-Object { -not (& $inside ([string]$_.folder)) })
        $Store.pinned = @(@($Store.pinned) | Where-Object { $deleted -notcontains $_ })
    }
    else {
        $up = { param([string]$p) Join-PSTermFolderPath -Segments @($parent, $p.Substring($Path.Length).TrimStart('/')) }
        foreach ($p in @($Store.profiles)) {
            if (& $inside ([string]$p.folder)) {
                # Straight in the deleted folder: into the parent, where its old place number means nothing.
                if ([string]$p.folder -eq $Path -and $p.PSObject.Properties['order']) { $p.order = $null }
                $p.folder = & $up ([string]$p.folder)
            }
        }
        # Its subfolders move up with their settings and separators, unless the parent has a folder of that
        # name already: that one stays, and the connections simply join it.
        $taken = @{}
        foreach ($f in @($Store.folders)) { if ($f -and -not (& $inside ([string]$f.path))) { $taken[([string]$f.path).ToLowerInvariant()] = $true } }
        foreach ($f in @($Store.folders)) {
            if (-not $f -or -not (Test-PSTermPathBelow -Path ([string]$f.path) -Parent $Path)) { continue }
            $target = & $up ([string]$f.path)
            if ($taken.ContainsKey($target.ToLowerInvariant())) { continue }
            if ((Get-PSTermParentFolder -Path ([string]$f.path)) -eq $Path -and $f.PSObject.Properties['order']) { $f.order = $null }
            $f.path = $target
            $taken[$target.ToLowerInvariant()] = $true
        }
        foreach ($s in @(Get-PSTermSeparators -Store $Store)) { if ($s.folder -and (Test-PSTermPathBelow -Path ([string]$s.folder) -Parent $Path)) { $s.folder = & $up ([string]$s.folder) } }
    }

    # The folder itself, and whatever below it did not move up.
    $Store.folders = @(@($Store.folders) | Where-Object { $_ -and -not (& $inside ([string]$_.path)) })
    if ($Store.PSObject.Properties['separators']) { $Store.separators = @(Get-PSTermSeparators -Store $Store | Where-Object { -not (& $inside ([string]$_.folder)) }) }
    $deleted
}

function Move-PSTermProfileToFolder {
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Id, [AllowEmptyString()][string]$Path)
    $profile = Get-PSTermProfileById -Store $Store -Id $Id
    if (-not $profile) { return $false }
    $Path = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $Path)
    # Its place number belongs to the folder it leaves: in the new one it comes last until it is placed.
    if ([string]$profile.folder -ne $Path -and $profile.PSObject.Properties['order']) { $profile.order = $null }
    $profile.folder = $Path
    if ($Path) { [void](Add-PSTermFolder -Store $Store -Path $Path) }
    $true
}

function Get-PSTermBulkChoices {
    <#
    .SYNOPSIS
        The settings that can be changed on several connections at once, in the order the window shows them:
        key, caption, and the kinds of connection it applies to.
    #>
    ,@('folder', 'Folder', 'SSH,Telnet,Serial,Shell')
    ,@('loginCredentialId', 'Saved credential to log in with', 'SSH,Telnet')
    ,@('user', 'User name', 'SSH')
    ,@('port', 'Port', 'SSH,Telnet')
    ,@('autoAcceptHostKey', 'Accept new host keys automatically', 'SSH')
    ,@('autoReconnect', 'Reconnect by itself when the connection drops', 'SSH,Telnet')
    ,@('devicePreset', 'Device type', 'SSH,Telnet,Serial')
    ,@('dnsDomain', 'DNS domain', 'SSH,Telnet')
    ,@('mark', 'Tab colour', 'SSH,Telnet,Serial,Shell')
    ,@('scheme', 'Terminal colour scheme', 'SSH,Telnet,Serial,Shell')
    ,@('logging', 'Session log', 'SSH,Telnet,Serial,Shell')
}

function Get-PSTermBulkValue {
    <#
    .SYNOPSIS
        What a connection has now for one of the settings of Get-PSTermBulkChoices, written the way
        Set-PSTermProfilesBulk takes it. $null when the setting does not apply to this kind of connection.
    #>
    param([Parameter(Mandatory)]$Profile, [Parameter(Mandatory)][string]$Key)

    $applies = @()
    foreach ($choice in @(Get-PSTermBulkChoices)) { if ([string]$choice[0] -eq $Key) { $applies = @(([string]$choice[2]) -split ',') } }
    if ([string]$Profile.type -notin $applies) { return $null }
    $onOff = { param($flag) if ($flag) { 'On' } else { 'Off' } }
    switch ($Key) {
        'folder' { [string]$Profile.folder }
        'loginCredentialId' { [string]$Profile.loginCredentialId }
        'user' { [string]$Profile.ssh.user }
        'port' { if ($Profile.type -eq 'SSH') { [string]$Profile.ssh.port } else { [string]$Profile.telnet.port } }
        'autoAcceptHostKey' { & $onOff ([bool]$Profile.ssh.autoAcceptHostKey) }
        'autoReconnect' { & $onOff ([bool]$Profile.autoReconnect) }
        'devicePreset' { [string]$Profile.devicePreset }
        'dnsDomain' { $(if ($Profile.PSObject.Properties['dnsDomain']) { [string]$Profile.dnsDomain } else { '' }) }
        'mark' { [string]$Profile.mark }
        'scheme' { [string]$Profile.terminal.scheme }
        'logging' {
            if ($Profile.logging.enabled) { 'On' }
            elseif (-not $Profile.logging.PSObject.Properties['useFolder'] -or $Profile.logging.useFolder) { 'Folder' }
            else { 'Off' }
        }
    }
}

function Set-PSTermProfilesBulk {
    <#
    .SYNOPSIS
        Change one setting, or several, on many connections. Only the settings in -Changes are touched; a
        setting that does not apply to a kind of connection (a port on a serial line) leaves that one alone.
    .PARAMETER Changes
        A hashtable: the keys of Get-PSTermBulkChoices, each with the value to set.
    .OUTPUTS
        How many connections were changed.
    #>
    param([Parameter(Mandatory)]$Store, [string[]]$Ids = @(), [Parameter(Mandatory)][hashtable]$Changes)

    $applies = @{}
    foreach ($choice in @(Get-PSTermBulkChoices)) { $applies[[string]$choice[0]] = @(([string]$choice[2]) -split ',') }

    $count = 0
    foreach ($id in @($Ids | Select-Object -Unique)) {
        $p = Get-PSTermProfileById -Store $Store -Id $id
        if (-not $p) { continue }
        $touched = $false
        foreach ($key in @($Changes.Keys)) {
            if (-not $applies.ContainsKey([string]$key) -or [string]$p.type -notin $applies[[string]$key]) { continue }
            $value = $Changes[$key]
            switch ([string]$key) {
                'folder' { [void](Move-PSTermProfileToFolder -Store $Store -Id $id -Path ([string]$value)) }
                'loginCredentialId' { $p.loginCredentialId = [string]$value }
                'user' { $p.ssh.user = ([string]$value).Trim() }
                'port' {
                    $number = 0
                    if ([int]::TryParse([string]$value, [ref]$number) -and $number -ge 1 -and $number -le 65535) {
                        if ($p.type -eq 'SSH') { $p.ssh.port = $number } else { $p.telnet.port = $number }
                    }
                }
                'autoAcceptHostKey' { $p.ssh.autoAcceptHostKey = ($value -is [bool] -and $value) -or ($value -is [string] -and $value -eq 'On') }
                'autoReconnect' { $p.autoReconnect = ($value -is [bool] -and $value) -or ($value -is [string] -and $value -eq 'On') }
                'devicePreset' { $p.devicePreset = [string]$value }
                'dnsDomain' { $p | Add-Member -NotePropertyName dnsDomain -NotePropertyValue ([string]$value).Trim() -Force }
                'mark' { $p.mark = [string]$value }
                'scheme' { $p.terminal.scheme = [string]$value }
                'logging' {
                    # 'On' logs by the connection's own settings, 'Off' says outright that it does not log (whatever its
                    # folder does), 'Folder' leaves it to the folder.
                    $p.logging.enabled = ([string]$value -eq 'On')
                    $p.logging | Add-Member -NotePropertyName useFolder -NotePropertyValue ([string]$value -eq 'Folder') -Force
                }
            }
            $touched = $true
        }
        if ($touched) { $count++ }
    }
    $count
}

function Get-PSTermFolderDefaults {
    <#
    .SYNOPSIS
        The settings new connections in a folder start from: the nearest folder at
        or above this one that has any, or $null.
    #>
    param([Parameter(Mandatory)]$Store, [AllowEmptyString()][string]$Path)

    $found = Get-PSTermFolderSettingsPath -Store $Store -Path $Path
    if ($found) { return (Get-PSTermFolderRecord -Store $Store -Path $found).defaults }
    $null
}

function Get-PSTermFolderSettingsPath {
    <# The nearest folder at or above a path that has settings, or ''. #>
    param([Parameter(Mandatory)]$Store, [AllowNull()][AllowEmptyString()][string]$Path)

    $current = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $Path)
    while ($current) {
        $record = Get-PSTermFolderRecord -Store $Store -Path $current
        if ($record -and $record.defaults) { return [string]$record.path }
        $current = Get-PSTermParentFolder -Path $current
    }
    ''
}

function Copy-PSTermObject {
    param($Value)
    if ($null -eq $Value) { return $null }
    ($Value | ConvertTo-Json -Depth 8) | ConvertFrom-Json
}

function New-PSTermProfileInFolder {
    <#
    .SYNOPSIS
        A new connection that starts from its folder's default settings.
    .DESCRIPTION
        The defaults are copied, not linked: changing a folder's settings later does
        not rewrite connections that already exist. Logging is the exception while a folder
        has it on: it is not copied, the connection follows it. What is left out is what makes a
        connection itself - its name, address and port name - and trusting new host
        keys, which is not copied because it follows the folder (Get-PSTermHostKeyTrustFolder).
    #>
    param(
        [Parameter(Mandatory)]$Store,
        [AllowEmptyString()][string]$Folder = '',
        [string]$Name = 'New connection',
        [string]$Type = ''
    )

    $defaults = Get-PSTermFolderDefaults -Store $Store -Path $Folder
    $profile = New-PSTermProfile -Name $Name -Type $(if ($Type) { $Type } elseif ($defaults) { $defaults.type } else { 'SSH' })
    $profile.folder = $Folder

    if ($defaults) {
        $copy = Copy-PSTermObject -Value $defaults
        foreach ($section in 'ssh', 'telnet', 'serial', 'shell') {
            $keepHost = @{ ssh = 'host'; telnet = 'host'; serial = 'portName'; shell = 'commandLine' }[$section]
            foreach ($prop in $copy.$section.PSObject.Properties) {
                if ($prop.Name -eq $keepHost) { continue }
                $profile.$section.($prop.Name) = $prop.Value
            }
        }
        # Logging follows the folder (Get-PSTermLoggingProfile) while a folder has it on: a copy would stop following.
        $followsLogging = [bool](Get-PSTermLoggingFolder -Store $Store -Path $Folder)
        foreach ($section in 'terminal', 'logging', 'autoEnable') {
            if ($section -eq 'logging' -and $followsLogging) { continue }
            foreach ($prop in $copy.$section.PSObject.Properties) {
                # Colours and highlighting are not copied: they follow the folder (Get-PSTermTerminalLook).
                # The width too: Fit or a number set on the folder later reaches the connections in it.
                if ($section -eq 'terminal' -and $prop.Name -in @('theme', 'scheme', 'foreground', 'background', 'cursor', 'highlight', 'columns')) { continue }
                $profile.$section.($prop.Name) = $prop.Value
            }
        }
        $profile.autoInput = @($copy.autoInput)
        $profile.mark = [string]$copy.mark
        $profile.autoReconnect = [bool]$copy.autoReconnect
        if ($copy.PSObject.Properties['devicePreset']) { $profile.devicePreset = [string]$copy.devicePreset }
        $profile.ssh.autoAcceptHostKey = $false
    }
    $profile
}

# =============================================================================
# What follows a folder
# =============================================================================

function ConvertTo-PSTermColumns {
    <# A width as written in a connection or the settings ('Fit', '132', ...) as a number of columns; 0 = fit the window. #>
    param([string]$Text)
    $n = 0
    if ([int]::TryParse(([string]$Text).Trim(), [ref]$n) -and $n -ge 20 -and $n -le 500) { return $n }
    0
}

function Get-PSTermTerminalLook {
    <#
    .SYNOPSIS
        The colours and highlighting of a connection's terminal.
    .DESCRIPTION
        Each comes from the nearest place that sets it: the connection, its folders from the nearest one
        up, then the settings. A place that picks a colour scheme ends the search for single colours: those
        from further away belong to another scheme.
    .OUTPUTS
        Scheme, Foreground, Background, Cursor ('' = the scheme's), Highlight ($true/$false), Columns (0 = fit
        the window), and From:
        for what a folder supplies, the attribute -> the folder's path.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)]$Profile, $Settings)

    $look = @{ Scheme = ''; Foreground = ''; Background = ''; Cursor = ''; Highlight = ''; Columns = '' }
    $from = @{}
    $schemeFound = $false

    $take = {
        param($terminal, [string]$folder)
        if (-not $terminal) { return $schemeFound }
        $value = { param($name) if ($terminal.PSObject.Properties[$name]) { [string]$terminal.$name } else { '' } }
        if (-not $look.Highlight -and (& $value 'highlight')) { $look.Highlight = & $value 'highlight'; if ($folder) { $from.Highlight = $folder } }
        if (-not $look.Columns -and (& $value 'columns')) { $look.Columns = & $value 'columns'; if ($folder) { $from.Columns = $folder } }
        if ($schemeFound) { return $true }
        foreach ($pair in @(@('Foreground', 'foreground'), @('Background', 'background'), @('Cursor', 'cursor'))) {
            if (-not $look[$pair[0]] -and (& $value $pair[1])) { $look[$pair[0]] = & $value $pair[1]; if ($folder) { $from[$pair[0]] = $folder } }
        }
        $scheme = & $value 'scheme'
        # Before there were schemes, "Light" was the only thing a connection could say.
        if (-not $scheme -and (& $value 'theme') -eq 'Light') { $scheme = 'Light' }
        if (-not $scheme) { return $false }
        $look.Scheme = $scheme
        if ($folder) { $from.Scheme = $folder }
        $true
    }

    $schemeFound = & $take $Profile.terminal ''
    $current = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path ([string]$Profile.folder))
    while ($current) {
        $record = Get-PSTermFolderRecord -Store $Store -Path $current
        if ($record -and $record.defaults) { $schemeFound = & $take $record.defaults.terminal ([string]$record.path) }
        $current = Get-PSTermParentFolder -Path $current
    }
    if ($Settings) {
        $schemeFound = & $take ([pscustomobject]@{
                scheme = $Settings.terminalScheme; foreground = $Settings.terminalForeground; background = $Settings.terminalBackground
                cursor = $Settings.terminalCursor; highlight = $(if ($Settings.highlightKeywords) { 'On' } else { 'Off' })
                columns = $(if ($Settings.PSObject.Properties['terminalColumns']) { [string]$Settings.terminalColumns } else { '' }) }) ''
    }

    [pscustomobject]@{
        Scheme = $(if ($look.Scheme) { $look.Scheme } else { 'Dark' })
        Foreground = $look.Foreground; Background = $look.Background; Cursor = $look.Cursor
        Highlight = ($look.Highlight -eq 'On')
        Columns = (ConvertTo-PSTermColumns -Text $look.Columns)
        From = $from
    }
}

function Get-PSTermHostKeyTrustFolder {
    <#
    .SYNOPSIS
        The nearest folder at or above a path whose settings accept new host keys automatically, or ''.
    .DESCRIPTION
        Unlike the copied defaults this follows the folder: it holds for every connection in it and in
        its subfolders, also ones that were there, or were imported, before it was switched on. Switched
        off means "not set here", so a folder further down does not take it away.
    #>
    param([Parameter(Mandatory)]$Store, [AllowNull()][AllowEmptyString()][string]$Path)

    $current = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $Path)
    while ($current) {
        $record = Get-PSTermFolderRecord -Store $Store -Path $current
        if ($record -and $record.defaults -and $record.defaults.ssh.autoAcceptHostKey) { return [string]$record.path }
        $current = Get-PSTermParentFolder -Path $current
    }
    ''
}

function Get-PSTermLoggingFolder {
    <#
    .SYNOPSIS
        The nearest folder at or above a path whose settings have logging on, or ''.
    #>
    param([Parameter(Mandatory)]$Store, [AllowNull()][AllowEmptyString()][string]$Path)

    $current = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $Path)
    while ($current) {
        $record = Get-PSTermFolderRecord -Store $Store -Path $current
        if ($record -and $record.defaults -and $record.defaults.logging -and $record.defaults.logging.enabled) { return [string]$record.path }
        $current = Get-PSTermParentFolder -Path $current
    }
    ''
}

function Get-PSTermLoggingProfile {
    <#
    .SYNOPSIS
        The profile to log with: the connection itself, or a copy that logs the way its folder does.
    .DESCRIPTION
        Logging set on a folder holds for every connection in it and in its subfolders, also the ones
        that were there before it was switched on. A connection that logs itself keeps its own settings;
        one that has "use the folder's logging" switched off is left out. The copy is never saved.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)]$Profile)

    if ($Profile.logging.enabled) { return $Profile }
    if ($Profile.logging.PSObject.Properties['useFolder'] -and -not $Profile.logging.useFolder) { return $Profile }
    $folder = Get-PSTermLoggingFolder -Store $Store -Path ([string]$Profile.folder)
    if (-not $folder) { return $Profile }
    $copy = Copy-PSTermObject -Value $Profile
    $copy.logging = Copy-PSTermObject -Value (Get-PSTermFolderRecord -Store $Store -Path $folder).defaults.logging
    $copy
}

function Test-PSTermHostKeyTrust {
    <# True when a connection accepts a new host key without asking: by its own setting or a folder's. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)]$Profile)
    [bool]($Profile.ssh.autoAcceptHostKey -or (Get-PSTermHostKeyTrustFolder -Store $Store -Path ([string]$Profile.folder)))
}

function Get-PSTermConnectProfile {
    <#
    .SYNOPSIS
        The profile to connect with: the connection itself, or a copy with what it takes from its folders
        (accepting host keys, the DNS domain for a short host name). The copy is never saved.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)]$Profile, $Settings)

    $trust = $Profile.type -eq 'SSH' -and -not $Profile.ssh.autoAcceptHostKey -and (Test-PSTermHostKeyTrust -Store $Store -Profile $Profile)
    $hostText = switch ($Profile.type) { 'SSH' { [string]$Profile.ssh.host } 'Telnet' { [string]$Profile.telnet.host } default { '' } }
    $full = $hostText
    # A name ssh_config knows as a Host is ssh's to resolve: with a domain added, its settings would not apply.
    if ($hostText -and -not ($Profile.type -eq 'SSH' -and (Test-PSTermSshConfigAlias -Name $hostText))) {
        $domain = (Get-PSTermDnsDomain -Store $Store -Profile $Profile -Settings $Settings).Domain
        $full = Get-PSTermDnsQueryName -Name $hostText -Domain $domain
    }
    if (-not $trust -and $full -eq $hostText) { return $Profile }
    $copy = Copy-PSTermObject -Value $Profile
    if ($trust) { $copy.ssh.autoAcceptHostKey = $true }
    if ($full -ne $hostText) { if ($copy.type -eq 'SSH') { $copy.ssh.host = $full } else { $copy.telnet.host = $full } }
    $copy
}

function Test-PSTermSshConfigAlias {
    <# True when ~/.ssh/config has a Host line with exactly this name (read again only when the file changes). #>
    param([string]$Name)
    $path = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.ssh\config'
    if (-not $Name -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return $false }
    $stamp = (Get-Item -LiteralPath $path).LastWriteTimeUtc.Ticks
    if (-not (Test-Path variable:script:PSTermSshAliases) -or $script:PSTermSshAliases.Stamp -ne $stamp) {
        $names = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        try {
            foreach ($line in [System.IO.File]::ReadAllLines($path)) {
                if ($line -notmatch '^\s*Host(\s*=\s*|\s+)(?<names>.+)$') { continue }
                foreach ($token in ($Matches['names'] -split '\s+')) {
                    $alias = $token.Trim('"')
                    if ($alias -and $alias -notmatch '[*?!]') { [void]$names.Add($alias) }
                }
            }
        }
        catch { }
        $script:PSTermSshAliases = @{ Stamp = $stamp; Names = $names }
    }
    $script:PSTermSshAliases.Names.Contains($Name)
}

function Get-PSTermDnsDomain {
    <#
    .SYNOPSIS
        The DNS domain of a connection: its own, else the nearest folder's, else the one in Settings.
    .OUTPUTS
        Domain ('' = none: Windows' own search list) and From (the folder it came from, or '').
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)]$Profile, $Settings)

    $own = $(if ($Profile.PSObject.Properties['dnsDomain']) { ([string]$Profile.dnsDomain).Trim().Trim('.') } else { '' })
    if ($own) { return [pscustomobject]@{ Domain = $own; From = '' } }
    $current = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path ([string]$Profile.folder))
    while ($current) {
        $record = Get-PSTermFolderRecord -Store $Store -Path $current
        if ($record -and $record.defaults -and $record.defaults.PSObject.Properties['dnsDomain'] -and ([string]$record.defaults.dnsDomain).Trim()) {
            return [pscustomobject]@{ Domain = ([string]$record.defaults.dnsDomain).Trim().Trim('.'); From = [string]$record.path }
        }
        $current = Get-PSTermParentFolder -Path $current
    }
    $global = $(if ($Settings -and $Settings.PSObject.Properties['dnsDomain']) { ([string]$Settings.dnsDomain).Trim().Trim('.') } else { '' })
    [pscustomobject]@{ Domain = $global; From = '' }
}

function Get-PSTermDnsProposals {
    <#
    .SYNOPSIS
        What a DNS check found, as changes to offer.
    .DESCRIPTION
        Each entry: Profile, Host (as set), Query (the name asked for, with the domain), Reverse (the short name
        DNS gives the address, or ''), Forward (the address DNS gives the name, or '').
        For a connection set to an address: its name differs from DNS's -> Rename; its own name (with the
        domain) points somewhere else -> Address. For one set to a name that DNS does not know -> NotFound.
    .OUTPUTS
        Kind (Rename, Address, NotFound), Profile, From, To, Text.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()]$Entries)

    foreach ($e in @($Entries)) {
        $name = [string]$e.Profile.name
        if ([PSTerm.Automation.NameLookup]::LooksLikeAddress([string]$e.Host)) {
            if ($e.Reverse -and $e.Reverse -ne $name) {
                [pscustomobject]@{ Kind = 'Rename'; Profile = $e.Profile; From = $name; To = [string]$e.Reverse; Text = "$name  ->  $($e.Reverse)   ($($e.Host))" }
            }
            elseif ($e.Forward -and $e.Forward -ne $e.Host) {
                [pscustomobject]@{ Kind = 'Address'; Profile = $e.Profile; From = [string]$e.Host; To = [string]$e.Forward; Text = "${name}:  $($e.Host)  ->  $($e.Forward)   ($($e.Query))" }
            }
            elseif (-not $e.Reverse -and -not $e.Forward) {
                [pscustomobject]@{ Kind = 'NotFound'; Profile = $e.Profile; From = [string]$e.Host; To = ''; Text = "$name   ($($e.Host) has no name in DNS)" }
            }
        }
        elseif (-not $e.Forward) {
            [pscustomobject]@{ Kind = 'NotFound'; Profile = $e.Profile; From = [string]$e.Host; To = ''; Text = "$name   ($($e.Query) is not in DNS)" }
        }
    }
}

function Get-PSTermDnsQueryName {
    <# A short host name with the domain added ("sw1" + "site.example"); an address, a name with a dot, or no domain: as it is. #>
    param([string]$Name, [string]$Domain)
    $Name = ([string]$Name).Trim()
    if (-not $Name -or -not $Domain -or $Name.Contains('.') -or $Name.Contains(':') -or $Name -eq 'localhost' -or [PSTerm.Automation.NameLookup]::LooksLikeAddress($Name)) { return $Name }
    "$Name.$($Domain.Trim().Trim('.'))"
}

# =============================================================================
# Connections from a network scan
# =============================================================================

function Get-PSTermScanKnown {
    <# The name of an SSH connection that already reaches this address or name on this port, or ''. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)]$Found)
    $names = @($Found.Address)
    if ($Found.Name) { $names += $Found.Name, ($Found.Name -split '\.')[0] }
    foreach ($p in @($Store.profiles)) {
        if ([string]$p.type -ne 'SSH' -or [int]$p.ssh.port -ne $Found.Port) { continue }
        if ($names -contains ([string]$p.ssh.host).Trim()) { return [string]$p.name }
    }
    ''
}

function Add-PSTermScanned {
    <#
    .SYNOPSIS
        Make SSH connections for devices a scan found, in a folder (with its default settings), named by DNS
        where it has a name. Returns how many were made.
    #>
    param([Parameter(Mandatory)]$Store, [AllowEmptyCollection()][object[]]$Found, [AllowEmptyString()][string]$Folder)

    if ($Folder) { [void](Add-PSTermFolder -Store $Store -Path $Folder) }
    $added = 0
    foreach ($device in @($Found)) {
        $name = $(if ($device.Name) { ($device.Name -split '\.')[0] } else { $device.Address })
        if ($name -match '^\d+$') { $name = $device.Address }
        $profile = New-PSTermProfileInFolder -Store $Store -Folder $Folder -Name (Get-PSTermUniqueProfileName -Store $Store -Name $name) -Type 'SSH'
        $profile.type = 'SSH'
        $profile.ssh.host = $device.Address
        $profile.ssh.port = $device.Port
        $Store.profiles = @(@($Store.profiles) + $profile)
        $added++
    }
    $added
}

# =============================================================================
# Pinned connections
# =============================================================================

function Test-PSTermPinned {
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Id)
    @($Store.pinned) -contains $Id
}

function Set-PSTermPinned {
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Id, [bool]$Pinned = $true)
    $rest = @(@($Store.pinned) | Where-Object { $_ -and $_ -ne $Id })
    $Store.pinned = if ($Pinned) { @($rest + $Id) } else { $rest }
}

# =============================================================================
# Credentials
# =============================================================================
# Named logins and secrets, used to log in (a connection or a folder picks one),
# to enter enable mode, by plugins, rollouts and snippets, and from the toolbar.

function Get-PSTermCredentialById {
    param([Parameter(Mandatory)]$Store, [string]$Id)
    if (-not $Id) { return $null }
    @($Store.credentials) | Where-Object { $_.id -eq $Id } | Select-Object -First 1
}

function Get-PSTermProfileLogin {
    <#
    .SYNOPSIS
        What a connection - or a folder's settings - sets itself to log in with: through a saved
        credential, or typed into it.
    .OUTPUTS
        User and Key (into the secret store), and Credential: the name of the saved credential, or ''.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)]$Profile)

    $user = [string]$Profile.ssh.user
    $key = [string]$Profile.credentialKey
    $name = ''
    $id = if ($Profile.PSObject.Properties['loginCredentialId']) { [string]$Profile.loginCredentialId } else { '' }
    $credential = Get-PSTermCredentialById -Store $Store -Id $id
    if ($credential) {
        $name = [string]$credential.name
        $key = [string]$credential.secretKey
        if ($credential.username) { $user = [string]$credential.username }
    }
    [pscustomobject]@{ User = $user; Key = $key; Credential = $name }
}

function Get-PSTermKeyPassphrase {
    <# The saved passphrase of a connection's SSH key file, or $null. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Profile)
    if ([string]$Profile.type -ne 'SSH' -or -not $Profile.ssh.PSObject.Properties['passphraseCredentialId']) { return $null }
    $credential = Get-PSTermCredentialById -Store $Store -Id ([string]$Profile.ssh.passphraseCredentialId)
    if (-not $credential) { return $null }
    Get-PSTermSecret -Root $Root -Key ([string]$credential.secretKey)
}

function Get-PSTermCredentialUse {
    <# How many connections and folders point at a saved credential, to log in or to enable. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Id)
    $uses = { param($p) $p -and (([string]$p.loginCredentialId -eq $Id) -or ([string]$p.autoEnable.credentialId -eq $Id) -or ([string]$p.ssh.passphraseCredentialId -eq $Id)) }
    [pscustomobject]@{
        Connections = @(@($Store.profiles) | Where-Object { & $uses $_ }).Count
        Folders     = @(@($Store.folders) | Where-Object { & $uses $_.defaults }).Count
    }
}

function Set-PSTermCredential {
    <#
    .SYNOPSIS
        Add or update a saved credential. The secret goes to the encrypted store.
    #>
    param(
        [Parameter(Mandatory)]$Store,
        [Parameter(Mandatory)][string]$Root,
        [string]$Id,
        [Parameter(Mandatory)][string]$Name,
        [string]$Username = '',
        [AllowEmptyString()][string]$Secret
    )

    $existing = if ($Id) { Get-PSTermCredentialById -Store $Store -Id $Id } else { $null }
    if (-not $existing) {
        $existing = [pscustomobject]@{ id = [guid]::NewGuid().ToString('N'); name = $Name; username = $Username; secretKey = '' }
        $Store.credentials = @(@($Store.credentials) + $existing)
    }

    $existing.name = $Name
    $existing.username = $Username
    $existing.secretKey = "cred:$($existing.id)"
    # A blank secret on an existing credential means "unchanged", so a rename does
    # not require typing the password again.
    if ($PSBoundParameters.ContainsKey('Secret') -and ($Secret -ne '' -or -not $Id)) {
        [void](Set-PSTermSecret -Root $Root -Key $existing.secretKey -Value $Secret)
    }
    $existing
}

function Remove-PSTermCredential {
    <# Delete a saved login, save the list, and then its password if the login is really gone. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Id)
    $cred = Get-PSTermCredentialById -Store $Store -Id $Id
    if (-not $cred) { return }
    $Store.credentials = @(@($Store.credentials) | Where-Object { $_.id -ne $Id })
    # Whatever pointed at it no longer does. The user name is not a secret and stays where it was used.
    foreach ($p in @(@($Store.profiles) + @($Store.folders | ForEach-Object { $_.defaults }))) {
        if (-not $p) { continue }
        if ($p.autoEnable.credentialId -eq $Id) { $p.autoEnable.credentialId = '' }
        if ([string]$p.ssh.passphraseCredentialId -eq $Id) { $p.ssh.passphraseCredentialId = '' }
        if ([string]$p.loginCredentialId -eq $Id) {
            $p.loginCredentialId = ''
            if (-not $p.ssh.user -and $cred.username) { $p.ssh.user = [string]$cred.username }
        }
    }
    Save-PSTermProfiles -Root $Root -Store $Store
    # One another PC changed meanwhile is still there, and keeps its password.
    if (-not (Get-PSTermCredentialById -Store $Store -Id $Id)) { Remove-PSTermSecret -Root $Root -Key ([string]$cred.secretKey) }
}

function Get-PSTermFolderLogin {
    <#
    .SYNOPSIS
        What the folders of a connection supply to log in with: the user name and where a password is saved.
    .DESCRIPTION
        Both follow the folders: each comes from the nearest folder at or above the path that has one, so a
        subfolder whose settings leave them empty passes on those from above. A folder that picks a saved
        credential has that credential's user name and password.

        A password belongs to a user and is never tried for another one (on a device with central logins that
        is a failed attempt - and a lockout - for somebody else's account). A folder's password belongs to
        the user it names. Saved without a user name in the folder whose settings apply, it goes with
        whichever user is used; further up, it belongs to the user named above it, if there is one.
    .PARAMETER User
        The user name set nearer than these folders (by the connection), if any.
    .PARAMETER Inherited
        The path is the parent of the folder whose settings apply, as when that folder is being edited.
    .OUTPUTS
        User and UserFolder, CredentialKey and PasswordFolder, and Credential and UserCredential: the saved
        credential the password or the user name comes from. Empty where the folders have nothing.
    #>
    param(
        [Parameter(Mandatory)]$Store,
        [AllowNull()][AllowEmptyString()][string]$Path,
        [AllowEmptyString()][string]$User = '',
        [switch]$Inherited
    )

    $chain = @()
    $current = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $Path)
    while ($current) {
        $record = Get-PSTermFolderRecord -Store $Store -Path $current
        if ($record -and $record.defaults) { $chain += $record }
        $current = Get-PSTermParentFolder -Path $current
    }

    $levels = @($chain | ForEach-Object { Get-PSTermProfileLogin -Store $Store -Profile $_.defaults })

    # For each of them, the user named there or above it.
    $owners = New-Object string[] $chain.Count
    $named = ''
    $namedBy = ''
    $namedFrom = ''
    for ($i = $chain.Count - 1; $i -ge 0; $i--) {
        if ($levels[$i].User) { $named = $levels[$i].User; $namedBy = [string]$chain[$i].path; $namedFrom = $levels[$i].Credential }
        $owners[$i] = $named
    }

    $effective = if ($User) { $User } else { $named }
    $key = ''
    $keyFolder = ''
    $keyFrom = ''
    for ($i = 0; $i -lt $chain.Count; $i++) {
        $folderKey = $levels[$i].Key
        if (-not $folderKey) { continue }
        $owner = if ($i -eq 0 -and -not $Inherited) { $levels[$i].User } else { $owners[$i] }
        if (-not $owner -or $owner -eq $effective) { $key = $folderKey; $keyFolder = [string]$chain[$i].path; $keyFrom = $levels[$i].Credential; break }
    }

    [pscustomobject]@{ User = $named; UserFolder = $namedBy; UserCredential = $namedFrom; CredentialKey = $key; PasswordFolder = $keyFolder; Credential = $keyFrom }
}

function Resolve-PSTermLogin {
    <#
    .SYNOPSIS
        The user name and password to log in with: the connection's own (typed, or its saved
        credential), then its folders' (Get-PSTermFolderLogin).
    .OUTPUTS
        User and Password, either may be empty, and Credential: the saved credential they came from, or ''.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Profile)

    $own = Get-PSTermProfileLogin -Store $Store -Profile $Profile
    $user = $own.User
    $key = $own.Key
    $from = $own.Credential

    if (-not $user -or -not $key) {
        $folder = Get-PSTermFolderLogin -Store $Store -Path ([string]$Profile.folder) -User $user
        if (-not $user) { $user = $folder.User; if (-not $from) { $from = $folder.UserCredential } }
        if (-not $key) { $key = $folder.CredentialKey; if (-not $from) { $from = $folder.Credential } }
    }
    # "Connect as another user": no saved password is tried for them.
    if ($Profile.PSObject.Properties['askPassword'] -and $Profile.askPassword) { $key = ''; $from = '' }
    # The setting every SSH connection falls back to, in one place, so the terminal and the plugin host agree.
    if (-not $user -and [string]$Profile.type -eq 'SSH') { $user = [string](Import-PSTermSettings -Root $Root).defaultSshUser }

    $password = if ($key) { Get-PSTermSecret -Root $Root -Key $key } else { $null }
    [pscustomobject]@{ User = $user; Password = $password; Credential = $from }
}

# =============================================================================
# CSV import
# =============================================================================

function Read-PSTermCsv {
    <#
    .SYNOPSIS
        Read a CSV file, working out the delimiter from the header line.
    .OUTPUTS
        An object with Columns and Rows.
    #>
    param([Parameter(Mandatory)][string]$Path)

    # UTF-8 if it is UTF-8; an Excel "CSV" saved on a German Windows is not, and read as UTF-8 its
    # umlauts silently become replacement characters. Latin-1 holds the same letters as Windows-1252.
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    try { $text = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($bytes) }
    catch { $text = [System.Text.Encoding]::GetEncoding(28591).GetString($bytes) }
    $text = $text.TrimStart([char]0xFEFF)
    $firstLine = ($text -split "`r?`n" | Select-Object -First 1)
    $delimiter = ','
    $best = -1
    foreach ($candidate in @(',', ';', "`t", '|')) {
        $count = @($firstLine.ToCharArray() | Where-Object { $_ -eq $candidate[0] }).Count
        if ($count -gt $best) { $best = $count; $delimiter = $candidate }
    }

    $rows = @($text | ConvertFrom-Csv -Delimiter $delimiter)
    $columns = if ($rows.Count -gt 0) { @($rows[0].PSObject.Properties.Name) } else { @($firstLine -split [regex]::Escape($delimiter)) }
    [pscustomobject]@{ Columns = $columns; Rows = $rows; Delimiter = $delimiter }
}

function Get-PSTermCsvGuess {
    <#
    .SYNOPSIS
        Guess which column holds what, from the header names. Handles the English
        and German headers of a NetBox IP address export.
    #>
    param([Parameter(Mandatory)][string[]]$Columns)

    $find = {
        param([string[]]$patterns)
        foreach ($pattern in $patterns) {
            foreach ($c in $Columns) { if ($c -match $pattern) { return $c } }
        }
        ''
    }

    [pscustomobject]@{
        Host   = (& $find @('^ip[- ]?adress', '^ip[- ]?address', '^address', '^host(name)?$', '^ip$', 'adress'))
        Name   = (& $find @('^dns[- ]?name', '^name$', '^hostname$', '^device', '^bezeichnung'))
        Notes  = (& $find @('^beschreibung', '^description', '^comment', '^notes?$', '^kommentar'))
        Folder = (& $find @('^folder$', '^ordner$', '^group$', '^gruppe$', '^site$', '^standort$', '^rolle$', '^role$'))
    }
}

function ConvertFrom-PSTermCsvRows {
    <#
    .SYNOPSIS
        Turn CSV rows into connection profiles (not yet saved).
    .PARAMETER Mapping
        Column names: Host (required), Name, Notes, Folder.
    .PARAMETER BaseFolder
        Folder the imported connections go under.
    .PARAMETER GroupBy
        A column whose values become subfolders, e.g. the device model.
    #>
    param(
        [Parameter(Mandatory)]$Store,
        [Parameter(Mandatory)]$Rows,
        [Parameter(Mandatory)]$Mapping,
        [string]$Type = 'SSH',
        [string]$BaseFolder = '',
        [string]$GroupBy = '',
        [switch]$StripPrefixLength
    )

    # Callers pass a hashtable or an object, with some keys left out.
    $map = @{ Host = ''; Name = ''; Notes = ''; Folder = '' }
    if ($Mapping -is [hashtable]) { foreach ($k in $Mapping.Keys) { $map[$k] = [string]$Mapping[$k] } }
    else { foreach ($prop in $Mapping.PSObject.Properties) { $map[$prop.Name] = [string]$prop.Value } }

    $profiles = @()
    foreach ($row in @($Rows)) {
        $value = {
            param($column)
            if (-not $column -or -not ($row.PSObject.Properties.Name -contains $column)) { return '' }
            ([string]$row.$column).Trim()
        }

        $address = & $value $map.Host
        if (-not $address) { continue }
        # NetBox exports 10.0.0.5/24; the prefix length is not part of the address.
        if ($StripPrefixLength) { $address = ($address -replace '/\d+$', '') }

        $name = & $value $map.Name
        $notes = & $value $map.Notes
        $folder = $BaseFolder

        $rowFolder = & $value $map.Folder
        if ($rowFolder) { $folder = Join-PSTermFolderPath -Segments @($folder, $rowFolder) }
        $group = & $value $GroupBy
        # "Headquarters/Core" in a folder column means two levels; in a model or role column the slash is part of the name.
        if ($group) {
            $levels = $(if ($GroupBy -match '^(folder|ordner|path|pfad|group|gruppe)$') { @($group -split '[\\/]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @($group -replace '[\\/]', '-') })
            $folder = Join-PSTermFolderPath -Segments (@($folder) + $levels)
        }

        $profile = New-PSTermProfileInFolder -Store $Store -Folder $folder -Type $Type -Name $(if ($name) { $name } else { $address })
        switch ($Type) {
            'Telnet' { $profile.telnet.host = $address }
            default  { $profile.ssh.host = $address }
        }
        if (-not $name) { $profile.autoName = $true }
        $profile.notes = $notes
        $profiles += $profile
    }
    $profiles
}

# =============================================================================
# PSTerm session files
# =============================================================================

$script:SessionFileFormat = 'psterm-sessions'

function Export-PSTermSessions {
    <#
    .SYNOPSIS
        Write connections and their folders to a file that can be shared.
    .DESCRIPTION
        The file is JSON. Passwords are never included - they are bound to one
        Windows account on one machine and should not travel - so an imported
        connection asks for its password again (or takes the folder's).
    #>
    param(
        [Parameter(Mandatory)]$Store,
        [Parameter(Mandatory)][string]$Path,
        $Profiles,
        [string[]]$FolderPaths = @()
    )

    if ($null -eq $Profiles) { $Profiles = @($Store.profiles) }

    $strip = {
        param($p)
        $copy = Copy-PSTermObject -Value $p
        # A saved credential stays behind, its user name travels like a typed one.
        $login = Get-PSTermCredentialById -Store $Store -Id ([string]$copy.loginCredentialId)
        if ($login -and $login.username) { $copy.ssh.user = [string]$login.username }
        $copy.loginCredentialId = ''
        $copy.credentialKey = ''
        $copy.autoEnable.credentialId = ''
        if ($copy.ssh.PSObject.Properties['passphraseCredentialId']) { $copy.ssh.passphraseCredentialId = '' }
        $copy
    }

    $profileList = @(@($Profiles) | ForEach-Object { & $strip $_ })

    # Folders travel with their default settings, and so do the folders above.
    $wanted = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $profileList) { if ($p.folder) { [void]$wanted.Add([string]$p.folder) } }
    foreach ($f in $FolderPaths) { if ($f) { [void]$wanted.Add($f) } }
    foreach ($f in @($wanted)) {
        $parent = Get-PSTermParentFolder -Path $f
        while ($parent) { [void]$wanted.Add($parent); $parent = Get-PSTermParentFolder -Path $parent }
    }

    $folderList = @()
    foreach ($record in @($Store.folders)) {
        if (-not $wanted.Contains([string]$record.path)) { continue }
        $folderList += [pscustomobject]@{
            path     = [string]$record.path
            defaults = $(if ($record.defaults) { & $strip $record.defaults } else { $null })
        }
    }

    $document = [pscustomobject]@{
        format   = $script:SessionFileFormat
        version  = 1
        exported = (Get-Date).ToString('s')
        note     = 'PSTerm sessions. Passwords are not included.'
        folders  = $folderList
        profiles = $profileList
    }
    [System.IO.File]::WriteAllText($Path, ($document | ConvertTo-Json -Depth 9), (New-Object System.Text.UTF8Encoding($false)))
    @($profileList).Count
}

function Import-PSTermSessions {
    <#
    .SYNOPSIS
        Read a PSTerm session file. Returns the profiles and folder records,
        with new ids, ready to be merged into the store.
    #>
    param([Parameter(Mandatory)][string]$Path)

    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    try { $data = $raw | ConvertFrom-Json }
    catch { throw "This is not a PSTerm session file: $($_.Exception.Message)" }

    if (-not ($data.PSObject.Properties.Name -contains 'format') -or $data.format -ne $script:SessionFileFormat) {
        throw 'This is not a PSTerm session file.'
    }
    if ($data.version -gt 1) {
        throw "This file was written by a newer PSTerm (format version $($data.version))."
    }

    # What the file asked for that was not taken over, counted by kind, so the user can be told.
    $left = [ordered]@{}
    $profiles = @()
    foreach ($p in @($data.profiles)) {
        if (-not $p) { continue }
        $merged = Merge-PSTermProfileDefaults -Profile $p
        $merged.id = [guid]::NewGuid().ToString('N')
        Protect-PSTermImportedProfile -Profile $merged -Left $left
        $profiles += $merged
    }

    $folders = @()
    foreach ($f in @($data.folders)) {
        if (-not $f) { continue }
        $record = ConvertTo-PSTermFolderRecord -Value $f
        if ($record.defaults) { Protect-PSTermImportedProfile -Profile $record.defaults -Left $left }
        $folders += $record
    }

    [pscustomobject]@{ Profiles = $profiles; Folders = $folders; Left = @($left.Keys | ForEach-Object { "$_ ($($left[$_]))" }) }
}

function Protect-PSTermImportedProfile {
    <#
    .SYNOPSIS
        Take the things out of a profile read from a shared file that would act on this computer or on a
        stored secret without the user having looked at them.
    .DESCRIPTION
        A file somebody else wrote may name any stored secret (so it is typed into their host), run a command
        line, pass extra options to ssh, trust host keys without asking, or log to any path. None of that is
        taken over; what the file is for - host, user, port, type and the rest - is. -Left collects what was
        dropped, by kind, for the message the user gets.
    #>
    param([Parameter(Mandatory)]$Profile, [Parameter(Mandatory)]$Left)

    $note = { param($what) if ($Left.Contains($what)) { $Left[$what] = [int]$Left[$what] + 1 } else { $Left[$what] = 1 } }

    # Only fields the schema knows.
    $template = New-PSTermProfile
    $known = $template.PSObject.Properties.Name
    foreach ($name in @($Profile.PSObject.Properties.Name)) {
        if ($known -notcontains $name) { $Profile.PSObject.Properties.Remove($name) }
    }
    # A section that is not a section (a string where the settings should be) is replaced by the default one.
    foreach ($prop in $template.PSObject.Properties) {
        if ($prop.Value -is [pscustomobject] -and -not ($Profile.($prop.Name) -is [pscustomobject])) { $Profile.($prop.Name) = $prop.Value }
    }

    if ($Profile.credentialKey) { & $note 'stored password references' }
    $Profile.credentialKey = ''
    if ($Profile.autoEnable.credentialId) { & $note 'stored password references' }
    $Profile.autoEnable.credentialId = ''
    if ($Profile.loginCredentialId) { & $note 'stored password references' }
    $Profile.loginCredentialId = ''
    if ($Profile.ssh.PSObject.Properties['passphraseCredentialId'] -and $Profile.ssh.passphraseCredentialId) { & $note 'stored password references'; $Profile.ssh.passphraseCredentialId = '' }

    # A domain would quietly send every short host name somewhere else (sw1 -> sw1.their.example).
    if ($Profile.PSObject.Properties['dnsDomain'] -and ([string]$Profile.dnsDomain).Trim()) { & $note 'DNS domains'; $Profile.dnsDomain = '' }

    if ($Profile.shell.commandLine) { & $note 'shell command lines'; $Profile.shell.commandLine = '' }
    if ($Profile.shell.workingDirectory -match '^\s*[\\/]{2}') { & $note 'network paths'; $Profile.shell.workingDirectory = '' }

    $ssh = $Profile.ssh
    if (@($ssh.extraOptions).Count -gt 0) { & $note 'extra ssh options'; $ssh.extraOptions = @() }
    if ($ssh.remoteCommand) { & $note 'remote commands'; $ssh.remoteCommand = '' }
    if ($ssh.forwardAgent) { & $note 'agent forwarding'; $ssh.forwardAgent = $false }
    if ($ssh.autoAcceptHostKey) { & $note 'automatic host key acceptance'; $ssh.autoAcceptHostKey = $false }
    if ($ssh.allowLegacyAlgorithms) { & $note 'legacy algorithm switches'; $ssh.allowLegacyAlgorithms = $false }
    if ($ssh.identityFile -match '^\s*[\\/]{2}') { & $note 'network paths'; $ssh.identityFile = '' }
    if ($ssh.PSObject.Properties['certificateFile'] -and $ssh.certificateFile -match '^\s*[\\/]{2}') { & $note 'network paths'; $ssh.certificateFile = '' }

    # A log may only be written below the logs folder: no drive, no network path, no '..'.
    $logTemplate = [string]$Profile.logging.pathTemplate
    if ($logTemplate -match '^\s*([A-Za-z]:|[\\/])' -or $logTemplate -match '(^|[\\/])\.\.([\\/]|$)') {
        & $note 'log locations'
        $Profile.logging.pathTemplate = 'Logs\{name}-{date}.log'
    }
}

function Set-PSTermImportFolder {
    <#
    .SYNOPSIS
        Move what an importer read from its own folder (-From, e.g. 'PuTTY') into the one chosen (-To, '' = the
        top level). With -Flatten the source's subfolders go and everything lands in -To itself.
    #>
    param([Parameter(Mandatory)]$Profiles, [string]$From = '', [string]$To = '', [switch]$Flatten)

    $fromSegments = @(Split-PSTermFolderPath -Path $From)
    $toSegments = @(Split-PSTermFolderPath -Path $To)
    foreach ($profile in @($Profiles)) {
        $segments = @(Split-PSTermFolderPath -Path ([string]$profile.folder))
        $same = $segments.Count -ge $fromSegments.Count
        for ($i = 0; $same -and $i -lt $fromSegments.Count; $i++) { $same = $segments[$i] -eq $fromSegments[$i] }
        $rest = $(if ($same) { @($segments | Select-Object -Skip $fromSegments.Count) } else { $segments })
        if ($Flatten) { $rest = @() }
        $profile.folder = Join-PSTermFolderPath -Segments (@($toSegments) + @($rest))
    }
}

function Merge-PSTermImportedSessions {
    <#
    .SYNOPSIS
        Add imported connections and folders to the store. A connection that
        already exists in the same folder under the same name is skipped.
    .OUTPUTS
        The number of connections added.
    #>
    param(
        [Parameter(Mandatory)]$Store,
        [Parameter(Mandatory)]$Profiles,
        $Folders = @()
    )

    foreach ($record in @($Folders)) {
        if (-not $record -or -not $record.PSObject.Properties['path']) { continue }
        $existing = Add-PSTermFolder -Store $Store -Path ([string]$record.path)
        # Defaults from the file never replace ones that are already set up here.
        if ($existing -and -not $existing.defaults -and $record.defaults) { $existing.defaults = $record.defaults }
    }

    $added = 0
    foreach ($profile in @($Profiles)) {
        $duplicate = @($Store.profiles) | Where-Object { $_.name -eq $profile.name -and $_.folder -eq $profile.folder }
        if ($duplicate) { continue }
        if ($profile.folder) { [void](Add-PSTermFolder -Store $Store -Path ([string]$profile.folder)) }
        # The same name in another folder is a different connection; it gets a number so names stay unique.
        $profile.name = Get-PSTermUniqueProfileName -Store $Store -Name ([string]$profile.name)
        [void](Set-PSTermProfile -Store $Store -Profile $profile)
        $added++
    }
    $added
}

# ---- the order of the session list ---------------------------------------------------
# Each folder (and the top level) is ordered by name, by host name, by IP address, by type, or by hand. A folder
# without its own choice is ordered like the folder above it. Connections, folder records and separators carry an
# "order" number: by hand it is the order itself; otherwise it only says which part between two separators an
# entry is in, and each part is sorted on its own, folders first.

function Get-PSTermSortChoices {
    [ordered]@{ name = 'By name'; host = 'By host name'; ip = 'By IP address'; type = 'By type'; manual = 'By hand (drag to arrange)' }
}

function Get-PSTermNaturalKey {
    <# Text that sorts "sw2" before "sw10": every run of digits padded to the same width. #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    [PSTerm.Render.NaturalOrder]::Key([string]$Text)
}

function Get-PSTermHostSortKey {
    <# Sorts IPv4 addresses by their numbers, then host names, then connections without either. #>
    param([Parameter(Mandatory)]$Profile)
    $hostName = switch ([string]$Profile.type) {
        'SSH' { [string]$Profile.ssh.host }
        'Telnet' { [string]$Profile.telnet.host }
        'Serial' { [string]$Profile.serial.portName }
        default { '' }
    }
    $name = Get-PSTermNaturalKey -Text ([string]$Profile.name)
    if ($hostName -match '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') {
        return '0|' + ((1..4 | ForEach-Object { ([int]$Matches[$_]).ToString('000') }) -join '.') + '|' + $name
    }
    if ($hostName) { return '1|' + (Get-PSTermNaturalKey -Text $hostName) + '|' + $name }
    '2|' + $name
}

# Addresses looked up for sorting by IP address: connections with a host name instead of an address. By
# connection id, with the host name it was looked up for. Ids still to look up are collected while sorting
# (SessionTree.ps1 looks them up without holding the window).
$script:PSTermSortAddresses = @{}
$script:PSTermSortWanted = @{}

function ConvertTo-PSTermAddressKey {
    <# An address as text that sorts by its numbers ('' when the text is no address): IPv4 before IPv6. #>
    param([AllowEmptyString()][string]$Text)
    if ($Text -match '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') {
        return '0|' + ((1..4 | ForEach-Object { ([int]$Matches[$_]).ToString('000') }) -join '.')
    }
    $address = $null
    if ($Text.Contains(':') -and [System.Net.IPAddress]::TryParse($Text, [ref]$address)) {
        return '1|' + [BitConverter]::ToString($address.GetAddressBytes())
    }
    ''
}

function Get-PSTermAddressSortKey {
    <#
    .SYNOPSIS
        Sorts by IP address: the address entered, else the one its host name was looked up as. Connections
        without a known address follow, by host name.
    #>
    param([Parameter(Mandatory)]$Profile)
    $hostName = switch ([string]$Profile.type) {
        'SSH' { ([string]$Profile.ssh.host).Trim() }
        'Telnet' { ([string]$Profile.telnet.host).Trim() }
        default { '' }
    }
    $name = Get-PSTermNaturalKey -Text ([string]$Profile.name)
    if (-not $hostName) { return '3|' + $name }
    $key = ConvertTo-PSTermAddressKey -Text $hostName
    if (-not $key) {
        $known = $script:PSTermSortAddresses[[string]$Profile.id]
        if ($known -and $known.Host -eq $hostName) { $key = ConvertTo-PSTermAddressKey -Text $known.Address }
        else { $script:PSTermSortWanted[[string]$Profile.id] = $true }
    }
    if ($key) { return $key + '|' + $name }
    '2|' + (Get-PSTermNaturalKey -Text $hostName) + '|' + $name
}

function Get-PSTermSeparators {
    param([Parameter(Mandatory)]$Store)
    if ($Store.PSObject.Properties['separators']) { @(@($Store.separators) | Where-Object { $_ }) } else { @() }
}

function Get-PSTermEntryOrder {
    <# An entry's place number; one never placed comes last. #>
    param($Object)
    if ($Object -and $Object.PSObject.Properties['order'] -and $null -ne $Object.order) { [double]$Object.order } else { [double]::MaxValue }
}

function Get-PSTermFolderSort {
    <#
    .SYNOPSIS
        How a folder (or '' for the top level) is ordered: By (name, host, type or manual), Descending, and Own
        (false when it is ordered like a folder above it).
    #>
    param([Parameter(Mandatory)]$Store, [AllowEmptyString()][string]$Path)
    $at = $Path
    while ($true) {
        $record = $(if ($at) { Get-PSTermFolderRecord -Store $Store -Path $at } else { $Store })
        $by = $(if ($record -and $record.PSObject.Properties['sort']) { [string]$record.sort } else { '' })
        if ((Get-PSTermSortChoices).Contains($by)) {
            return [pscustomobject]@{ By = $by; Descending = [bool]($record.PSObject.Properties['descending'] -and $record.descending); Own = ($at -eq $Path) }
        }
        if (-not $at) { return [pscustomobject]@{ By = 'name'; Descending = $false; Own = (-not $Path) } }
        $at = Get-PSTermParentFolder -Path $at
    }
}

function Set-PSTermFolderSort {
    <# Set how a folder is ordered; By '' orders it like the folder above it (the top level: by name). #>
    param([Parameter(Mandatory)]$Store, [AllowEmptyString()][string]$Path, [AllowEmptyString()][string]$By, [bool]$Descending)
    $record = $(if ($Path) { Add-PSTermFolder -Store $Store -Path $Path } else { $Store })
    $record | Add-Member -NotePropertyName sort -NotePropertyValue $By -Force
    $record | Add-Member -NotePropertyName descending -NotePropertyValue $Descending -Force
}

function New-PSTermEntry {
    param([string]$Kind, [string]$Value, $Object, [string]$Name)
    [pscustomobject]@{ Kind = $Kind; Value = $Value; Object = $Object; Name = $Name }
}

function Sort-PSTermEntries {
    <#
    .SYNOPSIS
        Put a folder's entries (from New-PSTermEntry: Kind f, p or s) in the order the session list shows them.
    #>
    param([Parameter(Mandatory)]$Store, [AllowEmptyString()][string]$Path, [AllowEmptyCollection()][object[]]$Entries)

    $Entries = @(foreach ($entry in $Entries) { if ($entry) { $entry } })
    if ($Entries.Count -lt 2) { return $Entries }
    $sort = Get-PSTermFolderSort -Store $Store -Path $Path
    $kindRank = @{ f = 0; p = 1; s = 2 }
    if ($sort.By -eq 'manual') {
        return @($Entries | Sort-Object @{ Expression = { Get-PSTermEntryOrder $_.Object } }, @{ Expression = { $kindRank[$_.Kind] } }, @{ Expression = { Get-PSTermNaturalKey $_.Name } })
    }

    $separators = @(foreach ($entry in $Entries) { if ($entry.Kind -eq 's') { $entry } })
    if ($separators.Count -gt 1) { $separators = @($separators | Sort-Object @{ Expression = { Get-PSTermEntryOrder $_.Object } }, Value) }
    $limits = @($separators | ForEach-Object { Get-PSTermEntryOrder $_.Object })
    $parts = @(for ($i = 0; $i -le $separators.Count; $i++) { , (New-Object System.Collections.ArrayList) })
    foreach ($entry in $Entries) {
        if ($entry.Kind -eq 's') { continue }
        $part = 0
        $order = $(if ($limits.Count) { Get-PSTermEntryOrder $entry.Object } else { 0 })
        while ($part -lt $limits.Count -and $limits[$part] -lt $order) { $part++ }
        [void]$parts[$part].Add($entry)
    }
    $key = switch ($sort.By) {
        'host' { { if ($_.Kind -eq 'p') { Get-PSTermHostSortKey -Profile $_.Object } else { Get-PSTermNaturalKey $_.Name } } }
        'ip' { { if ($_.Kind -eq 'p') { Get-PSTermAddressSortKey -Profile $_.Object } else { Get-PSTermNaturalKey $_.Name } } }
        'type' { { if ($_.Kind -eq 'p') { [string]$_.Object.type + '|' + (Get-PSTermNaturalKey $_.Name) } else { Get-PSTermNaturalKey $_.Name } } }
        default { { Get-PSTermNaturalKey $_.Name } }
    }
    $sorted = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $part = @($parts[$i])
        foreach ($kind in 'f', 'p') {
            $these = @(foreach ($entry in $part) { if ($entry.Kind -eq $kind) { $entry } })
            if ($these.Count) { [void]$sorted.AddRange(@($these | Sort-Object -Property @{ Expression = $key; Descending = $sort.Descending })) }
        }
        if ($i -lt $separators.Count) { [void]$sorted.Add($separators[$i]) }
    }
    @($sorted)
}

function Get-PSTermFolderEntries {
    <# What a folder ('' the top level) holds, in the order the session list shows it. #>
    param([Parameter(Mandatory)]$Store, [AllowEmptyString()][string]$Path)
    $entries = @(
        foreach ($folder in @(Get-PSTermAllFolderPaths -Store $Store)) {
            if ((Get-PSTermParentFolder -Path $folder) -eq $Path) {
                New-PSTermEntry -Kind f -Value $folder -Object (Get-PSTermFolderRecord -Store $Store -Path $folder) -Name @(Split-PSTermFolderPath -Path $folder)[-1]
            }
        }
        foreach ($profile in @($Store.profiles)) {
            if ([string]$profile.folder -eq $Path) { New-PSTermEntry -Kind p -Value ([string]$profile.id) -Object $profile -Name ([string]$profile.name) }
        }
        foreach ($separator in @(Get-PSTermSeparators -Store $Store)) {
            if ([string]$separator.folder -eq $Path) { New-PSTermEntry -Kind s -Value ([string]$separator.id) -Object $separator -Name ([string]$separator.label) }
        }
    )
    Sort-PSTermEntries -Store $Store -Path $Path -Entries $entries
}

function Get-PSTermEntryFolder {
    <# The folder an entry (Kind f, p or s) is in; $null when there is no such entry. #>
    param([Parameter(Mandatory)]$Store, [string]$Kind, [string]$Value)
    switch ($Kind) {
        'p' { $p = Get-PSTermProfileById -Store $Store -Id $Value; if ($p) { [string]$p.folder } }
        'f' { Get-PSTermParentFolder -Path $Value }
        's' { $s = Get-PSTermSeparators -Store $Store | Where-Object { $_.id -eq $Value } | Select-Object -First 1; if ($s) { [string]$s.folder } }
    }
}

function Set-PSTermEntryOrder {
    <# Number entries 1, 2, 3... in the order given. #>
    param([Parameter(Mandatory)]$Store, [AllowEmptyCollection()][object[]]$Entries)
    $n = 0
    foreach ($entry in $Entries) {
        $n++
        $target = $entry.Object
        if (-not $target -and $entry.Kind -eq 'f') { $target = Add-PSTermFolder -Store $Store -Path $entry.Value }
        $target | Add-Member -NotePropertyName order -NotePropertyValue $n -Force
    }
}

function Get-PSTermEntryPart {
    <# Which part between separators the entry at -Index is in. #>
    param([object[]]$Entries, [int]$Index)
    @($Entries | Select-Object -First $Index | Where-Object { $_.Kind -eq 's' }).Count
}

function Move-PSTermEntry {
    <#
    .SYNOPSIS
        Move a connection, folder or separator one place up (-Delta -1) or down (1) in its folder.
    .DESCRIPTION
        In a folder sorted by name, host or type, a connection or folder moves past a separator into the next
        part; any other move puts the folder in order by hand, as it is shown. Returns 'moved', 'manual' (moved,
        and the folder is now in order by hand) or '' (nothing to move past).
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Value, [int]$Delta)

    $path = Get-PSTermEntryFolder -Store $Store -Kind $Kind -Value $Value
    if ($null -eq $path) { return '' }
    $entries = New-Object System.Collections.ArrayList
    [void]$entries.AddRange(@(Get-PSTermFolderEntries -Store $Store -Path $path))
    $index = -1
    for ($i = 0; $i -lt $entries.Count; $i++) { if ($entries[$i].Kind -eq $Kind -and $entries[$i].Value -eq $Value) { $index = $i } }
    $other = $index + [math]::Sign($Delta)
    if ($index -lt 0 -or $other -lt 0 -or $other -ge $entries.Count) { return '' }

    $result = 'moved'
    if ((Get-PSTermFolderSort -Store $Store -Path $path).By -ne 'manual' -and $Kind -ne 's' -and $entries[$other].Kind -ne 's') {
        $sort = Get-PSTermFolderSort -Store $Store -Path $path
        Set-PSTermFolderSort -Store $Store -Path $path -By manual -Descending $sort.Descending
        $result = 'manual'
    }
    $moving = $entries[$index]
    $entries[$index] = $entries[$other]
    $entries[$other] = $moving
    Set-PSTermEntryOrder -Store $Store -Entries @($entries)
    $result
}

function Move-PSTermEntryTo {
    <#
    .SYNOPSIS
        Put a connection, folder or separator just before or after another entry, in that entry's folder (a drag
        and drop).
    .DESCRIPTION
        A move within one folder sorted by name, host or type that stays between the same separators puts that
        folder in order by hand. Returns Result ('moved', 'manual' or ''), and Value: a moved folder's new path.
    #>
    param(
        [Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Value,
        [Parameter(Mandatory)][string]$TargetKind, [Parameter(Mandatory)][string]$TargetValue,
        [ValidateSet('Before', 'After')][string]$Position = 'Before'
    )

    $none = [pscustomobject]@{ Result = ''; Value = $Value }
    if ($Kind -eq $TargetKind -and $Value -eq $TargetValue) { return $none }
    $from = Get-PSTermEntryFolder -Store $Store -Kind $Kind -Value $Value
    $to = Get-PSTermEntryFolder -Store $Store -Kind $TargetKind -Value $TargetValue
    if ($null -eq $from -or $null -eq $to) { return $none }

    $before = @(Get-PSTermFolderEntries -Store $Store -Path $to)
    $oldIndex = -1
    for ($i = 0; $i -lt $before.Count; $i++) { if ($before[$i].Kind -eq $Kind -and $before[$i].Value -eq $Value) { $oldIndex = $i } }

    if ($from -ne $to) {
        switch ($Kind) {
            'p' { [void](Move-PSTermProfileToFolder -Store $Store -Id $Value -Path $to) }
            'f' {
                if ($to -eq $Value -or (Test-PSTermPathBelow -Path $to -Parent $Value)) { return $none }
                $newPath = Join-PSTermFolderPath -Segments @($to, @(Split-PSTermFolderPath -Path $Value)[-1])
                if (-not (Rename-PSTermFolder -Store $Store -OldPath $Value -NewPath $newPath)) { return $none }
                $Value = $newPath
            }
            's' { (Get-PSTermSeparators -Store $Store | Where-Object { $_.id -eq $Value } | Select-Object -First 1).folder = $to }
        }
    }

    $entries = New-Object System.Collections.ArrayList
    [void]$entries.AddRange(@(Get-PSTermFolderEntries -Store $Store -Path $to))
    $moving = $entries | Where-Object { $_.Kind -eq $Kind -and $_.Value -eq $Value } | Select-Object -First 1
    if (-not $moving) { return $none }
    $entries.Remove($moving)
    $at = -1
    for ($i = 0; $i -lt $entries.Count; $i++) { if ($entries[$i].Kind -eq $TargetKind -and $entries[$i].Value -eq $TargetValue) { $at = $i } }
    if ($at -lt 0) { return $none }
    if ($Position -eq 'After') { $at++ }
    $entries.Insert($at, $moving)

    $result = 'moved'
    if ($from -eq $to) {
        if ($at -eq $oldIndex) { return $none }
        $sort = Get-PSTermFolderSort -Store $Store -Path $to
        if ($sort.By -ne 'manual' -and $Kind -ne 's' -and (Get-PSTermEntryPart -Entries $before -Index $oldIndex) -eq (Get-PSTermEntryPart -Entries @($entries) -Index $at)) {
            Set-PSTermFolderSort -Store $Store -Path $to -By manual -Descending $sort.Descending
            $result = 'manual'
        }
    }
    Set-PSTermEntryOrder -Store $Store -Entries @($entries)
    [pscustomobject]@{ Result = $result; Value = $Value }
}

function Add-PSTermSeparator {
    <# Add a separator line to a folder, below the entry -AfterKind/-AfterValue (or at the end). Returns it. #>
    param([Parameter(Mandatory)]$Store, [AllowEmptyString()][string]$Folder, [string]$AfterKind, [string]$AfterValue, [string]$Label = '')
    $entries = New-Object System.Collections.ArrayList
    [void]$entries.AddRange(@(Get-PSTermFolderEntries -Store $Store -Path $Folder))
    $separator = [pscustomobject]@{ id = [guid]::NewGuid().ToString('N'); folder = $Folder; order = $null; label = $Label }
    $Store | Add-Member -NotePropertyName separators -NotePropertyValue (@(Get-PSTermSeparators -Store $Store) + $separator) -Force
    $at = $entries.Count
    for ($i = 0; $i -lt $entries.Count; $i++) { if ($entries[$i].Kind -eq $AfterKind -and $entries[$i].Value -eq $AfterValue) { $at = $i + 1 } }
    $entries.Insert($at, (New-PSTermEntry -Kind s -Value $separator.id -Object $separator -Name $Label))
    Set-PSTermEntryOrder -Store $Store -Entries @($entries)
    $separator
}

function Remove-PSTermSeparator {
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Id)
    $Store | Add-Member -NotePropertyName separators -NotePropertyValue @(Get-PSTermSeparators -Store $Store | Where-Object { $_.id -ne $Id }) -Force
}
