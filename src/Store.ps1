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
    @($Store.folders) | Where-Object { $_.path -eq $Path } | Select-Object -First 1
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
    foreach ($f in @($Store.folders)) { $f.path = & $remap ([string]$f.path) }
    foreach ($p in @($Store.profiles)) { if ($p.folder) { $p.folder = & $remap ([string]$p.folder) } }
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
        foreach ($p in @($Store.profiles)) {
            if (& $inside ([string]$p.folder)) {
                $rest = ([string]$p.folder).Substring($Path.Length).TrimStart('/')
                $p.folder = Join-PSTermFolderPath -Segments @($parent, $rest)
            }
        }
    }

    $Store.folders = @(@($Store.folders) | Where-Object { -not (& $inside ([string]$_.path)) })
    $deleted
}

function Move-PSTermProfileToFolder {
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Id, [AllowEmptyString()][string]$Path)
    $profile = Get-PSTermProfileById -Store $Store -Id $Id
    if (-not $profile) { return $false }
    $Path = Join-PSTermFolderPath -Segments (Split-PSTermFolderPath -Path $Path)
    $profile.folder = $Path
    if ($Path) { [void](Add-PSTermFolder -Store $Store -Path $Path) }
    $true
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
        not rewrite connections that already exist. What is left out is what makes a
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
        foreach ($section in 'terminal', 'logging', 'autoEnable') {
            foreach ($prop in $copy.$section.PSObject.Properties) {
                # Colours and highlighting are not copied: they follow the folder (Get-PSTermTerminalLook).
                if ($section -eq 'terminal' -and $prop.Name -in @('theme', 'scheme', 'foreground', 'background', 'cursor', 'highlight')) { continue }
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
    if ([int]::TryParse(([string]$Text).Trim(), [ref]$n) -and $n -ge 20 -and $n -le 1000) { return $n }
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
    if ($hostText) {
        $domain = (Get-PSTermDnsDomain -Store $Store -Profile $Profile -Settings $Settings).Domain
        $full = Get-PSTermDnsQueryName -Name $hostText -Domain $domain
    }
    if (-not $trust -and $full -eq $hostText) { return $Profile }
    $copy = Copy-PSTermObject -Value $Profile
    if ($trust) { $copy.ssh.autoAcceptHostKey = $true }
    if ($full -ne $hostText) { if ($copy.type -eq 'SSH') { $copy.ssh.host = $full } else { $copy.telnet.host = $full } }
    $copy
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
    if (-not $Name -or -not $Domain -or $Name.Contains('.') -or $Name.Contains(':') -or [PSTerm.Automation.NameLookup]::LooksLikeAddress($Name)) { return $Name }
    "$Name.$($Domain.Trim().Trim('.'))"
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
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Id)
    $cred = Get-PSTermCredentialById -Store $Store -Id $Id
    if (-not $cred) { return }
    Remove-PSTermSecret -Root $Root -Key ([string]$cred.secretKey)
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
        if ($group) { $folder = Join-PSTermFolderPath -Segments @($folder, ($group -replace '[\\/]', '-')) }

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
