# Importers for the inventories people already have: SecureCRT sessions, a MobaXterm export, an mRemoteNG
# connection file and a NetBox server.
#
# These only read. What comes out is a list of connection profiles (not yet saved) and a list of what was
# left out, for the message the user gets. Passwords are never read: SecureCRT keeps them encrypted with a
# key PSTerm does not have, MobaXterm keeps them in its own store, mRemoteNG's are passed over, and NetBox
# has none. A tool that reads somebody's folder of sessions should not also copy their secrets.
#
# Needs Profiles.ps1 (New-PSTermProfile) and Store.ps1 (Join-PSTermFolderPath).

function Add-PSTermImportNote {
    # Count one thing that was left out, by kind.
    param([Parameter(Mandatory)]$Left, [Parameter(Mandatory)][string]$What)
    if ($Left.Contains($What)) { $Left[$What] = [int]$Left[$What] + 1 } else { $Left[$What] = 1 }
}

function Get-PSTermImportNoteText {
    param($Left)
    @($Left.Keys | ForEach-Object { "$_ ($($Left[$_]))" })
}

function Format-PSTermJumpHost {
    param([string]$User, [string]$HostName, [int]$Port)
    $text = $HostName
    if ($User) { $text = "$User@$text" }
    if ($Port -gt 0 -and $Port -ne 22) { $text = "${text}:$Port" }
    $text
}

# =============================================================================
# SecureCRT
# =============================================================================

function ConvertFrom-PSTermSecureCrtIni {
    <#
    .SYNOPSIS
        The settings in the text of one SecureCRT session file, as a hashtable of name to value.
    .DESCRIPTION
        A line is  T:"Name"=Value  where T says what the value is: S a string, D a number written as eight
        hex digits, Z a list (its entries follow on the next lines), B a binary value. A D value is returned
        as a number, a Z or B value is not returned at all.
    #>
    param([AllowEmptyCollection()][string[]]$Lines = @())

    $values = @{}
    foreach ($line in @($Lines)) {
        if ($line -notmatch '^\s*(?<t>[SDZBsdzb]):"(?<k>[^"]*)"=(?<v>.*)$') { continue }
        $type = $Matches['t'].ToUpperInvariant()
        $key = $Matches['k']
        $value = $Matches['v'].TrimEnd("`r", "`n")
        if ($type -eq 'S') { $values[$key] = $value }
        elseif ($type -eq 'D' -and $value -match '^[0-9A-Fa-f]{1,8}$') {
            $number = [Convert]::ToUInt32($value, 16)
            $values[$key] = $(if ($number -gt [int]::MaxValue) { [int]::MaxValue } else { [int]$number })
        }
    }
    $values
}

function ConvertFrom-PSTermSecureCrtSession {
    <#
    .SYNOPSIS
        One SecureCRT session file as a connection profile, or $null for a kind PSTerm has no connection for.
    .PARAMETER Settings
        What ConvertFrom-PSTermSecureCrtIni returned.
    .OUTPUTS
        The profile (with a .JumpName property naming the session it goes through, if any), or $null; the kind
        that was not imported is added to -Left.
    #>
    param(
        [Parameter(Mandatory)]$Settings,
        [Parameter(Mandatory)][string]$Name,
        [string]$Folder = '',
        [Parameter(Mandatory)]$Left
    )

    $protocol = [string]$Settings['Protocol Name']
    $hostName = [string]$Settings['Hostname']

    switch -Regex ($protocol) {
        '^(?i)SSH' {
            if (-not $hostName) { Add-PSTermImportNote -Left $Left -What 'sessions with no host name'; return $null }
            $p = New-PSTermProfile -Name $Name -Type 'SSH'
            $p.ssh.host = $hostName
            $port = $(if ($Settings.ContainsKey('[SSH2] Port')) { [int]$Settings['[SSH2] Port'] } else { 22 })
            if ($port -gt 0 -and $port -lt 65536) { $p.ssh.port = $port }
            if ($Settings['Username']) { $p.ssh.user = [string]$Settings['Username'] }
        }
        '^(?i)Telnet$' {
            if (-not $hostName) { Add-PSTermImportNote -Left $Left -What 'sessions with no host name'; return $null }
            $p = New-PSTermProfile -Name $Name -Type 'Telnet'
            $p.telnet.host = $hostName
            if ($Settings.ContainsKey('Port') -and [int]$Settings['Port'] -gt 0 -and [int]$Settings['Port'] -lt 65536) { $p.telnet.port = [int]$Settings['Port'] }
        }
        '^(?i)Serial$' {
            $line = [string]$Settings['Com Port']
            if (-not $line) { Add-PSTermImportNote -Left $Left -What 'serial sessions with no port'; return $null }
            $p = New-PSTermProfile -Name $Name -Type 'Serial'
            $p.serial.portName = $line
            if ($Settings.ContainsKey('Baud Rate') -and [int]$Settings['Baud Rate'] -gt 0) { $p.serial.baudRate = [int]$Settings['Baud Rate'] }
            if ($Settings.ContainsKey('Data Bits') -and [int]$Settings['Data Bits'] -ge 5 -and [int]$Settings['Data Bits'] -le 8) { $p.serial.dataBits = [int]$Settings['Data Bits'] }
            if ($Settings.ContainsKey('Parity')) {
                $p.serial.parity = switch ([int]$Settings['Parity']) { 1 { 'Odd' } 2 { 'Even' } 3 { 'Mark' } 4 { 'Space' } default { 'None' } }
            }
            if ($Settings.ContainsKey('Stop Bits')) { $p.serial.stopBits = $(if ([int]$Settings['Stop Bits'] -ge 2) { 'Two' } else { 'One' }) }
            if ($Settings.ContainsKey('Flow Control')) {
                $flow = [int]$Settings['Flow Control']
                $p.serial.handshake = $(if (($flow -band 4) -ne 0) { 'XOnXOff' } elseif (($flow -band 2) -ne 0) { 'RequestToSend' } else { 'None' })
            }
        }
        default {
            $kind = $(if ($protocol) { "$protocol sessions" } else { 'sessions of an unknown protocol' })
            Add-PSTermImportNote -Left $Left -What $kind
            return $null
        }
    }

    $p.folder = $Folder
    $jump = ''
    if ([string]$Settings['Firewall Name'] -match '^(?i)Session:(?<n>.+)$') { $jump = $Matches['n'].Trim() }
    Add-Member -InputObject $p -NotePropertyName JumpName -NotePropertyValue $jump -Force
    $p
}

function Import-PSTermSecureCrt {
    <#
    .SYNOPSIS
        Read SecureCRT's Sessions folder (or one session file) into connection profiles, keeping the folders.
    .DESCRIPTION
        SecureCRT stores one .ini file per session in a folder tree; the tree becomes the folder tree here.
        __FolderData__.ini (the folder's own settings) and Default.ini (the template for new sessions) are not
        sessions. A session that goes through another session ("Firewall: Session:name") becomes a jump host
        when that session is in the same import.
    .OUTPUTS
        Profiles and Left (what was not imported, as text lines).
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$BaseFolder = 'SecureCRT'
    )

    if (-not (Test-Path -LiteralPath $Path)) { throw "'$Path' does not exist." }
    $item = Get-Item -LiteralPath $Path
    $root = $(if ($item.PSIsContainer) { $item.FullName } else { $item.DirectoryName })
    $files = $(if ($item.PSIsContainer) { @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.ini' | Sort-Object FullName) } else { @($item) })

    $left = [ordered]@{}
    $profiles = New-Object System.Collections.ArrayList
    foreach ($file in $files) {
        if ($file.Name -ieq '__FolderData__.ini' -or $file.Name -ieq 'Default.ini') { continue }
        $relative = $file.DirectoryName.Substring([Math]::Min($root.Length, $file.DirectoryName.Length)).Trim('\', '/')
        $segments = @($BaseFolder) + @($relative -split '[\\/]' | Where-Object { $_ })
        $folder = Join-PSTermFolderPath -Segments @($segments | Where-Object { $_ })

        $lines = @()
        try { $lines = @(Get-Content -LiteralPath $file.FullName -Encoding UTF8 -ErrorAction Stop) }
        catch { Add-PSTermImportNote -Left $left -What 'files that could not be read'; continue }
        $settings = ConvertFrom-PSTermSecureCrtIni -Lines $lines
        if ($settings.Count -eq 0) { Add-PSTermImportNote -Left $left -What 'files that are not session files'; continue }

        $p = ConvertFrom-PSTermSecureCrtSession -Settings $settings -Name ([System.IO.Path]::GetFileNameWithoutExtension($file.Name)) -Folder $folder -Left $left
        if ($p) { [void]$profiles.Add($p) }
    }

    # "Session:Name" or "Session:Folder/Name": the last part is the session.
    foreach ($p in @($profiles)) {
        $jump = [string]$p.JumpName
        if ($jump -and $p.type -eq 'SSH') {
            $leaf = ($jump -split '[\\/]')[-1]
            $via = @($profiles | Where-Object { $_.name -eq $leaf -and $_.type -eq 'SSH' -and $_ -ne $p }) | Select-Object -First 1
            if ($via) { $p.ssh.proxyJump = Format-PSTermJumpHost -User ([string]$via.ssh.user) -HostName ([string]$via.ssh.host) -Port ([int]$via.ssh.port) }
            else { Add-PSTermImportNote -Left $left -What 'jump hosts that are not in this folder' }
        }
        $p.PSObject.Properties.Remove('JumpName')
    }

    [pscustomobject]@{ Profiles = @($profiles); Left = @(Get-PSTermImportNoteText -Left $left) }
}

# =============================================================================
# MobaXterm
# =============================================================================

function Read-PSTermMobaXtermText {
    # The export is Windows-1252 text; one that was saved as UTF-8 is read as that.
    param([Parameter(Mandatory)][string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    try { return (New-Object System.Text.UTF8Encoding($false, $true)).GetString($bytes).TrimStart([char]0xFEFF) }
    catch { }
    try { [System.Text.Encoding]::GetEncoding(1252).GetString($bytes) } catch { [System.Text.Encoding]::GetEncoding(28591).GetString($bytes) }
}

function ConvertFrom-PSTermMobaXtermSessions {
    <#
    .SYNOPSIS
        The sessions in the text of a MobaXterm export (.mxtsessions, or the Bookmarks sections of MobaXterm.ini).
    .DESCRIPTION
        The file is an ini file. [Bookmarks] and [Bookmarks_N] are folders (SubRep is the folder's path, with a
        backslash between levels) and the lines below a header are its sessions:
            Name=#109#0%host%22%user%%...#MobaFont%10%...#0#comment#-1
        The first '#' group is the icon, then the '%' separated settings of the session start with its type
        (0 is SSH), host, port, user. The format is not documented by MobaXterm; this follows what was worked
        out from exports. It reads SSH (type 0) and Telnet (type 1) sessions. A serial session (type 8) is counted, not
        guessed at: no export of one was available to read the port settings from.
    #>
    param(
        [AllowEmptyCollection()][string[]]$Lines = @(),
        [string]$BaseFolder = 'MobaXterm'
    )

    $left = [ordered]@{}
    $profiles = New-Object System.Collections.ArrayList
    $folder = $BaseFolder
    $inBookmarks = $false
    foreach ($raw in @($Lines)) {
        $line = ([string]$raw).TrimEnd("`r", "`n")
        # MobaXterm.ini has many other sections ([Misc] holds LastSession=..., a copy of a session line): only the
        # bookmark folders are session lists. An .mxtsessions export holds nothing else.
        if ($line -match '^\s*\[(?<s>[^\]]*)\]\s*$') { $folder = $BaseFolder; $inBookmarks = ($Matches['s'] -match '^Bookmarks(_\d+)?$'); continue }
        if (-not $inBookmarks) { continue }
        if ($line -notmatch '^(?<k>[^=]+)=(?<v>.*)$') { continue }
        $key = $Matches['k'].Trim()
        $value = $Matches['v']

        if ($key -eq 'SubRep') {
            $folder = Join-PSTermFolderPath -Segments @(@($BaseFolder) + @($value -split '[\\/]' | Where-Object { $_.Trim() }) | Where-Object { $_ })
            continue
        }
        if ($key -eq 'ImgNum') { continue }

        # A session value holds the icon and type behind its first '#'.
        if ($value -notmatch '#(?<icon>\d+)#(?<g1>[^#]*)(?:#(?<g2>[^#]*))?(?:#(?<mode>[^#]*))?(?:#(?<comment>[^#]*))?') { continue }
        $icon = $Matches['icon']; $fields = @($Matches['g1'] -split '%')
        $comment = ([string]$Matches['comment']).Replace('__DIEZE__', '#').Trim()
        if ($fields.Count -lt 2 -or $fields[0] -notmatch '^\d+$') { continue }

        # Telnet (type 1) has the host, port and user where SSH has them.
        if ($fields[0] -eq '1') {
            $hostName = $fields[1].Trim()
            if (-not $hostName) { Add-PSTermImportNote -Left $left -What 'sessions with no host name'; continue }
            $p = New-PSTermProfile -Name $key.Trim() -Type 'Telnet'
            $p.folder = $folder
            $p.telnet.host = $hostName
            if ($fields.Count -gt 2 -and $fields[2] -match '^\d+$' -and [int]$fields[2] -gt 0 -and [int]$fields[2] -lt 65536) { $p.telnet.port = [int]$fields[2] }
            if ($comment) { $p.notes = $comment }
            [void]$profiles.Add($p)
            continue
        }
        if ($fields[0] -ne '0') {
            $kind = switch ($fields[0]) { '4' { 'RDP sessions' } '5' { 'VNC sessions' } '7' { 'SFTP sessions' } '10' { 'local shell and command sessions' } '11' { 'browser sessions' } '8' { 'serial sessions' } default { 'sessions of other kinds (FTP, X11, ...)' } }
            Add-PSTermImportNote -Left $left -What $kind
            continue
        }

        $hostName = $fields[1].Trim()
        if (-not $hostName) { Add-PSTermImportNote -Left $left -What 'sessions with no host name'; continue }
        $p = New-PSTermProfile -Name $key.Trim() -Type 'SSH'
        $p.folder = $folder
        $p.ssh.host = $hostName
        if ($fields.Count -gt 2 -and $fields[2] -match '^\d+$' -and [int]$fields[2] -gt 0 -and [int]$fields[2] -lt 65536) { $p.ssh.port = [int]$fields[2] }
        if ($fields.Count -gt 3 -and $fields[3] -and $fields[3] -ne '<default>') { $p.ssh.user = $fields[3].Trim() }
        if ($comment) { $p.notes = $comment }

        # Gateway lists (host, port, user), several hops separated by __PIPE__.
        if ($fields.Count -gt 10 -and $fields[8].Trim()) {
            $hosts = @($fields[8] -split '__PIPE__' | Where-Object { $_.Trim() })
            $ports = @($fields[9] -split '__PIPE__'); $users = @($fields[10] -split '__PIPE__')
            $hops = @()
            for ($i = 0; $i -lt $hosts.Count; $i++) {
                $hopPort = $(if ($i -lt $ports.Count -and $ports[$i] -match '^\d+$') { [int]$ports[$i] } else { 22 })
                $hopUser = $(if ($i -lt $users.Count) { $users[$i].Trim() } else { '' })
                $hops += (Format-PSTermJumpHost -User $hopUser -HostName $hosts[$i].Trim() -Port $hopPort)
            }
            if ($hops.Count -gt 0) { $p.ssh.proxyJump = $hops -join ',' }
        }
        [void]$profiles.Add($p)
    }
    [pscustomobject]@{ Profiles = @($profiles); Left = @(Get-PSTermImportNoteText -Left $left) }
}

function Import-PSTermMobaXterm {
    param([Parameter(Mandatory)][string]$Path, [string]$BaseFolder = 'MobaXterm')
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "'$Path' does not exist." }
    $text = Read-PSTermMobaXtermText -Path $Path
    if ($text -notmatch '(?m)^\s*\[Bookmarks') { throw 'This is not a MobaXterm sessions export (no [Bookmarks] section).' }
    ConvertFrom-PSTermMobaXtermSessions -Lines @($text -split "`r?`n") -BaseFolder $BaseFolder
}

# =============================================================================
# mRemoteNG
# =============================================================================

function Read-PSTermMRemoteNGXml {
    # The top element of an XML file. No DTD and no external entities: the file may come from anywhere.
    param([Parameter(Mandatory)][string]$Path)
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $document = New-Object System.Xml.XmlDocument
    $document.XmlResolver = $null
    $stream = [System.IO.File]::OpenRead((Get-Item -LiteralPath $Path).FullName)
    try {
        $reader = [System.Xml.XmlReader]::Create($stream, $settings)
        try { $document.Load($reader) } finally { $reader.Close() }
    }
    finally { $stream.Dispose() }
    , $document.DocumentElement    # the comma: PowerShell would otherwise hand back the element's children
}

function Get-PSTermMRemoteNGValue {
    # A setting of one node. With InheritX="True" it is the folder's above, which may inherit it in turn
    # (Inherit="True", from very old versions, is all settings at once). At the top a node keeps its own.
    param([Parameter(Mandatory)]$Node, [Parameter(Mandatory)][string]$Name, [string]$Flag = "Inherit$Name")
    while ($null -ne $Node.ParentNode -and $Node.ParentNode.get_LocalName() -eq 'Node' -and
        ($Node.GetAttribute($Flag) -eq 'true' -or $Node.GetAttribute('Inherit') -eq 'true')) {
        $Node = $Node.ParentNode
    }
    $Node.GetAttribute($Name).Trim()
}

function Import-PSTermMRemoteNG {
    <#
    .SYNOPSIS
        Read an mRemoteNG connection file (confCons.xml, or an XML export) into connection profiles, keeping the
        folders.
    .DESCRIPTION
        The file is XML: <Node Type="Container"> is a folder, <Node Type="Connection"> a connection. SSH (1 and 2)
        and Telnet connections are read; RDP, VNC, HTTP and the other protocols are counted. Passwords are not
        read, although the file holds them. A file saved with "Completely encrypt connection file" has no readable
        nodes and is refused.
    .OUTPUTS
        Profiles, Left (what was not imported, as text lines) and Note (one more thing to tell the user, or '').
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$BaseFolder = 'mRemoteNG'
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "'$Path' does not exist." }
    try { $root = Read-PSTermMRemoteNGXml -Path $Path }
    catch { throw "This file could not be read as XML, so it is not an mRemoteNG connection file (or an old version saved it completely encrypted: export it again without that). $($_.Exception.GetBaseException().Message)" }
    if ($root.get_LocalName() -ne 'Connections') { throw 'This is not an mRemoteNG connection file (confCons.xml): it has no <Connections> at the top.' }
    if ($root.GetAttribute('FullFileEncryption') -eq 'true') {
        throw 'This connection file is completely encrypted, so it cannot be read. In mRemoteNG, turn off "Completely encrypt connection file" (Tools > Options > Security), then save the connection file again or export it (File > Export to File, as XML) and import that file.'
    }

    $left = [ordered]@{}
    $profiles = New-Object System.Collections.ArrayList
    $ssh1 = 0
    foreach ($node in $root.SelectNodes(".//*[local-name()='Node']")) {    # in the order of the file
        if ($node.GetAttribute('Type') -eq 'Container') { continue }

        $protocol = Get-PSTermMRemoteNGValue -Node $node -Name 'Protocol'
        if ($protocol -notmatch '^(?i)(SSH1|SSH2|Telnet)$') {
            Add-PSTermImportNote -Left $left -What $(if ($protocol) { "$protocol connections" } else { 'connections of an unknown protocol' })
            continue
        }
        $hostName = $node.GetAttribute('Hostname').Trim()    # mRemoteNG has no inheritance for the address
        if (-not $hostName) { Add-PSTermImportNote -Left $left -What 'connections with no host name'; continue }
        $name = $node.GetAttribute('Name').Trim()
        if (-not $name) { $name = $hostName }

        $type = $(if ($protocol -eq 'Telnet') { 'Telnet' } else { 'SSH' })
        $p = New-PSTermProfile -Name $name -Type $type
        $section = $(if ($type -eq 'Telnet') { $p.telnet } else { $p.ssh })
        $section.host = $hostName
        $port = 0
        if ([int]::TryParse((Get-PSTermMRemoteNGValue -Node $node -Name 'Port'), [ref]$port) -and $port -gt 0 -and $port -lt 65536) { $section.port = $port }
        if ($type -eq 'SSH') { $p.ssh.user = Get-PSTermMRemoteNGValue -Node $node -Name 'Username' }
        $p.notes = Get-PSTermMRemoteNGValue -Node $node -Name 'Descr' -Flag 'InheritDescription'

        # A "/" in a folder's name would make two folders of it.
        $segments = @()
        for ($n = $node.ParentNode; $null -ne $n -and $n.get_LocalName() -eq 'Node'; $n = $n.ParentNode) {
            $segments = @($n.GetAttribute('Name').Trim() -replace '[\\/]', '-') + $segments
        }
        $p.folder = Join-PSTermFolderPath -Segments @(@($BaseFolder) + $segments | Where-Object { $_ })
        if ($protocol -eq 'SSH1') { $ssh1++ }
        [void]$profiles.Add($p)
    }

    $note = $(if ($ssh1 -gt 0) { "$ssh1 connection$(if ($ssh1 -ne 1) { 's' }) used SSH version 1 in mRemoteNG. PSTerm connects with SSH version 2, so a device that only knows version 1 will refuse." } else { '' })
    [pscustomobject]@{ Profiles = @($profiles); Left = @(Get-PSTermImportNoteText -Left $left); Note = $note }
}

# =============================================================================
# NetBox
# =============================================================================

function ConvertFrom-PSTermNetBoxDevices {
    <#
    .SYNOPSIS
        Devices from NetBox's /api/dcim/devices/ as connection profiles.
    .DESCRIPTION
        The address is the primary IPv4 address, else the primary IPv6, else the out-of-band address, without
        its prefix length. A device with none of these has nothing to connect to and is counted, not imported.
        -GroupBy chooses the subfolders: Site, Role, SiteRole (site, then role) or None.
    #>
    param(
        [AllowEmptyCollection()]$Devices = @(),
        [string]$BaseFolder = 'NetBox',
        [ValidateSet('Site', 'Role', 'SiteRole', 'None')][string]$GroupBy = 'Site'
    )

    $left = [ordered]@{}
    $profiles = New-Object System.Collections.ArrayList
    $get = {
        param($object, [string]$property)
        if ($null -eq $object -or -not ($object.PSObject.Properties.Name -contains $property)) { return $null }
        $object.$property
    }
    $label = {
        param($object)    # a related object: NetBox sends it as { id, name, slug, ... }
        if ($null -eq $object) { return '' }
        $n = & $get $object 'name'; if (-not $n) { $n = & $get $object 'display' }
        ([string]$n).Trim() -replace '[\\/]', '-'
    }

    foreach ($device in @($Devices)) {
        if (-not $device) { continue }
        $address = ''
        foreach ($field in 'primary_ip4', 'primary_ip6', 'primary_ip', 'oob_ip') {
            $ip = & $get $device $field
            $text = $(if ($ip) { [string](& $get $ip 'address') } else { '' })
            if ($text) { $address = ($text -replace '/\d+$', ''); break }
        }
        $name = ([string](& $get $device 'name')).Trim()
        if (-not $name) { $name = [string](& $get $device 'display') }
        if (-not $address) { Add-PSTermImportNote -Left $left -What 'devices with no primary IP address'; continue }
        if (-not $name) { $name = $address }

        $site = & $label (& $get $device 'site')
        $role = & $label $(if (& $get $device 'role') { & $get $device 'role' } else { & $get $device 'device_role' })    # "role" since NetBox 4, "device_role" before
        $segments = @($BaseFolder)
        switch ($GroupBy) {
            'Site'     { $segments += $site }
            'Role'     { $segments += $role }
            'SiteRole' { $segments += $site; $segments += $role }
        }
        $p = New-PSTermProfile -Name $name -Type 'SSH'
        $p.folder = Join-PSTermFolderPath -Segments @($segments | Where-Object { $_ })
        $p.ssh.host = $address
        $description = [string](& $get $device 'description')
        if ($description) { $p.notes = $description }
        [void]$profiles.Add($p)
    }
    [pscustomobject]@{ Profiles = @($profiles); Left = @(Get-PSTermImportNoteText -Left $left) }
}

function Get-PSTermNetBoxDevices {
    <#
    .SYNOPSIS
        Read the device list from a NetBox server, page by page.
    .PARAMETER Url
        The address of the NetBox site, e.g. https://netbox.example.com
    .PARAMETER Query
        Filters for the device list as NetBox writes them, e.g. "site=ams1&role=switch&status=active".
    .DESCRIPTION
        The token is sent only to the server named in -Url: a "next" page address that points anywhere else
        is not followed. Plain http is refused unless -AllowInsecure is given, because the token would cross
        the network readable. A token that starts with nbt_ is a NetBox 4 token and goes as "Bearer".
    #>
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][string]$Token,
        [string]$Query = '',
        [switch]$AllowInsecure,
        [int]$PageSize = 200,
        [int]$MaxPages = 500,
        [int]$TimeoutSeconds = 30
    )

    $base = $null
    if (-not [Uri]::TryCreate($Url.Trim().TrimEnd('/'), [UriKind]::Absolute, [ref]$base) -or $base.Scheme -notin @('http', 'https')) {
        throw "'$Url' is not a web address (use https://netbox.example.com)."
    }
    if ($base.Scheme -eq 'http' -and -not $AllowInsecure) {
        throw 'The address starts with http://, which would send the token readable over the network. Use https, or allow it explicitly.'
    }
    if (-not $Token.Trim()) { throw 'There is no API token.' }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

    $scheme = $(if ($Token.Trim() -like 'nbt_*') { 'Bearer' } else { 'Token' })
    $headers = @{ Authorization = "$scheme $($Token.Trim())"; Accept = 'application/json' }
    $next = "$($base.GetLeftPart([UriPartial]::Authority))$($base.AbsolutePath.TrimEnd('/'))/api/dcim/devices/?limit=$PageSize"
    $q = $Query.Trim().TrimStart('?', '&')
    if ($q) { $next += "&$q" }

    $devices = New-Object System.Collections.ArrayList
    $page = 0
    while ($next) {
        $page++
        if ($page -gt $MaxPages) { throw "More than $MaxPages pages of devices; narrow the filter." }
        $target = $null
        if (-not [Uri]::TryCreate($next, [UriKind]::Absolute, [ref]$target) -or $target.Scheme -ne $base.Scheme -or $target.Host -ne $base.Host -or $target.Port -ne $base.Port) {
            throw "The server named another address for the next page ($next); the token is not sent there."
        }
        try { $response = Invoke-RestMethod -Uri $next -Headers $headers -Method Get -TimeoutSec $TimeoutSeconds -UseBasicParsing -ErrorAction Stop }
        catch {
            $code = $null
            try { $code = [int]$_.Exception.Response.StatusCode } catch { }
            if ($code -eq 401 -or $code -eq 403) { throw 'NetBox refused the token (not valid, expired, or without read access to devices).' }
            if ($code -eq 404) { throw 'NetBox has no /api/dcim/devices/ at this address. Check the address (without /api).' }
            throw "NetBox could not be read: $($_.Exception.Message)"
        }
        if ($null -eq $response -or -not ($response.PSObject.Properties.Name -contains 'results')) { throw 'The server did not answer like NetBox (no list of results).' }
        foreach ($d in @($response.results)) { [void]$devices.Add($d) }
        $next = $(if ($response.PSObject.Properties.Name -contains 'next' -and $response.next) { [string]$response.next } else { '' })
    }
    $devices.ToArray()
}
