<#
.SYNOPSIS
    Connection profile storage.

.DESCRIPTION
    Profiles live in one JSON file next to the application, so the whole install
    stays portable: copy the folder and the saved connections come along.

    Changes from v1's format:
      * Profiles are grouped into folders. A flat list is the single most common
        complaint about PuTTY's session manager and becomes unusable past a few
        dozen devices.
      * Settings are nested per transport instead of every profile carrying every
        field for every transport.
      * Passwords are never stored here. A profile holds only a key into the
        DPAPI-protected store (see Secrets.ps1). Nothing fills a password in at
        connect time yet - ssh and the device prompt for it in the terminal - so
        the key is groundwork, not a feature you can rely on today.
      * Fields that do nothing are gone. v1 wrote RTSEnable and TelnetNegotiation
        into every profile and never read either one; both are now real settings.

    v1 files are migrated automatically on first load.
#>

Set-StrictMode -Version Latest

$script:ProfileSchemaVersion = 2

function New-PSTermProfile {
    <#
    .SYNOPSIS
        A profile with every field defaulted. The single definition of the schema.
    #>
    [CmdletBinding()]
    param(
        [string]$Name = 'New connection',
        [ValidateSet('SSH', 'Telnet', 'Serial', 'Shell')]
        [string]$Type = 'SSH'
    )

    [pscustomobject]@{
        id     = [guid]::NewGuid().ToString('N')
        name   = $Name
        folder = ''
        type   = $Type
        notes  = ''

        # True while the name is only a placeholder (the address, or "New
        # connection"): the name is replaced by the device's own once it is known.
        autoName = $false

        # DNS domain for short host names ("sw1" -> "sw1.site.example") and name checks: '' = the folder's, else
        # the one in Settings, else Windows' own search list.
        dnsDomain = ''

        # Tab marking: '' or one of Red, Orange, Yellow, Green, Blue, Purple, Grey.
        mark = ''

        # SSH and Telnet: open the connection again by itself when it drops (a reload, a flapping link).
        # Never after a refused login or a logout; see Reconnect.ps1.
        autoReconnect = $false

        # The family of device this is (a driver in src\Drivers): '' means the default, Cisco IOS / IOS XE.
        devicePreset = ''

        ssh = [pscustomobject]@{
            host                  = ''
            user                  = ''
            port                  = 22
            identityFile          = ''
            certificateFile       = ''
            # A saved credential whose password is the passphrase of the key file.
            passphraseCredentialId = ''
            # Offer the server this key only.
            identitiesOnly        = $false
            # RSA with SHA-1 signatures (ssh-rsa), for devices that know nothing newer.
            rsaSha1               = $false
            proxyJump             = ''
            forwardAgent          = $false
            compression           = $false
            allowLegacyAlgorithms = $false
            # Accept an unknown host key without asking (a changed key is still refused).
            autoAcceptHostKey     = $false
            # Keep the host key under this connection instead of under the address (ssh HostKeyAlias).
            ownHostKey            = $false
            keepAliveSeconds      = 30
            remoteCommand         = ''
            extraOptions          = @()
            localForwards         = @()
            remoteForwards        = @()
            dynamicForwards       = @()
        }

        telnet = [pscustomobject]@{
            host              = ''
            port              = 23
            terminalType      = 'xterm-256color'
            activeNegotiation = $true
            binary            = $true
            keepAliveSeconds  = 0
        }

        serial = [pscustomobject]@{
            portName     = ''
            baudRate     = 9600
            dataBits     = 8
            parity       = 'None'
            stopBits     = 'One'
            handshake    = 'None'
            dtrEnable    = $true
            rtsEnable    = $true
            reconnect    = $true
        }

        shell = [pscustomobject]@{
            commandLine      = ''
            workingDirectory = ''
        }

        terminal = [pscustomobject]@{
            # How it looks. '' = not set here: the folder's, else the one from the settings. These follow
            # the folder (they are not copied into new connections). Colours are #RRGGBB.
            scheme         = ''
            foreground     = ''
            background     = ''
            cursor         = ''
            # Highlight keywords: '' (folder, else settings), 'On' or 'Off'.
            highlight      = ''
            # Columns: '' (folder, else settings), 'Fit' (as many as the window holds), or a number.
            columns        = ''
            encoding      = 'Utf8'
            scrollback    = 10000
            backspace     = 'Delete'
            functionKeys  = 'Xterm'
            altSendsEscape = $true
            # Ctrl+C also sends Cisco's break key (Ctrl+Shift+6) while a command is running (Cisco device types only).
            ctrlCAbort     = $true
            enterSendsCrLf = $false
            theme         = 'Dark'
            fontFamily    = 'Consolas'
            fontSize      = 10.5
        }

        logging = [pscustomobject]@{
            enabled       = $false
            pathTemplate  = 'Logs\{name}-{date}.log'
            format        = 'PlainText'
            includeInput  = $false
            maskPasswords = $true
            maxBytes      = 0
            append        = $true
            # Log the way the folder does while this connection does not log itself (Get-PSTermLoggingProfile).
            useFolder     = $true
        }

        # Lines sent after connecting, as plain text in profiles.json. Never put a
        # password here: use the password field or a saved credential.
        autoInput = @()

        # Entering privileged mode after login (Cisco "enable"). The secret comes
        # from a saved credential, so it is stored encrypted like any other.
        autoEnable = [pscustomobject]@{
            enabled      = $false
            command      = 'enable'
            delayMs      = 500
            credentialId = ''
            # Some devices ask "Username:" before the enable password; most do not.
            useUsername  = $false
        }

        # Key into the DPAPI store holding this connection's login password. The
        # password itself is never written to profiles.json.
        credentialKey = ''

        # A saved credential (Credentials on the toolbar) to log in with, by id. It
        # then supplies the user name and password instead of the two above.
        loginCredentialId = ''
    }
}

function Get-PSTermProfilePath {
    param([Parameter(Mandatory)][string]$Root)
    [System.IO.Path]::Combine((Get-PSTermProfileFolder -Root $Root), 'profiles.json')
}

function Import-PSTermProfiles {
    <#
    .SYNOPSIS
        Load the profile store, creating or migrating it as needed.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)

    $path = Get-PSTermProfilePath -Root $Root

    if (-not (Test-Path -LiteralPath $path)) {
        $store = [pscustomobject]@{
            version  = $script:ProfileSchemaVersion
            folders  = @()
            pinned   = @()
            credentials = @()
            profiles = @(New-PSTermSampleProfiles)
        }
        Save-PSTermProfiles -Root $Root -Store $store
        return $store
    }

    $reason = ''; $backup = ''; $raw = ''
    # Not being able to open the file (another program holds it) is not a broken file: nothing is moved or replaced.
    try { $raw = Read-PSTermFileText -Path $path }
    catch { throw "The connection list could not be opened: $($_.Exception.Message)" }
    try {
        if ([string]::IsNullOrWhiteSpace($raw)) { throw 'The connection list is empty.' }
        $data = $raw | ConvertFrom-Json
        # A hand-edited file can hold a number or a string; everything below reads properties.
        if ($null -ne $data -and $data -isnot [array] -and $data -isnot [System.Management.Automation.PSCustomObject]) { throw 'The file does not hold a connection list.' }
    }
    catch {
        # Never destroy the user's file on a parse error: move it aside so it can
        # be recovered, and carry on with a fresh store.
        $backup = "$path.corrupt-$((Get-Date).ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture))"
        $reason = $_.Exception.Message
        try { Move-Item -LiteralPath $path -Destination $backup -Force } catch { }
        # The newest copy that can be read is the next best thing: from the Backups folder, or the one the
        # last save left beside the file.
        $data = $null
        $copies = @()
        if (Test-Path -LiteralPath "$path.bak") { $copies += "$path.bak" }
        $copies += @(Get-PSTermProfileBackups -Root $Root | ForEach-Object { $_.Path })
        foreach ($copy in @($copies | Sort-Object { [System.IO.File]::GetLastWriteTimeUtc($_) } -Descending)) {
            try {
                $rawBackup = Read-PSTermFileText -Path $copy
                if (-not [string]::IsNullOrWhiteSpace($rawBackup)) { $data = $rawBackup | ConvertFrom-Json }
                if ($null -ne $data) { $raw = $rawBackup; break }
            }
            catch { $data = $null }
        }
        if ($null -ne $data) {
            Write-Warning "Could not read '$path' ($reason). It has been kept as '$backup'; the connections were restored from the previous save."
        }
    }
    if ($null -eq $data) {
        Write-Warning "Could not read '$path' ($reason). It has been kept as '$backup' and a new connection list created."
        $store = [pscustomobject]@{
            version  = $script:ProfileSchemaVersion
            folders  = @()
            pinned   = @()
            credentials = @()
            profiles = @(New-PSTermSampleProfiles)
        }
        Save-PSTermProfiles -Root $Root -Store $store
        return $store
    }

    # v1 wrote a bare array of flat profile objects.
    $names = @(if ($data -is [System.Management.Automation.PSCustomObject]) { $data.PSObject.Properties.Name })
    if ($data -is [array] -or $names -notcontains 'version') {
        Write-Verbose 'Updating the connection list to the new format.'
        $store = Convert-PSTermV1Profiles -Legacy $data
        $renamed = @(Repair-PSTermDuplicateProfileNames -Store $store)
        if ($renamed.Count -gt 0) { Write-Warning ("Connections with the same name were renamed so that each name is used once: " + ($renamed -join '; ') + '.') }
        $backup = "$path.v1-backup"
        try { Copy-Item -LiteralPath $path -Destination $backup -Force } catch { }
        Save-PSTermProfiles -Root $Root -Store $store
        return $store
    }

    # Connections written without an id (by hand) are about to be given one. Looked for before that happens,
    # and record by record: searching the file's text for every id made 5,000 connections take half a minute.
    $unnamed = $false
    if ($data.PSObject.Properties['profiles']) {
        foreach ($record in @($data.profiles)) {
            if ($record -isnot [System.Management.Automation.PSCustomObject]) { continue }
            $id = $record.PSObject.Properties['id']
            if (-not $id -or [string]::IsNullOrWhiteSpace([string]$id.Value)) { $unnamed = $true; break }
        }
    }

    $store = ConvertTo-PSTermStoreData -Data $data
    Set-PSTermLoaded -Object $store -Path $path -Text $raw
    # A file written by an older version or edited by hand may hold two connections with one name.
    $renamed = @(Repair-PSTermDuplicateProfileNames -Store $store)
    if ($renamed.Count -gt 0) {
        Write-Warning ("Connections with the same name were renamed so that each name is used once: " + ($renamed -join '; ') + '.')
    }
    # The new ids are saved, so that each connection keeps its own.
    if ($renamed.Count -gt 0 -or $unnamed) {
        try { Save-PSTermProfiles -Root $Root -Store $store } catch { Write-Warning "The connection list could not be saved: $($_.Exception.Message)" }
    }
    $store
}

function ConvertTo-PSTermStoreData {
    <# The connection store a parsed profiles.json (version 2) stands for. #>
    param([Parameter(Mandatory)]$Data)

    $data = $Data
    $names = @($data.PSObject.Properties.Name)

    # Fill in anything a newer version added, so an older file still loads.
    # (A list, not +=: that copies the whole array for every connection.)
    $profiles = New-Object System.Collections.Generic.List[object]
    # Every section is optional: a file edited by hand may lack any of them.
    if ($names -contains 'profiles') {
        foreach ($p in @($data.profiles)) {
            if ($p -isnot [System.Management.Automation.PSCustomObject]) { continue }
            $profiles.Add((Merge-PSTermProfileDefaults -Profile $p))
        }
    }

    # Folders are records with their own default settings. Older files held plain
    # path strings (or nothing), which are upgraded in place.
    $folders = @()
    if ($names -contains 'folders') {
        foreach ($f in @($data.folders)) {
            if ($null -eq $f) { continue }
            if ($f -isnot [string] -and $f -isnot [System.Management.Automation.PSCustomObject]) { continue }
            if ($f -is [System.Management.Automation.PSCustomObject] -and $f.PSObject.Properties.Name -notcontains 'path') { continue }
            $folders += (ConvertTo-PSTermFolderRecord -Value $f)
        }
    }

    $store = [pscustomobject]@{
        version     = $script:ProfileSchemaVersion
        folders     = $folders
        pinned      = @(if ($names -contains 'pinned') { @($data.pinned) | Where-Object { $_ } } else { @() })
        credentials = @(if ($names -contains 'credentials') { @($data.credentials) | Where-Object { $_ } } else { @() })
        profiles    = $profiles.ToArray()
    }
    # How the top level is ordered, and the separator lines in the session list (Store.ps1).
    foreach ($name in 'sort', 'descending') { if ($names -contains $name) { $store | Add-Member -NotePropertyName $name -NotePropertyValue $data.$name } }
    if ($names -contains 'separators') {
        $separators = @(@($data.separators) | Where-Object { $_ -is [System.Management.Automation.PSCustomObject] -and $_.PSObject.Properties['id'] -and $_.id } | ForEach-Object {
                [pscustomobject]@{ id = [string]$_.id; folder = [string]$_.folder; order = $(if ($_.PSObject.Properties['order']) { $_.order }); label = [string]$_.label } })
        $store | Add-Member -NotePropertyName separators -NotePropertyValue $separators
    }
    $store
}

function Repair-PSTermDuplicateProfileNames {
    <#
    .SYNOPSIS
        Give every connection with an already used name a new one ("name (2)") and report what changed.
    .DESCRIPTION
        The first connection keeps its name. Names are compared without regard to case. A connection
        with no name at all is left alone. Returns one "old -> new" text per renamed connection.
    #>
    param([Parameter(Mandatory)]$Store)

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $later = @()
    foreach ($p in @($Store.profiles)) {
        if ($null -eq $p -or [string]::IsNullOrWhiteSpace([string]$p.name)) { continue }
        if (-not $seen.Add([string]$p.name)) { $later += $p }
    }
    foreach ($p in $later) {
        $old = [string]$p.name
        $i = 2
        while ($seen.Contains("$old ($i)")) { $i++ }
        $p.name = "$old ($i)"
        [void]$seen.Add([string]$p.name)
        "$old -> $($p.name)"
    }
}

function ConvertTo-PSTermFolderRecord {
    <#
    .SYNOPSIS
        A folder record: its path and the defaults new connections in it start from.
    #>
    param([Parameter(Mandatory)]$Value)

    if ($Value -is [string]) {
        return [pscustomobject]@{ path = $Value; defaults = $null }
    }

    $defaults = $null
    if ($Value.PSObject.Properties.Name -contains 'defaults' -and $Value.defaults) {
        $defaults = Merge-PSTermProfileDefaults -Profile $Value.defaults
    }
    $record = [pscustomobject]@{ path = [string]$Value.path; defaults = $defaults }
    # Its place and how it is ordered in the session list (Store.ps1), when set.
    foreach ($name in 'order', 'sort', 'descending') {
        if ($Value.PSObject.Properties[$name]) { $record | Add-Member -NotePropertyName $name -NotePropertyValue $Value.$name }
    }
    $record
}

function Merge-PSTermProfileDefaults {
    <#
    .SYNOPSIS
        Return a profile with any missing property filled from the defaults.
    .DESCRIPTION
        Lets the schema grow without invalidating files people already have, and
        means the rest of the code can read any field without null checks.
    #>
    param([Parameter(Mandatory)]$Profile)

    # The fields a profile has, and those of its sections, worked out once: building a whole default profile
    # for every connection read made loading a few hundred of them take a second.
    if (-not (Test-Path variable:script:PSTermProfileShape)) {
        $shape = [ordered]@{}
        $template = New-PSTermProfile
        foreach ($prop in $template.PSObject.Properties) {
            $shape[$prop.Name] = $(if ($prop.Value -is [pscustomobject]) { @($prop.Value.PSObject.Properties | ForEach-Object { $_.Name }) } else { $null })
        }
        $script:PSTermProfileShape = $shape
    }

    # What the profile lacks is added to it from a fresh default profile, made only when something is missing
    # (a file from an older version); what it has, including fields this version does not know, stays as it is.
    # Callers pass objects just read from a file, so it is filled in where it is.
    $fresh = $null
    $have = @{}
    foreach ($prop in $Profile.PSObject.Properties) { $have[$prop.Name] = $prop.Value }
    foreach ($name in $script:PSTermProfileShape.Keys) {
        if (-not $have.ContainsKey($name)) {
            if (-not $fresh) { $fresh = New-PSTermProfile }
            Add-Member -InputObject $Profile -NotePropertyName $name -NotePropertyValue $fresh.$name -Force
            continue
        }
        $fields = $script:PSTermProfileShape[$name]
        $section = $have[$name]
        if ($null -eq $fields -or $section -isnot [pscustomobject]) { continue }
        $present = @{}
        foreach ($sub in $section.PSObject.Properties) { $present[$sub.Name] = $true }
        foreach ($field in $fields) {
            if ($present.ContainsKey($field)) { continue }
            if (-not $fresh) { $fresh = New-PSTermProfile }
            Add-Member -InputObject $section -NotePropertyName $field -NotePropertyValue $fresh.$name.$field -Force
        }
    }

    if ([string]::IsNullOrWhiteSpace([string]$Profile.id)) {
        $Profile.id = [guid]::NewGuid().ToString('N')
    }
    $Profile
}

function Convert-PSTermV1Profiles {
    <#
    .SYNOPSIS
        Translate the v1 flat profile format into the v2 schema.
    #>
    param($Legacy)

    $list = @()
    foreach ($old in @($Legacy)) {
        if ($old -isnot [System.Management.Automation.PSCustomObject]) { continue }

        # A hand-edited file may lack either field; under strict mode a missing property is an error.
        $oldType = ''; $oldName = ''
        if ($old.PSObject.Properties['Type']) { $oldType = [string]$old.PSObject.Properties['Type'].Value }
        if ($old.PSObject.Properties['Name']) { $oldName = [string]$old.PSObject.Properties['Name'].Value }
        $type = switch ($oldType) {
            'Serial' { 'Serial' }
            'Telnet' { 'Telnet' }
            default  { 'SSH' }
        }

        $p = New-PSTermProfile -Name $oldName -Type $type

        function Get-Legacy($obj, $field, $fallback) {
            if ($obj.PSObject.Properties.Name -contains $field -and $null -ne $obj.$field -and "$($obj.$field)" -ne '') {
                return $obj.$field
            }
            $fallback
        }

        $p.ssh.host = [string](Get-Legacy $old 'Host' '')
        $p.ssh.user = [string](Get-Legacy $old 'User' '')
        $p.ssh.port = [int](Get-Legacy $old 'SshPort' 22)

        $p.telnet.host = [string](Get-Legacy $old 'Host' '')
        $p.telnet.port = [int](Get-Legacy $old 'TelnetPort' 23)

        $p.serial.portName  = [string](Get-Legacy $old 'COMPort' '')
        $p.serial.baudRate  = [int](Get-Legacy $old 'BaudRate' 9600)
        $p.serial.dataBits  = [int](Get-Legacy $old 'DataBits' 8)
        $p.serial.parity    = [string](Get-Legacy $old 'Parity' 'None')
        $p.serial.stopBits  = [string](Get-Legacy $old 'StopBits' 'One')
        $p.serial.handshake = [string](Get-Legacy $old 'Handshake' 'None')
        # RTSEnable existed in v1 profiles but was never applied to the port.
        $p.serial.rtsEnable = [bool](Get-Legacy $old 'RTSEnable' $true)

        $keepAlive = [bool](Get-Legacy $old 'KeepAlive' $false)
        $p.ssh.keepAliveSeconds    = if ($keepAlive) { 30 } else { 0 }
        $p.telnet.keepAliveSeconds = if ($keepAlive) { 30 } else { 0 }

        $p.logging.enabled      = [bool](Get-Legacy $old 'BackgroundLogging' $false)
        $logPath = [string](Get-Legacy $old 'LogFilePath' '')
        if ($logPath) { $p.logging.pathTemplate = $logPath }
        $p.logging.format        = if ([bool](Get-Legacy $old 'RawLogData' $false)) { 'Raw' } else { 'PlainText' }
        $p.logging.maskPasswords = [bool](Get-Legacy $old 'ObfuscatePasswords' $true)

        $auto = [string](Get-Legacy $old 'AutoInput' '')
        if ($auto) {
            $p.autoInput = @($auto -split "`r?`n" | Where-Object { $_.Trim() })
        }

        # v1's ForceTerminalColors picked between the 16 console colours. The
        # nearest equivalent is simply which theme the session opens with.
        $p.terminal.theme = 'Dark'

        $list += $p
    }

    [pscustomobject]@{
        version  = $script:ProfileSchemaVersion
        folders  = @()
        pinned   = @()
        credentials = @()
        profiles = $list
    }
}

function New-PSTermSampleProfiles {
    <#
    .SYNOPSIS
        Starter profiles that demonstrate the shape without pretending to be real hosts.
    #>
    $shell = New-PSTermProfile -Name 'Local PowerShell' -Type 'Shell'
    $shell.folder = 'Local'
    $shell.shell.commandLine = 'powershell.exe -NoLogo'

    $cmd = New-PSTermProfile -Name 'Command Prompt' -Type 'Shell'
    $cmd.folder = 'Local'
    $cmd.shell.commandLine = 'cmd.exe'

    @($shell, $cmd)
}

function Save-PSTermProfiles {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)]$Store
    )

    $path = Get-PSTermProfilePath -Root $Root
    $lock = Lock-PSTermFile -Path $path
    try {
        # Another PC on the same folder may have saved since this list was read: its changes are kept.
        $loaded = Get-PSTermLoaded -Object $Store
        if ($loaded -and $loaded.Path -ne $path -and [System.IO.File]::Exists($path)) {
            # The profile folder was switched under this list (from another PC, or a switch that did not finish).
            throw "Not saved: the profile folder is now $(Split-Path -Parent $path), and this list was read from $(Split-Path -Parent $loaded.Path). Close PSTerm and start it again."
        }
        [void](Sync-PSTermProfiles -Root $Root -Store $Store)
        $text = $Store | ConvertTo-Json -Depth 8
        # Written through a temporary file, so an interrupted save cannot leave a truncated store behind.
        Write-PSTermFileAtomic -Path $path -Text $text
        Set-PSTermLoaded -Object $Store -Path $path -Text $text
        if ($loaded -and $loaded.Path -eq $path -and $loaded.Text -cne $text) {
            Add-PSTermHistory -Path $path -Before $loaded.Text
            Backup-PSTermProfiles -Path $path -Before $loaded.Text -Text $text
        }
        elseif (-not $loaded) { Backup-PSTermProfiles -Path $path -Text $text }
    }
    finally { if ($lock) { $lock.Dispose() } }
}

# ---------------------------------------------------------------- history ---
# Two safety nets for the connection list. In memory, what it held before each save of this run, so a change
# can be undone and done again. On disk, a copy of each saved version in a Backups folder beside it, so the
# list can be put back after a restart too.

$script:PSTermUndo = New-Object System.Collections.Generic.List[string]
$script:PSTermRedo = New-Object System.Collections.Generic.List[string]
$script:PSTermHistoryPath = ''
$script:PSTermHistoryHeld = $false

function Add-PSTermHistory {
    <# Remember what the list held before a save, so that the save can be undone. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Before)
    if ($script:PSTermHistoryHeld) { return }
    # Another profile folder is another list: its changes are not undone into this one.
    if ($script:PSTermHistoryPath -ne $Path) { $script:PSTermUndo.Clear(); $script:PSTermHistoryPath = $Path }
    $script:PSTermUndo.Add($Before)
    while ($script:PSTermUndo.Count -gt 50) { $script:PSTermUndo.RemoveAt(0) }
    $script:PSTermRedo.Clear()
}

function Get-PSTermHistoryCount {
    <# How many changes can be undone, or done again, in the list of this profile folder. #>
    param([Parameter(Mandatory)][string]$Root, [switch]$Redo)
    if ($script:PSTermHistoryPath -ne (Get-PSTermProfilePath -Root $Root)) { return 0 }
    if ($Redo) { $script:PSTermRedo.Count } else { $script:PSTermUndo.Count }
}

function Set-PSTermStoreText {
    <# Make a loaded list hold what a saved version of it held, and save that. The object stays the same one. #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Text)
    $new = ConvertTo-PSTermStoreData -Data ($Text | ConvertFrom-Json)
    foreach ($property in $new.PSObject.Properties) {
        if ($Store.PSObject.Properties[$property.Name]) { $Store.($property.Name) = $property.Value }
        else { $Store | Add-Member -NotePropertyName $property.Name -NotePropertyValue $property.Value }
    }
    foreach ($name in 'sort', 'descending', 'separators') {
        if ($Store.PSObject.Properties[$name] -and -not $new.PSObject.Properties[$name]) { $Store.PSObject.Properties.Remove($name) }
    }
    $held = $script:PSTermHistoryHeld
    $script:PSTermHistoryHeld = $true
    try { Save-PSTermProfiles -Root $Root -Store $Store }
    finally { $script:PSTermHistoryHeld = $held }

    # What is back in the list gets its saved password back, if it was deleted since PSTerm started.
    $keys = @(
        foreach ($p in @(@($Store.profiles) + @($Store.folders | ForEach-Object { if ($_ -and $_.PSObject.Properties['defaults']) { $_.defaults } }))) {
            if ($p -and $p.PSObject.Properties['credentialKey']) { [string]$p.credentialKey }
        }
        if ($Store.PSObject.Properties['credentials']) { foreach ($one in @($Store.credentials)) { if ($one) { [string]$one.secretKey } } }
    )
    Restore-PSTermSecrets -Root $Root -Key ([string[]]@($keys | Where-Object { $_ }))
}

function Undo-PSTermStore {
    <# Undo the last change to the list, or with -Redo do it again. $false when there is none. #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Store, [switch]$Redo)
    if ((Get-PSTermHistoryCount -Root $Root -Redo:$Redo) -eq 0) { return $false }
    # (Not "$from = $(if ...)": that would hand back a copy of the list.)
    $from = $script:PSTermUndo
    $to = $script:PSTermRedo
    if ($Redo) { $from = $script:PSTermRedo; $to = $script:PSTermUndo }
    $current = $Store | ConvertTo-Json -Depth 8
    $text = $from[$from.Count - 1]
    Set-PSTermStoreText -Root $Root -Store $Store -Text $text
    $from.RemoveAt($from.Count - 1)
    $to.Add($current)
    $true
}

# =============================================================================
# Comparing a backup with the list, and taking over single parts of it
# =============================================================================

function Get-PSTermRecordDifference {
    <#
    .SYNOPSIS
        The fields two versions of a record differ in, as Path ("ssh.host"), Current and Backup. The id and
        the place in the list are not compared; nothing, an empty text and a missing field count as the same.
    #>
    param($Current, $Backup, [string]$Prefix = '')

    $text = { param($v) if ($null -eq $v -or ($v -is [string] -and $v -eq '')) { 'null' } else { ConvertTo-Json -InputObject $v -Depth 8 -Compress } }
    $names = @(@($Current.PSObject.Properties | ForEach-Object { $_.Name }) + @($Backup.PSObject.Properties | ForEach-Object { $_.Name }) | Select-Object -Unique)
    foreach ($name in $names) {
        if (-not $Prefix -and $name -in @('id', 'order')) { continue }
        $here = $(if ($Current.PSObject.Properties[$name]) { , $Current.$name })
        $there = $(if ($Backup.PSObject.Properties[$name]) { , $Backup.$name })
        if ($here -is [System.Management.Automation.PSCustomObject] -and $there -is [System.Management.Automation.PSCustomObject]) {
            Get-PSTermRecordDifference -Current $here -Backup $there -Prefix "$Prefix$name."
        }
        elseif ((& $text $here) -cne (& $text $there)) { [pscustomobject]@{ Path = "$Prefix$name"; Current = $here; Backup = $there } }
    }
}

function Compare-PSTermStore {
    <#
    .SYNOPSIS
        What differs between the list and a backup of it, one entry per connection, folder, saved login,
        separator and pin.
    .OUTPUTS
        Kind, Key, Name, Status ('missing': only in the backup; 'added': only in the list; 'changed'), Fields,
        Current, Backup, and Action, which starts as 'keep' (see Restore-PSTermStoreItems).
    #>
    param([Parameter(Mandatory)]$Current, [Parameter(Mandatory)]$Backup)

    $entry = {
        param($kind, $key, $name, $status, $fields, $here, $there)
        [pscustomobject]@{ Kind = $kind; Key = $key; Name = $name; Status = $status; Fields = @($fields); Current = $here; Backup = $there; Action = 'keep'; Take = @() }
    }
    $sections = @(
        @('Connection', 'profiles', 'id', 'name'),
        @('Folder', 'folders', 'path', 'path'),
        @('Saved login', 'credentials', 'id', 'name'),
        @('Separator', 'separators', 'id', 'label'))
    foreach ($section in $sections) {
        $kind, $list, $keyName, $nameName = $section
        $here = [ordered]@{}; $there = [ordered]@{}
        foreach ($set in @(@($here, $Current), @($there, $Backup))) {
            if (-not $set[1].PSObject.Properties[$list]) { continue }
            foreach ($record in @($set[1].$list)) { if ($record) { $set[0][[string]$record.$keyName] = $record } }
        }
        $name = { param($r) $n = [string]$r.$nameName; if (-not $n) { $n = "(unnamed $($kind.ToLowerInvariant()))" }; $n }
        foreach ($key in $there.Keys) {
            if (-not $here.Contains($key)) { & $entry $kind $key (& $name $there[$key]) 'missing' @() $null $there[$key]; continue }
            $fields = @(Get-PSTermRecordDifference -Current $here[$key] -Backup $there[$key])
            if ($fields.Count) { & $entry $kind $key (& $name $here[$key]) 'changed' $fields $here[$key] $there[$key] }
        }
        foreach ($key in $here.Keys) {
            if (-not $there.Contains($key)) { & $entry $kind $key (& $name $here[$key]) 'added' @() $here[$key] $null }
        }
    }

    # A pin, for a connection both have: one that only one side has is shown with the connection itself.
    $pinsHere = @($Current.pinned | Where-Object { $_ }); $pinsThere = @($Backup.pinned | Where-Object { $_ })
    foreach ($id in @($pinsThere + $pinsHere | Select-Object -Unique)) {
        if (($pinsHere -contains $id) -eq ($pinsThere -contains $id)) { continue }
        $mine = @($Current.profiles | Where-Object { $_.id -eq $id }) | Select-Object -First 1
        if (-not $mine -or -not @($Backup.profiles | Where-Object { $_.id -eq $id }).Count) { continue }
        & $entry 'Pin' $id ([string]$mine.name) $(if ($pinsThere -contains $id) { 'missing' } else { 'added' }) @() $null $null
    }
}

function Read-PSTermBackup {
    <# A kept copy of the list, as a list to compare with. #>
    param([Parameter(Mandatory)][string]$Path)
    $data = Read-PSTermFileText -Path $Path | ConvertFrom-Json
    if (-not $data -or -not $data.PSObject.Properties['version']) { throw 'It does not hold a connection list.' }
    ConvertTo-PSTermStoreData -Data $data
}

function Restore-PSTermStoreItems {
    <#
    .SYNOPSIS
        Change the list as the entries of Compare-PSTermStore say, and save it once, so that one Undo takes
        all of it back.
    .DESCRIPTION
        Action 'backup' makes the item as it is in the backup (puts a deleted one back, deletes an added one,
        reverts a changed one), 'merge' takes over only the fields named in Take, 'copy' adds the backup's
        version of a connection beside the present one, and 'keep' does nothing. A connection brought back
        brings its folder and the saved logins it uses with it.
    .OUTPUTS
        Done: how many entries were applied. NoPassword: the connections brought back whose own saved password
        no longer exists.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Store, [Parameter(Mandatory)]$Backup,
        [AllowEmptyCollection()][object[]]$Change)

    $lists = @{ 'Connection' = @('profiles', 'id'); 'Folder' = @('folders', 'path'); 'Saved login' = @('credentials', 'id'); 'Separator' = @('separators', 'id') }
    $done = 0
    $touched = New-Object System.Collections.Generic.List[object]
    $dropped = New-Object System.Collections.Generic.List[string]

    foreach ($one in @($Change)) {
        if (-not $one -or $one.Action -eq 'keep') { continue }
        $done++
        if ($one.Kind -eq 'Pin') {
            $rest = @($Store.pinned | Where-Object { $_ -and $_ -ne $one.Key })
            $Store.pinned = $(if ($one.Status -eq 'missing') { @($rest + $one.Key) } else { $rest })
            continue
        }
        $list, $keyName = $lists[$one.Kind]
        if (-not $Store.PSObject.Properties[$list]) { $Store | Add-Member -NotePropertyName $list -NotePropertyValue @() }
        $records = @($Store.$list)
        $record = $null
        if ($one.Action -eq 'copy' -and $one.Kind -eq 'Connection' -and $one.Backup) {
            $record = Copy-PSTermObject -Value $one.Backup
            $record.id = [guid]::NewGuid().ToString('N')
            $taken = @($records | ForEach-Object { [string]$_.name })
            $name = "$($one.Backup.name) (backup)"
            for ($i = 2; $taken -contains $name; $i++) { $name = "$($one.Backup.name) (backup $i)" }
            $record.name = $name
            $Store.$list = @($records + $record)
        }
        elseif ($one.Status -eq 'missing') {
            $record = Copy-PSTermObject -Value $one.Backup
            $Store.$list = @($records + $record)
        }
        elseif ($one.Status -eq 'added') {
            if ($one.Kind -eq 'Connection' -and $one.Current.credentialKey) { $dropped.Add([string]$one.Current.credentialKey) }
            $Store.$list = @($records | Where-Object { [string]$_.$keyName -ne $one.Key })
        }
        elseif ($one.Action -eq 'merge') {
            $record = @($records | Where-Object { [string]$_.$keyName -eq $one.Key }) | Select-Object -First 1
            foreach ($field in @($one.Fields | Where-Object { @($one.Take) -contains $_.Path })) {
                $target = $record
                $parts = $field.Path -split '\.'
                for ($i = 0; $i -lt $parts.Count - 1; $i++) { $target = $target.($parts[$i]) }
                $value = $(if ($null -ne $field.Backup) { , (ConvertTo-Json -InputObject $field.Backup -Depth 8 | ConvertFrom-Json) })
                $target | Add-Member -NotePropertyName $parts[-1] -NotePropertyValue $value -Force
            }
        }
        else {
            $record = Copy-PSTermObject -Value $one.Backup
            $Store.$list = @($records | ForEach-Object { if ([string]$_.$keyName -eq $one.Key) { $record } else { $_ } })
        }
        if ($record -and $one.Kind -eq 'Connection') { $touched.Add($record) }
    }
    if (-not $done) { return [pscustomobject]@{ Done = 0; NoPassword = @() } }

    # What a connection that came back needs: its folder, and the saved logins it names.
    foreach ($profile in $touched) {
        $path = [string]$profile.folder
        if ($path) {
            $segments = @($path -split '/' | Where-Object { $_ })
            for ($i = 0; $i -lt $segments.Count; $i++) {
                $at = ($segments[0..$i] -join '/')
                if (@($Store.folders | Where-Object { [string]$_.path -eq $at }).Count) { continue }
                $old = @($Backup.folders | Where-Object { [string]$_.path -eq $at }) | Select-Object -First 1
                $Store.folders = @(@($Store.folders) + $(if ($old) { Copy-PSTermObject -Value $old } else { [pscustomobject]@{ path = $at; defaults = $null } }))
            }
        }
        $ids = @(
            if ($profile.PSObject.Properties['loginCredentialId']) { [string]$profile.loginCredentialId }
            [string]$profile.autoEnable.credentialId
            if ($profile.ssh.PSObject.Properties['passphraseCredentialId']) { [string]$profile.ssh.passphraseCredentialId }
        )
        foreach ($id in @($ids | Where-Object { $_ })) {
            if (@($Store.credentials | Where-Object { $_.id -eq $id }).Count) { continue }
            $old = @($Backup.credentials | Where-Object { $_.id -eq $id }) | Select-Object -First 1
            if ($old) { $Store.credentials = @(@($Store.credentials) + (Copy-PSTermObject -Value $old)) }
        }
    }
    $here = @($Store.profiles | ForEach-Object { [string]$_.id })
    $Store.pinned = @($Store.pinned | Where-Object { $_ -and $here -contains $_ })
    [void]@(Repair-PSTermDuplicateProfileNames -Store $Store)
    Repair-PSTermDuplicateCredentialNames -Store $Store
    Save-PSTermProfiles -Root $Root -Store $Store

    # Passwords are not in backups. One deleted since PSTerm started can be put back; an older one is gone.
    $inUse = @($Store.profiles | ForEach-Object { [string]$_.credentialKey } | Where-Object { $_ })
    foreach ($key in $dropped) { if ($inUse -notcontains $key) { Remove-PSTermSecret -Root $Root -Key $key } }
    $keys = @(@($touched | ForEach-Object { [string]$_.credentialKey }) + @($Store.credentials | ForEach-Object { [string]$_.secretKey }) | Where-Object { $_ })
    if ($keys.Count) { Restore-PSTermSecrets -Root $Root -Key ([string[]]$keys) }
    $lost = @($touched | Where-Object { $_.credentialKey -and -not (Test-PSTermSecretSaved -Root $Root -Key ([string]$_.credentialKey)) } | ForEach-Object { [string]$_.name })
    [pscustomobject]@{ Done = $done; NoPassword = $lost }
}

function Get-PSTermBackupFolder {
    param([Parameter(Mandatory)][string]$Path)
    Join-Path (Split-Path -Parent $Path) 'Backups'
}

function Backup-PSTermProfiles {
    <#
    .SYNOPSIS
        Keep a copy of a saved version of the connection list, and thin out the old ones.
    .DESCRIPTION
        The last 40 versions are kept, and the last one of each of the 30 days before. A copy that cannot be
        written never stops the save itself.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text, [string]$Before = '')
    try {
        $folder = Get-PSTermBackupFolder -Path $Path
        if (-not [System.IO.Directory]::Exists($folder)) { [void][System.IO.Directory]::CreateDirectory($folder) }
        $encoding = New-Object System.Text.UTF8Encoding($false)
        $culture = [System.Globalization.CultureInfo]::InvariantCulture
        # What the list held before the first change ever copied must not be the one version that is missing.
        if ($Before -and [System.IO.Directory]::GetFiles($folder, 'profiles-*.json').Length -eq 0) {
            [System.IO.File]::WriteAllText((Join-Path $folder "profiles-$((Get-Date).AddMilliseconds(-1).ToString('yyyyMMdd-HHmmss-fff', $culture)).json"), $Before, $encoding)
        }
        $file = Join-Path $folder "profiles-$((Get-Date).ToString('yyyyMMdd-HHmmss-fff', $culture)).json"
        $temp = "$file.tmp"
        [System.IO.File]::WriteAllText($temp, $Text, $encoding)
        if ([System.IO.File]::Exists($file)) { [System.IO.File]::Delete($file) }
        [System.IO.File]::Move($temp, $file)

        $all = [System.IO.Directory]::GetFiles($folder, 'profiles-*.json')
        if ($all.Length -le 40) { return }
        [array]::Sort($all)
        [array]::Reverse($all)
        $days = New-Object System.Collections.Generic.HashSet[string]
        for ($i = 0; $i -lt $all.Length; $i++) {
            $day = [System.IO.Path]::GetFileName($all[$i]).Substring(9, 8)
            $first = $days.Add($day)
            if ($i -lt 40 -or ($first -and $days.Count -le 30)) { continue }
            [System.IO.File]::Delete($all[$i])
        }
    }
    catch { Write-Warning "A backup of the connection list could not be written: $($_.Exception.Message)" }
}

function Get-PSTermProfileBackups {
    <# The kept versions of the connection list, newest first. #>
    param([Parameter(Mandatory)][string]$Root)
    $folder = Get-PSTermBackupFolder -Path (Get-PSTermProfilePath -Root $Root)
    if (-not [System.IO.Directory]::Exists($folder)) { return }
    $files = [System.IO.Directory]::GetFiles($folder, 'profiles-*.json')
    [array]::Sort($files)
    [array]::Reverse($files)
    foreach ($file in $files) {
        $when = [datetime]::MinValue
        $stamp = [System.IO.Path]::GetFileNameWithoutExtension($file).Substring(9)
        if (-not [datetime]::TryParseExact($stamp, 'yyyyMMdd-HHmmss-fff', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$when)) { continue }
        [pscustomobject]@{ Path = $file; Time = $when }
    }
}

function Sync-PSTermProfiles {
    <#
    .SYNOPSIS
        Take into a loaded connection list what has been saved to its file since it was read, keeping what
        was changed here. $true when the file had changed.
    .DESCRIPTION
        Only the records that differ in the file from what was read are looked at, so it takes no longer than
        what the other PC did. Everything else stays as it is here, with whatever was changed or deleted.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)]$Store)

    $path = Get-PSTermProfilePath -Root $Root
    $loaded = Get-PSTermLoaded -Object $Store
    if (-not $loaded -or $loaded.Path -ne $path -or -not [System.IO.File]::Exists($path)) { return $false }
    $disk = Read-PSTermFileText -Path $path
    if ($disk -ceq $loaded.Text) { return $false }

    try {
        $theirs = $disk | ConvertFrom-Json
        if (-not $theirs -or -not $theirs.PSObject.Properties['version']) { throw 'Not a connection list.' }
        $base = $loaded.Text | ConvertFrom-Json
        if (-not $base) { throw 'Nothing to compare with.' }
    }
    catch {
        # What is there cannot be read: keep a copy before it is written over.
        [void](Keep-PSTermUnreadableFile -Path $path)
        return $false
    }

    $value = { param($from, $name) if ($from.PSObject.Properties[$name]) { $from.$name } }
    foreach ($pair in @(@('profiles', 'id'), @('folders', 'path'), @('credentials', 'id'), @('separators', 'id'))) {
        $name, $key = $pair
        $was = @{}; $now = @{}
        foreach ($set in @(@($was, $base), @($now, $theirs))) {
            foreach ($record in @(& $value $set[1] $name)) {
                if ($null -eq $record) { continue }
                $id = $(if ($record -is [string]) { $record } elseif ($record.PSObject.Properties[$key]) { [string]$record.$key } else { '' })
                if (-not $id -and $key -eq 'id') {
                    # Written into the file by hand. The same record gets the same id every time it is read.
                    $content = ConvertTo-Json -InputObject $record -Depth 16 -Compress
                    $n = 1
                    do { $id = Get-PSTermContentId -Text "$content`n$n"; $n++ } while ($set[0].ContainsKey($id))
                    $record | Add-Member -NotePropertyName id -NotePropertyValue $id -Force
                }
                if ($id) { $set[0][$id] = $record }
            }
        }
        $here = @{}
        foreach ($record in @(& $value $Store $name)) { if ($record) { $here[[string]$record.$key] = $record } }
        $gone = @{}
        $added = New-Object System.Collections.ArrayList
        foreach ($id in @(@($was.Keys) + @($now.Keys) | Select-Object -Unique)) {
            $old = $was[$id]; $new = $now[$id]
            if ($null -ne $old -and $null -ne $new -and (ConvertTo-Json -InputObject $old -Depth 16 -Compress) -ceq (ConvertTo-Json -InputObject $new -Depth 16 -Compress)) { continue }
            if ($null -ne $old) { $old = ConvertTo-PSTermStoreRecord -Record $old -List $name }
            if ($null -ne $new) { $new = ConvertTo-PSTermStoreRecord -Record $new -List $name }
            $mine = $here[$id]
            if ($null -eq $new) {
                # Deleted there. Gone here too, unless it was changed here: its place number alone does not count.
                if ($mine -and (Test-PSTermSameValue $mine $old -Ignore 'order')) { $gone[$id] = $true }
            }
            elseif ($mine) { Set-PSTermFromTree -Target $mine -Source (Merge-PSTermValue $old $mine $new) }
            elseif ($null -eq $old -or -not (Test-PSTermSameValue $new $old -Ignore 'order')) {
                # New there, or deleted here and changed there.
                [void]$added.Add($new)
            }
        }
        if (-not $gone.Count -and -not $added.Count) { continue }
        $list = @(@(& $value $Store $name) | Where-Object { $_ -and -not $gone.ContainsKey([string]$_.$key) }) + @($added)
        if ($Store.PSObject.Properties[$name]) { $Store.$name = $list }
        else { $Store | Add-Member -NotePropertyName $name -NotePropertyValue $list }
    }

    # Pins: what either side added, without what either side took away.
    $b = @(& $value $base 'pinned'); $m = @(& $value $Store 'pinned'); $t = @(& $value $theirs 'pinned')
    $Store.pinned = @(@($m | Where-Object { $t -contains $_ -or $b -notcontains $_ }) + @($t | Where-Object { $m -notcontains $_ -and $b -notcontains $_ }) | Where-Object { $_ })

    foreach ($name in 'sort', 'descending') {
        $merged = Merge-PSTermValue (& $value $base $name) (& $value $Store $name) (& $value $theirs $name)
        if ($null -ne $merged) { $Store | Add-Member -NotePropertyName $name -NotePropertyValue $merged -Force }
    }
    # Both may have added a connection, or a saved login, of the same name.
    [void]@(Repair-PSTermDuplicateProfileNames -Store $Store)
    Repair-PSTermDuplicateCredentialNames -Store $Store
    # What the file holds is what later changes are measured against.
    Set-PSTermLoaded -Object $Store -Path $path -Text $disk
    $true
}

function ConvertTo-PSTermStoreRecord {
    <# One record of a profiles.json list, filled in as loading the whole file fills it in. #>
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][string]$List)
    switch ($List) {
        'profiles' { Merge-PSTermProfileDefaults -Profile $Record }
        'folders' { ConvertTo-PSTermFolderRecord -Value $Record }
        'separators' { [pscustomobject]@{ id = [string]$Record.id; folder = [string]$Record.folder; order = $(if ($Record.PSObject.Properties['order']) { $Record.order }); label = [string]$Record.label } }
        default { $Record }
    }
}

function Repair-PSTermDuplicateCredentialNames {
    <# Saved logins are picked by name, so each name is used once. #>
    param([Parameter(Mandatory)]$Store)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $later = @(foreach ($c in @($Store.credentials)) { if ($c -and -not $seen.Add([string]$c.name)) { $c } })
    foreach ($c in $later) {
        $old = [string]$c.name
        $i = 2
        while (-not $seen.Add("$old ($i)")) { $i++ }
        $c.name = "$old ($i)"
    }
}

function Get-PSTermProfileByName {
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Name)
    @($Store.profiles) | Where-Object { $_.name -eq $Name } | Select-Object -First 1
}

function Get-PSTermProfileById {
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Id)
    @($Store.profiles) | Where-Object { $_.id -eq $Id } | Select-Object -First 1
}

function Get-PSTermUniqueProfileName {
    <#
    .SYNOPSIS
        A connection name no other connection uses: the name itself, or "name (2)", "name (3)" ...
    .DESCRIPTION
        Plugin results, backup files and the command line all identify a connection by its name,
        so two connections with one name would be mixed up. The comparison ignores case, as file
        names on Windows do. $ExceptId is the connection being renamed, which does not clash with itself.
    #>
    param(
        [Parameter(Mandatory)]$Store,
        [Parameter(Mandatory)][string]$Name,
        [string]$ExceptId = '',
        [string[]]$AlsoTaken = @()
    )

    $taken = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @($Store.profiles)) {
        if ($null -eq $p -or [string]$p.id -eq $ExceptId) { continue }
        [void]$taken.Add([string]$p.name)
    }
    foreach ($n in @($AlsoTaken)) { [void]$taken.Add([string]$n) }

    if (-not $taken.Contains($Name)) { return $Name }
    $i = 2
    while ($taken.Contains("$Name ($i)")) { $i++ }
    "$Name ($i)"
}

function Set-PSTermProfile {
    <#
    .SYNOPSIS
        Insert or replace a profile, matching on id.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)]$Profile)

    $existing = @($Store.profiles) | Where-Object { $_.id -eq $Profile.id }
    if ($existing) {
        $Store.profiles = @(@($Store.profiles) | ForEach-Object {
            if ($_.id -eq $Profile.id) { $Profile } else { $_ }
        })
    }
    else {
        $Store.profiles = @(@($Store.profiles) + $Profile)
    }
    $Store
}

function Remove-PSTermProfile {
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Id)
    $Store.profiles = @(@($Store.profiles) | Where-Object { $_.id -ne $Id })
    $Store
}

function Get-PSTermFolders {
    <#
    .SYNOPSIS
        Distinct folder paths in use, sorted, for building the session tree.
    #>
    param([Parameter(Mandatory)]$Store)
    @($Store.profiles |
        ForEach-Object { [string]$_.folder } |
        Where-Object { $_ } |
        Sort-Object -Unique)
}

# =============================================================================
# Import from other tools
# =============================================================================

function Read-PSTermPuttyRegFile {
    <#
    .SYNOPSIS
        The PuTTY sessions in a .reg file (regedit's export of HKCU\Software\SimonTatham\PuTTY\Sessions).
    .DESCRIPTION
        The file is only read: nothing is written to the registry. Strings and dwords are taken; binary and
        other values are passed over.
    .OUTPUTS
        Name (the session's own name, unescaped) and Values (a hashtable: value name -> string or int).
    #>
    param([Parameter(Mandatory)][string]$Path)

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    # regedit writes UTF-16 with a byte order mark; REGEDIT4 files are ANSI.
    $text = if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { [System.Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2) }
        elseif ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3) }
        else {
            # ANSI is the Windows code page, not .NET's Default, which is UTF-8 on PowerShell 7.
            $ansi = try { [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage) } catch { [System.Text.Encoding]::GetEncoding(28591) }
            $ansi.GetString($bytes)
        }
    if ($text -notmatch '^\s*(Windows Registry Editor Version 5\.00|REGEDIT4)') { throw 'This is not a registry file (.reg) exported by regedit.' }

    $sessions = New-Object System.Collections.Generic.List[object]
    $current = $null
    $pending = ''
    foreach ($raw in ($text -split "`r?`n")) {
        # A value can go on over several lines, each but the last ending in a backslash (hex values).
        $line = $pending + $raw
        if ($line.EndsWith('\') -and $line -notmatch '"\s*$') { $pending = $line.Substring(0, $line.Length - 1).TrimEnd(); continue }
        $pending = ''
        $line = $line.Trim()
        if (-not $line -or $line.StartsWith(';')) { continue }
        if ($line -match '^\[(?<key>[^\]]+)\]$') {
            $current = $null
            if ($Matches['key'] -match '(?i)^HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\(?<name>[^\\]+)$') {
                $current = [pscustomobject]@{ Name = [System.Uri]::UnescapeDataString($Matches['name']); Values = @{} }
                $sessions.Add($current)
            }
            continue
        }
        if (-not $current) { continue }
        if ($line -match '^"(?<name>(?:[^"\\]|\\.)*)"=(?<value>.*)$') {
            $name = $Matches['name'] -replace '\\(.)', '$1'
            $value = $Matches['value']
            if ($value -match '^"(?<s>(?:[^"\\]|\\.)*)"$') { $current.Values[$name] = $Matches['s'] -replace '\\(.)', '$1' }
            elseif ($value -match '^dword:(?<d>[0-9a-fA-F]{1,8})$') { $current.Values[$name] = [BitConverter]::ToInt32([BitConverter]::GetBytes([Convert]::ToUInt32($Matches['d'], 16)), 0) }
        }
    }
    $sessions.ToArray()
}

function ConvertFrom-PSTermPuttySession {
    <#
    .SYNOPSIS
        One PuTTY session (its name and values) as a PSTerm connection, plus what was left out.
    #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][hashtable]$Values, [string]$FolderName = 'PuTTY')

    $left = New-Object System.Collections.Generic.List[string]
    $has = { param($key) $Values.ContainsKey($key) -and $null -ne $Values[$key] -and [string]$Values[$key] -ne '' }
    $type = switch ([string]$Values['Protocol']) {
        'telnet' { 'Telnet' }
        'serial' { 'Serial' }
        'raw'    { 'Telnet' }
        default  { 'SSH' }
    }
    $p = New-PSTermProfile -Name $Name -Type $type
    # KiTTY and some session managers keep a folder with the session.
    $sub = $(if (& $has 'Folder') { [string]$Values['Folder'] } else { '' })
    $p.folder = Join-PSTermFolderPath -Segments @(@($FolderName) + @($sub -split '[\\/]' | Where-Object { $_.Trim() }) | Where-Object { $_ })

    $hostName = [string]$Values['HostName']
    # "user@host" in the host field is how many people save their PuTTY sessions.
    if ($hostName -match '^(?<u>[^@\s]+)@(?<h>.+)$') { $hostName = $Matches['h']; if (-not (& $has 'UserName')) { $Values['UserName'] = $Matches['u'] } }
    $p.ssh.host    = $hostName
    $p.telnet.host = $hostName
    $p.ssh.user    = [string]$Values['UserName']

    if (& $has 'PortNumber') {
        $port = [int]$Values['PortNumber']
        if ($type -eq 'Telnet') { $p.telnet.port = $port } else { $p.ssh.port = $port }
    }
    if (& $has 'SerialLine') { $p.serial.portName = [string]$Values['SerialLine'] }
    if (& $has 'SerialSpeed') { $p.serial.baudRate = [int]$Values['SerialSpeed'] }
    if (& $has 'SerialDataBits') { $p.serial.dataBits = [int]$Values['SerialDataBits'] }
    if (& $has 'SerialStopHalfbits') { $p.serial.stopBits = if ([int]$Values['SerialStopHalfbits'] -ge 4) { 'Two' } else { 'One' } }
    if (& $has 'SerialParity') {
        $p.serial.parity = switch ([int]$Values['SerialParity']) { 1 { 'Odd' } 2 { 'Even' } 3 { 'Mark' } 4 { 'Space' } default { 'None' } }
    }
    if (& $has 'SerialFlowControl') {
        $p.serial.handshake = switch ([int]$Values['SerialFlowControl']) { 1 { 'XOnXOff' } 2 { 'RequestToSend' } default { 'None' } }
    }
    # PuTTY's BackspaceIsDelete: 1 means the key sends 0x7F.
    if (& $has 'BackspaceIsDelete') { $p.terminal.backspace = if ([int]$Values['BackspaceIsDelete'] -eq 0) { 'Backspace' } else { 'Delete' } }

    if (& $has 'PublicKeyFile') {
        $key = [string]$Values['PublicKeyFile']
        # OpenSSH cannot read PuTTY's own key format.
        if ($key -match '(?i)\.ppk$') { $left.Add("$Name - key file $([System.IO.Path]::GetFileName($key)): PuTTY keys (.ppk) have to be converted to OpenSSH format with PuTTYgen first") }
        else { $p.ssh.identityFile = $key }
    }
    if ($type -ne 'Serial' -and -not $hostName) { $left.Add("$Name - no host name") }
    [pscustomobject]@{ Profile = $p; Left = @($left) }
}

function Import-PuttySessions {
    <#
    .SYNOPSIS
        Read saved PuTTY sessions and convert them to connections: from the registry of this PC, or from a .reg
        file exported on another (-Path).
    .DESCRIPTION
        Most people evaluating a PuTTY replacement already have dozens of saved
        sessions. Re-entering them by hand is the main reason a switch stalls.
    .OUTPUTS
        Profiles and Left (what was not taken over, and why).
    #>
    [CmdletBinding()]
    param([string]$FolderName = 'PuTTY', [string]$Path = '')

    $found = @()
    if ($Path) { $found = @(Read-PSTermPuttyRegFile -Path $Path) }
    else {
        $key = 'HKCU:\Software\SimonTatham\PuTTY\Sessions'
        if (Test-Path -LiteralPath $key) {
            $found = @(foreach ($session in Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue) {
                    try {
                        $values = @{}
                        foreach ($property in (Get-ItemProperty -LiteralPath $session.PSPath -ErrorAction Stop).PSObject.Properties) {
                            if ($property.Name -notlike 'PS*') { $values[$property.Name] = $property.Value }
                        }
                        # Session names are URL-escaped in the registry ("My%20Router").
                        [pscustomobject]@{ Name = [System.Uri]::UnescapeDataString($session.PSChildName); Values = $values }
                    }
                    catch { Write-Verbose "Skipped PuTTY session '$($session.PSChildName)': $($_.Exception.Message)" }
                })
        }
    }

    $profiles = New-Object System.Collections.Generic.List[object]
    $left = New-Object System.Collections.Generic.List[string]
    foreach ($session in $found) {
        if ($session.Name -eq 'Default Settings') { continue }
        try {
            $converted = ConvertFrom-PSTermPuttySession -Name $session.Name -Values $session.Values -FolderName $FolderName
            $profiles.Add($converted.Profile)
            foreach ($why in $converted.Left) { $left.Add($why) }
        }
        catch { $left.Add("$($session.Name) - $($_.Exception.Message)") }
    }
    [pscustomobject]@{ Profiles = $profiles.ToArray(); Left = $left.ToArray() }
}

function Import-SshConfigHosts {
    <#
    .SYNOPSIS
        Turn Host entries in an OpenSSH config file into profiles.
    .DESCRIPTION
        Only the fields PSTerm shows in its own UI are lifted out. ssh.exe still
        reads the file itself at connect time, so anything not parsed here keeps
        working - this only makes the hosts visible in the session list.
    #>
    [CmdletBinding()]
    param(
        [string]$Path = (Join-Path $env:USERPROFILE '.ssh\config'),
        [string]$FolderName = 'ssh_config'
    )

    if (-not (Test-Path -LiteralPath $Path)) { return @() }

    $lines = @(Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue)
    $lines = @(Expand-PSTermSshConfigIncludes -Lines $lines -BaseDir (Split-Path -Parent $Path) -Visited @(,(Resolve-Path -LiteralPath $Path).ProviderPath))
    @(ConvertFrom-PSTermSshConfig -Lines $lines -FolderName $FolderName)
}

function Expand-PSTermSshConfigIncludes {
    <#
    .SYNOPSIS
        The lines of an OpenSSH config file with every "Include" line replaced by the lines it names.
    .DESCRIPTION
        An Include line holds one or more patterns, each a file name or a wildcard such as "conf.d/*".
        A relative pattern is looked up next to the config file, "~" is the user profile, and the files
        of one pattern are taken in alphabetical order, as ssh does. The lines go in where the Include
        stood, so an Include inside a Host block continues that block. A file that is already being
        read is skipped (a loop), nesting stops at 16 levels (the limit ssh has), and a pattern with
        a "%" token or no matching file is ignored.
    #>
    param(
        [AllowEmptyCollection()][string[]]$Lines = @(),
        [Parameter(Mandatory)][string]$BaseDir,
        [string[]]$Visited = @(),
        [int]$Depth = 0
    )

    $out = New-Object System.Collections.Generic.List[string]
    foreach ($line in @($Lines)) {
        $trimmed = ([string]$line).Trim()
        if ($trimmed -notmatch '^(?i)include(?:\s*=\s*|\s+)(?<value>.+)$') { $out.Add([string]$line); continue }
        if ($Depth -ge 16) { continue }

        foreach ($m in [regex]::Matches($Matches['value'].Trim(), '"([^"]*)"|(\S+)')) {
            $pattern = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
            if (-not $pattern -or $pattern.Contains('%')) { continue }
            if ($pattern -eq '~' -or $pattern.StartsWith('~/') -or $pattern.StartsWith('~\')) { $pattern = $env:USERPROFILE + $pattern.Substring(1) }
            if (-not [System.IO.Path]::IsPathRooted($pattern)) { $pattern = Join-Path $BaseDir $pattern }

            $files = @()
            try {
                $dir = Split-Path -Parent $pattern; $leaf = Split-Path -Leaf $pattern
                if ($dir -notmatch '[\*\?\[]') {
                    if (Test-Path -LiteralPath $dir -PathType Container) {
                        $files = @(Get-ChildItem -LiteralPath $dir -File -ErrorAction Stop | Where-Object { $_.Name -like $leaf } | Sort-Object Name)
                    }
                }
                else { $files = @(Get-ChildItem -Path $pattern -File -ErrorAction Stop | Sort-Object FullName) }
            }
            catch { $files = @() }

            foreach ($file in $files) {
                if (@($Visited) -contains $file.FullName) { continue }
                $inner = @(Get-Content -LiteralPath $file.FullName -ErrorAction SilentlyContinue)
                foreach ($l in @(Expand-PSTermSshConfigIncludes -Lines $inner -BaseDir $BaseDir -Visited (@($Visited) + $file.FullName) -Depth ($Depth + 1))) { $out.Add([string]$l) }
            }
        }
    }
    $out.ToArray()
}

function ConvertFrom-PSTermSshConfig {
    <#
    .SYNOPSIS
        The connectable hosts in the text of an OpenSSH config file, as profiles.
    .DESCRIPTION
        Understands "Key value" and "Key=value", quoted values, several aliases on one Host line,
        and that ssh uses the first value it finds for a keyword. A Host line with a wildcard or a
        negation is not a connectable host. A "Match" block depends on conditions that only ssh can
        evaluate, so its settings are not applied. "Include" files are not followed here; Import-SshConfigHosts
        reads them first (Expand-PSTermSshConfigIncludes).
    #>
    param(
        [AllowEmptyCollection()][string[]]$Lines = @(),
        [string]$FolderName = 'ssh_config'
    )

    $result = New-Object System.Collections.ArrayList
    $known = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $block = @()
    $seen = @{}

    foreach ($line in @($Lines)) {
        $trimmed = ([string]$line).Trim()
        if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }

        # Keywords may be separated by whitespace or by '=' (with or without spaces around it).
        if ($trimmed -notmatch '^(?<key>[A-Za-z0-9]+)(?:\s*=\s*|\s+)(?<value>.*)$') { continue }
        $key = $Matches['key'].ToLowerInvariant()
        $value = $Matches['value'].Trim()
        if (-not $value) { continue }

        if ($key -eq 'host') {
            $block = @(); $seen = @{}
            foreach ($m in [regex]::Matches($value, '"([^"]*)"|(\S+)')) {
                $alias = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
                # Patterns, negations and tokens are not names that can be connected to.
                if (-not $alias -or $alias -match '[*?!%]') { continue }
                if (-not $known.Add($alias)) { continue }
                $p = New-PSTermProfile -Name $alias -Type 'SSH'
                $p.folder = $FolderName
                $p.ssh.host = $alias
                [void]$result.Add($p)
                $block += $p
            }
            continue
        }

        if ($key -eq 'match') { $block = @(); $seen = @{}; continue }
        if ($block.Count -eq 0) { continue }

        # Forwardings add up instead: every line counts.
        if ($key -in 'localforward', 'remoteforward', 'dynamicforward') {
            $list = @{ localforward = 'localForwards'; remoteforward = 'remoteForwards'; dynamicforward = 'dynamicForwards' }[$key]
            $spec = ''
            if ($null -eq [PSTerm.Backends.SshArguments]::CheckForward($value.Replace('"', ''), ($key -eq 'dynamicforward'), [ref]$spec)) {
                foreach ($p in $block) { if (@($p.ssh.$list) -notcontains $spec) { $p.ssh.$list = @(@($p.ssh.$list) + $spec) } }
            }
            continue
        }

        # ssh uses the first value it finds for a keyword.
        if ($seen.ContainsKey($key)) { continue }
        $unquoted = $value
        if ($unquoted.Length -ge 2 -and $unquoted.StartsWith('"') -and $unquoted.EndsWith('"')) { $unquoted = $unquoted.Substring(1, $unquoted.Length - 2) }

        switch ($key) {
            'hostname' {
                if ($unquoted -notmatch '%') { $seen[$key] = $true; foreach ($p in $block) { $p.ssh.host = $unquoted } }
            }
            'user' { $seen[$key] = $true; foreach ($p in $block) { $p.ssh.user = $unquoted } }
            'port' {
                $port = 0
                if ([int]::TryParse($unquoted, [ref]$port) -and $port -ge 1 -and $port -le 65535) {
                    $seen[$key] = $true; foreach ($p in $block) { $p.ssh.port = $port }
                }
            }
            'identityfile' { $seen[$key] = $true; foreach ($p in $block) { $p.ssh.identityFile = $unquoted } }
            'proxyjump'    { $seen[$key] = $true; foreach ($p in $block) { $p.ssh.proxyJump = $unquoted } }
            'forwardagent' { $seen[$key] = $true; foreach ($p in $block) { $p.ssh.forwardAgent = ($unquoted -match '^(yes|true)$') } }
            'compression'  { $seen[$key] = $true; foreach ($p in $block) { $p.ssh.compression = ($unquoted -match '^(yes|true)$') } }
        }
    }

    $result.ToArray()
}
