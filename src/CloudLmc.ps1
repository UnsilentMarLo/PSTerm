# The LANCOM Management Cloud (LMC) as a source of connections: its projects and devices are read over the
# LMC REST API and kept in step with PSTerm's own list. Read-only: nothing here changes anything in the cloud.
#
# API: https://cloud.lancom.de/<service>/api-docs/index.json (OpenAPI). The key goes in the header
# "Authorization: LMC-API-KEY <key>"; a key belongs to a user and has to be enabled for a project.
#
# The fetching functions are also run on a worker thread by the window (see Ui\CloudUi.ps1), which loads
# this file alone there: it must not call anything defined in another file, except for Sync-PSTermCloudDevices
# and the summary, which work on the store and run on the window's thread.

Set-StrictMode -Version Latest

function Invoke-PSTermCloudGet {
    <#
    .SYNOPSIS
        GET a web address with a secret in a header and return the answer as UTF-8 text.
    .DESCRIPTION
        The headers go to the address given and nowhere else: a redirect is reported, not followed. Plain http
        is refused unless -AllowInsecure is given. "Too many requests" is waited out a few times.
    #>
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][hashtable]$Headers,
        [string]$Service = 'The server',
        [int]$TimeoutSeconds = 60,
        [int]$MaxRetries = 3,
        [switch]$AllowInsecure
    )

    $uri = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -notin @('http', 'https')) { throw "'$Url' is not a web address." }
    if ($uri.Scheme -eq 'http' -and -not $AllowInsecure) { throw "$Service must be addressed with https; plain http would send the key readable over the network." }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

    for ($attempt = 0; ; $attempt++) {
        $request = [Net.HttpWebRequest]::Create($uri)
        $request.Method = 'GET'
        $request.AllowAutoRedirect = $false
        $request.Timeout = $TimeoutSeconds * 1000
        $request.ReadWriteTimeout = $TimeoutSeconds * 1000
        $request.UserAgent = 'PSTerm'
        $request.AutomaticDecompression = [Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate
        foreach ($name in $Headers.Keys) {
            if ($name -eq 'Accept') { $request.Accept = [string]$Headers[$name] }
            else { $request.Headers.Add([string]$name, [string]$Headers[$name]) }
        }

        $response = $null
        $failure = $null
        try { $response = $request.GetResponse() }
        catch {
            $failure = $_.Exception.GetBaseException()
            if ($failure -is [Net.WebException]) { $response = $failure.Response }
        }
        if ($null -eq $response) {
            $why = $(if ($failure) { $failure.Message } else { 'no answer' })
            throw "$Service could not be reached: $why"
        }

        try {
            $code = [int]$response.StatusCode
            if ($code -ge 200 -and $code -lt 300) {
                $buffer = New-Object System.IO.MemoryStream
                $stream = $response.GetResponseStream()
                try { $stream.CopyTo($buffer) } finally { $stream.Dispose() }
                return [Text.Encoding]::UTF8.GetString($buffer.ToArray())
            }
            if ($code -eq 429 -and $attempt -lt $MaxRetries) {
                $wait = 0
                if (-not [int]::TryParse([string]$response.Headers['Retry-After'], [ref]$wait)) { $wait = 5 }
                Start-Sleep -Seconds ([Math]::Min([Math]::Max($wait, 1), 30))
                continue
            }
            if ($code -eq 401) { throw "$Service refused the API key: it is not valid or no longer active." }
            if ($code -eq 403) { throw "$Service refused access: the API key is not allowed to read this (is it enabled for the project?)." }
            if ($code -eq 404) { throw "$Service has nothing at $($uri.AbsolutePath)." }
            if ($code -eq 429) { throw "$Service keeps answering 'too many requests'. Try again in a few minutes." }
            if ($code -ge 300 -and $code -lt 400) { throw "$Service answered with a redirect; the key is not sent anywhere else." }
            throw "$Service answered with error $code."
        }
        finally { $response.Close() }
    }
}

function ConvertFrom-PSTermJsonList {
    <#
    .SYNOPSIS
        The objects in an answer that is a JSON array, one object per line ("stream+json"), or a page with the
        objects under "content".
    #>
    param([AllowEmptyString()][string]$Text)

    $t = ([string]$Text).Trim([char[]]@([char]0xFEFF, ' ', "`r", "`n", "`t"))
    if (-not $t) { return }
    if ($t.StartsWith('[')) {
        $parsed = ConvertFrom-Json -InputObject $t
        foreach ($item in @($parsed)) { if ($null -ne $item) { $item } }
        return
    }

    # Whole objects one after another, whatever is between them: braces inside strings do not count.
    $pattern = '\{(?>"(?:\\.|[^"\\])*"|[^{}"]+|(?<open>\{)|(?<-open>\}))*(?(open)(?!))\}'
    $found = [regex]::Matches($t, $pattern)
    $rest = [regex]::Replace($t, $pattern, '')
    if ($found.Count -eq 0 -or ($rest -replace 'data:', '' -replace '[\s,]', '')) { throw 'The answer is not a list that can be read.' }
    $objects = @(foreach ($m in $found) { ConvertFrom-Json -InputObject $m.Value })
    if ($objects.Count -eq 1 -and $objects[0].PSObject.Properties.Name -contains 'content') {
        foreach ($item in @($objects[0].content)) { if ($null -ne $item) { $item } }
        return
    }
    $objects
}

function Get-PSTermJsonText {
    <# A property by path ('status', 'name') as text; empty when any step is missing. #>
    param($Object, [Parameter(Mandatory)][string[]]$Path)
    $value = $Object
    foreach ($step in $Path) {
        if ($null -eq $value -or -not ($value.PSObject.Properties.Name -contains $step)) { return '' }
        $value = $value.$step
    }
    ([string]$value).Trim()
}

function Read-PSTermLmcList {
    param(
        [Parameter(Mandatory)][string]$ApiKey,
        [Parameter(Mandatory)][string]$Path,
        [string]$BaseUrl = 'https://cloud.lancom.de',
        [switch]$AllowInsecure
    )
    $key = $ApiKey.Trim()
    if (-not $key) { throw 'There is no API key.' }
    if ($key -notmatch '^[\x21-\x7e]+$') { throw 'The API key holds characters a key cannot have. Copy it again.' }
    $headers = @{ Authorization = "LMC-API-KEY $key"; Accept = 'application/json, application/stream+json' }
    $text = Invoke-PSTermCloudGet -Url "$($BaseUrl.TrimEnd('/'))$Path" -Headers $headers -Service 'LMC' -AllowInsecure:$AllowInsecure
    ConvertFrom-PSTermJsonList -Text $text
}

function Get-PSTermLmcProjects {
    <#
    .SYNOPSIS
        The projects an LMC API key can see.
    #>
    param([Parameter(Mandatory)][string]$ApiKey, [string]$BaseUrl = 'https://cloud.lancom.de', [switch]$AllowInsecure)

    $accounts = @(Read-PSTermLmcList -ApiKey $ApiKey -Path '/cloud-service-auth/accounts' -BaseUrl $BaseUrl -AllowInsecure:$AllowInsecure)
    $projects = @($accounts | Where-Object { (Get-PSTermJsonText $_ 'type') -eq 'PROJECT' } | ForEach-Object {
        [pscustomobject]@{ Id = Get-PSTermJsonText $_ 'id'; Name = Get-PSTermJsonText $_ 'name'; State = Get-PSTermJsonText $_ 'state' }
    } | Where-Object { $_.Id })
    $projects | Sort-Object Name
}

function ConvertFrom-PSTermLmcDevice {
    <#
    .SYNOPSIS
        One device as LMC sends it, as a flat record.
    #>
    param([Parameter(Mandatory)]$Item)

    $name = Get-PSTermJsonText $Item 'status', 'name'
    $model = Get-PSTermJsonText $Item 'status', 'model'
    $serial = Get-PSTermJsonText $Item 'status', 'serial'
    $address = (Get-PSTermJsonText $Item 'status', 'ip') -replace '/\d+$', ''
    if ($address -in @('0.0.0.0', '::')) { $address = '' }
    $heartbeat = Get-PSTermJsonText $Item 'status', 'heartbeatState'
    $state = switch ($heartbeat) { 'ACTIVE' { 'online' } 'INACTIVE' { 'offline' } 'SHADOW' { 'never connected' } '' { 'unknown' } default { $heartbeat.ToLowerInvariant() } }
    $site = Get-PSTermJsonText $Item 'siteName'
    if (-not $site) { $site = Get-PSTermJsonText $Item 'site', 'name' }
    if (-not $name) { $name = (@($model, $serial | Where-Object { $_ }) -join ' ') }
    if (-not $name) { $name = Get-PSTermJsonText $Item 'id' }

    [pscustomobject]@{
        Id            = Get-PSTermJsonText $Item 'id'
        Name          = $name
        Model         = $model
        Serial        = $serial
        Mac           = Get-PSTermJsonText $Item 'status', 'mac'
        Address       = $address
        Kind          = Get-PSTermJsonText $Item 'status', 'type'
        State         = $state
        Firmware      = Get-PSTermJsonText $Item 'status', 'fwLabel'
        FirmwareState = Get-PSTermJsonText $Item 'firmwareState'
        Site          = $site
        Comment       = Get-PSTermJsonText $Item 'comment'
    }
}

function Get-PSTermLmcDevices {
    <#
    .SYNOPSIS
        The devices of one LMC project.
    #>
    param(
        [Parameter(Mandatory)][string]$ApiKey,
        [Parameter(Mandatory)][string]$ProjectId,
        [string]$BaseUrl = 'https://cloud.lancom.de',
        [switch]$AllowInsecure
    )
    $id = $ProjectId.Trim()
    if ($id -notmatch '^[A-Za-z0-9-]+$') { throw "'$ProjectId' is not a project id." }
    foreach ($item in @(Read-PSTermLmcList -ApiKey $ApiKey -Path "/cloud-service-devices/accounts/$id/devices" -BaseUrl $BaseUrl -AllowInsecure:$AllowInsecure)) {
        $device = ConvertFrom-PSTermLmcDevice -Item $item
        if ($device.Id) { $device }
    }
}

function Get-PSTermLmcInventory {
    <#
    .SYNOPSIS
        The devices of several projects. A project that cannot be read is reported with its reason and does not
        stop the others.
    .PARAMETER Projects
        Records with Id and Name, as Get-PSTermLmcProjects returns them.
    #>
    param(
        [Parameter(Mandatory)][string]$ApiKey,
        [Parameter(Mandatory)]$Projects,
        [string]$BaseUrl = 'https://cloud.lancom.de',
        [switch]$AllowInsecure
    )
    foreach ($project in @($Projects)) {
        $devices = @()
        $failure = ''
        try { $devices = @(Get-PSTermLmcDevices -ApiKey $ApiKey -ProjectId $project.Id -BaseUrl $BaseUrl -AllowInsecure:$AllowInsecure) }
        catch { $failure = $_.Exception.Message }
        [pscustomobject]@{ Id = $project.Id; Name = $project.Name; Devices = $devices; Error = $failure }
    }
}

function Get-PSTermCloudRecord {
    <# The cloud record of a connection, or $null for one made by hand. #>
    param([Parameter(Mandatory)]$Profile)
    if ($Profile.PSObject.Properties['cloud'] -and $Profile.cloud) { $Profile.cloud } else { $null }
}

function Get-PSTermCloudSummary {
    <#
    .SYNOPSIS
        One line about what the cloud last said of a connection, or empty.
    #>
    param([Parameter(Mandatory)]$Profile)
    $c = Get-PSTermCloudRecord -Profile $Profile
    if (-not $c) { return '' }
    $when = Get-PSTermJsonText $c 'syncedAt'
    if ((Get-PSTermJsonText $c 'missing') -eq 'True') { return "LANCOM LMC: no longer listed (last read $when)" }
    $parts = @(Get-PSTermJsonText $c 'state'
        Get-PSTermJsonText $c 'model'
        $(if (Get-PSTermJsonText $c 'firmware') { "firmware $(Get-PSTermJsonText $c 'firmware')" })
        $(if (Get-PSTermJsonText $c 'serial') { "serial $(Get-PSTermJsonText $c 'serial')" }) | Where-Object { $_ })
    "LANCOM LMC: $($parts -join ', ') (read $when)"
}

function Get-PSTermLancomDriverName {
    <#
    .SYNOPSIS
        The device driver for what LMC says a device is, or empty when that does not say which system it runs
        (LCOS FX firewalls and LCOS SX 3.x switches have none).
    #>
    param([AllowEmptyString()][string]$Model = '', [AllowEmptyString()][string]$Kind = '', [AllowEmptyString()][string]$Firmware = '')

    $name = $Model.Trim() -replace '^LANCOM\s+', ''
    $major = $(if ($Firmware -match '^\s*(\d{1,2})\.\d') { [int]$Matches[1] } else { 0 })
    switch ($Kind) {
        'ROUTER' { return 'lancom-lcos' }
        'ACCESS_POINT' {
            if ($name -match '^(LX|LW|OW|OX)-') { return 'lancom-lcos-lx' }
            if ($major -ge 9) { return 'lancom-lcos' }
        }
        'SWITCH' {
            if ($major -eq 5 -or ($major -eq 0 -and $name -match '^(GS|XS)-(45|51|61)\d\d')) { return 'lancom-lcos-sx5' }
            if ($major -eq 4 -or ($major -eq 0 -and $name -match '^(GS|XS)-3[567]\d\d')) { return 'lancom-lcos-sx4' }
        }
    }
    ''
}

function Sync-PSTermCloudDevices {
    <#
    .SYNOPSIS
        Bring the connections of one cloud project up to date with its device list.
    .DESCRIPTION
        A new device becomes an SSH connection in a folder for the project and, by choice, its site or kind.
        A device already there is recognised by its cloud id: its address, name and folder follow the cloud
        unless the user has changed them here. A device the project no longer lists is marked, never deleted.
        A device without an address cannot be connected to and is only counted.
    .OUTPUTS
        Added, Updated, Unchanged, NoAddress and Missing counts.
    #>
    param(
        [Parameter(Mandatory)]$Store,
        [AllowEmptyCollection()]$Devices = @(),
        [Parameter(Mandatory)][string]$ProjectId,
        [Parameter(Mandatory)][string]$ProjectName,
        [string]$BaseFolder = 'LANCOM LMC',
        [ValidateSet('Site', 'Type', 'SiteType', 'None')][string]$GroupBy = 'Site',
        [string]$Provider = 'lmc',
        [datetime]$Now = (Get-Date)
    )

    $clean = { param($text) ([string]$text).Trim() -replace '[\\/]', '-' }
    $kinds = @{ ROUTER = 'Routers'; SWITCH = 'Switches'; ACCESS_POINT = 'Access points'; FIREWALL = 'Firewalls' }
    $stamp = $Now.ToString('yyyy-MM-dd HH:mm')
    $counts = [pscustomobject]@{ Added = 0; Updated = 0; Unchanged = 0; NoAddress = 0; Missing = 0 }

    $known = @{}
    foreach ($p in @($Store.profiles)) {
        $c = Get-PSTermCloudRecord -Profile $p
        if (-not $c -or $c.provider -ne $Provider -or $c.projectId -ne $ProjectId) { continue }
        # Of a connection and a copy made of it, the one still carrying the cloud's name is the one kept in step.
        if (-not $known.ContainsKey($c.id) -or $p.name -eq $c.assignedName) { $known[$c.id] = $p }
    }

    $seen = @{}
    foreach ($d in @($Devices)) {
        if (-not $d -or -not $d.Id) { continue }
        $seen[$d.Id] = $true
        $segments = @($BaseFolder, (& $clean $ProjectName))
        $site = & $clean $d.Site
        if (-not $site) { $site = 'No site' }
        $kind = $(if ($kinds.ContainsKey([string]$d.Kind)) { $kinds[[string]$d.Kind] } else { 'Other devices' })
        switch ($GroupBy) {
            'Site'     { $segments += $site }
            'Type'     { $segments += $kind }
            'SiteType' { $segments += $site; $segments += $kind }
        }
        $folder = Join-PSTermFolderPath -Segments @($segments | Where-Object { $_ })

        $record = [pscustomobject]@{
            provider = $Provider; projectId = $ProjectId; id = $d.Id; name = $d.Name; assignedName = ''; address = $d.Address; folder = $folder
            model = $d.Model; serial = $d.Serial; mac = $d.Mac; firmware = $d.Firmware; state = $d.State; missing = $false; syncedAt = $stamp
        }

        if ($known.ContainsKey($d.Id)) {
            $p = $known[$d.Id]
            $c = $p.cloud
            $changed = [bool]$c.missing
            $record.assignedName = $c.assignedName
            if (-not $d.Address) { $record.address = $c.address }
            elseif ($d.Address -ne $c.address -and $p.ssh.host -eq $c.address) { $p.ssh.host = $d.Address; $changed = $true }
            if ($d.Name -ne $c.name -and $p.name -eq $c.assignedName) {
                $p.name = Get-PSTermUniqueProfileName -Store $Store -Name $d.Name -ExceptId ([string]$p.id)
                $record.assignedName = $p.name
                $changed = $true
            }
            if ($p.folder -eq $c.folder) {
                if ($folder -ne $p.folder) { [void](Add-PSTermFolder -Store $Store -Path $folder); $p.folder = $folder; $changed = $true }
            }
            else { $record.folder = $c.folder }    # moved here by the user: it stays where it was put
            $p.cloud = $record
            if ($changed) { $counts.Updated++ } else { $counts.Unchanged++ }
            continue
        }

        if (-not $d.Address) { $counts.NoAddress++; continue }
        $p = New-PSTermProfile -Name $d.Name -Type 'SSH'
        $p.folder = $folder
        $p.ssh.host = $d.Address
        # Only for a new connection: the device type of one already there is the user's to choose.
        if ($Provider -eq 'lmc') { $p.devicePreset = Get-PSTermLancomDriverName -Model ([string]$d.Model) -Kind ([string]$d.Kind) -Firmware ([string]$d.Firmware) }
        $p.notes = (@($d.Model, $(if ($d.Serial) { "serial $($d.Serial)" }), $(if ($d.Mac) { "MAC $($d.Mac)" }), $d.Comment) | Where-Object { $_ }) -join ', '
        [void](Add-PSTermFolder -Store $Store -Path $folder)
        $p.name = Get-PSTermUniqueProfileName -Store $Store -Name $d.Name
        $record.assignedName = $p.name
        Add-Member -InputObject $p -NotePropertyName 'cloud' -NotePropertyValue $record -Force
        [void](Set-PSTermProfile -Store $Store -Profile $p)
        $counts.Added++
    }

    foreach ($id in @($known.Keys)) {
        if ($seen.ContainsKey($id)) { continue }
        $c = $known[$id].cloud
        $c.missing = $true
        $counts.Missing++
    }
    $counts
}
