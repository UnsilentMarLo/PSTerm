# The LANCOM Management Cloud source (src\CloudLmc.ps1): reading the API and keeping connections in step.
# Dot-sourced by Run-DeviceTests.ps1. The records have the field names of the LMC OpenAPI description; the
# values are made up. The answers of the real cloud are checked with tests\Run-LmcCheck.ps1.

Write-Host "`nLANCOM Management Cloud" -ForegroundColor Yellow

function New-LmcSampleDevice {
    param([string]$Id, [string]$Name, [string]$Ip, [string]$Site = 'Berlin', [string]$Kind = 'SWITCH', [string]$Heartbeat = 'ACTIVE')
    "{`"id`":`"$Id`",`"siteName`":`"$Site`",`"comment`":`"rack {2} \`"a\`"`",`"firmwareState`":`"CURRENT`",`"status`":{`"name`":`"$Name`",`"model`":`"GS-3510XP`",`"serial`":`"400$Id`",`"mac`":`"00a057000001`",`"ip`":`"$Ip`",`"type`":`"$Kind`",`"fwLabel`":`"5.30.0123`",`"heartbeatState`":`"$Heartbeat`"}}"
}

function New-LmcStore { [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() } }

function ConvertTo-LmcSample { param([string[]]$Json) @(ConvertFrom-PSTermJsonList -Text ('[' + ($Json -join ',') + ']') | ForEach-Object { ConvertFrom-PSTermLmcDevice -Item $_ }) }

Test-Case 'LMC: an array, one object per line and objects run together are all read; braces in strings do not count' {
    $a = New-LmcSampleDevice 'a' 'sw-a' '10.0.0.1'
    $b = New-LmcSampleDevice 'b' 'sw-b' '10.0.0.2'
    foreach ($text in "[$a,$b]", "$a`n$b`n", "$a$b", "data: $a`r`n`r`ndata: $b", "{`"content`":[$a,$b],`"totalElements`":2}") {
        $items = @(ConvertFrom-PSTermJsonList -Text $text)
        Assert-Equal 2 $items.Count "items in: $($text.Substring(0, 20))"
        Assert-Equal 'sw-b' $items[1].status.name
    }
    Assert-Equal 0 @(ConvertFrom-PSTermJsonList -Text '[]').Count
    Assert-Equal 0 @(ConvertFrom-PSTermJsonList -Text '').Count
    $failed = $false
    try { [void]@(ConvertFrom-PSTermJsonList -Text '<html>sign in</html>') } catch { $failed = $true }
    Assert-True $failed 'a web page was taken for a list'
}

Test-Case 'LMC: a device record, with the states in words and missing fields left empty' {
    $d = @(ConvertTo-LmcSample (New-LmcSampleDevice 'a' 'sw-a' '10.0.0.1/24' -Heartbeat 'INACTIVE'))[0]
    Assert-Equal 'sw-a|10.0.0.1|offline|SWITCH|Berlin|5.30.0123' "$($d.Name)|$($d.Address)|$($d.State)|$($d.Kind)|$($d.Site)|$($d.Firmware)"
    $bare = ConvertFrom-PSTermLmcDevice -Item (ConvertFrom-Json '{"id":"z","status":{"model":"LX-6400","serial":"77","ip":"0.0.0.0"}}')
    Assert-Equal 'LX-6400 77||unknown|' "$($bare.Name)|$($bare.Address)|$($bare.State)|$($bare.Site)"
}

Test-Case 'LMC: new devices become SSH connections in project and site folders; one without an address is counted' {
    $store = New-LmcStore
    $devices = ConvertTo-LmcSample (New-LmcSampleDevice 'a' 'sw-a' '10.0.0.1'), (New-LmcSampleDevice 'b' 'sw-b' '' ), (New-LmcSampleDevice 'c' 'ap-c' '10.0.0.3' -Site '' -Kind 'ACCESS_POINT')
    $r = Sync-PSTermCloudDevices -Store $store -Devices $devices -ProjectId 'p1' -ProjectName 'Acme/North'
    Assert-Equal '2|0|0|1|0' "$($r.Added)|$($r.Updated)|$($r.Unchanged)|$($r.NoAddress)|$($r.Missing)"
    $a = @($store.profiles | Where-Object name -eq 'sw-a')[0]
    Assert-Equal 'SSH|10.0.0.1|LANCOM LMC/Acme-North/Berlin' "$($a.type)|$($a.ssh.host)|$($a.folder)"
    Assert-Equal 'LANCOM LMC/Acme-North/No site' @($store.profiles | Where-Object name -eq 'ap-c')[0].folder
    Assert-True ((Get-PSTermCloudSummary -Profile $a) -match 'online, GS-3510XP, firmware 5\.30') (Get-PSTermCloudSummary -Profile $a)
    $typed = New-LmcStore
    [void](Sync-PSTermCloudDevices -Store $typed -Devices $devices -ProjectId 'p1' -ProjectName 'Acme' -GroupBy SiteType -BaseFolder 'X')
    Assert-Equal 'X/Acme/No site/Access points' @($typed.profiles | Where-Object name -eq 'ap-c')[0].folder
}

Test-Case 'LMC: the LANCOM driver follows what the device runs, for new connections only' {
    foreach ($case in @(
            @{ Model = '1781VA'; Kind = 'ROUTER'; Firmware = '10.80.0100'; Want = 'lancom-lcos' }
            @{ Model = 'LN-1700'; Kind = 'ACCESS_POINT'; Firmware = '10.42.0473'; Want = 'lancom-lcos' }
            @{ Model = 'LANCOM LX-6400'; Kind = 'ACCESS_POINT'; Firmware = '6.14.0035'; Want = 'lancom-lcos-lx' }
            @{ Model = 'LW-600'; Kind = 'ACCESS_POINT'; Firmware = ''; Want = 'lancom-lcos-lx' }
            @{ Model = 'XS-5110F'; Kind = 'SWITCH'; Firmware = '5.30.0123'; Want = 'lancom-lcos-sx5' }
            @{ Model = 'GS-3510XP'; Kind = 'SWITCH'; Firmware = '4.30.0500'; Want = 'lancom-lcos-sx4' }
            @{ Model = 'GS-4530XP'; Kind = 'SWITCH'; Firmware = ''; Want = 'lancom-lcos-sx5' }
            @{ Model = 'GS-2326P'; Kind = 'SWITCH'; Firmware = '3.34.0100'; Want = '' }
            @{ Model = 'UF-260'; Kind = 'FIREWALL'; Firmware = '10.13.0'; Want = '' }
            @{ Model = ''; Kind = ''; Firmware = ''; Want = '' })) {
        Assert-Equal $case.Want (Get-PSTermLancomDriverName -Model $case.Model -Kind $case.Kind -Firmware $case.Firmware) "for $($case.Kind) $($case.Model) $($case.Firmware)"
    }

    $store = New-LmcStore
    $devices = ConvertTo-LmcSample (New-LmcSampleDevice 'a' 'sw-a' '10.0.0.1'), (New-LmcSampleDevice 'r' 'rt-a' '10.0.0.2' -Kind 'ROUTER')
    [void](Sync-PSTermCloudDevices -Store $store -Devices $devices -ProjectId 'p1' -ProjectName 'Acme')
    $a = @($store.profiles | Where-Object name -eq 'sw-a')[0]
    Assert-Equal 'lancom-lcos-sx5|lancom-lcos' "$($a.devicePreset)|$(@($store.profiles | Where-Object name -eq 'rt-a')[0].devicePreset)"
    $a.devicePreset = 'cisco-ios'
    [void](Sync-PSTermCloudDevices -Store $store -Devices $devices -ProjectId 'p1' -ProjectName 'Acme')
    Assert-Equal 'cisco-ios' $a.devicePreset 'a device type chosen by the user was replaced'
}

Test-Case 'LMC: reading again follows the cloud, keeps what was changed here, and marks instead of deleting' {
    $store = New-LmcStore
    $first = ConvertTo-LmcSample (New-LmcSampleDevice 'a' 'sw-a' '10.0.0.1'), (New-LmcSampleDevice 'b' 'sw-b' '10.0.0.2'), (New-LmcSampleDevice 'c' 'sw-c' '10.0.0.3')
    [void](Sync-PSTermCloudDevices -Store $store -Devices $first -ProjectId 'p1' -ProjectName 'Acme')
    $same = Sync-PSTermCloudDevices -Store $store -Devices $first -ProjectId 'p1' -ProjectName 'Acme'
    Assert-Equal '0|0|3' "$($same.Added)|$($same.Updated)|$($same.Unchanged)"

    # The user renames b, moves it and points it elsewhere; the connections survive a save and a load.
    $b = @($store.profiles | Where-Object name -eq 'sw-b')[0]
    $b.name = 'my switch'; $b.folder = 'Favorites'; $b.ssh.host = 'switch-b.example'; $b.ssh.user = 'ops'
    $store = ($store | ConvertTo-Json -Depth 8) | ConvertFrom-Json
    $store.profiles = @($store.profiles | ForEach-Object { Merge-PSTermProfileDefaults -Profile $_ })

    $later = ConvertTo-LmcSample (New-LmcSampleDevice 'a' 'sw-a-core' '10.0.0.11' -Site 'Hamburg'), (New-LmcSampleDevice 'b' 'sw-b-new' '10.0.0.22' -Site 'Hamburg')
    $r = Sync-PSTermCloudDevices -Store $store -Devices $later -ProjectId 'p1' -ProjectName 'Acme'
    Assert-Equal '0|1|1|1' "$($r.Added)|$($r.Updated)|$($r.Unchanged)|$($r.Missing)"
    $a = @($store.profiles | Where-Object { $_.cloud.id -eq 'a' })[0]
    Assert-Equal 'sw-a-core|10.0.0.11|LANCOM LMC/Acme/Hamburg' "$($a.name)|$($a.ssh.host)|$($a.folder)"
    $b = @($store.profiles | Where-Object { $_.cloud.id -eq 'b' })[0]
    Assert-Equal 'my switch|switch-b.example|Favorites|ops' "$($b.name)|$($b.ssh.host)|$($b.folder)|$($b.ssh.user)"
    $c = @($store.profiles | Where-Object { $_.cloud.id -eq 'c' })[0]
    Assert-True ([bool]$c.cloud.missing) 'the vanished device was not marked'
    Assert-True ((Get-PSTermCloudSummary -Profile $c) -match 'no longer listed') (Get-PSTermCloudSummary -Profile $c)
    Assert-Equal 3 @($store.profiles).Count 'nothing is deleted or doubled'

    # Another project is none of this one's business.
    $other = Sync-PSTermCloudDevices -Store $store -Devices @() -ProjectId 'p2' -ProjectName 'Other'
    Assert-Equal 0 $other.Missing
}

# An LMC that answers on the loopback address: the project list, one readable project as a stream, one refused,
# a "too many requests" first, and a redirect to another host.
function Start-MockLmc {
    $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $probe.Start(); $port = $probe.LocalEndpoint.Port; $probe.Stop()
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("http://127.0.0.1:$port/")
    $listener.Start()
    $stream = (New-LmcSampleDevice 'a' 'sw-a' '10.0.0.1') + "`n" + (New-LmcSampleDevice 'b' 'sw-b' '10.0.0.2') + "`n"
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($listener, $stream)
        $asked = 0
        while ($listener.IsListening) {
            try { $ctx = $listener.GetContext() } catch { break }
            $req = $ctx.Request; $res = $ctx.Response
            $path = $req.Url.AbsolutePath
            $type = 'application/json'
            if ([string]$req.Headers['Authorization'] -ne 'LMC-API-KEY good-key') { $res.StatusCode = 401; $body = '{}' }
            elseif ($path -eq '/cloud-service-auth/accounts') {
                $asked++
                if ($asked -eq 1) { $res.StatusCode = 429; $res.AddHeader('Retry-After', '1'); $body = '' }
                else { $body = '[{"id":"org","name":"Org","type":"ORGANIZATION"},{"id":"p-2","name":"Zulu","type":"PROJECT","state":"ACTIVE"},{"id":"p-1","name":"Acme","type":"PROJECT","state":"ACTIVE"}]' }
            }
            elseif ($path -eq '/cloud-service-devices/accounts/p-1/devices') { $body = $stream; $type = 'application/stream+json' }
            elseif ($path -eq '/moved/cloud-service-auth/accounts') { $res.StatusCode = 302; $res.AddHeader('Location', 'http://other.invalid/'); $body = '' }
            else { $res.StatusCode = 403; $body = '{}' }
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
            $res.ContentType = $type; $res.ContentLength64 = $bytes.Length
            $res.OutputStream.Write($bytes, 0, $bytes.Length); $res.Close()
        }
    }).AddArgument($listener).AddArgument($stream)
    $handle = $ps.BeginInvoke()
    [pscustomobject]@{ Listener = $listener; Ps = $ps; Handle = $handle; Url = "http://127.0.0.1:$port" }
}
function Stop-MockLmc { param($Server) try { $Server.Listener.Stop(); $Server.Listener.Close() } catch { }; try { $Server.Ps.Stop() } catch { }; $Server.Ps.Dispose() }

Test-Case 'LMC: projects and devices are read with the key; "too many requests" is waited out; a refused project does not stop the rest' {
    $server = Start-MockLmc
    try {
        $projects = @(Get-PSTermLmcProjects -ApiKey 'good-key' -BaseUrl $server.Url -AllowInsecure)
        Assert-Equal 'Acme,Zulu' (($projects | ForEach-Object Name) -join ',')
        $read = @(Get-PSTermLmcInventory -ApiKey 'good-key' -Projects $projects -BaseUrl $server.Url -AllowInsecure)
        Assert-Equal 2 @($read[0].Devices).Count
        Assert-Equal '' $read[0].Error
        Assert-True ($read[1].Error -match 'refused access') "error: $($read[1].Error)"
    }
    finally { Stop-MockLmc $server }
}

Test-Case 'LMC: a wrong key, a redirect, plain http and a made-up project id are refused in words' {
    $server = Start-MockLmc
    try {
        $messages = foreach ($try in @(
            { Get-PSTermLmcProjects -ApiKey 'wrong' -BaseUrl $server.Url -AllowInsecure },
            { Get-PSTermLmcProjects -ApiKey 'good-key' -BaseUrl "$($server.Url)/moved" -AllowInsecure },
            { Get-PSTermLmcProjects -ApiKey 'good-key' -BaseUrl $server.Url },
            { Get-PSTermLmcDevices -ApiKey 'good-key' -ProjectId '../x' -BaseUrl $server.Url -AllowInsecure },
            { Get-PSTermLmcProjects -ApiKey "bad`r`nX-Injected: 1" -BaseUrl $server.Url -AllowInsecure }
        )) { $m = 'no error'; try { & $try | Out-Null } catch { $m = $_.Exception.Message }; $m }
        Assert-True ($messages[0] -match 'refused the API key') $messages[0]
        Assert-True ($messages[1] -match 'redirect') $messages[1]
        Assert-True ($messages[2] -match 'https') $messages[2]
        Assert-True ($messages[3] -match 'not a project id') $messages[3]
        Assert-True ($messages[4] -match 'characters') $messages[4]
    }
    finally { Stop-MockLmc $server }
}
