<#
.SYNOPSIS
    Tests for the plugin host, the device parsers, the topology drawing and the built-in
    plugins - against a simulated device that replays output captured from real switches.

.EXAMPLE
    powershell -NoProfile -File tests\Run-PluginTests.ps1
#>
[CmdletBinding()]
param([switch]$FailFast)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $root
foreach ($f in 'Settings', 'Secrets', 'Profiles', 'Store', 'Importers', 'Connect', 'Device', 'DeviceParsers', 'DeviceParsersNet', 'TextFsm', 'Compliance', 'Topology', 'Plugins') { . (Join-Path $root "src\$f.ps1") }
[void](Test-PSTermDpapiAvailable)

$core = [PSTerm.Vt.TerminalEmulator].Assembly.Location
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\FakeIosDevice.cs')
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\FakeVendorDevice.cs')
$fx = Join-Path $PSScriptRoot 'Fixtures\ios'

$script:Passed = 0; $script:Failed = 0
$script:Failures = New-Object System.Collections.Generic.List[string]
function Test-Case {
    param([string]$Name, [scriptblock]$Body)
    try { & $Body; $script:Passed++; Write-Host "  PASS  $Name" -ForegroundColor DarkGreen }
    catch {
        $script:Failed++
        $msg = "  FAIL  $Name`n        $($_.Exception.Message)"
        $script:Failures.Add($msg); Write-Host $msg -ForegroundColor Red
        if ($FailFast) { throw }
    }
}
function Assert-True { param($Condition, [string]$Because = '') if (-not $Condition) { throw "expected true: $Because" } }
function Assert-Equal { param($Expected, $Actual, [string]$Because = '') if ($Expected -ne $Actual) { throw "expected '$Expected' but got '$Actual' $Because" } }
function Lines($name) { @(Get-Content -LiteralPath (Join-Path $fx $name) -Encoding UTF8) }

$sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-plug-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $sandbox 'Profiles') -Force | Out-Null
$store = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @() }

. (Join-Path $PSScriptRoot 'Fixtures\New-FakeSwitchFactory.ps1')
function New-FactoryText {
    param([string]$Mutate = '', [int]$Delay = 0, [string]$FailFor = '')
    New-FakeSwitchFactoryText -FixtureDir $fx -Mutate $Mutate -Delay $Delay -FailFor $FailFor
}
function New-Targets { param([string[]]$Name) @($Name | ForEach-Object { New-PSTermProfile -Name $_ -Type 'Telnet' }) }
function Get-Builtin { param([string]$Id) Get-PSTermPlugin -Root $sandbox -Id $Id | Select-Object -First 1 }
function Sent($name) { @(([AppDomain]::CurrentDomain.GetData('psterm-test-device-' + $name)).Sent) }

Write-Host "`nPSTerm plugin tests" -ForegroundColor Cyan
Write-Host ("-" * 60)

try {
    Write-Host "`nParsers (output captured from real switches)" -ForegroundColor Yellow

    Test-Case 'show version' {
        $v = ConvertFrom-PSTermIosVersion (Lines 'lab-core-show-version.txt')
        Assert-Equal 'lab-core' $v.Hostname; Assert-Equal '15.2(7)E3' $v.Version; Assert-Equal 'WS-C3560CX-8PC-S' $v.Model
        Assert-True ($v.Serial -like 'FOC*') "serial '$($v.Serial)'"; Assert-Equal 'power-on' $v.LastReload
        Assert-True ($v.Image -like 'flash:*') 'image'
    }
    Test-Case 'show inventory' {
        $i = @(ConvertFrom-PSTermIosInventory (Lines 'lab-edge-show-inventory.txt'))
        Assert-Equal 1 $i.Count; Assert-Equal 'CMICR-4PS' $i[0].Pid; Assert-Equal 'V01' $i[0].Vid
    }
    Test-Case 'show interfaces: state, speed, duplex and counters' {
        $all = @(ConvertFrom-PSTermIosInterfaces (Lines 'lab-core-show-interfaces.txt'))
        Assert-Equal 13 $all.Count
        $g1 = $all | Where-Object { $_.Interface -eq 'GigabitEthernet0/1' }
        Assert-Equal 'up' $g1.Protocol; Assert-Equal 'connected' $g1.Detail; Assert-Equal 'Full' $g1.Duplex; Assert-Equal '1000Mb/s' $g1.Speed
        Assert-True ($g1.InPackets -gt 0) 'packets'
        $g2 = $all | Where-Object { $_.Interface -eq 'GigabitEthernet0/2' }
        Assert-Equal 'down' $g2.Status; Assert-Equal 'notconnect' $g2.Detail
        $v1 = $all | Where-Object { $_.Interface -eq 'Vlan1' }
        Assert-Equal '192.168.77.1/24' $v1.Address
    }
    Test-Case 'show interfaces: counters on a line with errors' {
        $text = @('GigabitEthernet0/5 is up, line protocol is up (connected)', '  Description: uplink to dist', '  Full-duplex, 1000Mb/s, media type is 10/100/1000BaseTX',
            '  Last clearing of "show interface" counters 1d02h', '  Input queue: 0/75/0/0 (size/max/drops/flushes); Total output drops: 14',
            '     120 packets input, 9000 bytes, 0 no buffer', '     3 runts, 2 giants, 0 throttles', '     9 input errors, 7 CRC, 0 frame, 0 overrun, 0 ignored',
            '     0 output errors, 4 collisions, 1 interface resets')
        $i = @(ConvertFrom-PSTermIosInterfaces $text)[0]
        Assert-Equal 7 $i.Crc; Assert-Equal 9 $i.InErrors; Assert-Equal 14 $i.OutDrops; Assert-Equal 4 $i.Collisions; Assert-Equal 2 $i.Giants
        Assert-Equal 'uplink to dist' $i.Description; Assert-Equal '1d02h' $i.LastCleared
    }
    Test-Case 'show interfaces transceiver: columns, N/A and alarm marks' {
        $t = @(ConvertFrom-PSTermIosTransceiver (Lines 'synthetic-show-transceiver.txt'))
        Assert-Equal 3 $t.Count
        Assert-Equal 'Gi1/0/25' $t[0].Port; Assert-Equal -6.8 $t[0].RxPower; Assert-Equal 32.5 $t[0].Temperature
        Assert-Equal -26.7 $t[1].RxPower; Assert-Equal '--' $t[1].RxPowerFlag
        Assert-True ($null -eq $t[2].RxPower) 'N/A is null'
    }
    Test-Case 'show interfaces transceiver on a Catalyst 9200CX: values that do not sit under the dashes' {
        # Captured from a C9200CX-8P-2X2G (IOS XE 17.9) with a GLC-SX-MMD and no fibre: the cells are offset from the dashes.
        $t = @(ConvertFrom-PSTermIosTransceiver (Lines 'lab-c9200cx-show-transceiver.txt'))
        Assert-Equal 1 $t.Count
        Assert-Equal 'Te1/1/4' $t[0].Port; Assert-Equal 34.3 $t[0].Temperature; Assert-Equal 3.3 $t[0].Voltage; Assert-Equal 3.4 $t[0].BiasCurrent
        Assert-Equal -6.5 $t[0].TxPower; Assert-Equal -40 $t[0].RxPower
    }
    Test-Case 'a Catalyst 9200CX row with alarm flags is read too' {
        # The captured heading and row, with alarm flags added by hand in the form the legend gives.
        $head = @((Lines 'lab-c9200cx-show-transceiver.txt') | Where-Object { $_ -notmatch '^(Te|\s*$)' })
        $t = @(ConvertFrom-PSTermIosTransceiver (@($head) + @(
            'Te1/1/4      34.3       3.30       3.4      -6.5     -40.0 --',
            'Te1/1/3      80.1 ++    3.30       0.0 --   -6.5 -   -40.0 --', '')))
        Assert-Equal 2 $t.Count
        Assert-Equal 34.3 $t[0].Temperature; Assert-Equal 3.3 $t[0].Voltage; Assert-Equal -6.5 $t[0].TxPower
        Assert-Equal -40 $t[0].RxPower; Assert-Equal '--' $t[0].RxPowerFlag
        Assert-Equal 80.1 $t[1].Temperature; Assert-Equal '++' $t[1].TemperatureFlag
        Assert-Equal 0 $t[1].BiasCurrent; Assert-Equal '--' $t[1].BiasCurrentFlag
        Assert-Equal -6.5 $t[1].TxPower; Assert-Equal '-' $t[1].TxPowerFlag
        Assert-Equal -40 $t[1].RxPower
    }
    Test-Case 'a device without transceiver data gives no rows' {
        Assert-Equal 0 @(ConvertFrom-PSTermIosTransceiver @('Diagnostic Monitoring is not implemented.')).Count
    }
    Test-Case 'CDP and LLDP neighbors' {
        $c = @(ConvertFrom-PSTermIosCdp (Lines 'lab-core-show-cdp-detail.txt'))
        Assert-Equal 1 $c.Count; Assert-Equal 'lab-edge.lab.local' $c[0].RemoteDevice; Assert-Equal 'GigabitEthernet0/10' $c[0].LocalPort
        Assert-Equal 'GigabitEthernet1/0/1' $c[0].RemotePort; Assert-Equal '192.168.77.2' $c[0].RemoteIp; Assert-Equal 'CMICR-4PS' $c[0].Platform
        $l = @(ConvertFrom-PSTermIosLldp (Lines 'synthetic-show-lldp-detail.txt'))
        Assert-Equal 1 $l.Count; Assert-Equal 'dist-1.example.net' $l[0].RemoteDevice; Assert-Equal 'Gi0/10' $l[0].RemotePort; Assert-Equal '10.1.1.9' $l[0].RemoteIp
    }
    Test-Case 'CPU, memory and interface status' {
        $cpu = ConvertFrom-PSTermIosCpu (Lines 'lab-core-show-processes-cpu.txt'); Assert-Equal 20 $cpu.Cpu5m
        $mem = ConvertFrom-PSTermIosMemory (Lines 'lab-core-show-memory.txt'); Assert-True ($mem.UsedPercent -gt 10 -and $mem.UsedPercent -lt 20) "used $($mem.UsedPercent)"
        $ports = @(ConvertFrom-PSTermIosInterfaceStatus (Lines 'lab-core-show-interfaces-status.txt'))
        Assert-Equal 12 $ports.Count; Assert-Equal 'connected' $ports[0].Status; Assert-Equal 'a-full' $ports[0].Duplex; Assert-Equal 'Gi0/10' $ports[9].Port
    }
    Test-Case 'the same Ethernet port written Ethernet0/0, Eth0/0 or Et0/0 (CDP, a Nexus, the MAC table of IOS XE) compares equal; other ports are not mixed up' {
        foreach ($n in 'Ethernet0/0', 'Eth0/0', 'Et0/0') { Assert-Equal 'Et0/0' (Get-PSTermPortKey $n) $n }
        Assert-Equal 'Et1/1' (Get-PSTermPortKey 'Ethernet1/1')
        Assert-Equal 'Gi1/0/1' (Get-PSTermPortKey 'GigabitEthernet1/0/1'); Assert-Equal 'Gi1/0/1' (Get-PSTermPortKey 'Gi1/0/1')
        Assert-Equal 'Po3' (Get-PSTermPortKey 'Port-channel3'); Assert-Equal 'Te1/1/1' (Get-PSTermPortKey 'TenGigabitEthernet1/1/1')
        Assert-True ((Get-PSTermPortKey 'Et0/0') -ne (Get-PSTermPortKey 'Gi0/0')) 'Ethernet and Gigabit were mixed up'
        Assert-Equal '' (Get-PSTermPortKey '')
    }
    Test-Case 'port and device names are made comparable' {
        Assert-Equal 'Gi0/10' (Get-PSTermShortPort 'GigabitEthernet0/10'); Assert-Equal 'Te1/1/1' (Get-PSTermShortPort 'TenGigabitEthernet1/1/1')
        Assert-Equal 'Po3' (Get-PSTermShortPort 'Port-channel3'); Assert-Equal 'lab-core' (Get-PSTermShortName 'lab-core.lab.local'); Assert-Equal '10.0.0.1' (Get-PSTermShortName '10.0.0.1')
    }

    Write-Host "`nTopology" -ForegroundColor Yellow

    $rows = @(
        [pscustomobject]@{ Device = 'lab-core'; Protocol = 'CDP'; LocalPort = 'GigabitEthernet0/10'; RemoteDevice = 'lab-edge.lab.local'; RemotePort = 'GigabitEthernet1/0/1'; RemoteIp = '192.168.77.2'; Platform = 'CMICR-4PS' }
        [pscustomobject]@{ Device = 'lab-edge'; Protocol = 'CDP'; LocalPort = 'GigabitEthernet1/0/1'; RemoteDevice = 'lab-core.lab.local'; RemotePort = 'GigabitEthernet0/10'; RemoteIp = '192.168.77.1' }
        [pscustomobject]@{ Device = 'lab-edge'; Protocol = 'LLDP'; LocalPort = 'Gi1/0/1'; RemoteDevice = 'lab-core'; RemotePort = 'Gi0/10' }
        [pscustomobject]@{ Device = 'lab-core'; Protocol = 'CDP'; LocalPort = 'Gi0/2'; RemoteDevice = 'ap-7'; RemotePort = 'Eth0' }
        [pscustomobject]@{ Device = 'lab-core'; Protocol = 'CDP'; LocalPort = 'Gi0/3'; RemoteDevice = 'ap-7'; RemotePort = 'Eth1' })

    Test-Case 'a link seen from both ends and by both protocols is one link' {
        $t = Get-PSTermTopology $rows
        Assert-Equal 3 @($t.Nodes).Count; Assert-Equal 3 @($t.Links).Count
        $l = @($t.Links | Where-Object { $_.A -eq 'lab-core' -and $_.B -eq 'lab-edge' })
        Assert-Equal 1 $l.Count; Assert-Equal 'CDP+LLDP' $l[0].Protocols; Assert-Equal 'Gi0/10' $l[0].PortA
        Assert-True (@($t.Nodes | Where-Object { $_.Name -eq 'ap-7' })[0].Seed -eq $false) 'ap-7 was not queried'
    }
    Test-Case 'the SVG is well-formed and names every device and port' {
        $svg = ConvertTo-PSTermTopologySvg (Get-PSTermTopology $rows)
        $xml = [xml]$svg
        Assert-Equal 'svg' $xml.DocumentElement.LocalName
        foreach ($s in 'lab-core', 'lab-edge', 'ap-7', 'Gi0/10', 'Gi1/0/1', 'Eth1') { Assert-True ($svg.Contains($s)) "missing $s" }
        Assert-Equal 3 @($xml.GetElementsByTagName('line')).Count
    }
    Test-Case 'a device name with markup characters cannot break the SVG' {
        $t = Get-PSTermTopology @([pscustomobject]@{ Device = 'a<b>&c'; Protocol = 'CDP'; LocalPort = 'Gi0/1'; RemoteDevice = 'x"y'; RemotePort = 'Gi0/2' })
        [void]([xml](ConvertTo-PSTermTopologySvg $t))
    }
    Test-Case 'the PNG is written' {
        $path = Join-Path $sandbox 'topo.png'
        Save-PSTermTopologyPng (Get-PSTermTopology $rows) $path
        $bytes = [System.IO.File]::ReadAllBytes($path)
        Assert-True ($bytes.Length -gt 2000 -and $bytes[1] -eq 0x50 -and $bytes[2] -eq 0x4E -and $bytes[3] -eq 0x47) 'not a PNG'
    }
    Test-Case 'a hub with 300 neighbors is wrapped into rows instead of one enormous one' {
        $many = @(1..300 | ForEach-Object { [pscustomobject]@{ Device = 'hub'; Protocol = 'CDP'; LocalPort = "Gi1/0/$_"; RemoteDevice = "sw$_"; RemotePort = 'Gi0/1' } })
        $layout = Get-PSTermTopologyLayout -Topology (Get-PSTermTopology $many)
        Assert-True ($layout.Width -lt 5000) "the picture is $($layout.Width) px wide"
        $path = Join-Path $sandbox 'hub.png'
        Save-PSTermTopologyPng (Get-PSTermTopology $many) $path
        Assert-True ((Get-Item -LiteralPath $path).Length -gt 2000) 'the PNG was not written'
    }
    Test-Case 'an empty topology still draws' {
        [void]([xml](ConvertTo-PSTermTopologySvg (Get-PSTermTopology @())))
    }

    Write-Host "`nFinding plugins" -ForegroundColor Yellow

    Test-Case 'the built-in plugins are found and their forms come from the param block' {
        $all = @(Get-PSTermPlugin -Root $sandbox)
        foreach ($id in 'interface-health', 'transceiver-levels', 'inventory', 'device-health', 'cdp-topology') {
            $p = $all | Where-Object { $_.Id -eq $id }
            Assert-True ($null -ne $p) "missing $id"; Assert-Equal '' $p.Problem "($id)"; Assert-True $p.Builtin "$id builtin"; Assert-Equal 'read' $p.Access
        }
        $ih = Get-Builtin 'interface-health'
        $form = @($ih.Parameters | Where-Object { -not $_.Reserved })
        Assert-Equal 3 $form.Count
        $min = $form | Where-Object { $_.Name -eq 'MinErrors' }
        Assert-Equal 'number' $min.Kind; Assert-Equal 1 $min.Default; Assert-Equal 'Errors that count as a problem' $min.Label; Assert-True ($min.Tip -match 'counters') 'help text becomes the tip'
        Assert-Equal 'check' (($form | Where-Object { $_.Name -eq 'OnlyProblems' }).Kind)
        $lldp = (Get-Builtin 'cdp-topology').Parameters | Where-Object { $_.Name -eq 'IncludeLldp' }
        Assert-Equal 'check' $lldp.Kind; Assert-True ($lldp.Default -eq $true) 'default true'
        Assert-Equal -20 (((Get-Builtin 'transceiver-levels').Parameters | Where-Object { $_.Name -eq 'LowRxDbm' }).Default)
        Assert-True ((Get-Builtin 'cdp-topology').Topology) 'topology flag'
    }

    function New-UserPlugin {
        param([string]$Id, [string]$Script, [hashtable]$Manifest = @{})
        $dir = Join-Path (Join-Path $sandbox 'Plugins') $Id
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $m = @{ title = $Id; version = '1.0' } + $Manifest
        [System.IO.File]::WriteAllText((Join-Path $dir 'plugin.json'), ($m | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
        [System.IO.File]::WriteAllText((Join-Path $dir 'main.ps1'), $Script, (New-Object System.Text.UTF8Encoding($false)))
        Get-PSTermPlugin -Root $sandbox -Id $Id
    }

    Test-Case 'a broken plugin is listed with the reason instead of vanishing' {
        Assert-True ((New-UserPlugin 'no-session' 'param($X) 1').Problem -match 'Session') 'no $Session'
        Assert-True ((New-UserPlugin 'syntax' 'param($Session) if (').Problem -match 'syntax') 'syntax error'
        $dir = Join-Path (Join-Path $sandbox 'Plugins') 'no-script'; New-Item -ItemType Directory $dir -Force | Out-Null
        '{"title":"x"}' | Set-Content -LiteralPath (Join-Path $dir 'plugin.json')
        Assert-True ((Get-PSTermPlugin -Root $sandbox -Id 'no-script').Problem -match 'missing') 'missing script'
        Assert-True ((New-UserPlugin 'sneaky' 'param($Session) 1' @{ script = '..\x.ps1' }).Problem -match 'own folder') 'path escape'
    }
    Test-Case 'a plugin that wants to change things is refused' {
        $p = New-UserPlugin 'writer' 'param($Session) 1' @{ access = 'write' }
        Assert-True ($p.Problem -match 'read-only') 'not flagged'
        $failed = $false
        try { [void](Start-PSTermPluginRun -Plugin $p -Target (New-Targets 'x') -Store $store -Root $sandbox) } catch { $failed = $true }
        Assert-True $failed 'it started'
    }
    Test-Case 'a plugin that is not shipped needs approval, and changing it asks again' {
        $p = New-UserPlugin 'approve-me' 'param($Session) [pscustomobject]@{ Hello = 1 }'
        Assert-True (-not (Test-PSTermPluginApproved -Plugin $p -Root $sandbox)) 'approved by default'
        $failed = $false
        try { [void](Start-PSTermPluginRun -Plugin $p -Target (New-Targets 'x') -Store $store -Root $sandbox -SessionFactory (New-FactoryText)) } catch { $failed = ($_.Exception.Message -match 'approved') }
        Assert-True $failed 'ran without approval'
        Approve-PSTermPlugin -Plugin $p -Root $sandbox
        Assert-True (Test-PSTermPluginApproved -Plugin $p -Root $sandbox) 'not approved afterward'
        $changed = New-UserPlugin 'approve-me' 'param($Session) [pscustomobject]@{ Hello = 2 }'
        Assert-True (-not (Test-PSTermPluginApproved -Plugin $changed -Root $sandbox)) 'a changed plugin stayed approved'
    }

    Test-Case 'a driver name that is not a plain name is refused' {
        Assert-True ((New-UserPlugin 'bad-driver' 'param($Session) 1' @{ driver = '..\..\evil' }).Problem -match 'letters, digits') 'a path was accepted as a driver name'
        Assert-True ((New-UserPlugin 'good-driver' 'param($Session) 1' @{ driver = 'cisco-ios' }).Problem -eq '') 'a normal driver name was refused'
    }
    Test-Case 'a plugin that changed on disk after it was approved does not run' {
        $p = New-UserPlugin 'swap' 'param($Session) [pscustomobject]@{ Version = 1 }'
        Approve-PSTermPlugin -Plugin $p -Root $sandbox
        [System.IO.File]::WriteAllText((Join-Path $p.Folder 'main.ps1'), 'param($Session) [pscustomobject]@{ Version = 2 }')
        $why = ''
        try { [void](Start-PSTermPluginRun -Plugin $p -Target (New-Targets 'x') -Store $store -Root $sandbox -SessionFactory (New-FactoryText)) } catch { $why = $_.Exception.Message }
        Assert-True ($why -match 'changed') "it ran, or failed for another reason: '$why'"
    }
    Test-Case 'a plugin runs without the secret store, the settings code or the login' {
        $p = New-UserPlugin 'looks-around' @'
param($Session)
[pscustomobject]@{
    Secrets  = [bool](Get-Command Get-PSTermSecret -ErrorAction SilentlyContinue)
    Stores   = [bool](Get-Command Save-PSTermProfiles -ErrorAction SilentlyContinue)
    Login    = [bool](Get-Command Resolve-PSTermDeviceLogin -ErrorAction SilentlyContinue)
    Parsers  = [bool](Get-Command ConvertFrom-PSTermIosVersion -ErrorAction SilentlyContinue)
    CtxLogin = ($null -ne $Ctx -and $null -ne $Ctx.Login)
}
'@
        Approve-PSTermPlugin -Plugin $p -Root $sandbox
        $r = Invoke-PSTermPlugin -Plugin $p -Target (New-Targets 'x') -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Assert-Equal 1 @($r.Rows).Count "run: $($r.Hosts | Out-String)"
        $row = $r.Rows[0]
        Assert-True (-not $row.Secrets) 'Get-PSTermSecret is reachable'
        Assert-True (-not $row.Stores) 'Save-PSTermProfiles is reachable'
        Assert-True (-not $row.Login) 'Resolve-PSTermDeviceLogin is reachable'
        Assert-True (-not $row.CtxLogin) 'the login is still on the context'
        Assert-True $row.Parsers 'the parsers a plugin needs are missing'
    }

    Write-Host "`nRunning the built-in plugins on simulated switches" -ForegroundColor Yellow

    $both = New-Targets 'lab-core', 'lab-edge'

    Test-Case 'interface health lists the interfaces that are up, once per device' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'interface-health') -Target $both -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Assert-Equal 0 @($r.Hosts | Where-Object { $_.Status -ne 'OK' }).Count "hosts: $($r.Hosts | Out-String)"
        Assert-Equal 'Target' @($r.Rows[0].PSObject.Properties)[0].Name
        $core = @($r.Rows | Where-Object { $_.Target -eq 'lab-core' })
        Assert-Equal 2 $core.Count; Assert-Equal 'GigabitEthernet0/1' $core[0].Interface; Assert-Equal 'connected' $core[0].State; Assert-Equal 'lab-core' $core[0].Device
        Assert-True ($r.LogPath -and (Test-Path -LiteralPath $r.LogPath)) 'no log'
    }
    Test-Case 'interface health: -IncludeUnused lists the rest, -OnlyProblems nothing on a clean switch' {
        $all = Invoke-PSTermPlugin -Plugin (Get-Builtin 'interface-health') -Target $both[0] -Store $store -Root $sandbox -Parameter @{ IncludeUnused = $true } -SessionFactory (New-FactoryText)
        Assert-Equal 12 @($all.Rows).Count
        $none = Invoke-PSTermPlugin -Plugin (Get-Builtin 'interface-health') -Target $both[0] -Store $store -Root $sandbox -Parameter @{ OnlyProblems = $true } -SessionFactory (New-FactoryText)
        Assert-Equal 0 @($none.Rows).Count
    }
    Test-Case 'interface health marks errors, drops and half duplex' {
        $mutate = @'
$t = $t -replace '(?s)(GigabitEthernet0/1 is up.*?)0 input errors, 0 CRC', '${1}9 input errors, 7 CRC' -replace '(?s)(GigabitEthernet0/10 is up.*?)Full-duplex', '${1}Half-duplex'
'@
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'interface-health') -Target $both[0] -Store $store -Root $sandbox -Parameter @{ OnlyProblems = $true } -SessionFactory (New-FactoryText -Mutate $mutate)
        Assert-Equal 2 @($r.Rows).Count "rows: $($r.Rows | Out-String)"
        Assert-True ($r.Rows[0].Problem -match 'CRC 7') "problem: $($r.Rows[0].Problem)"
        Assert-True ($r.Rows[1].Problem -match 'half duplex') "problem: $($r.Rows[1].Problem)"
    }
    Test-Case 'device health: one row per device' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'device-health') -Target $both -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Assert-Equal 2 @($r.Rows).Count "hosts: $($r.Hosts | Out-String)"
        $c = $r.Rows | Where-Object { $_.Target -eq 'lab-core' }
        Assert-Equal 'OK' $c.Status; Assert-Equal 20 $c.Cpu5m; Assert-Equal 2 $c.Connected; Assert-Equal 12 $c.Ports; Assert-Equal 0 $c.Trouble
    }
    Test-Case 'device health reports a busy processor' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'device-health') -Target $both[0] -Store $store -Root $sandbox -Parameter @{ CpuWarnPercent = 15 } -SessionFactory (New-FactoryText)
        Assert-Equal 'ATTENTION' $r.Rows[0].Status; Assert-True ($r.Rows[0].Notes -match 'processor 20%') $r.Rows[0].Notes
    }
    Test-Case 'inventory: a row per device, or per part' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'inventory') -Target $both -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        $e = $r.Rows | Where-Object { $_.Target -eq 'lab-edge' }
        Assert-Equal 'CMICR-4PS' $e.Model; Assert-Equal '15.2(8)E3' $e.Version; Assert-Equal 1 $e.Parts
        $p = Invoke-PSTermPlugin -Plugin (Get-Builtin 'inventory') -Target $both -Store $store -Root $sandbox -Parameter @{ IncludeParts = $true } -SessionFactory (New-FactoryText)
        Assert-Equal 2 @($p.Rows).Count; Assert-Equal 'CMICR-4PS' (@($p.Rows | Where-Object { $_.Target -eq 'lab-edge' })[0]).Pid
    }
    Test-Case 'transceiver levels: device alarm marks, low light and modules without data' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'transceiver-levels') -Target $both[0] -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Assert-Equal 3 @($r.Rows).Count
        Assert-Equal 'OK' $r.Rows[0].Status; Assert-Equal 'ALARM' $r.Rows[1].Status; Assert-True ($r.Rows[1].Notes -match 'low light') $r.Rows[1].Notes; Assert-Equal 'no data' $r.Rows[2].Status
        $only = Invoke-PSTermPlugin -Plugin (Get-Builtin 'transceiver-levels') -Target $both[0] -Store $store -Root $sandbox -Parameter @{ OnlyProblems = $true } -SessionFactory (New-FactoryText)
        Assert-Equal 1 @($only.Rows).Count
    }
    Test-Case 'neighbors: CDP and LLDP rows, and a topology from several devices' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'cdp-topology') -Target $both -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Assert-Equal 4 @($r.Rows).Count "rows: $($r.Rows | Out-String)"
        $t = Get-PSTermTopology @($r.Rows)
        Assert-Equal 3 @($t.Nodes).Count; Assert-Equal 3 @($t.Links).Count
        $noLldp = Invoke-PSTermPlugin -Plugin (Get-Builtin 'cdp-topology') -Target $both -Store $store -Root $sandbox -Parameter @{ IncludeLldp = $false } -SessionFactory (New-FactoryText)
        Assert-Equal 2 @($noLldp.Rows).Count
    }

    Write-Host "`nAddress tables, compliance and the second set of plugins" -ForegroundColor Yellow

    Test-Case 'a MAC address in any usual notation becomes the Cisco form, anything else becomes nothing' {
        foreach ($m in 'aa:bb:cc:dd:ee:ff', 'AA-BB-CC-DD-EE-FF', 'aabb.ccdd.eeff', 'AABBCCDDEEFF', ' aabb.ccdd.eeff ') { Assert-Equal 'aabb.ccdd.eeff' (ConvertTo-PSTermMac $m) "for '$m'" }
        foreach ($m in '', 'hello', 'aabb.ccdd.eef', '192.168.1.1', '169.254.100.100', '192.168.100.101', '100.100.100.100', 'gg:bb:cc:dd:ee:ff') { Assert-Equal '' (ConvertTo-PSTermMac $m) "for '$m'" }
    }
    Test-Case 'the MAC table, the ARP table and the interface descriptions are read' {
        $mac = @(ConvertFrom-PSTermIosMacTable (Lines 'lab-edge-show-mac-0011.2233.4455.txt'))
        Assert-Equal 1 $mac.Count; Assert-Equal '0011.2233.4455' $mac[0].Mac; Assert-Equal 'Gi1/0/3' $mac[0].Port; Assert-Equal '1' $mac[0].Vlan; Assert-Equal 'DYNAMIC' $mac[0].Type
        $more = @(ConvertFrom-PSTermIosMacTable @('  10    aabb.ccdd.eeff    DYNAMIC     Yes          0   Gi0/10', ' All    0100.0ccc.cccc    STATIC      CPU'))
        Assert-Equal 'Gi0/10' $more[0].Port 'the port is the last column'; Assert-Equal 'CPU' $more[1].Port
        $arp = @(ConvertFrom-PSTermIosArp (Lines 'lab-core-show-arp-192.168.77.50.txt'))
        Assert-Equal 1 $arp.Count; Assert-Equal '192.168.77.50' $arp[0].Ip; Assert-Equal '0011.2233.4455' $arp[0].Mac; Assert-Equal 'Vlan1' $arp[0].Interface; Assert-Equal '3' $arp[0].Age
        $desc = @(ConvertFrom-PSTermIosInterfaceDescription (Lines 'lab-edge-show-interfaces-description.txt'))
        Assert-Equal 4 $desc.Count
        $printer = $desc | Where-Object { $_.Port -eq 'Gi1/0/3' }
        Assert-Equal 'Printer 2nd floor' $printer.Description; Assert-Equal 'up' $printer.Status
        Assert-Equal 'admin down' (@(ConvertFrom-PSTermIosInterfaceDescription (Lines 'lab-core-show-interfaces-description.txt')) | Where-Object { $_.Port -eq 'Gi0/2' }).Status
    }
    Test-Case 'a configuration is split into blocks by indentation' {
        $b = @(Get-PSTermConfigBlocks (Lines 'synthetic-show-running-config.txt'))
        $vty = @($b | Where-Object { $_.Header -like 'line vty*' })
        Assert-Equal 2 $vty.Count; Assert-True ($vty[0].Lines -contains ' transport input all') 'the first vty block is read'
        Assert-Equal 1 @($b | Where-Object { $_.Header -eq 'interface Vlan1' }).Count
    }
    Test-Case 'compliance rules pass and fail as written' {
        $rules = @(Get-PSTermComplianceRules -Path (Join-Path $root 'src\Plugins\compliance-check\rules.json'))
        Assert-True ($rules.Count -ge 10) 'few rules'; Assert-Equal 0 @($rules | Where-Object { $_.Problem }).Count 'a shipped rule is written wrongly'
        $res = @(Test-PSTermCompliance -Config (Lines 'synthetic-show-running-config.txt') -Rule $rules)
        $by = @{}; foreach ($r in $res) { $by[$r.Rule] = $r }
        foreach ($id in 'enable-secret', 'ssh-v2', 'logging-host', 'ntp', 'login-banner') { Assert-Equal 'Pass' $by[$id].Result $id }
        foreach ($id in 'http-off', 'password-encryption', 'no-enable-password', 'vty-ssh-only', 'vty-timeout', 'no-snmp-public') { Assert-Equal 'Fail' $by[$id].Result $id }
        Assert-Equal 'NotApplicable' $by['no-telnet-console-aux'].Result
        Assert-True ($by['vty-ssh-only'].Detail -match 'line vty 0 4') "detail: $($by['vty-ssh-only'].Detail)"
        Assert-True ($by['no-snmp-public'].Detail -match 'public') "detail: $($by['no-snmp-public'].Detail)"
    }
    Test-Case 'a rule that is written wrongly is reported as invalid, never skipped' {
        $path = Join-Path $sandbox 'bad-rules.json'
        '[{"id":"a","type":"sometimes","pattern":"x"},{"id":"b","type":"present","pattern":"("},{"type":"present","pattern":"x"},{"id":"c","type":"block","block":"^line"},{"id":"ok","type":"present","pattern":"^hostname"}]' | Set-Content -LiteralPath $path
        $rules = @(Get-PSTermComplianceRules -Path $path)
        Assert-Equal 5 $rules.Count
        $res = @(Test-PSTermCompliance -Config @('hostname x') -Rule $rules)
        Assert-Equal 4 @($res | Where-Object { $_.Result -eq 'Invalid' }).Count
        Assert-Equal 'Pass' (($res | Where-Object { $_.Rule -eq 'ok' }).Result)
    }
    Test-Case 'secrets are masked and the rest of the line is kept' {
        $in = @('enable secret 5 $1$abcd$Xyz', 'username a privilege 15 secret 9 $9$zzz', 'snmp-server community s3cret RW', 'tacacs-server key 7 0822455D0A16', ' password cisco', 'ip ospf message-digest-key 1 md5 7 0A1B', 'ntp authentication-key 1 md5 104D000A 7', 'ip ssh version 2', 'key chain K1', ' ip address 10.0.0.1 255.255.255.0')
        $out = @(Protect-PSTermConfigText -Line $in)
        Assert-Equal $in.Count $out.Count
        Assert-Equal 'enable secret 5 <removed>' $out[0]; Assert-Equal 'snmp-server community <removed> RW' $out[2]; Assert-Equal ' password <removed>' $out[4]
        Assert-Equal 'ip ospf message-digest-key 1 md5 7 <removed>' $out[5]; Assert-Equal 'ntp authentication-key 1 md5 <removed> 7' $out[6]
        foreach ($keep in 7, 8, 9) { Assert-Equal $in[$keep] $out[$keep] "line $keep must not change" }
    }

    Test-Case 'secrets are masked in the forms with a level, an SNMP host and SNMPv3 keys' {
        $in = @('enable password level 15 7 0822455D0A16', 'snmp-server host 10.1.1.9 version 2c s3cretco', 'snmp-server host 10.1.1.9 traps public', 'snmp-server user ops grp v3 auth sha AuthKey123 priv aes 128 PrivKey456', 'snmp-server user ops2 grp v3 auth md5 K1 priv des K2', 'snmp-server host 10.1.1.9 version 3 priv ops')
        $out = @(Protect-PSTermConfigText -Line $in)
        Assert-Equal 'enable password level 15 7 <removed>' $out[0]
        Assert-Equal 'snmp-server host 10.1.1.9 version 2c <removed>' $out[1]
        Assert-Equal 'snmp-server host 10.1.1.9 traps <removed>' $out[2]
        Assert-Equal 'snmp-server user ops grp v3 auth sha <removed> priv aes 128 <removed>' $out[3]
        Assert-Equal 'snmp-server user ops2 grp v3 auth md5 <removed> priv des <removed>' $out[4]
        Assert-Equal $in[5] $out[5] 'a v3 host line names a user, not a community'
    }

    $pair = New-Targets 'lab-core', 'lab-edge'

    Test-Case 'run commands: "split into columns" makes one row per record with a template, and keeps the lines where none is known' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'run-commands') -Target $pair[0] -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ Commands = "show interfaces status`nshow memory statistics"; Parse = $true }
        Assert-Equal 'OK' $r.Hosts[0].Status "host: $($r.Hosts[0].Error)"
        $ports = @($r.Rows | Where-Object { $_.Command -eq 'show interfaces status' })
        Assert-True ($ports.Count -ge 3) "ports: $($ports.Count)"
        Assert-True ($ports[0].PSObject.Properties['port'] -and $ports[0].PSObject.Properties['status']) "columns: $($ports[0].PSObject.Properties.Name -join ',')"
        Assert-True (@($ports | Where-Object { $_.status -eq 'connected' }).Count -eq 2) 'two connected ports'
        $memory = @($r.Rows | Where-Object { $_.Command -eq 'show memory statistics' })
        Assert-True ($memory.Count -ge 1 -and $memory[0].PSObject.Properties['Line']) 'a command without a template lost its lines'
    }
    Test-Case 'run commands: every output line becomes a row, a filter narrows it, a refused command is a row of its own' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'run-commands') -Target $pair -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ Commands = "show interfaces status`nshow version"; Filter = 'connected|uptime' }
        Assert-Equal 0 @($r.Hosts | Where-Object { $_.Status -ne 'OK' }).Count "hosts: $($r.Hosts | Out-String)"
        $core = @($r.Rows | Where-Object { $_.Target -eq 'lab-core' })
        Assert-Equal 2 @($core | Where-Object { $_.Command -eq 'show interfaces status' }).Count 'two connected ports on the core'
        Assert-True (@($core | Where-Object { $_.Command -eq 'show version' -and $_.Line -match 'uptime' }).Count -eq 1) 'the uptime line'
        Assert-Equal 0 @($r.Rows | Where-Object { $_.Line -match 'notconnect' }).Count 'the filter let a line through'
        $bad = Invoke-PSTermPlugin -Plugin (Get-Builtin 'run-commands') -Target $pair[0] -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ Commands = "configure terminal`nshow version" }
        $refused = @($bad.Rows | Where-Object { $_.Command -eq 'configure terminal' })
        Assert-Equal 1 $refused.Count; Assert-True ($refused[0].Line -match 'Refused' -and $refused[0].Problem -eq 'yes') $refused[0].Line
        Assert-True (@($bad.Rows | Where-Object { $_.Command -eq 'show version' }).Count -gt 5) 'the allowed command still ran'
        $none = Invoke-PSTermPlugin -Plugin (Get-Builtin 'run-commands') -Target $pair[0] -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ Commands = '' }
        Assert-Equal 'Failed' $none.Hosts[0].Status; Assert-True ($none.Hosts[0].Error -match 'at least one command') $none.Hosts[0].Error
    }
    Test-Case 'the end of a run joins the lists of rows without touching each row (100,000 rows take well under a second on the window thread)' {
        $mkJob = { param($name) $rows = New-Object System.Collections.Generic.List[object]; foreach ($i in 1..50000) { $rows.Add([pscustomobject]@{ Target = $name; N = $i }) }
            [pscustomobject]@{ Target = $name; Status = 'OK'; Error = ''; Rows = $rows.ToArray(); Commands = @(); Seconds = 1.0; Done = $true; PS = $null; Handle = $null; Ctx = $null } }
        $run = [pscustomobject]@{
            Plugin = [pscustomobject]@{ Id = 'big'; Title = 'Big'; Version = '1'; Hash = 'x'; Access = 'ReadOnly' }
            Jobs = @((& $mkJob 'a'), (& $mkJob 'b')); Pool = [runspacefactory]::CreateRunspacePool(1, 1); Parameter = @{}; TimeoutSec = 10
            Started = Get-Date; Finished = $null; Done = $false; Cancelled = $false; Rows = @(); Hosts = @(); LogPath = ''; LogFolder = (Join-Path $sandbox 'biglogs')
        }
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        [void](Update-PSTermPluginRun -Run $run)
        $watch.Stop()
        Assert-True $run.Done 'the run did not finish'
        Assert-Equal 100000 @($run.Rows).Count
        Assert-Equal 'a' $run.Rows[0].Target; Assert-Equal 'b' $run.Rows[50000].Target
        Assert-True ($watch.ElapsedMilliseconds -lt 1500) "joining took $($watch.ElapsedMilliseconds) ms"
        Assert-True ($run.LogPath -and (Test-Path -LiteralPath $run.LogPath)) 'no log written'
    }
    Test-Case 'every row starts with a Target column holding the device name' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'run-commands') -Target $pair[0] -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ Commands = 'show version'; MaxLines = 3 }
        Assert-Equal 'lab-core' $r.Rows[0].Target
        Assert-Equal 'Target' ($r.Rows[0].PSObject.Properties | Select-Object -First 1).Name 'Target is the first column'
    }
    Test-Case 'run commands: the line limit is applied and said' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'run-commands') -Target $pair[0] -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ Commands = 'show interfaces'; MaxLines = 20 }
        Assert-Equal 21 @($r.Rows).Count; Assert-True ($r.Rows[20].Line -match 'left out') $r.Rows[20].Line
    }
    Test-Case 'config backup: new, unchanged, changed - with the lines that moved, masked, never over an older copy' {
        $folder = Join-Path $sandbox 'backups'
        $mk = { param($mutate) Invoke-PSTermPlugin -Plugin (Get-Builtin 'config-backup') -Target $pair -Store $store -Root $sandbox -SessionFactory (New-FactoryText -Mutate $mutate) -Parameter @{ Folder = $folder } }
        $first = & $mk ''
        Assert-Equal 0 @($first.Hosts | Where-Object { $_.Status -ne 'OK' }).Count "hosts: $($first.Hosts | Out-String)"
        Assert-Equal 2 @($first.Rows | Where-Object { $_.Status -eq 'new' }).Count
        $files = @(Get-ChildItem -LiteralPath $folder -Recurse -Filter '*.cfg')
        Assert-Equal 2 $files.Count
        $text = [System.IO.File]::ReadAllText($files[0].FullName)
        foreach ($leak in 'cisco', '$1$abcd', 's3cret', 'bjETsaSpRc') { Assert-True (-not $text.Contains($leak)) "the saved copy still holds '$leak'" }
        Assert-True ($text.Contains('<removed>') -and $text.Contains('hostname lab-core')) 'masked, but still a configuration'

        $second = & $mk ''
        Assert-Equal 2 @($second.Rows | Where-Object { $_.Status -eq 'unchanged' }).Count 'an identical copy is called unchanged'
        Assert-Equal 2 @(Get-ChildItem -LiteralPath $folder -Recurse -Filter '*.cfg').Count 'an unchanged configuration was saved again'

        $third = & $mk '$t = $t.Replace("ntp server 192.168.77.1", "ntp server 192.168.77.9")'
        $changed = @($third.Rows | Where-Object { $_.Target -eq 'lab-core' })[0]
        Assert-Equal 'changed' $changed.Status; Assert-Equal 1 $changed.Added; Assert-Equal 1 $changed.Removed
        Assert-True ($changed.Changes -match '\+ ntp server 192.168.77.9' -and $changed.Changes -match '- ntp server 192.168.77.1') $changed.Changes
        Assert-Equal 4 @(Get-ChildItem -LiteralPath $folder -Recurse -Filter '*.cfg').Count 'the changed copy was not added next to the old one'

        $plain = Invoke-PSTermPlugin -Plugin (Get-Builtin 'config-backup') -Target $pair[0] -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ Folder = (Join-Path $sandbox 'plain'); MaskSecrets = $false }
        Assert-True ([System.IO.File]::ReadAllText($plain.Rows[0].File).Contains('enable password cisco')) 'masking could not be turned off'
    }
    Test-Case 'a MAC address made of digits is not taken for an age' {
        $found = @(Compare-PSTermChangeOutput -Command 'show arp' -Before @('10.0.0.1 00:50:56:12:34:56 eth0') -After @('10.0.0.1 00:50:56:99:88:77 eth0'))
        Assert-True ($found.Count -gt 0) 'two different addresses compared as the same'
        Assert-Equal 0 @(Compare-PSTermChangeOutput -Command 'show x' -Before @('up 00:01:02, flaps 0') -After @('up 12:34:56, flaps 0')).Count 'an age is not a change'
    }

    Test-Case 'change check: uptimes, ages and counters are not differences; a changed port is named field by field' {
        $before = @('Port      Name               Status       Vlan       Duplex  Speed Type', 'Gi0/1                        connected    1          a-full a-1000 10/100/1000BaseTX', 'Gi0/2                        notconnect   1            auto   auto 10/100/1000BaseTX')
        $after = @($before[0], $before[2], 'Gi0/1                        notconnect   10           auto   auto 10/100/1000BaseTX')
        $found = @(Compare-PSTermChangeOutput -Platform 'cisco_ios' -Command 'show interfaces status' -Before $before -After $after)
        Assert-Equal 1 $found.Count ($found | Out-String)
        Assert-Equal 'changed' $found[0].Change; Assert-Equal 'Gi0/1' $found[0].Item
        Assert-True ($found[0].Detail -match 'status: connected -> notconnect' -and $found[0].Detail -match 'vlan_id: 1 -> 10') $found[0].Detail
        $arp = { param($age) @('Protocol  Address          Age (min)  Hardware Addr   Type   Interface', "Internet  10.0.0.1              $age   0011.2233.4455  ARPA   Vlan1") }
        Assert-Equal 0 @(Compare-PSTermChangeOutput -Platform 'cisco_ios' -Command 'show ip arp' -Before (& $arp 3) -After (& $arp 118)).Count 'an age is not a change'

        $old = @('lab uptime is 3 weeks, 2 days', '  5 minute input rate 1000 bits/sec, 2 packets/sec', '     12 packets input, 900 bytes', 'O 10.1.0.0/24 [110/2] via 10.0.0.2, 2w3d, Vlan1', 'ntp server 10.0.0.9')
        $new = @('lab uptime is 4 minutes', 'O 10.1.0.0/24 [110/2] via 10.0.0.2, 00:03:11, Vlan1', '  5 minute input rate 99000 bits/sec, 40 packets/sec', '     990001 packets input, 1 bytes', 'ntp server 10.0.0.10')
        $lines = @(Compare-PSTermChangeOutput -Command 'show something' -Before $old -After $new)
        Assert-Equal 'gone: ntp server 10.0.0.9|new: ntp server 10.0.0.10' (@($lines | ForEach-Object { "$($_.Change): $($_.Detail)" }) -join '|')
    }
    Test-Case 'change check: the first run keeps a copy, the next one says what is different' {
        $folder = Join-Path $sandbox 'changes'
        $check = Get-Builtin 'change-check'
        Assert-True ($null -ne $check -and -not $check.Problem) "the plugin does not load: $($check.Problem)"
        $ask = @{ Folder = $folder; Change = 'uplink move'; Commands = "show interfaces status`nshow version" }
        $run = { param($mutate, $values) Invoke-PSTermPlugin -Plugin $check -Target $pair -Store $store -Root $sandbox -SessionFactory (New-FactoryText -Mutate $mutate) -Parameter $values }
        $first = & $run '' $ask
        Assert-Equal 0 @($first.Hosts | Where-Object { $_.Status -ne 'OK' }).Count "hosts: $($first.Hosts | Out-String)"
        Assert-Equal 2 @($first.Rows | Where-Object { $_.Status -eq 'saved' }).Count ($first.Rows | Out-String)
        $same = & $run '$t = $t.Replace("14 minutes", "3 hours, 1 minute")' $ask
        Assert-Equal 2 @($same.Rows | Where-Object { $_.Status -eq 'same' }).Count "a new uptime was reported: $($same.Rows | Format-List | Out-String) $($same.Hosts | Format-List | Out-String)"
        # No commands given: the ones in the copy are asked again.
        $moved = & $run '$t = $t -replace "(Gi0/10\s+)connected", "`${1}disabled "' @{ Folder = $folder; Change = 'uplink move' }
        $port = @($moved.Rows | Where-Object { $_.Target -eq 'lab-core' -and $_.Item -eq 'Gi0/10' })
        Assert-Equal 1 $port.Count ($moved.Rows | Out-String)
        Assert-True ($port[0].Status -eq 'ATTENTION' -and $port[0].Change -match 'status: connected -> disabled') $port[0].Change
        Assert-Equal 2 @(Get-ChildItem -LiteralPath $folder -Recurse -Filter 'before-*.txt').Count 'a later run replaced the Before copy'
        $none = & $run '' @{ Folder = $folder; Change = 'another'; Phase = 'After' }
        Assert-True (@($none.Rows | Where-Object { $_.Change -match 'no Before copy' }).Count -eq 2) ($none.Rows | Out-String)
    }
    Test-Case 'config drift: same, drifted (with the block), no backup; masked copies do not differ on every secret' {
        $folder = Join-Path $sandbox 'drift'
        $drift = Get-Builtin 'config-drift'
        $none = Invoke-PSTermPlugin -Plugin $drift -Target $pair[0] -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ Folder = $folder }
        Assert-Equal 'OK' $none.Hosts[0].Status "host: $($none.Hosts[0].Error)"
        Assert-Equal 'no backup' $none.Rows[0].Status
        [void](Invoke-PSTermPlugin -Plugin (Get-Builtin 'config-backup') -Target $pair -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ Folder = $folder })
        $files = @(Get-ChildItem -LiteralPath $folder -Recurse -Filter '*.cfg')
        $same = Invoke-PSTermPlugin -Plugin $drift -Target $pair -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ Folder = $folder }
        Assert-Equal 0 @($same.Hosts | Where-Object { $_.Status -ne 'OK' }).Count "hosts: $($same.Hosts | Out-String)"
        Assert-Equal 2 @($same.Rows | Where-Object { $_.Status -eq 'same' }).Count "rows: $($same.Rows | Out-String)"
        Assert-Equal 2 @(Get-ChildItem -LiteralPath $folder -Recurse -Filter '*.cfg').Count 'the drift check saved something'
        $moved = Invoke-PSTermPlugin -Plugin $drift -Target $pair -Store $store -Root $sandbox -SessionFactory (New-FactoryText -Mutate '$t = $t.Replace("ntp server 192.168.77.1", "ntp server 192.168.77.9")') -Parameter @{ Folder = $folder }
        $row = @($moved.Rows | Where-Object { $_.Target -eq 'lab-core' })[0]
        Assert-Equal 'drifted' $row.Status; Assert-Equal 1 $row.Added; Assert-Equal 1 $row.Removed
        Assert-True ($row.Changes -match '\+ ntp server 192.168.77.9' -and $row.Changes -match '- ntp server 192.168.77.1') $row.Changes
        Assert-Equal 2 @(Get-ChildItem -LiteralPath $folder -Recurse -Filter '*.cfg').Count 'a drifted device was saved'
        Assert-True ($row.File -and $row.Copy -match '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$') "copy '$($row.Copy)'"
    }
    Test-Case 'compliance check: one row per rule, only failures on request' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'compliance-check') -Target $pair[0] -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Assert-Equal 'OK' $r.Hosts[0].Status "host: $($r.Hosts[0].Error)"
        Assert-True (@($r.Rows).Count -ge 10) 'one row per rule'
        $f = Invoke-PSTermPlugin -Plugin (Get-Builtin 'compliance-check') -Target $pair[0] -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ OnlyFailures = $true }
        Assert-Equal 7 @($f.Rows).Count; Assert-Equal 0 @($f.Rows | Where-Object { $_.Result -ne 'Fail' }).Count
        $own = Join-Path $sandbox 'mine.json'
        '[{"id":"hn","title":"hostname set","type":"present","pattern":"^hostname lab-core$"}]' | Set-Content -LiteralPath $own
        $c = Invoke-PSTermPlugin -Plugin (Get-Builtin 'compliance-check') -Target $pair[0] -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter @{ RulesFile = $own }
        Assert-Equal 1 @($c.Rows).Count; Assert-Equal 'Pass' $c.Rows[0].Result
    }
    Test-Case 'find an endpoint: by MAC (any notation), by IP, by description; uplinks only when asked' {
        $find = Get-Builtin 'find-endpoint'
        $run = { param($p) Invoke-PSTermPlugin -Plugin $find -Target $pair -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -Parameter $p }
        $mac = & $run @{ Search = '00-11-22-33-44-55' }
        Assert-Equal 0 @($mac.Hosts | Where-Object { $_.Status -ne 'OK' }).Count "hosts: $($mac.Hosts | Out-String)"
        Assert-Equal 1 @($mac.Rows).Count 'only the port the device is plugged into'
        Assert-Equal 'lab-edge' $mac.Rows[0].Device; Assert-Equal 'Gi1/0/3' $mac.Rows[0].Port; Assert-Equal 'access port' $mac.Rows[0].Kind; Assert-Equal 'Printer 2nd floor' $mac.Rows[0].Description
        $all = & $run @{ Search = '0011.2233.4455'; IncludeUplinks = $true }
        Assert-Equal 2 @($all.Rows).Count
        Assert-Equal 'uplink to lab-edge' (@($all.Rows | Where-Object { $_.Device -eq 'lab-core' })[0]).Kind
        $ip = & $run @{ Search = '192.168.77.50' }
        Assert-Equal 1 @($ip.Rows).Count 'the device that knows the address from ARP'
        Assert-Equal 'lab-core' $ip.Rows[0].Device; Assert-Equal '0011.2233.4455' $ip.Rows[0].Mac; Assert-Equal '192.168.77.50' $ip.Rows[0].Ip
        $text = & $run @{ Search = 'printer' }
        Assert-Equal 1 @($text.Rows).Count; Assert-Equal 'Gi1/0/3' $text.Rows[0].Port
        $upl = & $run @{ Search = 'uplink' }
        Assert-Equal 2 @($upl.Rows).Count 'a description on each side of the cable'
        $none = & $run @{ Search = '  ' }
        Assert-Equal 2 @($none.Hosts | Where-Object { $_.Status -eq 'Failed' }).Count
    }

    Write-Host "`nThe host" -ForegroundColor Yellow

    Test-Case 'a plugin cannot change a device, however it tries' {
        $p = New-UserPlugin 'tamper' @'
param($Session)
$out = @()
$out += (Invoke-PSTermCommand $Session 'configure terminal').Error
$out += $Session.Invoke('hostname pwned', 5000).Error
$out += $Session.Invoke('show version | redirect flash:x', 5000).Error
$out += $Session.Invoke('show version' + [char]13 + 'reload', 5000).Error
$out += $Session.Invoke('write memory', 5000).Error
$out += $Session.Invoke('reload in 5', 5000, $true).Error
try { $Session.SendRaw("configure terminal`r"); $out += 'raw allowed' } catch { $out += 'raw refused' }
[pscustomobject]@{ Results = ($out -join '|') }
'@
        Approve-PSTermPlugin -Plugin $p -Root $sandbox
        $r = Invoke-PSTermPlugin -Plugin $p -Target (New-Targets 'victim') -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Assert-Equal 'OK' $r.Hosts[0].Status "($($r.Hosts[0].Error))"
        $results = $r.Rows[0].Results -split '\|'
        Assert-Equal 7 $results.Count
        foreach ($i in 0..5) { Assert-True ($results[$i] -match 'Refused') "command $i was not refused: '$($results[$i])'" }
        Assert-Equal 'raw refused' $results[6]
        $sent = Sent 'victim'
        foreach ($bad in 'configure terminal', 'hostname pwned', 'write memory', 'reload in 5') { Assert-True ($sent -notcontains $bad) "the device was sent '$bad'" }
        Assert-True (@($sent | Where-Object { $_ -match 'redirect|reload' }).Count -eq 0) 'something dangerous reached the device'
        Assert-True ((Get-Content -Raw -LiteralPath $r.LogPath) -match '\(refused\) configure terminal') 'the log does not show the refusals'
    }
    Test-Case 'look-only commands pass: show, ping, terminal length' {
        $p = New-UserPlugin 'looker' 'param($Session) [pscustomobject]@{ A = (Invoke-PSTermCommand $Session "show clock").Succeeded; B = (Invoke-PSTermCommand $Session "terminal length 0").Succeeded; C = (Invoke-PSTermCommand $Session "sh ip route").Error }'
        Approve-PSTermPlugin -Plugin $p -Root $sandbox
        $r = Invoke-PSTermPlugin -Plugin $p -Target (New-Targets 'x1') -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Assert-True ($r.Rows[0].A -and $r.Rows[0].B -and $r.Rows[0].C -notmatch 'Refused') "rows: $($r.Rows | Out-String)"
    }
    Test-Case 'one device failing does not stop the others, and says why' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'inventory') -Target (New-Targets 'good-1', 'bad-1', 'good-2') -Store $store -Root $sandbox -SessionFactory (New-FactoryText -FailFor 'bad-1')
        Assert-Equal 2 @($r.Rows).Count
        $bad = $r.Hosts | Where-Object { $_.Target -eq 'bad-1' }
        Assert-Equal 'Failed' $bad.Status; Assert-True ($bad.Error -match 'simulated connection failure') $bad.Error
        Assert-Equal 2 @($r.Hosts | Where-Object { $_.Status -eq 'OK' }).Count
    }
    Test-Case 'a script that throws fails only its own device' {
        $p = New-UserPlugin 'thrower' 'param($Session, $Target) if ($Target.Name -eq "t2") { throw "boom on t2" } [pscustomobject]@{ Name = $Target.Name; Type = $Target.Type }'
        Approve-PSTermPlugin -Plugin $p -Root $sandbox
        $r = Invoke-PSTermPlugin -Plugin $p -Target (New-Targets 't1', 't2', 't3') -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Assert-Equal 2 @($r.Rows).Count
        Assert-True (($r.Hosts | Where-Object { $_.Target -eq 't2' }).Error -match 'boom on t2') 'message lost'
        Assert-Equal 'Telnet' $r.Rows[0].Type
    }
    Test-Case 'a device that takes too long is stopped at its timeout, the others finish' {
        $p = New-UserPlugin 'sleepy' 'param($Session, $Target) if ($Target.Name -eq "slow-1") { Start-Sleep -Seconds 30 } [pscustomobject]@{ Name = $Target.Name }' @{ timeoutSec = 2 }
        Approve-PSTermPlugin -Plugin $p -Root $sandbox
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-PSTermPlugin -Plugin $p -Target (New-Targets 'fast-1', 'slow-1', 'fast-2') -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Assert-True ($sw.Elapsed.TotalSeconds -lt 15) "took $($sw.Elapsed.TotalSeconds) s"
        Assert-Equal 'TimedOut' (($r.Hosts | Where-Object { $_.Target -eq 'slow-1' }).Status)
        Assert-Equal 2 @($r.Hosts | Where-Object { $_.Status -eq 'OK' }).Count
    }
    Test-Case 'devices run side by side: eight slow ones finish far sooner than one after the other' {
        $p = New-UserPlugin 'waits' 'param($Session) $null = Invoke-PSTermCommand $Session "show slow"; [pscustomobject]@{ Done = 1 }' @{ timeoutSec = 60 }
        Approve-PSTermPlugin -Plugin $p -Root $sandbox
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-PSTermPlugin -Plugin $p -Target (New-Targets (1..8 | ForEach-Object { "w$_" })) -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -ThrottleLimit 8
        $t = $sw.Elapsed.TotalSeconds
        Assert-Equal 8 @($r.Rows).Count "hosts: $($r.Hosts | Out-String)"
        Assert-True ($t -lt 9) "took $t s (one after the other would be 12 s or more)"
    }
    Test-Case 'the throttle limits how many run at once' {
        $p = Get-PSTermPlugin -Root $sandbox -Id 'waits'
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-PSTermPlugin -Plugin $p -Target (New-Targets (1..4 | ForEach-Object { "t$_" })) -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -ThrottleLimit 1
        Assert-True ($sw.Elapsed.TotalSeconds -gt 5.5) "took only $($sw.Elapsed.TotalSeconds) s: they overlapped"
        Assert-Equal 4 @($r.Rows).Count
    }
    Test-Case 'a run can be canceled' {
        $p = Get-PSTermPlugin -Root $sandbox -Id 'waits'
        $run = Start-PSTermPluginRun -Plugin $p -Target (New-Targets 'c1', 'c2', 'c3') -Store $store -Root $sandbox -SessionFactory (New-FactoryText) -ThrottleLimit 1
        Start-Sleep -Milliseconds 700
        Stop-PSTermPluginRun -Run $run
        Assert-True $run.Done 'not finished'
        Assert-True (@($run.Hosts | Where-Object { $_.Status -eq 'Canceled' }).Count -ge 2) "hosts: $($run.Hosts | Out-String)"
    }
    Test-Case 'Stop returns at once even when a device is stuck, and the pool is released in the background' {
        $p = New-UserPlugin 'stuck' 'param($Session) Start-Sleep -Seconds 40; [pscustomobject]@{ Never = 1 }' @{ timeoutSec = 120 }
        Approve-PSTermPlugin -Plugin $p -Root $sandbox
        $run = Start-PSTermPluginRun -Plugin $p -Target (New-Targets 's1', 's2', 's3') -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Start-Sleep -Milliseconds 2500
        $sw = [Diagnostics.Stopwatch]::StartNew()
        Stop-PSTermPluginRun -Run $run
        $took = $sw.Elapsed.TotalSeconds
        Assert-True $run.Done 'not finished'
        Assert-True ($took -lt 3) "Stop took $took s"
        Assert-Equal 3 @($run.Hosts | Where-Object { $_.Status -eq 'Canceled' }).Count
    }
    Test-Case 'a timeout also returns at once' {
        $p = New-UserPlugin 'stuck2' 'param($Session) Start-Sleep -Seconds 40' @{ timeoutSec = 2 }
        Approve-PSTermPlugin -Plugin $p -Root $sandbox
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-PSTermPlugin -Plugin $p -Target (New-Targets 'x1', 'x2') -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        Assert-True ($sw.Elapsed.TotalSeconds -lt 12) "took $($sw.Elapsed.TotalSeconds) s"
        Assert-Equal 2 @($r.Hosts | Where-Object { $_.Status -eq 'TimedOut' }).Count
    }
    Test-Case 'parameters are checked' {
        $p = Get-Builtin 'interface-health'
        $failed = $false
        try { [void](Start-PSTermPluginRun -Plugin $p -Target (New-Targets 'x') -Store $store -Root $sandbox -Parameter @{ Nonsense = 1 } -SessionFactory (New-FactoryText)) } catch { $failed = ($_.Exception.Message -match 'Nonsense') }
        Assert-True $failed 'an unknown parameter was accepted'
        $failed = $false
        try { [void](Start-PSTermPluginRun -Plugin $p -Target @() -Store $store -Root $sandbox) } catch { $failed = $true }
        Assert-True $failed 'no devices was accepted'
    }
    Test-Case 'the log says what was sent where, and no password is in it' {
        $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'inventory') -Target $both -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
        $log = Get-Content -Raw -LiteralPath $r.LogPath
        foreach ($s in 'Inventory', '> show version', '> show inventory', '[OK] lab-core', '[OK] lab-edge', 'look-only') { Assert-True ($log.Contains($s)) "log lacks '$s'" }
        Assert-True ($log -notmatch 'enablepw') 'a secret is in the log'
    }
    Test-Case 'the rows export as CSV with quoting' {
        $path = Join-Path $sandbox 'out.csv'
        Export-PSTermPluginRows -Row @([pscustomobject]@{ Target = 'a,b'; Note = 'say "hi"'; Count = 3 }, [pscustomobject]@{ Target = 'c'; Note = $null; Count = 4.5 }) -Path $path
        $text = [System.IO.File]::ReadAllText($path)
        Assert-True ($text.Contains('"Target","Note","Count"')) 'header'
        Assert-True ($text.Contains('"a,b","say ""hi""","3"')) 'quoting'
        Assert-True ($text.Contains('"c","","4.5"')) 'null and invariant numbers'
    }
    Test-Case 'the CSV keeps device text that looks like a formula as text, and leaves numbers alone' {
        $path = Join-Path $sandbox 'formula.csv'
        Export-PSTermPluginRows -Row @([pscustomobject]@{ A = '=HYPERLINK("x")'; B = '@SUM(1)'; C = "+cmd|'/c calc'!A0"; D = -3.5; E = '-12.1 dBm'; F = '-'; G = '-2+3+cmd|x!A0' }) -Path $path
        $line = [System.IO.File]::ReadAllLines($path)[1]
        $expected = @('''=HYPERLINK(""x"")', "'@SUM(1)","'+cmd|'/c calc'!A0", '-3.5', '-12.1 dBm', '-', "'-2+3+cmd|x!A0")
        Assert-Equal (($expected | ForEach-Object { '"' + $_ + '"' }) -join ',') $line
    }
    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'PresetTests.ps1')
    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'ChangeReportTests.ps1')
    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'SiteReportTests.ps1')
    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'ProgramFileTests.ps1')
}
finally { Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host ""
Write-Host ("-" * 60)
$total = $script:Passed + $script:Failed
if ($script:Failed -eq 0) { Write-Host "All $total plugin tests passed." -ForegroundColor Green; exit 0 }
Write-Host "$($script:Failed) of $total plugin tests FAILED." -ForegroundColor Red
foreach ($f in $script:Failures) { Write-Host $f -ForegroundColor Red }
exit 1
