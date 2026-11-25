<#
.PARAMETER Search
    A MAC address (any notation), an IPv4 address, or part of an interface description.
.PARAMETER IncludeUplinks
    Also list the ports that lead to another switch. Without it only the port a device is plugged into is shown.
#>
param(
    [Parameter(Mandatory)]$Session,
    [string]$Search = '',
    [switch]$IncludeUplinks
)

$device = Get-PSTermSessionHostname -Session $Session
$Search = $Search.Trim()
if (-not $Search) { throw 'Enter a MAC address, an IP address or part of a description.' }

# What we know about the ports: descriptions, and which ones lead to another device.
$descriptions = @{}
foreach ($d in ConvertFrom-PSTermIosInterfaceDescription (Invoke-PSTermCommand $Session 'show interfaces description' -TimeoutSec 45).Lines) {
    $descriptions[(Get-PSTermShortPort $d.Port)] = $d
}
$uplinks = @{}
$cdp = Invoke-PSTermCommand $Session 'show cdp neighbors detail' -TimeoutSec 45
if ($cdp.Succeeded) { foreach ($n in ConvertFrom-PSTermIosCdp $cdp.Lines) { $uplinks[(Get-PSTermShortPort $n.LocalPort)] = (Get-PSTermShortName $n.RemoteDevice) } }
$lldp = Invoke-PSTermCommand $Session 'show lldp neighbors detail' -TimeoutSec 45
if ($lldp.Succeeded) { foreach ($n in ConvertFrom-PSTermIosLldp $lldp.Lines) { $short = Get-PSTermShortPort $n.LocalPort; if (-not $uplinks.ContainsKey($short)) { $uplinks[$short] = (Get-PSTermShortName $n.RemoteDevice) } } }

function Get-WhereRow($port, $vlan, $mac, $ip, $how, $always) {
    $short = Get-PSTermShortPort $port
    $isUplink = $uplinks.ContainsKey($short) -or $short -like 'Po*'
    if ($isUplink -and -not $IncludeUplinks -and -not $always) { return }
    $desc = $(if ($descriptions.ContainsKey($short)) { $descriptions[$short].Description } else { '' })
    [pscustomobject][ordered]@{
        Device = $device; Port = $port; Vlan = $vlan; Mac = $mac; Ip = $ip
        Kind = $(if ($uplinks.ContainsKey($short)) { "uplink to $($uplinks[$short])" } elseif ($short -like 'Po*') { 'uplink (port-channel)' } else { 'access port' })
        Description = $desc; FoundBy = $how
    }
}

function Find-ByMac($mac, $ip, $how, $always) {
    $r = Invoke-PSTermCommand $Session "show mac address-table address $mac" -TimeoutSec 45
    if (-not $r.Succeeded) { $r = Invoke-PSTermCommand $Session "show mac-address-table address $mac" -TimeoutSec 45 }
    if (-not $r.Succeeded) { return }
    foreach ($row in ConvertFrom-PSTermIosMacTable $r.Lines) { Get-WhereRow $row.Port $row.Vlan $row.Mac $ip $how $always }
}

$mac = ConvertTo-PSTermMac $Search
if ($mac) { Find-ByMac $mac '' 'MAC address'; return }

if ($Search -match '^\d{1,3}(\.\d{1,3}){3}$') {
    $arp = Invoke-PSTermCommand $Session "show ip arp $Search" -TimeoutSec 45
    if (-not $arp.Succeeded) { return }
    foreach ($entry in ConvertFrom-PSTermIosArp $arp.Lines) {
        if ($entry.Ip -ne $Search -or $entry.Age -eq '-') { continue }
        # The device that knows the address from ARP is shown even when the MAC is on an uplink: it is how
        # the MAC address is learnt, and a search for that MAC then finds the switch it is plugged into.
        Find-ByMac $entry.Mac $entry.Ip 'IP address (ARP)' $true
    }
    return
}

# Anything else is part of a description.
$needle = $Search.ToLowerInvariant()
foreach ($port in $descriptions.Keys) {
    $d = $descriptions[$port]
    if (-not $d.Description.ToLowerInvariant().Contains($needle)) { continue }
    [pscustomobject][ordered]@{
        Device = $device; Port = $d.Port; Vlan = ''; Mac = ''; Ip = ''
        Kind = $(if ($uplinks.ContainsKey($port)) { "uplink to $($uplinks[$port])" } else { 'port' })
        Description = $d.Description; FoundBy = "description (status $($d.Status)/$($d.Protocol))"
    }
}
