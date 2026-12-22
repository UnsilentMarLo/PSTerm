<#
.SYNOPSIS
    Parsers for the tables that tell where an address is: the MAC address table, the ARP table
    and the interface descriptions, plus a normaliser for MAC addresses.

.DESCRIPTION
    Same rules as DeviceParsers.ps1: text in, objects out, a line that cannot be read is skipped.
#>

Set-StrictMode -Version Latest

function ConvertTo-PSTermMac {
    <#
    .SYNOPSIS
        Any usual way of writing a MAC address -> the Cisco form aabb.ccdd.eeff (lower case), or
        an empty string when the text is not a MAC address.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)

    # An IPv4 address is not a MAC: four three-digit octets (169.254.100.100) are twelve digits once the dots are gone.
    if ($Text.Trim() -match '^\d{1,3}(\.\d{1,3}){3}$') { return '' }
    $hex = ($Text.Trim() -replace '[:\-.\s]', '').ToLowerInvariant()
    if ($hex -notmatch '^[0-9a-f]{12}$') { return '' }
    '{0}.{1}.{2}' -f $hex.Substring(0, 4), $hex.Substring(4, 4), $hex.Substring(8, 4)
}

function ConvertFrom-PSTermIosMacTable {
    <#
    .SYNOPSIS
        "show mac address-table" -> Vlan, Mac, Type, Port. The port is the last column; the learn
        and age columns some platforms add are ignored.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Line)

    foreach ($l in $Line) {
        if ($l -match '^\s*(?<vlan>\d+|All)\s+(?<mac>[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+(?<type>\S+)\s+(?<rest>.+?)\s*$') {
            $ports = @($Matches['rest'] -split '\s+')
            [pscustomobject][ordered]@{ Vlan = $Matches['vlan']; Mac = $Matches['mac'].ToLowerInvariant(); Type = $Matches['type']; Port = $ports[$ports.Count - 1] }
        }
    }
}

function ConvertFrom-PSTermIosArp {
    <#
    .SYNOPSIS
        "show ip arp" -> Ip, Age (minutes, or - for the device's own address), Mac, Interface.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Line)

    foreach ($l in $Line) {
        if ($l -match '^Internet\s+(?<ip>\d+\.\d+\.\d+\.\d+)\s+(?<age>\d+|-)\s+(?<mac>[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+\S+\s*(?<if>\S*)') {
            [pscustomobject][ordered]@{ Ip = $Matches['ip']; Age = $Matches['age']; Mac = $Matches['mac'].ToLowerInvariant(); Interface = $Matches['if'] }
        }
    }
}

function ConvertFrom-PSTermIosInterfaceDescription {
    <#
    .SYNOPSIS
        "show interfaces description" -> Port, Status, Protocol, Description. The columns are cut
        where the header puts them, because a description can hold spaces.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Line)

    $lines = @($Line)
    $h = $lines | Where-Object { $_ -match '^Interface\s+Status\s+Protocol\s+Description' } | Select-Object -First 1
    if (-not $h) { return }
    $cStatus = $h.IndexOf('Status'); $cProto = $h.IndexOf('Protocol'); $cDesc = $h.IndexOf('Description')
    $started = $false
    foreach ($l in $lines) {
        if (-not $started) { if ($l -eq $h) { $started = $true }; continue }
        if ($l.Length -le $cStatus) { continue }
        [pscustomobject][ordered]@{
            Port        = $l.Substring(0, $cStatus).Trim()
            Status      = $l.Substring($cStatus, $cProto - $cStatus).Trim()
            Protocol    = $(if ($l.Length -gt $cDesc) { $l.Substring($cProto, $cDesc - $cProto).Trim() } else { $l.Substring($cProto).Trim() })
            Description = $(if ($l.Length -gt $cDesc) { $l.Substring($cDesc).Trim() } else { '' })
        }
    }
}
