<#
.PARAMETER Site
    The name of the site: the title of the report and the folder it is kept in.
.PARAMETER Folder
    Where to keep reports. Empty means "PSTerm Site Reports" in Documents.
.PARAMETER IncludeConfig
    Add a copy of each device's configuration, with passwords and keys masked.
#>
param(
    [Parameter(Mandatory)]$Session,
    $Target,
    [string]$Site = 'site',
    [string]$Folder = '',
    [bool]$IncludeConfig = $true
)

$driver = [string]$Session.Driver.Name
$device = Get-PSTermSessionHostname -Session $Session
$name = $(if ($Target) { [string]$Target.Name } else { $device })
if (-not $Folder) { $Folder = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PSTerm Site Reports' }
if (-not $Site.Trim()) { $Site = 'site' }

# What to ask each kind of device. Version also feeds model, version and serial number; a command
# the device refuses (a feature that is off) is noted in the report.
$sets = @{
    'cisco-ios'         = @{ Version = 'show version'; Interfaces = 'show ip interface brief', 'show interfaces status'; Neighbors = 'show cdp neighbors', 'show lldp neighbors' }
    'cisco-nxos'        = @{ Version = 'show version'; Interfaces = 'show interface brief'; Neighbors = 'show cdp neighbors', 'show lldp neighbors' }
    'cisco-asa'         = @{ Version = 'show version'; Interfaces = 'show interface ip brief'; Neighbors = @() }
    'arista-eos'        = @{ Version = 'show version'; Interfaces = 'show ip interface brief', 'show interfaces status'; Neighbors = 'show lldp neighbors' }
    'juniper-junos'     = @{ Version = 'show version', 'show chassis hardware'; Interfaces = 'show interfaces terse'; Neighbors = 'show lldp neighbors' }
    'vyos'              = @{ Version = 'show version'; Interfaces = 'show interfaces'; Neighbors = 'show lldp neighbors' }
    'fortinet-fortios'  = @{ Version = 'get system status'; Interfaces = 'get system interface physical'; Neighbors = 'diagnose lldprx neighbor summary' }
    'aruba-aoscx'       = @{ Version = 'show system', 'show version'; Interfaces = 'show interface brief'; Neighbors = 'show lldp neighbor-info' }
    'mikrotik-routeros' = @{ Version = '/system resource print', '/system routerboard print'; Interfaces = '/interface print without-paging'; Neighbors = '/ip neighbor print without-paging' }
    'huawei-vrp'        = @{ Version = 'display version', 'display esn'; Interfaces = 'display interface brief'; Neighbors = 'display lldp neighbor brief' }
    # LANCOM documents no neighbor command for LCOS and LCOS LX.
    'lancom-lcos'       = @{ Version = 'sysinfo'; Interfaces = 'show ipv4-addresses', 'show vlan'; Neighbors = @() }
    'lancom-lcos-lx'    = @{ Version = 'sysinfo'; Interfaces = 'ls /Status/LAN/Ports'; Neighbors = @() }
    'lancom-lcos-sx4'   = @{ Version = 'show version', 'show board-data'; Interfaces = 'show interface * status'; Neighbors = 'show lldp neighbors' }
    'lancom-lcos-sx5'   = @{ Version = 'show version', 'show lcsysinfo'; Interfaces = 'show interfaces status all'; Neighbors = 'show lldp remote-device all' }
}
$set = $(if ($sets.ContainsKey($driver)) { $sets[$driver] } else { $sets['cisco-ios'] })

$notes = New-Object System.Collections.Generic.List[string]
$parts = New-Object System.Collections.Generic.List[object]
$versionText = ''
foreach ($kind in 'Version', 'Interfaces', 'Neighbors') {
    foreach ($command in @($set[$kind])) {
        $r = Invoke-PSTermCommand $Session $command -TimeoutSec 90
        $lines = @($r.Lines)
        if (-not $r.Succeeded) {
            $why = $(if ($r.TimedOut) { 'no answer in time' } else { $r.Error })
            $notes.Add("${command}: $why")
            $lines = @("Not read: $why")
        }
        elseif ($kind -eq 'Version') { $versionText += ($lines -join "`n") + "`n" }
        $parts.Add([pscustomobject]@{ Kind = $kind; Command = $command; Text = ($lines -join "`n") })
    }
}

function first {
    foreach ($pattern in $args) {
        $m = [regex]::Match($versionText, $pattern, 'IgnoreCase, Multiline')
        if ($m.Success) { return $m.Groups[1].Value.Trim() }
    }
    ''
}
$model = ''; $version = ''; $serial = ''
switch ($driver) {
    'cisco-nxos' { $model = first '^\s*cisco\s+(Nexus.*?)\s+chassis'; $version = first 'NXOS:\s*version\s+(\S+)' '^\s*system:\s+version\s+(\S+)'; $serial = first 'Processor Board ID\s+(\S+)' }
    'cisco-asa' { $model = first '^Hardware:\s+([^,\r\n]+)'; $version = first 'Appliance Software Version\s+(\S+)'; $serial = first '^Serial Number:\s*(\S+)' }
    'arista-eos' { $model = first '^Arista\s+(\S+)'; $version = first '^Software image version:\s*(\S+)'; $serial = first '^Serial number:\s*(\S+)' }
    'juniper-junos' { $model = first '^Model:\s*(\S+)'; $version = first '^Junos:\s*(\S+)' 'JUNOS .*?\[([^\]]+)\]'; $serial = first '^Chassis\s+(\S+)' }
    'vyos' { $model = first '^Hardware model:\s*(.+)$'; $version = first '^Version:\s*(.+)$'; $serial = first '^Hardware S/N:\s*(\S+)' }
    'fortinet-fortios' { $model = first '^Version:\s*(\S+)'; $version = first '^Version:\s*\S+\s+(v[^,\s]+)'; $serial = first '^Serial-Number:\s*(\S+)' }
    'aruba-aoscx' { $model = first '^Product Name\s*:\s*(.+)$'; $version = first '^ArubaOS-CX Version\s*:\s*(\S+)' '^Version\s*:\s*(\S+)'; $serial = first '^Chassis Serial Nbr\s*:\s*(\S+)' }
    'mikrotik-routeros' { $model = first '^\s*model:\s*(.+)$' '^\s*board-name:\s*(.+)$'; $version = first '^\s*version:\s*(\S+)'; $serial = first '^\s*serial-number:\s*(\S+)' }
    'huawei-vrp' { $model = first '^(?:HUAWEI|Huawei)\s+(\S+).*uptime is'; $version = first 'Version\s+\S+\s+\((?:\S+\s+)?(V\d+R\d+\S*)\)'; $serial = first 'ESN[^:\r\n]*:\s*(\S+)' }
    { $_ -in 'lancom-lcos', 'lancom-lcos-lx' } { $model = first '^\s*DEVICE\s*:\s*(?:LANCOM\s+)?(.+?)\s*$'; $version = first '^\s*(?:VERSION|FIRMWARE)\s*:\s*(?:LCOS LX\s+)?(\d+\.\d+\S*)'; $serial = first '^\s*SERIAL-NUMBER\s*:\s*(\S+)' }
    'lancom-lcos-sx4' { $model = first '^\s*Model Name\s*:\s*(?:LANCOM\s+)?(\S+)'; $version = first '^\s*Software Version\s*:\s*(?:LANCOM\s+)?(.+?)\s*$'; $serial = first '^\s*Serial Number\s*:\s*(\S+)' }
    'lancom-lcos-sx5' { $model = first '^\s*DEVICE\s*:\s*(?:LANCOM\s+)?(\S+)' '^\s*Machine Model[.\s:]*?\s+(\S+)\s*$'; $version = first '^\s*VERSION\s*:\s*(\d+\.\d+\S*)' '^\s*Software Version[.\s:]*?\s+(\d\S*)'; $serial = first '^\s*SERIAL-NUMBER\s*:\s*(\S+)' '^\s*Serial Number[.\s:]*?\s+(\S+)\s*$' }
    default {
        $v = ConvertFrom-PSTermIosVersion ($versionText -split "`n")
        if ($v) { $model = [string]$v.Model; $version = [string]$v.Version; $serial = [string]$v.Serial }
    }
}

$config = @()
if ($IncludeConfig) {
    try { $config = @(Protect-PSTermConfigText -Line @(Get-PSTermRunningConfig -Session $Session)) }
    catch { $notes.Add("Configuration: $($_.Exception.Message)") }
}

# The report is made after the last device; what it needs is left here until then.
$data = Join-Path (Get-PSTermChangePath -Folder $Folder -Change $Site) 'data'
if (-not (Test-Path -LiteralPath $data)) { New-Item -ItemType Directory -Path $data -Force | Out-Null }
$result = [pscustomobject]@{
    At = (Get-Date).ToUniversalTime().Ticks; Name = $name; Device = $device; Driver = $driver; Model = $model; Version = $version; Serial = $serial
    Parts = $parts.ToArray(); Config = ($config -join "`n"); Notes = @($notes.ToArray())
}
$file = Join-Path $data (($name -replace '[\\/:*?"<>|]', '_') + '.site-report.json')
[System.IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject $result -Depth 5), (New-Object System.Text.UTF8Encoding($false)))

[pscustomobject][ordered]@{
    Device      = $device
    Model       = $model
    Version     = $version
    Serial      = $serial
    ConfigLines = $config.Count
    Notes       = ($notes -join '; ')
}
