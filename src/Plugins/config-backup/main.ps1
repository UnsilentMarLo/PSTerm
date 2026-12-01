<#
.PARAMETER Folder
    Where to keep the backups. A folder per device is made inside it. Empty means "PSTerm Backups" in Documents.
.PARAMETER MaskSecrets
    Replace passwords, secrets, SNMP communities and keys with <removed> before the file is written.
#>
param(
    [Parameter(Mandatory)]$Session,
    $Target,
    [string]$Folder = '',
    [bool]$MaskSecrets = $true
)

$device = Get-PSTermSessionHostname -Session $Session
if (-not $Folder) { $Folder = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PSTerm Backups' }

$config = @(Get-PSTermRunningConfig -Session $Session)
if ($config.Count -lt 3) { throw 'The configuration that came back is too short to be a configuration.' }
if ($MaskSecrets) { $config = @(Protect-PSTermConfigText -Line $config) }

$name = $(if ($device) { $device } elseif ($Target) { $Target.Name } else { 'device' })
$safe = $name -replace '[\\/:*?"<>|]', '_'
$dir = Join-Path $Folder $safe
if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }

$previous = Get-ChildItem -LiteralPath $dir -Filter '*.cfg' -File | Sort-Object Name | Select-Object -Last 1
$added = @(); $removed = @()
$status = 'new'
$path = if ($previous) { $previous.FullName } else { '' }
if ($previous) {
    $old = @(Get-Content -LiteralPath $previous.FullName -Encoding UTF8)
    $found = @(Compare-PSTermConfig -Old $old -New $config)
    $added = @($found | Where-Object { $_.Change -eq 'Added' })
    $removed = @($found | Where-Object { $_.Change -eq 'Removed' })
    $status = $(if ($added.Count + $removed.Count -gt 0) { 'changed' } else { 'unchanged' })
}
if ($status -ne 'unchanged') {
    # Never over an existing copy, even when two are taken in the same second.
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
    $path = Join-Path $dir ("{0}-{1}.cfg" -f $safe, $stamp)
    $n = 1
    while (Test-Path -LiteralPath $path) { $n++; $path = Join-Path $dir ("{0}-{1}-{2}.cfg" -f $safe, $stamp, $n) }
    [System.IO.File]::WriteAllLines($path, [string[]]$config, (New-Object System.Text.UTF8Encoding($false)))
}

[pscustomobject][ordered]@{
    Device  = $device
    Status  = $status
    Lines   = $config.Count
    Added   = $added.Count
    Removed = $removed.Count
    # each line with the block it is in: "+ no shutdown [interface Gi1/0/2]"
    Changes = ((@($added | Select-Object -First 3 | ForEach-Object { "+ $($_.Line)" + $(if ($_.Path.Count) { " [$($_.Path -join ' > ')]" } else { '' }) }) +
            @($removed | Select-Object -First 3 | ForEach-Object { "- $($_.Line)" + $(if ($_.Path.Count) { " [$($_.Path -join ' > ')]" } else { '' }) })) -join '  |  ')
    File    = $path
}
