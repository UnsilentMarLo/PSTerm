<#
.PARAMETER Folder
    Where the backups are. A folder per device is inside it. Empty means "PSTerm Backups" in Documents.
.PARAMETER MaskSecrets
    Mask passwords, secrets, SNMP communities and keys in both configurations before they are compared.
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

# The same folder name Config backup used for this device.
$name = $(if ($device) { $device } elseif ($Target) { $Target.Name } else { 'device' })
$safe = $name -replace '[\/:*?"<>|]', '_'
$dir = Join-Path $Folder $safe
$latest = $null
if (Test-Path -LiteralPath $dir -PathType Container) {
    $latest = Get-ChildItem -LiteralPath $dir -Filter '*.cfg' -File | Sort-Object Name | Select-Object -Last 1
}

if (-not $latest) {
    [pscustomobject][ordered]@{ Device = $device; Status = 'no backup'; Copy = ''; Added = 0; Removed = 0; Changes = "There is no saved copy of '$safe' in $Folder"; File = '' }
    return
}

$old = @(Get-Content -LiteralPath $latest.FullName -Encoding UTF8)
if ($MaskSecrets) { $old = @(Protect-PSTermConfigText -Line $old) }
$found = @(Compare-PSTermConfig -Old $old -New $config)
$added = @($found | Where-Object { $_.Change -eq 'Added' })
$removed = @($found | Where-Object { $_.Change -eq 'Removed' })

$copyTime = $latest.LastWriteTime
if ($latest.BaseName -match '-(?<stamp>\d{8}-\d{6})') {
    $parsed = [datetime]::MinValue
    if ([datetime]::TryParseExact($Matches['stamp'], 'yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$parsed)) { $copyTime = $parsed }
}

$show = {
    param($c, $mark)
    "$mark $($c.Line)" + $(if (@($c.Path).Count) { " [$(@($c.Path) -join ' > ')]" } else { '' })
}
[pscustomobject][ordered]@{
    Device  = $device
    Status  = $(if ($added.Count + $removed.Count -gt 0) { 'drifted' } else { 'same' })
    Copy    = $copyTime.ToString('yyyy-MM-dd HH:mm:ss')
    Added   = $added.Count
    Removed = $removed.Count
    # Added lines are what the device has now and the copy does not; removed lines are in the copy only.
    Changes = ((@($added | Select-Object -First 3 | ForEach-Object { & $show $_ '+' }) + @($removed | Select-Object -First 3 | ForEach-Object { & $show $_ '-' })) -join '  |  ')
    File    = $latest.FullName
}
