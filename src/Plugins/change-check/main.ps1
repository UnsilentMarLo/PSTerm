<#
.PARAMETER Change
    The name the copies of one change are kept under.
.PARAMETER Phase
    Auto takes the Before copy when there is none and compares otherwise.
.PARAMETER Commands
    Look-only commands, one per line. Empty uses a set for the kind of device.
.PARAMETER Folder
    Where the copies are kept. Empty means "PSTerm Change Checks" in Documents.
.PARAMETER MaskSecrets
    Mask passwords, secrets, SNMP communities and keys before the output is written.
#>
param(
    [Parameter(Mandatory)]$Session,
    $Target,
    [string]$Change = 'change',
    [ValidateSet('Auto', 'Before', 'After')][string]$Phase = 'Auto',
    [string[]]$Commands = @(),
    [string]$Folder = '',
    [bool]$MaskSecrets = $true
)

$device = Get-PSTermSessionHostname -Session $Session
if (-not $Change.Trim()) { $Change = 'change' }
if (-not $Folder) { $Folder = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PSTerm Change Checks' }
# The connection's name, not the host name: a change may rename the device.
$name = $(if ($Target -and $Target.Name) { $Target.Name } elseif ($device) { $device } else { 'device' })
$bad = '[\\/:*?"<>|]'
$dir = Join-Path (Join-Path $Folder (($Change.Trim() -replace $bad, '_').TrimEnd('. '))) (($name -replace $bad, '_').TrimEnd('. '))

$row = {
    param($status, $command, $item, $text)
    [pscustomobject][ordered]@{ Device = $(if ($device) { $device } else { $name }); Status = $status; Command = $command; Item = $item; Change = $text }
}

$before = $null
if (Test-Path -LiteralPath $dir -PathType Container) {
    $before = Get-ChildItem -LiteralPath $dir -Filter 'before-*.txt' -File | Sort-Object Name | Select-Object -Last 1
}
$compare = $(if ($Phase -eq 'Auto') { $null -ne $before } else { $Phase -eq 'After' })
if ($compare -and -not $before) {
    & $row 'ATTENTION' '' '' "There is no Before copy of '$Change' for this connection in $Folder."
    return
}

$old = $(if ($compare) { Read-PSTermChangeSnapshot -Path $before.FullName } else { $null })
$list = @($Commands | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$chosen = $list.Count -gt 0
if (-not $chosen) { $list = @($(if ($compare) { $old.Keys } else { Get-PSTermChangeCommands -Driver $Session.Driver.Name })) }
if ($list.Count -eq 0) { throw 'Enter the commands to compare: there is no ready set for this kind of device.' }

$output = [ordered]@{}
foreach ($command in $list) {
    $r = Invoke-PSTermCommand $Session $command -TimeoutSec 180
    if (-not $r.Succeeded) {
        # A device without the feature refuses a command of the ready set; that is not news. A refusal is,
        # when the command was asked for, or worked before the change.
        if ($chosen -or ($compare -and $old.Contains($command))) {
            & $row 'ATTENTION' $command '' $(if ($r.TimedOut) { 'The command did not finish.' } else { "The command failed: $($r.Error)" })
        }
        continue
    }
    $lines = @($r.Lines)
    if ($MaskSecrets -and $lines.Count) { $lines = @(Protect-PSTermConfigText -Line $lines) }
    $output[$command] = $lines
}
if ($output.Count -eq 0) { throw 'None of the commands worked on this device.' }

if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
$prefix = $(if ($compare) { 'after' } else { 'before' })
$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
$path = Join-Path $dir "$prefix-$stamp.txt"
$n = 1
while (Test-Path -LiteralPath $path) { $n++; $path = Join-Path $dir "$prefix-$stamp-$n.txt" }
Save-PSTermChangeSnapshot -Path $path -Output $output

if (-not $compare) {
    & $row 'saved' '' '' "$($output.Count) commands saved. Make the change, then run Change check again."
    return
}

$taken = $before.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
$platform = [string]$Session.Driver.Platform
$total = 0
foreach ($command in $output.Keys) {
    if (-not $old.Contains($command)) {
        & $row 'ATTENTION' $command '' "Not in the Before copy of $taken, so there is nothing to compare it with."
        $total++
        continue
    }
    $found = @(Compare-PSTermChangeOutput -Platform $platform -Command $command -Before @($old[$command]) -After @($output[$command]))
    $total += $found.Count
    $found | Select-Object -First 200 | ForEach-Object { & $row 'ATTENTION' $command $_.Item "$($_.Change): $($_.Detail)" }
    if ($found.Count -gt 200) { & $row 'ATTENTION' $command '' "... and $($found.Count - 200) more differences; the two copies are in $dir" }
}
if ($total -eq 0) { & $row 'same' '' '' "$($output.Count) commands, nothing different from the copy of $taken." }
