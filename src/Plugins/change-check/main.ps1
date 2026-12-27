<#
.PARAMETER Change
    The name the copies of one change are kept under.
.PARAMETER Phase
    Auto takes the Before copy when there is none and compares otherwise.
.PARAMETER Commands
    Look-only commands, one per line. Empty uses a set for the kind of device.
.PARAMETER Expected
    What you intend to change, one per line: text or a wildcard to look for in a difference, optionally
    after a device name and |. Each difference is then marked Expected or Unexpected.
.PARAMETER ExpectedFile
    A text file with such lines, added to the ones typed.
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
    [string[]]$Expected = @(),
    [string]$ExpectedFile = '',
    [string]$Folder = '',
    [bool]$MaskSecrets = $true
)

$device = Get-PSTermSessionHostname -Session $Session
if (-not $Change.Trim()) { $Change = 'change' }
if (-not $Folder) { $Folder = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PSTerm Change Checks' }
# The connection's name, not the host name: a change may rename the device.
$name = $(if ($Target -and $Target.Name) { $Target.Name } elseif ($device) { $device } else { 'device' })
$dir = Get-PSTermChangePath -Folder $Folder -Change $Change -Name $name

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
# Read before anything is asked of the device: a list that cannot be read fails at once.
$rules = @()
if ($compare) { $rules = @(Get-PSTermExpectedChange -Line $Expected -Path $ExpectedFile -Folder $Folder -MaskSecrets $MaskSecrets) }
$mine = @($rules | ForEach-Object { Test-PSTermExpectedDevice -Rule $_ -Name $name, $device })
$happened = New-Object 'bool[]' ($rules.Count)
$checked = New-Object System.Collections.Generic.List[object]
$differences = New-Object System.Collections.Generic.List[object]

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
            $why = $(if ($r.TimedOut) { 'The command did not finish.' } else { "The command failed: $($r.Error)" })
            $checked.Add([pscustomobject]@{ Command = $command; Differences = 0; Note = $why })
            & $row 'ATTENTION' $command '' $why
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

$taken = $before.LastWriteTime.ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture)
$platform = [string]$Session.Driver.Platform
$total = 0
foreach ($command in $output.Keys) {
    if (-not $old.Contains($command)) {
        $why = "Not in the Before copy of $taken, so there is nothing to compare it with."
        $checked.Add([pscustomobject]@{ Command = $command; Differences = 0; Note = $why })
        & $row 'ATTENTION' $command '' $why
        $total++
        continue
    }
    $earlier = @($old[$command])
    # A copy taken with masking off must not bring its secrets into the table and the report.
    if ($MaskSecrets -and $earlier.Count) { $earlier = @(Protect-PSTermConfigText -Line $earlier) }
    $found = @(Compare-PSTermChangeOutput -Platform $platform -Command $command -Before $earlier -After @($output[$command]))
    $total += $found.Count
    $checked.Add([pscustomobject]@{ Command = $command; Differences = $found.Count; Note = '' })

    $marked = @(foreach ($d in $found) {
            $marking = ''
            if ($rules.Count) {
                $marking = 'Unexpected'
                for ($i = 0; $i -lt $rules.Count; $i++) {
                    if ($mine[$i] -and (Test-PSTermExpectedText -Rule $rules[$i] -Difference $d)) { $marking = 'Expected'; $happened[$i] = $true }
                }
            }
            [pscustomobject]@{ Marking = $marking; Command = $command; Item = $d.Item; Change = "$($d.Change): $($d.Detail)" }
        })
    # The unexpected ones first: the table shows 200 of a command.
    if ($rules.Count) { $marked = @($marked | Where-Object { $_.Marking -eq 'Unexpected' }) + @($marked | Where-Object { $_.Marking -eq 'Expected' }) }
    foreach ($d in $marked) { $differences.Add($d) }

    $marked | Select-Object -First 200 | ForEach-Object { & $row $(if ($_.Marking) { $_.Marking } else { 'ATTENTION' }) $command $_.Item $_.Change }
    if ($marked.Count -gt 200) {
        $status = $(if (-not $rules.Count) { 'ATTENTION' } elseif ($marked[200].Marking -eq 'Unexpected') { 'Unexpected' } else { 'Expected' })
        & $row $status $command '' "... and $($marked.Count - 200) more differences; the two copies are in $dir"
    }
}
if ($total -eq 0) { & $row 'same' '' '' "$($output.Count) commands, nothing different from the copy of $taken." }
for ($i = 0; $i -lt $rules.Count; $i++) {
    if ($mine[$i] -and -not $happened[$i]) { & $row 'Did not happen' '' '' "Expected: $($rules[$i].Line)" }
}

# What report.ps1 puts into the report, once every device is done.
$result = [pscustomobject]@{
    At = [DateTime]::UtcNow.Ticks
    Device = $device
    Before = $taken
    Compared = (Get-Date).ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture)
    Masked = $MaskSecrets
    Commands = $checked.ToArray()
    Differences = $differences.ToArray()
    Expected = @(for ($i = 0; $i -lt $rules.Count; $i++) {
            [pscustomobject]@{ Line = $rules[$i].Line; Device = $rules[$i].Device; Applies = [bool]$mine[$i]; Happened = [bool]$happened[$i] }
        })
}
[System.IO.File]::WriteAllText((Join-Path $dir 'result.json'), (ConvertTo-Json -InputObject $result -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
