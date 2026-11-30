<#
.PARAMETER Commands
    The commands to run, one per line. Only look-only commands are accepted (show, ping, traceroute, ...).
.PARAMETER Filter
    A regular expression: only output lines that match it are kept.
.PARAMETER MaxLines
    The most lines kept for one command on one device, so a long listing does not flood the table.
.PARAMETER Parse
    Turn the output into columns with the bundled ntc-templates (TextFSM) when one knows the command on this kind of
    device: one table row per record (an interface, a neighbor, a route ...). A command no template knows still gives its lines.
#>
param(
    [Parameter(Mandatory)]$Session,
    [string[]]$Commands = @(),
    [string]$Filter = '',
    [int]$MaxLines = 500,
    [switch]$Parse
)

$device = Get-PSTermSessionHostname -Session $Session
# An empty box arrives as $null (an empty array does not survive being passed on), so drop nulls first.
$list = @($Commands | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if ($list.Count -eq 0) { throw 'Enter at least one command.' }
if ($MaxLines -lt 1) { $MaxLines = 500 }

$rx = $null
if ($Filter) { $rx = New-Object System.Text.RegularExpressions.Regex($Filter, 'IgnoreCase', [TimeSpan]::FromSeconds(2)) }

foreach ($command in $list) {
    $r = Invoke-PSTermCommand $Session $command -TimeoutSec 120
    if (-not $r.Succeeded) {
        $why = $(if ($r.TimedOut) { 'The command did not finish.' } else { $r.Error })
        [pscustomobject][ordered]@{ Device = $device; Command = $command; Line = $why; Problem = 'yes' }
        continue
    }
    if ($Parse) {
        $platform = [string]$Session.Driver.Platform
        $template = $(if ($platform) { Find-PSTermTextFsmTemplate -Platform $platform -Command $command } else { $null })
        if ($template) {
            $records = @(ConvertFrom-PSTermTextFsmSet -TemplatePath @($template) -Text $r.Text -Lowercase)
            if ($records.Count -eq 0) {
                [pscustomobject][ordered]@{ Device = $device; Command = $command; Line = "The template $(Split-Path -Leaf @($template)[0]) found nothing to list in this output."; Problem = '' }
            }
            $count = 0
            foreach ($rec in $records) {
                if ($count -ge $MaxLines) {
                    [pscustomobject][ordered]@{ Device = $device; Command = $command; Line = "... more records were left out (the limit is $MaxLines)"; Problem = '' }
                    break
                }
                $count++
                $row = [ordered]@{ Device = $device; Command = $command }
                foreach ($prop in $rec.PSObject.Properties) {
                    $row[$prop.Name] = $(if ($prop.Value -is [array]) { ($prop.Value | ForEach-Object { if ($_ -is [string]) { $_ } else { ($_.PSObject.Properties | ForEach-Object { $_.Value }) -join ' ' } }) -join '; ' } else { $prop.Value })
                }
                [pscustomobject]$row
            }
            continue
        }
    }
    $kept = 0
    foreach ($line in $r.Lines) {
        if ($rx -and -not $rx.IsMatch($line)) { continue }
        if ($kept -ge $MaxLines) {
            [pscustomobject][ordered]@{ Device = $device; Command = $command; Line = "... more lines were left out (the limit is $MaxLines)"; Problem = '' }
            break
        }
        $kept++
        [pscustomobject][ordered]@{ Device = $device; Command = $command; Line = $line; Problem = '' }
    }
}
