<#
    report.ps1 - the report of a change check: one HTML file to hand over, with what was checked, what
    is different on each device, and how that fits what was expected.

    The plugin host runs it once, after every device is done (plugin.json "finish"). It reads the
    result.json that main.ps1 left in the folder of each device compared in this run; a device without
    one is listed as not checked, so that the report never passes over a device that did not answer.
#>
param($Hosts, $Rows, [hashtable]$Parameter, [datetime]$Started)

$ErrorActionPreference = 'Stop'

$folder = [string]$Parameter['Folder']
$change = [string]$Parameter['Change']
if (-not $change.Trim()) { $change = 'change' }
$dir = Get-PSTermChangePath -Folder $folder -Change $change

# Everything that comes from a device or from the user goes through this.
function enc {
    param($Text)
    [System.Net.WebUtility]::HtmlEncode(([string]$Text -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', ''))
}
function plural { param([int]$n, [string]$one, [string]$many) "$n $(if ($n -eq 1) { $one } else { $many })" }

$compared = New-Object System.Collections.Generic.List[object]
$skipped = New-Object System.Collections.Generic.List[object]
foreach ($entry in @($Hosts)) {
    $result = $null
    if ($entry.Status -eq 'OK') {
        $file = Join-Path (Get-PSTermChangePath -Folder $folder -Change $change -Name $entry.Target) 'result.json'
        if (Test-Path -LiteralPath $file) {
            $read = [System.IO.File]::ReadAllText($file) | ConvertFrom-Json
            # One left by an earlier run says nothing about this one.
            if ([long]$read.At -ge $Started.ToUniversalTime().Ticks) { $result = $read }
        }
    }
    if ($result) { $compared.Add([pscustomobject]@{ Name = $entry.Target; Result = $result }); continue }
    $said = @($Rows | Where-Object { $_.Target -eq $entry.Target } | ForEach-Object { $_.Change })
    $why = $(if ($entry.Status -ne 'OK') { "$($entry.Status): $($entry.Error)" }
        elseif (@($Rows | Where-Object { $_.Target -eq $entry.Target -and $_.Status -eq 'saved' }).Count) { 'Only the Before copy was taken in this run: nothing was compared yet.' }
        else { $said -join ' ' })
    $skipped.Add([pscustomobject]@{ Name = $entry.Target; Why = $why })
}
# A run that only took the Before copies has nothing to report.
if ($compared.Count -eq 0) { return }

# ---- the expected changes across all devices ---------------------------------------------
$expected = New-Object System.Collections.Generic.List[object]
$byLine = @{}
foreach ($d in $compared) {
    foreach ($e in @($d.Result.Expected)) {
        if (-not $byLine.ContainsKey([string]$e.Line)) {
            $byLine[[string]$e.Line] = [pscustomobject]@{ Line = [string]$e.Line; Yes = (New-Object System.Collections.Generic.List[string]); No = (New-Object System.Collections.Generic.List[string]) }
            $expected.Add($byLine[[string]$e.Line])
        }
        if (-not $e.Applies) { continue }
        $item = $byLine[[string]$e.Line]
        if ($e.Happened) { if (-not $item.Yes.Contains($d.Name)) { $item.Yes.Add($d.Name) } }
        elseif (-not $item.No.Contains($d.Name)) { $item.No.Add($d.Name) }
    }
}
$marked = $expected.Count -gt 0
$unused = @($expected | Where-Object { $_.Yes.Count -eq 0 -and $_.No.Count -eq 0 })

$all = @($compared | ForEach-Object { @($_.Result.Differences) })
$total = $all.Count
$unexpected = @($all | Where-Object { $_.Marking -eq 'Unexpected' }).Count
$planned = @($all | Where-Object { $_.Marking -eq 'Expected' }).Count
$missing = 0; foreach ($e in $expected) { $missing += $e.No.Count }
$trouble = 0; foreach ($d in $compared) { $trouble += @($d.Result.Commands | Where-Object { $_.Note }).Count }

# ---- the one-line answer -----------------------------------------------------------------
$look = New-Object System.Collections.Generic.List[string]
if ($unexpected) { $look.Add((plural $unexpected 'unexpected difference' 'unexpected differences')) }
if ($missing) { $look.Add((plural $missing 'expected change did not happen' 'expected changes did not happen')) }
if ($unused.Count) { $look.Add((plural $unused.Count 'expected change was not checked' 'expected changes were not checked')) }
if ($skipped.Count) { $look.Add((plural $skipped.Count 'device was not checked' 'devices were not checked')) }
if ($trouble) { $look.Add((plural $trouble 'command could not be compared' 'commands could not be compared')) }
if (-not $marked -and $total) { $look.Insert(0, (plural $total 'difference' 'differences')) }
if ($look.Count) { $verdict = "Needs a look: $($look -join ', ')."; $tone = 'bad' }
elseif ($marked) { $verdict = 'As planned: every difference was expected, and every expected change happened.'; $tone = 'good' }
else { $verdict = 'No differences in what was checked.'; $tone = 'good' }

$tag = {
    param($text)
    $class = switch ($text) { 'Expected' { 'good' } 'Happened' { 'good' } 'Unexpected' { 'bad' } 'Did not happen' { 'warn' } 'Not checked' { 'warn' } default { 'plain' } }
    "<span class=`"tag $class`">$(enc $text)</span>"
}

# ---- the page ----------------------------------------------------------------------------
$o = New-Object System.Text.StringBuilder
$add = { param($line) [void]$o.AppendLine($line) }

& $add '<!DOCTYPE html>'
& $add '<html lang="en">'
& $add '<head>'
& $add '<meta charset="utf-8">'
& $add '<meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''">'
& $add '<meta name="viewport" content="width=device-width, initial-scale=1">'
& $add '<meta name="color-scheme" content="light dark">'
& $add "<title>Change report - $(enc $change)</title>"
& $add @'
<style>
:root { --bg: #ffffff; --panel: #f4f5f7; --text: #1c1f23; --muted: #5c646e; --line: #d5d9de; --good: #1e6b34; --warn: #8a5300; --bad: #a8201a; }
@media screen and (prefers-color-scheme: dark) {
  :root { --bg: #16181b; --panel: #202328; --text: #e3e5e8; --muted: #9aa2ac; --line: #363b42; --good: #6cc486; --warn: #e0a447; --bad: #f07a72; }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.45 "Segoe UI", -apple-system, "Helvetica Neue", Arial, sans-serif; }
main { max-width: 1000px; margin: 0 auto; padding: 28px 20px 40px; }
h1 { font-size: 24px; margin: 0 0 2px; }
h2 { font-size: 18px; margin: 30px 0 8px; padding-bottom: 4px; border-bottom: 2px solid var(--line); }
h3 { font-size: 14px; margin: 18px 0 6px; }
p { margin: 4px 0; }
.meta, footer, h2 small { color: var(--muted); font-weight: normal; }
.verdict { margin: 16px 0; padding: 10px 14px; background: var(--panel); border-left: 5px solid; font-weight: 600; }
.verdict.good { border-color: var(--good); }
.verdict.bad { border-color: var(--bad); }
.counts { display: flex; flex-wrap: wrap; gap: 8px; margin: 0; padding: 0; list-style: none; }
.counts li { border: 1px solid var(--line); border-radius: 4px; padding: 6px 12px; }
.counts b { display: block; font-size: 20px; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: 5px 8px; border-bottom: 1px solid var(--line); overflow-wrap: break-word; }
td.diff { overflow-wrap: anywhere; }
th { background: var(--panel); font-weight: 600; }
.mono { font-family: Consolas, Menlo, "DejaVu Sans Mono", monospace; font-size: 13px; }
.tag { display: inline-block; white-space: nowrap; border: 1px solid currentColor; border-radius: 3px; padding: 0 6px; font-size: 12px; font-weight: 600; }
.tag.good { color: var(--good); }
.tag.warn { color: var(--warn); }
.tag.bad { color: var(--bad); }
.tag.plain { color: var(--muted); }
footer { margin-top: 32px; font-size: 12px; border-top: 1px solid var(--line); padding-top: 8px; }
@media print {
  body { font-size: 10pt; }
  main { max-width: none; padding: 0; }
  h2, h3 { break-after: avoid; }
  tr, .verdict, .counts { break-inside: avoid; }
  thead { display: table-header-group; }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
</style>
'@
& $add '</head>'
& $add '<body>'
& $add '<main>'
& $add '<h1>Change report</h1>'
& $add "<p><strong>$(enc $change)</strong></p>"
& $add "<p class=`"meta`">Written $((Get-Date).ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture)) with PSTerm</p>"
& $add "<p class=`"verdict $tone`">$(enc $verdict)</p>"
& $add '<ul class="counts">'
$of = $compared.Count + $skipped.Count
& $add "<li><b>$($compared.Count) of $of</b>devices compared</li>"
if ($marked) {
    & $add "<li><b>$planned</b>expected</li>"
    & $add "<li><b>$unexpected</b>unexpected</li>"
    & $add "<li><b>$missing</b>did not happen</li>"
}
else { & $add "<li><b>$total</b>differences</li>" }
& $add '</ul>'

if ($marked) {
    & $add '<h2>Expected changes</h2>'
    & $add '<table><thead><tr><th>Expected</th><th>Result</th></tr></thead><tbody>'
    foreach ($e in $expected) {
        $said = New-Object System.Collections.Generic.List[string]
        if ($e.Yes.Count) { $said.Add("$(& $tag 'Happened') $(enc ($e.Yes -join ', '))") }
        if ($e.No.Count) { $said.Add("$(& $tag 'Did not happen') $(enc ($e.No -join ', '))") }
        if (-not $said.Count) { $said.Add("$(& $tag 'Not checked') No compared device has this name.") }
        & $add "<tr><td class=`"mono`">$(enc $e.Line)</td><td>$($said -join '<br>')</td></tr>"
    }
    & $add '</tbody></table>'
}
else { & $add '<p class="meta">No expected changes were given, so the differences are not marked.</p>' }

if ($skipped.Count) {
    & $add '<h2>Devices not checked</h2>'
    & $add '<table><thead><tr><th>Device</th><th>Why</th></tr></thead><tbody>'
    foreach ($s in $skipped) { & $add "<tr><td>$(enc $s.Name)</td><td>$(enc $s.Why)</td></tr>" }
    & $add '</tbody></table>'
}

$masked = $true
foreach ($d in $compared) {
    $r = $d.Result
    if (-not $r.Masked) { $masked = $false }
    $real = $(if ($r.Device -and $r.Device -ne $d.Name) { " <small>($(enc $r.Device))</small>" } else { '' })
    & $add '<section>'
    & $add "<h2>$(enc $d.Name)$real</h2>"
    & $add "<p class=`"meta`">Before copy of $(enc $r.Before), compared $(enc $r.Compared).</p>"

    & $add '<h3>What was checked</h3>'
    & $add '<table><thead><tr><th>Command</th><th>Result</th></tr></thead><tbody>'
    foreach ($c in @($r.Commands)) {
        $said = $(if ($c.Note) { "$(& $tag 'Not checked') $(enc $c.Note)" } elseif ($c.Differences) { plural $c.Differences 'difference' 'differences' } else { 'No differences' })
        & $add "<tr><td class=`"mono`">$(enc $c.Command)</td><td>$said</td></tr>"
    }
    & $add '</tbody></table>'

    $found = @($r.Differences)
    if ($found.Count) {
        & $add '<h3>Differences</h3>'
        & $add "<table><thead><tr>$(if ($marked) { '<th>Marking</th>' })<th>Command</th><th>Item</th><th>Difference</th></tr></thead><tbody>"
        foreach ($f in $found) {
            $first = $(if ($marked) { "<td>$(& $tag $f.Marking)</td>" })
            & $add "<tr>$first<td class=`"mono`">$(enc $f.Command)</td><td class=`"mono`">$(enc $f.Item)</td><td class=`"mono diff`">$(enc $f.Change)</td></tr>"
        }
        & $add '</tbody></table>'
    }

    $not = @($r.Expected | Where-Object { $_.Applies -and -not $_.Happened })
    if ($not.Count) {
        & $add '<h3>Expected, but did not happen</h3>'
        & $add '<table><tbody>'
        foreach ($e in $not) { & $add "<tr><td>$(& $tag 'Did not happen')</td><td class=`"mono`">$(enc $e.Line)</td></tr>" }
        & $add '</tbody></table>'
    }
    & $add '</section>'
}

$note = 'Each device was compared with the copy taken before the change, in the output of the commands listed. Anything those commands do not show was not checked. Uptimes, ages and counters are not compared.'
$note += $(if ($masked) { ' Passwords and keys that PSTerm recognizes are shown as <removed>; a changed secret therefore does not show as a difference.' } else { ' Passwords and keys were not masked on every device.' })
& $add "<footer>$(enc $note)</footer>"
& $add '</main>'
& $add '</body>'
& $add '</html>'

$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
$path = Join-Path $dir "report-$stamp.html"
$n = 1
while (Test-Path -LiteralPath $path) { $n++; $path = Join-Path $dir "report-$stamp-$n.html" }
[System.IO.File]::WriteAllText($path, $o.ToString(), (New-Object System.Text.UTF8Encoding($false)))

# Expected changes meant for a device that is not among those compared: the table has no other place for them.
$extra = @(foreach ($e in $unused) {
        [pscustomobject][ordered]@{ Target = ''; Device = ''; Status = 'ATTENTION'; Command = ''; Item = ''; Change = "Not checked, no compared device has this name: $($e.Line)" }
    })
[pscustomobject]@{ ReportPath = $path; Rows = $extra }
