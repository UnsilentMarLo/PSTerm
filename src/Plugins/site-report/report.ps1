<#
    report.ps1 - the site handover report: one self-contained HTML file with a table of the devices and,
    for each, its interfaces, neighbors and configuration. Run once by the plugin host after the last
    device (plugin.json "finish"). A device that could not be read is listed, never left out.
#>
param($Hosts, $Rows, [hashtable]$Parameter, [datetime]$Started)

$ErrorActionPreference = 'Stop'

$site = [string]$Parameter['Site']
if (-not $site.Trim()) { $site = 'site' }
$folder = [string]$Parameter['Folder']
if (-not $folder) { $folder = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PSTerm Site Reports' }
$dir = Get-PSTermChangePath -Folder $folder -Change $site
$data = Join-Path $dir 'data'

# Everything that comes from a device or from the user goes through this.
function enc {
    param($Text)
    [System.Net.WebUtility]::HtmlEncode(([string]$Text -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', ''))
}

$read = New-Object System.Collections.Generic.List[object]
$skipped = New-Object System.Collections.Generic.List[object]
$used = New-Object System.Collections.Generic.List[string]
foreach ($entry in @($Hosts)) {
    $result = $null
    if ($entry.Status -eq 'OK') {
        $file = Join-Path $data (([string]$entry.Target -replace '[\\/:*?"<>|]', '_') + '.site-report.json')
        if (Test-Path -LiteralPath $file) {
            $found = [System.IO.File]::ReadAllText($file) | ConvertFrom-Json
            # One left by an earlier run says nothing about this one.
            if ([long]$found.At -ge $Started.ToUniversalTime().Ticks) { $result = $found; $used.Add($file) }
        }
    }
    if ($result) { $read.Add($result) }
    else { $skipped.Add([pscustomobject]@{ Name = $entry.Target; Why = $(if ($entry.Status -ne 'OK') { "$($entry.Status): $($entry.Error)" } else { 'Nothing was read.' }) }) }
}
if ($read.Count -eq 0) { return }

$o = New-Object System.Text.StringBuilder
$add = { param($line) [void]$o.AppendLine($line) }

& $add '<!DOCTYPE html>'
& $add '<html lang="en">'
& $add '<head>'
& $add '<meta charset="utf-8">'
& $add '<meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''">'
& $add '<meta name="viewport" content="width=device-width, initial-scale=1">'
& $add '<meta name="color-scheme" content="light dark">'
& $add "<title>Site report - $(enc $site)</title>"
& $add @'
<style>
:root { --bg: #ffffff; --panel: #f4f5f7; --text: #1c1f23; --muted: #5c646e; --line: #d5d9de; --bad: #a8201a; }
@media screen and (prefers-color-scheme: dark) {
  :root { --bg: #16181b; --panel: #202328; --text: #e3e5e8; --muted: #9aa2ac; --line: #363b42; --bad: #f07a72; }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.45 "Segoe UI", -apple-system, "Helvetica Neue", Arial, sans-serif; }
main { max-width: 1000px; margin: 0 auto; padding: 28px 20px 40px; }
h1 { font-size: 24px; margin: 0 0 2px; }
h2 { font-size: 18px; margin: 30px 0 8px; padding-bottom: 4px; border-bottom: 2px solid var(--line); }
h3 { font-size: 14px; margin: 18px 0 6px; }
p { margin: 4px 0; }
.meta, footer, h2 small { color: var(--muted); font-weight: normal; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: 5px 8px; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }
th { background: var(--panel); font-weight: 600; }
pre { margin: 0; padding: 10px 12px; background: var(--panel); border: 1px solid var(--line); border-radius: 4px; overflow-x: auto; font: 12px/1.4 Consolas, Menlo, "DejaVu Sans Mono", monospace; }
summary { cursor: pointer; font-weight: 600; margin: 14px 0 6px; }
.note { color: var(--bad); }
footer { margin-top: 32px; font-size: 12px; border-top: 1px solid var(--line); padding-top: 8px; }
@media print {
  body { font-size: 10pt; }
  main { max-width: none; padding: 0; }
  h2, h3, summary { break-after: avoid; }
  thead { display: table-header-group; }
  pre { white-space: pre-wrap; }
}
</style>
'@
& $add '</head>'
& $add '<body>'
& $add '<main>'
& $add '<h1>Site report</h1>'
& $add "<p><strong>$(enc $site)</strong></p>"
& $add "<p class=`"meta`">Written $((Get-Date).ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture)) with PSTerm</p>"

& $add '<h2>Devices</h2>'
& $add '<table><thead><tr><th>Device</th><th>Model</th><th>Software</th><th>Serial number</th></tr></thead><tbody>'
foreach ($d in $read) {
    $real = $(if ($d.Device -and $d.Device -ne $d.Name) { "<br><span class=`"meta`">$(enc $d.Device)</span>" } else { '' })
    $cells = @($d.Model, $d.Version, $d.Serial) | ForEach-Object { if ($_) { "<td>$(enc $_)</td>" } else { '<td class="meta">not read</td>' } }
    & $add "<tr><td>$(enc $d.Name)$real</td>$($cells -join '')</tr>"
}
& $add '</tbody></table>'

if ($skipped.Count) {
    & $add '<h2>Devices not read</h2>'
    & $add '<table><thead><tr><th>Device</th><th>Why</th></tr></thead><tbody>'
    foreach ($s in $skipped) { & $add "<tr><td>$(enc $s.Name)</td><td>$(enc $s.Why)</td></tr>" }
    & $add '</tbody></table>'
}

foreach ($d in $read) {
    & $add '<section>'
    & $add "<h2>$(enc $d.Name) <small>($(enc $d.Driver))</small></h2>"
    foreach ($note in @($d.Notes | Where-Object { $_ })) { & $add "<p class=`"note`">$(enc $note)</p>" }
    foreach ($kind in 'Interfaces', 'Neighbors', 'Version') {
        $mine = @($d.Parts | Where-Object { $_.Kind -eq $kind })
        if (-not $mine.Count) { continue }
        & $add "<h3>$(if ($kind -eq 'Version') { 'Version and hardware' } else { $kind })</h3>"
        foreach ($p in $mine) {
            $body = $(if (([string]$p.Text).Trim()) { "<pre>$(enc $p.Text)</pre>" } else { '<p>No output.</p>' })
            & $add "<p class=`"meta`">$(enc $p.Command)</p>$body"
        }
    }
    if ($d.Config) { & $add "<details><summary>Configuration</summary><pre>$(enc $d.Config)</pre></details>" }
    & $add '</section>'
}

& $add "<footer>$(enc 'Read with look-only commands. Passwords and keys that PSTerm recognizes are shown as <removed>; check the report for others before you pass it on.')</footer>"
& $add '</main>'
& $add '</body>'
& $add '</html>'

$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
$path = Join-Path $dir "site-report-$stamp.html"
$n = 1
while (Test-Path -LiteralPath $path) { $n++; $path = Join-Path $dir "site-report-$stamp-$n.html" }
[System.IO.File]::WriteAllText($path, $o.ToString(), (New-Object System.Text.UTF8Encoding($false)))

# The collected pieces are in the report now. Only the files this run wrote and used go; the folder
# goes only when that leaves it empty.
foreach ($file in $used) { try { [System.IO.File]::Delete($file) } catch { } }
try { [System.IO.Directory]::Delete($data) } catch { }

[pscustomobject]@{ ReportPath = $path; Rows = @() }
