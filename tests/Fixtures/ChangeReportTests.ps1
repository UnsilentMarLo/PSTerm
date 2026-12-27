# Dot-sourced by Run-PluginTests.ps1 inside its main try block (it uses that script's helpers and fake switch).
Write-Host "`nChange check: expected changes and the report" -ForegroundColor Yellow

$crTargets = New-Targets 'lab-core', 'lab-edge'
$crCheck = Get-Builtin 'change-check'
$crCommands = "show interfaces status`nshow running-config"
function Invoke-ChangeCheck {
    param([hashtable]$Parameter, [string]$Mutate = '', [object[]]$On = $crTargets, [string]$FailFor = '')
    Invoke-PSTermPlugin -Plugin $crCheck -Target $On -Store $store -Root $sandbox -Parameter $Parameter -SessionFactory (New-FactoryText -Mutate $Mutate -FailFor $FailFor)
}
function Read-Report($run) { [System.IO.File]::ReadAllText($run.ReportPath) }
function Find-Difference($rule, $item, $change, $detail) {
    Test-PSTermExpectedText -Rule (@(Get-PSTermExpectedChange -Line $rule))[0] -Difference ([pscustomobject]@{ Item = $item; Change = $change; Detail = $detail })
}

Test-Case 'expected changes: comments, a device before |, and nothing but those' {
    $rules = @(Get-PSTermExpectedChange -Line '# the plan', '', '  #another', 'vlan 30   # the new VLAN', 'lab-core | Gi0/10 *disabled', ' edge* |ntp server 10.0.0.#5')
    Assert-Equal 3 $rules.Count ($rules | Out-String)
    Assert-Equal 'vlan 30' $rules[0].Line; Assert-Equal '' $rules[0].Device
    Assert-Equal 'lab-core' $rules[1].Device; Assert-Equal 'lab-core | Gi0/10 *disabled' $rules[1].Line
    Assert-Equal 'edge*' $rules[2].Device; Assert-Equal 'edge* | ntp server 10.0.0.#5' $rules[2].Line
    Assert-True (Test-PSTermExpectedDevice -Rule $rules[0] -Name 'anything') 'no device means every device'
    Assert-True (Test-PSTermExpectedDevice -Rule $rules[1] -Name 'LAB-CORE', '') 'the name, not case sensitive'
    Assert-True (Test-PSTermExpectedDevice -Rule $rules[1] -Name 'Core switch', 'lab-core') 'the host name counts too'
    Assert-True (-not (Test-PSTermExpectedDevice -Rule $rules[1] -Name 'lab-core-2')) 'a longer name is another device'
    Assert-True (Test-PSTermExpectedDevice -Rule $rules[2] -Name 'edge-7') 'wildcard device'
    $why = ''; try { [void]@(Get-PSTermExpectedChange -Line 'lab-core |') } catch { $why = $_.Exception.Message }
    Assert-True ($why -match "after the '\|'") "an empty change was accepted: $why"
}
Test-Case 'expected changes: a number or port never matches a longer one' {
    Assert-True (Find-Difference 'Gi0/1' 'Gi0/1' 'changed' 'status: connected -> disabled') 'the port'
    Assert-True (-not (Find-Difference 'Gi0/1' 'Gi0/10' 'changed' 'status: connected -> disabled')) 'Gi0/1 took Gi0/10'
    Assert-True (-not (Find-Difference 'Gi0/1' 'Gi0/1.100' 'new' 'x')) 'Gi0/1 took its subinterface'
    Assert-True (-not (Find-Difference 'Gi1/0/1' 'Gi11/0/1' 'new' 'x')) 'another stack member'
    Assert-True (-not (Find-Difference 'ntp server 10.0.0.1' '' 'new' 'ntp server 10.0.0.10')) 'an address took a longer one'
    Assert-True (-not (Find-Difference '10.0.0.1' '' 'new' 'ntp server 110.0.0.1')) 'an address took one that ends alike'
    Assert-True (Find-Difference '10.1.0.0' '10.1.0.0/24' 'gone' 'x') 'a network may be named without its length'
    Assert-True (-not (Find-Difference 'connected' 'Gi0/1' 'changed' 'status: disabled -> notconnected')) 'found inside a word'
    Assert-True (Find-Difference 'GigabitEthernet0/10' 'Gi0/10' 'new' 'x') 'the long port name'
    Assert-True (Find-Difference 'Gi0/10 *disabled' 'GigabitEthernet0/10' 'changed' 'status: connected -> disabled') 'the short port name, with a wildcard'
    Assert-True (-not (Find-Difference 'Gi0/1 *disabled' 'Gi0/10' 'changed' 'status: connected -> disabled')) 'a wildcard after a port'
    Assert-True (Find-Difference 'new: ntp' '' 'new' 'ntp server 10.0.0.10') 'the kind of difference'
    Assert-True (Find-Difference 'VLAN [30]?' '' 'new' 'vlan [30]x') 'brackets are text, ? is one character'
}
Test-Case 'expected changes: secrets in a line are masked like the output, so a copied line still matches' {
    $rules = @(Get-PSTermExpectedChange -Line 'lab-core | new: snmp-server community TOPSECRET RO')
    Assert-True ($rules[0].Line -notmatch 'TOPSECRET') $rules[0].Line
    Assert-True ($rules[0].Regex.IsMatch('new: snmp-server community <removed> RO')) 'the masked line does not match'
    $open = @(Get-PSTermExpectedChange -Line 'snmp-server community TOPSECRET RO' -MaskSecrets $false)
    Assert-Equal 'snmp-server community TOPSECRET RO' $open[0].Line
}
Test-Case 'expected changes: typed lines and a file together; a missing file is said' {
    $folder = Join-Path $sandbox 'expected'
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $folder 'plan.txt'), "# from the ticket`r`nlab-edge | vlan 31`r`n", (New-Object System.Text.UTF8Encoding($true)))
    $rules = @(Get-PSTermExpectedChange -Line 'vlan 30' -Path '"plan.txt"' -Folder $folder)
    Assert-Equal 'vlan 30|lab-edge | vlan 31' (@($rules | ForEach-Object { $_.Line }) -join '|')
    $why = ''; try { [void]@(Get-PSTermExpectedChange -Path 'nothing-here.txt' -Folder $folder) } catch { $why = $_.Exception.Message }
    Assert-True ($why -match 'nothing-here\.txt') "no word about the missing file: $why"
}

$crFolder = Join-Path $sandbox 'report'
$crChange = 'uplink <move> & "tidy"'
# After the change: a port off on the core, a new server and a new community there; markup in a line of each.
$crAfter = @'
if ($name -eq 'lab-core') { $t = $t -replace "(Gi0/10\s+)connected", "`${1}disabled " ; $t = $t.Replace("ntp server 192.168.77.1", "ntp server 192.168.77.9`r`nsnmp-server community TOPSECRET RO`r`nalias exec x <script>alert(1)</script>&`"q`"") }
'@

Test-Case 'change report: the run that takes the Before copies writes none' {
    $first = Invoke-ChangeCheck @{ Folder = $crFolder; Change = $crChange; Commands = $crCommands; Expected = 'vlan 30' }
    Assert-Equal 0 @($first.Hosts | Where-Object { $_.Status -ne 'OK' }).Count ($first.Hosts | Out-String)
    Assert-Equal 2 @($first.Rows | Where-Object { $_.Status -eq 'saved' }).Count ($first.Rows | Out-String)
    Assert-Equal '' $first.ReportPath; Assert-Equal '' $first.ReportError
}
Test-Case 'change report: without a list the differences are reported as before, unmarked' {
    $run = Invoke-ChangeCheck @{ Folder = $crFolder; Change = $crChange } $crAfter
    Assert-Equal '' $run.ReportError
    Assert-True (@($run.Rows | Where-Object { $_.Status -eq 'ATTENTION' }).Count -ge 3) ($run.Rows | Out-String)
    Assert-Equal 0 @($run.Rows | Where-Object { $_.Status -in 'Expected', 'Unexpected', 'Did not happen' }).Count
    $html = Read-Report $run
    Assert-True ($html.Contains('No expected changes were given') -and $html.Contains('Needs a look')) 'the report does not say so'
}
Test-Case 'change report: differences are marked, what did not happen and what was not checked are listed' {
    $expected = @('# plan', 'lab-core | Gi0/10 *disabled', 'ntp server 192.168.77.*', 'lab-core | new: snmp-server community TOPSECRET RO', 'lab-edge | Vlan999', 'lab-gone | anything') -join "`r`n"
    $script:crRun = Invoke-ChangeCheck @{ Folder = $crFolder; Change = $crChange; Expected = $expected } $crAfter
    Assert-Equal '' $crRun.ReportError
    $core = @($crRun.Rows | Where-Object { $_.Target -eq 'lab-core' })
    $port = @($core | Where-Object { $_.Item -eq 'Gi0/10' })
    Assert-Equal 'Expected' $port[0].Status ($core | Format-List | Out-String)
    Assert-Equal 1 @($core | Where-Object { $_.Status -eq 'Unexpected' }).Count ($core | Format-List | Out-String)
    Assert-True (@($core | Where-Object { $_.Status -eq 'Unexpected' })[0].Change -match 'alias exec') 'the wrong one is unexpected'
    Assert-True (@($core | Where-Object { $_.Status -eq 'Expected' -and $_.Change -match 'community <removed> RO' }).Count -eq 1) 'the masked line'
    # "ntp server 192.168.77.*" has no device, so lab-edge was expected to change too.
    $missing = @($crRun.Rows | Where-Object { $_.Status -eq 'Did not happen' } | ForEach-Object { "$($_.Target): $($_.Change)" })
    Assert-Equal 'lab-edge: Expected: ntp server 192.168.77.*|lab-edge: Expected: lab-edge | Vlan999' ($missing -join '|')
    Assert-True (@($crRun.Rows | Where-Object { $_.Change -match 'no compared device has this name: lab-gone \| anything' }).Count -eq 1) 'a device name nobody has was passed over'
}
Test-Case 'change report: one file, device text escaped, secrets masked, nothing loaded from outside' {
    Assert-True ($crRun.ReportPath -and (Test-Path -LiteralPath $crRun.ReportPath)) "no report: $($crRun.ReportError)"
    $html = Read-Report $crRun
    foreach ($s in 'uplink &lt;move&gt; &amp; &quot;tidy&quot;', '&lt;script&gt;alert(1)&lt;/script&gt;&amp;&quot;q&quot;', 'Gi0/10', '2 of 2', '>Unexpected</span>', '>Did not happen</span>', '>Not checked</span>', 'show interfaces status', 'prefers-color-scheme: dark', '@media print') {
        Assert-True ($html.Contains($s)) "the report lacks $s"
    }
    foreach ($s in '<script', 'TOPSECRET', 's3cret', 'bjETsaSpRc', '$1$abcd', 'password cisco', ' src=', ' href=', 'url(', '@import', 'http://', 'https://') {
        Assert-True (-not $html.Contains($s)) "the report holds $s"
    }
    Assert-True (-not $html.Contains($crFolder)) 'the folder of the copies, with the user name in it, is in a report to hand over'
    Assert-True ((Get-Content -Raw -LiteralPath $crRun.LogPath).Contains("Report    : $($crRun.ReportPath)")) 'the log does not name the report'
}
Test-Case 'change report: everything as planned is said so' {
    $folder = Join-Path $sandbox 'planned'
    [void](Invoke-ChangeCheck @{ Folder = $folder; Commands = 'show interfaces status' })
    $off = 'if ($name -eq "lab-core") { $t = $t -replace "(Gi0/10\s+)connected", "`${1}disabled " }'
    $run = Invoke-ChangeCheck @{ Folder = $folder; Expected = 'lab-core | Gi0/10 *disabled' } $off
    Assert-Equal '' $run.ReportError
    Assert-True ((Read-Report $run).Contains('As planned: every difference was expected, and every expected change happened.')) 'not said'
}
Test-Case 'change report: a device that did not answer is listed, not taken from an earlier run' {
    $run = Invoke-ChangeCheck @{ Folder = $crFolder; Change = $crChange } $crAfter -FailFor 'lab-edge'
    $html = Read-Report $run
    Assert-True ($html.Contains('1 of 2') -and $html.Contains('Devices not checked') -and $html.Contains('simulated connection failure')) 'the device that failed is not listed'
    Assert-True (-not ($html -match '<h2>lab-edge')) 'the result of an earlier run is shown as this one'
    Assert-True ($run.ReportPath -ne $crRun.ReportPath -and (Test-Path -LiteralPath $crRun.ReportPath)) 'the earlier report was written over'
}
Test-Case 'change report: a Before copy taken unmasked does not bring its secrets into the report' {
    $folder = Join-Path $sandbox 'unmasked'
    [void](Invoke-ChangeCheck @{ Folder = $folder; Commands = 'show running-config'; MaskSecrets = $false })
    $run = Invoke-ChangeCheck @{ Folder = $folder } 'if ($name -eq "lab-core") { $t = $t.Replace("ntp server 192.168.77.1", "ntp server 192.168.77.9") }'
    $html = Read-Report $run
    foreach ($s in 's3cret', 'bjETsaSpRc', 'password cisco') { Assert-True (-not $html.Contains($s)) "the report holds $s"; Assert-True (-not (($run.Rows | Out-String).Contains($s))) "the table holds $s" }
    Assert-Equal 2 @($run.Rows | Where-Object { $_.Target -eq 'lab-core' -and $_.Status -eq 'ATTENTION' }).Count ($run.Rows | Format-List | Out-String)
}
Test-Case 'change report: two connections of one name keep their copies and results apart' {
    $a = New-PSTermProfile; $a.name = 'core-sw'; $a.folder = 'Site A'
    $b = New-PSTermProfile; $b.name = 'core-sw'; $b.folder = 'Site B'
    $run = Invoke-ChangeCheck -Parameter @{} -On @($a, $b)
    Assert-Equal 'core-sw (Site A)|core-sw (Site B)' (@($run.Hosts | ForEach-Object { $_.Target }) -join '|')
}
Test-Case 'a finishing script that fails leaves the results and says why; it cannot lie outside the plugin' {
    $p = New-UserPlugin 'bad-finish' 'param($Session) [pscustomobject]@{ Hello = 1 }' @{ finish = 'main.ps1' }
    [System.IO.File]::WriteAllText((Join-Path $p.Folder 'end.ps1'), 'param($Hosts, $Rows, $Parameter, $Started) throw "no paper"', (New-Object System.Text.UTF8Encoding($false)))
    $p = New-UserPlugin 'bad-finish' 'param($Session) [pscustomobject]@{ Hello = 1 }' @{ finish = 'end.ps1' }
    Approve-PSTermPlugin -Plugin $p -Root $sandbox
    $r = Invoke-PSTermPlugin -Plugin $p -Target (New-Targets 'f1') -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
    Assert-True ($r.Done -and $r.ReportError -match 'no paper') "error '$($r.ReportError)'"
    Assert-Equal 1 @($r.Rows).Count
    Assert-True ((New-UserPlugin 'far-finish' 'param($Session) 1' @{ finish = '..\x.ps1' }).Problem -match 'own folder') 'path escape'
}
