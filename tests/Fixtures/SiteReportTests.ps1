# The site handover report, on simulated devices. Dot-sourced by Run-PluginTests.ps1.

Write-Host "`nSite handover report" -ForegroundColor Yellow

function Invoke-SiteReport($targets, $factory, $folder, [hashtable]$more = @{}) {
    $parameter = @{ Site = 'Acme <Berlin>'; Folder = $folder }
    foreach ($k in $more.Keys) { $parameter[$k] = $more[$k] }
    Invoke-PSTermPlugin -Plugin (Get-Builtin 'site-report') -Target $targets -Store $store -Root $sandbox -SessionFactory $factory -Parameter $parameter
}

Test-Case 'site report: one self-contained file with every device, secrets masked, device text escaped, and no pieces left behind' {
    $folder = Join-Path $sandbox 'site-reports'
    $inject = 'if ($k -eq ''show running-config'') { $t = $t + "`nusername x secret 9 sEcReT99`nbanner motd <script>alert(1)</script>`n" }'
    $run = Invoke-SiteReport (New-Targets 'lab-core', 'lab-edge', 'lab-gone') (New-FakeSwitchFactoryText -FixtureDir $fx -Mutate $inject -FailFor 'lab-gone') $folder
    Assert-True ($run.ReportPath -and (Test-Path -LiteralPath $run.ReportPath)) "no report: $($run.ReportError)"
    $html = [System.IO.File]::ReadAllText($run.ReportPath)
    foreach ($expected in 'lab-core', 'lab-edge', 'Devices not read', 'lab-gone', 'Acme &lt;Berlin&gt;', '<summary>Configuration</summary>', 'show cdp neighbors') { Assert-True ($html.Contains($expected)) "missing: $expected" }
    Assert-True (-not $html.Contains('<script>')) 'device text reached the page as markup'
    Assert-True ($html.Contains('&lt;script&gt;')) 'the banner is not in the configuration'
    Assert-True (-not $html.Contains('sEcReT99')) 'a secret is in the report'
    Assert-True ($html -match "default-src 'none'" -and $html -notmatch 'src=|href=') 'not self-contained'
    $core = @($run.Rows | Where-Object { $_.Target -eq 'lab-core' })[0]
    Assert-True ($core.Model -and $core.Version -and $core.Serial) "facts: $($core.Model) / $($core.Version) / $($core.Serial)"
    Assert-True ($html.Contains([System.Net.WebUtility]::HtmlEncode($core.Serial))) 'the serial number is not in the table'
    Assert-Equal 0 @(Get-ChildItem -LiteralPath $folder -Recurse -Filter '*.json').Count 'collected pieces left behind'
}

Test-Case 'site report: it only looks, and without the configuration none is read' {
    $folder = Join-Path $sandbox 'site-reports-short'
    $run = Invoke-SiteReport (New-Targets 'lab-core') (New-FactoryText) $folder @{ IncludeConfig = $false }
    Assert-True ($run.ReportPath) $run.ReportError
    Assert-True (-not ([System.IO.File]::ReadAllText($run.ReportPath)).Contains('<summary>Configuration</summary>')) 'a configuration'
    $sent = @([AppDomain]::CurrentDomain.GetData('psterm-test-device-lab-core').Received)
    Assert-True (-not ($sent -contains 'show running-config')) "sent: $($sent -join ', ')"
    Assert-True (-not ($sent | Where-Object { $_ -and $_ -notmatch '^(show |terminal |enable$|enablepw$)' })) "sent: $($sent -join ', ')"
}

Test-Case 'site report: model, software and serial number are read from the other makers too' {
    $cases = @(
        @{ Driver = 'fortinet-fortios'; Prompt = 'FGT # '; Command = 'get system status'; Text = "Version: FortiGate-60E v7.4.4,build2662,240514 (GA.M)`nSerial-Number: FGT60E0000000001`nHostname: FGT"; Want = 'FortiGate-60E|v7.4.4|FGT60E0000000001' }
        @{ Driver = 'mikrotik-routeros'; Prompt = '[admin@Edge] > '; Command = '/system resource print'; Text = "             uptime: 1w`n            version: 7.16 (stable)`n         board-name: hEX`n              model: RB750Gr3`n      serial-number: HF1234ABC"; Want = 'RB750Gr3|7.16|HF1234ABC' }
        @{ Driver = 'huawei-vrp'; Prompt = '<HW>'; Command = 'display version'; Text = "Huawei Versatile Routing Platform Software`nVRP (R) software, Version 5.170 (S5720 V200R019C10SPC500)`nHUAWEI S5720-28X-SI-AC Routing Switch uptime is 1 week`nESN of device: 2102350DMB10H1000001"; Want = 'S5720-28X-SI-AC|V200R019C10SPC500|2102350DMB10H1000001' }
        @{ Driver = 'aruba-aoscx'; Prompt = 'cx# '; Command = 'show system'; Text = "Hostname          : cx`nProduct Name      : JL658A 6300M 24SFP+`nChassis Serial Nbr : SG00AAA000`nArubaOS-CX Version : FL.10.13.1000"; Want = 'JL658A 6300M 24SFP+|FL.10.13.1000|SG00AAA000' }
        @{ Driver = 'juniper-junos'; Prompt = 'ops@mx> '; Command = 'show version'; Text = "Hostname: mx`nModel: mx204`nJunos: 21.4R3.15"; Want = 'mx204|21.4R3.15|' }
        @{ Driver = 'lancom-lcos'; Prompt = "root@LC-1781:/`r`n> "; Command = 'sysinfo'; Text = "DEVICE: LANCOM 1781VA`nHW-RELEASE: B`nSERIAL-NUMBER: 4001234567`nMAC-ADDRESS: 00a057000001`nVERSION: 10.80.0100 / 01.12.2024`nNAME: LC-1781"; Want = '1781VA|10.80.0100|4001234567' }
        @{ Driver = 'lancom-lcos-sx4'; Prompt = 'GS-3510XP# '; Command = 'show board-data'; Text = "Model Name                    : GS-3510XP`nSoftware Version              : 4.30.0001`nSerial Number                 : 4007654321"; Want = 'GS-3510XP|4.30.0001|4007654321' }
        @{ Driver = 'lancom-lcos-sx5'; Prompt = '(XS-5110F) #'; Command = 'show lcsysinfo'; Text = "DEVICE: LANCOM XS-5110F`nHW-RELEASE: A`nSERIAL-NUMBER: 4005701720000005`nVERSION: 5.00.0099 / 06.07.2020`nNAME: XS-5110F"; Want = 'XS-5110F|5.00.0099|4005701720000005' }
        @{ Driver = 'lancom-lcos-sx5'; Prompt = '(Routing) #'; Command = 'show version'; Text = "Machine Model.................................. GS-4530XP`nSerial Number.................................. 4008888888`nSoftware Version............................... 5.20.0154"; Want = 'GS-4530XP|5.20.0154|4008888888' }
    )
    foreach ($case in $cases) {
        $factory = @"
param(`$Profile, `$Login, `$Driver)
`$d = New-Object FakeVendorDevice
`$d.Prompt = '$($case.Prompt)'
`$d.PagerOffCommand = [string]`$Driver.DisablePagerCommand
`$d.Canned['$($case.Command)'] = '$($case.Text)'
`$s = New-Object PSTerm.Automation.DeviceSession(`$d, `$Driver, [PSTerm.Vt.TerminalEncoding]::Utf8)
`$s.Connect()
`$problem = `$s.Open(`$null, `$null, `$null, `$true, 10000)
if (`$problem) { throw `$problem }
`$s.DisablePager()
`$s
"@
        $p = New-PSTermProfile -Name "dev-$($case.Driver)" -Type 'Telnet'
        $p.devicePreset = $case.Driver
        $run = Invoke-SiteReport @($p) $factory (Join-Path $sandbox 'site-reports-vendors') @{ IncludeConfig = $false }
        Assert-Equal 'OK' $run.Hosts[0].Status "$($case.Driver): $($run.Hosts[0].Error)"
        $row = @($run.Rows)[0]
        Assert-Equal $case.Want "$($row.Model)|$($row.Version)|$($row.Serial)" "for $($case.Driver)"
    }
}
