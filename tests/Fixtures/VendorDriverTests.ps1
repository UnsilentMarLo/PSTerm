# The drivers that only read (FortiOS, AOS-CX, RouterOS, VRP), against a simulated device.
# Dot-sourced by Run-DeviceTests.ps1.

Write-Host "`nDrivers that only read" -ForegroundColor Yellow

$vendors = @(
    @{ Name = 'fortinet-fortios'; Prompt = 'FGT-EDGE # '; Host = 'FGT-EDGE'; Also = 'FGT-EDGE (global) # '; Off = ''; Pager = '--More--'; Show = 'show'; Change = 'config system global'
        Config = "#config-version=FGT60E-7.4.4:opmode=0:vdom=0:user=admin`n#conf_file_ver=123`nconfig system admin`n    edit `"admin`"`n        set password ENC SH2abcDEF==`n    next`nend" ; Kept = 'set password ENC <differs-each-time>'; Dropped = '#config-version' }
    @{ Name = 'aruba-aoscx'; Prompt = 'core-cx# '; Host = 'core-cx'; Also = 'core-cx(config)# '; Off = 'no page'; Pager = '-- MORE --'; Show = 'show running-config'; Change = 'vlan 10'
        Config = "Current configuration:`n!`n!Version ArubaOS-CX FL.10.13.1000`nhostname core-cx`nvlan 1`ninterface 1/1/1`n    no shutdown"; Kept = 'hostname core-cx'; Dropped = 'Current configuration' }
    @{ Name = 'mikrotik-routeros'; Prompt = '[admin@Edge-1] > '; Host = 'Edge-1'; Also = '[admin@Edge-1] /ip/address> '; Off = ''; Pager = '-- [Q quit|D dump|up|down]'; Show = '/export'; Change = '/ip address add address=10.0.0.1/24 interface=ether1'
        Config = "# 2026-12-27 10:00:00 by RouterOS 7.16`n# software id = ABCD-EFGH`n/interface bridge`nadd name=bridge1`n/ip address`nadd address=192.0.2.1/24 interface=bridge1"; Kept = 'add name=bridge1'; Dropped = 'by RouterOS' }
    @{ Name = 'huawei-vrp'; Prompt = '<HW-Access-1>'; Host = 'HW-Access-1'; Also = '[~HW-Access-1-GigabitEthernet0/0/1]'; Off = 'screen-length 0 temporary'; Pager = '  ---- More ----'; Show = 'display current-configuration'; Change = 'system-view'
        Config = "!Software Version V200R019C10`n!Last configuration was updated at 2026-12-01 10:00:00+00:00`n#`nsysname HW-Access-1`n#`nvlan batch 10 20`n#`nreturn"; Kept = 'sysname HW-Access-1'; Dropped = 'Last configuration' }
)

foreach ($v in $vendors) {
    Test-Case "$($v.Name): the driver only reads, knows its prompts, and takes ordinary output for no prompt" {
        $d = Get-PSTermDriver -Name $v.Name
        Assert-True $d.IsLookOnly 'not marked as only reading'
        Assert-True ($v.Prompt.Trim() -match $d.PromptPattern) "the prompt did not match: $($v.Prompt)"
        Assert-True ($v.Also.Trim() -match $d.PromptPattern) "the prompt did not match: $($v.Also)"
        foreach ($text in 'interface GigabitEthernet0/0/1', 'set password ENC abc', 'Total entries: 4', '-> 10.0.0.1 >', 'Change now? [Y/N]:', '<br> and more text', '# 2026-12-27 by RouterOS 7') {
            Assert-True ($text -notmatch $d.PromptPattern) "taken for a prompt: $text"
        }
    }

    Test-Case "$($v.Name): the configuration is read through the pager, without what changes by itself, and nothing that changes is sent" {
        $device = New-Object FakeVendorDevice
        $device.Prompt = $v.Prompt
        $device.PagerText = $v.Pager
        $device.PageLength = 3
        if ($v.Off) { $device.PagerOffCommand = $v.Off }
        $device.Canned[$v.Show] = $v.Config
        $driver = Get-PSTermDriver -Name $v.Name
        $session = New-Object PSTerm.Automation.DeviceSession($device, $driver, [PSTerm.Vt.TerminalEncoding]::Utf8)
        try {
            Assert-True $session.ReadOnly 'the session of a driver that only reads is read-only by itself'
            $session.Connect()
            $problem = $session.Open($null, $null, $null, $true, 10000)
            Assert-Equal '' $problem
            $session.DisablePager()
            if ($v.Off) { Assert-True ($device.Received -contains $v.Off) 'the pager was not turned off' }
            Assert-Equal $v.Host (Get-PSTermSessionHostname -Session $session)
            $config = @(Get-PSTermRunningConfig -Session $session)
            Assert-True ($config -contains $v.Kept -or ($config | Where-Object { $_.Trim() -eq $v.Kept })) "missing '$($v.Kept)' in: $($config -join ' / ')"
            Assert-True (-not ($config -match [regex]::Escape($v.Dropped))) "kept a line that changes by itself: $($v.Dropped)"
            Assert-True (-not ($config -match 'More|Q quit')) 'pager text in the copy'
            if (-not $v.Off) { Assert-True ($device.PagerKeys -gt 0) 'the pager was not answered' }
            $before = $device.Received.Count
            $r = $session.Invoke($v.Change, 3000)
            Assert-True ($r.Error -match 'only reads') "not refused: $($r.Error)"
            $failed = ''
            try { $null = Send-PSTermConfig -Session $session -Line $v.Change } catch { $failed = $_.Exception.Message }
            Assert-True ($failed -match 'only reads') "configuration was not refused: $failed"
            try { $null = Send-PSTermConfig -Session $session -Line $v.Change -DryRun; $failed = '' } catch { $failed = $_.Exception.Message }
            Assert-True ($failed -match 'only reads') 'the dry run was not refused'
            Assert-Equal $before $device.Received.Count 'something reached the device'
        }
        finally { $session.Dispose() }
    }

    Test-Case "$($v.Name): the commands of a change check are ones the driver may send, and ways to write are not" {
        $driver = Get-PSTermDriver -Name $v.Name
        $device = New-Object FakeVendorDevice
        $session = New-Object PSTerm.Automation.DeviceSession($device, $driver, [PSTerm.Vt.TerminalEncoding]::Utf8)
        try {
            $commands = @(Get-PSTermChangeCommands -Driver $v.Name)
            Assert-True ($commands.Count -gt 2) 'no commands to look with'
            foreach ($c in $commands + $v.Show + $driver.VerifyCommand) { Assert-True ($session.CommandIsReadOnly($c)) "refused: $c" }
            if ($driver.DisablePagerCommand) { Assert-True ($session.CommandIsReadOnly($driver.DisablePagerCommand)) 'the pager command is refused' }
            foreach ($c in 'reboot', 'reload', 'execute reboot', 'delete flash:/x', 'save', 'write memory', '/system reboot', '/export file=x', '/ip address print; /system reboot', '/ip address remove [find] print',
                'display current-configuration > flash:/x', 'show running-config | redirect tftp://x', 'no page extra', 'screen-length 0', 'factoryreset') {
                Assert-True (-not $session.CommandIsReadOnly($c)) "allowed: $c"
            }
        }
        finally { $session.Dispose() }
    }
}

Test-Case 'RouterOS gets its login options after the user name; a rollout refuses a device that is only read' {
    Assert-Equal '+ct' (Get-PSTermDriver -Name 'mikrotik-routeros').LoginSuffix
    . (Join-Path $root 'src\Snippets.ps1'); . (Join-Path $root 'src\PasteGuard.ps1'); . (Join-Path $root 'src\Rollout.ps1')
    $p = New-PSTermProfile -Name 'edge' -Type 'SSH'
    $p.ssh.host = '192.0.2.9'
    $p.devicePreset = 'mikrotik-routeros'
    $plan = New-PSTermRolloutPlan -Template 'hostname x' -Row @([pscustomobject]@{ Host = 'edge' }) -Profile @($p)
    Assert-True (-not $plan.CanBeApplied) 'the plan can be applied'
    Assert-True ((@($plan.Items)[0].Problems -join ' ') -match 'only reads') (@($plan.Items)[0].Problems -join ' ')
}

# =============================================================================
# LANCOM
# =============================================================================
Write-Host "`nLANCOM drivers" -ForegroundColor Yellow

function New-LancomSession($name, $prompt) {
    $device = New-Object FakeVendorDevice
    $device.Prompt = $prompt
    $session = New-Object PSTerm.Automation.DeviceSession($device, (Get-PSTermDriver -Name $name), [PSTerm.Vt.TerminalEncoding]::Utf8)
    [pscustomobject]@{ Device = $device; Session = $session }
}

$lancomScript = "# Script (10.80.0100 / 01.12.2024)`nlang English`nflash No`ncd /Setup/WAN/PPP`ndel *`ntab Peer Key Username`nadd `"INTERNET`" `"pppSECRET`" `"user`"`ncd /`nflash Yes`n# done`nexit"

$lancom = @(
    @{ Name = 'lancom-lcos'; Prompt = "root@LC-1781:/`r`n> "; Host = 'LC-1781'; Pager = '---MORE---'; Show = 'readscript'; Config = $lancomScript; Kept = 'add "INTERNET" "pppSECRET" "user"'
        Prompts = '>', '[Test]root@LC:/Setup>', 'python@Lancom_1781AW_Kueche:/ >'; Not = 'root@LC:/', 'interface 1/1>', '-> 10.0.0.1 >', '| LANCOM 1781AW', '#', '<br> and more text'
        Write = 'set /Setup/Name x', 'add /Setup/TCP-IP/Network-List x', 'del *', 'do /Other/Reset-Config', 'flash No', 'writeflash', 'loadscript -f x', 'passwd', 'ls /Setup', 'readscript > x', 'readscript; do reset', 'ping 10.0.0.1', 'trace + ip', 'beginscript' }
    @{ Name = 'lancom-lcos-sx4'; Prompt = 'GS-3510XP# '; Host = 'GS-3510XP'; Pager = '-- more --, next page: Space, continue: g, quit: ^C'; Show = 'show running-config'; Config = "Building configuration...`nhostname GS-3510XP`nusername admin privilege 15 password encrypted abc123`n!`nend"; Kept = 'hostname GS-3510XP'
        Prompts = 'GS-3510XP#', 'GS-3510XP>', 'GS-3510XP(config-if)#'; Not = 'interface GigabitEthernet 1/1', '% Invalid word detected', 'Change now? [Y/N]:'
        Write = 'configure terminal', 'copy running-config startup-config', 'reload cold', 'delete flash:x', 'show running-config backup.scr', 'show run backup.scr', 'show running-config > x', 'firmware upgrade tftp://10.0.0.1/x', 'no vlan 10', 'terminal length 0 x' }
    @{ Name = 'lancom-lcos-sx5'; Prompt = '(XS-5110F) #'; Host = 'XS-5110F'; Pager = '--More-- or (q)uit'; Show = 'show running-config'; Config = "!Current Configuration:`n!`n!System Up Time `"1 days`"`n!Current SNTP Synchronized Time: none`nvlan database`nvlan 10`nexit"; Kept = 'vlan 10'; Dropped = 'Up Time'
        Prompts = '(XS-5110F) #', '(Routing) >', '(Switching) (Config)#', '(Routing)(config-telnet)#', '(Switch) (Interface 0/1)#', 'Switch#'; Not = 'User:', 'Total entries: 4', '(q)uit', '1 packets (0% loss)'
        Write = 'configure', 'write memory', 'write memory confirm', 'copy system:running-config nvram:startup-config', 'reload', 'clear config', 'show running-config backup.scr', 'show run backup.scr', 'show running-config all x', 'script apply x.scr', 'delete x.scr', 'vlan database' }
)

foreach ($v in $lancom) {
    Test-Case "$($v.Name): the driver only reads, knows its prompts, and takes ordinary output for no prompt" {
        $d = Get-PSTermDriver -Name $v.Name
        Assert-True $d.IsLookOnly 'not marked as only reading'
        foreach ($p in $v.Prompts) { Assert-True ($p -match $d.PromptPattern) "the prompt did not match: $p" }
        foreach ($text in $v.Not) { Assert-True ($text -notmatch $d.PromptPattern) "taken for a prompt: $text" }
        $listed = @(Get-PSTermDriverList | Where-Object Name -eq $v.Name)
        Assert-Equal 1 $listed.Count 'not in the list of device types'
        Assert-True ($listed[0].Description -match 'read-only' -and $listed[0].Description -match 'not yet tried') $listed[0].Description
    }

    Test-Case "$($v.Name): the configuration is read through the pager and nothing that changes is sent" {
        $t = New-LancomSession $v.Name $v.Prompt
        $session = $t.Session
        try {
            $t.Device.PagerText = $v.Pager
            $t.Device.PageLength = 3
            # The LCOS SX pager is left on here, to see that it is answered.
            $t.Device.Canned[$v.Show] = $v.Config
            $session.Connect()
            Assert-Equal '' $session.Open($null, $null, $null, $true, 10000)
            $session.DisablePager()
            Assert-Equal $v.Host (Get-PSTermSessionHostname -Session $session)
            $config = @(Get-PSTermRunningConfig -Session $session)
            Assert-True ($config -contains $v.Kept) "missing '$($v.Kept)' in: $($config -join ' / ')"
            Assert-True (-not ($config -match 'MORE|--More|-- more|root@')) "pager or prompt text in the copy: $($config -join ' / ')"
            if ($v.ContainsKey('Dropped')) { Assert-True (-not ($config -match $v.Dropped)) "kept a line that changes by itself: $($v.Dropped)" }
            Assert-True ($t.Device.PagerKeys -gt 0) 'the pager was not answered'
            $before = $t.Device.Received.Count
            foreach ($c in $v.Write) {
                Assert-True (-not $session.CommandIsReadOnly($c)) "allowed: $c"
                Assert-True ($session.Invoke($c, 3000).Error -match 'only reads') "not refused: $c"
            }
            $failed = ''
            try { $null = Send-PSTermConfig -Session $session -Line 'hostname x' } catch { $failed = $_.Exception.Message }
            Assert-True ($failed -match 'only reads') "configuration was not refused: $failed"
            Assert-Equal $before $t.Device.Received.Count 'something reached the device'
        }
        finally { $session.Dispose() }
    }

    Test-Case "$($v.Name): the commands of a change check and of a site report are ones the driver may send" {
        $t = New-LancomSession $v.Name $v.Prompt
        try {
            $commands = @(Get-PSTermChangeCommands -Driver $v.Name)
            Assert-True ($commands.Count -ge 3) 'no commands to look with'
            $driver = $t.Session.Driver
            foreach ($c in $commands + $v.Show + $driver.VerifyCommand) { Assert-True ($t.Session.CommandIsReadOnly($c)) "refused: $c" }
            if ($driver.DisablePagerCommand) { Assert-True ($t.Session.CommandIsReadOnly($driver.DisablePagerCommand)) 'the pager command is refused' }
        }
        finally { $t.Session.Dispose() }
    }
}

Test-Case 'LCOS: a command ends at the second line of the prompt, and an error text is not kept as a configuration' {
    $t = New-LancomSession 'lancom-lcos' "root@LC-1781:/`r`n> "
    try {
        $t.Device.Canned['sysinfo'] = "DEVICE: LANCOM 1781VA`nVERSION: 10.80.0100 / 01.12.2024"
        $t.Session.Connect()
        Assert-Equal '' $t.Session.Open($null, $null, $null, $false, 10000)
        $r = $t.Session.Invoke('sysinfo', 5000)
        Assert-Equal 'DEVICE: LANCOM 1781VA|VERSION: 10.80.0100 / 01.12.2024' ($r.Lines -join '|')
        Assert-Equal 'root@LC-1781:/ >' $r.Prompt
        $failed = ''
        try { $null = Get-PSTermRunningConfig -Session $t.Session } catch { $failed = $_.Exception.Message }
        Assert-True ($failed -match 'did not print a configuration') "kept: $failed"
    }
    finally { $t.Session.Dispose() }
}

Test-Case 'LCOS LX: the configuration is asked for only where sysinfo shows a version that does not restart on it' {
    foreach ($case in @(
            @{ Info = "DEVICE: LANCOM LX-6400`nVERSION: 6.10.0021 / 01.01.2023"; Ok = $false }
            @{ Info = "DEVICE: LANCOM LX-6400`nVERSION: 5.36.0100 / 01.01.2022"; Ok = $false }
            @{ Info = "DEVICE: LANCOM LX-6400`nHW-RELEASE: 6.20"; Ok = $false }
            @{ Info = "DEVICE: LANCOM LX-6400`nVERSION: 6.14.0035 / 01.01.2024"; Ok = $true }
            @{ Info = "DEVICE: LANCOM LX-6400`nFIRMWARE: LCOS LX 7.20.0012"; Ok = $true })) {
        $t = New-LancomSession 'lancom-lcos-lx' "root@LX-6400:/`r`n> "
        try {
            $t.Device.Canned['sysinfo'] = $case.Info
            $t.Device.Canned['readscript'] = "# Script`nlang English`ncd /Setup/Name`nset x 1`nexit"
            $t.Session.Connect()
            Assert-Equal '' $t.Session.Open($null, $null, $null, $false, 10000)
            $failed = ''
            try { $null = Get-PSTermRunningConfig -Session $t.Session } catch { $failed = $_.Exception.Message }
            $asked = @($t.Device.Received) -contains 'readscript'
            Assert-Equal $case.Ok $asked "readscript for: $($case.Info)"
            if ($case.Ok) { Assert-Equal '' $failed }
            else {
                Assert-True ($failed -match '6\.14 or newer') $failed
                # Asked directly, as a plugin might: held back all the same.
                Assert-True ($t.Session.Invoke('readscript', 3000).Error -match '6\.14') 'readscript was let through'
                Assert-True (-not (@($t.Device.Received) -contains 'readscript')) 'readscript reached the device'
            }
        }
        finally { $t.Session.Dispose() }
    }
}

Test-Case 'LANCOM SX: the "User:" login prompt is answered' {
    $d = Get-PSTermDriver -Name 'lancom-lcos-sx5'
    Assert-True ('User:' -match $d.UserNamePromptPattern)
    Assert-True ('Last login by user root' -notmatch $d.UserNamePromptPattern)
}

Test-Case 'LANCOM: secrets in LCOS scripts and LCOS SX configurations are masked, other settings are not' {
    . (Join-Path $root 'src\Compliance.ps1')
    $lines = @(
        'set /Setup/SNMP/Read-Only-Community "aSECRET"'
        'cd /Setup/WAN/PPP', 'tab Peer Authent-response Key Time Username', 'add "INTERNET" PAP "bSECRET with space" 6 "user@isp"', 'add "B" PAP "" 6 "u"'
        'cd /Setup/SNMP/Communities', 'tab Name Security-Name Status', 'add "cSECRET" "ro" Yes'
        'cd /Setup/VPN/IKE-Keys', 'tab Name Shared-Sec Shared-Sec-File', 'add "k1" "dSECRET" *'
        'cd /Setup/Config', 'set Password "eSECRET"', 'set WPA-Passphrase "fSECRET"', 'set Password-Length 12', 'set Key-Exchange ecdh', 'set "row1" {Local-Password} "gSECRET"', 'cd /'
        'snmp-server user admin grp auth-md5 hSECRET priv-des iSECRET'
        'snmp-server user admin grp auth-sha-key jSECRET priv-aes128 kSECRET'
        'snmp-server user admin grp v3 auth sha lSECRET priv aes 128 mSECRET'
        'snmp-server user A engine-id 1234567890 md5 encrypted nSECRET priv aes encrypted oSECRET'
        'snmp-server community-group pSECRET grp'
        'snmp-server community v2c qSECRET ro'
        'snmp-server community rSECRET encrypted sSECRET'
        'radius server key auth 10.0.0.1 encrypted tSECRET'
        'radius-server key unencrypted uSECRET'
        'tacacs-server key encrypted vSECRET'
        'server-key 7 wSECRET'
        'keystring xSECRET'
        'ntp authentication-key 1 md5 encrypted ySECRET'
        'ip ospf authentication simple zSECRET'
        'enable password encryption-type aes aaSECRET encrypted'
        'enable secret 5 level 10 bbSECRET'
        'username admin privilege 15 password encrypted ccSECRET'
        'username "n" password ddSECRET level 15 encrypted'
    )
    $masked = @(Protect-PSTermConfigText -Line $lines)
    Assert-Equal $lines.Count $masked.Count
    Assert-True (-not (($masked -join "`n") -cmatch 'SECRET')) ((@($masked) -cmatch 'SECRET') -join ' / ')
    foreach ($kept in 'add "B" PAP "" 6 "u"', 'set Password-Length 12', 'set Key-Exchange ecdh', 'tab Name Shared-Sec Shared-Sec-File', 'add "INTERNET" PAP <removed> 6 "user@isp"', 'add <removed> "ro" Yes', 'add "k1" <removed> *', 'snmp-server community v2c <removed> ro', 'radius server key auth 10.0.0.1 encrypted <removed>') {
        Assert-True ($masked -ccontains $kept) "changed or missing: $kept"
    }
}

Test-Case 'LANCOM: prompts count for pacing and waiting, a lone ">" only under the LCOS line, and output is no refusal' {
    $term = New-Object PSTerm.Vt.TerminalEmulator(100, 10, 100)
    $session = New-Object PSTerm.TerminalSession((New-Object FakeIosDevice), (New-Object PSTerm.EmulatorSink($term)), $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
    foreach ($line in "root@LC-1781:/`r`n> ", "[Test]root@LC:/Setup/VPN`r`n> ", '(Routing) #', '(XS-5110F) (Config)#', '(Switch) (Interface 0/1)#', 'GS-3510XP# ') {
        $term.Write("`r`n$line")
        Assert-True ($session.LooksLikeNetworkDevice()) "no pacing at: $line"
    }
    Assert-True ([PSTerm.TerminalSession]::IsCommandPromptLine('(Switch) (Interface 0/1)#')) 'not a prompt'
    foreach ($line in "me@web:/srv`$ cat <<EOF`r`n> ", "text`r`n> ", '(venv) $ ') {
        $term.Write("`r`n$line")
        Assert-True (-not $session.LooksLikeNetworkDevice()) "taken for a network device: $line"
    }
    $session.Dispose()
    foreach ($said in "DEVICE: LANCOM 1781VA`r`n", "set /Setup/Name `"failure`"`r`n> ", "add `"INTERNET`" PAP `"x`"`r`nroot@LC:/`r`n> ", "Serial Number.... 4008888888`r`n(XS-5110F) #") {
        Assert-True (-not [PSTerm.TerminalSession]::IsRefusal($said, "readscript`r")) "taken for a refusal: $said"
    }
}
