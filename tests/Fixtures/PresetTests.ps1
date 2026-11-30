# Dot-sourced by Run-PluginTests.ps1 inside its main try block (it uses that script's helpers and fake switch).
Write-Host "`nDevice presets (drivers)" -ForegroundColor Yellow

Test-Case 'the driver list holds Cisco IOS and Cisco ASA, with descriptions' {
    $list = @(Get-PSTermDriverList)
    Assert-True ($list.Name -contains 'cisco-ios' -and $list.Name -contains 'cisco-asa') "drivers: $($list.Name -join ', ')"
    Assert-True ((@($list | Where-Object { $_.Name -eq 'cisco-asa' })[0].Description) -match 'ASA') 'no description'
}
Test-Case 'a connection names a preset; an old connection without the setting is Cisco IOS' {
    $p = New-PSTermProfile -Name 'x'
    Assert-Equal 'cisco-ios' (Get-PSTermProfilePreset $p)
    $p.devicePreset = 'cisco-asa'
    Assert-Equal 'cisco-asa' (Get-PSTermProfilePreset $p)
    $old = [pscustomobject]@{ name = 'old'; type = 'SSH' }
    Assert-Equal 'cisco-ios' (Get-PSTermProfilePreset $old)
    $weird = [pscustomobject]@{ name = 'w'; devicePreset = '..\..\evil' }
    Assert-Equal 'cisco-ios' (Get-PSTermProfilePreset $weird) 'a path was taken for a driver name'
}
Test-Case 'the ASA driver reads ASA prompts, pager, errors and questions as they are' {
    $d = Get-PSTermDriver -Name 'cisco-asa'
    Assert-True ([regex]::IsMatch('asa1/pri/act#', $d.PromptPattern)) 'failover prompt'
    Assert-True ([regex]::IsMatch('asa1(config-network-object)#', $d.ConfigPromptPattern)) 'config prompt'
    Assert-True ([regex]::IsMatch('<--- More --->', $d.PagerPattern)) 'pager'
    Assert-True ([regex]::IsMatch("ERROR: % Invalid input detected at '^' marker.", $d.ErrorPattern)) 'error'
    Assert-True (-not [regex]::IsMatch('INFO: converting fixup protocol', $d.ErrorPattern)) 'information taken for an error'
    Assert-True (-not [regex]::IsMatch('WARNING: This command will not take effect', $d.ErrorPattern)) 'a warning taken for an error'
    Assert-Equal 'terminal pager 0' $d.DisablePagerCommand
    Assert-True ([regex]::IsMatch(': Saved', $d.VolatileConfigPattern) -and [regex]::IsMatch('Cryptochecksum:ab12', $d.VolatileConfigPattern)) 'volatile lines'
    Assert-True (-not [regex]::IsMatch('hostname asa1', $d.VolatileConfigPattern)) 'a stable line taken for a volatile one'
}
Test-Case 'a read-only session of the ASA driver allows looking, including its pager command, and nothing else' {
    $d = Get-PSTermDriver -Name 'cisco-asa'
    $dev = New-Object FakeIosDevice
    $s = New-Object PSTerm.Automation.DeviceSession($dev, $d, [PSTerm.Vt.TerminalEncoding]::Utf8)
    $s.MakeReadOnly()
    foreach ($ok in 'show version', 'terminal pager 0', 'show running-config | include host', 'ping 10.0.0.1') { Assert-True $s.CommandIsReadOnly($ok) "'$ok' was refused" }
    foreach ($no in 'write memory', 'configure terminal', 'reload', 'show run | redirect disk0:x', 'clear conn') { Assert-True (-not $s.CommandIsReadOnly($no)) "'$no' was allowed" }
    $s.Dispose()
}
Test-Case 'a plugin written for Cisco IOS is refused for a device set up as an ASA, with the reason; the others still run' {
    $asa = New-PSTermProfile -Name 'fw-edge' -Type 'Telnet'; $asa.devicePreset = 'cisco-asa'
    $ios = New-PSTermProfile -Name 'lab-core' -Type 'Telnet'
    $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'device-health') -Target @($asa, $ios) -Store $store -Root $sandbox -SessionFactory (New-FactoryText)
    $bad = @($r.Hosts | Where-Object { $_.Target -eq 'fw-edge' })[0]
    Assert-Equal 'Failed' $bad.Status
    Assert-True ($bad.Error -match "written for 'cisco-ios'" -and $bad.Error -match "'cisco-asa'") $bad.Error
    Assert-Equal 'OK' (@($r.Hosts | Where-Object { $_.Target -eq 'lab-core' })[0]).Status
}
Test-Case 'a plugin that works with any device runs on an ASA with the ASA driver' {
    $asa = New-PSTermProfile -Name 'fw-edge' -Type 'Telnet'; $asa.devicePreset = 'cisco-asa'
    $r = Invoke-PSTermPlugin -Plugin (Get-Builtin 'run-commands') -Target @($asa) -Store $store -Root $sandbox -Parameter @{ Commands = 'show version' } -SessionFactory (New-FactoryText)
    Assert-Equal 'OK' $r.Hosts[0].Status $r.Hosts[0].Error
}
