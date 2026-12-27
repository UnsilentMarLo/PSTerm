# Host keys per connection, {folder} in log paths, password prompts, new output for screen readers,
# and what is said about a serial adapter. Dot-sourced by Run-DeviceTests.ps1.

Write-Host "`nA host key of the connection's own" -ForegroundColor Yellow

Test-Case 'own host key: off by default; on, ssh is told the alias of this connection; an alias typed by hand wins' {
    $p = New-PSTermProfile -Name 'a' -Type 'SSH'
    $p.ssh.host = '192.0.2.1'
    Assert-True (-not $p.ssh.ownHostKey) 'on by default'
    Assert-True (-not (@((New-PSTermSshOptions -Profile $p).ExtraOptions) -match 'HostKeyAlias|CheckHostIP')) 'added without being asked'
    $p.ssh.ownHostKey = $true
    $options = New-PSTermSshOptions -Profile $p
    Assert-Equal "psterm-$($p.id)" ([PSTerm.Backends.SshArguments]::HostKeyAliasIn($options.ExtraOptions))
    Assert-True ($options.ExtraOptions -contains 'CheckHostIP=no') 'an older ssh would note the key under the address too'
    $p.ssh.extraOptions = @('HostKeyAlias=customer-a')
    $options = New-PSTermSshOptions -Profile $p
    Assert-Equal 1 @(@($options.ExtraOptions) -match 'HostKeyAlias').Count
    Assert-Equal 'customer-a' ([PSTerm.Backends.SshArguments]::HostKeyAliasIn($options.ExtraOptions))
    foreach ($text in 'HostKeyAlias customer-a', 'hostkeyalias = "customer-a"') { Assert-Equal 'customer-a' ([PSTerm.Backends.SshArguments]::HostKeyAliasIn([string[]]@($text))) }
}

Test-Case 'own host key: a key remembered under the alias is found without asking the host' {
    if (-not (Get-Command ssh-keygen -ErrorAction SilentlyContinue)) { Write-Host '        (no ssh-keygen here, skipped)' -ForegroundColor DarkGray; return }
    $file = Join-Path ([IO.Path]::GetTempPath()) ('psterm-alias-' + [guid]::NewGuid().ToString('N'))
    try {
        $blob = [byte[]](@(0, 0, 0, 11) + [Text.Encoding]::ASCII.GetBytes('ssh-ed25519') + @(0, 0, 0, 32) + (1..32))
        $p = New-PSTermProfile -Name 'a' -Type 'SSH'
        $p.ssh.host = '192.0.2.1'
        $p.ssh.ownHostKey = $true
        [IO.File]::WriteAllText($file, "psterm-$($p.id) ssh-ed25519 $([Convert]::ToBase64String($blob))`n")
        $p.ssh.extraOptions = @("UserKnownHostsFile=`"$file`"")
        $probe = [PSTerm.Automation.HostKeyProbe]::Start((New-PSTermSshOptions -Profile $p -User 'x'))
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        while (-not $probe.Done -and $clock.ElapsedMilliseconds -lt 20000) { Start-Sleep -Milliseconds 50 }
        Assert-True ($probe.Done -and $probe.Known) "done $($probe.Done), known $($probe.Known), $($probe.Error)"
    }
    finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
}

Write-Host "`nLog paths, password prompts and screen readers" -ForegroundColor Yellow

Test-Case '{folder} becomes the folders of the connection, cannot climb out, and leaves no empty part' {
    $tokens = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    $tokens['name'] = 'sw1'
    $sep = [IO.Path]::DirectorySeparatorChar
    foreach ($case in @(@('Acme/Berlin', "Logs\Acme${sep}Berlin\sw1.log"), @('', 'Logs\sw1.log'), @('..\..\x', "Logs\_${sep}_${sep}x\sw1.log"), @('C:\temp', "Logs\C_${sep}temp\sw1.log"), @('//a//', 'Logs\a\sw1.log'))) {
        $tokens['folder'] = $case[0]
        $path = [PSTerm.Io.SessionLogger]::ExpandTemplate('Logs\{folder}\{name}.log', $tokens)
        Assert-Equal $case[1] $path "for '$($case[0])'"
        Assert-True ($path -notmatch '(^|[\\/])\.\.([\\/]|$)' -and $path -notmatch ':') "path: $path"
    }
    # What a tab does: the logger makes the folders and the file, in a folder only this test uses.
    $box = Join-Path ([IO.Path]::GetTempPath()) ('psterm-logtest-' + [guid]::NewGuid().ToString('N'))
    $p = New-PSTermProfile -Name 'sw1' -Type 'SSH'
    $p.folder = 'Acme/Berlin'
    $p.logging.enabled = $true
    $p.logging.pathTemplate = Join-Path $box '{folder}\{name}.log'
    $logger = New-PSTermLogger -Profile $p -Root $root
    try { Assert-Equal (Join-Path $box 'Acme\Berlin\sw1.log') $logger.Path }
    finally {
        $logger.Dispose()
        # Only what was just made, and a folder goes only when it is empty (Directory.Delete refuses otherwise).
        [IO.File]::Delete((Join-Path $box 'Acme\Berlin\sw1.log'))
        foreach ($made in (Join-Path $box 'Acme\Berlin'), (Join-Path $box 'Acme'), $box) { [IO.Directory]::Delete($made) }
    }
}

Test-Case 'password prompts are recognised, and other lines are not' {
    foreach ($line in 'Password:', 'Enter password: ', 'lab@sw1''s password: ', 'Password: ****', 'Enter passphrase for key ''x'':', 'Enable secret:') {
        Assert-True ([PSTerm.Io.SessionLogger]::IsPasswordPrompt($line)) "not recognised: $line"
    }
    foreach ($line in 'sw1#', 'sw1# show password policy', 'password encryption is on', 'sw1(config)# ') {
        Assert-True (-not [PSTerm.Io.SessionLogger]::IsPasswordPrompt($line)) "taken for one: $line"
    }
}

Test-Case 'screen readers: the terminal is protected at a password prompt, and new output leaves prompts for passwords out' {
    $term = New-Object PSTerm.Render.TerminalControl
    try {
        $term.Terminal.Write("sw1# ")
        Assert-True (-not $term.AtPasswordPrompt()) 'a command prompt'
        Assert-True ((([int]$term.AccessibilityObject.State) -band [int][System.Windows.Forms.AccessibleStates]::Protected) -eq 0) 'protected at a command prompt'
        $null = $term.TakeNewOutput()
        $term.Terminal.Write("enable`r`nPassword: ")
        Assert-True $term.AtPasswordPrompt() 'the password prompt was not seen'
        Assert-True ((([int]$term.AccessibilityObject.State) -band [int][System.Windows.Forms.AccessibleStates]::Protected) -ne 0) 'not protected'
        $term.Terminal.Write("`r`nsw1# show clock`r`n10:00:00 UTC`r`nsw1# ")
        $said = $term.TakeNewOutput()
        Assert-True ($said -match '10:00:00 UTC') "said: $said"
        Assert-True ($said -notmatch 'Password') "a password line was said: $said"
        Assert-Equal '' ($term.TakeNewOutput())
        $term.Terminal.Write("`r`n" + (([char[]]('x' * 4000)) -join ''))
        Assert-True ($term.TakeNewOutput().Length -le 1500) 'more than one breath of text'
    }
    finally { $term.Dispose() }
}

Test-Case 'screen readers: nothing runs while announcing is off' {
    $term = New-Object PSTerm.Render.TerminalControl
    try {
        $timer = [PSTerm.Render.TerminalControl].GetField('_announceTimer', [System.Reflection.BindingFlags]'Instance,NonPublic')
        Assert-True (-not $term.AnnounceOutput -and $null -eq $timer.GetValue($term)) 'on by default'
        $term.AnnounceOutput = $true
        Assert-True ($null -ne $timer.GetValue($term)) 'no timer while on'
        $term.AnnounceOutput = $false
        Assert-True ($null -eq $timer.GetValue($term)) 'the timer stays'
    }
    finally { $term.Dispose() }
}

Write-Host "`nSerial adapters" -ForegroundColor Yellow

Test-Case 'an adapter without a driver, turned off, or with a refused Prolific chip is explained; working and unrelated devices are not' {
    $judge = { param($name, $id, $code, $port) [PSTerm.Interop.SerialAdapters]::Judge($name, $id, $code, $port) }
    $p = & $judge 'USB-Serial Controller D' 'USB\VID_067B&PID_2303&REV_0400' 28 $false
    Assert-True ($p.Message -match 'no driver') $p.Message
    $p = & $judge 'PL2303HXA PHASED OUT SINCE 2012. PLEASE CONTACT YOUR SUPPLIER. (COM4)' 'USB\VID_067B&PID_2303' 0 $true
    Assert-True ($p.Message -match 'Prolific') $p.Message
    $p = & $judge 'Prolific USB-to-Serial Comm Port (COM5)' 'USB\VID_067B&PID_2303' 10 $true
    Assert-True ($p.Message -match 'code 10' -and $p.Message -match '3\.x') $p.Message
    $p = & $judge 'USB Serial Port (COM3)' 'FTDIBUS\VID_0403+PID_6001' 22 $true
    Assert-True ($p.Message -match 'turned off') $p.Message
    $p = & $judge '' 'USB\VID_10C4&PID_EA60' 43 $false
    Assert-True ($p.Message -match 'code 43') $p.Message
    Assert-True ($null -eq (& $judge 'USB Serial Port (COM3)' 'USB\VID_0403&PID_6001' 0 $true)) 'a working adapter'
    Assert-True ($null -eq (& $judge 'Unknown USB Device (Device Descriptor Request Failed)' 'USB\VID_0000&PID_0002' 43 $false)) 'not a serial adapter'
    Assert-True ($null -eq (& $judge 'Communications Port (COM1)' 'ACPI\PNP0501' 22 $true)) 'a built-in port turned off on purpose'
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $query = [PSTerm.Interop.SerialAdapterQuery]::Start()
    Assert-True ($clock.ElapsedMilliseconds -lt 500) 'starting the look waits'
    while (-not $query.Done -and $clock.ElapsedMilliseconds -lt 15000) { Start-Sleep -Milliseconds 20 }
    Assert-True $query.Done 'the look never ended'
}

Write-Host "`nSecrets of other makers" -ForegroundColor Yellow

Test-Case 'masking leaves no secret of FortiOS, AOS-CX, Huawei, RouterOS or Junos in a saved configuration' {
    . (Join-Path $root 'src\Compliance.ps1')
    $in = @(
        'set password ENC SH2sEcReT01==', 'set psksecret ENC sEcReT02', 'set passwd "sEcReT 03"',
        'set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----', 'sEcReT04MIIFDjBA', '-----END ENCRYPTED PRIVATE KEY-----"', '#private-encryption-key=sEcReT05',
        'user admin group administrators password ciphertext AQBapsEcReT06', 'radius-server host 192.0.2.1 key ciphertext sEcReT07', 'snmpv3 user ops auth sha auth-pass ciphertext sEcReT08 priv aes priv-pass ciphertext sEcReT09',
        ' local-user admin password irreversible-cipher $1a$sEcReT10', ' snmp-agent community read cipher %^%#sEcReT11%^%#', ' snmp-agent community write sEcReT12', ' set authentication password cipher %^%#sEcReT13%^%#',
        '/ppp secret add name=vpn password=sEcReT14 service=l2tp', 'add authentication-types=wpa2-psk wpa2-pre-shared-key="sEcReT 15"', 'set private-key="sEcReT16" listen-port=13231', 'add name=x passwo\', '    rd=sEcReT17',
        'set system root-authentication encrypted-password "$6$sEcReT18"', 'set security ike policy p1 pre-shared-key ascii-text "$9$sEcReT19"'
    )
    $out = @(Protect-PSTermConfigText -Line $in)
    Assert-True (-not (($out -join "`n") -cmatch 'sEcReT|MIIFD')) (@($out | Where-Object { $_ -cmatch 'sEcReT|MIIFD' }) -join ' / ')
    Assert-True ($out -contains 'set password ENC <removed>') ($out -join ' / ')
    Assert-True ($out -contains '/ppp secret add name=vpn password=<removed> service=l2tp') ($out -join ' / ')
    $keep = @('set hostname "FGT"', 'add name=bridge1 comment="no secrets \', '    here"', 'set private-key-rotation enable', 'password-policy min-length 8')
    Assert-Equal ($keep -join '|') (@(Protect-PSTermConfigText -Line $keep) -join '|')
}
