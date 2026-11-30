# Dot-sourced by Run-DeviceTests.ps1 (it uses that script's Test-Case and asserts): reading ssh's "no matching algorithm"
# message and working out what to allow. The wording is OpenSSH's own (kex.c).
Write-Host "`nSSH negotiation help (no matching key exchange / host key / cipher / MAC)" -ForegroundColor Yellow

. (Join-Path $root 'src\SshNegotiation.ps1')

Test-Case 'ssh negotiation: the four kinds of message are read, with what the device offers' {
    $kex = ConvertFrom-PSTermSshNegotiationError "Unable to negotiate with 192.0.2.1 port 22: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1,diffie-hellman-group14-sha1`r`n"
    Assert-True ($kex.Kind -eq 'kex' -and $kex.Option -eq 'KexAlgorithms' -and $kex.Address -eq '192.0.2.1' -and $kex.Port -eq 22) "kex: $($kex | Out-String)"
    Assert-Equal 'diffie-hellman-group1-sha1|diffie-hellman-group14-sha1' ($kex.Offer -join '|')
    $hk = ConvertFrom-PSTermSshNegotiationError 'Unable to negotiate with 10.1.1.1 port 2222: no matching host key type found. Their offer: ssh-rsa,ssh-dss'
    Assert-True ($hk.Kind -eq 'hostkey' -and $hk.Option -eq 'HostKeyAlgorithms' -and $hk.Port -eq 2222) 'host key'
    $ci = ConvertFrom-PSTermSshNegotiationError 'Unable to negotiate with 10.1.1.1 port 22: no matching cipher found. Their offer: aes128-cbc,3des-cbc'
    Assert-True ($ci.Kind -eq 'cipher' -and $ci.Option -eq 'Ciphers') 'cipher'
    $mac = ConvertFrom-PSTermSshNegotiationError 'Unable to negotiate with fe80::1%eth0 port 22: no matching MAC found. Their offer: hmac-sha1,hmac-md5'
    Assert-True ($mac.Kind -eq 'mac' -and $mac.Option -eq 'MACs' -and $mac.Offer.Count -eq 2) 'mac'
}
Test-Case 'ssh negotiation: other text, and the message among other lines, are handled' {
    Assert-True ($null -eq (ConvertFrom-PSTermSshNegotiationError 'Permission denied (publickey).')) 'a login failure is not a negotiation failure'
    Assert-True ($null -eq (ConvertFrom-PSTermSshNegotiationError '')) 'empty text'
    $text = "Warning: Permanently added '10.0.0.5' (RSA) to the list of known hosts.`r`nUnable to negotiate with 10.0.0.5 port 22: no matching key exchange method found. Their offer: diffie-hellman-group-exchange-sha1`r`nConnection closed`r`n"
    $e = ConvertFrom-PSTermSshNegotiationError $text
    Assert-Equal 'diffie-hellman-group-exchange-sha1' ($e.Offer -join '|')
}
Test-Case 'ssh negotiation: only what this ssh still has is allowed, the rest is reported, weak ones are named' {
    $e = ConvertFrom-PSTermSshNegotiationError 'Unable to negotiate with 10.0.0.5 port 22: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,curve25519-sha256'
    $fix = Get-PSTermSshNegotiationFix -ErrorInfo $e -Supported @('curve25519-sha256', 'diffie-hellman-group14-sha1', 'ecdh-sha2-nistp256')
    Assert-True $fix.Fixable 'it should be fixable'
    Assert-Equal 'KexAlgorithms=+diffie-hellman-group14-sha1,curve25519-sha256' $fix.Option
    Assert-Equal 'diffie-hellman-group1-sha1' ($fix.Missing -join '|')
    Assert-Equal 'diffie-hellman-group14-sha1' ($fix.Weak -join '|')
    $strict = ConvertFrom-PSTermSshNegotiationError 'Unable to negotiate with 192.0.2.9 port 2222: no matching key exchange method found. Their offer: diffie-hellman-group14-sha1,kex-strict-s-v00@openssh.com'
    $f2 = Get-PSTermSshNegotiationFix -ErrorInfo $strict -Supported @('diffie-hellman-group14-sha1')
    Assert-True ($f2.Fixable -and $f2.Missing.Count -eq 0 -and $f2.Option -eq 'KexAlgorithms=+diffie-hellman-group14-sha1') "the marker was taken for an algorithm: $($f2 | Out-String)"
    $none = Get-PSTermSshNegotiationFix -ErrorInfo $e -Supported @('ecdh-sha2-nistp256')
    Assert-True (-not $none.Fixable -and $none.Option -eq '') 'nothing in common must not give an option'
    $empty = Get-PSTermSshNegotiationFix -ErrorInfo $e -Supported @()
    Assert-True (-not $empty.Fixable) 'no ssh at all'
}
Test-Case 'ssh negotiation: old algorithms are weak, modern ones are not' {
    foreach ($w in 'diffie-hellman-group1-sha1', 'diffie-hellman-group-exchange-sha1', 'ssh-dss', 'ssh-rsa', 'aes128-cbc', '3des-cbc', 'hmac-sha1', 'hmac-md5') { Assert-True (Test-PSTermSshAlgorithmWeak $w) "$w should be weak" }
    foreach ($ok in 'curve25519-sha256', 'diffie-hellman-group14-sha256', 'ecdh-sha2-nistp256', 'rsa-sha2-256', 'ssh-ed25519', 'aes256-ctr', 'aes128-gcm@openssh.com', 'hmac-sha2-256', 'hmac-sha2-256-etm@openssh.com') {
        Assert-True (-not (Test-PSTermSshAlgorithmWeak $ok)) "$ok should not be weak"
    }
}
Test-Case 'ssh negotiation: an allowed list joins what the connection already has, and asking twice changes nothing' {
    $p = New-PSTermProfile -Name 'old-switch' -Type 'SSH'
    Assert-True (Add-PSTermSshOption -Profile $p -Option 'KexAlgorithms=+diffie-hellman-group14-sha1') 'the first one is new'
    Assert-True (-not (Add-PSTermSshOption -Profile $p -Option 'KexAlgorithms=+diffie-hellman-group14-sha1')) 'the same again is not a change'
    Assert-True (Add-PSTermSshOption -Profile $p -Option 'KexAlgorithms=+diffie-hellman-group1-sha1') 'another one joins'
    Assert-True (Add-PSTermSshOption -Profile $p -Option 'Ciphers=+aes128-cbc') 'another option'
    $opts = @($p.ssh.extraOptions)
    Assert-Equal 2 $opts.Count 'one line per option'
    Assert-Equal 'KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1' $opts[0]
    $threw = $false
    try { [void](Add-PSTermSshOption -Profile $p -Option 'ProxyCommand=calc') } catch { $threw = $true }
    Assert-True $threw 'only "+" lists of algorithms may be added this way'
}
Test-Case 'ssh negotiation: the installed ssh can say what it supports and which version it is' {
    $ssh = [PSTerm.Backends.ConPtyCommands]::FindSsh()
    if (-not $ssh) { return }
    $kex = @(Get-PSTermSshSupportedAlgorithms -Kind kex)
    Assert-True ($kex.Count -gt 3) "kex algorithms: $($kex.Count)"
    Assert-True ($kex -contains 'curve25519-sha256') 'no curve25519'
    Assert-True ((Get-PSTermSshVersion) -match 'ssh') 'no version'
}

Test-Case 'advanced ssh: extra options split into the algorithm fields and the rest, and join back without losing a line' {
    $options = @('KexAlgorithms=+diffie-hellman-group14-sha1', 'StrictHostKeyChecking=ask', 'ciphers +aes128-cbc', 'Ciphers=3des-cbc', 'IdentityAgent=none')
    $s = Split-PSTermSshOptions -Options $options
    Assert-Equal '+diffie-hellman-group14-sha1' $s.Algorithms['KexAlgorithms']
    Assert-Equal '+aes128-cbc' $s.Algorithms['Ciphers'] 'the key is found whatever its case, and the "Key value" form is read'
    Assert-Equal 3 @($s.Other).Count (@($s.Other) -join ' | ')
    Assert-True (@($s.Other) -contains 'Ciphers=3des-cbc') 'a second Ciphers line was dropped'
    $back = @(Join-PSTermSshOptions -Algorithms $s.Algorithms -Other $s.Other)
    Assert-Equal 5 $back.Count
    Assert-Equal 'KexAlgorithms=+diffie-hellman-group14-sha1' $back[0]
    Assert-Equal 0 @(Join-PSTermSshOptions -Algorithms @{ Ciphers = '  ' } -Other @('', '  ')).Count 'empty fields make no option'
    Assert-Equal 0 @((Split-PSTermSshOptions -Options $null).Other).Count
}
Test-Case 'advanced ssh: a line that would run a program, or is not an option, or has a bad algorithm list, is refused' {
    foreach ($ok in 'KexAlgorithms=+diffie-hellman-group14-sha1', 'IdentityAgent none', 'Ciphers=-3des-cbc', 'HostKeyAlgorithms=^ssh-ed25519,ssh-rsa', 'MACs=hmac-sha2-*', '') {
        Assert-Equal '' (Test-PSTermSshOptionLine -Line $ok) "refused: $ok"
    }
    foreach ($bad in 'ProxyCommand=calc.exe', 'localcommand calc', 'PermitLocalCommand=yes', 'KnownHostsCommand x', 'Compression', '=nothing', 'Ciphers=+aes 128', 'KexAlgorithms=;calc') {
        Assert-True ((Test-PSTermSshOptionLine -Line $bad) -ne '') "accepted: $bad"
    }
    Assert-True (Test-PSTermSshAlgorithmList -Value '') 'empty is "not set"'
    Assert-True (-not (Test-PSTermSshAlgorithmList -Value '+a,,b')) 'an empty name'
}
