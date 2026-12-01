# Dot-sourced by Run-DeviceTests.ps1 (it uses that script's Test-Case and asserts): ssh's "host identification has
# changed" warning, and forgetting the old key with ssh-keygen.
Write-Host "`nChanged host key" -ForegroundColor Yellow

. (Join-Path $root 'src\HostKeyChange.ps1')

Test-Case 'changed host key: ssh''s real warning is read (host, key type, new fingerprint, where the old key is)' {
    # The text is what OpenSSH 10.2 printed against a server whose key had been replaced (the path is a Windows one).
    $text = Get-Content -Raw (Join-Path $PSScriptRoot 'hostkey-changed.txt')
    $i = ConvertFrom-PSTermHostKeyChangedError -Text $text
    Assert-True ($null -ne $i) 'not recognised'
    Assert-Equal '[192.168.1.9]:2222' $i.Pattern
    Assert-Equal 'ED25519' $i.KeyType
    Assert-Equal 'SHA256:naCbX6iO3q7bXDfXiTBnMSQWrewZ+GxelSnL/a9SPwc' $i.NewFingerprint 'the full stop after the fingerprint is not part of it'
    Assert-Equal 'C:\Users\someone/.ssh/known_hosts' $i.File
    Assert-Equal 1 $i.Line
}
Test-Case 'changed host key: other text is not mistaken for it, and the last warning wins' {
    Assert-True ($null -eq (ConvertFrom-PSTermHostKeyChangedError -Text "Permission denied (publickey,password).")) 'an ordinary failure'
    Assert-True ($null -eq (ConvertFrom-PSTermHostKeyChangedError -Text '')) 'empty'
    $text = Get-Content -Raw (Join-Path $PSScriptRoot 'hostkey-changed.txt')
    $twice = $text.Replace('192.168.1.9', '10.9.9.9') + "`r`n" + $text
    Assert-Equal '[192.168.1.9]:2222' (ConvertFrom-PSTermHostKeyChangedError -Text $twice).Pattern
}
Test-Case 'changed host key: only a plain host name or address goes to ssh-keygen' {
    foreach ($ok in '[10.0.0.1]:2222', 'sw1.example.com', '10.0.0.1', '2001:db8::1', 'sw_1-a') { Assert-True (Test-PSTermKnownHostsPattern -Pattern $ok) "refused: $ok" }
    foreach ($bad in '', '*', '-o ProxyCommand=x', 'a b', 'host;calc', '[10.0.0.1', '*.example.com', '!host') { Assert-True (-not (Test-PSTermKnownHostsPattern -Pattern $bad)) "accepted: $bad" }
    Assert-Equal '10.0.0.1' (Get-PSTermKnownHostsPattern -HostName '10.0.0.1' -Port 22)
    Assert-Equal '[10.0.0.1]:2222' (Get-PSTermKnownHostsPattern -HostName '10.0.0.1' -Port 2222)
}
Test-Case 'changed host key: the remembered key is listed and removed with ssh-keygen, other hosts stay' {
    $keygen = Get-PSTermKeygenPath
    if (-not $keygen) { Write-Host '        (no ssh-keygen here, skipped)' -ForegroundColor DarkGray; return }
    $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('psterm-hk-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $keys = @()
        foreach ($n in 'a', 'b') {
            $r = Invoke-PSTermKeygen -Keygen $keygen -Arguments @('-q', '-t', 'ed25519', '-N', '', '-f', (Join-Path $dir "k$n"))
            Assert-Equal 0 $r.ExitCode $r.Text
            $keys += (Get-Content -Raw (Join-Path $dir "k$n.pub")).Trim() -replace '\s+\S+$', ''    # type and key, no comment
        }
        $file = Join-Path $dir 'known_hosts'
        [System.IO.File]::WriteAllText($file, ("[192.0.2.5]:2222 $($keys[0])`n198.51.100.9 $($keys[1])`n"))
        $print = (Invoke-PSTermKeygen -Keygen $keygen -Arguments @('-l', '-f', (Join-Path $dir 'ka.pub'))).Text
        $fp = ($print -split '\s+')[1]

        $found = @(Get-PSTermKnownHostKey -Pattern '[192.0.2.5]:2222' -File $file)
        Assert-Equal 1 $found.Count
        Assert-Equal $fp $found[0].Fingerprint
        Assert-Equal 'ED25519' $found[0].KeyType
        Assert-Equal 0 @(Get-PSTermKnownHostKey -Pattern '192.0.2.5' -File $file).Count 'port 22 is another entry'

        $removed = Remove-PSTermKnownHostKey -Pattern '[192.0.2.5]:2222' -File $file
        Assert-True $removed.Removed $removed.Text
        Assert-Equal 0 @(Get-PSTermKnownHostKey -Pattern '[192.0.2.5]:2222' -File $file).Count 'still there'
        Assert-Equal 1 @(Get-PSTermKnownHostKey -Pattern '198.51.100.9' -File $file).Count 'another host was touched'
        Assert-True (Test-Path "$file.old") 'no backup of the old list'
        Assert-True (-not (Remove-PSTermKnownHostKey -Pattern '[192.0.2.5]:2222' -File $file).Removed) 'removing nothing is reported as removed'
        Assert-True (-not (Remove-PSTermKnownHostKey -Pattern '*' -File $file).Removed) 'a wildcard was passed on'
    }
    finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
}
