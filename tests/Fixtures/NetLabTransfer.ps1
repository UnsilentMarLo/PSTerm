# Dot-sourced by Run-NetLabTests.ps1 inside its main try block (it uses that script's helpers).
#
# XMODEM and YMODEM against lrzsz (sx, sb, rx, rb), an independent implementation, over Telnet in
# binary mode. The container needs the package lrzsz and a user "xfer" (password lab) with a bash
# shell (tests\Lab\README.md).
Write-Host "`nFile transfer against lrzsz (XMODEM, YMODEM)" -ForegroundColor Yellow
function Open-ShellTerminal {
    $p = New-PSTermProfile -Name 'netlab shell' -Type 'Telnet'; $p.telnet.host = $Address
    $term = New-Object PSTerm.Render.TerminalControl
    $frm = New-Object System.Windows.Forms.Form; $frm.Width = 1000; $frm.Height = 700; $frm.Controls.Add($term); $term.Dock = 'Fill'; $frm.Show(); Pump 200
    $backend = New-PSTermBackend -Profile $p -Cols $term.Cols -Rows $term.Rows -User 'xfer'
    $decoder = New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)
    $session = New-Object PSTerm.TerminalSession($backend, $term, $term.Terminal, $decoder)
    $session.SynchronizingObject = $term
    $session.Connect()
    $c = [pscustomobject]@{ Form = $frm; Term = $term; Session = $session }
    Assert-True (Wait-ForText $term 'login:') 'no login prompt from telnetd'
    $c.Session.Send("xfer`r"); Assert-True (Wait-ForText $c.Term 'Password:') 'no password prompt'
    $c.Session.Send("lab`r"); Assert-True (Wait-ForText $c.Term 'xfer@\S+:~\$\s*$') 'no shell prompt for xfer (is the user xfer set up?)'
    $c.Session.Send("cd /tmp; clear`r"); Pump 500
    $c
}
function Wait-TransferJob($job, [int]$Ms = 90000) {
    $end = [DateTime]::UtcNow.AddMilliseconds($Ms)
    while (-not $job.Done -and [DateTime]::UtcNow -lt $end) { Pump 100 }
    Assert-True $job.Done 'the transfer did not finish'
    $job.Result
}
function New-RandomFile([string]$Name, [int]$Length) {
    $b = New-Object byte[] $Length; (New-Object System.Random(42)).NextBytes($b)
    # every byte value, in a row, so that Telnet's 0xFF and a bare CR are exercised
    for ($i = 0; $i -lt [Math]::Min(512, $Length); $i++) { $b[$i] = [byte]($i % 256) }
    $path = Join-Path $sandbox $Name; [System.IO.File]::WriteAllBytes($path, $b); $path
}
function Get-FileSha([string]$Path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant() }
function Send-ToContainer($c, [string]$LocalPath, [string]$RemotePath) {
    # Puts the same bytes on the container through the terminal (base64 in a here-string-free single line).
    $b64 = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($LocalPath))
    $c.Session.Send("echo '$b64' | base64 -d > $RemotePath; sha256sum $RemotePath | cut -c1-64`r")
    Assert-True (Wait-ForText $c.Term (Get-FileSha $LocalPath) 30000) 'the container did not get the file'
}

Test-Case 'XMODEM-1K to lrzsz: a file with every byte value arrives bit for bit' {
    $c = Open-ShellTerminal
    try {
        $path = New-RandomFile 'x-to.bin' 20480
        $c.Session.Send("rm -f x-to.bin; rx x-to.bin`r"); Pump 1500
        $job = [PSTerm.Transfer.TransferJob]::StartSend($c.Session, 'xmodem-1k', $path, (New-Object PSTerm.Transfer.TransferOptions))
        $r = Wait-TransferJob $job
        Assert-True $r.Success "send failed: $($r.Error)"
        Pump 1500; $c.Session.Send("`r"); Pump 500
        $c.Session.Send("sha256sum x-to.bin | cut -c1-64`r")
        Assert-True (Wait-ForText $c.Term (Get-FileSha $path)) 'the file on the container is different'
    }
    finally { Close-Terminal $c }
}
Test-Case 'XMODEM (128-byte blocks) to lrzsz' {
    $c = Open-ShellTerminal
    try {
        $path = New-RandomFile 'x128-to.bin' 6144
        $c.Session.Send("rm -f x128-to.bin; rx x128-to.bin`r"); Pump 1500
        $job = [PSTerm.Transfer.TransferJob]::StartSend($c.Session, 'xmodem', $path, (New-Object PSTerm.Transfer.TransferOptions))
        $r = Wait-TransferJob $job
        Assert-True $r.Success "send failed: $($r.Error)"
        Pump 1500; $c.Session.Send("`r"); Pump 500
        $c.Session.Send("sha256sum x128-to.bin | cut -c1-64`r")
        Assert-True (Wait-ForText $c.Term (Get-FileSha $path)) 'the file on the container is different'
    }
    finally { Close-Terminal $c }
}
Test-Case 'XMODEM from lrzsz: PSTerm receives the file' {
    $c = Open-ShellTerminal
    try {
        $path = New-RandomFile 'x-from-src.bin' 10240
        Send-ToContainer $c $path 'x-from.bin'
        $c.Session.Send("sx -k x-from.bin`r"); Pump 1500
        $out = Join-Path $sandbox 'x-from-out.bin'
        $job = [PSTerm.Transfer.TransferJob]::StartReceive($c.Session, 'xmodem', $out, $true, (New-Object PSTerm.Transfer.TransferOptions))
        $r = Wait-TransferJob $job
        Assert-True $r.Success "receive failed: $($r.Error)"
        Assert-True ((Get-FileSha $out) -eq (Get-FileSha $path)) 'the received file differs'
    }
    finally { Close-Terminal $c }
}
Test-Case 'YMODEM to lrzsz: name and exact length survive' {
    $c = Open-ShellTerminal
    try {
        $path = New-RandomFile 'y-to.bin' 7777
        $c.Session.Send("mkdir -p ytest; rm -f ytest/*; cd ytest; rb; cd ..`r"); Pump 1500
        $job = [PSTerm.Transfer.TransferJob]::StartSend($c.Session, 'ymodem', $path, (New-Object PSTerm.Transfer.TransferOptions))
        $r = Wait-TransferJob $job
        Assert-True $r.Success "send failed: $($r.Error)"
        Pump 1500; $c.Session.Send("`r"); Pump 500
        $c.Session.Send("stat -c '%s %n' ytest/y-to.bin; sha256sum ytest/y-to.bin | cut -c1-64`r")
        Assert-True (Wait-ForText $c.Term '7777 ytest/y-to.bin') 'name or length wrong on the container'
        Assert-True (Wait-ForText $c.Term (Get-FileSha $path)) 'the file on the container is different'
    }
    finally { Close-Terminal $c }
}
Test-Case 'YMODEM from lrzsz: PSTerm receives the file under the name the sender gave' {
    $c = Open-ShellTerminal
    try {
        $path = New-RandomFile 'y-from-src.bin' 5000
        $c.Session.Send("mkdir -p ysrc; cd ysrc`r"); Pump 300
        Send-ToContainer $c $path 'from-container.bin'
        $c.Session.Send("sb from-container.bin`r"); Pump 1500
        $dir = Join-Path $sandbox 'yout'; New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $job = [PSTerm.Transfer.TransferJob]::StartReceive($c.Session, 'ymodem', $dir, $true, (New-Object PSTerm.Transfer.TransferOptions))
        $r = Wait-TransferJob $job
        Assert-True $r.Success "receive failed: $($r.Error)"
        $got = Join-Path $dir 'from-container.bin'
        Assert-True (Test-Path -LiteralPath $got) "no file $got (files: $(@($r.Files) -join ', '))"
        Assert-True ((Get-FileSha $got) -eq (Get-FileSha $path)) 'the received file differs'
    }
    finally { Close-Terminal $c }
}
Test-Case 'after a transfer the keyboard and the screen work again; what is typed during one never reaches the line' {
    $c = Open-ShellTerminal
    try {
        $path = New-RandomFile 'k.bin' 3000
        $c.Session.Send("rm -f k.bin; rx k.bin`r"); Pump 1500
        $job = [PSTerm.Transfer.TransferJob]::StartSend($c.Session, 'xmodem', $path, (New-Object PSTerm.Transfer.TransferOptions))
        Assert-True $c.Session.TransferActive 'the line was not taken for the transfer'
        $c.Session.Send("echo SHOULD-NOT-ARRIVE`r")
        [void](Wait-TransferJob $job)
        Assert-True (-not $c.Session.TransferActive) 'the line was not given back'
        Pump 1500; $c.Session.Send("`r"); Pump 400
        $c.Session.Send("echo back-again-$(1+1)`r")
        Assert-True (Wait-ForText $c.Term 'back-again-2') 'the terminal did not work after the transfer'
        Assert-True ((Get-ScreenText $c.Term) -notmatch 'SHOULD-NOT-ARRIVE') 'typing reached the line during the transfer'
    }
    finally { Close-Terminal $c }
}
