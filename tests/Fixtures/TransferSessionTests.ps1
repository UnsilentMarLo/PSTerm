# Dot-sourced by Run-TransferTests.ps1 inside its main try block (it uses that script's helpers).
Write-Host "`nOn a terminal session" -ForegroundColor Yellow

function New-FakeSession {
    param($Device)
    $term = New-Object PSTerm.Vt.TerminalEmulator(80, 24, 100)
    $sink = New-Object PSTerm.EmulatorSink($term)
    $dec = New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)
    $session = New-Object PSTerm.TerminalSession($Device, $sink, $term, $dec)
    $session.Connect()
    [pscustomobject]@{ Session = $session; Term = $term }
}
function Wait-Job2($job, [int]$Ms = 30000) {
    $end = [DateTime]::UtcNow.AddMilliseconds($Ms)
    while (-not $job.Done -and [DateTime]::UtcNow -lt $end) { Start-Sleep -Milliseconds 50 }
    $job.Result
}
function Get-Screen($term) {
    $s = $term.Screen
    (0..($s.Rows - 1) | ForEach-Object { $s.GetLineText([int]$s.HistoryCount + $_).TrimEnd() }) -join "`n"
}

Test-Case 'a file is sent through a session: the device gets it exactly, the screen stays untouched, typing is ignored meanwhile' {
    $data = New-Data 5000 21
    $dev = New-Object FakeTransferDevice('receive-xmodem', $null, '', '')
    $x = New-FakeSession $dev
    $dev.Emit('device> ')
    Start-Sleep -Milliseconds 200
    $file = Join-Path $sandbox 'send.bin'; [System.IO.File]::WriteAllBytes($file, $data)
    $dev.StartPeer()
    $job = [PSTerm.Transfer.TransferJob]::StartSend($x.Session, 'xmodem-1k', $file, (New-Object PSTerm.Transfer.TransferOptions))
    Assert-True $x.Session.TransferActive 'the line was not taken'
    $x.Session.Send('should not be sent')
    $r = Wait-Job2 $job
    Assert-True $r.Success "send: $($r.Error)"
    $dev.WaitPeer(5000)
    Assert-True $dev.PeerResult.Success "device: $($dev.PeerResult.Error)"
    Assert-True (Same $data $dev.Received[0..4999]) 'the data differs'
    Assert-True (-not $x.Session.TransferActive) 'the line was not given back'
    $dev.Emit("`r`nback`r`n"); Start-Sleep -Milliseconds 300
    $screen = Get-Screen $x.Term
    Assert-True ($screen -match 'back') 'the screen does not work after the transfer'
    Assert-True ($screen -notmatch '[\u0001\u0002\u0015\u0006]') 'protocol bytes reached the screen'
    Assert-Equal 0 $dev.FromHost.Count 'typed text reached the device during the transfer'
    $x.Session.Dispose()
}
Test-Case 'a file is received through a session, and a line that drops half-way leaves no half file behind' {
    $data = New-Data 3000 22
    $file = Join-Path $sandbox 'recv.bin'
    $dev = New-Object FakeTransferDevice('send-xmodem', $data, 'recv.bin', '')
    $x = New-FakeSession $dev
    $dev.StartPeer()
    $job = [PSTerm.Transfer.TransferJob]::StartReceive($x.Session, 'xmodem', $file, $true, (New-Object PSTerm.Transfer.TransferOptions))
    $r = Wait-Job2 $job
    Assert-True $r.Success "receive: $($r.Error)"
    Assert-True (Same $data ([System.IO.File]::ReadAllBytes($file))[0..2999]) 'the data differs'
    $x.Session.Dispose()

    $file2 = Join-Path $sandbox 'recv2.bin'
    [System.IO.File]::WriteAllText($file2, 'ORIGINAL')   # a file this one was to replace
    $dev2 = New-Object FakeTransferDevice('send-xmodem', (New-Data 8000000 5), 'recv2.bin', '')
    $y = New-FakeSession $dev2
    $dev2.StartPeer()
    $job2 = [PSTerm.Transfer.TransferJob]::StartReceive($y.Session, 'xmodem', $file2, $true, (New-Object PSTerm.Transfer.TransferOptions))
    Start-Sleep -Milliseconds 150
    $dev2.Drop()
    $r2 = Wait-Job2 $job2
    Assert-True (-not $r2.Success) 'a dropped line was reported as success'
    Assert-True ($r2.Error -match 'closed|stopped') "error: $($r2.Error)"
    Assert-Equal 'ORIGINAL' ([System.IO.File]::ReadAllText($file2)) 'the file that was to be replaced was destroyed by a failed transfer'
    Assert-True (-not (Test-Path -LiteralPath ($file2 + '.part'))) 'a half file was left behind'
    Assert-True (-not $y.Session.TransferActive) 'the line was not given back after the drop'
    $y.Session.Dispose()
}
Test-Case 'YMODEM through a session: the file arrives whole under the name the device gave' {
    $dir = Join-Path $sandbox 'ysession'; New-Item -ItemType Directory -Path $dir | Out-Null
    $data = New-Data 2500 23
    $dev = New-Object FakeTransferDevice('send-ymodem', $data, 'config.txt', '')
    $x = New-FakeSession $dev
    $dev.StartPeer()
    $job = [PSTerm.Transfer.TransferJob]::StartReceive($x.Session, 'ymodem', $dir, $false, (New-Object PSTerm.Transfer.TransferOptions))
    $r = Wait-Job2 $job
    Assert-True $r.Success "receive: $($r.Error)"
    Assert-Equal 1 @($r.Files).Count
    Assert-True (Same $data ([System.IO.File]::ReadAllBytes((Join-Path $dir 'config.txt')))) 'the file differs'
    $x.Session.Dispose()
}
Test-Case 'a second transfer cannot start while one is running, and cancelling gives the line back' {
    $dev = New-Object FakeTransferDevice('send-xmodem', (New-Data 8000000 9), 'big.bin', '')
    $x = New-FakeSession $dev
    $dev.StartPeer()
    $file = Join-Path $sandbox 'big-out.bin'
    $job = [PSTerm.Transfer.TransferJob]::StartReceive($x.Session, 'xmodem', $file, $true, (New-Object PSTerm.Transfer.TransferOptions))
    $why = $null
    try { [void][PSTerm.Transfer.TransferJob]::StartReceive($x.Session, 'xmodem', (Join-Path $sandbox 'other.bin'), $true, (New-Object PSTerm.Transfer.TransferOptions)) } catch { $why = $_.Exception.Message }
    Assert-True ($why -match 'already running') "second start: $why"
    Start-Sleep -Milliseconds 100
    $job.Cancel()
    $r = Wait-Job2 $job
    Assert-True (-not $r.Success -and $r.Error -match 'Cancelled') "result: $($r.Error)"
    Assert-True (-not $x.Session.TransferActive) 'the line was not given back'
    $x.Session.Dispose()
}
Test-Case 'a transfer is refused for an SSH tab and for no tab at all, with the reason' {
    . (Join-Path (Join-Path (Join-Path $root 'src') 'Ui') 'TransferUi.ps1')
    $ssh = [pscustomobject]@{ Session = (New-Object object); Closed = $false; Profile = [pscustomobject]@{ type = 'SSH' } }
    Assert-True ((Test-PSTermTransferPossible -Tab $ssh) -match 'pseudo-console') 'SSH was accepted'
    Assert-True ((Test-PSTermTransferPossible -Tab $null) -match 'no open connection') 'no tab was accepted'
}
Test-Case 'a serial connection with software flow control is refused (the driver would eat 0x11 and 0x13), one without is allowed' {
    . (Join-Path (Join-Path (Join-Path $root 'src') 'Ui') 'TransferUi.ps1')
    $mk = { param($flow) [pscustomobject]@{ Session = [pscustomobject]@{ TransferActive = $false }; Closed = $false; Profile = [pscustomobject]@{ type = 'Serial'; serial = [pscustomobject]@{ handshake = $flow } } } }
    Assert-True ((Test-PSTermTransferPossible -Tab (& $mk 'XOnXOff')) -match 'XON/XOFF') 'software flow control was accepted'
    Assert-Equal '' (Test-PSTermTransferPossible -Tab (& $mk 'None'))
    Assert-Equal '' (Test-PSTermTransferPossible -Tab (& $mk 'RequestToSend'))
}
