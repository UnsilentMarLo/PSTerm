<#
.SYNOPSIS
    Tests for the TFTP server (src\Core\Tftp), with a client of their own over loopback.

.DESCRIPTION
    Everything listens on 127.0.0.1 on a port the system picks, so nothing is reachable from the network
    and no firewall question comes up.

.EXAMPLE
    powershell -NoProfile -File tests\Run-TftpTests.ps1
#>
[CmdletBinding()]
param([switch]$FailFast)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $root

$core = [PSTerm.Vt.TerminalEmulator].Assembly.Location
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\TftpTestClient.cs')

$script:Passed = 0; $script:Failed = 0
$script:Failures = New-Object System.Collections.Generic.List[string]
function Test-Case {
    param([string]$Name, [scriptblock]$Body)
    try { & $Body; $script:Passed++; Write-Host "  PASS  $Name" -ForegroundColor DarkGreen }
    catch {
        $script:Failed++
        $msg = "  FAIL  $Name`n        $($_.Exception.Message)"
        $script:Failures.Add($msg); Write-Host $msg -ForegroundColor Red
        if ($FailFast) { throw }
    }
}
function Assert-True { param($Condition, [string]$Because = '') if (-not $Condition) { throw "expected true: $Because" } }
function Assert-Equal { param($Expected, $Actual, [string]$Because = '') if ($Expected -ne $Actual) { throw "expected '$Expected' but got '$Actual' $Because" } }
function Get-Hash([byte[]]$Bytes) { $sha = [System.Security.Cryptography.SHA256]::Create(); try { [Convert]::ToBase64String($sha.ComputeHash($Bytes)) } finally { $sha.Dispose() } }
function New-Data([int]$Length, [int]$Seed = 7) { $r = New-Object System.Random($Seed); $b = New-Object byte[] $Length; $r.NextBytes($b); ,$b }

$sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-tftp-" + [guid]::NewGuid().ToString('N'))
$folder = Join-Path $sandbox 'serve'
New-Item -ItemType Directory -Path (Join-Path $folder 'sub') -Force | Out-Null
[System.IO.File]::WriteAllText((Join-Path $sandbox 'outside.txt'), 'secret')

function New-File([string]$Name, [int]$Length, [int]$Seed = 7) {
    $data = New-Data $Length $Seed
    [System.IO.File]::WriteAllBytes((Join-Path $folder $Name), $data)
    ,$data
}
function Start-Server([int]$Port = 0) {
    $s = New-Object PSTerm.Tftp.TftpServer($folder, '127.0.0.1', $Port)
    $s.RetryMilliseconds = 250
    $s.Start()
    $script:servers.Add($s)
    $s
}
function Get-File($Server, [string]$Name, [string[]]$Options = @(), $Faults = $null, [string]$Mode = 'octet') {
    [TftpTestClient]::Get($Server.Port, $Name, $Mode, $Options, $Faults)
}
function New-Faults([hashtable]$Set) { $f = New-Object TftpFaults; foreach ($k in $Set.Keys) { $f.$k = $Set[$k] }; $f }
# The server notes how a transfer ended a moment after the client has its last byte.
function Wait-Entry($Server, [scriptblock]$Where = { $true }, [int]$Seconds = 10) {
    $until = [DateTime]::UtcNow.AddSeconds($Seconds)
    while ($true) {
        $last = @($Server.Snapshot() | Where-Object $Where) | Select-Object -Last 1
        if ($last -and [string]$last.State -ne 'Sending') { return $last }
        if ([DateTime]::UtcNow -gt $until) { throw "no finished entry: $(@($Server.Snapshot() | ForEach-Object { "$($_.FileName) $($_.State) $($_.Message)" }) -join '; ')" }
        Start-Sleep -Milliseconds 20
    }
}

# A transfer whose client has gone away lasts until its retries are used up.
function Wait-Idle($Server) {
    $until = [DateTime]::UtcNow.AddSeconds(15)
    while ($Server.ActiveCount -gt 0 -and [DateTime]::UtcNow -lt $until) { Start-Sleep -Milliseconds 50 }
    Assert-Equal 0 $Server.ActiveCount 'transfers still running'
}

$script:servers = New-Object System.Collections.Generic.List[object]
Write-Host "`nPSTerm TFTP server tests" -ForegroundColor Cyan
Write-Host ("-" * 60)

try {
    $server = Start-Server

    Write-Host "`nSending files" -ForegroundColor Yellow
    foreach ($size in 0, 1, 511, 512, 513, 1024, 100000) {
        Test-Case "$size bytes arrive exactly (no options)" {
            $data = New-File "plain$size.bin" $size
            $r = Get-File $server "plain$size.bin"
            Assert-True $r.Done "error $($r.ErrorCode) $($r.ErrorText)"
            Assert-Equal (Get-Hash $data) (Get-Hash $r.Data)
            Assert-Equal '' $r.Options 'no options were asked for'
            Assert-Equal ([Math]::Floor($size / 512) + 1) $r.Blocks 'a last block shorter than the block size, empty if need be'
            $e = Wait-Entry $server
            Assert-Equal 'Done' ([string]$e.State) $e.Message
            Assert-Equal $size $e.Bytes
            Assert-Equal $size $e.Total
        }
    }
    Test-Case 'blksize, tsize and timeout are agreed and used' {
        $data = New-File 'options.bin' 300000
        $r = Get-File $server 'options.bin' @('blksize', '1468', 'tsize', '0', 'timeout', '2')
        Assert-True $r.Done $r.ErrorText
        Assert-Equal 'blksize=1468;tsize=300000;timeout=2;' $r.Options
        Assert-Equal (Get-Hash $data) (Get-Hash $r.Data)
        Assert-Equal ([Math]::Floor(300000 / 1468) + 1) $r.Blocks
    }
    Test-Case 'option names in capitals, an unknown option and nonsense values are handled' {
        $data = New-File 'odd.bin' 3000
        $r = Get-File $server 'odd.bin' @('BLKSIZE', '1024', 'windowsize', '8', 'timeout', '0', 'tsize', 'abc')
        Assert-True $r.Done $r.ErrorText
        Assert-Equal 'blksize=1024;' $r.Options
        Assert-Equal (Get-Hash $data) (Get-Hash $r.Data)
        $r = Get-File $server 'odd.bin' @('blksize', '4')
        Assert-True $r.Done $r.ErrorText
        Assert-Equal '' $r.Options 'a block size under 8 is not accepted'
    }
    Test-Case 'a block size beyond the largest is answered with the largest' {
        $data = New-File 'huge-block.bin' 200000
        $r = Get-File $server 'huge-block.bin' @('blksize', '100000')
        Assert-True $r.Done "$($r.ErrorCode) $($r.ErrorText)"
        Assert-Equal 'blksize=65464;' $r.Options
        Assert-Equal (Get-Hash $data) (Get-Hash $r.Data)
    }
    Test-Case 'a file over 32 MB: the block number rolls over' {
        $data = New-File 'big.bin' (33 * 1024 * 1024 + 7)
        $r = Get-File $server 'big.bin'
        Assert-True $r.Done "$($r.ErrorCode) $($r.ErrorText), $($r.Blocks) blocks"
        Assert-True ($r.Blocks -gt 65536) "only $($r.Blocks) blocks"
        Assert-Equal $data.Length $r.Data.Length
        Assert-Equal (Get-Hash $data) (Get-Hash $r.Data)
        Assert-Equal 'Done' ([string](Wait-Entry $server).State)
    }
    Test-Case 'netascii turns line ends into CR LF and a lone CR into CR NUL' {
        [System.IO.File]::WriteAllBytes((Join-Path $folder 'text.cfg'), [byte[]](65, 10, 66, 13, 67))
        $r = Get-File $server 'text.cfg' @('tsize', '0') $null 'netascii'
        Assert-True $r.Done $r.ErrorText
        Assert-Equal '65,13,10,66,13,0,67' ($r.Data -join ',')
        Assert-Equal '' $r.Options 'the size is not known for netascii'
    }
    Test-Case 'a file in a sub-folder, with either slash' {
        $data = New-Data 700 3
        [System.IO.File]::WriteAllBytes((Join-Path (Join-Path $folder 'sub') 'inner.bin'), $data)
        foreach ($name in 'sub/inner.bin', 'sub\inner.bin') {
            $r = Get-File $server $name
            Assert-True $r.Done "$name $($r.ErrorText)"
            Assert-Equal (Get-Hash $data) (Get-Hash $r.Data)
        }
    }

    Write-Host "`nLost and stray packets" -ForegroundColor Yellow
    $lossy = New-File 'lossy.bin' 5000 11
    foreach ($case in @(
            @{ Name = 'a lost data block is sent again'; Faults = @{ LoseData = 3 }; Repeated = $true }
            @{ Name = 'a lost acknowledgement: the block is sent again and not kept twice'; Faults = @{ LoseAck = 4 }; Repeated = $true }
            @{ Name = 'a lost acknowledgement of the last block'; Faults = @{ LoseAck = 10 }; Repeated = $true }
            @{ Name = 'a lost answer to the options'; Faults = @{ LoseOackAck = $true }; Repeated = $true; Options = @('blksize', '1024') })) {
        Test-Case $case.Name {
            $r = Get-File $server 'lossy.bin' $(if ($case.ContainsKey('Options')) { $case.Options } else { @() }) (New-Faults $case.Faults)
            Assert-True $r.Done "$($r.ErrorCode) $($r.ErrorText)"
            Assert-Equal (Get-Hash $lossy) (Get-Hash $r.Data)
            $e = Wait-Entry $server
            Assert-Equal 'Done' ([string]$e.State) $e.Message
            Assert-True ($e.Repeated -ge 1) 'nothing was counted as sent again'
        }
    }
    Test-Case 'a doubled acknowledgement does not double the blocks that follow' {
        $r = Get-File $server 'lossy.bin' @() (New-Faults @{ DoubleAck = 2 })
        Assert-True $r.Done $r.ErrorText
        Assert-Equal 10 $r.DataPackets 'every block once'
        Assert-Equal (Get-Hash $lossy) (Get-Hash $r.Data)
    }
    Test-Case 'a packet from another port is told so, and the transfer goes on' {
        $r = Get-File $server 'lossy.bin' @() (New-Faults @{ StrangerAt = 3 })
        Assert-Equal 5 $r.StrangerError 'unknown transfer ID'
        Assert-True $r.Done $r.ErrorText
        Assert-Equal (Get-Hash $lossy) (Get-Hash $r.Data)
    }
    Test-Case 'a device that stops answering is given up after the retries' {
        $server.Retries = 2
        try {
            $r = Get-File $server 'lossy.bin' @() (New-Faults @{ SilentAt = 3 })
            Assert-True (-not $r.Done) 'it cannot have finished'
            $e = Wait-Entry $server
            Assert-Equal 'Failed' ([string]$e.State)
            Assert-True ($e.Message -like 'No answer from the device*') $e.Message
            Assert-Equal 0 $server.ActiveCount
        }
        finally { $server.Retries = 5 }
    }
    Test-Case 'a device that ends the transfer is believed' {
        $r = Get-File $server 'lossy.bin' @() (New-Faults @{ AbortAt = 2 })
        $e = Wait-Entry $server
        Assert-Equal 'Failed' ([string]$e.State)
        Assert-Equal 'The device ended the transfer: no' $e.Message
    }
    Test-Case 'the same request again from the same port starts no second transfer' {
        $c = New-Object TftpTestClient($server.Port)
        try {
            $before = @($server.Snapshot()).Count
            $name = [System.Text.Encoding]::ASCII.GetBytes('lossy.bin')
            $c.Request(1, $name, 'octet', $null)
            $c.Request(1, $name, 'octet', $null)
            $length = 0
            Assert-Equal 3 ($c.Next([ref]$length))
            Start-Sleep -Milliseconds 100
            Assert-Equal ($before + 1) @($server.Snapshot()).Count
        }
        finally { $c.Dispose() }
    }

    Write-Host "`nWhat is refused" -ForegroundColor Yellow
    Test-Case 'a write request is refused and writes nothing' {
        $c = New-Object TftpTestClient($server.Port)
        try {
            $c.Request(2, [System.Text.Encoding]::ASCII.GetBytes('upload.bin'), 'octet', $null)
            $length = 0
            Assert-Equal 5 ($c.Next([ref]$length))
            Assert-Equal 2 $c.BlockNumber 'access violation'
            Assert-Equal 'This server is read-only' ($c.ErrorOf($length))
        }
        finally { $c.Dispose() }
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $folder 'upload.bin'))) 'a file appeared'
        Assert-Equal 'Refused' ([string](Wait-Entry $server).State)
    }
    Test-Case 'mail mode is refused' {
        $r = Get-File $server 'lossy.bin' @() $null 'mail'
        Assert-Equal 4 $r.ErrorCode
    }
    Test-Case 'a missing file says so' {
        $r = Get-File $server 'nothing.bin'
        Assert-Equal 1 $r.ErrorCode
        Assert-Equal 'File not found' $r.ErrorText
        Assert-Equal 'Refused' ([string](Wait-Entry $server).State)
    }
    $hostile = @(
        '..\outside.txt', '../outside.txt', 'sub/../../outside.txt', 'sub\..\..\outside.txt', '..', '.', 'sub/..', './lossy.bin',
        '/etc/passwd', '\windows\win.ini', '\\server\share\file', '//server/share/file', (Join-Path $sandbox 'outside.txt'),
        'C:\Windows\win.ini', 'C:win.ini', 'lossy.bin::$DATA', 'lossy.bin:stream', 'CON', 'nul', 'NUL.txt', 'aux .log', 'com1', 'LPT9.bin',
        "COM$([char]0xB9)", 'sub/CON', 'CONIN$', 'sub//inner.bin', 'sub/', 'lossy.bin.', 'lossy.bin ', 'sub./inner.bin', 'sub /inner.bin',
        '...', '....//outside.txt', '*', 'lossy?.bin', 'lossy<.bin', 'lossy|.bin', '"lossy.bin"', '%2e%2e%2foutside.txt',
        "lossy.bin$([char]1)", "a$([char]10)b", '', 'sub', ('x' * 300), 'lossy.bin/x', 'file:///etc/passwd'
    )
    Test-Case "hostile names get an error and no data ($($hostile.Count) of them)" {
        foreach ($name in $hostile) {
            $r = Get-File $server $name @('tsize', '0', 'blksize', '1024')
            Assert-True ($r.ErrorCode -eq 1 -or $r.ErrorCode -eq 2) "'$name' was answered with $($r.ErrorCode), $($r.DataPackets) data packet(s), options '$($r.Options)'"
            Assert-True ($r.DataPackets -eq 0 -and $r.Options -eq '') "'$name' was given something"
        }
        $r = [TftpTestClient]::GetBytes($server.Port, [byte[]](0xFF, 0xFE, 0x41), 'octet', @(), $null)
        Assert-True ($r.ErrorCode -ge 0 -and $r.DataPackets -eq 0) 'bytes that are not text'
        Assert-True (Get-File $server 'lossy.bin').Done 'the server still serves'
    }
    Test-Case 'the same names are refused before the disk is looked at, or are simply not there' {
        foreach ($name in $hostile) {
            $reason = ''; $missing = $false
            $path = [PSTerm.Tftp.TftpPaths]::Resolve($folder, $name, [ref]$reason, [ref]$missing)
            Assert-True (-not $path) "'$name' resolved to '$path'"
            Assert-True ($reason.Length -gt 0) "'$name' has no reason"
        }
        $reason = ''; $missing = $false
        Assert-True (-not [PSTerm.Tftp.TftpPaths]::Resolve($folder, "lossy.bin$([char]0)", [ref]$reason, [ref]$missing)) 'a NUL'
    }
    Test-Case 'a junction that leads out of the folder is not followed' {
        $away = Join-Path $sandbox 'away'
        New-Item -ItemType Directory -Path $away -Force | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $away 'secret.txt'), 'secret')
        $link = Join-Path $folder 'way'
        New-Item -ItemType Junction -Path $link -Target $away | Out-Null
        try {
            $r = Get-File $server 'way/secret.txt'
            Assert-Equal 2 $r.ErrorCode
            Assert-Equal 0 $r.DataPackets
            Assert-True ((Wait-Entry $server).Message -like "*'way' is a link*") 'the reason'
        }
        finally { [System.IO.Directory]::Delete($link) }    # the junction only, not what it points at
    }
    Test-Case 'a file that is still being written is not sent' {
        $path = Join-Path $folder 'writing.bin'
        $open = New-Object System.IO.FileStream($path, 'Create', 'Write', 'Read')
        try {
            $open.WriteByte(1); $open.Flush()
            $r = Get-File $server 'writing.bin'
            Assert-Equal 0 $r.ErrorCode
            Assert-Equal 0 $r.DataPackets
            Assert-Equal 'Failed' ([string](Wait-Entry $server).State)
        }
        finally { $open.Dispose() }
    }
    Test-Case 'more transfers at once than allowed are told to try again' {
        Wait-Idle $server
        $server.MaxTransfers = 1
        $c = New-Object TftpTestClient($server.Port)
        try {
            $c.Request(1, [System.Text.Encoding]::ASCII.GetBytes('lossy.bin'), 'octet', $null)
            $length = 0
            Assert-Equal 3 ($c.Next([ref]$length))
            Assert-Equal 1 $server.ActiveCount
            $r = Get-File $server 'lossy.bin'
            Assert-Equal 0 $r.ErrorCode
            Assert-Equal 'Server busy, try again' $r.ErrorText
        }
        finally {
            $c.Dispose(); $server.MaxTransfers = 4
            Wait-Idle $server
        }
    }

    Test-Case 'requests nobody answers for do not keep their place, whatever timeout they asked for' {
        $s = Start-Server
        $s.UnansweredMilliseconds = 1500
        $clients = @()
        try {
            foreach ($i in 1..4) {
                $c = New-Object TftpTestClient($s.Port); $clients += $c
                $c.Request(1, [System.Text.Encoding]::ASCII.GetBytes('lossy.bin'), 'octet', [string[]]@('timeout', '255'))
            }
            Start-Sleep -Milliseconds 300
            Assert-Equal 2 $s.ActiveCount 'one address holds more than its share'
            $until = [DateTime]::UtcNow.AddSeconds(8)
            while ($s.ActiveCount -gt 0 -and [DateTime]::UtcNow -lt $until) { Start-Sleep -Milliseconds 100 }
            Assert-Equal 0 $s.ActiveCount 'a request that was never answered is still held'
        }
        finally { foreach ($c in $clients) { $c.Dispose() }; $s.Stop() }
    }
    Test-Case 'an ordinary file is not taken for a link' {
        $path = Join-Path $folder 'lossy.bin'
        Assert-True (-not [PSTerm.Tftp.TftpPaths]::IsLink($path, [System.IO.File]::GetAttributes($path))) 'a plain file'
        $odd = [System.IO.FileAttributes]::Normal -bor [System.IO.FileAttributes]::ReparsePoint
        Assert-True (-not [PSTerm.Tftp.TftpPaths]::IsLink($path, $odd)) 'a marked file that stands for nothing else'
    }

    Write-Host "`nStarting and stopping" -ForegroundColor Yellow
    Test-Case 'stop during a transfer: the device is told, and the port is free again' {
        $s = Start-Server
        $s.RetryMilliseconds = 5000
        $port = $s.Port
        $c = New-Object TftpTestClient($port)
        try {
            $c.Request(1, [System.Text.Encoding]::ASCII.GetBytes('lossy.bin'), 'octet', $null)
            $length = 0
            Assert-Equal 3 ($c.Next([ref]$length))
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $s.Stop()
            Assert-True ($watch.ElapsedMilliseconds -lt 2000) "stopping took $($watch.ElapsedMilliseconds) ms"
            Assert-Equal 5 ($c.Next([ref]$length))
            Assert-Equal 'Server stopped' ($c.ErrorOf($length))
        }
        finally { $c.Dispose() }
        Assert-True (-not $s.Running) 'still running'
        Assert-Equal 'Stopped.' $s.StopReason
        Assert-Equal 'Failed' ([string]@($s.Snapshot())[-1].State)
        $again = Start-Server $port
        Assert-True $again.Running 'the port was not free'
        $again.Stop(); $again.Stop()
    }
    Test-Case 'it stops by itself after the quiet time, but not during a transfer' {
        $s = New-Object PSTerm.Tftp.TftpServer($folder, '127.0.0.1', 0)
        $s.IdleTimeout = [TimeSpan]::FromSeconds(1)
        $s.RetryMilliseconds = 500; $s.Retries = 4
        $s.Start(); $script:servers.Add($s)
        $c = New-Object TftpTestClient($s.Port)
        try {
            $c.Request(1, [System.Text.Encoding]::ASCII.GetBytes('lossy.bin'), 'octet', $null)
            Start-Sleep -Milliseconds 1800
            Assert-True $s.Running 'stopped under a transfer'
        }
        finally { $c.Dispose() }
        $until = [DateTime]::UtcNow.AddSeconds(8)
        while ($s.Running -and [DateTime]::UtcNow -lt $until) { Start-Sleep -Milliseconds 50 }
        Assert-True (-not $s.Running) 'still running'
        Assert-Equal 'Stopped: no request for 1 second.' $s.StopReason
        Assert-Equal -1 $s.SecondsUntilIdleStop
    }
    Test-Case 'the default quiet time is 15 minutes, and nothing listens before Start' {
        $s = New-Object PSTerm.Tftp.TftpServer($folder, '127.0.0.1', 0)
        Assert-Equal 15 ([int]$s.IdleTimeout.TotalMinutes)
        Assert-True (-not $s.Running) 'it started by itself'
        Assert-Equal 0 $s.Port
    }
    Test-Case 'a port in use is explained' {
        $second = New-Object PSTerm.Tftp.TftpServer($folder, '127.0.0.1', $server.Port)
        $message = ''
        try { $second.Start(); $second.Stop() } catch { $message = $_.Exception.GetBaseException().Message }
        Assert-True ($message -like "*port $($server.Port)*another*") "message: '$message'"
        $linux = [PSTerm.Tftp.TftpServer]::Explain([System.Net.Sockets.SocketError]::AccessDenied, '192.0.2.1', 69, $false)
        Assert-True ($linux -like '*sysctl net.ipv4.ip_unprivileged_port_start=69*') $linux
        Assert-True ([PSTerm.Tftp.TftpServer]::Explain([System.Net.Sockets.SocketError]::AddressAlreadyInUse, '192.0.2.1', 69, $true) -like '*already in use*') 'in use'
    }
    Test-Case 'every address, a missing folder and a wrong address are refused' {
        foreach ($case in @(@($folder, '0.0.0.0'), @($folder, '255.255.255.255'), @($folder, 'example'), @($folder, '::1'), @((Join-Path $sandbox 'none'), '127.0.0.1'), @('', '127.0.0.1'), @('relative', '127.0.0.1'))) {
            $threw = $false
            try { $null = New-Object PSTerm.Tftp.TftpServer($case[0], $case[1], 0) } catch { $threw = $true }
            Assert-True $threw "folder '$($case[0])', address '$($case[1])' was accepted"
        }
    }
    Test-Case 'the addresses of this computer are IPv4 and not loopback' {
        foreach ($a in [PSTerm.Tftp.TftpServer]::LocalAddresses()) {
            Assert-True ($a.Address -match '^\d+\.\d+\.\d+\.\d+$' -and $a.Address -notlike '127.*') $a.Address
        }
    }
    Test-Case 'the line to type on the device' {
        $kinds = [PSTerm.Tftp.TftpCommands]::Kinds()
        Assert-Equal 'copy tftp://192.0.2.10/image.bin flash:' ([PSTerm.Tftp.TftpCommands]::Build(0, '192.0.2.10', '', 'image.bin'))
        $rommon = [PSTerm.Tftp.TftpCommands]::Build(1, '192.0.2.10', '255.255.255.0', 'image.bin') -split "`n"
        Assert-Equal 'TFTP_SERVER=192.0.2.10' $rommon[3]
        Assert-Equal 'tftpdnld' $rommon[-1]
        for ($i = 0; $i -lt $kinds.Count; $i++) {
            $line = [PSTerm.Tftp.TftpCommands]::Build($i, '192.0.2.10', '', 'image.bin')
            Assert-True ($line -like '*192.0.2.10*' -and $line -like '*image.bin*') "$($kinds[$i]): $line"
        }
        Assert-True ([PSTerm.Tftp.TftpCommands]::Build(0, '192.0.2.10', '', 'my image.bin') -like 'Rename the file*') 'a space'
    }
    Test-Case 'the list of files to pick from holds what can be asked for' {
        $names = @([PSTerm.Tftp.TftpPaths]::Files($folder))
        Assert-True ($names -contains 'lossy.bin') 'lossy.bin'
        Assert-True ($names -notcontains 'sub') 'a folder'
        Assert-Equal 0 @([PSTerm.Tftp.TftpPaths]::Files((Join-Path $sandbox 'none'))).Count
    }
}
finally {
    foreach ($s in $script:servers) { $s.Dispose() }
    Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host ("-" * 60)
Write-Host "Passed: $script:Passed   Failed: $script:Failed"
if ($script:Failed) { exit 1 }
exit 0
