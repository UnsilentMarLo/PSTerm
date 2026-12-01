<#
.SYNOPSIS
    Tests for XMODEM and YMODEM (src\Core\Io\FileTransfer.cs) over a simulated link with faults.

.EXAMPLE
    powershell -NoProfile -File tests\Run-TransferTests.ps1
#>
[CmdletBinding()]
param([switch]$FailFast)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $root

$core = [PSTerm.Vt.TerminalEmulator].Assembly.Location
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\LoopbackLink.cs')
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\FakeTransferDevice.cs')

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
function Same([byte[]]$a, [byte[]]$b) { if ($a.Length -ne $b.Length) { return $false }; for ($i = 0; $i -lt $a.Length; $i++) { if ($a[$i] -ne $b[$i]) { return $false } }; $true }
function New-Data([int]$Length, [int]$Seed = 7) {
    $r = New-Object System.Random($Seed); $b = New-Object byte[] $Length; $r.NextBytes($b); ,$b
}

$sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-xfer-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $sandbox -Force | Out-Null

Write-Host "`nPSTerm file transfer tests" -ForegroundColor Cyan
Write-Host ("-" * 60)

try {
    Write-Host "`nBuilding blocks" -ForegroundColor Yellow
    Test-Case 'CRC-16/XMODEM of "123456789" is 0x31C3 (the published check value)' {
        $b = [System.Text.Encoding]::ASCII.GetBytes('123456789')
        Assert-Equal 0x31C3 ([PSTerm.Transfer.Crc16]::Compute($b, 0, $b.Length))
    }
    Test-Case 'a file name from the wire is made safe: no path, no device name, no strange characters, never empty' {
        $S = { param($n) [PSTerm.Transfer.DirectorySink]::SafeName($n) }
        Assert-Equal 'evil.exe' (& $S '..\..\Windows\evil.exe')
        Assert-Equal 'passwd' (& $S '/etc/passwd')
        Assert-Equal '_CON' (& $S 'CON')
        Assert-Equal '_NUL.txt' (& $S 'nul.txt')
        Assert-Equal 'a_b_c.bin' (& $S 'a:b*c.bin')
        Assert-Equal 'received.bin' (& $S '')
        Assert-Equal 'received.bin' (& $S '..')
        Assert-Equal 'received.bin' (& $S '   ')
        Assert-True ((& $S ('x' * 500)).Length -le 120) 'a very long name was kept'
    }
    Test-Case 'an existing file is not overwritten unless asked' {
        $dir = Join-Path $sandbox 'sink'; New-Item -ItemType Directory -Path $dir | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $dir 'a.txt'), 'keep')
        $sink = New-Object PSTerm.Transfer.DirectorySink($dir, $false)
        $s = $sink.Open('a.txt', 1); $s.Dispose()
        Assert-Equal 'keep' ([System.IO.File]::ReadAllText((Join-Path $dir 'a.txt')))
        Assert-True ($sink.Paths[0] -like '*a (2).txt') "the new file is '$($sink.Paths[0])'"
    }

    Write-Host "`nXMODEM" -ForegroundColor Yellow
    foreach ($size in 0, 1, 127, 128, 129, 1023, 1024, 1025, 5000, 70000) {
        Test-Case "XMODEM-1K: $size bytes arrive exactly (no padding trimmed)" {
            $data = New-Data $size
            $d = [Duo]::XModem($data, $true, 0, 0, $false)
            Assert-True ($d.Send.Success -and $d.Receive.Success) "send: $($d.Send.Error) / receive: $($d.Receive.Error)"
            # XMODEM cannot know the length: the file comes back padded to a whole block with Ctrl-Z, and starts with the data.
            Assert-True ($d.Received.Length -ge $size) 'short'
            if ($size -gt 0) { Assert-True (Same $data $d.Received[0..($size - 1)]) 'the data is different' }
            for ($i = $size; $i -lt $d.Received.Length; $i++) { if ($d.Received[$i] -ne 0x1A) { throw "padding byte $i is $($d.Received[$i])" } }
        }
    }
    Test-Case 'XMODEM with 128-byte blocks, and a receiver that trims the padding of a text file' {
        $text = [System.Text.Encoding]::ASCII.GetBytes((('line of text' + "`r`n") * 40))
        $d = [Duo]::XModem($text, $false, 0, 0, $true)
        Assert-True ($d.Send.Success -and $d.Receive.Success) "send: $($d.Send.Error) / receive: $($d.Receive.Error)"
        Assert-True (Same $text $d.Received) "got $($d.Received.Length) bytes, expected $($text.Length)"
    }
    Test-Case 'an old receiver that asks with NAK (checksum, no CRC) is answered with checksum blocks of 128 bytes' {
        $data = New-Data 1000
        $d = [Duo]::XModemChecksumOnly($data)
        Assert-True $d.Send.Success "send: $($d.Send.Error)"
        Assert-True (Same $data $d.Received[0..999]) 'data differs'
        Assert-Equal 8 $d.Send.Blocks 'a checksum transfer uses 128-byte blocks'
    }
    Test-Case 'damaged bytes on the line: blocks are asked for again and the file still arrives exactly' {
        $data = New-Data 9000
        $d = [Duo]::XModem($data, $true, 1500, 0, $false)
        Assert-True ($d.Send.Success -and $d.Receive.Success) "send: $($d.Send.Error) / receive: $($d.Receive.Error)"
        Assert-True ($d.Send.Retries -ge 3) "only $($d.Send.Retries) retries: the fault was not exercised"
        Assert-True (Same $data $d.Received[0..8999]) 'data differs after retries'
    }
    Test-Case 'bytes lost on the line are survived the same way' {
        $data = New-Data 6000
        $d = [Duo]::XModem($data, $true, 0, 4000, $false)
        Assert-True ($d.Send.Success -and $d.Receive.Success) "send: $($d.Send.Error) / receive: $($d.Receive.Error)"
        Assert-True (Same $data $d.Received[0..5999]) 'data differs'
    }
    Test-Case 'a line that damages almost every block ends in an error, not in a wrong file' {
        $data = New-Data 5000
        $d = [Duo]::XModem($data, $true, 7, 0, $false)
        Assert-True (-not $d.Send.Success) 'success reported on a hopeless line'
        Assert-True ($d.Send.Error -match 'Too many errors|did not|stopped|cancelled') "error: $($d.Send.Error)"
        Assert-True (-not $d.Receive.Success) 'the receiver reported success on a line it could not read'
    }
    Test-Case 'a cancelled send stops the receiver too' {
        $d = [Duo]::CancelledSend((New-Data 20000))
        Assert-True (-not $d.Send.Success -and $d.Send.Error -eq 'Cancelled.') "send: $($d.Send.Error)"
        Assert-True (-not $d.Receive.Success) 'the receiver went on'
        Assert-True ($d.Receive.Error -match 'cancelled') "receive: $($d.Receive.Error)"
    }
    Test-Case 'nobody answering is reported as that, after the start time' {
        $r = [Duo]::NobodyAnswers()
        Assert-True (-not $r.Success -and $r.Error -match 'did not start') $r.Error
    }

    Write-Host "`nYMODEM" -ForegroundColor Yellow
    foreach ($size in 0, 1, 100, 1024, 1025, 4000, 50000) {
        Test-Case "YMODEM: $size bytes arrive with the right name and exactly the right length" {
            $dir = Join-Path $sandbox ("y$size"); New-Item -ItemType Directory -Path $dir | Out-Null
            $data = New-Data $size 11
            $d = [Duo]::YModem($data, 'image.bin', $dir, 0, $false)
            Assert-True ($d.Send.Success -and $d.Receive.Success) "send: $($d.Send.Error) / receive: $($d.Receive.Error)"
            Assert-Equal 1 $d.ReceivedNames.Count
            Assert-Equal 'image.bin' ([System.IO.Path]::GetFileName($d.ReceivedNames[0]))
            Assert-True (Same $data ([System.IO.File]::ReadAllBytes($d.ReceivedNames[0]))) 'the file differs'
        }
    }
    Test-Case 'YMODEM over a damaged line' {
        $dir = Join-Path $sandbox 'yfault'; New-Item -ItemType Directory -Path $dir | Out-Null
        $data = New-Data 12000 5
        $d = [Duo]::YModem($data, 'cfg.txt', $dir, 1900, $false)
        Assert-True ($d.Send.Success -and $d.Receive.Success) "send: $($d.Send.Error) / receive: $($d.Receive.Error)"
        Assert-True (Same $data ([System.IO.File]::ReadAllBytes($d.ReceivedNames[0]))) 'the file differs'
    }
    Test-Case 'YMODEM: a hostile file name from the sender cannot leave the folder' {
        $dir = Join-Path $sandbox 'yevil'; New-Item -ItemType Directory -Path $dir | Out-Null
        $d = [Duo]::YModem((New-Data 300), '..\..\evil.exe', $dir, 0, $false)
        # The sender strips the path itself; test the receiving side with a raw name as well:
        $sink = New-Object PSTerm.Transfer.DirectorySink($dir, $true)
        $s = $sink.Open('..\..\x\evil2.exe', 1); $s.Dispose()
        foreach ($p in @($d.ReceivedNames) + @($sink.Paths)) { Assert-Equal ($dir.TrimEnd('\')) ([System.IO.Path]::GetDirectoryName($p)) "'$p' is outside the folder" }
    }
    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'TransferSessionTests.ps1')
}
finally {
    Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ("-" * 60)
Write-Host ("{0} passed, {1} failed" -f $script:Passed, $script:Failed) -ForegroundColor $(if ($script:Failed) { 'Red' } else { 'Green' })
if ($script:Failed -gt 0) { exit 1 }
exit 0
