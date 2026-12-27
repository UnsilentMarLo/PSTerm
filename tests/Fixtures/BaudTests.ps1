# Dot-sourced by Run-Tests.ps1 (it uses that script's helpers): speed detection on a serial line.
Write-Host "`nSpeed detection" -ForegroundColor Yellow

$baudCore = [PSTerm.Vt.TerminalEmulator].Assembly.Location
if (-not ('FakeSerialDevice' -as [type])) {
    Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $baudCore) -Path (Join-Path $PSScriptRoot 'FakeSerialDevice.cs')
}

function Get-BaudReading {
    param([byte[]]$Bytes, [int]$Errors = 0)
    [PSTerm.Automation.BaudDetector]::Judge(9600, $Bytes, $Bytes.Length, $Errors)
}
function Get-TextReading {
    param([string]$Text, [int]$Errors = 0)
    Get-BaudReading -Bytes ([System.Text.Encoding]::UTF8.GetBytes($Text)) -Errors $Errors
}
function New-BaudSession {
    param($Device)
    $term = New-Object PSTerm.Vt.TerminalEmulator(80, 24, 100)
    $sink = New-Object PSTerm.EmulatorSink($term)
    $session = New-Object PSTerm.TerminalSession($Device, $sink, $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
    $session.Connect()
    [pscustomobject]@{ Session = $session; Term = $term }
}
function New-QuickDetector {
    # Short waits, so the tests do not take the time a real line needs.
    $d = New-Object PSTerm.Automation.BaudDetector
    $d.SettleMs = 40; $d.FirstReplyMs = 300; $d.QuietMs = 100; $d.ListenMs = 800
    $d
}
function Wait-BaudJob {
    param($Job, [int]$Ms = 20000)
    $end = [DateTime]::UtcNow.AddMilliseconds($Ms)
    while (-not $Job.Done -and [DateTime]::UtcNow -lt $end) { Start-Sleep -Milliseconds 20 }
    Assert-True $Job.Done 'the detection did not end'
    $Job.Result
}
function Get-BaudScreen($term) {
    $s = $term.Screen
    (0..($s.HistoryCount + $s.Rows - 1) | ForEach-Object { $s.GetLineText($_).TrimEnd() }) -join "`n"
}

Test-Case 'speed detection: a prompt is plainly right, what a wrong speed gives is not' {
    foreach ($text in "`r`nSwitch>", "`r`nRouter(config)#", "`r`nUsername: ", "`r`n% Please answer 'yes' or 'no'.`r`nWould you like to enter the initial configuration dialog? [yes/no]: ", "`r`nroot@host:~# ") {
        $r = Get-TextReading $text
        Assert-True ($r.Convincing -and $r.Clear) "not taken: $text"
    }
    foreach ($bytes in @(
            [byte[]](0x00, 0xE6, 0x66, 0x98, 0x1E, 0x78, 0x80, 0xF8, 0x7E, 0x00),
            [byte[]](0x00, 0x00, 0x00, 0x00),
            [byte[]](0xFF, 0xFE, 0xFF, 0xF8, 0x00),
            [byte[]](0x66, 0x78, 0x7E, 0x66, 0x78),
            [byte[]](0x41),
            [byte[]](0x0D, 0xFF, 0x80, 0x00, 0x0A, 0xF0))) {
        Assert-True (-not (Get-BaudReading -Bytes $bytes).Convincing) "taken: $($bytes -join ' ')"
    }
    Assert-True (-not (Get-BaudReading -Bytes (New-Object byte[] 0)).Convincing) 'nothing at all'
    $umlaut = Get-TextReading ("`r`nB" + [char]0x00FC + "ro " + [char]0x2500 + "> ")
    Assert-True $umlaut.Convincing 'UTF-8 text'
}
Test-Case 'speed detection: framing errors count against a reply, and a bare line break is not plainly right' {
    $clean = Get-TextReading "`r`nSwitch>"
    $noisy = Get-TextReading "`r`nSwitch>" 4
    Assert-True ($noisy.Quality -lt $clean.Quality -and -not $noisy.Convincing -and -not $noisy.Clear) "quality $($noisy.Quality)"
    $bare = Get-TextReading "`r`n"
    Assert-True ($bare.Convincing -and -not $bare.Clear) 'a bare line break'
    Assert-True ((Get-TextReading "`r`nSwitch>").Score -gt $bare.Score) 'the longer reply should win'
}
Test-Case 'speed detection: finds the speed, stops there, and neither screen nor log sees the probing' {
    $dev = New-Object FakeSerialDevice
    $dev.DeviceRate = 115200; $dev.ErrorsWhenWrong = 2
    $x = New-BaudSession $dev
    $path = Join-Path ([IO.Path]::GetTempPath()) ('psterm-baud-' + [guid]::NewGuid().ToString('N') + '.log')
    try {
        $options = New-Object PSTerm.Io.SessionLoggerOptions
        $options.PathTemplate = $path
        $x.Session.Logger = New-Object PSTerm.Io.SessionLogger($options, $null)
        $dev.Emit("before`r`n")
        $job = [PSTerm.Automation.BaudDetectionJob]::Start($x.Session, (New-QuickDetector))
        $x.Session.Send('typed meanwhile')
        $r = Wait-BaudJob $job
        Assert-True ($r.Found -and -not $r.Cancelled -and -not $r.Error) "found $($r.Found) $($r.Error)"
        Assert-Equal 115200 $r.Rate
        Assert-Equal 9600 $r.OldRate
        Assert-Equal 115200 $dev.BaudRate
        Assert-Equal '9600:0D,115200:0D' ($dev.Written -join ',') 'one Enter each, and no more after the clear one'
        Assert-True (-not $x.Session.TransferActive) 'the line was not given back'
        $dev.Emit("after`r`n")
        $x.Session.Dispose()
        $screen = Get-BaudScreen $x.Term
        Assert-True ($screen -match 'before' -and $screen -match 'after') $screen
        Assert-True ($screen -notmatch 'Switch|typed') $screen
        $log = [IO.File]::ReadAllText($path)
        Assert-True ($log -match 'before' -and $log -match 'after') "log: $log"
        Assert-True ($log -notmatch 'Switch|typed|fx~') "log: $log"
    }
    finally { $x.Session.Dispose(); Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue }
}
Test-Case 'speed detection: nothing convincing puts the old speed back' {
    foreach ($silent in $true, $false) {
        $dev = New-Object FakeSerialDevice
        $dev.DeviceRate = 300; $dev.Silent = $silent; $dev.RefusedRate = 1200
        [void]$dev.SetBaudRate(57600)
        $x = New-BaudSession $dev
        $r = Wait-BaudJob ([PSTerm.Automation.BaudDetectionJob]::Start($x.Session, (New-QuickDetector)))
        Assert-True (-not $r.Found) 'found something'
        Assert-Equal 57600 $r.Rate
        Assert-Equal 57600 $dev.BaudRate 'not restored'
        Assert-Equal 7 $dev.Written.Count 'every speed the driver takes, once'
        Assert-Equal '' (Get-BaudScreen $x.Term).Trim() 'garbage on the screen'
        $x.Session.Dispose()
    }
}
Test-Case 'speed detection: a weak but clean reply is taken when nothing better turns up' {
    $dev = New-Object FakeSerialDevice
    $dev.DeviceRate = 4800; $dev.Reply = "`r`n"; $dev.SilentWhenWrong = $true
    $x = New-BaudSession $dev
    $r = Wait-BaudJob ([PSTerm.Automation.BaudDetectionJob]::Start($x.Session, (New-QuickDetector)))
    Assert-True ($r.Found -and $r.Rate -eq 4800 -and $dev.BaudRate -eq 4800) "rate $($r.Rate)"
    Assert-Equal 8 $dev.Written.Count 'it should have tried them all'
    $x.Session.Dispose()
}
Test-Case 'speed detection: cancel puts the old speed back and gives the line back' {
    $dev = New-Object FakeSerialDevice
    $dev.DeviceRate = 1200; $dev.Silent = $true
    $x = New-BaudSession $dev
    $d = New-QuickDetector
    $d.FirstReplyMs = 5000; $d.ListenMs = 5000
    $job = [PSTerm.Automation.BaudDetectionJob]::Start($x.Session, $d)
    $threw = $false
    try { [void][PSTerm.Automation.BaudDetectionJob]::Start($x.Session) } catch { $threw = $true }
    Assert-True $threw 'a second detection was started on the same line'
    Start-Sleep -Milliseconds 300
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $job.Cancel()
    $r = Wait-BaudJob $job
    Assert-True ($clock.ElapsedMilliseconds -lt 2000) "cancel took $($clock.ElapsedMilliseconds) ms"
    Assert-True ($r.Cancelled -and -not $r.Found) 'not reported as canceled'
    Assert-Equal 9600 $dev.BaudRate
    Assert-True (-not $x.Session.TransferActive) 'the line was not given back'
    $x.Session.Dispose()
}
Test-Case 'speed detection: a line that drops ends it, with the old speed kept for the reconnect' {
    $dev = New-Object FakeSerialDevice
    $dev.DeviceRate = 1200; $dev.DropAtRate = 38400
    $x = New-BaudSession $dev
    $r = Wait-BaudJob ([PSTerm.Automation.BaudDetectionJob]::Start($x.Session, (New-QuickDetector)))
    Assert-True (-not $r.Found -and $r.Error) 'no error'
    Assert-Equal 9600 $dev.BaudRate
    Assert-True (-not $x.Session.TransferActive) 'the line was not given back'
    $x.Session.Dispose()
}
Test-Case 'speed detection: only a serial line has a speed, and a real port is one' {
    Assert-True ((New-Object PSTerm.Backends.SerialBackend((New-Object PSTerm.Backends.SerialSettings))) -is [PSTerm.Backends.ILineSpeed]) 'SerialBackend'
    $term = New-Object PSTerm.Vt.TerminalEmulator(80, 24, 100)
    $backend = New-Object PSTerm.Backends.TelnetBackend((New-Object PSTerm.Backends.TelnetSettings))
    $session = New-Object PSTerm.TerminalSession($backend, (New-Object PSTerm.EmulatorSink($term)), $term, $null)
    $said = ''
    try { [void][PSTerm.Automation.BaudDetectionJob]::Start($session) } catch { $said = $_.Exception.GetBaseException().Message }
    Assert-True ($said -match 'serial') $said
    $session.Dispose()
}
Test-Case 'speed detection: the found speed is offered to the saved connection, and only saved on yes' {
    Set-StrictMode -Version Latest
    . (Join-Path $root 'src\Ui\Tabs.ps1')
    $seen = @{ Questions = 0; Saves = 0; Answer = 'No'; Message = '' }
    $stored = [pscustomobject]@{ id = 'a'; name = 'lab console'; serial = [pscustomobject]@{ baudRate = 9600 } }
    function Update-PSTermStatus { param($State) }
    function Set-PSTermStatusMessage { param($State, [string]$Message, $Level) $seen.Message = $Message }
    function Show-PSTermMessage { param($Theme, $Owner, $Title, $Buttons, $Level, $Message, $YesText, $NoText) if ($Buttons -eq 'YesNo') { $seen.Questions++ }; $seen.Answer }
    function Get-PSTermProfileById { param($Store, $Id) $stored }
    function Save-PSTermProfiles { param($Root, $Store) $seen.Saves++ }
    $state = [pscustomobject]@{ Theme = $null; Form = $null; Root = ''; Store = $null }
    $new = { param($temp) [pscustomobject]@{ Temp = $temp; BaudRate = 0; Profile = [pscustomobject]@{ id = 'a'; serial = [pscustomobject]@{ baudRate = 9600 } } } }
    $result = New-Object PSTerm.Automation.BaudResult
    $result.Found = $true; $result.Rate = 115200; $result.OldRate = 9600

    $tab = & $new $false
    Complete-PSTermBaudDetection -State $state -Tab $tab -Result $result -Port 'COM9'
    Assert-Equal '1 0 9600 115200' "$($seen.Questions) $($seen.Saves) $($stored.serial.baudRate) $($tab.BaudRate)" 'no'
    $seen.Answer = 'Yes'
    Complete-PSTermBaudDetection -State $state -Tab $tab -Result $result -Port 'COM9'
    Assert-Equal '2 1 115200 115200' "$($seen.Questions) $($seen.Saves) $($stored.serial.baudRate) $($tab.Profile.serial.baudRate)" 'yes'
    # Already saved, and a connection that is not in the list: nothing to ask.
    Complete-PSTermBaudDetection -State $state -Tab $tab -Result $result -Port 'COM9'
    $stored.serial.baudRate = 9600
    Complete-PSTermBaudDetection -State $state -Tab (& $new $true) -Result $result -Port 'COM9'
    Assert-Equal '2 1' "$($seen.Questions) $($seen.Saves)" 'asked without need'
    $result.Found = $false; $result.Rate = 9600
    Complete-PSTermBaudDetection -State $state -Tab $tab -Result $result -Port 'COM9'
    Assert-True ($seen.Message -match 'back at 9600') $seen.Message
}
