<#
.SYNOPSIS
    PSTerm integration tests: real transports, real processes.

.DESCRIPTION
    Run-Tests.ps1 covers the emulator in isolation. This suite exercises the parts
    that only fail when a real process is on the other end - the pseudo-console
    plumbing, session lifecycle and logging.

    Several of these guard bugs that were genuinely hard to find:
      * A pseudo-console client inherits the parent's standard handles unless they
        are explicitly suppressed, and then writes to PSTerm's stdout instead of
        the terminal. Everything else looks correct, including the attach.
      * conhost keeps the output pipe open for as long as the HPCON is held, so
        session end must be detected from the process, not from EOF.

.EXAMPLE
    powershell -NoProfile -File tests\Run-IntegrationTests.ps1
#>
[CmdletBinding()]
param([switch]$FailFast)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $root

$script:Passed = 0
$script:Failed = 0
$script:Failures = New-Object System.Collections.Generic.List[string]

function Test-Case {
    param([string]$Name, [scriptblock]$Body)
    try {
        & $Body
        $script:Passed++
        Write-Host "  PASS  $Name" -ForegroundColor DarkGreen
    }
    catch {
        $script:Failed++
        $msg = "  FAIL  $Name`n        $($_.Exception.Message)"
        $script:Failures.Add($msg)
        Write-Host $msg -ForegroundColor Red
        if ($FailFast) { throw }
    }
}

function Assert-True {
    param([bool]$Condition, [string]$Because = '')
    if (-not $Condition) { throw "expected true: $Because" }
}

function Assert-Equal {
    param($Expected, $Actual, [string]$Because = '')
    if ($Expected -ne $Actual) { throw "expected '$Expected' but got '$Actual' $Because" }
}

# Build a headless session around a hosted command.
function New-HeadlessSession {
    param([string]$CommandLine, [int]$Cols = 80, [int]$Rows = 25)

    $term = New-Object PSTerm.Vt.TerminalEmulator($Cols, $Rows, 500)
    $sink = New-Object PSTerm.EmulatorSink($term)
    $dec  = New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)
    $be   = New-Object PSTerm.Backends.ConPtyBackend($CommandLine, $null, 'test')
    $be.SetInitialSize($Cols, $Rows)
    $session = New-Object PSTerm.TerminalSession($be, $sink, $term, $dec)
    [pscustomobject]@{ Session = $session; Terminal = $term; Backend = $be }
}

function Get-AllText {
    param($Terminal)
    $sb = New-Object System.Text.StringBuilder
    for ($a = 0; $a -lt $Terminal.Screen.TotalLines; $a++) {
        [void]$sb.AppendLine($Terminal.Screen.GetLineText($a))
    }
    $sb.ToString()
}

Write-Host "`nPSTerm integration tests" -ForegroundColor Cyan
Write-Host ("-" * 60)

# ------------------------------------------------------- environment --------

Write-Host "`nEnvironment" -ForegroundColor Yellow

$ptySupported = [PSTerm.Backends.ConPtyBackend]::IsSupported
$sshPath = [PSTerm.Backends.ConPtyCommands]::FindSsh()

Test-Case 'pseudo-console API is available' {
    Assert-True $ptySupported 'Windows 10 1809 or later is required for SSH and local shell tabs'
}

Test-Case 'the in-box OpenSSH client is present' {
    Assert-True ([bool]$sshPath) 'ssh.exe not found; install the OpenSSH Client optional feature'
}

Write-Host "    ssh.exe: $sshPath" -ForegroundColor DarkGray

# --------------------------------------------------------- pty plumbing -----

Write-Host "`nPseudo-console transport" -ForegroundColor Yellow

if (-not $ptySupported) {
    Write-Host "  SKIP  pty tests (no pseudo-console support)" -ForegroundColor DarkYellow
}
else {

Test-Case 'hosted process output reaches the terminal, not PSTerm stdout' {
    # The regression this guards: with the parent's standard handles inherited,
    # the child writes to our stdout and the terminal stays completely blank.
    $h = New-HeadlessSession "$env:WINDIR\system32\cmd.exe /c echo INTEGRATION_MARKER"
    try {
        $h.Session.Connect()
        Assert-True ($h.Session.WaitForClose(10000)) 'session should end when the command finishes'
        $text = Get-AllText $h.Terminal
        Assert-True ($text -match 'INTEGRATION_MARKER') "terminal did not receive the output. Got: $($text.Trim())"
    }
    finally { $h.Session.Dispose() }
}

Test-Case 'input is delivered and echoed back' {
    $h = New-HeadlessSession "$env:WINDIR\system32\cmd.exe /q"
    try {
        $h.Session.Connect()
        Start-Sleep -Milliseconds 700
        $h.Session.Send("echo ROUNDTRIP_OK`r")
        Start-Sleep -Milliseconds 900
        $text = Get-AllText $h.Terminal
        Assert-True ($text -match 'ROUNDTRIP_OK') "no echo of the sent command. Got: $($text.Trim())"
    }
    finally { $h.Session.Dispose() }
}

Test-Case 'session end is reported promptly when the process exits' {
    # conhost holds the output pipe open while we hold the HPCON, so this can only
    # work if the backend watches the process rather than waiting for EOF.
    $h = New-HeadlessSession "$env:WINDIR\system32\cmd.exe /q"
    try {
        $h.Session.Connect()
        Start-Sleep -Milliseconds 600
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $h.Session.Send("exit`r")
        $closed = $h.Session.WaitForClose(8000)
        $sw.Stop()
        Assert-True $closed "the session never reported closing (waited $($sw.ElapsedMilliseconds) ms)"
        Assert-True (-not $h.Session.IsConnected) 'IsConnected should be false after close'
    }
    finally { $h.Session.Dispose() }
}

Test-Case 'the hosted process exit code is reported' {
    $h = New-HeadlessSession "$env:WINDIR\system32\cmd.exe /c exit 42"
    $script:code = $null
    try {
        $h.Session.Connect()
        Assert-True ($h.Session.WaitForClose(10000)) 'session should end'
        # Read the property rather than catching the event: a PowerShell handler
        # cannot be invoked on the backend's own thread.
        Assert-True $h.Session.HasClosed 'HasClosed should be set'
        Assert-Equal 42 $h.Session.ExitCode
    }
    finally { $h.Session.Dispose() }
}

Test-Case 'resize is accepted while connected' {
    $h = New-HeadlessSession "$env:WINDIR\system32\cmd.exe /q"
    try {
        $h.Session.Connect()
        Start-Sleep -Milliseconds 500
        $h.Session.Resize(120, 40)
        $h.Terminal.Resize(120, 40)
        Assert-Equal 120 $h.Terminal.Cols
        Assert-Equal 40 $h.Terminal.Rows
        Assert-True $h.Session.IsConnected 'resize must not drop the session'
    }
    finally { $h.Session.Dispose() }
}

Test-Case 'disposing a live session terminates the hosted process' {
    $h = New-HeadlessSession "$env:WINDIR\system32\cmd.exe /q"
    $h.Session.Connect()
    Start-Sleep -Milliseconds 500
    $h.Session.Dispose()
    Assert-True (-not $h.Session.IsConnected) 'session should be closed after Dispose'
}

}   # end pty tests

# ------------------------------------------------------- ssh command line ---

Write-Host "`nSSH command line construction" -ForegroundColor Yellow

Test-Case 'a basic SSH command line is well formed' {
    $o = New-Object PSTerm.Backends.SshLaunchOptions
    $o.Host = 'router1.example.net'
    $o.User = 'admin'
    $cmd = [PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o)
    Assert-True ($cmd -match 'ssh\.exe') 'should invoke ssh.exe'
    Assert-True ($cmd -match '-t -t') 'should force a PTY'
    Assert-True ($cmd -match 'admin@router1\.example\.net') "user@host missing from: $cmd"
    Assert-True ($cmd -notmatch '\s-p\s') 'port 22 should not be passed explicitly'
}

Test-Case 'a non-default port, key file and jump host are passed through' {
    $o = New-Object PSTerm.Backends.SshLaunchOptions
    $o.Host = 'sw1'; $o.User = 'ops'; $o.Port = 2222
    $o.IdentityFile = 'C:\keys\id_ed25519'
    $o.ProxyJump = 'bastion.example.net'
    $cmd = [PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o)
    Assert-True ($cmd -match '-p 2222') "port missing from: $cmd"
    Assert-True ($cmd -match 'id_ed25519') "identity file missing from: $cmd"
    Assert-True ($cmd -match '-J ') "proxy jump missing from: $cmd"
}

Test-Case 'legacy algorithms are opt-in, not the default' {
    $o = New-Object PSTerm.Backends.SshLaunchOptions
    $o.Host = 'oldswitch'
    $modern = [PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o)
    Assert-True ($modern -notmatch 'diffie-hellman-group1-sha1') 'legacy KEX must be off by default'

    $o.AllowLegacyAlgorithms = $true
    $legacy = [PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o)
    Assert-True ($legacy -match 'diffie-hellman-group1-sha1') 'legacy KEX should be offered when asked for'
    Assert-True ($legacy -match 'ssh-rsa') 'legacy host key algorithms should be offered when asked for'
}

Test-Case 'keep-alive becomes ServerAliveInterval' {
    $o = New-Object PSTerm.Backends.SshLaunchOptions
    $o.Host = 'h'; $o.KeepAliveSeconds = 30
    $cmd = [PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o)
    Assert-True ($cmd -match 'ServerAliveInterval=30') "keep-alive missing from: $cmd"
}

Test-Case 'paths containing spaces are quoted' {
    $o = New-Object PSTerm.Backends.SshLaunchOptions
    $o.Host = 'h'; $o.IdentityFile = 'C:\my keys\id_rsa'
    $cmd = [PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o)
    Assert-True ($cmd -match '"C:\\my keys\\id_rsa"') "identity file not quoted in: $cmd"
}

Test-Case 'the key options become ssh options, and ssh reads a certificate path with spaces as one' {
    $o = New-Object PSTerm.Backends.SshLaunchOptions
    $o.Host = 'h'; $o.IdentityFile = 'C:\my keys\id_rsa'; $o.CertificateFile = 'C:\my keys\id_rsa-cert.pub'
    $cmd = [PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o)
    Assert-True ($cmd -notmatch 'IdentitiesOnly|ssh-rsa') "on without being asked for: $cmd"
    $o.IdentitiesOnly = $true; $o.RsaSha1 = $true
    $o.ExtraOptions.Add('HostKeyAlgorithms=ssh-ed25519')
    $cmd = [PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o)
    # What ssh itself makes of that command line (-G prints the settings and connects nowhere).
    $info = New-Object System.Diagnostics.ProcessStartInfo([PSTerm.Backends.ConPtyCommands]::FindSsh())
    $info.Arguments = '-G ' + ($cmd -replace '^("[^"]*"|\S+) ', '')
    $info.UseShellExecute = $false; $info.RedirectStandardOutput = $true; $info.CreateNoWindow = $true
    $process = [System.Diagnostics.Process]::Start($info)
    $read = $process.StandardOutput.ReadToEnd()
    [void]$process.WaitForExit(10000)
    Assert-True ($read -match '(?m)^certificatefile C:\\my keys\\id_rsa-cert\.pub\r?$') "certificate: $cmd"
    Assert-True ($read -match '(?m)^identitiesonly yes') "identities only: $cmd"
    Assert-True ($read -match '(?m)^pubkeyacceptedalgorithms \S*,ssh-rsa\r?$') "ssh-rsa for logging in: $cmd"
    Assert-True ($read -match '(?m)^hostkeyalgorithms ssh-ed25519\r?$') 'the connection''s own list did not win'
}

Test-Case 'the destination follows -- so it can never be read as an option' {
    $o = New-Object PSTerm.Backends.SshLaunchOptions
    $o.Host = 'h'; $o.User = 'u'
    $cmd = [PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o)
    Assert-True ($cmd -match ' -- u@h') "expected '-- u@h' in: $cmd"
}

Test-Case 'a host or user starting with a dash is refused' {
    foreach ($bad in @(@('-oProxyCommand=calc', ''), @('h', '-oProxyCommand=calc'))) {
        $o = New-Object PSTerm.Backends.SshLaunchOptions
        $o.Host = $bad[0]; $o.User = $bad[1]
        $message = ''
        try { [void][PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o) }
        catch { $message = $_.Exception.Message }
        Assert-True ($message -match "cannot start with") "'$($bad -join '/')' was not refused (got '$message')"
    }
}

Test-Case 'an extra option that ssh would read as a banned keyword is refused' {
    # ssh takes a keyword in double quotes and splits at CR and LF as well as at '=' and blanks.
    foreach ($bad in @('"ProxyCommand" calc', "ProxyCommand`rcalc", "ProxyCommand`ncalc", "'ProxyCommand' calc", 'XAuthLocation=calc')) {
        $o = New-Object PSTerm.Backends.SshLaunchOptions
        $o.Host = 'h'; $o.ExtraOptions.Add($bad)
        $message = ''
        try { [void][PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o) }
        catch { $message = $_.Exception.Message }
        Assert-True ($message -match 'not allowed|not in the form') "'$($bad -replace "`r",'\r' -replace "`n",'\n')' was not refused (got '$message')"
    }
    $o = New-Object PSTerm.Backends.SshLaunchOptions
    $o.Host = 'h'; $o.ExtraOptions.Add('SetEnv FOO="a b"'); $o.ExtraOptions.Add("ServerAliveInterval`t30")
    [void][PSTerm.Backends.ConPtyCommands]::BuildSshCommandLine($o)
}

Test-Case 'quoting follows the Windows command-line rules' {
    $q = [PSTerm.Backends.ConPtyCommands]
    Assert-Equal 'plain'              ($q::Quote('plain'))
    Assert-Equal '"say \"hi\""'       ($q::Quote('say "hi"'))
    Assert-Equal '"C:\my dir\\"'      ($q::Quote('C:\my dir\'))
    Assert-Equal '""'                 ($q::Quote(''))
}

# ------------------------------------------------------------- logging ------

Write-Host "`nSession logging" -ForegroundColor Yellow

$logDir = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-tests-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $logDir -Force | Out-Null

function New-Tokens {
    param([hashtable]$Pairs)
    $d = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    foreach ($k in $Pairs.Keys) { $d[$k] = [string]$Pairs[$k] }
    $d
}

try {

Test-Case 'path templates expand host, session and date tokens' {
    $tokens = New-Tokens @{ host = 'core-sw1'; session = 'Lab' }
    $expanded = [PSTerm.Io.SessionLogger]::ExpandTemplate('C:\logs\{host}\{session}-{date}.log', $tokens)
    Assert-True ($expanded -match 'core-sw1') "host token not expanded: $expanded"
    Assert-True ($expanded -match 'Lab')      "session token not expanded: $expanded"
    Assert-True ($expanded -match '\d{4}-\d{2}-\d{2}') "date token not expanded: $expanded"
}

Test-Case 'characters illegal in a filename are replaced' {
    $tokens = New-Tokens @{ host = 'a/b:c*d' }
    $expanded = [PSTerm.Io.SessionLogger]::ExpandTemplate('C:\logs\{host}.log', $tokens)
    # Only the substituted token is sanitised; the drive colon must survive.
    $leaf = Split-Path -Leaf $expanded
    Assert-Equal 'a_b_c_d.log' $leaf
    Assert-True ($expanded.StartsWith('C:\logs')) "the template's own path was mangled: $expanded"
}

Test-Case 'unknown tokens are dropped rather than left as braces' {
    $expanded = [PSTerm.Io.SessionLogger]::ExpandTemplate('C:\logs\{nosuch}x.log', (New-Tokens @{}))
    Assert-True ($expanded -notmatch '[{}]') "braces left behind: $expanded"
}

Test-Case 'plain text logging strips escape sequences' {
    $path = Join-Path $logDir 'plain.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $opts.Format = [PSTerm.Io.LogFormat]::PlainText
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    $esc = [char]27
    $bytes = [System.Text.Encoding]::UTF8.GetBytes("${esc}[31mRED${esc}[0m plain`r`n")
    $logger.WriteFromHost($bytes, 0, $bytes.Length)
    $logger.Close()
    $content = Get-Content -Raw -LiteralPath $path
    Assert-True ($content -match 'RED plain') "expected text missing. Got: '$content'"
    Assert-True ($content -notmatch "$esc") 'escape sequences should be stripped'
}

Test-Case 'raw logging preserves the bytes exactly' {
    $path = Join-Path $logDir 'raw.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $opts.Format = [PSTerm.Io.LogFormat]::Raw
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    $esc = [char]27
    $bytes = [System.Text.Encoding]::UTF8.GetBytes("${esc}[31mRED")
    $logger.WriteFromHost($bytes, 0, $bytes.Length)
    $logger.Close()
    $content = Get-Content -Raw -LiteralPath $path
    Assert-True ($content -match "$esc\[31m") 'raw mode must keep escape sequences'
}

Test-Case 'timestamped logging prefixes each line' {
    $path = Join-Path $logDir 'stamped.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $opts.Format = [PSTerm.Io.LogFormat]::Timestamped
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    $bytes = [System.Text.Encoding]::UTF8.GetBytes("first`r`nsecond`r`n")
    $logger.WriteFromHost($bytes, 0, $bytes.Length)
    $logger.Close()
    $lines = @(Get-Content -LiteralPath $path | Where-Object { $_.Trim() })
    Assert-True ($lines.Count -ge 2) "expected two lines, got $($lines.Count)"
    foreach ($l in $lines) {
        Assert-True ($l -match '^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}') "line not timestamped: '$l'"
    }
}

Test-Case 'typed passwords are masked after a password prompt' {
    $path = Join-Path $logDir 'masked.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $opts.IncludeInput = $true
    $opts.MaskPasswords = $true
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))

    $prompt = [System.Text.Encoding]::UTF8.GetBytes("admin@sw1's password: ")
    $logger.WriteFromHost($prompt, 0, $prompt.Length)
    Start-Sleep -Milliseconds 300
    $secret = [System.Text.Encoding]::UTF8.GetBytes("hunter2`r")
    $logger.WriteFromUser($secret, 0, $secret.Length)
    $logger.Close()

    $content = Get-Content -Raw -LiteralPath $path
    Assert-True ($content -notmatch 'hunter2') "the password was written to the log: '$content'"
    Assert-True ($content -match '\*{7}') "expected masking asterisks. Got: '$content'"
}

Test-Case 'pass codes, tokens and one-time codes are masked like passwords' {
    foreach ($prompt in @('Passcode: ', 'Enter your token: ', 'Verification code: ', 'PIN: ', 'Password (user at host): ', 'One-time code: ')) {
        $path = Join-Path $logDir ('code-' + [guid]::NewGuid().ToString('N') + '.log')
        $opts = New-Object PSTerm.Io.SessionLoggerOptions
        $opts.PathTemplate = $path; $opts.IncludeInput = $true; $opts.MaskPasswords = $true
        $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($prompt)
        $logger.WriteFromHost($bytes, 0, $bytes.Length)
        Start-Sleep -Milliseconds 200
        $secret = [System.Text.Encoding]::UTF8.GetBytes("482913`r")
        $logger.WriteFromUser($secret, 0, $secret.Length)
        $logger.Close()
        $content = Get-Content -Raw -LiteralPath $path
        Assert-True ($content -notmatch '482913') "the code typed after '$prompt' was written to the log: '$content'"
    }
}

Test-Case 'an ordinary prompt that ends in a colon does not hide what is typed' {
    $path = Join-Path $logDir ('plain-' + [guid]::NewGuid().ToString('N') + '.log')
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path; $opts.IncludeInput = $true; $opts.MaskPasswords = $true
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    $bytes = [System.Text.Encoding]::UTF8.GetBytes("Last login: Tue Nov 25`r`nsw1# ")
    $logger.WriteFromHost($bytes, 0, $bytes.Length)
    Start-Sleep -Milliseconds 200
    $typed = [System.Text.Encoding]::UTF8.GetBytes("show version`r")
    $logger.WriteFromUser($typed, 0, $typed.Length)
    $logger.Close()
    Assert-True ((Get-Content -Raw -LiteralPath $path) -match 'show version') 'normal commands must stay readable'
}
Test-Case 'a pseudo-console starts the next line with an absolute cursor move: with the screen height known that is a line break, without it nothing changes' {
    $esc = [string][char]27
    # What conhost sent for a refused command on real IOS XE over ssh.exe: the error, then a jump to the next row, then the prompt.
    $stream = "sw1#show nonsense`r`n          ^`r`n% Invalid input detected at '^' marker.$esc[10;1Hsw1#"
    $a = New-Object PSTerm.Io.LineAssembler; $a.ScreenRows = 60
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $a.Feed($stream, $lines)
    Assert-True ($lines -contains "% Invalid input detected at '^' marker.") "the error line was overwritten by the prompt: $($lines -join '|')"
    Assert-Equal 'sw1#' $a.Pending
    # Moving to the same row only moves the column; moving up does not end anything.
    $b = New-Object PSTerm.Io.LineAssembler; $b.ScreenRows = 60
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $b.Feed("one`r`nxxxx$esc[2;1Hyy$esc[1;1Hz", $lines)
    Assert-Equal 1 $lines.Count "lines: $($lines -join '|')"
    Assert-Equal 'zyxx' $b.Pending 'a move to the same row overwrites; a move up only moves the column'
    # Cursor down and next line.
    $c = New-Object PSTerm.Io.LineAssembler; $c.ScreenRows = 60
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $c.Feed("a$esc[Eb$esc[2Ec", $lines)
    Assert-Equal 'a|b|' ($lines -join '|') "lines: $($lines -join '|')"     # a, b and one empty line; c is still being written
    Assert-Equal 'c' $c.Pending
    # Without the height, as before: the column moves and the text is overwritten.
    $d = New-Object PSTerm.Io.LineAssembler
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $d.Feed("% Invalid input$esc[10;1Hsw1#", $lines)
    Assert-Equal 0 $lines.Count
    Assert-Equal 'sw1#valid input' $d.Pending
    # Line feeds count as rows, and the row stops at the bottom of the screen (the screen scrolls there).
    $e = New-Object PSTerm.Io.LineAssembler; $e.ScreenRows = 5
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $e.Feed("1`r`n2`r`n3`r`n4`r`n5`r`n6`r`n7`r`nlast$esc[5;1Hprompt", $lines)
    Assert-Equal '1|2|3|4|5|6|7' ($lines -join '|') 'at the bottom row, a move to that row must not end the line again'
    Assert-Equal 'prompt' $e.Pending 'the cursor was already on that row, so the text is written over'
}

Test-Case 'the last unfinished line (the prompt) is in the log however close to the end of the session it arrived' {
    # Close() used to be able to set the stop flag between the writer's last flush and its exit check,
    # which lost the final partial line about once in forty tries. Many short sessions, one pause length that hits the window.
    foreach ($i in 1..60) {
        $path = Join-Path $logDir "tail-$i.log"
        $opts = New-Object PSTerm.Io.SessionLoggerOptions
        $opts.PathTemplate = $path
        $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
        $b = [System.Text.Encoding]::UTF8.GetBytes("output`r`n"); $logger.WriteFromHost($b, 0, $b.Length)
        Start-Sleep -Milliseconds (($i * 7) % 60)
        $b = [System.Text.Encoding]::UTF8.GetBytes('Switch#'); $logger.WriteFromHost($b, 0, $b.Length)
        $logger.Close()
        Assert-True ((Get-Content -Raw -LiteralPath $path) -match 'Switch#') "run $i lost the prompt"
    }
}

Test-Case 'backspace is applied so logs show the final command' {
    $path = Join-Path $logDir 'backspace.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    # "shwo" + two backspaces leaves "sh", then "ow ver" gives "show ver".
    $bytes = [System.Text.Encoding]::UTF8.GetBytes("shwo`b`bow ver")
    $logger.WriteFromHost($bytes, 0, $bytes.Length)
    $logger.Close()
    $content = Get-Content -Raw -LiteralPath $path
    Assert-True ($content -match 'show ver') "backspaces not applied. Got: '$content'"
}

function Write-HostText($logger, [string]$text) {
    $b = [System.Text.Encoding]::UTF8.GetBytes($text)
    $logger.WriteFromHost($b, 0, $b.Length)
}

Test-Case 'a pager prompt that the device erases with backspaces is not logged' {
    $path = Join-Path $logDir 'more-bs.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    $bs = "`b" * 10
    Write-HostText $logger "line one`r`nline two`r`n --More-- "
    Start-Sleep -Milliseconds 700    # long enough for an idle flush, which must not write the prompt
    Write-HostText $logger "$bs          $bs  line three`r`nSwitch#"
    $logger.Close()
    $content = Get-Content -Raw -LiteralPath $path
    Assert-True ($content -notmatch 'More') "the pager prompt reached the log: '$content'"
    Assert-True ($content -match '(?m)^  line three\r?$') "text after the pager is wrong: '$content'"
    Assert-True ($content -match 'Switch#') 'the prompt after the output is missing'
}

Test-Case 'a pager prompt erased with cursor movement (pseudo-console output) is not logged' {
    $path = Join-Path $logDir 'more-csi.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    $esc = [char]27
    Write-HostText $logger "Gi1/0/1 up`r`n --More-- "
    Write-HostText $logger "${esc}[10D${esc}[K  Gi1/0/2 up`r`n"
    Write-HostText $logger " --More-- ${esc}[10D${esc}[10X${esc}[10DGi1/0/3 up`r`n"
    $logger.Close()
    $content = Get-Content -Raw -LiteralPath $path
    Assert-True ($content -notmatch 'More') "the pager prompt reached the log: '$content'"
    Assert-True (($content -split "`r?`n" | Where-Object { $_ -match 'Gi1/0/' }).Count -eq 3) "interface lines lost: '$content'"
}

Test-Case 'the key that answers a pager prompt is not logged as typed input' {
    $path = Join-Path $logDir 'more-key.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $opts.IncludeInput = $true
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    Write-HostText $logger "first page`r`n --More-- "
    $key = [System.Text.Encoding]::UTF8.GetBytes(' ')
    $logger.WriteFromUser($key, 0, 1)
    Write-HostText $logger ("`b" * 10 + ' ' * 10 + "`b" * 10 + "second page`r`n")
    $logger.Close()
    $content = Get-Content -Raw -LiteralPath $path
    Assert-True ($content -match '(?m)^second page') "the answer to the pager was written into the line: '$content'"
}

Test-Case 'a prompt without a newline reaches the file once the device goes quiet' {
    $path = Join-Path $logDir 'idle-prompt.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    Write-HostText $logger "Switch#"
    Start-Sleep -Milliseconds 1200
    $before = Get-Content -Raw -LiteralPath $path
    $logger.Close()
    Assert-True ($before -match 'Switch#') "prompt not flushed while the session was open: '$before'"
}

Test-Case 'an escape sequence split across two writes does not leak' {
    $path = Join-Path $logDir 'split.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    $esc = [char]27
    $a = [System.Text.Encoding]::UTF8.GetBytes("${esc}[3")
    $b = [System.Text.Encoding]::UTF8.GetBytes("1mVISIBLE")
    $logger.WriteFromHost($a, 0, $a.Length)
    Start-Sleep -Milliseconds 300
    $logger.WriteFromHost($b, 0, $b.Length)
    $logger.Close()
    $content = Get-Content -Raw -LiteralPath $path
    Assert-True ($content -match 'VISIBLE') "text lost. Got: '$content'"
    Assert-True ($content -notmatch '1m') "the tail of the split sequence leaked into the log: '$content'"
}

Test-Case 'raw logs mask a typed password too' {
    $path = Join-Path $logDir 'raw-masked.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $opts.Format = [PSTerm.Io.LogFormat]::Raw
    $opts.IncludeInput = $true
    $opts.MaskPasswords = $true
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))

    $prompt = [System.Text.Encoding]::UTF8.GetBytes('Password: ')
    $logger.WriteFromHost($prompt, 0, $prompt.Length)
    Start-Sleep -Milliseconds 300
    $secret = [System.Text.Encoding]::UTF8.GetBytes("hunter2`r")
    $logger.WriteFromUser($secret, 0, $secret.Length)
    $logger.Close()

    $content = Get-Content -Raw -LiteralPath $path
    Assert-True ($content -notmatch 'hunter2') "the password was written to the raw log: '$content'"
    Assert-True ($content -match 'Password: ') 'the prompt itself should still be there'
}

Test-Case 'a password prompt split across reads is still recognised' {
    $path = Join-Path $logDir 'split-prompt.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $opts.IncludeInput = $true
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))

    foreach ($piece in @('Passw', 'ord: ')) {
        $b = [System.Text.Encoding]::UTF8.GetBytes($piece)
        $logger.WriteFromHost($b, 0, $b.Length)
        Start-Sleep -Milliseconds 300
    }
    $secret = [System.Text.Encoding]::UTF8.GetBytes("hunter2`r")
    $logger.WriteFromUser($secret, 0, $secret.Length)
    $logger.Close()

    $content = Get-Content -Raw -LiteralPath $path
    Assert-True ($content -notmatch 'hunter2') "the password was written to the log: '$content'"
}

Test-Case 'ordinary typing after a finished prompt is not masked' {
    $path = Join-Path $logDir 'unmasked.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $opts.IncludeInput = $true
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))

    $b = [System.Text.Encoding]::UTF8.GetBytes("Password: `r`nWelcome`r`nsw1# ")
    $logger.WriteFromHost($b, 0, $b.Length)
    Start-Sleep -Milliseconds 300
    $cmd = [System.Text.Encoding]::UTF8.GetBytes("show version`r")
    $logger.WriteFromUser($cmd, 0, $cmd.Length)
    $logger.Close()

    $content = Get-Content -Raw -LiteralPath $path
    Assert-True ($content -match 'show version') "a command typed after login was masked: '$content'"
}

Test-Case 'a second logger on the same file takes a numbered name instead of failing' {
    $path = Join-Path $logDir 'shared.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $first = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    $second = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    try {
        Assert-Equal $path $first.Path
        Assert-True ($second.Path -ne $first.Path) 'the second logger must not share the first one''s file'
        Assert-True ($second.Path -match 'shared-2\.log$') "unexpected name: $($second.Path)"
        Assert-True $second.IsOpen 'the second logger should be writing'
    }
    finally {
        $first.Close(); $second.Close()
    }
}

Test-Case 'rotated files are numbered from the original name' {
    $path = Join-Path $logDir 'rot.log'
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = $path
    $opts.MaxBytes = 50
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    $chunk = [System.Text.Encoding]::UTF8.GetBytes(('x' * 60) + "`r`n")
    1..3 | ForEach-Object { $logger.WriteFromHost($chunk, 0, $chunk.Length) }
    Start-Sleep -Milliseconds 500
    $logger.Close()

    $names = @(Get-ChildItem -LiteralPath $logDir -Filter 'rot*.log' | ForEach-Object Name)
    Assert-True ($names -contains 'rot.1.log') "expected rot.1.log among: $($names -join ', ')"
    Assert-True ($names -contains 'rot.2.log') "expected rot.2.log among: $($names -join ', ')"
    $compound = @($names | Where-Object { $_ -match '^rot\.\d+\.\d+\.log$' })
    Assert-Equal 0 $compound.Count "rotation names must not compound: $($compound -join ', ')"
}

Test-Case 'nothing is lost while the log moves on to the next file' {
    $opts = New-Object PSTerm.Io.SessionLoggerOptions
    $opts.PathTemplate = Join-Path $logDir 'turn.log'
    $opts.MaxBytes = 50
    $logger = New-Object PSTerm.Io.SessionLogger($opts, (New-Tokens @{}))
    # Every chunk is longer than a file may be, so most arrive while the writer is changing files.
    $chunk = [System.Text.Encoding]::UTF8.GetBytes(('y' * 60) + "`r`n")
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    for ($i = 1; $i -le 50; $i++) {
        $logger.WriteFromHost($chunk, 0, $chunk.Length)
        # A sleep is as long as a timer tick and would let the writer catch up every time.
        while ($watch.Elapsed.TotalMilliseconds -lt $i * 0.3) { }
    }
    $logger.Close()

    $rows = @(Get-ChildItem -LiteralPath $logDir -Filter 'turn*.log' | ForEach-Object { Get-Content -LiteralPath $_.FullName })
    Assert-Equal 50 $rows.Count 'every line must be in one of the files'
}

}
finally {
    Remove-Item -LiteralPath $logDir -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------- summary ---

Write-Host ""
Write-Host ("-" * 60)
$total = $script:Passed + $script:Failed
if ($script:Failed -eq 0) {
    Write-Host "All $total integration tests passed." -ForegroundColor Green
    exit 0
}
else {
    Write-Host "$($script:Failed) of $total integration tests FAILED." -ForegroundColor Red
    Write-Host ""
    foreach ($f in $script:Failures) { Write-Host $f -ForegroundColor Red }
    exit 1
}
