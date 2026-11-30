# Dot-sourced by Run-DeviceTests.ps1 (it uses that script's Test-Case and asserts): PSTerm as a module, imported in a
# fresh PowerShell of the same edition (a module that works only in the session that loaded the scripts proves nothing).
Write-Host "`nThe PSTerm module" -ForegroundColor Yellow

function Start-MockTelnet {
    # A device that speaks Telnet on the loopback address: a prompt, an echo, and the text of "show version" from the fixtures.
    param([string]$ShowVersion)
    $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $probe.Start(); $port = $probe.LocalEndpoint.Port; $probe.Stop()
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $port)
    $listener.Start()
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($listener, $showVersion)
        $enc = [System.Text.Encoding]::ASCII
        while ($true) {
            try { $client = $listener.AcceptTcpClient() } catch { break }
            try {
                $stream = $client.GetStream()
                $send = { param($t) $b = $enc.GetBytes($t); $stream.Write($b, 0, $b.Length); $stream.Flush() }
                & $send "`r`nsw1#"
                $line = New-Object System.Text.StringBuilder
                $buf = New-Object byte[] 256
                $skip = 0
                while ($true) {
                    $n = $stream.Read($buf, 0, $buf.Length)
                    if ($n -le 0) { break }
                    for ($i = 0; $i -lt $n; $i++) {
                        $c = $buf[$i]
                        if ($skip -gt 0) { $skip--; continue }
                        if ($c -eq 255) { $skip = 2; continue }                       # a Telnet option: IAC, verb, option
                        if ($c -eq 13) {
                            $cmd = $line.ToString(); [void]$line.Clear()
                            $body = $(if ($cmd -eq 'show version') { $showVersion } else { '' })
                            & $send "`r`n$body`r`nsw1#"
                        }
                        elseif ($c -eq 10 -or $c -eq 0) { }
                        else { [void]$line.Append([char]$c); & $send ([string][char]$c) }   # the device echoes what is typed
                    }
                }
            }
            catch { }
            finally { try { $client.Close() } catch { } }
        }
    }).AddArgument($listener).AddArgument($ShowVersion)
    $handle = $ps.BeginInvoke()
    [pscustomobject]@{ Listener = $listener; Ps = $ps; Handle = $handle; Port = $port }
}
function Stop-MockTelnet { param($Server) try { $Server.Listener.Stop() } catch { }; try { $Server.Ps.Stop() } catch { }; $Server.Ps.Dispose() }

Test-Case 'module: the manifest is valid and carries the same version as src\version.txt' {
    $manifest = Test-ModuleManifest -Path (Join-Path $root 'PSTerm.psd1') -ErrorAction Stop
    $file = (Get-Content -Raw (Join-Path (Join-Path $root 'src') 'version.txt')).Trim()
    Assert-Equal $file ([string]$manifest.Version) 'PSTerm.psd1 and src\version.txt disagree'
    # What the manifest promises must be what the module exports (checked below, in the fresh session).
    Assert-True (@($manifest.ExportedFunctions.Keys).Count -ge 40) 'the export list is short'
}
Test-Case 'module: imported in a fresh session it exports the scripting API and nothing of the plumbing, and talks to a device' {
    $raw = Get-Content -Raw (Join-Path $PSScriptRoot 'ntc\cisco_ios_show_version.raw')
    $server = Start-MockTelnet -ShowVersion ($raw -replace "`r?`n", "`r`n")
    $temp = Join-Path ([System.IO.Path]::GetTempPath()) ('psterm-mod-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $temp | Out-Null
    try {
        $script = Join-Path $temp 'child.ps1'
        @"
`$ErrorActionPreference = 'Stop'
Import-Module '$($root.Replace("'", "''"))\PSTerm.psd1' -Force
`$m = Get-Module PSTerm
'exported=' + @(`$m.ExportedFunctions.Keys).Count
'private=' + [bool](Get-Command Add-PSTermImportNote -ErrorAction SilentlyContinue)
'missing=' + (@(`$m.ExportedFunctions.Keys | Where-Object { -not (Get-Command `$_ -Module PSTerm -ErrorAction SilentlyContinue) }).Count)
'version=' + (Get-PSTermVersion)
`$store = Import-PSTermProfiles -Root '$($temp.Replace("'", "''"))'
`$p = New-PSTermProfile -Name 'mock' -Type Telnet
`$p.telnet.host = '127.0.0.1'; `$p.telnet.port = $($server.Port)
`$s = Connect-PSTermDevice -Profile `$p -Store `$store -Root '$($temp.Replace("'", "''"))' -Enter -TimeoutSec 20
try {
    `$r = Invoke-PSTermCommand `$s 'show version' -Parse
    'succeeded=' + `$r.Succeeded
    'template=' + `$r.Template
    'rows=' + @(`$r.Rows).Count
    'hostname=' + @(`$r.Rows)[0].HOSTNAME
}
finally { Disconnect-PSTermDevice `$s }
"@ | Set-Content -LiteralPath $script -Encoding UTF8
        $exe = (Get-Process -Id $PID).Path
        $out = @(& $exe -NoProfile -ExecutionPolicy Bypass -File $script 2>&1 | ForEach-Object { "$_" })
        $text = $out -join "`n"
        $kv = @{}; foreach ($l in $out) { if ($l -match '^(\w+)=(.*)$') { $kv[$Matches[1]] = $Matches[2] } }
        Assert-True ($kv.ContainsKey('rows')) "the child did not get that far:`n$text"
        Assert-True ([int]$kv['exported'] -ge 40) $text
        Assert-Equal 'False' $kv['private'] 'a helper of the program leaked out of the module'
        Assert-Equal '0' $kv['missing'] 'the manifest names a function the module does not export'
        Assert-Equal (Get-Content -Raw (Join-Path (Join-Path $root 'src') 'version.txt')).Trim() $kv['version']
        Assert-Equal 'True' $kv['succeeded'] $text
        Assert-True ($kv['template'] -match 'cisco_ios_show_version') "template: $($kv['template'])"
        Assert-Equal '1' $kv['rows'] $text
        Assert-True ($kv['hostname'] -ne '') "no host name in the parsed row:`n$text"
    }
    finally { Stop-MockTelnet $server; Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
}
