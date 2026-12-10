# Dot-sourced by Run-DeviceTests.ps1 (it uses that script's Test-Case and asserts): the importers for SecureCRT,
# MobaXterm and NetBox. The sample files are written out here; they are made up (host names and addresses from
# the documentation ranges), in the format those tools write.
Write-Host "`nInventory importers (SecureCRT, MobaXterm, NetBox)" -ForegroundColor Yellow

function New-ImportTree {
    $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('psterm-imp-' + [guid]::NewGuid().ToString('N'))
    $sessions = Join-Path $dir 'Sessions'
    foreach ($d in 'Lab\Edge', 'Console') { New-Item -ItemType Directory -Path (Join-Path $sessions $d) -Force | Out-Null }
    $w = { param($rel, $lines) [System.IO.File]::WriteAllText((Join-Path $sessions $rel), (($lines -join "`r`n") + "`r`n")) }
    & $w '__FolderData__.ini' @('S:"Folder Name"=Sessions')
    & $w 'Default.ini' @('S:"Protocol Name"=SSH2', 'S:"Hostname"=')
    & $w 'Lab\core-sw.ini' @('S:"Protocol Name"=SSH2', 'S:"Hostname"=192.0.2.1', 'D:"[SSH2] Port"=00000016', 'S:"Username"=admin', 'S:"Password V2"=02:7a8b9c0d1e2f', 'S:"Firewall Name"=None', 'Z:"Keyword Set"=00000001', '    Cisco', 'D:"Auto Reconnect"=00000001')
    & $w 'Lab\Edge\edge-sw.ini' @('S:"Protocol Name"=SSH2', 'S:"Hostname"=198.51.100.7', 'D:"[SSH2] Port"=000008AE', 'S:"Username"=ops', 'S:"Firewall Name"=Session:Lab/core-sw')
    & $w 'Lab\old-router.ini' @('S:"Protocol Name"=Telnet', 'S:"Hostname"=192.0.2.9', 'D:"Port"=00000017')
    & $w 'Console\con-sw1.ini' @('S:"Protocol Name"=Serial', 'S:"Com Port"=COM4', 'D:"Baud Rate"=00002580', 'D:"Data Bits"=00000008', 'D:"Parity"=00000002', 'D:"Stop Bits"=00000000', 'D:"Flow Control"=00000004')
    & $w 'legacy-rlogin.ini' @('S:"Protocol Name"=RLogin', 'S:"Hostname"=192.0.2.50')
    & $w 'empty-host.ini' @('S:"Protocol Name"=SSH2', 'S:"Hostname"=')
    & $w 'notes.ini' @('this is not a session file')
    $sessions
}

Test-Case 'SecureCRT: the folder tree, host, port, user, protocol and jump host come across' {
    $sessions = New-ImportTree
    try {
        $r = Import-PSTermSecureCrt -Path $sessions
        $by = @{}; foreach ($p in @($r.Profiles)) { $by[$p.name] = $p }
        Assert-Equal 4 @($r.Profiles).Count (($r.Profiles | ForEach-Object name) -join ',')
        $core = $by['core-sw']
        Assert-Equal 'SecureCRT/Lab' $core.folder
        Assert-Equal '192.0.2.1' $core.ssh.host
        Assert-Equal 22 $core.ssh.port 'hex 00000016 is 22'
        Assert-Equal 'admin' $core.ssh.user
        $edge = $by['edge-sw']
        Assert-Equal 'SecureCRT/Lab/Edge' $edge.folder
        Assert-Equal 2222 $edge.ssh.port 'hex 000008AE is 2222'
        Assert-Equal 'admin@192.0.2.1' $edge.ssh.proxyJump 'Firewall: Session:Lab/core-sw'
        Assert-Equal 'Telnet' $by['old-router'].type
        Assert-Equal 23 $by['old-router'].telnet.port
        $con = $by['con-sw1']
        Assert-Equal 'Serial' $con.type
        Assert-Equal 'COM4' $con.serial.portName
        Assert-Equal 9600 $con.serial.baudRate
        Assert-Equal 'Even' $con.serial.parity
        Assert-Equal 'XOnXOff' $con.serial.handshake
        Assert-True (-not $by.ContainsKey('Default') -and -not $by.ContainsKey('__FolderData__')) 'the template and the folder file are not sessions'
    }
    finally { Remove-Item -LiteralPath (Split-Path $sessions -Parent) -Recurse -Force -ErrorAction SilentlyContinue }
}
Test-Case 'SecureCRT: a password is never read, and what was left out is counted' {
    $sessions = New-ImportTree
    try {
        $r = Import-PSTermSecureCrt -Path $sessions
        $json = $r.Profiles | ConvertTo-Json -Depth 8
        Assert-True ($json -notmatch '7a8b9c0d1e2f') 'the encrypted password text is in a profile'
        $left = $r.Left -join ';'
        Assert-True ($left -match 'RLogin sessions \(1\)') $left
        Assert-True ($left -match 'no host name \(1\)') $left
        Assert-True ($left -match 'not session files \(1\)') $left
    }
    finally { Remove-Item -LiteralPath (Split-Path $sessions -Parent) -Recurse -Force -ErrorAction SilentlyContinue }
}
Test-Case 'SecureCRT: one session file can be imported by itself' {
    $sessions = New-ImportTree
    try {
        $r = Import-PSTermSecureCrt -Path (Join-Path $sessions 'Lab\core-sw.ini') -BaseFolder 'Imported'
        Assert-Equal 1 @($r.Profiles).Count
        Assert-Equal 'Imported' $r.Profiles[0].folder
    }
    finally { Remove-Item -LiteralPath (Split-Path $sessions -Parent) -Recurse -Force -ErrorAction SilentlyContinue }
}

$script:MobaSample = @(
    # What a real MobaXterm.ini has besides the sessions: [Misc] keeps a copy of the last session as LastSession=.
    '[Misc]', 'PasswordsInRegistry=0', 'LastSession=192.0.2.99 (root)| #109#0%192.0.2.99%22%root%%-1%-1%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%-1%_Std_Colors_0_%80%24%0%1%-1%<none>%%0#0# #-1',
    '[LastInstanceSessions]', '0=', '1=Network\Switches\Access-Sw2',
    '[Bookmarks]', 'SubRep=', 'ImgNum=42',
    'Dist-Sw1=#109#0%192.0.2.21%22%netops%%-1%-1%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1%#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,180%0%-1%0%%xterm%-1%-1%_Std_Colors_0_%80%24%0%1%-1%<none>%%0#0#core switch__DIEZE__1#-1',
    'Reference=#109#0%localhost%22%<default>%%-1%-1%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1%#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,180%0%-1%0%%xterm%-1%-1%_Std_Colors_0_%80%24%0%1%-1%<none>%%0#0# #-1',
    'Desktop1=#91#4%192.0.2.30%3389%admin%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%#0#0# #-1',
    'Files=#130#7%192.0.2.31%22%ftp%0%0%%%0%0%%%%%%%%#0#0# #-1',
    '[Bookmarks_1]', 'SubRep=Network\Switches', 'ImgNum=41',
    'Access-Sw2=#109#0%192.0.2.22%2200%ops%%-1%-1%%jump1__PIPE__jump2%22__PIPE__2222%bastion__PIPE__ops%%0%0%0%%%-1%0%0%0%%1080%%0%0%1%#MobaFont%10%0%0%#0# #-1',
    'Old-Router=#98#1%192.0.2.40%2323%%%-1%-1%%%%%0%0%0%%1080%%0%0%1#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%-1%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%1%-1#0#old gear#-1',
    'Shell1=#97#10%0%#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%-1%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%0%-1#0# #-1',
    'Console1=#131#8%COM3%9600%0%0%0%%%0%0%#0#0# #-1')

Test-Case 'MobaXterm: SSH sessions come across with their folders, user, port, comment and gateways' {
    $r = ConvertFrom-PSTermMobaXtermSessions -Lines $script:MobaSample
    $by = @{}; foreach ($p in @($r.Profiles)) { $by[$p.name] = $p }
    Assert-Equal 4 @($r.Profiles).Count (($r.Profiles | ForEach-Object name) -join ',')
    Assert-True (-not $by.ContainsKey('LastSession')) 'a line of another section ([Misc]) became a connection'
    $d = $by['Dist-Sw1']
    Assert-Equal 'MobaXterm' $d.folder
    Assert-Equal '192.0.2.21' $d.ssh.host
    Assert-Equal 'netops' $d.ssh.user
    Assert-Equal 22 $d.ssh.port
    Assert-Equal 'core switch#1' $d.notes '__DIEZE__ is a #'
    Assert-Equal '' $by['Reference'].ssh.user '<default> is no user name'
    $a = $by['Access-Sw2']
    Assert-Equal 'MobaXterm/Network/Switches' $a.folder
    Assert-Equal 2200 $a.ssh.port
    Assert-Equal 'bastion@jump1,ops@jump2:2222' $a.ssh.proxyJump
    $t = $by['Old-Router']
    Assert-Equal 'Telnet' $t.type; Assert-Equal '192.0.2.40' $t.telnet.host; Assert-Equal 2323 $t.telnet.port; Assert-Equal 'old gear' $t.notes
    Assert-Equal 'MobaXterm/Network/Switches' $t.folder
}
Test-Case 'MobaXterm: kinds PSTerm has no import for are counted, not guessed at' {
    $r = ConvertFrom-PSTermMobaXtermSessions -Lines $script:MobaSample
    $left = $r.Left -join ';'
    Assert-True ($left -match 'RDP sessions \(1\)' -and $left -match 'SFTP sessions \(1\)' -and $left -match 'serial sessions \(1\)' -and $left -match 'local shell[^;]*\(1\)') $left
}
Test-Case 'MobaXterm: a file is read from disk (Windows-1252), and a file that is not an export is refused' {
    $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('psterm-moba-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $good = Join-Path $dir 'x.mxtsessions'
        $text = ($script:MobaSample -join "`r`n").Replace('core switch', "Br$([char]0xFC)cke")
        [System.IO.File]::WriteAllBytes($good, [System.Text.Encoding]::GetEncoding(28591).GetBytes($text))
        $r = Import-PSTermMobaXterm -Path $good
        Assert-True ($r.Profiles[0].notes -eq "Br$([char]0xFC)cke#1") "notes: $($r.Profiles[0].notes)"
        $bad = Join-Path $dir 'y.txt'; [System.IO.File]::WriteAllText($bad, 'hello')
        $threw = $false; try { Import-PSTermMobaXterm -Path $bad } catch { $threw = $true }
        Assert-True $threw 'a text file was accepted'
    }
    finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

function ConvertTo-NbObject { param([string]$Json) $Json | ConvertFrom-Json }

Test-Case 'NetBox: primary address without its prefix, site and role folders, devices with no address counted' {
    $devices = ConvertTo-NbObject @'
[
 {"name":"sw-a1","site":{"name":"Amsterdam"},"role":{"name":"Access Switch"},"primary_ip4":{"address":"192.0.2.10/24"},"primary_ip":{"address":"192.0.2.10/24"},"description":"rack 4"},
 {"name":"sw-b1","site":{"name":"Berlin"},"device_role":{"name":"Core"},"primary_ip6":{"address":"2001:db8::5/64"}},
 {"name":"pdu-1","site":{"name":"Berlin"},"role":{"name":"PDU"},"primary_ip4":null,"oob_ip":{"address":"198.51.100.4/24"}},
 {"name":"spare-1","site":{"name":"Berlin"},"role":{"name":"Switch"},"primary_ip4":null,"primary_ip6":null,"oob_ip":null}
]
'@
    $r = ConvertFrom-PSTermNetBoxDevices -Devices $devices
    Assert-Equal 3 @($r.Profiles).Count
    $by = @{}; foreach ($p in @($r.Profiles)) { $by[$p.name] = $p }
    Assert-Equal '192.0.2.10' $by['sw-a1'].ssh.host
    Assert-Equal 'NetBox/Amsterdam' $by['sw-a1'].folder
    Assert-Equal 'rack 4' $by['sw-a1'].notes
    Assert-Equal '2001:db8::5' $by['sw-b1'].ssh.host
    Assert-Equal '198.51.100.4' $by['pdu-1'].ssh.host 'the out-of-band address is the last resort'
    Assert-True (($r.Left -join ';') -match 'no primary IP address \(1\)') ($r.Left -join ';')
    $role = ConvertFrom-PSTermNetBoxDevices -Devices $devices -GroupBy Role
    Assert-Equal 'NetBox/Core' (@($role.Profiles | Where-Object name -eq 'sw-b1')[0].folder) 'NetBox 3 calls it device_role'
    $both = ConvertFrom-PSTermNetBoxDevices -Devices $devices -GroupBy SiteRole -BaseFolder 'Inventory'
    Assert-Equal 'Inventory/Amsterdam/Access Switch' (@($both.Profiles | Where-Object name -eq 'sw-a1')[0].folder)
    $none = ConvertFrom-PSTermNetBoxDevices -Devices $devices -GroupBy None
    Assert-Equal 'NetBox' (@($none.Profiles | Where-Object name -eq 'sw-a1')[0].folder)
}

# A NetBox that answers on the loopback address: two pages, a token check, and a path whose "next" points elsewhere.
function Start-MockNetBox {
    $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $probe.Start(); $port = $probe.LocalEndpoint.Port; $probe.Stop()
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("http://127.0.0.1:$port/")
    $listener.Start()
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($listener, $port)
        $seen = New-Object System.Collections.ArrayList
        while ($listener.IsListening) {
            try { $ctx = $listener.GetContext() } catch { break }
            $req = $ctx.Request; $res = $ctx.Response
            $auth = [string]$req.Headers['Authorization']
            $path = $req.Url.AbsolutePath
            if ($auth -ne 'Token good-token') { $res.StatusCode = 403; $body = '{"detail":"Invalid token"}' }
            else {
                $offset = [int]($req.QueryString['offset'] + 0)
                $dev = { param($n, $ip) "{`"name`":`"$n`",`"site`":{`"name`":`"S1`"},`"role`":{`"name`":`"R1`"},`"primary_ip4`":{`"address`":`"$ip/24`"}}" }
                if ($path -like '/evil/*') { $body = "{`"count`":2,`"next`":`"http://other.invalid/api/dcim/devices/?offset=1`",`"results`":[$(& $dev 'e1' '192.0.2.1')]}" }
                elseif ($offset -eq 0) { $body = "{`"count`":3,`"next`":`"http://127.0.0.1:$port$($path)?limit=2&offset=2&$($req.Url.Query.TrimStart('?') -replace '(^|&)(limit|offset)=[^&]*','')`",`"results`":[$(& $dev 'd1' '192.0.2.11'),$(& $dev 'd2' '192.0.2.12')]}" }
                else { $body = "{`"count`":3,`"next`":null,`"results`":[$(& $dev 'd3' '192.0.2.13')]}" }
            }
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
            $res.ContentType = 'application/json'; $res.ContentLength64 = $bytes.Length
            $res.OutputStream.Write($bytes, 0, $bytes.Length); $res.Close()
        }
    }).AddArgument($listener).AddArgument($port)
    $handle = $ps.BeginInvoke()
    [pscustomobject]@{ Listener = $listener; Ps = $ps; Handle = $handle; Url = "http://127.0.0.1:$port" }
}
function Stop-MockNetBox { param($Server) try { $Server.Listener.Stop(); $Server.Listener.Close() } catch { }; try { $Server.Ps.Stop() } catch { }; $Server.Ps.Dispose() }

Test-Case 'NetBox: both pages are read with the token, and the devices turn into connections' {
    $server = Start-MockNetBox
    try {
        $devices = @(Get-PSTermNetBoxDevices -Url $server.Url -Token 'good-token' -Query 'site=s1' -AllowInsecure -PageSize 2 -TimeoutSeconds 10)
        Assert-Equal 3 $devices.Count 'two pages'
        $r = ConvertFrom-PSTermNetBoxDevices -Devices $devices
        Assert-Equal 3 @($r.Profiles).Count
        Assert-Equal '192.0.2.13' (@($r.Profiles | Where-Object name -eq 'd3')[0].ssh.host)
    }
    finally { Stop-MockNetBox $server }
}
Test-Case 'NetBox: a refused token is reported in words, and a "next" address on another host is not followed' {
    $server = Start-MockNetBox
    try {
        $msg = ''
        try { Get-PSTermNetBoxDevices -Url $server.Url -Token 'wrong' -AllowInsecure -TimeoutSeconds 10 | Out-Null } catch { $msg = $_.Exception.Message }
        Assert-True ($msg -match 'refused the token') "message: $msg"
        $msg = ''
        try { Get-PSTermNetBoxDevices -Url "$($server.Url)/evil" -Token 'good-token' -AllowInsecure -TimeoutSeconds 10 | Out-Null } catch { $msg = $_.Exception.Message }
        Assert-True ($msg -match 'token is not sent there') "message: $msg"
    }
    finally { Stop-MockNetBox $server }
}
Test-Case 'NetBox: plain http is refused without the explicit allowance, and a bad address is refused' {
    $msg = ''
    try { Get-PSTermNetBoxDevices -Url 'http://netbox.example.com' -Token 't' | Out-Null } catch { $msg = $_.Exception.Message }
    Assert-True ($msg -match 'http://') "message: $msg"
    $msg = ''
    try { Get-PSTermNetBoxDevices -Url 'netbox.example.com' -Token 't' | Out-Null } catch { $msg = $_.Exception.Message }
    Assert-True ($msg -match 'not a web address') "message: $msg"
}

Test-Case 'PuTTY .reg file: sessions are read without touching the registry; folders, user@host and .ppk keys are handled' {
    $file = Join-Path ([System.IO.Path]::GetTempPath()) ('psterm-putty-' + [guid]::NewGuid().ToString('N') + '.reg')
    $reg = @(
        'Windows Registry Editor Version 5.00', '',
        '[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions]', '',
        '[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Default%20Settings]', '"HostName"=""', '',
        '[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\core%20sw1]',
        '"HostName"="netops@192.0.2.21"', '"PortNumber"=dword:00000816', '"Protocol"="ssh"',
        '"PublicKeyFile"="C:\\Keys\\ops.ppk"', '"Colour0"=hex:01,02,03,\', '  04,05,06', '"Folder"="Lab\\Core"', '',
        '[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\old router]',
        '"HostName"="192.0.2.22"', '"Protocol"="telnet"', '"PortNumber"=dword:00000017', '"BackspaceIsDelete"=dword:00000000', '',
        '[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\con]',
        '"Protocol"="serial"', '"SerialLine"="COM5"', '"SerialSpeed"=dword:00002580', '"SerialParity"=dword:00000002', '',
        '[HKEY_CURRENT_USER\Software\Other\Thing]', '"HostName"="203.0.113.1"'
    )
    [System.IO.File]::WriteAllText($file, ($reg -join "`r`n"), [System.Text.Encoding]::Unicode)
    try {
        $r = Import-PuttySessions -Path $file
        $by = @{}; foreach ($p in @($r.Profiles)) { $by[$p.name] = $p }
        Assert-Equal 'con,core sw1,old router' ((@($by.Keys) | Sort-Object) -join ',')
        $core = $by['core sw1']
        Assert-Equal '192.0.2.21|netops|2070|PuTTY/Lab/Core' "$($core.ssh.host)|$($core.ssh.user)|$($core.ssh.port)|$($core.folder)"
        Assert-Equal '' ([string]$core.ssh.identityFile) 'a .ppk key was taken over'
        Assert-True (@($r.Left) -match 'ops\.ppk') "left: $(@($r.Left) -join '; ')"
        Assert-Equal 'Telnet|192.0.2.22|23|Backspace' "$($by['old router'].type)|$($by['old router'].telnet.host)|$($by['old router'].telnet.port)|$($by['old router'].terminal.backspace)"
        Assert-Equal 'Serial|COM5|9600|Even' "$($by['con'].type)|$($by['con'].serial.portName)|$($by['con'].serial.baudRate)|$($by['con'].serial.parity)"

        [System.IO.File]::WriteAllText($file, 'just some text')
        $m = try { Import-PuttySessions -Path $file | Out-Null; 'no error' } catch { $_.Exception.Message }
        Assert-True ($m -match 'not a registry file') $m
    }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}

Test-Case 'Import folder: into another folder or the top level, with or without the source''s subfolders' {
    $make = { @(foreach ($f in 'PuTTY', 'PuTTY/Lab/Core', 'Elsewhere') { $p = New-PSTermProfile -Name $f; $p.folder = $f; $p }) }
    $ps = & $make; Set-PSTermImportFolder -Profiles $ps -From 'PuTTY' -To 'Sites/Old'
    Assert-Equal 'Sites/Old|Sites/Old/Lab/Core|Sites/Old/Elsewhere' (($ps | ForEach-Object folder) -join '|')
    $ps = & $make; Set-PSTermImportFolder -Profiles $ps -From 'PuTTY' -To ''
    Assert-Equal '|Lab/Core|Elsewhere' (($ps | ForEach-Object folder) -join '|')
    $ps = & $make; Set-PSTermImportFolder -Profiles $ps -From 'PuTTY' -To 'Flat' -Flatten
    Assert-Equal 'Flat|Flat|Flat' (($ps | ForEach-Object folder) -join '|')
    $ps = & $make; Set-PSTermImportFolder -Profiles $ps -From '' -To 'Base'
    Assert-Equal 'Base/PuTTY|Base/PuTTY/Lab/Core|Base/Elsewhere' (($ps | ForEach-Object folder) -join '|')
}
