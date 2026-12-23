# Updates (src\Update.ps1) and shortcuts (src\Shortcuts.ps1). Dot-sourced by Run-DeviceTests.ps1. The releases
# come from a stand-in server on this PC that answers in the shape of the GitHub API.

Write-Host "`nUpdates and shortcuts" -ForegroundColor Yellow

function Start-MockWeb {
    # Routes: path -> @{ Status; Bytes; Location }. They can be filled in after the server has started.
    $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $probe.Start(); $port = $probe.LocalEndpoint.Port; $probe.Stop()
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("http://127.0.0.1:$port/")
    $listener.Start()
    $routes = [hashtable]::Synchronized(@{})
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($listener, $routes)
        while ($listener.IsListening) {
            try { $ctx = $listener.GetContext() } catch { break }
            $res = $ctx.Response
            $route = $routes[$ctx.Request.Url.AbsolutePath]
            if (-not $route) { $res.StatusCode = 404; $bytes = [byte[]]@() }
            else {
                $res.StatusCode = $(if ($route.ContainsKey('Status')) { $route.Status } else { 200 })
                if ($route.ContainsKey('Location')) { $res.AddHeader('Location', $route.Location) }
                $bytes = $(if ($route.ContainsKey('Bytes')) { [byte[]]$route.Bytes } else { [byte[]]@() })
            }
            $res.ContentLength64 = $bytes.Length
            $res.OutputStream.Write($bytes, 0, $bytes.Length); $res.Close()
        }
    }).AddArgument($listener).AddArgument($routes)
    $handle = $ps.BeginInvoke()
    [pscustomobject]@{ Listener = $listener; Ps = $ps; Handle = $handle; Routes = $routes; Url = "http://127.0.0.1:$port" }
}
function Stop-MockWeb { param($Server) try { $Server.Listener.Stop(); $Server.Listener.Close() } catch { }; try { $Server.Ps.Stop() } catch { }; $Server.Ps.Dispose() }

function New-UpdateFolder {
    param([hashtable]$Files)
    $folder = Join-Path ([System.IO.Path]::GetTempPath()) ('pstu-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($folder)
    foreach ($name in $Files.Keys) {
        $path = Join-Path $folder $name
        [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($path))
        [System.IO.File]::WriteAllText($path, $Files[$name])
    }
    $folder
}

function Read-UpdateFile { param($Folder, $Name) [System.IO.File]::ReadAllText((Join-Path $Folder $Name)) }

function Set-MockRelease {
    # Publishes a release of -Files on the stand-in server and returns the address of its description.
    param($Server, [hashtable]$Files, [string]$Version = '9.8.7', [string]$Sum = '', [string[]]$ExtraEntries = @())
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $stage = New-UpdateFolder $Files
    $zip = "$stage.zip"
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip)
    if ($ExtraEntries.Count) {
        $archive = [System.IO.Compression.ZipFile]::Open($zip, [System.IO.Compression.ZipArchiveMode]::Update)
        foreach ($name in $ExtraEntries) { $w = New-Object System.IO.StreamWriter($archive.CreateEntry($name).Open()); $w.Write('x'); $w.Dispose() }
        $archive.Dispose()
    }
    $bytes = [System.IO.File]::ReadAllBytes($zip)
    if (-not $Sum) { $Sum = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() }
    Remove-Item -LiteralPath $stage, $zip -Recurse -Force
    $name = "PSTerm-$Version.zip"
    $json = @{ tag_name = "v$Version"; body = "Line one`nLine two"; html_url = 'https://github.com/example/releases/1'
        assets = @(@{ name = $name; browser_download_url = "$($Server.Url)/download/$name" }, @{ name = 'SHA256SUMS'; browser_download_url = "$($Server.Url)/sums" }) } | ConvertTo-Json -Depth 5
    $Server.Routes['/latest'] = @{ Bytes = [System.Text.Encoding]::UTF8.GetBytes($json) }
    # GitHub answers a download with a redirect to where the file really is.
    $Server.Routes["/download/$name"] = @{ Status = 302; Location = '/store/file' }
    $Server.Routes['/store/file'] = @{ Bytes = $bytes }
    $Server.Routes['/sums'] = @{ Bytes = [System.Text.Encoding]::ASCII.GetBytes("$Sum  $name`r`n") }
    "$($Server.Url)/latest"
}

function Get-ThrownMessage { param([scriptblock]$Body) try { & $Body | Out-Null; 'no error' } catch { $_.Exception.Message } }

Test-Case 'Update: versions are compared as numbers, and an automatic check is due once a day' {
    Assert-True (Test-PSTermNewerVersion -Current '2.9.0' -Candidate '2.10.0') '2.10 is newer than 2.9'
    foreach ($candidate in '2.1.0', '2.0.9', '', 'v3', '3.0') { Assert-True (-not (Test-PSTermNewerVersion -Current '2.1.0' -Candidate $candidate)) "'$candidate' taken as newer" }
    Assert-True ((Get-PSTermVersion) -match '^\d+\.\d+\.\d+$') 'this copy has no version'
    $root = New-UpdateFolder @{}
    try {
        $now = [datetime]'2026-12-04 10:00:00'
        Assert-True (Test-PSTermUpdateCheckDue -UpdateState (Get-PSTermUpdateState -Root $root) -Now $now) 'never checked'
        Set-PSTermUpdateState -Root $root -Version '9.8.7' -Now $now
        $state = Get-PSTermUpdateState -Root $root
        Assert-Equal '9.8.7' $state.version
        Assert-True (-not (Test-PSTermUpdateCheckDue -UpdateState $state -Now $now.AddHours(5))) 'due after five hours'
        Assert-True (Test-PSTermUpdateCheckDue -UpdateState $state -Now $now.AddHours(21)) 'not due the next morning'
        Assert-True (Test-PSTermUpdateCheckDue -UpdateState $state -Now $now.AddDays(-3)) 'a clock set back stops the checks'
        [System.IO.File]::WriteAllText((Get-PSTermUpdateStatePath -Root $root), 'not json')
        Assert-Equal '' (Get-PSTermUpdateState -Root $root).version
    }
    finally { Remove-Item -LiteralPath $root -Recurse -Force }
}

Test-Case 'Update: the newest release is read; no release is no error; plain http is refused' {
    $server = Start-MockWeb
    try {
        $url = Set-MockRelease $server @{ 'PSTerm.ps1' = 'x'; 'src\version.txt' = '9.8.7' }
        $release = Get-PSTermLatestRelease -Url $url -AllowInsecure
        Assert-Equal '9.8.7|PSTerm-9.8.7.zip' "$($release.Version)|$($release.ZipName)"
        Assert-True ($release.ZipUrl -and $release.SumsUrl -and $release.Notes -match 'Line two') 'fields missing'
        Assert-Equal 0 @(Get-PSTermLatestRelease -Url "$($server.Url)/nothing" -AllowInsecure).Count
        $m = Get-ThrownMessage { Get-PSTermLatestRelease -Url $url }
        Assert-True ($m -match 'plain http') $m
        Assert-True ((Get-PSTermUpdateSource) -like 'https://api.github.com/repos/*/releases/latest') 'unexpected source'
    }
    finally { Stop-MockWeb $server }
}

Test-Case 'Update: the package is downloaded through the redirect, checked against its sum and unpacked' {
    $server = Start-MockWeb
    try {
        $url = Set-MockRelease $server @{ 'PSTerm.ps1' = 'new'; 'src\version.txt' = '9.8.7'; 'src\Extra.ps1' = 'extra' }
        $got = Get-PSTermUpdatePackage -Release (Get-PSTermLatestRelease -Url $url -AllowInsecure) -AllowInsecure
        try { Assert-Equal 'new|extra' "$(Read-UpdateFile $got.Folder 'PSTerm.ps1')|$(Read-UpdateFile $got.Folder 'src\Extra.ps1')" }
        finally { Remove-Item -LiteralPath $got.Work -Recurse -Force }

        $before = @(Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Directory -Filter 'psterm-update-*').Count
        $cases = @(
            @{ Sum = ('0' * 64); Files = @{ 'PSTerm.ps1' = 'x'; 'src\version.txt' = '9.8.7' }; Extra = @(); Expect = 'does not match its checksum' }
            @{ Sum = ''; Files = @{ 'PSTerm.ps1' = 'x'; 'src\version.txt' = '1.0.0' }; Extra = @(); Expect = 'holds version' }
            @{ Sum = ''; Files = @{ 'readme.txt' = 'x' }; Extra = @(); Expect = 'does not hold a PSTerm' }
            @{ Sum = ''; Files = @{ 'PSTerm.ps1' = 'x'; 'src\version.txt' = '9.8.7' }; Extra = @('../outside.txt'); Expect = 'outside its folder' }
        )
        foreach ($case in $cases) {
            $url = Set-MockRelease $server $case.Files -Sum $case.Sum -ExtraEntries $case.Extra
            $release = Get-PSTermLatestRelease -Url $url -AllowInsecure
            $m = Get-ThrownMessage { Get-PSTermUpdatePackage -Release $release -AllowInsecure }
            Assert-True ($m -match $case.Expect) "expected '$($case.Expect)': $m"
        }
        Assert-Equal $before @(Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Directory -Filter 'psterm-update-*').Count 'a failed download left its folder'
    }
    finally { Stop-MockWeb $server }
}

Test-Case 'Update: the download, unpacking and install say how far they are, and a cancel before the install leaves nothing' {
    $server = Start-MockWeb
    try {
        $files = @{ 'PSTerm.ps1' = 'new'; 'src\version.txt' = '9.8.7'; 'src\Extra.ps1' = ('x' * 200000) }
        $url = Set-MockRelease $server $files
        $release = Get-PSTermLatestRelease -Url $url -AllowInsecure
        $progress = [hashtable]::Synchronized(@{ Step = ''; Done = 0L; Total = 0L; Cancel = $false })
        $got = Get-PSTermUpdatePackage -Release $release -AllowInsecure -Progress $progress
        try {
            Assert-Equal 'Unpack' $progress.Step
            Assert-Equal 3 $progress.Total
            Assert-Equal 3 $progress.Done
            $root = New-UpdateFolder @{ 'PSTerm.ps1' = 'old'; 'src\version.txt' = '2.0.0' }
            try {
                $r = Install-PSTermUpdate -Package $got.Folder -Root $root -Progress $progress
                Assert-Equal 'Install' $progress.Step
                Assert-Equal "$($r.Files)/$($r.Files)" "$($progress.Done)/$($progress.Total)"
            }
            finally { Remove-Item -LiteralPath $root -Recurse -Force }
        }
        finally { Remove-Item -LiteralPath $got.Work -Recurse -Force }

        $before = @(Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Directory -Filter 'psterm-update-*').Count
        $progress = [hashtable]::Synchronized(@{ Step = ''; Done = 0L; Total = 0L; Cancel = $true })
        $m = Get-ThrownMessage { Get-PSTermUpdatePackage -Release $release -AllowInsecure -Progress $progress }
        Assert-True ($m -match 'Cancelled') $m
        Assert-Equal $before @(Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Directory -Filter 'psterm-update-*').Count 'a cancelled download left its folder'
    }
    finally { Stop-MockWeb $server }
}

Test-Case 'Update: the new version is started once without a window to compile its core; a failure is no error' {
    $good = New-UpdateFolder @{ 'PSTerm.ps1' = "param([switch]`$NoWindow) if (-not `$NoWindow) { exit 5 }; Set-Content -LiteralPath (Join-Path `$PSScriptRoot 'ran.txt') -Value 'yes'; exit 0" }
    $bad = New-UpdateFolder @{ 'PSTerm.ps1' = 'exit 3' }
    try {
        Assert-True (Initialize-PSTermUpdatedCore -Root $good) 'a good run was reported as failed'
        Assert-Equal 'yes' (Read-UpdateFile $good 'ran.txt').Trim()
        Assert-True (-not (Initialize-PSTermUpdatedCore -Root $bad)) 'a failed run was reported as good'
        Assert-True (-not (Initialize-PSTermUpdatedCore -Root (Join-Path $bad 'missing'))) 'no PSTerm.ps1 was reported as good'
    }
    finally { Remove-Item -LiteralPath $good, $bad -Recurse -Force }
}

Test-Case 'Update: installing replaces the program, keeps what is yours and keeps the old files' {
    $root = New-UpdateFolder @{ 'PSTerm.ps1' = 'old'; 'src\version.txt' = '2.0.0'; 'src\Mine.ps1' = 'mine'; 'Profiles\profiles.json' = 'my connections'; 'Plugins\own\plugin.ps1' = 'own' }
    $package = New-UpdateFolder @{ 'PSTerm.ps1' = 'new'; 'src\version.txt' = '9.8.7'; 'src\Added\New.ps1' = 'added'; 'Profiles\profiles.json' = 'from the package'; 'bin\core.dll' = 'dll' }
    try {
        $r = Install-PSTermUpdate -Package $package -Root $root
        Assert-Equal 3 $r.Files
        Assert-Equal 'new|9.8.7|added|mine|my connections|own' (('PSTerm.ps1', 'src\version.txt', 'src\Added\New.ps1', 'src\Mine.ps1', 'Profiles\profiles.json', 'Plugins\own\plugin.ps1' | ForEach-Object { Read-UpdateFile $root $_ }) -join '|')
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $root 'bin'))) 'the compiled cache was copied'
        Assert-Equal 'old|2.0.0' "$(Read-UpdateFile $r.Backup 'PSTerm.ps1')|$(Read-UpdateFile $r.Backup 'src\version.txt')"
        [void][System.IO.Directory]::CreateDirectory((Join-Path $root '.git'))
        $m = Get-ThrownMessage { Install-PSTermUpdate -Package $package -Root $root }
        Assert-True ($m -match 'git pull') $m
    }
    finally { Remove-Item -LiteralPath $root, $package -Recurse -Force }
}

Test-Case 'Update: only changed files are written and kept, and only the last two backups stay' {
    $root = New-UpdateFolder @{
        'PSTerm.ps1' = 'old'; 'src\version.txt' = '2.0.0'; 'src\Same.ps1' = 'same'
        'Logs\update-backup-1.0.0-20260101-000000\PSTerm.ps1' = 'a'
        'Logs\update-backup-1.9.0-20260201-000000\PSTerm.ps1' = 'b'
        'Logs\update-backup-mine\note.txt' = 'kept: not one of these'
        'Logs\psterm-errors.log' = 'log'
    }
    $package = New-UpdateFolder @{ 'PSTerm.ps1' = 'new'; 'src\version.txt' = '9.8.7'; 'src\Same.ps1' = 'same' }
    try {
        $r = Install-PSTermUpdate -Package $package -Root $root
        Assert-Equal 2 $r.Files 'files written'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $r.Backup 'src\Same.ps1'))) 'an unchanged file was backed up'
        $left = @(Get-ChildItem -LiteralPath (Join-Path $root 'Logs') -Name | Sort-Object)
        Assert-Equal (@((Split-Path -Leaf $r.Backup), 'psterm-errors.log', 'update-backup-1.9.0-20260201-000000', 'update-backup-mine' | Sort-Object) -join '|') ($left -join '|')
    }
    finally { Remove-Item -LiteralPath $root, $package -Recurse -Force }
}

Test-Case 'Update: when a file cannot be written, nothing is changed' {
    # 'zdir' is a file here and a folder in the package, so writing fails after other files have been replaced.
    $root = New-UpdateFolder @{ 'PSTerm.ps1' = 'old'; 'src\version.txt' = '2.0.0'; 'zdir' = 'a file' }
    $package = New-UpdateFolder @{ 'PSTerm.ps1' = 'new'; 'src\version.txt' = '9.8.7'; 'added.txt' = 'added'; 'zdir\inner.txt' = 'x' }
    try {
        $m = Get-ThrownMessage { Install-PSTermUpdate -Package $package -Root $root }
        Assert-True ($m -match 'Nothing was changed') $m
        Assert-Equal 'old|2.0.0|a file' (('PSTerm.ps1', 'src\version.txt', 'zdir' | ForEach-Object { Read-UpdateFile $root $_ }) -join '|')
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $root 'added.txt'))) 'a new file was left behind'

        # A file another program holds is seen before anything is touched.
        $held = [System.IO.File]::Open((Join-Path $root 'src\version.txt'), 'Open', 'Read', 'None')
        try { $m = Get-ThrownMessage { Install-PSTermUpdate -Package $package -Root $root } } finally { $held.Dispose() }
        Assert-True ($m -match 'Nothing was changed.*version\.txt') $m
        Assert-Equal 'old' (Read-UpdateFile $root 'PSTerm.ps1')
    }
    finally { Remove-Item -LiteralPath $root, $package -Recurse -Force }
}

Test-Case 'Shortcut: starts Windows PowerShell on this copy without cmd, is written once and corrected after a move' {
    $root = New-UpdateFolder @{ 'PSTerm.ps1' = 'x'; 'src\icon.ico' = 'x' }
    $moved = New-UpdateFolder @{ 'PSTerm.ps1' = 'x'; 'src\icon.ico' = 'x' }
    try {
        $path = Join-Path $root 'PSTerm.lnk'
        Assert-True (Set-PSTermShortcut -Root $root -Path $path) 'not written'
        Assert-True (-not (Set-PSTermShortcut -Root $root -Path $path)) 'written again although right'
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($path)
        Assert-True ($link.TargetPath -like '*\System32\WindowsPowerShell\v1.0\powershell.exe') $link.TargetPath
        Assert-True ($link.Arguments.EndsWith('-File "' + (Join-Path $root 'PSTerm.ps1') + '"')) $link.Arguments
        Assert-True ($link.Arguments -notmatch 'cmd') 'goes through cmd'
        Assert-True (Set-PSTermShortcut -Root $moved -Path $path) 'not corrected'
        Assert-True ($shell.CreateShortcut($path).Arguments -like "*$moved*") 'still points at the old folder'
        Update-PSTermFolderShortcut -Root (Join-Path $root 'no such folder')    # must not throw
    }
    finally { Remove-Item -LiteralPath $root, $moved -Recurse -Force }
}

Test-Case 'Shortcut: offered once for each user at start, and not when PSTerm is already on the desktop or in Start' {
    $root = New-UpdateFolder @{ 'PSTerm.ps1' = 'x'; 'src\icon.ico' = 'x' }
    try {
        $desk = Join-Path $root 'desk'; $start = Join-Path $root 'start'; $marks = Join-Path $root 'marks'
        New-Item -ItemType Directory -Path $desk, $start -Force | Out-Null
        Assert-True (Test-PSTermShortcutOffer -Root $root -Desktop $desk -StartMenu $start -MarkFolder $marks) 'not offered the first time'
        Assert-True (-not (Test-PSTermShortcutOffer -Root $root -Desktop $desk -StartMenu $start -MarkFolder $marks)) 'offered twice'
        Remove-Item -LiteralPath $marks -Recurse -Force
        [void](Set-PSTermShortcut -Root $root -Path (Join-Path $start 'PSTerm.lnk'))
        Assert-True (-not (Test-PSTermShortcutOffer -Root $root -Desktop $desk -StartMenu $start -MarkFolder $marks)) 'offered although in the Start menu'
    }
    finally { Remove-Item -LiteralPath $root -Recurse -Force }
}

Test-Case 'Shortcut: on a share the icon is copied to this user and named by %LOCALAPPDATA%' {
    $root = New-UpdateFolder @{ 'PSTerm.ps1' = 'x'; 'src\icon.ico' = 'an icon' }
    $appData = $env:LOCALAPPDATA
    $env:LOCALAPPDATA = Join-Path $root 'appdata'
    $env:PSTERM_ICON_ON_SHARE = '1'
    try {
        Assert-Equal ((Join-Path $root 'src\icon.ico') + ',0') (& { $env:PSTERM_ICON_ON_SHARE = ''; Get-PSTermShortcutIcon -Root $root }) 'a folder on this PC'
        $env:PSTERM_ICON_ON_SHARE = '1'
        $path = Join-Path $root 'PSTerm.lnk'
        Assert-True (Set-PSTermShortcut -Root $root -Path $path) 'not written'
        Assert-Equal '%LOCALAPPDATA%\PSTerm\icon.ico,0' ((New-Object -ComObject WScript.Shell).CreateShortcut($path).IconLocation)
        Assert-Equal 'an icon' ((Get-Content -LiteralPath (Join-Path $env:LOCALAPPDATA 'PSTerm\icon.ico') -Raw).Trim()) 'the copy'
        Assert-True (-not (Set-PSTermShortcut -Root $root -Path $path)) 'written again although right'
    }
    finally { $env:LOCALAPPDATA = $appData; $env:PSTERM_ICON_ON_SHARE = $null; Remove-Item -LiteralPath $root -Recurse -Force }
}
