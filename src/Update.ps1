# Finding a newer PSTerm and installing it. The source is the releases of the project on GitHub: each one made
# by .github\workflows\release.yml carries PSTerm-<version>.zip and SHA256SUMS.
#
# The window runs the fetching functions on a worker thread that loads this file alone (see Ui\UpdateUi.ps1):
# they must not call anything defined in another file.

Set-StrictMode -Version Latest

function Get-PSTermUpdateSource { 'https://api.github.com/repos/UnsilentMarLo/PSTerm/releases/latest' }

function Read-PSTermWeb {
    <#
    .SYNOPSIS
        GET a web address and return the bytes, or write them to -Path. Nothing but the request itself is sent.
    .DESCRIPTION
        Redirects are followed (GitHub serves downloads from another host), each only to https unless
        -AllowInsecure is given. The system proxy is used, with the Windows sign-in if it asks for one.
        Returns nothing for "not found" when -AllowNotFound is given.
    #>
    param(
        [Parameter(Mandatory)][string]$Url,
        [string]$Path,
        [long]$MaxBytes = 104857600,
        [int]$TimeoutSeconds = 30,
        [switch]$AllowNotFound,
        [switch]$AllowInsecure,
        # A (synchronized) hashtable told how far the download is: Done and Total (-1 = not known) in bytes.
        # Setting its Cancel to $true stops the download.
        [hashtable]$Progress
    )

    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    $address = $Url
    for ($hop = 0; $hop -le 5; $hop++) {
        $uri = $null
        if (-not [Uri]::TryCreate($address, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -notin @('http', 'https')) { throw "'$address' is not a web address." }
        if ($uri.Scheme -eq 'http' -and -not $AllowInsecure) { throw "Refusing to fetch an update over plain http ($($uri.Host))." }

        $request = [Net.HttpWebRequest]::Create($uri)
        $request.Method = 'GET'
        $request.AllowAutoRedirect = $false
        $request.UserAgent = 'PSTerm'
        $request.Timeout = $TimeoutSeconds * 1000
        $request.ReadWriteTimeout = $TimeoutSeconds * 1000
        try { if ($request.Proxy) { $request.Proxy.Credentials = [Net.CredentialCache]::DefaultCredentials } } catch { }

        $response = $null
        $failure = $null
        try { $response = $request.GetResponse() }
        catch {
            $failure = $_.Exception.GetBaseException()
            if ($failure -is [Net.WebException]) { $response = $failure.Response }
        }
        if ($null -eq $response) { throw "$($uri.Host) could not be reached: $(if ($failure) { $failure.Message } else { 'no answer' })" }

        try {
            $code = [int]$response.StatusCode
            if ($code -ge 300 -and $code -lt 400 -and $response.Headers['Location']) {
                $address = (New-Object Uri($uri, [string]$response.Headers['Location'])).AbsoluteUri
                continue
            }
            if ($code -eq 404 -and $AllowNotFound) { return }
            if ($code -eq 403 -or $code -eq 429) { throw "$($uri.Host) refused the request (too many from this network, or blocked). Try again later." }
            if ($code -lt 200 -or $code -ge 300) { throw "$($uri.Host) answered with error $code." }

            $target = $(if ($Path) { New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Create) } else { New-Object System.IO.MemoryStream })
            try {
                $stream = $response.GetResponseStream()
                $buffer = New-Object byte[] 65536
                $total = 0L
                if ($Progress) { $Progress.Done = 0L; $Progress.Total = [long]$response.ContentLength }
                while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $total += $read
                    if ($total -gt $MaxBytes) { throw "The download from $($uri.Host) is larger than expected." }
                    $target.Write($buffer, 0, $read)
                    if ($Progress) {
                        $Progress.Done = $total
                        if ($Progress.Cancel) { throw 'Cancelled.' }
                    }
                }
                if (-not $Path) { return , $target.ToArray() }
                return
            }
            finally { $target.Dispose() }
        }
        finally { $response.Close() }
    }
    throw 'The address redirects too often.'
}

function Get-PSTermLatestRelease {
    <#
    .SYNOPSIS
        The newest published release: Version, Notes, PageUrl, ZipName, ZipUrl and SumsUrl. Nothing when there
        is none.
    #>
    param([string]$Url, [switch]$AllowInsecure)

    if (-not $Url) { $Url = Get-PSTermUpdateSource }
    $bytes = Read-PSTermWeb -Url $Url -MaxBytes 4194304 -AllowNotFound -AllowInsecure:$AllowInsecure
    if ($null -eq $bytes) { return }
    $release = ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($bytes))

    $text = { param($o, $name) if ($o.PSObject.Properties.Name -contains $name) { [string]$o.$name } else { '' } }
    $version = (& $text $release 'tag_name') -replace '^v', ''
    if ($version -notmatch '^\d+\.\d+\.\d+$') { return }
    $assets = @{}
    if ($release.PSObject.Properties.Name -contains 'assets') {
        foreach ($asset in @($release.assets)) { if ($asset) { $assets[(& $text $asset 'name')] = (& $text $asset 'browser_download_url') } }
    }
    $zip = "PSTerm-$version.zip"
    [pscustomobject]@{
        Version = $version
        Notes   = & $text $release 'body'
        PageUrl = & $text $release 'html_url'
        ZipName = $zip
        ZipUrl  = [string]$assets[$zip]
        SumsUrl = [string]$assets['SHA256SUMS']
    }
}

function Test-PSTermNewerVersion {
    param([string]$Current, [string]$Candidate)
    if ($Current -notmatch '^\d+\.\d+\.\d+$' -or $Candidate -notmatch '^\d+\.\d+\.\d+$') { return $false }
    ([version]$Candidate) -gt ([version]$Current)
}

function Expand-PSTermZip {
    <# Unpack into an empty folder; an entry that would land outside it stops the whole thing. #>
    param([Parameter(Mandatory)][string]$Zip, [Parameter(Mandatory)][string]$Folder, [hashtable]$Progress)

    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $base = [System.IO.Path]::GetFullPath($Folder).TrimEnd('\') + '\'
    $archive = [System.IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        if ($Progress) { $Progress.Done = 0L; $Progress.Total = [long]$archive.Entries.Count }
        foreach ($entry in $archive.Entries) {
            if ($Progress) {
                $Progress.Done++
                if ($Progress.Cancel) { throw 'Cancelled.' }
            }
            $name = $entry.FullName.Replace('/', '\')
            if ($name.EndsWith('\')) { continue }
            $full = [System.IO.Path]::GetFullPath($base + $name)
            if (-not $full.StartsWith($base, [StringComparison]::OrdinalIgnoreCase)) { throw "The package holds a file that would be written outside its folder ($($entry.FullName))." }
            [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($full))
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $full, $true)
        }
    }
    finally { $archive.Dispose() }
}

function Get-PSTermUpdatePackage {
    <#
    .SYNOPSIS
        Download a release, check it against its SHA256SUMS and unpack it into a new temporary folder.
    .OUTPUTS
        Version, Folder (the unpacked package) and Work (the temporary folder to remove afterwards).
    .DESCRIPTION
        The checksum comes from the same release as the file: it catches a damaged or cut-off download, not a
        release that somebody else was able to publish.
    #>
    param([Parameter(Mandatory)]$Release, [switch]$AllowInsecure, [hashtable]$Progress)

    $say = { param($step) if ($Progress) { $Progress.Step = $step; $Progress.Done = 0L; $Progress.Total = 0L } }
    if (-not $Release.ZipUrl -or -not $Release.SumsUrl) { throw "Release $($Release.Version) has no package with a checksum file. Download it by hand from its page." }
    if ($Release.ZipName -notmatch '^PSTerm-\d+\.\d+\.\d+\.zip$') { throw 'The release names its package in an unexpected way.' }

    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('psterm-update-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($work)
    try {
        $sums = [Text.Encoding]::ASCII.GetString((Read-PSTermWeb -Url $Release.SumsUrl -MaxBytes 65536 -AllowInsecure:$AllowInsecure))
        $match = [regex]::Match($sums, '(?im)^\s*([0-9a-f]{64})\s+\*?' + [regex]::Escape($Release.ZipName) + '\s*$')
        if (-not $match.Success) { throw "SHA256SUMS does not list $($Release.ZipName)." }

        $zip = Join-Path $work $Release.ZipName
        & $say 'Download'
        Read-PSTermWeb -Url $Release.ZipUrl -Path $zip -TimeoutSeconds 120 -AllowInsecure:$AllowInsecure -Progress $Progress
        & $say 'Check'
        $sha = [Security.Cryptography.SHA256]::Create()
        $file = [System.IO.File]::OpenRead($zip)
        try { $hash = -join ($sha.ComputeHash($file) | ForEach-Object { $_.ToString('x2') }) }
        finally { $file.Dispose(); $sha.Dispose() }
        if ($hash -ne $match.Groups[1].Value.ToLowerInvariant()) { throw 'The download does not match its checksum. Nothing was changed.' }

        $folder = Join-Path $work 'package'
        [void][System.IO.Directory]::CreateDirectory($folder)
        & $say 'Unpack'
        Expand-PSTermZip -Zip $zip -Folder $folder -Progress $Progress
        $versionFile = Join-Path $folder 'src\version.txt'
        if (-not (Test-Path -LiteralPath (Join-Path $folder 'PSTerm.ps1')) -or -not (Test-Path -LiteralPath $versionFile)) { throw 'The package does not hold a PSTerm installation.' }
        $inside = ([System.IO.File]::ReadAllText($versionFile)).Trim()
        if ($inside -ne $Release.Version) { throw "The package holds version '$inside', not $($Release.Version)." }
        [pscustomobject]@{ Version = $Release.Version; Folder = $folder; Work = $work }
    }
    catch {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
}

function Test-PSTermGitCheckout {
    param([Parameter(Mandatory)][string]$Root)
    Test-Path -LiteralPath (Join-Path $Root '.git')
}

function Install-PSTermUpdate {
    <#
    .SYNOPSIS
        Copy an unpacked package over an installation. All of it or none of it.
    .DESCRIPTION
        Profiles, Logs, your own Plugins folder and the compiled cache (bin) are left alone. Every file that is
        replaced is kept in Logs\update-backup-...; if anything cannot be written, the old files are put back.
        Files the new version no longer has stay where they are. The running program has to be restarted.
    .OUTPUTS
        Files (how many were written) and Backup (the folder with the replaced ones).
    #>
    param([Parameter(Mandatory)][string]$Package, [Parameter(Mandatory)][string]$Root, [hashtable]$Progress)

    if (Test-PSTermGitCheckout -Root $Root) { throw 'This copy is a git checkout. Update it with git pull.' }
    $from = (Get-Item -LiteralPath $Package).FullName.TrimEnd('\')
    $to = (Get-Item -LiteralPath $Root).FullName.TrimEnd('\')
    $old = 'unknown'
    $oldFile = Join-Path $to 'src\version.txt'
    # Only names the backup folder; a file that cannot be read is reported by the check below.
    try { $old = ([System.IO.File]::ReadAllText($oldFile)).Trim() -replace '[^0-9.]', '' } catch { }
    $backup = Join-Path $to ("Logs\update-backup-{0}-{1}" -f $old, (Get-Date -Format 'yyyyMMdd-HHmmss'))

    $files = @(Get-ChildItem -LiteralPath $from -Recurse -File -Force | ForEach-Object { $_.FullName.Substring($from.Length + 1) } |
        Where-Object { ($_ -split '\\')[0] -notin @('Profiles', 'Logs', 'Plugins', 'bin', '.git') })
    if (-not $files.Count) { throw 'The package holds nothing to install.' }
    # Only what differs is backed up and written: most files are the same from one version to the next, and
    # each one written to a share takes its time.
    $files = @($files | Where-Object { -not (Test-PSTermSameFile -First (Join-Path $from $_) -Second (Join-Path $to $_)) })
    # The version file last: an installation that was interrupted still says the old version, and is offered again.
    $files = @($files | Where-Object { $_ -ne 'src\version.txt' }) + @($files | Where-Object { $_ -eq 'src\version.txt' })

    # Before anything is changed: can every file that exists be written?
    foreach ($name in $files) {
        $target = Join-Path $to $name
        if (-not (Test-Path -LiteralPath $target)) { continue }
        try { ([System.IO.File]::Open($target, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)).Dispose() }
        catch { throw "Nothing was changed: '$name' cannot be written. $($_.Exception.GetBaseException().Message)" }
    }

    $replaced = New-Object System.Collections.Generic.List[string]
    $created = New-Object System.Collections.Generic.List[string]
    # From here on it is all or nothing: a cancel is no longer listened to.
    if ($Progress) {
        $Progress.Step = 'Install'
        # A cancel pressed before this point is still honoured; nothing has been changed yet.
        if ($Progress.Cancel) { throw 'Cancelled.' }
        $Progress.Done = 0L; $Progress.Total = [long]$files.Count
    }
    try {
        foreach ($name in $files) {
            if ($Progress) { $Progress.Done++ }
            $target = Join-Path $to $name
            if (Test-Path -LiteralPath $target) {
                $kept = Join-Path $backup $name
                [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($kept))
                [System.IO.File]::Copy($target, $kept, $true)
                $replaced.Add($name)
            }
            else {
                [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($target))
                $created.Add($name)
            }
            [System.IO.File]::Copy((Join-Path $from $name), $target, $true)
        }
    }
    catch {
        $why = $_.Exception.GetBaseException().Message
        $stuck = @()
        foreach ($name in $created) { Remove-Item -LiteralPath (Join-Path $to $name) -Force -ErrorAction SilentlyContinue }
        foreach ($name in $replaced) {
            try { [System.IO.File]::Copy((Join-Path $backup $name), (Join-Path $to $name), $true) } catch { $stuck += $name }
        }
        if ($stuck.Count) { throw "The update failed and these files could not be put back: $($stuck -join ', '). The old ones are in '$backup'. $why" }
        throw "Nothing was changed: the update could not be written. $why"
    }
    Remove-PSTermOldUpdateBackups -Root $to
    [pscustomobject]@{ Files = $files.Count; Backup = $backup }
}

function Test-PSTermSameFile {
    <# Whether two files hold the same bytes. A file that is not there or cannot be read counts as different. #>
    param([Parameter(Mandatory)][string]$First, [Parameter(Mandatory)][string]$Second)
    try {
        $a = New-Object System.IO.FileInfo $First
        $b = New-Object System.IO.FileInfo $Second
        if (-not $a.Exists -or -not $b.Exists -or $a.Length -ne $b.Length) { return $false }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $one = [Convert]::ToBase64String($sha.ComputeHash([System.IO.File]::ReadAllBytes($First)))
            $two = [Convert]::ToBase64String($sha.ComputeHash([System.IO.File]::ReadAllBytes($Second)))
        }
        finally { $sha.Dispose() }
        $one -ceq $two
    }
    catch { $false }
}

function Remove-PSTermOldUpdateBackups {
    <#
    .SYNOPSIS
        Keep the files replaced by the last -Keep updates (Logs\update-backup-...) and delete the older ones. They
        hold program files only, and piled up they make PSTerm's folder slow to copy and move.
    #>
    param([Parameter(Mandatory)][string]$Root, [int]$Keep = 2)
    try {
        $logs = Join-Path $Root 'Logs'
        if (-not (Test-Path -LiteralPath $logs)) { return }
        # Newest first by the date and time at the end of the name; a folder named otherwise is not one of these.
        $backups = @(Get-ChildItem -LiteralPath $logs -Directory -Filter 'update-backup-*' -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '-\d{8}-\d{6}$' } | Sort-Object { $_.Name.Substring($_.Name.Length - 15) } -Descending)
        foreach ($old in @($backups | Select-Object -Skip $Keep)) {
            Remove-Item -LiteralPath $old.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    catch { }
}

function Initialize-PSTermUpdatedCore {
    <#
    .SYNOPSIS
        Compile the core of a newly installed version before PSTerm starts again, so the restart is quick.
    .DESCRIPTION
        Runs "PSTerm.ps1 -NoWindow" of the installation in a hidden PowerShell of the same edition; that
        compiles the core and keeps it in the cache where the next start looks. Returns $true when it ended
        well. A failure or a timeout is not an error: the next start then compiles it itself.
    #>
    param([Parameter(Mandatory)][string]$Root, [int]$TimeoutSeconds = 300)

    $shell = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' })
    $script = Join-Path $Root 'PSTerm.ps1'
    if (-not (Test-Path -LiteralPath $shell) -or -not (Test-Path -LiteralPath $script)) { return $false }
    $start = New-Object System.Diagnostics.ProcessStartInfo $shell
    $start.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -NoWindow' -f $script
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.WorkingDirectory = $Root
    try {
        $process = [System.Diagnostics.Process]::Start($start)
        try {
            if (-not $process.WaitForExit($TimeoutSeconds * 1000)) { try { $process.Kill() } catch { }; return $false }
            $process.ExitCode -eq 0
        }
        finally { $process.Dispose() }
    }
    catch { $false }
}

function Get-PSTermUpdateStatePath {
    param([Parameter(Mandatory)][string]$Root)
    Join-Path $Root 'Profiles\update.json'
}

function Get-PSTermUpdateState {
    <# When the last automatic check was (UTC, yyyyMMddHHmmss) and the newest version it saw. #>
    param([Parameter(Mandatory)][string]$Root)
    $state = [pscustomobject]@{ checked = ''; version = '' }
    try {
        $path = Get-PSTermUpdateStatePath -Root $Root
        if (Test-Path -LiteralPath $path) {
            $data = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($path))
            foreach ($name in 'checked', 'version') { if ($data.PSObject.Properties.Name -contains $name) { $state.$name = [string]$data.$name } }
        }
    }
    catch { }
    $state
}

function Set-PSTermUpdateState {
    param([Parameter(Mandatory)][string]$Root, [AllowEmptyString()][string]$Version = '', [datetime]$Now = [datetime]::UtcNow)
    try {
        $path = Get-PSTermUpdateStatePath -Root $Root
        [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($path))
        $json = [pscustomobject]@{ checked = $Now.ToString('yyyyMMddHHmmss'); version = $Version } | ConvertTo-Json
        [System.IO.File]::WriteAllText($path, $json)
    }
    catch { }    # a read-only share: the check simply runs again next time
}

function Test-PSTermUpdateCheckDue {
    <# Once a day is enough; twenty hours so that "each morning" counts. #>
    param([Parameter(Mandatory)]$UpdateState, [datetime]$Now = [datetime]::UtcNow)
    $then = [datetime]::MinValue
    if (-not [datetime]::TryParseExact([string]$UpdateState.checked, 'yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$then)) { return $true }
    ($Now - $then).TotalHours -ge 20 -or $then -gt $Now.AddHours(1)
}
