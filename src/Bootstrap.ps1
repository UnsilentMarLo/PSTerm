<#
.SYNOPSIS
    Compiles and loads the PSTerm native core.

.DESCRIPTION
    The performance-critical half of PSTerm (VT parsing, the screen buffer,
    rendering and the transport backends) is C# shipped as source under
    src/Core. It is compiled on first run with the C# compiler that is already
    present on every Windows machine - no third-party binaries, no downloads,
    no build step for the user.

    The result is cached to bin/PSTerm.Core.dll, keyed on a hash of the sources,
    so only the very first launch after a change pays the compile cost.

    .NET Framework refuses to load a DLL from many network shares (HRESULT
    0x80131515), so the compiler always writes to this PC, and when PSTerm itself
    is on a share (or its folder cannot be written) the cache is kept under
    %LOCALAPPDATA%\PSTerm\core instead.

    Note for contributors: the core must stay within C# 5. Windows PowerShell
    5.1 compiles it through the .NET Framework CodeDom provider, which is the
    C# 5 compiler - string interpolation, ?., expression-bodied members and
    nameof will not build there.
#>

Set-StrictMode -Version Latest

$script:PSTermCoreLoaded = $false

# The note of this start (Start-PSTermStartLog) and the loading screen (Show-PSTermSplash), when there are any.
$script:PSTermStartLog = $null
$script:PSTermSplash = $null

function Start-PSTermStartLog {
    <#
    .SYNOPSIS
        Begin the note of one start in %LOCALAPPDATA%\PSTerm\startup.log, which keeps the last -Keep starts.
    .DESCRIPTION
        Each step is written as soon as it is done (Write-PSTermStartNote), so that a start that hangs or fails
        still says how far it came. PSTERM_START_LOG names another file, for the tests.
    .PARAMETER Before
        Seconds that had passed when this was called: starting PowerShell and reading PSTerm.ps1.
    #>
    param([double]$Before = 0, [string]$Path = '', [int]$Keep = 10)
    $script:PSTermStartLog = $null
    try {
        if (-not $Path) { $Path = $env:PSTERM_START_LOG }
        if (-not $Path) { $Path = Join-Path $env:LOCALAPPDATA 'PSTerm\startup.log' }
        [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($Path))
        $old = @(if ([System.IO.File]::Exists($Path)) { [System.IO.File]::ReadAllLines($Path) })
        # A start begins with "=== "; what stands before the first one (the one-line notes of older versions) goes.
        $heads = @(for ($i = 0; $i -lt $old.Count; $i++) { if ($old[$i].StartsWith('=== ')) { $i } })
        $kept = @()
        if ($heads.Count -and $Keep -gt 1) { $kept = @($old[$heads[[Math]::Max(0, $heads.Count - ($Keep - 1))]..($old.Count - 1)]) }
        $head = [string]::Format([Globalization.CultureInfo]::InvariantCulture, '=== PSTerm start {0:yyyy-MM-dd HH:mm:ss}  (process {1})',
            [datetime]::Now.AddSeconds(-$Before), $PID)
        [System.IO.File]::WriteAllLines($Path, [string[]]@($kept + $head))
        $script:PSTermStartLog = @{ Path = $Path; Before = $Before; Last = 0.0; Clock = [System.Diagnostics.Stopwatch]::StartNew() }
    }
    catch { }    # a note about the start must never stop it
}

function Write-PSTermStartNote {
    <#
    .SYNOPSIS
        One line of the start note: the time, the seconds since PowerShell was started, how long since the line
        before, and what happened. Does nothing when no note was begun.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $log = $script:PSTermStartLog
    if (-not $log) { return }
    try {
        $at = $log.Before + $log.Clock.Elapsed.TotalSeconds
        $line = [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:HH:mm:ss.fff}  [{1}]  at {2,7:0.00} s  (+{3:0.00})  {4}',
            [datetime]::Now, $PID, $at, ($at - $log.Last), $Text.Replace("`r", '').Replace("`n", ' | '))
        $log.Last = $at
        [System.IO.File]::AppendAllText($log.Path, $line + "`r`n")
    }
    catch { }
}

function Get-PSTermSplashColorFile {
    if ($env:PSTERM_SPLASH_COLORS) { return $env:PSTERM_SPLASH_COLORS }    # for the tests
    Join-Path $env:LOCALAPPDATA 'PSTerm\splash.txt'
}

function Save-PSTermSplashColors {
    <#
    .SYNOPSIS
        Keep the window's colors on this PC, for the loading screen of the next start: it is up before the
        settings and the theme have been read.
    #>
    param([Parameter(Mandatory)]$Theme, [string]$Path = '')
    try {
        if (-not $Path) { $Path = Get-PSTermSplashColorFile }
        $text = (@(foreach ($name in 'Background', 'Field', 'Border', 'Text', 'TextMuted', 'Accent') { "$name=$($Theme.$name.ToArgb())" }) -join "`r`n") + "`r`n"
        if ([System.IO.File]::Exists($Path) -and [System.IO.File]::ReadAllText($Path) -ceq $text) { return }
        [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($Path))
        [System.IO.File]::WriteAllText($Path, $text)
    }
    catch { }
}

function Show-PSTermSplash {
    <#
    .SYNOPSIS
        A small window that says PSTerm is starting, with a moving bar, on a thread of its own so that it keeps
        moving while this one reads files. The process has to have declared its DPI awareness already.
    #>
    param([string]$Status = 'Starting...', [string]$ColorFile = '')
    if ($script:PSTermSplash) { return }
    try {
        # The dark theme's (New-PSTermChromeTheme) until a start has saved the ones in use.
        $colors = @{ Background = -15197664; Field = -13946054; Border = -12959924; Text = -1775634; TextMuted = -6906196; Accent = -10440449 }
        if (-not $ColorFile) { $ColorFile = Get-PSTermSplashColorFile }
        if ([System.IO.File]::Exists($ColorFile)) {
            foreach ($line in [System.IO.File]::ReadAllLines($ColorFile)) {
                $name, $value = $line -split '=', 2
                $number = 0
                if ($name -and $colors.ContainsKey($name) -and [int]::TryParse($value, [ref]$number)) { $colors[$name] = $number }
            }
        }
        $shared = [hashtable]::Synchronized(@{ Status = $Status; Close = $false; Handle = [IntPtr]::Zero })
        $runspace = [runspacefactory]::CreateRunspace([System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2())
        $runspace.ApartmentState = 'STA'
        $runspace.ThreadOptions = 'ReuseThread'
        $runspace.Open()
        $worker = [powershell]::Create()
        $worker.Runspace = $runspace
        # Types only, no cmdlets: this runspace has not loaded the modules they come from.
        [void]$worker.AddScript({
            param($shared, $colors)
            $color = { param($name) [System.Drawing.Color]::FromArgb($colors[$name]) }
            $font = [System.Drawing.SystemFonts]::MessageBoxFont
            $unit = $font.Height
            $form = [System.Windows.Forms.Form]::new()
            $form.Text = 'PSTerm is starting'
            $form.FormBorderStyle = 'None'
            $form.StartPosition = 'CenterScreen'
            $form.AutoScaleMode = 'None'
            $form.Font = $font
            $form.ClientSize = [System.Drawing.Size]::new($unit * 22, [int]($unit * 7.2))
            $form.BackColor = & $color 'Border'    # shows as a line around the panel
            $form.Padding = [System.Windows.Forms.Padding]::new([Math]::Max(1, [int]($unit / 16)))
            $panel = [System.Windows.Forms.Panel]::new()
            $panel.Dock = 'Fill'
            $panel.BackColor = & $color 'Background'    # and Field for the track: as in the update window
            $form.Controls.Add($panel)
            $left = [int]($unit * 1.3)
            $width = $form.ClientSize.Width - 2 * $left
            $name = [System.Windows.Forms.Label]::new()
            $name.Text = 'PSTerm'
            $name.Font = [System.Drawing.Font]::new($font.FontFamily, $font.Size * 1.5, [System.Drawing.FontStyle]::Bold)
            $name.ForeColor = & $color 'Text'
            # A label leaves a sixth of its font's height before its text: taken off, so that text and bar line up.
            $name.SetBounds($left - [int]($name.Font.Height / 6), [int]($unit * 0.9), $width, [int]($unit * 2.1))
            $line = [System.Windows.Forms.Label]::new()
            $line.Text = $shared.Status
            $line.ForeColor = & $color 'TextMuted'
            $line.AutoEllipsis = $true
            $line.SetBounds($left - [int]($unit / 6), [int]($unit * 3.4), $width, [int]($unit * 1.5))
            $track = [System.Windows.Forms.Panel]::new()
            $track.BackColor = & $color 'Field'
            $track.SetBounds($left, [int]($unit * 5.4), $width, [int]($unit * 0.45))
            $fill = [System.Windows.Forms.Panel]::new()
            $fill.BackColor = & $color 'Accent'
            $fill.SetBounds(0, 0, [int]($width / 4), $track.Height)
            $track.Controls.Add($fill)
            $panel.Controls.Add($name)
            $panel.Controls.Add($line)
            $panel.Controls.Add($track)
            $clock = [System.Diagnostics.Stopwatch]::StartNew()
            $timer = [System.Windows.Forms.Timer]::new()
            $timer.Interval = 30
            $timer.Add_Tick({
                if ($shared.Close) { $timer.Stop(); $form.Close(); return }
                if ($line.Text -cne $shared.Status) { $line.Text = $shared.Status }
                # By the clock, not by the tick: once across in 1.4 seconds however busy the PC is.
                $fill.Left = [int](($clock.Elapsed.TotalSeconds / 1.4 % 1) * ($track.Width + $fill.Width)) - $fill.Width
            })
            $form.Add_Shown({ $shared.Handle = $form.Handle; $timer.Start() })
            [System.Windows.Forms.Application]::Run($form)
            $timer.Dispose(); $form.Dispose()
        }).AddArgument($shared).AddArgument($colors)
        $script:PSTermSplash = @{ Shared = $shared; Worker = $worker; Runspace = $runspace; Handle = $worker.BeginInvoke() }
    }
    catch { Write-PSTermStartNote "no loading screen: $($_.Exception.Message)" }
}

function Set-PSTermSplash {
    <# Say on the loading screen, when there is one, what the start is doing. #>
    param([Parameter(Mandatory)][string]$Status)
    if ($script:PSTermSplash) { $script:PSTermSplash.Shared.Status = $Status }
}

function Close-PSTermSplash {
    <# Take the loading screen away. Does nothing when there is none. #>
    $splash = $script:PSTermSplash
    if (-not $splash) { return }
    $script:PSTermSplash = $null
    try {
        $splash.Shared.Close = $true
        if ($splash.Handle.AsyncWaitHandle.WaitOne(3000)) { $splash.Worker.Dispose(); $splash.Runspace.Dispose() }
    }
    catch { }
}

function Get-PSTermCoreSources {
    param([Parameter(Mandatory)][string]$Root)
    # .NET's own listing: from a share it takes about half the trips of Get-ChildItem -Recurse.
    $folder = Get-Item -LiteralPath (Join-Path $Root 'src\Core') -ErrorAction SilentlyContinue
    if (-not $folder) { return }
    $folder.GetFiles('*.cs', [System.IO.SearchOption]::AllDirectories) |
        Where-Object { -not ($_.Attributes -band [System.IO.FileAttributes]::Hidden) } |
        Sort-Object FullName
}

function Copy-PSTermCoreSources {
    <#
    .SYNOPSIS
        A copy of the core's sources on this PC, for the compiler to read.
    .DESCRIPTION
        The compiler reads a source a few KB at a time: from a share that takes minutes. A release carries them all
        in src\Core.zip, which is one file to fetch; it is used when it holds exactly the files that are listed,
        by name and size. Otherwise each file is read in one go.
    .OUTPUTS
        The paths of the copies, in the order of -Sources.
    #>
    param([Parameter(Mandatory)][System.IO.FileInfo[]]$Sources, [Parameter(Mandatory)][string]$Root,
          [Parameter(Mandatory)][string]$Folder)

    $base = (Get-Item -LiteralPath (Join-Path $Root 'src\Core')).FullName.TrimEnd('\') + '\'
    $names = @($Sources | ForEach-Object { $_.FullName.Substring($base.Length) })
    $contents = @{}

    $zip = Join-Path $Root 'src\Core.zip'
    if ([System.IO.File]::Exists($zip)) {
        try {
            Add-Type -AssemblyName System.IO.Compression
            $stream = New-Object System.IO.MemoryStream (, [System.IO.File]::ReadAllBytes($zip))
            $archive = New-Object System.IO.Compression.ZipArchive ($stream)
            try {
                foreach ($entry in $archive.Entries) {
                    $data = New-Object System.IO.MemoryStream
                    $from = $entry.Open()
                    try { $from.CopyTo($data) } finally { $from.Dispose() }
                    $contents[$entry.FullName.Replace('/', '\')] = $data.ToArray()
                }
            }
            finally { $archive.Dispose() }
        }
        catch { Write-Verbose "src\Core.zip could not be read: $($_.Exception.Message)"; $contents = @{} }
    }
    for ($i = 0; $i -lt $names.Count; $i++) {
        if (-not $contents.ContainsKey($names[$i]) -or $contents[$names[$i]].Length -ne $Sources[$i].Length) { $contents = @{}; break }
    }
    Write-Verbose "Core sources copied from $(if ($contents.Count) { 'src\Core.zip' } else { 'their files' })"

    for ($i = 0; $i -lt $names.Count; $i++) {
        $target = Join-Path $Folder $names[$i]
        [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($target))
        $data = if ($contents.Count) { $contents[$names[$i]] } else { [System.IO.File]::ReadAllBytes($Sources[$i].FullName) }
        [System.IO.File]::WriteAllBytes($target, $data)
        $target
    }
}

function Get-PSTermSourceHash {
    <#
        A key for the state of the sources. With -ByListing it is made of the names, sizes and dates that one
        look at the folder already gave, without opening a file: on a share every file opened takes its time,
        and most of all after a restart, when nothing is cached yet.
    #>
    param([Parameter(Mandatory)][System.IO.FileInfo[]]$Sources, [switch]$ByListing)

    # Hash the concatenated content so a change anywhere invalidates the cache.
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $buffer = New-Object System.IO.MemoryStream
        foreach ($file in $Sources) {
            $name = $(if ($ByListing) { "$($file.Name)|$($file.Length)|$($file.LastWriteTimeUtc.Ticks)`n" } else { $file.Name })
            $nameBytes = [System.Text.Encoding]::UTF8.GetBytes($name)
            $buffer.Write($nameBytes, 0, $nameBytes.Length)
            if ($ByListing) { continue }
            $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
            $buffer.Write($bytes, 0, $bytes.Length)
        }
        $buffer.Position = 0
        ($sha.ComputeHash($buffer) | ForEach-Object { $_.ToString('x2') }) -join ''
    }
    finally {
        $sha.Dispose()
    }
}

function Get-PSTermReferences {
    <#
        Assemblies the core needs. Referenced by simple name so the same list
        resolves under .NET Framework (PS 5.1) and .NET (PS 7).
    #>
    $refs = @(
        'System.dll'
        'System.Core.dll'
        'System.Drawing.dll'
        'System.Windows.Forms.dll'
        # AccessibleObject (Accessibility.cs) exposes the IAccessible interface from this assembly.
        'Accessibility.dll'
    )

    if ($PSVersionTable.PSEdition -eq 'Core') {
        # On .NET, passing any explicit reference REPLACES Add-Type's default set,
        # so the whole base class library has to be supplied. The runtime's
        # implementation assemblies cannot stand in for it: System.Private.CoreLib
        # is not a valid reference assembly, so anything that resolves through it
        # (List<T> included) fails to bind.
        #
        # PowerShell 7 ships the proper reference assemblies in $PSHOME\ref. Those
        # cover the BCL; WinForms, Drawing and Ports are then added from the
        # implementation assemblies already loaded in the process.
        $refs = New-Object System.Collections.Generic.List[string]

        $refDir = Join-Path $PSHOME 'ref'
        if (Test-Path -LiteralPath $refDir) {
            foreach ($f in Get-ChildItem -LiteralPath $refDir -Filter '*.dll' -File) {
                $refs.Add($f.FullName)
            }
        }
        else {
            # Unusual PowerShell layout: fall back to the .NET reference pack.
            $packRoot = Join-Path $env:ProgramFiles 'dotnet\packs\Microsoft.NETCore.App.Ref'
            if (Test-Path -LiteralPath $packRoot) {
                $newest = Get-ChildItem -LiteralPath $packRoot -Directory |
                          Sort-Object { try { [version]$_.Name } catch { [version]'0.0' } } -Descending |
                          Select-Object -First 1
                if ($newest) {
                    Get-ChildItem -LiteralPath $newest.FullName -Filter '*.dll' -File -Recurse |
                        ForEach-Object { $refs.Add($_.FullName) }
                }
            }
        }

        if ($refs.Count -eq 0) {
            throw @'
Could not locate .NET reference assemblies for this PowerShell 7 installation.
Run PSTerm with Windows PowerShell instead (PSTerm.cmd does this by default).
'@
        }

        foreach ($name in @('System.Windows.Forms', 'System.Drawing', 'System.IO.Ports')) {
            try { Add-Type -AssemblyName $name -ErrorAction Stop }
            catch { Write-Verbose "Optional assembly '$name' is unavailable: $($_.Exception.Message)" }
        }

        # WinForms and Drawing are spread over several assemblies, including
        # internal ones (System.Private.Windows.*) that public types leak into
        # their signatures. Listing them by hand breaks on every .NET release, so
        # take the whole family from $PSHOME instead.
        foreach ($pattern in @(
            'System.Windows.Forms*.dll',
            'System.Drawing*.dll',
            'System.Private.Windows*.dll',
            'System.IO.Ports.dll',
            'Accessibility.dll'
        )) {
            foreach ($f in Get-ChildItem -LiteralPath $PSHOME -Filter $pattern -File -ErrorAction SilentlyContinue) {
                # Native DLLs share the directory and would fail the compile with
                # "PE image does not contain managed metadata".
                try {
                    [void][System.Reflection.AssemblyName]::GetAssemblyName($f.FullName)
                    $refs.Add($f.FullName)
                }
                catch { }
            }
        }

        return @($refs | Sort-Object -Unique)
    }

    # Windows PowerShell: the CodeDom compiler resolves most framework
    # assemblies by simple name, but not System.IO.Ports. Load it and hand the
    # compiler its real path.
    try {
        Add-Type -AssemblyName 'System.IO.Ports' -ErrorAction Stop
        $portsPath = [System.IO.Ports.SerialPort].Assembly.Location
        if ($portsPath -and (Test-Path -LiteralPath $portsPath)) { $refs += $portsPath }
    }
    catch {
        # Serial support is unavailable on this machine; SSH and Telnet still work.
        Write-Verbose "System.IO.Ports could not be resolved: $($_.Exception.Message)"
    }

    return $refs
}

function Test-PSTermNetworkPath {
    <# Is this a \\server\share path, or on a mapped network drive? #>
    param([Parameter(Mandatory)][string]$Path)

    if ($Path.StartsWith('\\')) { return $true }
    try { (New-Object System.IO.DriveInfo ([System.IO.Path]::GetPathRoot($Path))).DriveType -eq [System.IO.DriveType]::Network }
    catch { $false }
}

function Get-PSTermLocalCoreCache {
    if ($env:PSTERM_CORE_CACHE) { return $env:PSTERM_CORE_CACHE }    # for the tests
    Join-Path $env:LOCALAPPDATA 'PSTerm\core'
}

function Initialize-PSTermCore {
    <#
    .SYNOPSIS
        Loads PSTerm.Core, compiling it first if the cache is cold or stale.
    .PARAMETER Root
        The PSTerm installation root (the folder containing src\).
    .PARAMETER Force
        Recompile even when a valid cached assembly exists.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [switch]$Force
    )

    if ($script:PSTermCoreLoaded -and -not $Force) { return }

    # Already loaded into this process (for example by a previous run in the
    # same session): the type is there, nothing to do.
    if (-not $Force -and ('PSTerm.Vt.TerminalEmulator' -as [type])) {
        $script:PSTermCoreLoaded = $true
        return
    }

    $sources = @(Get-PSTermCoreSources -Root $Root)
    if ($sources.Count -eq 0) {
        throw "No C# sources found under '$(Join-Path $Root 'src\Core')'. The installation looks incomplete."
    }

    # The cache key includes the PowerShell edition: the two editions compile
    # against different reference assemblies and cannot share an output.
    $edition = if ($PSVersionTable.PSEdition -eq 'Core') { 'core' } else { 'fx' }
    # Not on this PC's own disk: a package ships its compiled core keyed on the content, and unpacking it
    # changes the dates.
    $onShare = Test-PSTermNetworkPath -Path $Root
    $hash = Get-PSTermSourceHash -Sources $sources -ByListing:$onShare
    Write-PSTermStartNote "core: $($sources.Count) source files looked at"
    $dllName = "PSTerm.Core.$edition.dll"
    $stampName = "PSTerm.Core.$edition.hash"

    # Where a compiled core may be kept: beside PSTerm when that is on this PC, else (and when
    # that folder cannot be written) in a folder of this user's, one for each state of the sources.
    $localCache = Get-PSTermLocalCoreCache
    $folders = @(Join-Path $localCache $hash.Substring(0, 16))
    if (-not $onShare) { $folders = @(Join-Path $Root 'bin') + $folders }

    if (-not $Force) {
        foreach ($folder in $folders) {
            try {
                $dll = Join-Path $folder $dllName
                $stamp = Join-Path $folder $stampName
                if (-not (Test-Path -LiteralPath $dll) -or -not (Test-Path -LiteralPath $stamp)) { continue }
                if ((Get-Content -LiteralPath $stamp -Raw).Trim() -ne $hash) { continue }
                Add-Type -LiteralPath $dll -ErrorAction Stop
                $script:PSTermCoreLoaded = $true
                Write-Verbose "PSTerm core loaded from cache: $dll"
                Write-PSTermStartNote "core: loaded the compiled one, $dll"
                return
            }
            catch {
                # A corrupt, blocked or locked cache falls through to a fresh compile.
                Write-Verbose "Cached core could not be loaded, recompiling: $($_.Exception.Message)"
                Write-PSTermStartNote "core: the compiled one in $folder could not be loaded: $($_.Exception.Message)"
            }
        }
    }

    Write-Verbose "Compiling PSTerm core ($($sources.Count) source files)..."
    Write-PSTermStartNote 'core: none compiled for these sources, compiling'
    Set-PSTermSplash -Status 'First start of this version on this PC: preparing...'
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    $addTypeArgs = @{
        Path                 = $sources.FullName
        ReferencedAssemblies = Get-PSTermReferences
        ErrorAction          = 'Stop'
    }

    # The compiler writes to a new file on this PC: Add-Type loads what it built, which a share
    # may not allow, and writing straight into the cache would leave half a file behind on a
    # failure and fails while another PSTerm has it loaded. The extension must stay .dll.
    $tempDll = Join-Path $localCache ("PSTerm.Core.$edition." + [guid]::NewGuid().ToString('N') + '.dll')
    $copy = ''
    try {
        if (-not (Test-Path -LiteralPath $localCache)) { New-Item -ItemType Directory -Path $localCache -Force | Out-Null }
        # Left over from earlier compiles, which could not delete the file they had loaded.
        Get-ChildItem -LiteralPath $localCache -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match "^PSTerm\.Core\.$edition\.[0-9a-f]{32}\.dll$" } |
            ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }

        if ($onShare) {
            $copy = Join-Path $localCache ('sources.' + [guid]::NewGuid().ToString('N'))
            $addTypeArgs.Path = @(Copy-PSTermCoreSources -Sources $sources -Root $Root -Folder $copy)
            Write-PSTermStartNote 'core: sources copied to this PC for the compiler'
        }

        Add-Type @addTypeArgs -OutputAssembly $tempDll -OutputType Library

        foreach ($folder in $folders) {
            try {
                if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop | Out-Null }
                $dll = Join-Path $folder $dllName
                Copy-Item -LiteralPath $tempDll -Destination $dll -Force -ErrorAction Stop
                Set-Content -LiteralPath (Join-Path $folder $stampName) -Value $hash -Encoding ASCII -ErrorAction Stop
                Add-Type -LiteralPath $dll -ErrorAction Stop
                $script:PSTermCoreLoaded = $true
                break
            }
            catch {
                # Read-only, or another PSTerm holds the cached DLL open. Not fatal.
                Write-Verbose "Could not use the core cache in '$folder': $($_.Exception.Message)"
            }
        }
        if (-not $script:PSTermCoreLoaded) {
            Add-Type -LiteralPath $tempDll -ErrorAction Stop
            $script:PSTermCoreLoaded = $true
        }
        Remove-Item -LiteralPath $tempDll -Force -ErrorAction SilentlyContinue
        $sw.Stop()
        Write-Verbose "PSTerm core compiled in $($sw.ElapsedMilliseconds) ms"
        Write-PSTermStartNote ('core: compiled in {0:0.0} s' -f $sw.Elapsed.TotalSeconds)
    }
    catch {
        if (Test-Path -LiteralPath $tempDll) {
            Remove-Item -LiteralPath $tempDll -Force -ErrorAction SilentlyContinue
        }
        throw "PSTerm could not build its program files. Check that the folder is complete and not blocked.`n`n$($_.Exception.Message)"
    }
    finally {
        if ($copy) { Remove-Item -LiteralPath $copy -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
