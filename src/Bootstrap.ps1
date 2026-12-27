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

function Write-PSTermStartLog {
    <#
    .SYNOPSIS
        Note where the time of one start went, in %LOCALAPPDATA%\PSTerm\startup.log (the last 30 starts), so that
        a slow one - the first after a restart, say, from a share - can be looked at afterwards.
    .PARAMETER Marks
        Name and seconds in turn, in the order the steps happened.
    #>
    param([Parameter(Mandatory)][object[]]$Marks, [string]$Root = '', [string]$Path = '')
    try {
        if (-not $Path) { $Path = Join-Path $env:LOCALAPPDATA 'PSTerm\startup.log' }
        $total = 0.0
        $steps = for ($i = 0; $i -lt $Marks.Count; $i += 2) {
            $total += [double]$Marks[$i + 1]
            [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0} {1:0.0}', $Marks[$i], [double]$Marks[$i + 1])
        }
        $line = [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:yyyy-MM-dd HH:mm:ss}  total {1:0.0} s  ({2})  PowerShell {3}  {4}',
            (Get-Date), $total, ($steps -join ', '), $PSVersionTable.PSVersion, $Root)
        $old = @(if (Test-Path -LiteralPath $Path) { Get-Content -LiteralPath $Path -Encoding UTF8 } )
        [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($Path))
        [System.IO.File]::WriteAllLines($Path, [string[]]@(@($old | Select-Object -Last 29) + $line))
    }
    catch { }    # a note about the start must never stop it
}

function Get-PSTermCoreSources {
    param([Parameter(Mandatory)][string]$Root)
    Get-ChildItem -Path (Join-Path $Root 'src\Core') -Filter '*.cs' -Recurse -File |
        Sort-Object FullName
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
                return
            }
            catch {
                # A corrupt, blocked or locked cache falls through to a fresh compile.
                Write-Verbose "Cached core could not be loaded, recompiling: $($_.Exception.Message)"
            }
        }
    }

    Write-Verbose "Compiling PSTerm core ($($sources.Count) source files)..."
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
    try {
        if (-not (Test-Path -LiteralPath $localCache)) { New-Item -ItemType Directory -Path $localCache -Force | Out-Null }
        # Left over from earlier compiles, which could not delete the file they had loaded.
        Get-ChildItem -LiteralPath $localCache -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match "^PSTerm\.Core\.$edition\.[0-9a-f]{32}\.dll$" } |
            ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }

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
    }
    catch {
        if (Test-Path -LiteralPath $tempDll) {
            Remove-Item -LiteralPath $tempDll -Force -ErrorAction SilentlyContinue
        }
        throw "PSTerm could not build its program files. Check that the folder is complete and not blocked.`n`n$($_.Exception.Message)"
    }
}
