<#
.SYNOPSIS
    Application settings, stored next to the profiles so the install stays portable.
#>

Set-StrictMode -Version Latest

function Write-PSTermFileAtomic {
    <#
    .SYNOPSIS
        Replace a file so that a crash or a full disk cannot leave half a file behind: the text is written
        to a temporary file next to it and swapped in. The file that was there is kept as '<name>.bak'.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string]$Text)

    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $temp = "$Path.tmp"
    [System.IO.File]::WriteAllText($temp, $Text, (New-Object System.Text.UTF8Encoding($false)))
    if ([System.IO.File]::Exists($Path)) {
        # Unlike Move-Item -Force this is one operation that keeps the old file until the new one is in place.
        [System.IO.File]::Replace($temp, $Path, "$Path.bak", $true)
    }
    else {
        [System.IO.File]::Move($temp, $Path)
    }
}

function Keep-PSTermUnreadableFile {
    <#
    .SYNOPSIS
        Copy a file that could not be read to '<name>.corrupt-<time>', so that going on with an empty
        replacement (and saving it) does not destroy the only copy. Returns the new path, or '' when it failed.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $copy = "$Path.corrupt-$((Get-Date).ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture))"
    try { Copy-Item -LiteralPath $Path -Destination $copy -Force -ErrorAction Stop; return $copy } catch { return '' }
}

function Get-PSTermSettingsPath {
    param([Parameter(Mandatory)][string]$Root)
    Join-Path $Root 'Profiles\settings.json'
}

function New-PSTermDefaultSettings {
    [pscustomobject]@{
        version          = 1
        theme            = 'Dark'
        fontFamily       = 'Consolas'
        fontSize         = 10.5
        scrollback       = 10000
        copyOnSelect     = $true
        confirmOnClose   = $true
        # Pasting several lines into a shell runs every one of them at once.
        confirmMultilinePaste = $true
        defaultLogFolder = 'Logs'
        # Where a brand-new profile starts, so house style only has to be set once.
        defaultBackspace = 'Delete'
        defaultEncoding  = 'Utf8'
        # Used when a connection (and its folder) names no SSH user. Empty means
        # ask, which is safer than letting ssh quietly use the Windows account name.
        defaultSshUser   = ''
        # Offer serial ports in the session list as soon as an adapter is plugged in.
        detectSerialPorts = $true
        detectedPortBaud = 9600
        # Feed a pasted block to the device a few lines at a time, waiting for the answer
        # each time: Off, Serial, All, or Auto (the default): a console, or a session whose prompt
        # looks like a switch's or router's, because those print log messages into a pasted block.
        pacePaste        = 'Auto'
        # How many lines go out together when pacing is on: 1 is line by line.
        pacePasteLines   = 1
        # Paint a few words in colour as they are drawn (down, err-disabled, % Invalid input, ...).
        highlightKeywords = $false
        # Ask GitHub once a day whether there is a newer release. Nothing but the question is sent.
        checkForUpdates  = $true
        sidebarVisible   = $true
        sidebarWidth     = 310
    }
}

function Import-PSTermSettings {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)

    $path = Get-PSTermSettingsPath -Root $Root
    $defaults = New-PSTermDefaultSettings

    if (-not (Test-Path -LiteralPath $path)) { return $defaults }

    try {
        $raw = Get-Content -Raw -LiteralPath $path -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return $defaults }
        $data = $raw | ConvertFrom-Json

        # Merge over the defaults so a file written by an older build still loads.
        foreach ($prop in $data.PSObject.Properties) {
            if ($defaults.PSObject.Properties.Name -contains $prop.Name) {
                $defaults.($prop.Name) = $prop.Value
            }
        }
        return $defaults
    }
    catch {
        $kept = Keep-PSTermUnreadableFile -Path $path
        Write-Warning "Settings could not be read and defaults will be used: $($_.Exception.Message)$(if ($kept) { " The file was kept as '$kept'." })"
        return $defaults
    }
}

function Save-PSTermSettings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)]$Settings
    )

    $path = Get-PSTermSettingsPath -Root $Root
    Write-PSTermFileAtomic -Path $path -Text ($Settings | ConvertTo-Json -Depth 5)
}
