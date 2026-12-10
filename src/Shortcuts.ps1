# Windows shortcuts that start PSTerm without a command prompt: they call Windows PowerShell directly, so they
# work where cmd is disabled, and a .ps1 file cannot be started by double-click. They are made on the PC they
# are used on (a shortcut holds full paths, and one that arrives in a download is treated as suspicious).

Set-StrictMode -Version Latest

function Get-PSTermLaunchCommand {
    <# The program and arguments that start the PSTerm in -Root without a console window. #>
    param([Parameter(Mandatory)][string]$Root)
    [pscustomobject]@{
        Target    = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        Arguments = '-NoProfile -NoLogo -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "{0}"' -f (Join-Path $Root 'PSTerm.ps1')
    }
}

function Get-PSTermShortcutIcon {
    <#
    .SYNOPSIS
        The icon a shortcut to the PSTerm in -Root shows. Windows often shows no icon that is on a network
        share, so for a PSTerm on one the icon is copied to this user's %LOCALAPPDATA%\PSTerm and named by
        that variable: the same shortcut then shows it for every user who starts PSTerm from the share.
    #>
    param([Parameter(Mandatory)][string]$Root)

    $source = Join-Path $Root 'src\icon.ico'
    $onShare = $Root.StartsWith('\\')
    if (-not $onShare) {
        try { $onShare = (New-Object System.IO.DriveInfo ([System.IO.Path]::GetPathRoot($Root))).DriveType -eq [System.IO.DriveType]::Network } catch { }
    }
    if (-not $onShare -and -not $env:PSTERM_ICON_ON_SHARE) { return "$source,0" }    # the variable: for the tests
    try {
        $folder = Join-Path $env:LOCALAPPDATA 'PSTerm'
        $copy = Join-Path $folder 'icon.ico'
        if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop | Out-Null }
        $same = (Test-Path -LiteralPath $copy) -and ((Get-Item -LiteralPath $copy).Length -eq (Get-Item -LiteralPath $source).Length)
        if (-not $same) { Copy-Item -LiteralPath $source -Destination $copy -Force -ErrorAction Stop }
        '%LOCALAPPDATA%\PSTerm\icon.ico,0'
    }
    catch { "$source,0" }
}

function Set-PSTermShortcut {
    <#
    .SYNOPSIS
        Make or correct one shortcut to PSTerm. Returns $true when the file was written, $false when it was
        already right.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Path)

    $command = Get-PSTermLaunchCommand -Root $Root
    $icon = Get-PSTermShortcutIcon -Root $Root
    $shell = New-Object -ComObject WScript.Shell
    try {
        $link = $shell.CreateShortcut($Path)
        if ((Test-Path -LiteralPath $Path) -and $link.TargetPath -eq $command.Target -and $link.Arguments -eq $command.Arguments -and $link.IconLocation -eq $icon) { return $false }
        $link.TargetPath = $command.Target
        $link.Arguments = $command.Arguments
        $link.WorkingDirectory = $Root
        $link.IconLocation = $icon
        $link.WindowStyle = 7            # minimised, so the console does not flash up before it is hidden
        $link.Description = 'PSTerm - serial, SSH and Telnet terminal'
        $link.Save()
        $true
    }
    finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
}

function Update-PSTermFolderShortcut {
    <#
    .SYNOPSIS
        Keep PSTerm.lnk in the installation folder pointing at this copy, so it can be started by double-click.
        Quietly does nothing where that is not possible (a read-only share).
    #>
    param([Parameter(Mandatory)][string]$Root)
    try { [void](Set-PSTermShortcut -Root $Root -Path (Join-Path $Root 'PSTerm.lnk')) } catch { }
}

function Test-PSTermShortcutOffer {
    <#
    .SYNOPSIS
        Whether to offer shortcuts at start: once for each Windows user (the mark is in %LOCALAPPDATA%\PSTerm, as
        a profile folder may be shared), and not when PSTerm is already on the desktop or in the Start menu.
        Asking marks it as asked.
    #>
    param([Parameter(Mandatory)][string]$Root, [string]$Desktop = '', [string]$StartMenu = '', [string]$MarkFolder = '')

    if (-not $Desktop) { $Desktop = [Environment]::GetFolderPath('Desktop') }
    if (-not $StartMenu) { $StartMenu = [Environment]::GetFolderPath('Programs') }
    if (-not $MarkFolder) { $MarkFolder = Join-Path $env:LOCALAPPDATA 'PSTerm' }
    $mark = Join-Path $MarkFolder 'shortcuts-offered.txt'
    try {
        if (Test-Path -LiteralPath $mark) { return $false }
        if (-not (Test-Path -LiteralPath $MarkFolder)) { New-Item -ItemType Directory -Path $MarkFolder -Force -ErrorAction Stop | Out-Null }
        [System.IO.File]::WriteAllText($mark, "PSTerm offered to create shortcuts on $((Get-Date).ToString('yyyy-MM-dd')). Delete this file to be asked again.`r`n")
    }
    catch { return $false }    # nowhere to keep the mark: better never asked than asked every time
    -not ((Test-Path -LiteralPath (Join-Path $Desktop 'PSTerm.lnk')) -or (Test-Path -LiteralPath (Join-Path $StartMenu 'PSTerm.lnk')))
}
