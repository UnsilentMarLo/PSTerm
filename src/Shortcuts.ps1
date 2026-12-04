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

function Set-PSTermShortcut {
    <#
    .SYNOPSIS
        Make or correct one shortcut to PSTerm. Returns $true when the file was written, $false when it was
        already right.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Path)

    $command = Get-PSTermLaunchCommand -Root $Root
    $icon = (Join-Path $Root 'src\icon.ico') + ',0'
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
