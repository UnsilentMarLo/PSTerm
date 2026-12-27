<#
    PSTerm - a native PowerShell Serial/SSH/Telnet terminal.
    Copyright (C) 2026 Marlo K <Plays.xenon@yahoo.de>

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.
#>

<#
.SYNOPSIS
    Launches PSTerm.

.DESCRIPTION
    This script only bootstraps: it locates the install folder, compiles or loads
    the native core, loads the UI modules and shows the window. Everything that
    touches session data lives in the compiled core under src\Core.

.PARAMETER Connect
    Open a session immediately, using the same syntax as the Connect to box:
    "user@host", "host:2222", "telnet host", "COM3:115200" or the name of a saved connection.

.PARAMETER NoWindow
    Verify the installation and exit without showing the UI. Useful for a smoke
    test or a first-run compile on a new machine.

.PARAMETER Rebuild
    Force the native core to recompile even when the cache is valid.

.EXAMPLE
    .\PSTerm.ps1

.EXAMPLE
    .\PSTerm.ps1 -Connect admin@core-sw1
#>
[CmdletBinding()]
param(
    [string]$Connect,
    [switch]$NoWindow,
    [switch]$Rebuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# A PC locked down with AppLocker or App Control runs PowerShell in a restricted language mode, in which PSTerm
# cannot compile or load its own code. Said in words here: the window is hidden, so a failure would show nothing.
# Only cmdlets that mode allows are used.
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    $blocked = @(
        "PSTerm could not start on this PC."
        ""
        "PowerShell runs in $($ExecutionContext.SessionState.LanguageMode) mode here, usually because your IT department"
        "has set up AppLocker or App Control for Business. PSTerm has to compile and load its own code,"
        "which this mode does not allow."
        ""
        "Ask your IT department to allow the PSTerm folder:"
        "$PSScriptRoot"
    )
    if ($NoWindow) { $blocked; exit 1 }
    $note = Join-Path $env:TEMP 'PSTerm-cannot-start.txt'
    Set-Content -LiteralPath $note -Value $blocked
    Start-Process -FilePath notepad.exe -ArgumentList ('"' + $note + '"')
    exit 1
}

# Where the time of this start goes (see Write-PSTermStartLog). The first figure is what passed before this line:
# starting PowerShell and reading this file.
$startMarks = New-Object System.Collections.ArrayList
$startClock = [System.Diagnostics.Stopwatch]::StartNew()
try { [void]$startMarks.AddRange(@('PowerShell', ([datetime]::Now - [System.Diagnostics.Process]::GetCurrentProcess().StartTime).TotalSeconds)) } catch { }

# -----------------------------------------------------------------------------
# Locate the install folder
# -----------------------------------------------------------------------------
# $PSScriptRoot is empty when the script has been compiled into an executable,
# so fall back to the host process's own directory.

$Root = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Split-Path -Parent ([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
}
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = (Get-Location).Path }

# -----------------------------------------------------------------------------
# Files from a download
# -----------------------------------------------------------------------------
# A PSTerm folder unpacked from a downloaded zip has Windows' "from the internet" mark on every file, and
# PowerShell asks about each one it loads ("Do you want to run ...?"). The question for this file has been
# answered by now, so the mark is taken off PSTerm's own files, as Unblock-PSTerm.ps1 does, and nothing is
# asked again. Only when this file still carries the mark, and only in a folder that holds PSTerm.
# This file first: where the mark cannot be removed (a share that is read-only for this user) the rest is not
# tried on every start. Linked folders (junctions) are not followed, so nothing outside PSTerm's folder is touched.
try {
    $self = Join-Path $Root 'PSTerm.ps1'
    if ((Test-Path -LiteralPath (Join-Path $Root 'src\version.txt')) -and
        (Get-Item -LiteralPath $self -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)) {
        Unblock-File -LiteralPath $self -ErrorAction SilentlyContinue
        if (-not (Get-Item -LiteralPath $self -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)) {
            $folders = New-Object System.Collections.Generic.Queue[string]
            $folders.Enqueue($Root)
            while ($folders.Count) {
                $folder = $folders.Dequeue()
                foreach ($item in @(Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue)) {
                    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                    if ($item.PSIsContainer) { $folders.Enqueue($item.FullName) }
                    else { Unblock-File -LiteralPath $item.FullName -ErrorAction SilentlyContinue }
                }
            }
        }
    }
}
catch { }

# -----------------------------------------------------------------------------
# Start in the right scope
# -----------------------------------------------------------------------------
# The window's handlers find PSTerm's functions only when this script runs in the global scope, as it does
# with "powershell -File PSTerm.ps1" (the shortcut, PSTerm.cmd). Started any other way - typed at a prompt,
# "Run with PowerShell", & '\\server\share\PSTerm\PSTerm.ps1' - every handler would end in "is not
# recognized as the name of a cmdlet". So start again that way, and leave this one.
function Test-PSTermStartScope { }
if (-not $NoWindow -and -not (& { Get-Command -Name Test-PSTermStartScope -CommandType Function -ErrorAction SilentlyContinue }.GetNewClosure())) {
    $shellPath = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' })
    $hidden = $(if ($env:PSTERM_KEEP_CONSOLE) { '' } else { ' -WindowStyle Hidden' })
    $arguments = '-NoProfile -NoLogo -ExecutionPolicy Bypass -STA{0} -File "{1}"' -f $hidden, (Join-Path $Root 'PSTerm.ps1')
    if ($Connect) { $arguments += ' -Connect "{0}"' -f $Connect.Replace('"', '') }
    if ($Rebuild) { $arguments += ' -Rebuild' }
    $start = @{ FilePath = $shellPath; ArgumentList = $arguments }
    if ($env:PSTERM_KEEP_CONSOLE) { $start.NoNewWindow = $true; $start.Wait = $true } else { $start.WindowStyle = 'Minimized' }
    Start-Process @start
    return
}

# -----------------------------------------------------------------------------
# Load assemblies and the native core
# -----------------------------------------------------------------------------

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# Visual styles first, before anything can create a window: if a window handle
# already exists when this is called it has no effect for the process, and the
# window frame and common controls fall back to the classic theme.
[System.Windows.Forms.Application]::EnableVisualStyles()
[System.Windows.Forms.Application]::SetCompatibleTextRenderingDefault($false)

# Route exceptions from event handlers to our own handler (installed below) instead
# of WinForms' Quit/Continue crash dialog. Has to be set before the first control.
[System.Windows.Forms.Application]::SetUnhandledExceptionMode(
    [System.Windows.Forms.UnhandledExceptionMode]::CatchException)

# The core is loaded next because DPI awareness also has to be declared before
# the first window and the call lives in the core. Loading an assembly creates
# no windows, so this ordering is safe.
. (Join-Path $Root 'src\Bootstrap.ps1')

try {
    Initialize-PSTermCore -Root $Root -Force:$Rebuild
    # Without this Windows renders at 96 DPI and stretches the bitmap, which is
    # what makes text look soft on a scaled display.
    $script:DpiAwareness = [PSTerm.Render.NativeTheme]::EnableDpiAwareness()
    [void]$startMarks.AddRange(@('core', $startClock.Elapsed.TotalSeconds)); $startClock.Restart()
}
catch {
    $message = "PSTerm could not start:`n`n$($_.Exception.Message)"
    try {
        [void][System.Windows.Forms.MessageBox]::Show($message, 'PSTerm',
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error)
    }
    catch { Write-Error $message }
    exit 1
}

. (Join-Path $Root 'src\Settings.ps1')
. (Join-Path $Root 'src\Secrets.ps1')
. (Join-Path $Root 'src\Profiles.ps1')
. (Join-Path $Root 'src\Store.ps1')
. (Join-Path $Root 'src\Importers.ps1')
. (Join-Path $Root 'src\CloudLmc.ps1')
. (Join-Path $Root 'src\Connect.ps1')
. (Join-Path $Root 'src\Device.ps1')
. (Join-Path $Root 'src\DeviceParsers.ps1')
. (Join-Path $Root 'src\DeviceParsersNet.ps1')
. (Join-Path $Root 'src\TextFsm.ps1')
. (Join-Path $Root 'src\SshNegotiation.ps1')
. (Join-Path $Root 'src\HostKeyChange.ps1')
. (Join-Path $Root 'src\Version.ps1')
. (Join-Path $Root 'src\Update.ps1')
. (Join-Path $Root 'src\Shortcuts.ps1')
. (Join-Path $Root 'src\Compliance.ps1')
. (Join-Path $Root 'src\Topology.ps1')
. (Join-Path $Root 'src\Highlights.ps1')
. (Join-Path $Root 'src\PasteGuard.ps1')
. (Join-Path $Root 'src\Snippets.ps1')
. (Join-Path $Root 'src\Workspaces.ps1')
. (Join-Path $Root 'src\SnippetScript.ps1')
. (Join-Path $Root 'src\Reconnect.ps1')
. (Join-Path $Root 'src\Broadcast.ps1')
. (Join-Path $Root 'src\Plugins.ps1')
. (Join-Path $Root 'src\Rollout.ps1')
. (Join-Path $Root 'src\RolloutRun.ps1')
. (Join-Path $Root 'src\Ui\Theme.ps1')
. (Join-Path $Root 'src\Ui\Dialogs.ps1')
. (Join-Path $Root 'src\Ui\Tools.ps1')
. (Join-Path $Root 'src\Ui\CloudUi.ps1')
. (Join-Path $Root 'src\Ui\UpdateUi.ps1')
. (Join-Path $Root 'src\Ui\PluginDialog.ps1')
. (Join-Path $Root 'src\Ui\RolloutDialog.ps1')
. (Join-Path $Root 'src\Ui\TransferUi.ps1')
. (Join-Path $Root 'src\Ui\TftpUi.ps1')
. (Join-Path $Root 'src\Ui\SnippetRun.ps1')
. (Join-Path $Root 'src\Ui\SnippetBar.ps1')
. (Join-Path $Root 'src\Ui\Workspaces.ps1')
. (Join-Path $Root 'src\Ui\SessionTree.ps1')
. (Join-Path $Root 'src\Ui\PortsAndNames.ps1')
. (Join-Path $Root 'src\Ui\Connections.ps1')
. (Join-Path $Root 'src\Ui\Tabs.ps1')
. (Join-Path $Root 'src\Ui\MainWindow.ps1')
[void]$startMarks.AddRange(@('program files', $startClock.Elapsed.TotalSeconds)); $startClock.Restart()

# What an update leaves behind: the single template files of older versions.
[void](Remove-PSTermLooseTemplates -Root $Root)

# -----------------------------------------------------------------------------
# Environment report / smoke test
# -----------------------------------------------------------------------------

if ($NoWindow) {
    Write-Host "PSTerm installation check" -ForegroundColor Cyan
    Write-Host ("-" * 40)
    Write-Host "PSTerm          : $(Get-PSTermVersion)"
    Write-Host "Install folder  : $Root"
    Write-Host "PowerShell      : $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
    Write-Host "Native core     : loaded"
    Write-Host "DPI awareness   : $script:DpiAwareness" `
        -ForegroundColor $(if ($script:DpiAwareness -eq 'none') { 'Yellow' } else { 'Green' })

    $pty = [PSTerm.Backends.ConPtyBackend]::IsSupported
    Write-Host "Pseudo-console  : $(if ($pty) { 'available' } else { 'NOT available - SSH and local shells need Windows 10 1809+' })" `
        -ForegroundColor $(if ($pty) { 'Green' } else { 'Yellow' })

    $ssh = [PSTerm.Backends.ConPtyCommands]::FindSsh()
    Write-Host "OpenSSH client  : $(if ($ssh) { $ssh + ' (' + (Get-PSTermSshVersion -SshPath $ssh) + ')' } else { 'NOT found - install the OpenSSH Client optional feature' })" `
        -ForegroundColor $(if ($ssh) { 'Green' } else { 'Yellow' })

    $ports = @([PSTerm.Backends.SerialBackend]::GetPortNames())
    Write-Host "Serial ports    : $(if ($ports.Count) { $ports -join ', ' } else { 'none detected' })"

    $store = Import-PSTermProfiles -Root $Root
    Write-Host "Saved connections: $(@($store.profiles).Count)"
    # An update starts this once after installing: the older backups go then.
    Remove-PSTermOldUpdateBackups -Root $Root
    exit 0
}

# -----------------------------------------------------------------------------
# Run
# -----------------------------------------------------------------------------

# A profile folder on a drive or share that is not there: starting anyway would show an empty list and
# begin a new one in its place.
$profileFolder = Get-PSTermProfileFolder -Root $Root
if ($profileFolder -ne (Join-Path $Root 'Profiles') -and -not (Test-Path -LiteralPath $profileFolder)) {
    $answer = Show-PSTermMessage -Theme (New-PSTermChromeTheme -Mode Dark) -Title 'PSTerm' -Level Warning -Buttons YesNo -Message (
        "The profile folder cannot be reached:`r`n$profileFolder`r`n`r`nUse the Profiles folder beside PSTerm instead? Nothing in the folder above is changed.`r`n`r`nNo: close PSTerm, connect the drive and start it again.")
    if ($answer -ne 'Yes') { exit 1 }
    Set-PSTermProfileFolder -Root $Root
}

try { $form = New-PSTermMainWindow -Root $Root }
catch {
    # A connection list another program holds, say. Starting with an empty one would begin a new list in its place.
    [void](Show-PSTermMessage -Theme (New-PSTermChromeTheme -Mode Dark) -Title 'PSTerm' -Level Warning -Message "PSTerm could not start:`r`n`r`n$($_.Exception.Message)")
    exit 1
}

[void]$startMarks.AddRange(@('window', $startClock.Elapsed.TotalSeconds)); $startClock.Restart()
# The next handler runs once the window is on screen with its list filled.
$form.Add_Shown({
    [void]$startMarks.AddRange(@('list', $startClock.Elapsed.TotalSeconds)); $startClock.Restart()
}.GetNewClosure())

# An error in one handler should cost that action, not the window and every open
# session with it. Record it where it can be found - there is no console to read it
# from - and tell the user, but not on every repeat: a fault in a paint handler can
# fire many times a second.
$errorState = [pscustomobject]@{ LastDialog = [datetime]::MinValue }
[System.Windows.Forms.Application]::add_ThreadException({
    param($sender, $e)

    $logPath = Join-Path $Root 'Logs\psterm-errors.log'
    try {
        $dir = Split-Path -Parent $logPath
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Add-Content -LiteralPath $logPath -Encoding UTF8 -Value (
            "[{0}] {1}`r`n" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $e.Exception.ToString())
    }
    catch { }

    if (([datetime]::Now - $errorState.LastDialog).TotalSeconds -gt 10) {
        $errorState.LastDialog = [datetime]::Now
        try {
            [void][System.Windows.Forms.MessageBox]::Show(
                "PSTerm ran into a problem and could not finish what it was doing.`r`n`r`n$($e.Exception.Message)`r`n`r`nDetails are in:`r`n$logPath",
                'PSTerm', [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning)
        }
        catch { }
    }
}.GetNewClosure())

# A profile folder shared with another PC: its master password is asked for once, before anything connects.
$form.Add_Shown({ Request-PSTermUnlock -State $form.Tag }.GetNewClosure())

# Last time's sessions, when Settings asks for them; after the unlock, so their saved passwords can be read.
$form.Add_Shown({ Restore-PSTermLastSessions -State $form.Tag }.GetNewClosure())

if ($Connect) {
    # Opened from Shown, not before: the terminal control must exist and be laid
    # out before it can tell the transport the real window size.
    $form.Add_Shown({
        $state = $form.Tag
        $profile = Get-PSTermProfileByName -Store $state.Store -Name $Connect
        if (-not $profile) { $profile = ConvertFrom-PSTermQuickConnect -Text $Connect }
        if ($profile) {
            New-PSTermSessionTab -State $state -Profile $profile | Out-Null
        }
        else {
            Set-PSTermStatusMessage -State $state -Message "Could not read '$Connect' after -Connect. Use user@host, host:port or COM3." -Level Warning
        }
    }.GetNewClosure())
}

# Hide the console window when launched from one. PSTerm.cmd starts PowerShell
# without a window, but running the script directly from a prompt would otherwise
# leave an empty console behind the UI.
if (-not $env:PSTERM_KEEP_CONSOLE) {
    try {
        Add-Type -Namespace PSTermNative -Name Win32 -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern System.IntPtr GetConsoleWindow();
[System.Runtime.InteropServices.DllImport("user32.dll")]
public static extern bool ShowWindow(System.IntPtr hWnd, int nCmdShow);
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern int GetConsoleProcessList(int[] processList, int count);
'@ -ErrorAction Stop

        $handle = [PSTermNative.Win32]::GetConsoleWindow()
        if ($handle -ne [IntPtr]::Zero) {
            # Only hide a console PSTerm owns. Hiding a shared one would take the
            # user's own prompt away with it.
            $list = New-Object int[] 4
            $count = [PSTermNative.Win32]::GetConsoleProcessList($list, 4)
            if ($count -le 1) { [void][PSTermNative.Win32]::ShowWindow($handle, 0) }
        }
    }
    catch {
        # Cosmetic only; never block startup over it.
    }
}

# PSTerm.lnk beside this script starts PSTerm by double-click, also where cmd is disabled; and the daily look
# for a newer version. Both after the window is up, so neither delays it.
$form.Add_Shown({
    [void]$startMarks.AddRange(@('unlock and reopen', $startClock.Elapsed.TotalSeconds)); $startClock.Restart()
    Update-PSTermFolderShortcut -Root $Root
    Start-PSTermUpdateCheck -State $form.Tag
    [void]$startMarks.AddRange(@('shortcut', $startClock.Elapsed.TotalSeconds))
    Write-PSTermStartLog -Marks $startMarks.ToArray() -Root $Root
    # The first start for this Windows user: offer shortcuts, since a .ps1 cannot be started by double-click.
    if (Test-PSTermShortcutOffer -Root $Root) { Show-PSTermShortcutDialog -State $form.Tag -FirstStart }
}.GetNewClosure())

[System.Windows.Forms.Application]::Run($form)

if ($form.Tag.RestartRequested) {
    # After an update: the new files, in a new process.
    $command = Get-PSTermLaunchCommand -Root $Root
    Start-Process -FilePath $command.Target -ArgumentList $command.Arguments -WorkingDirectory $Root -WindowStyle Minimized
}
