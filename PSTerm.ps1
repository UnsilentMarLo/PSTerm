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

# For the start note (Start-PSTermStartLog): what passed before this line, starting PowerShell and reading this file.
$startClock = [System.Diagnostics.Stopwatch]::StartNew()
$beforeScript = 0.0
try { $beforeScript = ([datetime]::Now - [System.Diagnostics.Process]::GetCurrentProcess().StartTime).TotalSeconds } catch { }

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

# DPI awareness has to be declared before the first window, and the loading screen is a window that comes before
# the core is loaded. So the few calls are declared here. Where that fails there is no loading screen, and the core
# declares the awareness further down, as it did before there was one.
$script:DpiAwareness = ''
$nativeCalls = $false
if (-not $NoWindow) {
    try {
        Add-Type -Namespace PSTermNative -Name Win32 -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll")]
public static extern bool SetProcessDpiAwarenessContext(System.IntPtr value);
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern System.IntPtr GetConsoleWindow();
[System.Runtime.InteropServices.DllImport("user32.dll")]
public static extern bool ShowWindow(System.IntPtr hWnd, int nCmdShow);
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern int GetConsoleProcessList(int[] processList, int count);
'@ -ErrorAction Stop
        $nativeCalls = $true
        # -4: per monitor, version 2.
        if ([PSTermNative.Win32]::SetProcessDpiAwarenessContext([IntPtr](-4))) { $script:DpiAwareness = 'per-monitor-v2' }
    }
    catch { }
}

# PowerShell reads a script a few KB at a time, and from a file share every piece is a trip of its own: PSTerm's
# program files are read in one go instead. Only where unsigned scripts may run at all: under a stricter execution
# policy they are loaded as files, so that the policy is applied to each of them.
$oneRead = $false
try {
    # From PowerShell's own folder: Windows PowerShell started from a PowerShell 7 window inherits its module path,
    # and then cannot load this module by itself.
    Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1') -ErrorAction Stop
    $oneRead = (Get-ExecutionPolicy) -in 'Bypass', 'Unrestricted'
}
catch { }    # not known what the policy is: the files are loaded as files
# Where the program files are, for code that is loaded without a file name (see below).
$global:PSTermSourceRoot = Join-Path $Root 'src'
# Each time Windows PowerShell compiles a block of a script that has a file name - every function and handler, the
# first time it runs - it asks whether that file is still there. From a share that is a trip for each, hundreds in a
# start and more with every menu opened. Code without a file name is not asked about (antivirus scans its text
# instead), so from a share the two files that hold nearly all of it are loaded that way.
$onShare = $env:PSTERM_AS_SHARE -eq '1' -or $Root.StartsWith('\\')
if (-not $onShare) {
    try { $onShare = (New-Object System.IO.DriveInfo ([System.IO.Path]::GetPathRoot($Root))).DriveType -eq [System.IO.DriveType]::Network } catch { }
}
function Get-PSTermProgramScript {
    param([Parameter(Mandatory)][string]$Name, [switch]$Nameless)
    $path = Join-Path $Root $Name
    if (-not $oneRead) { return $path }
    $text = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($path)).TrimStart([char]0xFEFF)
    if ($Nameless -and $onShare) { return [scriptblock]::Create($text) }
    $tokens = $null; $errors = $null
    # With the file's name, so that $PSScriptRoot and error messages are what they are for the file itself.
    [System.Management.Automation.Language.Parser]::ParseInput($text, $path, [ref]$tokens, [ref]$errors).GetScriptBlock()
}

. (Get-PSTermProgramScript 'src\Bootstrap.ps1' -Nameless)

# Only for a start of the window: -NoWindow runs (the check after an update, the tests) are not starts to look into.
if (-not $NoWindow) {
    Start-PSTermStartLog -Before ($beforeScript + $startClock.Elapsed.TotalSeconds)
    Write-PSTermStartNote "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition)), Windows $([Environment]::OSVersion.Version), files read in one go: $oneRead"
    Write-PSTermStartNote "folder: $Root ($(if (Test-PSTermNetworkPath -Path $Root) { 'on a share' } else { 'on this PC' }))"
    if ($script:DpiAwareness) {
        Show-PSTermSplash -Status 'Loading...'
        Write-PSTermStartNote 'loading screen requested'
    }
}

try {
    Initialize-PSTermCore -Root $Root -Force:$Rebuild
    # Without this Windows renders at 96 DPI and stretches the bitmap, which is
    # what makes text look soft on a scaled display.
    if (-not $script:DpiAwareness) { $script:DpiAwareness = [PSTerm.Render.NativeTheme]::EnableDpiAwareness() }
    Write-PSTermStartNote "core ready, DPI awareness $script:DpiAwareness"
}
catch {
    Write-PSTermStartNote "FAILED at the core: $($_.Exception.Message)"
    Close-PSTermSplash
    $message = "PSTerm could not start:`n`n$($_.Exception.Message)"
    try {
        [void][System.Windows.Forms.MessageBox]::Show($message, 'PSTerm',
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error)
    }
    catch { Write-Error $message }
    exit 1
}

# A release also carries these files joined into one (see build\New-PSTermProgramFile.ps1): opening one file instead
# of fifty is what makes a start from a slow file share bearable. It steps aside when a file beside it is not the one
# it was made from, and a git checkout has none.
Set-PSTermSplash -Status 'Loading program files...'
$script:PSTermProgramLoaded = $false
$script:PSTermProgramStale = ''
$programFile = Join-Path $Root 'src\program.ps1'
try {    # for the note: whatever stops the files below from loading is said there, and then thrown on
if ([System.IO.File]::Exists($programFile)) {
    try { . (Get-PSTermProgramScript 'src\program.ps1' -Nameless) }
    catch {
        Write-Verbose "The joined program file could not be loaded: $($_.Exception.Message)"
        Write-PSTermStartNote "program files: src\program.ps1 could not be loaded: $($_.Exception.Message)"
    }
    if ($script:PSTermProgramStale) { Write-PSTermStartNote "program files: src\program.ps1 not used, src\$script:PSTermProgramStale is not the file it was made from" }
}
if (-not $script:PSTermProgramLoaded) {
    . (Get-PSTermProgramScript 'src\Settings.ps1')
    . (Get-PSTermProgramScript 'src\Secrets.ps1')
    . (Get-PSTermProgramScript 'src\Profiles.ps1')
    . (Get-PSTermProgramScript 'src\Store.ps1')
    . (Get-PSTermProgramScript 'src\Importers.ps1')
    . (Get-PSTermProgramScript 'src\CloudLmc.ps1')
    . (Get-PSTermProgramScript 'src\Connect.ps1')
    . (Get-PSTermProgramScript 'src\Device.ps1')
    . (Get-PSTermProgramScript 'src\DeviceParsers.ps1')
    . (Get-PSTermProgramScript 'src\DeviceParsersNet.ps1')
    . (Get-PSTermProgramScript 'src\TextFsm.ps1')
    . (Get-PSTermProgramScript 'src\SshNegotiation.ps1')
    . (Get-PSTermProgramScript 'src\HostKeyChange.ps1')
    . (Get-PSTermProgramScript 'src\Version.ps1')
    . (Get-PSTermProgramScript 'src\Update.ps1')
    . (Get-PSTermProgramScript 'src\Shortcuts.ps1')
    . (Get-PSTermProgramScript 'src\Compliance.ps1')
    . (Get-PSTermProgramScript 'src\Topology.ps1')
    . (Get-PSTermProgramScript 'src\Highlights.ps1')
    . (Get-PSTermProgramScript 'src\PasteGuard.ps1')
    . (Get-PSTermProgramScript 'src\Snippets.ps1')
    . (Get-PSTermProgramScript 'src\Workspaces.ps1')
    . (Get-PSTermProgramScript 'src\SnippetScript.ps1')
    . (Get-PSTermProgramScript 'src\Reconnect.ps1')
    . (Get-PSTermProgramScript 'src\Broadcast.ps1')
    . (Get-PSTermProgramScript 'src\Plugins.ps1')
    . (Get-PSTermProgramScript 'src\Rollout.ps1')
    . (Get-PSTermProgramScript 'src\RolloutRun.ps1')
    . (Get-PSTermProgramScript 'src\Ui\Theme.ps1')
    . (Get-PSTermProgramScript 'src\Ui\Dialogs.ps1')
    . (Get-PSTermProgramScript 'src\Ui\Tools.ps1')
    . (Get-PSTermProgramScript 'src\Ui\CloudUi.ps1')
    . (Get-PSTermProgramScript 'src\Ui\UpdateUi.ps1')
    . (Get-PSTermProgramScript 'src\Ui\PluginDialog.ps1')
    . (Get-PSTermProgramScript 'src\Ui\RolloutDialog.ps1')
    . (Get-PSTermProgramScript 'src\Ui\TransferUi.ps1')
    . (Get-PSTermProgramScript 'src\Ui\TftpUi.ps1')
    . (Get-PSTermProgramScript 'src\Ui\SnippetRun.ps1')
    . (Get-PSTermProgramScript 'src\Ui\SnippetBar.ps1')
    . (Get-PSTermProgramScript 'src\Ui\Workspaces.ps1')
    . (Get-PSTermProgramScript 'src\Ui\SessionTree.ps1')
    . (Get-PSTermProgramScript 'src\Ui\PortsAndNames.ps1')
    . (Get-PSTermProgramScript 'src\Ui\Connections.ps1')
    . (Get-PSTermProgramScript 'src\Ui\Tabs.ps1')
    . (Get-PSTermProgramScript 'src\Ui\MainWindow.ps1')
}
}
catch {
    Write-PSTermStartNote "FAILED while loading the program files: $($_.Exception.Message)"
    Close-PSTermSplash
    throw
}
Write-PSTermStartNote "PSTerm $(Get-PSTermVersion): program files loaded $(if ($script:PSTermProgramLoaded) { 'from src\program.ps1' } else { 'one by one' })"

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
    Write-Host "Program files   : $(if ($script:PSTermProgramLoaded) { 'from one file' } else { 'one by one' })"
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
Set-PSTermSplash -Status 'Reading connections and settings...'
$profileFolder = Get-PSTermProfileFolder -Root $Root
Write-PSTermStartNote "profile folder: $profileFolder"
if ($profileFolder -ne (Join-Path $Root 'Profiles') -and -not (Test-Path -LiteralPath $profileFolder)) {
    Write-PSTermStartNote 'the profile folder cannot be reached: asking'
    Close-PSTermSplash
    $answer = Show-PSTermMessage -Theme (New-PSTermChromeTheme -Mode Dark) -Title 'PSTerm' -Level Warning -Buttons YesNo -Message (
        "The profile folder cannot be reached:`r`n$profileFolder`r`n`r`nUse the Profiles folder beside PSTerm instead? Nothing in the folder above is changed.`r`n`r`nNo: close PSTerm, connect the drive and start it again.")
    if ($answer -ne 'Yes') { exit 1 }
    Set-PSTermProfileFolder -Root $Root
}

try { $form = New-PSTermMainWindow -Root $Root }
catch {
    Write-PSTermStartNote "FAILED while making the window: $($_.Exception.Message) $($_.ScriptStackTrace)"
    Close-PSTermSplash
    # A connection list another program holds, say. Starting with an empty one would begin a new list in its place.
    [void](Show-PSTermMessage -Theme (New-PSTermChromeTheme -Mode Dark) -Title 'PSTerm' -Level Warning -Message "PSTerm could not start:`r`n`r`n$($_.Exception.Message)")
    exit 1
}

Write-PSTermStartNote "window made: $(@($form.Tag.Store.profiles).Count) connections, $($form.Tag.Theme.Mode.ToLowerInvariant()) theme"
# PSTerm.lnk beside this script starts PSTerm by double-click, also where cmd is disabled; and the daily look for
# a newer version. Both before the window is shown: from a share they take seconds, and a window that is on screen
# but does not answer is worse than one that comes a little later.
Set-PSTermSplash -Status 'Checking the shortcut and for updates...'
Update-PSTermFolderShortcut -Root $Root
Write-PSTermStartNote 'shortcut in the folder looked at'
# No look for an update is worth not starting over.
try { Start-PSTermUpdateCheck -State $form.Tag } catch { Write-PSTermStartNote "update check: $($_.Exception.Message)" }
Write-PSTermStartNote 'update check started'

Set-PSTermSplash -Status 'Opening the window...'
# The next handler runs once the window is on screen with its list filled. The window is brought to the front
# before the loading screen goes, while this process still has it.
$form.Add_Shown({
    Write-PSTermStartNote 'window on screen, list filled'
    $form.Activate()
    Close-PSTermSplash
    $form.Activate()
    Save-PSTermSplashColors -Theme $form.Tag.Theme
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
if (-not $env:PSTERM_KEEP_CONSOLE -and $nativeCalls) {
    try {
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

$form.Add_Shown({
    Write-PSTermStartNote 'start finished'
    # The first start for this Windows user: offer shortcuts, since a .ps1 cannot be started by double-click.
    if (Test-PSTermShortcutOffer -Root $Root) { Show-PSTermShortcutDialog -State $form.Tag -FirstStart }
}.GetNewClosure())

[System.Windows.Forms.Application]::Run($form)
# The theme may have been changed since the start.
Save-PSTermSplashColors -Theme $form.Tag.Theme

if ($form.Tag.RestartRequested) {
    # After an update: the new files, in a new process.
    $command = Get-PSTermLaunchCommand -Root $Root
    Start-Process -FilePath $command.Target -ArgumentList $command.Arguments -WorkingDirectory $Root -WindowStyle Minimized
}
