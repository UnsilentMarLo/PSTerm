<#
.SYNOPSIS
    Tests for the window: the session tree, tabs, toolbar, prompt automation and
    the things that happen on a timer.

.DESCRIPTION
    Builds the real main window against a scratch folder, shows it, and drives it
    with real window messages and the same functions the buttons call. Needs a
    desktop session. A few tests reach the network (reverse DNS, a public SSH
    server for the host-key check); they are skipped with -SkipNetwork.

.EXAMPLE
    powershell -NoProfile -STA -File tests\Run-UiTests.ps1
#>
[CmdletBinding()]
param([switch]$FailFast, [switch]$SkipNetwork, [string]$Only = '')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    throw 'Run this with -STA: WinForms and the clipboard need a single-threaded apartment.'
}

$root = Split-Path -Parent $PSScriptRoot
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
# An error in an event handler fails the run; the default is a dialog that waits for a click nobody gives.
try { [System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::ThrowException) } catch { }
. (Join-Path $root 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $root
foreach ($f in 'Settings', 'Secrets', 'Profiles', 'Store', 'Importers', 'CloudLmc', 'Connect', 'Device', 'DeviceParsers', 'DeviceParsersNet', 'TextFsm', 'SshNegotiation', 'HostKeyChange', 'Version', 'Update', 'Shortcuts', 'Compliance', 'Topology', 'Highlights', 'PasteGuard', 'Snippets', 'Workspaces', 'SnippetScript', 'Reconnect', 'Broadcast', 'Plugins', 'Rollout', 'RolloutRun') { . (Join-Path $root "src\$f.ps1") }
foreach ($f in 'Theme', 'Dialogs', 'Tools', 'CloudUi', 'UpdateUi', 'PluginDialog', 'RolloutDialog', 'TransferUi', 'SnippetRun', 'SnippetBar', 'Workspaces', 'SessionTree', 'PortsAndNames', 'Connections', 'Tabs', 'MainWindow') { . (Join-Path $root "src\Ui\$f.ps1") }

$core = [PSTerm.Vt.TerminalEmulator].Assembly.Location
# Windows PowerShell resolves framework assemblies by name; PowerShell 7 needs the
# whole reference set the core itself is built with.
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\FakeLoginDevice.cs')
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\FakeIosDevice.cs')
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\LoopbackLink.cs')
Add-Type -ReferencedAssemblies (@(Get-PSTermReferences) + $core) -Path (Join-Path $PSScriptRoot 'Fixtures\FakeTransferDevice.cs')
. (Join-Path $PSScriptRoot 'Fixtures\New-FakeSwitchFactory.ps1')

# Which windows the system tooltips of this thread are really attached to (.NET's own list can say otherwise).
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class TipTools
{
    [StructLayout(LayoutKind.Sequential)] private struct Rect { public int L, T, R, B; }
    [StructLayout(LayoutKind.Sequential)] private struct ToolInfo { public int cbSize; public int uFlags; public IntPtr hwnd; public IntPtr uId; public Rect rect; public IntPtr hinst; public IntPtr lpszText; public IntPtr lParam; public IntPtr lpReserved; }
    private delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] private static extern bool EnumThreadWindows(int id, EnumProc callback, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(IntPtr h, StringBuilder name, int max);
    [DllImport("user32.dll", EntryPoint = "SendMessageW")] private static extern IntPtr SendMessage(IntPtr h, int m, IntPtr w, ref ToolInfo l);
    [DllImport("kernel32.dll")] private static extern int GetCurrentThreadId();
    public static IntPtr[] Windows()
    {
        List<IntPtr> found = new List<IntPtr>();
        EnumThreadWindows(GetCurrentThreadId(), delegate(IntPtr h, IntPtr l)
        {
            StringBuilder name = new StringBuilder(100); GetClassName(h, name, 100);
            if (name.ToString().IndexOf("tooltips_class32", StringComparison.OrdinalIgnoreCase) < 0) return true;
            for (int i = 0; ; i++)
            {
                ToolInfo info = new ToolInfo(); info.cbSize = Marshal.SizeOf(typeof(ToolInfo));
                if (SendMessage(h, 0x0400 + 58 /* TTM_ENUMTOOLSW */, (IntPtr)i, ref info) == IntPtr.Zero) break;
                if ((info.uFlags & 1 /* TTF_IDISHWND */) != 0) found.Add(info.uId);
            }
            return true;
        }, IntPtr.Zero);
        return found.ToArray();
    }
}
'@
Add-Type -Namespace T -Name W -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern System.IntPtr SendMessage(System.IntPtr h, int m, System.IntPtr w, System.IntPtr l);'

$script:Passed = 0; $script:Failed = 0; $script:Skipped = 0
$script:Failures = New-Object System.Collections.Generic.List[string]

function Test-Case {
    param([string]$Name, [scriptblock]$Body, [switch]$Network)
    if ($Only -and $Name -notlike "*$Only*") { return }   # (while working on one test: -Only broadcast)
    if ($Network -and $SkipNetwork) { $script:Skipped++; Write-Host "  SKIP  $Name" -ForegroundColor DarkGray; return }
    try { & $Body; $script:Passed++; Write-Host "  PASS  $Name" -ForegroundColor DarkGreen }
    catch {
        $script:Failed++
        $msg = "  FAIL  $Name`n        $($_.Exception.Message)"
        $script:Failures.Add($msg); Write-Host $msg -ForegroundColor Red
        if ($FailFast) { throw }
    }
}
function Assert-True { param($Condition, [string]$Because = '') if (-not $Condition) { throw "expected true: $Because" } }
function Assert-Equal { param($Expected, $Actual, [string]$Because = '') if ($Expected -ne $Actual) { throw "expected '$Expected' but got '$Actual' $Because" } }

function Pump {
    param([int]$Ms = 200)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $Ms) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 10 }
}
function Wait-Until {
    param([scriptblock]$Condition, [int]$Ms = 8000)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $Ms) {
        [System.Windows.Forms.Application]::DoEvents()
        if (& $Condition) { return $true }
        Start-Sleep -Milliseconds 25
    }
    $false
}

# A scratch install root, so nothing touches the real profiles.
$sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ("psterm-ui-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $sandbox 'Profiles') -Force | Out-Null
# The keys a master password leaves on a PC stay in the sandbox too.
$env:PSTERM_KEY_FOLDER = Join-Path $sandbox 'keys'
[void](Test-PSTermDpapiAvailable)

Write-Host "`nPSTerm window tests" -ForegroundColor Cyan
Write-Host ("-" * 60)

$form = $null
try {
    $form = New-PSTermMainWindow -Root $sandbox
    $form.Show()
    Pump 600
    $state = $form.Tag

    function Reset-Store {
        $state.Store.folders = @(); $state.Store.pinned = @(); $state.Store.credentials = @(); $state.Store.profiles = @()
        foreach ($name in 'sort', 'descending', 'separators') { $state.Store.PSObject.Properties.Remove($name) }
        $state.Collapsed.Clear()
    }
    function Add-TestProfile {
        param([string]$Name, [string]$Folder = '', [string]$HostName = '10.0.0.1')
        $p = New-PSTermProfile -Name $Name; $p.folder = $Folder; $p.ssh.host = $HostName
        if ($Folder) { [void](Add-PSTermFolder -Store $state.Store -Path $Folder) }
        [void](Set-PSTermProfile -Store $state.Store -Profile $p)
        $p
    }
    function Get-TopNodes { @($state.Tree.Nodes | ForEach-Object { [string]$_.Tag }) }

    # --------------------------------------------------------- dropped here --
    Write-Host "`nConnections dragged out of the list" -ForegroundColor Yellow

    Test-Case 'a connection let go over the tab row, a pane or the start page opens (the deferred call still has the window)' {
        Reset-Store
        $p = New-PSTermProfile -Name 'dropped-shell' -Type 'Shell'; $p.shell.commandLine = 'cmd.exe'
        [void](Set-PSTermProfile -Store $state.Store -Profile $p)
        Update-PSTermTree -State $state; Pump 100
        $node = @($state.Tree.Nodes | Where-Object { [string]$_.Tag -eq "profile:$($p.id)" -or $_.Text -like 'dropped-shell*' })[0]
        Assert-True ($null -ne $node) 'the connection is not in the list'

        # What the list does while it drags: the nodes it holds are what the other controls are offered.
        # The window is not in a variable called state while the drops run: in the program it is not either, and a handler
        # that lost its window would otherwise find this script's.
        $window = $state; $script:state = $null
        $drag = [PSTerm.Render.ThemedTreeView].GetField('_activeDrag', [System.Reflection.BindingFlags]'NonPublic,Static')
        $drag.SetValue($null, [System.Windows.Forms.TreeNode[]]@($node))
        try {
            $data = New-Object System.Windows.Forms.DataObject([System.Windows.Forms.TreeNode], $node.PSObject.BaseObject)
            $drop = [System.Windows.Forms.Control].GetMethod('OnDragDrop', [System.Reflection.BindingFlags]'NonPublic,Instance')
            foreach ($target in @($window.TabStrip, $window.PaneHost, $window.StartPage.Panel)) {
                if ($target -eq $window.StartPage.Panel -and $window.TabStrip.Count -gt 0) { while ($window.TabStrip.Count -gt 0) { Close-PSTermTab -State $window -Index 0 -Force }; Pump 100 }
                $before = $window.TabStrip.Count
                $at = $target.PointToScreen((New-Object System.Drawing.Point([int]($target.Width / 2), [int]($target.Height / 2))))
                $e = New-Object System.Windows.Forms.DragEventArgs($data.PSObject.BaseObject, 0, $at.X, $at.Y, [System.Windows.Forms.DragDropEffects]::Copy, [System.Windows.Forms.DragDropEffects]::Copy)
                $drop.Invoke($target, [object[]]@($e.PSObject.BaseObject))
                Pump 400
                Assert-Equal ($before + 1) $window.TabStrip.Count "nothing opened after a drop on $($target.GetType().Name)"
            }
        }
        finally {
            $script:state = $window
            $drag.SetValue($null, $null)
            while ($state.TabStrip.Count -gt 0) { Close-PSTermTab -State $state -Index 0 -Force }
            Pump 200
        }
    }

    Test-Case 'no closure made inside a closure uses a variable of the outer one without taking it over first' {
        # GetNewClosure copies the locals of the block it is called in, nothing else: a variable the outer closure had
        # captured is $null when the inner one runs, unless the outer block assigns it to a local first.
        $known = 'null', 'true', 'false', '_', 'this', 'args', 'input', 'PSScriptRoot', 'PSCommandPath', 'PSItem', 'Matches', 'PSHOME', 'Error', 'PID', 'HOME', 'LASTEXITCODE', 'ErrorActionPreference', 'PSVersionTable', 'MyInvocation', 'PSCmdlet', 'PSBoundParameters'
        $block = [System.Management.Automation.Language.ScriptBlockExpressionAst]
        $closured = { param($sb) $p = $sb.Parent; ($p -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -and $p.Expression -eq $sb -and $p.Member.Extent.Text -eq 'GetNewClosure' }
        $declared = {
            param($sb)
            $names = @{}
            if ($sb.ScriptBlock.ParamBlock) { foreach ($pa in $sb.ScriptBlock.ParamBlock.Parameters) { $names[$pa.Name.VariablePath.UserPath] = $true } }
            foreach ($n in $sb.ScriptBlock.FindAll({ param($a) $a -is [System.Management.Automation.Language.AssignmentStatementAst] -or $a -is [System.Management.Automation.Language.ForEachStatementAst] }, $true)) {
                $q = $n.Parent; while ($q -and $q -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { $q = $q.Parent }
                if ($q -ne $sb) { continue }
                $v = $(if ($n -is [System.Management.Automation.Language.ForEachStatementAst]) { $n.Variable } else { $n.Left })
                while ($v -is [System.Management.Automation.Language.ConvertExpressionAst]) { $v = $v.Child }
                if ($v -is [System.Management.Automation.Language.VariableExpressionAst]) { $names[$v.VariablePath.UserPath] = $true }
            }
            $names
        }
        $lost = @(foreach ($file in Get-ChildItem (Join-Path $root 'src') -Recurse -Filter *.ps1) {
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
                foreach ($inner in $ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.ScriptBlockExpressionAst] }, $true)) {
                    if (-not (& $closured $inner)) { continue }
                    $outer = $inner.Parent; while ($outer -and $outer -isnot $block) { $outer = $outer.Parent }
                    if (-not $outer -or -not (& $closured $outer)) { continue }
                    $have = & $declared $outer
                    $own = & $declared $inner
                    $names = @($inner.ScriptBlock.FindAll({ param($a) $a -is [System.Management.Automation.Language.VariableExpressionAst] }, $true) |
                            Where-Object { $_.VariablePath.IsUnqualified } | ForEach-Object { $_.VariablePath.UserPath } | Sort-Object -Unique |
                            Where-Object { $_ -notin $known -and -not $have.ContainsKey($_) -and -not $own.ContainsKey($_) })
                    if ($names) { '{0}:{1} {2}' -f $file.Name, $inner.Extent.StartLineNumber, ($names -join ', ') }
                }
            })
        Assert-Equal '' ($lost -join '; ') 'these are empty when the inner closure runs'
    }

    # ------------------------------------------------------------------ tree --
    Write-Host "`nSession tree" -ForegroundColor Yellow

    Test-Case 'pinned connections are listed first, then folders with their subfolders' {
        Reset-Store
        [void](Add-TestProfile 'core' 'Lab/Switches')
        $root1 = Add-TestProfile 'jump' ''
        [void](Add-TestProfile 'edge' 'Lab')
        Set-PSTermPinned -Store $state.Store -Id $root1.id
        $state.DetectedPorts = @()
        Update-PSTermTree -State $state
        $tops = Get-TopNodes
        Assert-Equal 'pin:' $tops[0]
        Assert-Equal "p:$($root1.id)" ([string]$state.Tree.Nodes[0].Nodes[0].Tag)
        Assert-True ($tops -contains 'f:Lab') "tops: $($tops -join ',')"
        $lab = $state.Tree.Nodes | Where-Object { $_.Tag -eq 'f:Lab' }
        Assert-True (@($lab.Nodes | Where-Object { $_.Tag -eq 'f:Lab/Switches' }).Count -eq 1) 'subfolder missing'
    }

    Test-Case 'an empty folder still shows' {
        Reset-Store
        [void](Add-PSTermFolder -Store $state.Store -Path 'Empty')
        Update-PSTermTree -State $state
        Assert-True ((Get-TopNodes) -contains 'f:Empty') 'empty folder not listed'
    }

    Test-Case 'a connection from a cloud says on hover what the cloud said of it; one made by hand has no row tip' {
        Reset-Store
        $mine = Add-TestProfile 'mine' ''
        $device = [pscustomobject]@{ Id = 'd1'; Name = 'cloud-sw'; Model = 'GS-1'; Serial = '77'; Mac = ''; Address = '10.0.0.9'; Kind = 'SWITCH'; State = 'online'; Firmware = '5.30'; FirmwareState = ''; Site = ''; Comment = '' }
        [void](Sync-PSTermCloudDevices -Store $state.Store -Devices @($device) -ProjectId 'p1' -ProjectName 'Acme')
        Update-PSTermTree -State $state
        $tag = "p:$((@($state.Store.profiles | Where-Object name -eq 'cloud-sw')[0]).id)"
        Assert-True ($state.Tree.RowTips.ContainsKey($tag)) 'no tip for the cloud connection'
        Assert-True ($state.Tree.RowTips[$tag] -match "SSH: 10\.0\.0\.9`nLANCOM LMC: online, GS-1, firmware 5\.30, serial 77") $state.Tree.RowTips[$tag]
        Assert-True (-not $state.Tree.RowTips.ContainsKey("p:$($mine.id)")) 'a connection made by hand got a row tip'
        Reset-Store
        Update-PSTermTree -State $state
        Assert-Equal 0 $state.Tree.RowTips.Count 'tips left over after the connections went'
    }

    Test-Case 'the Update button takes room only when a newer release is known, and the daily check can be off' {
        $button = $state.UpdateButton
        $layout = $button.Parent
        Show-PSTermUpdateNotice -State $state -Version '99.0.0'
        Pump 100
        Assert-True ($button.Visible -and $button.Text -eq 'Update 99.0.0' -and $button.Width -gt 40) "visible=$($button.Visible) width=$($button.Width)"
        Show-PSTermUpdateNotice -State $state
        Pump 100
        Assert-True (-not $button.Visible) 'still showing'
        Assert-Equal 0 ([int]$layout.ColumnStyles[$layout.GetColumn($button)].Width)

        # A newer version seen at an earlier start is shown at once, without asking again that day.
        Set-PSTermUpdateState -Root $state.Root -Version '99.0.0'
        Start-PSTermUpdateCheck -State $state -Url 'http://127.0.0.1:9/unused' -AllowInsecure
        Assert-True ($button.Visible -and -not $state.UpdateCheck) 'not shown from what was seen before, or asked again'
        Show-PSTermUpdateNotice -State $state
        $settings = Import-PSTermSettings -Root $state.Root
        $settings.checkForUpdates = $false
        Save-PSTermSettings -Root $state.Root -Settings $settings
        Start-PSTermUpdateCheck -State $state -Url 'http://127.0.0.1:9/unused' -AllowInsecure
        Assert-True (-not $button.Visible -and -not $state.UpdateCheck) 'checked although switched off'
        $settings.checkForUpdates = $true
        Save-PSTermSettings -Root $state.Root -Settings $settings
        Remove-Item -LiteralPath (Get-PSTermUpdateStatePath -Root $state.Root) -Force
    }

    Test-Case 'the Update button offers a restart once the update is in the folder of a window still running the old one' {
        $button = $state.UpdateButton
        $installed = Get-PSTermVersion
        $loaded = $state.LoadedVersion
        Assert-Equal $installed $loaded 'the version the window was made with'
        try {
            # As a window started before another one, or another PC, installed the update.
            $state.LoadedVersion = '1.0.0'
            Show-PSTermUpdateNotice -State $state -Version '99.0.0'
            Pump 100
            Assert-Equal 'Update 99.0.0' $button.Text 'a version that is not installed yet'
            Update-PSTermRestartNotice -State $state
            Assert-Equal "Restart for $installed" $button.Text
            Show-PSTermUpdateNotice -State $state
            Update-PSTermRestartNotice -State $state
            Assert-True (-not $button.Visible) 'the button came back by itself'
        }
        finally {
            $state.LoadedVersion = $loaded
            Show-PSTermUpdateNotice -State $state
        }
    }

    Test-Case 'a folder the operator folded stays folded when the tree is rebuilt' {
        Reset-Store
        [void](Add-TestProfile 'a' 'Lab')
        Update-PSTermTree -State $state
        $lab = $state.Tree.Nodes | Where-Object { $_.Tag -eq 'f:Lab' }
        $lab.Collapse()
        Update-PSTermTree -State $state
        $lab = $state.Tree.Nodes | Where-Object { $_.Tag -eq 'f:Lab' }
        Assert-True (-not $lab.IsExpanded) 'the folder was reopened by the rebuild'
        $lab.Expand()
        Update-PSTermTree -State $state
        Assert-True (($state.Tree.Nodes | Where-Object { $_.Tag -eq 'f:Lab' }).IsExpanded) 'an expanded folder did not stay open'
    }

    Test-Case 'one click on the chevron folds and unfolds a folder' {
        Reset-Store
        [void](Add-TestProfile 'a' 'Lab')
        Update-PSTermTree -State $state
        Pump 150
        $tree = $state.Tree
        $lab = $tree.Nodes | Where-Object { $_.Tag -eq 'f:Lab' }
        Assert-True $lab.IsExpanded 'starts open'
        $x = [int]($tree.Indent * $lab.Level + $tree.Indent / 2)
        $y = [int]($lab.Bounds.Top + $tree.ItemHeight / 2)
        # The mouse handler is called directly: a synthetic WM_LBUTTONDOWN sent to a
        # TreeView enters the control's own capture loop and waits for a real button-up.
        $press = [System.Windows.Forms.Control].GetMethod('OnMouseDown', [System.Reflection.BindingFlags]'NonPublic,Instance')
        $click = New-Object System.Windows.Forms.MouseEventArgs([System.Windows.Forms.MouseButtons]::Left, 1, $x, $y, 0)
        [void]$press.Invoke($tree, [object[]]@(,$click.PSObject.BaseObject))
        Pump 150
        Assert-True (-not $lab.IsExpanded) 'the chevron click did not collapse the folder'
        [void]$press.Invoke($tree, [object[]]@(,$click.PSObject.BaseObject))
        Pump 150
        Assert-True $lab.IsExpanded 'the second click did not open it again'
    }

    function Get-FolderNode { param([string]$Path) Find-PSTermTreeNode -Nodes $state.Tree.Nodes -Tag "f:$Path" }
    function Click-Chevron { param($Node)
        $x = [int]($state.Tree.Indent * $Node.Level + $state.Tree.Indent / 2)
        $y = [int]($Node.Bounds.Top + $state.Tree.ItemHeight / 2)
        $press = [System.Windows.Forms.Control].GetMethod('OnMouseDown', [System.Reflection.BindingFlags]'NonPublic,Instance')
        $click = New-Object System.Windows.Forms.MouseEventArgs([System.Windows.Forms.MouseButtons]::Left, 1, $x, $y, 0)
        [void]$press.Invoke($state.Tree, [object[]]@(,$click.PSObject.BaseObject))
        Pump 100
    }

    Test-Case 'folding a folder leaves the folders inside as they were; Collapse all folders folds every one' {
        Reset-Store
        [void](Add-TestProfile 'a' 'Lab/Core/Rack')
        [void](Add-TestProfile 'b' 'Lab/Edge')
        $state.DetectedPorts = @()
        Update-PSTermTree -State $state
        Pump 100
        Click-Chevron (Get-FolderNode 'Lab')
        Assert-True (-not (Get-FolderNode 'Lab').IsExpanded) 'not folded'
        Assert-Equal 'f:Lab' (@($state.Collapsed.Keys) -join ',') 'folders inside were folded with it'
        Click-Chevron (Get-FolderNode 'Lab')
        foreach ($path in 'Lab', 'Lab/Core', 'Lab/Core/Rack', 'Lab/Edge') { Assert-True (Get-FolderNode $path).IsExpanded "$path is folded" }

        $state.Tree.SelectedNode = (Get-FolderNode 'Lab/Core/Rack').Nodes[0]
        Set-PSTermAllFolders -State $state -Folded $true
        foreach ($path in 'Lab', 'Lab/Core', 'Lab/Core/Rack', 'Lab/Edge') { Assert-True (-not (Get-FolderNode $path).IsExpanded) "$path is still open" }
        Click-Chevron (Get-FolderNode 'Lab')
        Assert-True ((Get-FolderNode 'Lab').IsExpanded -and -not (Get-FolderNode 'Lab/Core').IsExpanded) 'opening a folder opened the ones inside'
        Set-PSTermAllFolders -State $state -Folded $false
        foreach ($path in 'Lab', 'Lab/Core', 'Lab/Core/Rack', 'Lab/Edge') { Assert-True (Get-FolderNode $path).IsExpanded "$path was not opened" }
    }

    Test-Case 'folded folders are still folded in the next window, also after one was moved' {
        Reset-Store
        [void](Add-TestProfile 'a' 'Lab/Core')
        [void](Add-TestProfile 'b' 'Site')
        $state.DetectedPorts = @()
        Update-PSTermTree -State $state
        (Get-FolderNode 'Lab/Core').Collapse()
        (Get-FolderNode 'Lab').Collapse($true)
        Complete-PSTermDrop -State $state -Source (Get-FolderNode 'Lab') -Target (Get-FolderNode 'Site')
        Assert-True (-not (Get-FolderNode 'Site/Lab').IsExpanded) 'the moved folder was opened'
        Assert-True (-not (Get-FolderNode 'Site/Lab/Core').IsExpanded) 'the folder inside the moved one was opened'
        $state.Collapsed['f:Gone'] = $true
        Save-PSTermWindowLayout -State $state
        try {
            Assert-Equal 'f:Site/Lab,f:Site/Lab/Core' (@((Import-PSTermSettings -Root $sandbox).collapsedFolders) -join ',') 'what was saved'
            $next = New-PSTermMainWindow -Root $sandbox
            try {
                Update-PSTermTree -State $next.Tag
                $node = Find-PSTermTreeNode -Nodes $next.Tag.Tree.Nodes -Tag 'f:Site/Lab'
                Assert-True ($node -and -not $node.IsExpanded) 'open in the next window'
                Assert-True (Find-PSTermTreeNode -Nodes $next.Tag.Tree.Nodes -Tag 'f:Site').IsExpanded 'a folder that was open is folded'
            }
            finally { $next.Dispose() }
        }
        finally {
            $settings = Import-PSTermSettings -Root $sandbox
            $settings.collapsedFolders = @()
            Save-PSTermSettings -Root $sandbox -Settings $settings
            Reset-Store
            Save-PSTermProfiles -Root $sandbox -Store $state.Store
        }
    }

    function Add-LongList {
        # Far more rows than fit, in a few folders, plus a pinned connection (which is then in the list twice).
        Reset-Store
        $made = foreach ($i in 0..119) { Add-TestProfile ('sw-{0:d3}' -f $i) ('Site {0}' -f [Math]::Floor($i / 20)) }
        Set-PSTermPinned -Store $state.Store -Id $made[110].id
        $state.DetectedPorts = @()
        Update-PSTermTree -State $state
        $state.Tree.SelectedNode = $null
        Pump 100
        $made
    }
    function Get-TopTag { [string]$state.Tree.TopNode.Tag }

    Test-Case 'rebuilding a long list leaves the top row and the selected row where they were' {
        $made = Add-LongList
        $state.Tree.TopNodeIndex = 40
        Pump 100
        $top = Get-TopTag
        Update-PSTermTree -State $state
        Pump 100
        Assert-Equal $top (Get-TopTag) 'with nothing selected the list moved'
        Assert-Equal 40 $state.Tree.TopNodeIndex
        Assert-Equal 40 $state.TreeScroll.Value 'the scroll bar disagrees with the list'

        # A selection far from what is on show must not pull the list to it.
        $state.Tree.SelectedNode = Find-PSTermTreeNode -Nodes $state.Tree.Nodes -Tag 'f:Site 5'
        $state.Tree.TopNodeIndex = 40
        Update-PSTermTree -State $state
        Pump 100
        Assert-Equal $top (Get-TopTag) 'the list followed the selection'
        Assert-Equal 'f:Site 5' ([string]$state.Tree.SelectedNode.Tag)

        # The pinned connection's row in its folder stays the selected one: the Pinned copy is at the very top.
        $inFolder = Find-PSTermTreePath -Tree $state.Tree -Path @('f:Site 5', "p:$($made[110].id)")
        $state.Tree.SelectedNode = $inFolder
        Pump 50
        $before = $state.Tree.TopNodeIndex
        Update-PSTermTree -State $state
        Pump 100
        Assert-Equal 'f:Site 5' ([string]$state.Tree.SelectedNode.Parent.Tag) 'the selection jumped to the Pinned copy'
        Assert-Equal $before $state.Tree.TopNodeIndex

        # At the top it stays at the top, so a serial cable plugged in shows up.
        $state.Tree.SelectedNode = $null
        $state.Store.pinned = @()
        Update-PSTermTree -State $state
        $state.Tree.TopNodeIndex = 0
        $state.DetectedPorts = @([pscustomobject]@{ PortName = 'COM97'; Description = 'Test adapter' })
        Update-PSTermTree -State $state
        Pump 100
        Assert-Equal 'ports:' (Get-TopTag)
        $state.DetectedPorts = @()
        Update-PSTermTree -State $state
    }

    Test-Case 'a changed search starts at the top, and clearing it shows the selected connection' {
        $made = Add-LongList
        $state.Tree.TopNodeIndex = 60
        Pump 50
        $state.SearchBox.Focus() | Out-Null
        $state.SearchBox.Text = 'sw-0'
        Pump 100
        Assert-Equal 0 $state.Tree.TopNodeIndex 'a new search did not start at the top'
        $state.Tree.SelectedNode = Find-PSTermTreeNode -Nodes $state.Tree.Nodes -Tag "p:$($made[90].id)"
        $state.SearchBox.Text = ''
        Pump 100
        Assert-True $state.Tree.SelectedNode.IsVisible 'the connection picked from the search is out of sight'
        $state.QuickBox.Focus() | Out-Null
    }

    Test-Case 'the search box works from the keyboard: Down goes to the first hit, Esc clears, no hit says so' {
        $made = Add-LongList
        $state.SearchBox.Focus() | Out-Null
        $state.SearchBox.Text = 'sw-07'
        $state.SearchBox.Text = ''
        $before = $state.Tabs.Count
        Assert-True (Invoke-PSTermSearchKey -State $state -Key ([System.Windows.Forms.Keys]::Enter))
        Assert-Equal $before $state.Tabs.Count 'Enter in an empty box opened a connection'
        $state.SearchBox.Text = 'sw-07'
        Assert-True (Invoke-PSTermSearchKey -State $state -Key ([System.Windows.Forms.Keys]::Down)) 'Down was not taken'
        Assert-True ([string]$state.Tree.SelectedNode.Text).StartsWith('sw-07') "selected: $($state.Tree.SelectedNode.Text)"
        $state.SearchBox.Text = 'there is no such switch'
        Complete-PSTermSearch -State $state
        Assert-Equal 1 $state.Tree.Nodes.Count
        Assert-Equal 'none:' ([string]$state.Tree.Nodes[0].Tag)
        $state.SearchBox.Focus() | Out-Null
        Assert-True (Invoke-PSTermSearchKey -State $state -Key ([System.Windows.Forms.Keys]::Escape))
        Assert-Equal '' $state.SearchBox.Text
        Assert-True ($state.Tree.Nodes.Count -gt 1) 'the list did not come back'
        $state.QuickBox.Focus() | Out-Null
    }

    Test-Case 'a grayed menu entry says why when the pointer is over it' {
        $seen = New-Object System.Collections.ArrayList
        $tip = [pscustomobject]@{}
        $tip | Add-Member -MemberType ScriptMethod -Name ShowAt -Value { param($owner, $text, $at) [void]$seen.Add([string]$text) }.GetNewClosure()
        $tip | Add-Member -MemberType ScriptMethod -Name Hide -Value { param($owner) [void]$seen.Add('hidden') }.GetNewClosure()
        $menu = New-Object System.Windows.Forms.ContextMenuStrip
        $item = $menu.Items.Add('Send a file')
        $item.ToolTipText = 'Serial or Telnet only.'
        $item.Enabled = $false
        $menu.Show((New-Object System.Drawing.Point(200, 200)))
        Pump 150
        $over = @{ Item = $null }
        $on = New-Object System.Drawing.Point(($item.Bounds.X + 10), ($item.Bounds.Y + 4))
        Update-PSTermGreyedTip -Menu $menu -Tip $tip -Over $over -Point $on
        Update-PSTermGreyedTip -Menu $menu -Tip $tip -Over $over -Point $on
        Update-PSTermGreyedTip -Menu $menu -Tip $tip -Over $over -Point (New-Object System.Drawing.Point(-20, -20))
        $menu.Close(); $menu.Dispose()
        Assert-Equal 'Serial or Telnet only.|hidden' (@($seen) -join '|')
    }

    Test-Case 'closing a tab leaves the long list alone: not rebuilt, not scrolled' {
        $made = Add-LongList
        $p = Add-TestProfile 'local' ''
        $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
        Update-PSTermTree -State $state
        $tab = New-PSTermSessionTab -State $state -Profile $p
        Pump 300
        $state.Tree.TopNodeIndex = 30
        Pump 100
        $row = $state.Tree.TopNode
        Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force
        Pump 200
        Assert-True ([object]::ReferenceEquals($row, $state.Tree.TopNode)) 'the list was rebuilt or moved'
        Assert-Equal 30 $state.Tree.TopNodeIndex
    }

    Test-Case 'a detected serial port is marked open and unmarked again without rebuilding the list' {
        Reset-Store
        $state.DetectedPorts = @([pscustomobject]@{ PortName = 'COM97'; Description = 'Test adapter' })
        Update-PSTermTree -State $state
        $node = Find-PSTermTreeNode -Nodes $state.Tree.Nodes -Tag 'com:COM97'
        $stand = [pscustomobject]@{ Closed = $false; Profile = New-PSTermProfile -Name 'COM97' -Type 'Serial' }
        $stand.Profile.serial.portName = 'COM97'
        # A stand-in tab: nothing may run between adding and removing it, the window's timer expects whole ones.
        $state.Tabs.Add($stand)
        try {
            Update-PSTermPortMarks -State $state
            Assert-Equal 'COM97   -   Test adapter   (open)' $node.Text
            $stand.Closed = $true
            Update-PSTermPortMarks -State $state
            Assert-Equal 'COM97   -   Test adapter' $node.Text
        }
        finally { [void]$state.Tabs.Remove($stand) }
        $state.DetectedPorts = @()
        Update-PSTermTree -State $state
    }

    Test-Case 'searching keeps the folders above a match and hides the rest' {
        Reset-Store
        [void](Add-TestProfile 'alpha' 'Lab/Switches')
        [void](Add-TestProfile 'beta' 'Other')
        $state.SearchBox.Focus() | Out-Null
        $state.SearchBox.Text = 'alp'
        Pump 100
        $tops = Get-TopNodes
        Assert-True ($tops -contains 'f:Lab') "tops: $($tops -join ',')"
        Assert-True (-not ($tops -contains 'f:Other')) 'an unrelated folder stayed'
        $state.SearchBox.Text = ''
        $state.QuickBox.Focus() | Out-Null
        Pump 100
    }

    # ----------------------------------------------------------------- drag --
    Write-Host "`nDrag and drop" -ForegroundColor Yellow

    function Get-Node { param([string]$Tag) Find-PSTermTreeNode -Nodes $state.Tree.Nodes -Tag $Tag }

    Test-Case 'a connection can be dropped on a folder, and the move is kept' {
        Reset-Store
        $p = Add-TestProfile 'sw1' ''
        [void](Add-PSTermFolder -Store $state.Store -Path 'Site')
        Update-PSTermTree -State $state
        $src = Get-Node "p:$($p.id)"; $dst = Get-Node 'f:Site'
        Assert-True (Test-PSTermDrop -State $state -Source $src -Target $dst) 'the drop was refused'
        Complete-PSTermDrop -State $state -Source $src -Target $dst
        Assert-Equal 'Site' $p.folder
        $saved = Import-PSTermProfiles -Root $sandbox
        Assert-Equal 'Site' (Get-PSTermProfileById -Store $saved -Id $p.id).folder
    }

    Test-Case 'dropping on the empty area moves a connection to the top level' {
        Reset-Store
        $p = Add-TestProfile 'sw1' 'Site'
        Update-PSTermTree -State $state
        $src = Get-Node "p:$($p.id)"
        Assert-True (Test-PSTermDrop -State $state -Source $src -Target $null) 'refused'
        Complete-PSTermDrop -State $state -Source $src -Target $null
        Assert-Equal '' $p.folder
    }

    Test-Case 'dropping in the gap between rows puts it there; a separator row is drawn, Alt+Up moves it' {
        Reset-Store
        $a = Add-TestProfile 'a-sw' 'Site' '10.0.0.3'; $b = Add-TestProfile 'b-sw' 'Site' '10.0.0.1'; $c = Add-TestProfile 'c-sw' '' '10.0.0.2'
        Update-PSTermTree -State $state
        $order = { param($folder) @(Get-PSTermFolderEntries -Store $state.Store -Path $folder | ForEach-Object { if ($_.Kind -eq 's') { '|' } else { $_.Name } }) -join ',' }
        # From the top level into Site, above b-sw: Site is sorted by name, so it lands by its name.
        $src = Get-Node "p:$($c.id)"; $dst = Get-Node "p:$($b.id)"
        Assert-True (Test-PSTermDrop -State $state -Source $src -Target $dst -Position Before) 'refused'
        Complete-PSTermDrop -State $state -Source $src -Target $dst -Position Before
        Assert-Equal 'a-sw,b-sw,c-sw' (& $order 'Site')
        # Within Site: it is now in the order arranged.
        Complete-PSTermDrop -State $state -Source (Get-Node "p:$($c.id)") -Target (Get-Node "p:$($a.id)") -Position Before
        Assert-Equal 'c-sw,a-sw,b-sw' (& $order 'Site')
        Assert-Equal 'manual' (Get-PSTermFolderSort -Store $state.Store -Path 'Site').By
        Assert-True ($state.StatusLeft.Text -like "*'Site' now keeps the order you arrange*") "status: $($state.StatusLeft.Text)"
        # A folder cannot go in the gap inside itself.
        Assert-True (-not (Test-PSTermDrop -State $state -Source (Get-Node 'f:Site') -Target (Get-Node "p:$($a.id)") -Position After)) 'a folder went inside itself'

        Invoke-PSTermAddSeparator -State $state -Folder 'Site' -AfterKind p -AfterValue $c.id
        Assert-Equal 'c-sw,|,a-sw,b-sw' (& $order 'Site')
        $line = $state.Tree.SelectedNode
        Assert-True ($line -and ([string]$line.Tag).StartsWith('s:')) 'the new separator is not selected'
        $state.Tree.Focus() | Out-Null
        $e = [System.Windows.Forms.KeyEventArgs]::new([System.Windows.Forms.Keys]'Alt, Up')
        [void][System.Windows.Forms.Control].GetMethod('OnKeyDown', [System.Reflection.BindingFlags]'NonPublic,Instance').Invoke($state.Tree, [object[]]@($e))
        Assert-Equal '|,c-sw,a-sw,b-sw' (& $order 'Site')
        Assert-True ([string]$state.Tree.SelectedNode.Tag).StartsWith('s:') 'the separator lost the selection'
        $bmp = New-Object System.Drawing.Bitmap($state.Tree.Width, $state.Tree.Height)
        $state.Tree.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $bmp.Width, $bmp.Height)))
        $bmp.Dispose()
        $saved = Import-PSTermProfiles -Root $sandbox
        Assert-Equal 1 @(Get-PSTermSeparators -Store $saved).Count 'the separator was not saved'
        Invoke-PSTermRemoveSeparator -State $state -Id ([string]$state.Tree.SelectedNode.Tag).Substring(2)
        Assert-Equal 'c-sw,a-sw,b-sw' (& $order 'Site')
    }

    Test-Case 'Menu > Profile switches to another set of connections and back, and the title says which' {
        Reset-Store
        [void](Add-TestProfile 'home-sw' '')
        Save-PSTermProfiles -Root $state.Root -Store $state.Store
        $labFolder = Join-Path $sandbox 'LabSet'
        New-Item -ItemType Directory -Path $labFolder -Force | Out-Null
        $lab = [pscustomobject]@{ version = 2; folders = @(); pinned = @(); credentials = @(); profiles = @((New-PSTermProfile -Name 'lab-sw')) }
        [IO.File]::WriteAllText((Join-Path $labFolder 'profiles.json'), ($lab | ConvertTo-Json -Depth 8))
        try {
            Save-PSTermProfileList -Root $state.Root -List @([pscustomobject]@{ Name = 'Lab'; Folder = $labFolder })
            Set-PSTermNewProfileFolder -State $state -Folder $labFolder -Name 'Lab' -Quiet
            Assert-Equal 'lab-sw' (@($state.Store.profiles)[0].name)
            Assert-Equal 'Lab' $state.ProfileName
            Assert-True ($state.Form.Text -like '*PSTerm - Lab') "title: $($state.Form.Text)"
            $menu = New-PSTermMenu -Theme $state.Theme
            Add-PSTermProfileMenu -Menu $menu -State $state
            $item = $menu.Items[0]
            Assert-Equal 'Profile: Lab' $item.Text
            Assert-True ($item.DropDownItems[1].Checked) 'Lab is not ticked'
            $item.DropDownItems[0].PerformClick()
            Assert-Equal 'home-sw' (@($state.Store.profiles | Where-Object { $_.name -eq 'home-sw' })[0].name)
            Assert-Equal '' $state.ProfileName
            $menu.Dispose()
        }
        finally {
            Set-PSTermProfileFolder -Root $state.Root -Folder ''
            Remove-Item -LiteralPath (Join-Path $state.Root 'profile-folders.json') -Force -ErrorAction SilentlyContinue
            $state.Store = Import-PSTermProfiles -Root $state.Root
            $state.ProfileName = ''
        }
    }

    Test-Case 'dropping a connection on Pinned pins it' {
        Reset-Store
        $keep = Add-TestProfile 'already' ''
        Set-PSTermPinned -Store $state.Store -Id $keep.id
        $p = Add-TestProfile 'sw1' ''
        Update-PSTermTree -State $state
        $src = Get-Node "p:$($p.id)"; $pin = Get-Node 'pin:'
        Assert-True (Test-PSTermDrop -State $state -Source $src -Target $pin) 'refused'
        Complete-PSTermDrop -State $state -Source $src -Target $pin
        Assert-True (Test-PSTermPinned -Store $state.Store -Id $p.id) 'not pinned'
    }

    Test-Case 'a folder can move into another, but not into itself or its own subfolder' {
        Reset-Store
        [void](Add-PSTermFolder -Store $state.Store -Path 'A/B')
        [void](Add-PSTermFolder -Store $state.Store -Path 'C')
        Update-PSTermTree -State $state
        $a = Get-Node 'f:A'; $b = Get-Node 'f:A/B'; $c = Get-Node 'f:C'
        Assert-True (-not (Test-PSTermDrop -State $state -Source $a -Target $a)) 'into itself'
        Assert-True (-not (Test-PSTermDrop -State $state -Source $a -Target $b)) 'into its own child'
        Assert-True (Test-PSTermDrop -State $state -Source $a -Target $c) 'into a sibling refused'
        Complete-PSTermDrop -State $state -Source $a -Target $c
        Assert-True ($null -ne (Get-PSTermFolderRecord -Store $state.Store -Path 'C/A/B')) 'subfolder did not follow'
    }

    Test-Case 'sections and detected ports cannot be dragged anywhere' {
        Reset-Store
        $p = Add-TestProfile 'sw1' ''
        Set-PSTermPinned -Store $state.Store -Id $p.id
        Update-PSTermTree -State $state
        Assert-True (-not (Test-PSTermDrop -State $state -Source (Get-Node 'pin:') -Target $null)) 'the Pinned heading was draggable'
    }

    # ------------------------------------------------------- several rows --
    Write-Host "`nSeveral rows at once" -ForegroundColor Yellow

    # A click on a row as a real message to the list. The keys that are held cannot be pressed from a message, so
    # the list is told which to take as held.
    function Send-RowClick {
        param($Node, [string]$Mods = '', [switch]$DownOnly, [int]$X = 120)
        $tree = $state.Tree
        $tree.ModifiersForTest = switch ($Mods) {
            'Ctrl' { [System.Windows.Forms.Keys]::Control }
            'Shift' { [System.Windows.Forms.Keys]::Shift }
            'CtrlShift' { [System.Windows.Forms.Keys]'Control, Shift' }
            default { [System.Windows.Forms.Keys]::None }
        }
        $y = [int]($Node.Bounds.Top + $tree.ItemHeight / 2)
        $at = [IntPtr](($y -shl 16) -bor $X)
        [void][T.W]::SendMessage($tree.Handle, 0x0201, [IntPtr]1, $at)
        if (-not $DownOnly) { [void][T.W]::SendMessage($tree.Handle, 0x0202, [IntPtr]0, $at) }
        $tree.ModifiersForTest = $null
        Pump 60
    }
    function Send-RowRelease {
        param($Node, [int]$X = 120)
        $y = [int]($Node.Bounds.Top + $state.Tree.ItemHeight / 2)
        [void][T.W]::SendMessage($state.Tree.Handle, 0x0202, [IntPtr]0, [IntPtr](($y -shl 16) -bor $X))
        Pump 60
    }
    function Send-BoxClick {
        param($Node)
        $x = [int]($state.Tree.Indent * $Node.Level + $state.Tree.Indent + 4)
        Send-RowClick $Node -X $x
    }
    function Get-PickedNames {
        (@($state.Tree.SelectedNodes | ForEach-Object {
            $tag = [string]$_.Tag
            if ($tag.StartsWith('p:')) { (Get-PSTermProfileById -Store $state.Store -Id $tag.Substring(2)).name } else { $tag }
        }) -join ',')
    }
    function Send-TreeKey {
        param([System.Windows.Forms.Keys]$Keys)
        $method = [System.Windows.Forms.Control].GetMethod('OnKeyDown', [System.Reflection.BindingFlags]'NonPublic,Instance')
        $press = New-Object System.Windows.Forms.KeyEventArgs($Keys)
        [void]$method.Invoke($state.Tree, [object[]]@(,$press.PSObject.BaseObject))
        Pump 40
    }
    $script:RealShowMessage = ${function:Show-PSTermMessage}
    $script:Asked = @()
    function Show-PSTermMessage { param($Theme, $Owner, $Title, [string]$Message, $Buttons, $Level, $YesText, $NoText, [switch]$Monospace) $script:Asked += $Message; 'Yes' }

    Test-Case 'Ctrl+click picks several rows, and Shift+click picks the range from the last click, as in Explorer' {
        Reset-Store
        $made = 1..6 | ForEach-Object { Add-TestProfile "sw$_" '' "10.0.0.$_" }
        Update-PSTermTree -State $state
        $row = { param($n) Get-Node "p:$($made[$n - 1].id)" }
        $state.Tree.SelectedNode = (& $row 2)
        Assert-Equal 'sw2' (Get-PickedNames) 'a plain selection is one row'
        Send-RowClick (& $row 4) -Mods Ctrl
        Assert-Equal 'sw2,sw4' (Get-PickedNames) 'Ctrl+click adds a row'
        Send-RowClick (& $row 6) -Mods Shift
        Assert-Equal 'sw4,sw5,sw6' (Get-PickedNames) 'Shift+click: from the row clicked last (sw4) to this one, the rest dropped'
        Send-RowClick (& $row 3) -Mods Shift
        Assert-Equal 'sw3,sw4' (Get-PickedNames) 'the range still starts at sw4, not where the last range ended'
        Send-RowClick (& $row 6) -Mods CtrlShift
        Assert-Equal 'sw3,sw4,sw5,sw6' (Get-PickedNames) 'Ctrl+Shift adds the range to what is picked'
        Send-RowClick (& $row 5) -Mods Ctrl
        Assert-Equal 'sw3,sw4,sw6' (Get-PickedNames) 'Ctrl+click on a picked row takes it out'
        Assert-Equal 3 $state.Tree.SelectedCount
        Assert-True ($state.StatusLeft.Text -like '*3 connections selected*') "status: $($state.StatusLeft.Text)"
    }

    Test-Case 'Shift+Down and Shift+Up grow and shrink the range; Ctrl+A picks every connection; Esc goes back to one' {
        Reset-Store
        $made = 1..5 | ForEach-Object { Add-TestProfile "sw$_" '' "10.0.0.$_" }
        Update-PSTermTree -State $state
        $state.Tree.SelectedNode = Get-Node "p:$($made[1].id)"
        Send-TreeKey ([System.Windows.Forms.Keys]'Down, Shift')
        Send-TreeKey ([System.Windows.Forms.Keys]'Down, Shift')
        Assert-Equal 'sw2,sw3,sw4' (Get-PickedNames) 'two rows down'
        Send-TreeKey ([System.Windows.Forms.Keys]'Up, Shift')
        Assert-Equal 'sw2,sw3' (Get-PickedNames) 'one back up'
        Send-TreeKey ([System.Windows.Forms.Keys]'A, Control')
        Assert-Equal 'sw1,sw2,sw3,sw4,sw5' (Get-PickedNames) 'Ctrl+A'
        Send-TreeKey ([System.Windows.Forms.Keys]::Escape)
        Assert-Equal 1 $state.Tree.SelectedCount 'Esc narrows to one row'
        Assert-True ($state.StatusLeft.Text -notlike '*selected*') "the count stayed in the status line: $($state.StatusLeft.Text)"
    }

    Test-Case 'a plain click on one of several picked rows keeps them until the button is released' {
        Reset-Store
        $made = 1..4 | ForEach-Object { Add-TestProfile "sw$_" '' "10.0.0.$_" }
        Update-PSTermTree -State $state
        $state.Tree.SelectedNode = Get-Node "p:$($made[0].id)"
        Send-RowClick (Get-Node "p:$($made[2].id)") -Mods Shift
        Assert-Equal 'sw1,sw2,sw3' (Get-PickedNames)
        Send-RowClick (Get-Node "p:$($made[1].id)") -DownOnly
        Assert-Equal 'sw1,sw2,sw3' (Get-PickedNames) 'narrowed on the press: the rows could not be dragged together'
        Send-RowRelease (Get-Node "p:$($made[1].id)")
        Assert-Equal 'sw2' (Get-PickedNames) 'a click that is not a drag picks that row alone'
    }

    Test-Case 'the picked rows survive the list being built again, also after a folder move' {
        Reset-Store
        $made = 1..4 | ForEach-Object { Add-TestProfile "sw$_" '' "10.0.0.$_" }
        [void](Add-PSTermFolder -Store $state.Store -Path 'Site')
        Update-PSTermTree -State $state
        $state.Tree.SelectedNode = Get-Node "p:$($made[0].id)"
        Send-RowClick (Get-Node "p:$($made[2].id)") -Mods Shift
        Update-PSTermTree -State $state
        Assert-Equal 'sw1,sw2,sw3' (Get-PickedNames) 'lost in a rebuild'
        Complete-PSTermDrop -State $state -Source (Get-Node "p:$($made[0].id)") -Target (Get-Node 'f:Site') -Sources @($state.Tree.SelectedNodes)
        Assert-Equal 'Site' $made[0].folder; Assert-Equal 'Site' $made[1].folder; Assert-Equal 'Site' $made[2].folder
        Assert-Equal '' $made[3].folder 'the row that was not picked moved too'
        Assert-Equal 'sw1,sw2,sw3' (Get-PickedNames) 'the moved rows are still the ones picked'
    }

    Test-Case 'with tick boxes, a box on a folder picks the connections in it; a separator picks down to the next line' {
        Reset-Store
        $a = Add-TestProfile 'a1' 'Lab' '10.0.1.1'; $b = Add-TestProfile 'a2' 'Lab' '10.0.1.2'; $c = Add-TestProfile 'a3' 'Lab' '10.0.1.3'
        $x = Add-TestProfile 'x1' '' '10.0.2.1'; $y = Add-TestProfile 'x2' '' '10.0.2.2'; $z = Add-TestProfile 'x3' '' '10.0.2.3'
        $line = Add-PSTermSeparator -Store $state.Store -Folder '' -AfterKind p -AfterValue $x.id
        Update-PSTermTree -State $state
        $state.Tree.CheckMode = $true
        Pump 60
        $checkState = [PSTerm.Render.ThemedTreeView].GetMethod('CheckStateOf', [System.Reflection.BindingFlags]'NonPublic,Instance')
        $stateOf = { param($node) [int]$checkState.Invoke($state.Tree, [object[]]@(,$node)) }

        $lab = Get-Node 'f:Lab'
        Assert-Equal 0 (& $stateOf $lab)
        Send-BoxClick $lab
        Assert-Equal 'a1,a2,a3' (Get-PickedNames) 'the folder box'
        Assert-True (-not $state.Tree.IsPicked($lab)) 'the folder row itself was picked: Delete would take the folder'
        Assert-Equal 2 (& $stateOf $lab) 'all ticked'
        Send-BoxClick (Get-Node "p:$($b.id)")
        Assert-Equal 'a1,a3' (Get-PickedNames)
        Assert-Equal 1 (& $stateOf $lab) 'a partial tick'
        Send-BoxClick $lab
        Assert-Equal 'a1,a2,a3' (Get-PickedNames) 'a partly ticked folder fills up'
        Send-BoxClick $lab
        Assert-Equal 0 $state.Tree.SelectedCount 'all ticked: the box clears them'

        $rule = Get-Node "s:$($line.id)"
        Send-BoxClick $rule
        Assert-Equal 'x2,x3' (Get-PickedNames) 'the separator picks what is below it, down to the next line or the end'
        Send-BoxClick (Get-Node "p:$($y.id)")
        Assert-Equal 1 (& $stateOf $rule) 'a partial tick on the separator'
        $state.Tree.CheckMode = $false
    }

    Test-Case 'Delete takes every picked row after one question: connections, folders with what is in them, separators' {
        Reset-Store
        $x1 = Add-TestProfile 'x1' '' '10.0.2.1'; $x2 = Add-TestProfile 'x2' '' '10.0.2.2'; $keep = Add-TestProfile 'k1' '' '10.0.2.3'
        [void](Add-TestProfile 'l1' 'Lab' '10.0.1.1'); [void](Add-TestProfile 'l2' 'Lab' '10.0.1.2')
        Update-PSTermTree -State $state
        $state.Tree.SelectedNode = Get-Node "p:$($x1.id)"
        Send-RowClick (Get-Node "p:$($x2.id)") -Mods Ctrl
        Send-RowClick (Get-Node 'f:Lab') -Mods Ctrl
        Assert-Equal 3 $state.Tree.SelectedCount
        $script:Asked = @()
        Invoke-PSTermDeleteSelected -State $state
        Assert-Equal 1 @($script:Asked).Count 'one question'
        Assert-True ($script:Asked[0] -like '*2 connections*1 folder*2 connections in it*') "question: $($script:Asked[0])"
        Assert-Equal 'k1' (@($state.Store.profiles | ForEach-Object { $_.name }) -join ',') 'what was left'
        Assert-True (-not (Get-PSTermFolderRecord -Store $state.Store -Path 'Lab')) 'the folder stayed'
        $saved = Import-PSTermProfiles -Root $sandbox
        Assert-Equal 1 @($saved.profiles).Count 'not saved'
    }

    Test-Case 'Enter opens, and the buttons follow, when several are picked; Pin pins all, then unpins all' {
        Reset-Store
        $made = 1..3 | ForEach-Object { Add-TestProfile "sw$_" '' "10.0.0.$_" }
        Update-PSTermTree -State $state
        $state.Tree.SelectedNode = Get-Node "p:$($made[0].id)"
        Send-RowClick (Get-Node "p:$($made[2].id)") -Mods Shift
        Assert-Equal 3 @((Get-PSTermTreeSelection -State $state).ProfileIds).Count
        Switch-PSTermPinnedSelection -State $state
        Assert-Equal 3 @($state.Store.pinned).Count 'pinned'
        Assert-True ($state.Tree.SelectedCount -ge 3) "the rows were forgotten by the rebuild: $($state.Tree.SelectedCount)"
        $pin = @($state.TreeHost.Parent.Controls | Where-Object { $_ -is [System.Windows.Forms.TableLayoutPanel] } | ForEach-Object { $_.Controls } | Where-Object { $_.AccessibleName -in 'Pin', 'Unpin' })[0]
        Assert-Equal 'Unpin' $pin.AccessibleName 'all pinned: the button unpins'
        Switch-PSTermPinnedSelection -State $state
        Assert-Equal 0 @($state.Store.pinned | Where-Object { $_ }).Count 'unpinned'
    }

    Test-Case 'Change settings writes only the ticked settings, to every connection it fits' {
        Reset-Store
        $a = Add-TestProfile 'sw1' '' '10.0.0.1'; $b = Add-TestProfile 'sw2' '' '10.0.0.2'
        $a.ssh.user = 'old'; $b.ssh.user = 'other'; $a.ssh.port = 22; $b.ssh.port = 2222
        $serial = New-PSTermProfile -Name 'console' -Type Serial; [void](Set-PSTermProfile -Store $state.Store -Profile $serial)
        Update-PSTermTree -State $state
        $closer = New-Object System.Windows.Forms.Timer
        $closer.Interval = 250
        $script:BulkSeen = 0
        $closer.Add_Tick({
            $dialog = @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_.Text -like 'Change * connection*' })[0]
            $script:BulkSeen++
            if ($dialog -and $script:BulkSeen -lt 40) {
                $closer.Stop()
                $all = New-Object System.Collections.Generic.List[object]
                $walk = { param($c) foreach ($k in $c.Controls) { $all.Add($k); & $walk $k } }
                & $walk $dialog
                $ticks = @($all | Where-Object { $_ -is [System.Windows.Forms.CheckBox] })
                $user = $ticks | Where-Object { $_.Text -like 'User name*' }
                $user.Checked = $true
                $field = $all | Where-Object { $_ -is [System.Windows.Forms.TextBox] -and $_.AccessibleName -eq 'User name' } | Select-Object -First 1
                $field.Text = 'admin'
                $dialog.DialogResult = [System.Windows.Forms.DialogResult]::OK
            }
            elseif ($script:BulkSeen -ge 40) { $closer.Stop(); if ($dialog) { $dialog.DialogResult = [System.Windows.Forms.DialogResult]::Cancel } }
        }.GetNewClosure())
        $closer.Start()
        # The list is in name order: console, sw1, sw2.
        $state.Tree.SelectedNode = Get-Node "p:$($serial.id)"
        Send-RowClick (Get-Node "p:$($b.id)") -Mods Shift
        Assert-Equal 3 @((Get-PSTermTreeSelection -State $state).ProfileIds).Count
        Invoke-PSTermEditSelected -State $state
        $closer.Dispose()
        Assert-Equal 'admin' (Get-PSTermProfileById -Store $state.Store -Id $a.id).ssh.user
        Assert-Equal 'admin' (Get-PSTermProfileById -Store $state.Store -Id $b.id).ssh.user
        Assert-Equal 2222 (Get-PSTermProfileById -Store $state.Store -Id $b.id).ssh.port 'a setting that was not ticked changed'
        Assert-True ($state.StatusLeft.Text -like '*user name*') "status: $($state.StatusLeft.Text)"
    }

    ${function:Show-PSTermMessage} = $script:RealShowMessage

    # ----------------------------------------------------------------- tabs --
    Write-Host "`nTabs" -ForegroundColor Yellow

    Test-Case 'a tab color stays on its tab, is kept with the sessions, and can be cleared' {
        Reset-Store
        $p = Add-TestProfile 'local' ''
        $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
        Save-PSTermProfiles -Root $sandbox -Store $state.Store
        $tab = New-PSTermSessionTab -State $state -Profile $p
        Pump 300
        Set-PSTermTabMark -State $state -Tab $tab -Name 'Red'
        Assert-True (-not $tab.Item.Mark.IsEmpty) 'the tab has no mark'
        Assert-Equal $script:PSTermMarkColours['Red'].ToArgb() $tab.Item.Mark.ToArgb()
        # The colour is the tab's own: the connection and a second tab of it stay without one.
        Assert-Equal '' (Get-PSTermProfileById -Store (Import-PSTermProfiles -Root $sandbox) -Id $p.id).mark
        $second = New-PSTermSessionTab -State $state -Profile $tab.Profile
        Pump 100
        Assert-True $second.Item.Mark.IsEmpty 'a new tab took the colour of the other one'
        # It is kept with the open sessions, and over a reconnect.
        $kept = @(Get-PSTermOpenSessionList -State $state)
        Assert-Equal 'Red' $kept[0].mark
        Assert-True (-not $kept[1].PSObject.Properties['mark']) 'a tab without its own colour was kept with one'
        Assert-Equal 'Red' (ConvertTo-PSTermWorkspaceSession -Entry $kept[0] -Name 'local').mark 'a workspace drops the colour'
        $again = (Open-PSTermSessionEntries -State $state -Entry @($kept[0])).Tabs[0]
        Pump 100
        Assert-Equal 'Red' $again.Mark 'the colour was lost on reopening'
        Restart-PSTermTab -State $state -Index 0
        Pump 100
        $tab = $state.TabStrip.Items[0].Tag
        Assert-Equal 'Red' $tab.Mark 'the colour was lost on reconnect'
        # Saved with the connection only when asked, and new tabs then start with it.
        Set-PSTermConnectionMark -State $state -Tab $tab -Name 'Red'
        Assert-Equal 'Red' (Get-PSTermProfileById -Store (Import-PSTermProfiles -Root $sandbox) -Id $p.id).mark
        # The same from the tab's own menu: the tick takes the saved colour off again, the tab keeps it.
        $real = ${function:New-PSTermMenu}
        $made = @{}
        function New-PSTermMenu { param($Theme) $made.Menu = & $real -Theme $Theme; $made.Menu }
        Show-PSTermTabContext -State $state -Index 0 -Location (New-Object System.Drawing.Point(40, 40))
        $colours = @($made.Menu.Items | Where-Object { $_.Text -eq 'Tab color' })[0]
        $keep = @($colours.DropDownItems | Where-Object { $_.Text -eq 'Also for new tabs of this connection' })[0]
        Assert-True ($keep.Checked -and $keep.Enabled) 'the saved colour is not ticked'
        $keep.PerformClick()
        $made.Menu.Close()
        Assert-Equal '' (Get-PSTermProfileById -Store (Import-PSTermProfiles -Root $sandbox) -Id $p.id).mark 'still saved'
        Assert-Equal 'Red' $tab.Mark 'the tab lost its colour'
        Set-PSTermTabMark -State $state -Tab $tab -Name ''
        Assert-True $tab.Item.Mark.IsEmpty 'not cleared'
        while ($state.TabStrip.Count) { Close-PSTermTab -State $state -Index 0 -Force }
        Pump 100
        Assert-Equal 0 $state.TabStrip.Count
    }

    Test-Case 'a profile opens with its saved mark' {
        $p = Add-TestProfile 'marked' ''
        $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'; $p.mark = 'Green'
        $tab = New-PSTermSessionTab -State $state -Profile $p
        Pump 200
        Assert-Equal $script:PSTermMarkColours['Green'].ToArgb() $tab.Item.Mark.ToArgb()
        Close-PSTermTab -State $state -Index 0 -Force
    }

    Test-Case 'the split view shows four tabs; a tab clicked fills the active pane, a click in a pane selects its tab' {
        $made = New-Object System.Collections.ArrayList
        foreach ($n in 1..5) {
            $p = Add-TestProfile "pane$n" ''
            $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
            [void]$made.Add((New-PSTermSessionTab -State $state -Profile $p))
            Pump 150
        }
        try {
            $ph = $state.PaneHost
            Set-PSTermPaneLayout -State $state -Layout Grid -NoSave
            Pump 200
            Assert-Equal 4 $ph.PaneCount
            Assert-Equal 4 @($made | Where-Object { $ph.IsShown($_.Control) }).Count 'not four tabs on screen'
            Assert-Equal 4 @($made | Where-Object { $_.Control.Visible }).Count 'not four terminals visible'
            $rects = @($made | Where-Object { $_.Control.Visible } | ForEach-Object { $_.Control.Bounds })
            for ($i = 0; $i -lt 4; $i++) { for ($j = $i + 1; $j -lt 4; $j++) { Assert-True (-not $rects[$i].IntersectsWith($rects[$j])) 'two panes overlap' } }
            $selected = Get-PSTermActiveTab -State $state
            Assert-Equal $ph.ActivePane $ph.IndexOfPane($selected.Control) 'the selected tab is not in the active pane'

            # The one tab not on screen, clicked, takes the active pane.
            $hidden = @($made | Where-Object { -not $ph.IsShown($_.Control) })[0]
            $activePane = $ph.ActivePane
            $state.TabStrip.SelectedIndex = $state.TabStrip.IndexOf($hidden.Item)
            Pump 100
            Assert-Equal $activePane $ph.IndexOfPane($hidden.Control) 'the clicked tab did not take the active pane'

            # Clicking into another pane selects its tab and makes the pane the active one.
            $nextIndex = ($activePane + 1) % 4
            $other = Get-PSTermPaneTab -State $state -Index $nextIndex
            $click = [System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::Left, 1, 10, 10, 0)
            [PSTerm.Render.TerminalControl].GetMethod('OnMouseDown', [System.Reflection.BindingFlags]'NonPublic, Instance').Invoke($other.Control, @($click))
            Pump 100
            Assert-True ($state.TabStrip.SelectedItem -eq $other.Item) 'a click into a pane did not select its tab'
            Assert-Equal $nextIndex $ph.ActivePane
            Assert-True $hidden.Item.Shown 'a tab on screen in another pane is not marked in the tab row'

            # A tab on screen that prints is being looked at: no activity light.
            $watched = Get-PSTermPaneTab -State $state -Index (($nextIndex + 1) % 4)
            $watched.SeenBytes = [long]$watched.Control.BytesFed
            $watched.Control.Feed("interface up`r`n")
            Update-PSTermTabActivity -State $state
            Assert-True (-not $watched.Item.Activity) 'a tab on screen was marked as unseen'

            Select-PSTermNextPane -State $state
            Pump 100
            Assert-Equal (($nextIndex + 1) % 4) $ph.ActivePane 'Next pane did not move on'

            # Reconnecting keeps the tab in its pane.
            $paneNow = $ph.ActivePane
            Restart-PSTermTab -State $state
            Pump 200
            $again = Get-PSTermActiveTab -State $state
            Assert-Equal $paneNow $ph.IndexOfPane($again.Control) 'the reconnected tab moved to another pane'
            Assert-Equal 5 $state.TabStrip.Count

            # Closing a tab on screen: its pane takes the tab that was not on screen.
            Close-PSTermTab -State $state -Index $state.TabStrip.IndexOf((Get-PSTermPaneTab -State $state -Index 0).Item) -Force
            Pump 100
            Assert-Equal 4 @($state.Tabs | Where-Object { $ph.IsShown($_.Control) }).Count 'a pane was left empty with a tab to spare'

            Set-PSTermPaneLayout -State $state -Layout Single -NoSave
            Pump 100
            Assert-Equal 1 @($state.Tabs | Where-Object { $_.Control.Visible }).Count 'more than one terminal visible with one pane'
            Assert-True ((Get-PSTermActiveTab -State $state).Control.Visible) 'the selected tab is not the one shown'
        }
        finally {
            Set-PSTermPaneLayout -State $state -Layout Single -NoSave
            while ($state.TabStrip.Count) { Close-PSTermTab -State $state -Index 0 -Force }
            Pump 100
        }
    }

    Test-Case 'with an empty pane active, a click into a terminal leaves it in its pane; clicking the selected tab moves it there' {
        $made = New-Object System.Collections.ArrayList
        foreach ($n in 1..2) {
            $p = Add-TestProfile "few$n" ''
            $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
            [void]$made.Add((New-PSTermSessionTab -State $state -Profile $p))
            Pump 150
        }
        try {
            $ph = $state.PaneHost
            Set-PSTermPaneLayout -State $state -Layout Grid -NoSave
            Pump 200
            $first = $made[0]; $second = $made[1]
            $firstPane = $ph.IndexOfPane($first.Control)
            $ph.ActivePane = 3
            $click = [System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::Left, 1, 10, 10, 0)
            [PSTerm.Render.TerminalControl].GetMethod('OnMouseDown', [System.Reflection.BindingFlags]'NonPublic, Instance').Invoke($first.Control, @($click))
            Pump 100
            Assert-Equal $firstPane $ph.IndexOfPane($first.Control) 'the clicked terminal jumped to the empty pane'
            Assert-Equal $firstPane $ph.ActivePane 'the pane clicked into is not the active one'

            # The selected tab clicked in the tab row goes to the active empty pane.
            $ph.ActivePane = 3
            $state.TabStrip.Refresh()
            $tabBounds = [System.Drawing.Rectangle]$first.Item.GetType().GetField('Bounds', [System.Reflection.BindingFlags]'NonPublic, Instance').GetValue($first.Item)
            $state.TabStrip.GetType().GetMethod('OnMouseDown', [System.Reflection.BindingFlags]'NonPublic, Instance').Invoke($state.TabStrip, @(
                    [System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::Left, 1, ($tabBounds.Left + 30), [int]($state.TabStrip.Height / 2), 0)))
            Pump 100
            Assert-Equal 3 $ph.IndexOfPane($first.Control) 'the selected tab did not move to the empty pane'
        }
        finally {
            Set-PSTermPaneLayout -State $state -Layout Single -NoSave
            while ($state.TabStrip.Count) { Close-PSTermTab -State $state -Index 0 -Force }
            Pump 100
        }
    }

    Test-Case 'the split view takes any number of panes, closes them again, and remembers the arrangement' {
        $ph = $state.PaneHost
        try {
            Set-PSTermPaneLayout -State $state -Layout Columns -NoSave
            Assert-Equal 2 $ph.PaneCount
            Add-PSTermSplitPane -State $state -Edge Bottom -Index 1
            Assert-Equal 3 $ph.PaneCount
            Assert-Equal 'c(p,r(p,p))' $ph.LayoutSpec
            Assert-Equal 2 $ph.ActivePane 'the new pane is the active one'
            Assert-Equal 'c(p,r(p,p))' ([string](Import-PSTermSettings -Root $state.Root).paneLayout) 'the arrangement was not remembered'
            foreach ($i in 1..4) { Add-PSTermSplitPane -State $state -Edge Right }
            Assert-Equal 7 $ph.PaneCount
            Remove-PSTermPane -State $state -Index 0
            Assert-Equal 6 $ph.PaneCount
            Set-PSTermPaneLayout -State $state -Layout Grid9 -NoSave
            Assert-Equal 9 $ph.PaneCount
            Set-PSTermPaneLayout -State $state -Layout Grid -NoSave
            Assert-Equal 4 $ph.PaneCount 'the old name for four'
            $threw = $false
            try { Set-PSTermPaneLayout -State $state -Layout 'c(p' -NoSave } catch { $threw = $true }
            Assert-True $threw 'a layout that cannot be read was taken'
            $ph.LayoutSpec = 'rubbish'
            Assert-Equal 4 $ph.PaneCount 'rubbish changed the layout'
            Set-PSTermPaneLayout -State $state -Layout Single -NoSave
            Remove-PSTermPane -State $state
            Assert-Equal 1 $ph.PaneCount 'the last pane was closed'
        }
        finally { Set-PSTermPaneLayout -State $state -Layout Single }
    }

    Test-Case 'a gap between panes is dragged with the mouse and put back in the middle with a double click' {
        $ph = $state.PaneHost
        $result = $ph.GetType().GetMethod('Result', [System.Reflection.BindingFlags]'NonPublic, Instance')
        $send = {
            param($Msg, $Flags, [int]$X, [int]$Y)
            [void][T.W]::SendMessage($ph.Handle, $Msg, [IntPtr]$Flags, [IntPtr](($Y -shl 16) -bor $X))
            Pump 40
        }
        try {
            Set-PSTermPaneLayout -State $state -Layout Columns -NoSave
            Pump 100
            $d = @($result.Invoke($ph, @()).Dividers)[0]
            $x = [int]($d.Bounds.X + $d.Bounds.Width / 2); $y = [int]($ph.ClientSize.Height / 2)
            & $send 0x0201 1 $x $y
            & $send 0x0200 1 ([int]($ph.ClientSize.Width * 0.3)) $y
            & $send 0x0202 0 ([int]($ph.ClientSize.Width * 0.3)) $y
            $spec = [string]$ph.LayoutSpec
            # The shares are written without trailing zeros (0.3, 0.298): read as numbers.
            $left = $(if ($spec -match '^c\(p:([\d.]+),p:[\d.]+\)$') { [double]$Matches[1] } else { 0 })
            Assert-True ($left -ge 0.25 -and $left -le 0.35) "the gap did not follow the mouse: $spec"
            Assert-Equal $spec ([string](Import-PSTermSettings -Root $state.Root).paneLayout) 'where the gap was left was not remembered'
            # A double click on the gap shares the room equally again.
            $d = @($result.Invoke($ph, @()).Dividers)[0]
            $x = [int]($d.Bounds.X + $d.Bounds.Width / 2)
            $ph.GetType().GetMethod('OnMouseDoubleClick', [System.Reflection.BindingFlags]'NonPublic, Instance').Invoke($ph, @(
                    [System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::Left, 2, $x, $y, 0)))
            Assert-Equal 'c(p,p)' ([string]$ph.LayoutSpec) 'the double click did not put the gap back'

            # With many panes the gap only shows a line while it is dragged, and the panes follow when it is let go.
            Set-PSTermPaneLayout -State $state -Layout Grid9 -NoSave
            Pump 100
            $before = [string]$ph.LayoutSpec
            $d = @($result.Invoke($ph, @()).Dividers | Where-Object { $_.Vertical })[0]
            $x = [int]($d.Bounds.X + $d.Bounds.Width / 2); $y = [int]($d.Bounds.Y + $d.Bounds.Height / 2)
            & $send 0x0201 1 $x $y
            & $send 0x0200 1 ($x + 60) $y
            Assert-Equal $before ([string]$ph.LayoutSpec) 'the panes were resized on every move'
            & $send 0x0202 0 ($x + 60) $y
            Assert-True ([string]$ph.LayoutSpec -ne $before) 'the gap did not move when it was let go'
        }
        finally { Set-PSTermPaneLayout -State $state -Layout Single }
    }

    Test-Case 'a pane picked up by its title bar is put down on the side of another pane, or swapped with it' {
        $ph = $state.PaneHost
        $bounds = $ph.GetType().GetMethod('PaneBounds', [System.Reflection.BindingFlags]'NonPublic, Instance')
        # The mouse is pressed in code: a message cannot say which button is down, which a drag asks the control.
        $press = {
            param($Msg, [int]$X, [int]$Y)
            $name = @{ 0x0201 = 'OnMouseDown'; 0x0200 = 'OnMouseMove'; 0x0202 = 'OnMouseUp' }[[int]$Msg]
            $ph.GetType().GetMethod($name, [System.Reflection.BindingFlags]'NonPublic, Instance').Invoke($ph, @([System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::Left, 1, $X, $Y, 0))) | Out-Null
            Pump 40
        }
        $made = New-Object System.Collections.ArrayList
        foreach ($n in 1..4) {
            $p = Add-TestProfile "pick$n" ''
            $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
            [void]$made.Add((New-PSTermSessionTab -State $state -Profile $p))
            Pump 150
        }
        $order = { (@($ph.Panes | ForEach-Object { $c = $_; $i = 0; foreach ($t in $made) { $i++; if ([object]::ReferenceEquals($t.Control, $c)) { "t$i" } } }) -join ',') }
        $at = { param($i, $fx, $fy) $r = @($bounds.Invoke($ph, @()))[$i]; [System.Drawing.Point]::new([int]($r.Left + $r.Width * $fx), [int]($r.Top + $r.Height * $fy)) }
        try {
            Set-PSTermPaneLayout -State $state -Layout Grid -NoSave
            Pump 200
            $start = (& $order) -split ','
            Assert-Equal 4 @($start | Select-Object -Unique).Count 'the tabs did not fill the four panes'
            # Pane 0's title bar, down and over to the right edge of pane 3.
            $from = & $at 0 0.5 0
            $from = [System.Drawing.Point]::new($from.X, $from.Y + 5)
            $to = & $at 3 0.95 0.5
            & $press 0x0201 $from.X $from.Y
            & $press 0x0200 ($from.X + 40) ($from.Y + 40)
            & $press 0x0200 $to.X $to.Y
            # While it is carried, the half of the pane it would take is tinted.
            $overlay = $ph.GetType().GetField('_overlay', [System.Reflection.BindingFlags]'NonPublic, Instance').GetValue($ph)
            Assert-True ($overlay -and $overlay.Visible) 'no tint was shown over the pane'
            $target = $ph.RectangleToScreen(@($bounds.Invoke($ph, @()))[3])
            Assert-Equal $target.Bottom $overlay.Bounds.Bottom 'the tint does not cover the pane'
            # Half rounded down, as the pane is cut: [int] alone rounds an odd width's half up now and then.
            Assert-Equal ([int][Math]::Floor($target.Width / 2)) $overlay.Width 'the tint is not the right half'
            Assert-Equal $target.Right $overlay.Bounds.Right 'the tint is not on the right side'
            & $press 0x0202 $to.X $to.Y
            Pump 200
            Assert-True (-not $overlay.Visible) 'the tint stayed after the drop'
            Assert-Equal 4 $ph.PaneCount 'a pane was lost'
            Assert-Equal (($start[1], $start[2], $start[3], $start[0]) -join ',') (& $order) 'the first pane did not land at the right of the last'
            Assert-True ([string]$ph.LayoutSpec -ne 'r(c(p,p),c(p,p))') 'the arrangement did not change'
            Assert-Equal ([string]$ph.LayoutSpec) ([string](Import-PSTermSettings -Root $state.Root).paneLayout) 'the new arrangement was not remembered'

            # The middle of another pane swaps the two.
            Set-PSTermPaneLayout -State $state -Layout Columns -NoSave
            Pump 200
            $before = & $order
            $from = & $at 0 0.5 0
            $from = [System.Drawing.Point]::new($from.X, $from.Y + 5)
            $to = & $at 1 0.5 0.5
            & $press 0x0201 $from.X $from.Y
            & $press 0x0200 ($from.X + 40) ($from.Y + 40)
            & $press 0x0200 $to.X $to.Y
            & $press 0x0202 $to.X $to.Y
            Pump 200
            $parts = $before -split ','
            Assert-Equal ($parts[1] + ',' + $parts[0]) (& $order) 'the panes were not swapped'

            # A click on a title bar without moving does not move anything.
            $before = & $order
            $from = & $at 0 0.5 0
            $from = [System.Drawing.Point]::new($from.X, $from.Y + 5)
            & $press 0x0201 $from.X $from.Y
            & $press 0x0202 $from.X $from.Y
            Assert-Equal $before (& $order) 'a click moved a pane'
        }
        finally {
            Set-PSTermPaneLayout -State $state -Layout Single
            while ($state.TabStrip.Count) { Close-PSTermTab -State $state -Index 0 -Force }
            Pump 100
        }
    }

    Test-Case 'a tab dragged along the tab row changes places; dragged out and dropped on the side of a pane it gets a pane of its own' {
        $ph = $state.PaneHost
        $strip = $state.TabStrip
        $made = New-Object System.Collections.ArrayList
        foreach ($n in 1..3) {
            $p = Add-TestProfile "drag$n" ''
            $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
            [void]$made.Add((New-PSTermSessionTab -State $state -Profile $p))
            Pump 150
        }
        $bounds = { param($tab) [System.Drawing.Rectangle]$tab.Item.GetType().GetField('Bounds', [System.Reflection.BindingFlags]'NonPublic, Instance').GetValue($tab.Item) }
        $send = {
            param($Msg, $Flags, [int]$X, [int]$Y)
            $name = @{ 0x0201 = 'OnMouseDown'; 0x0200 = 'OnMouseMove'; 0x0202 = 'OnMouseUp' }[[int]$Msg]
            $strip.GetType().GetMethod($name, [System.Reflection.BindingFlags]'NonPublic, Instance').Invoke($strip, @([System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::Left, 1, $X, $Y, 0))) | Out-Null
            Pump 40
        }
        try {
            $strip.Refresh()
            # Tab 3 dragged left over tab 1: it is the first now.
            $third = & $bounds $made[2]; $first = & $bounds $made[0]
            $y = [int]($strip.Height / 2)
            & $send 0x0201 1 ($third.Left + 30) $y
            & $send 0x0200 1 ($third.Left - 10) $y
            & $send 0x0200 1 ($first.Left + 20) $y
            & $send 0x0202 0 ($first.Left + 20) $y
            Assert-True ([object]::ReferenceEquals($strip.Items[0], $made[2].Item)) 'the dragged tab did not take the first place'
            Assert-Equal 3 $strip.Count 'a tab was lost'

            # Out of the row and onto the right edge of a pane: a new pane with that tab in it.
            Set-PSTermPaneLayout -State $state -Layout Single -NoSave
            Pump 150
            $one = & $bounds $made[0]
            $screen = $ph.PointToScreen([System.Drawing.Point]::new([int]($ph.ClientSize.Width * 0.95), [int]($ph.ClientSize.Height * 0.5)))
            $inStrip = $strip.PointToClient($screen)
            & $send 0x0201 1 ($one.Left + 30) $y
            & $send 0x0200 1 ($one.Left + 30) ($y + 60)
            & $send 0x0200 1 $inStrip.X $inStrip.Y
            & $send 0x0202 0 $inStrip.X $inStrip.Y
            Assert-Equal 2 $ph.PaneCount 'the drop did not make a pane'
            Assert-Equal 'c(p,p)' ([string]$ph.LayoutSpec)
            Assert-Equal 1 $ph.IndexOfPane($made[0].Control) 'the dropped tab is not in the new pane on the right'
            Assert-True ($ph.IndexOfPane($made[2].Control) -eq 0 -or $ph.IndexOfPane($made[1].Control) -eq 0) 'the pane it left was not filled again'
        }
        finally {
            Set-PSTermPaneLayout -State $state -Layout Single
            while ($state.TabStrip.Count) { Close-PSTermTab -State $state -Index 0 -Force }
            Pump 100
        }
    }

    Test-Case 'tabs shown together in the split view are gathered next to each other in the tab row' {
        $strip = $state.TabStrip
        $made = New-Object System.Collections.ArrayList
        foreach ($n in 1..4) {
            $p = Add-TestProfile "group$n" ''
            $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
            [void]$made.Add((New-PSTermSessionTab -State $state -Profile $p))
            Pump 150
        }
        try {
            # The last tab is selected; with two panes it is shown with the first, with two between them.
            Set-PSTermPaneLayout -State $state -Layout Columns -NoSave
            Pump 200
            $shown = @($strip.Items | Where-Object { $_.Shown })
            Assert-Equal 2 $shown.Count 'two tabs are on screen'
            $positions = @($shown | ForEach-Object { $strip.IndexOf($_) })
            Assert-Equal 1 ([Math]::Abs($positions[1] - $positions[0])) 'the tabs on screen are not next to each other'
            Assert-Equal 4 $strip.Count 'a tab was lost'
            $others = @($strip.Items | Where-Object { -not $_.Shown })
            Assert-Equal 2 $others.Count
            # With one pane nothing is grouped, and the order is left as it was.
            $order = @($strip.Items | ForEach-Object { $strip.IndexOf($_) })
            Set-PSTermPaneLayout -State $state -Layout Single -NoSave
            Assert-Equal 0 @($strip.Items | Where-Object { $_.Shown }).Count 'a single pane marks a tab as shown with others'
        }
        finally {
            Set-PSTermPaneLayout -State $state -Layout Single
            while ($state.TabStrip.Count) { Close-PSTermTab -State $state -Index 0 -Force }
            Pump 100
        }
    }

    Test-Case 'the Layout menu shows a picture of each layout, ticks the one in use and splits or closes the pane' {
        $ph = $state.PaneHost
        try {
            Set-PSTermPaneLayout -State $state -Layout Single -NoSave
            $menu = New-PSTermMenu -Theme $state.Theme
            $menu.ShowImageMargin = $true
            Add-PSTermLayoutItems -State $state -Items $menu.Items
            $presets = @($menu.Items | Where-Object { $_ -is [System.Windows.Forms.ToolStripMenuItem] -and $_.Image })
            Assert-Equal @(Get-PSTermPaneLayouts).Count $presets.Count 'a layout without a picture'
            $ticked = @($menu.Items | Where-Object { $_ -is [System.Windows.Forms.ToolStripMenuItem] -and $_.Checked })
            Assert-Equal 1 $ticked.Count
            Assert-Equal 'One tab' $ticked[0].Text
            $close = @($menu.Items | Where-Object { $_ -is [System.Windows.Forms.ToolStripMenuItem] -and $_.Text -eq 'Close pane' })[0]
            Assert-True (-not $close.Enabled) 'the only pane can be closed'
            @($menu.Items | Where-Object { $_ -is [System.Windows.Forms.ToolStripMenuItem] -and $_.Text -eq 'Split pane right' })[0].PerformClick()
            Pump 100
            Assert-Equal 2 $ph.PaneCount
            $menu2 = New-PSTermMenu -Theme $state.Theme
            Add-PSTermLayoutItems -State $state -Items $menu2.Items
            Assert-Equal 'Two side by side' (@($menu2.Items | Where-Object { $_ -is [System.Windows.Forms.ToolStripMenuItem] -and $_.Checked })[0].Text) 'the layout made by splitting is not recognized'
            @($menu2.Items | Where-Object { $_ -is [System.Windows.Forms.ToolStripMenuItem] -and $_.Text -eq 'Close pane' })[0].PerformClick()
            Assert-Equal 1 $ph.PaneCount
        }
        finally { Set-PSTermPaneLayout -State $state -Layout Single }
    }

    Test-Case 'the toolbar enables only what the current tab can do' {
        Update-PSTermStatus -State $state
        Assert-True (-not $state.Ribbon.Find('paste').Enabled) 'paste is enabled with no tab'
        Assert-True $state.Ribbon.Find('new').Enabled 'new is disabled'
        $p = Add-TestProfile 'local2' ''
        $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
        $tab = New-PSTermSessionTab -State $state -Profile $p
        Pump 300
        Assert-True $state.Ribbon.Find('paste').Enabled 'paste is disabled with a tab'
        Assert-True (-not $state.Ribbon.Find('break').Enabled) 'break is enabled for a shell session'
        Close-PSTermTab -State $state -Index 0 -Force
    }

    Test-Case 'the session list can be hidden and shown' {
        $before = $state.Split.Panel1Collapsed
        Set-PSTermSidebar -State $state -Toggle -NoSave
        Assert-True ($state.Split.Panel1Collapsed -ne $before) 'did not toggle'
        Set-PSTermSidebar -State $state -Toggle -NoSave
        Assert-Equal $before $state.Split.Panel1Collapsed
    }

    Test-Case 'the quick-connect bar, search box and buttons share one height' {
        $top = $state.QuickBox.Parent.Height
        $search = $state.SearchBox.Parent.Height
        Assert-True ($top -ge 28) "quick box frame is $top px"
        Assert-Equal $top $search 'the search frame and the quick-connect frame differ'
    }

    # ----------------------------------------------------------- automation --
    Write-Host "`nPrompt automation (fake device)" -ForegroundColor Yellow

    function New-FakeSession {
        param($Device, $Profile, $Password)
        $term = New-Object PSTerm.Vt.TerminalEmulator(80, 24, 100)
        $sink = New-Object PSTerm.EmulatorSink($term)
        $dec = New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)
        $session = New-Object PSTerm.TerminalSession($Device, $sink, $term, $dec)
        $tab = [pscustomobject]@{ Profile = $Profile; Password = $Password; User = '' }
        Add-PSTermAutomation -State $state -Tab $tab -Session $session
        $session
    }

    Test-Case 'the saved password answers the password prompt, once' {
        $dev = New-Object FakeLoginDevice
        $p = New-PSTermProfile; $p.ssh.autoAcceptHostKey = $true
        $session = New-FakeSession $dev $p 'loginpw'
        $session.Connect()
        Assert-True (Wait-Until { $dev.Stage -eq 'user' } 4000) "stage: $($dev.Stage); got: $($dev.Received -join '|')"
        $dev.LoginPassword = 'other'
        Pump 600
        Assert-Equal 1 @($dev.Received).Count 'the password was sent more than once'
        $session.Dispose()
    }

    Test-Case 'a wrong saved password is not retried (no lock-outs)' {
        $dev = New-Object FakeLoginDevice
        $dev.LoginPassword = 'right'
        $p = New-PSTermProfile; $p.ssh.autoAcceptHostKey = $true
        $session = New-FakeSession $dev $p 'wrong'
        $session.Connect()
        Pump 1500
        Assert-Equal 1 @($dev.Received).Count "sent: $($dev.Received -join '|')"
        Assert-Equal 'login' $dev.Stage
        $session.Dispose()
    }

    Test-Case 'without a saved password nothing is typed' {
        $dev = New-Object FakeLoginDevice
        $p = New-PSTermProfile; $p.ssh.autoAcceptHostKey = $true
        $session = New-FakeSession $dev $p $null
        $session.Connect()
        Pump 800
        Assert-Equal 0 @($dev.Received).Count
        $session.Dispose()
    }

    Test-Case 'auto-enable sends the command at the user prompt, then the credential secret' {
        Reset-Store
        $cred = Set-PSTermCredential -Store $state.Store -Root $sandbox -Name 'lab enable' -Secret 'enablepw'
        $dev = New-Object FakeLoginDevice
        $p = New-PSTermProfile; $p.ssh.autoAcceptHostKey = $true
        $p.autoEnable.enabled = $true; $p.autoEnable.delayMs = 100; $p.autoEnable.credentialId = $cred.id
        $session = New-FakeSession $dev $p 'loginpw'
        $session.Connect()
        Assert-True (Wait-Until { $dev.Stage -eq 'priv' } 6000) "stage: $($dev.Stage); got: $($dev.Received -join '|')"
        Assert-Equal 'loginpw|enable|enablepw' ($dev.Received -join '|')
        $session.Dispose()
    }

    Test-Case 'auto-enable answers a user name prompt first when the credential has one' {
        Reset-Store
        $cred = Set-PSTermCredential -Store $state.Store -Root $sandbox -Name 'ops' -Username 'ops' -Secret 'enablepw'
        $dev = New-Object FakeLoginDevice
        $dev.AsksForEnableUser = $true
        $p = New-PSTermProfile; $p.ssh.autoAcceptHostKey = $true
        $p.autoEnable.enabled = $true; $p.autoEnable.delayMs = 100; $p.autoEnable.credentialId = $cred.id; $p.autoEnable.useUsername = $true
        $session = New-FakeSession $dev $p 'loginpw'
        $session.Connect()
        Assert-True (Wait-Until { $dev.Stage -eq 'priv' } 6000) "stage: $($dev.Stage); got: $($dev.Received -join '|')"
        Assert-Equal 'loginpw|enable|ops|enablepw' ($dev.Received -join '|')
        $session.Dispose()
    }

    Test-Case 'the enable password is not typed at a password prompt before enable was sent' {
        Reset-Store
        $cred = Set-PSTermCredential -Store $state.Store -Root $sandbox -Name 'e' -Secret 'enablepw'
        $dev = New-Object FakeLoginDevice
        $p = New-PSTermProfile; $p.ssh.autoAcceptHostKey = $true
        $p.autoEnable.enabled = $true; $p.autoEnable.credentialId = $cred.id
        $session = New-FakeSession $dev $p $null       # no login password saved
        $session.Connect()
        Pump 1200
        Assert-Equal 0 @($dev.Received).Count "the enable secret went to the login prompt: $($dev.Received -join '|')"
        $session.Dispose()
    }

    # --------------------------------------------------------------- naming --
    Write-Host "`nAutomatic names" -ForegroundColor Yellow

    Test-Case 'only an address is looked up' {
        Assert-True ([PSTerm.Automation.NameLookup]::LooksLikeAddress('10.20.81.50')) 'ipv4'
        Assert-True ([PSTerm.Automation.NameLookup]::LooksLikeAddress('2001:db8::1')) 'ipv6'
        Assert-True (-not [PSTerm.Automation.NameLookup]::LooksLikeAddress('sb-0.501')) 'a host name was treated as an address'
        Assert-True (-not [PSTerm.Automation.NameLookup]::LooksLikeAddress('')) 'empty'
    }

    Test-Case 'a reverse lookup gives the first label of the name' -Network {
        $lookup = [PSTerm.Automation.NameLookup]::Start('8.8.8.8')
        Assert-True (Wait-Until { $lookup.Done } 10000) 'the lookup never finished'
        Assert-Equal 'dns' $lookup.Name
    }

    Test-Case 'an address with no record leaves the name alone and does not hang' -Network {
        $lookup = [PSTerm.Automation.NameLookup]::Start('192.0.2.77')    # TEST-NET-1, never has a PTR
        Assert-True (Wait-Until { $lookup.Done } 15000) 'the lookup never finished'
        Assert-Equal '' $lookup.Name
    }

    Test-Case 'a connection named by its address is renamed once the name arrives, and the rename is saved' -Network {
        Reset-Store
        $p = Add-TestProfile '8.8.8.8' '' '8.8.8.8'
        $p.autoName = $true
        Save-PSTermProfiles -Root $sandbox -Store $state.Store
        Register-PSTermAutoName -State $state -Profile $p
        Assert-True (Wait-Until { $p.name -eq 'dns' } 12000) "still '$($p.name)'"
        Assert-True (-not $p.autoName) 'the flag was not cleared'
        Assert-Equal 'dns' (Get-PSTermProfileById -Store (Import-PSTermProfiles -Root $sandbox) -Id $p.id).name
    }

    Test-Case 'a name the operator chose is never replaced' {
        Reset-Store
        $p = Add-TestProfile 'My switch' '' '10.9.9.9'
        $p.autoName = $false
        Register-PSTermAutoName -State $state -Profile $p
        Pump 500
        Update-PSTermLookups -State $state
        Assert-Equal 'My switch' $p.name
    }

    # ------------------------------------------------------------- host keys --
    Write-Host "`nHost keys" -ForegroundColor Yellow

    Test-Case 'a server that is not there reports an error quickly, with no keys' -Network {
        $profile = New-PSTermProfile; $profile.ssh.host = '127.0.0.1'; $profile.ssh.port = 1
        $probe = [PSTerm.Automation.HostKeyProbe]::Start((New-PSTermSshOptions -Profile $profile -User 'x'))
        Assert-True (Wait-Until { $probe.Done } 20000) 'the probe never finished'
        Assert-True (-not $probe.Known) 'known'
        Assert-Equal 0 @($probe.Keys).Count
        Assert-True ($probe.Error.Length -gt 0) 'no error text'
    }

    Test-Case 'a connection with its own known_hosts file has it looked in, and a trusted key is saved there' {
        $files = { param($options) [PSTerm.Automation.HostKeyProbe]::KnownHostsFilesFor([string[]]@($options), 'sw1') -join '|' }
        $usual = [PSTerm.Automation.HostKeyProbe]::KnownHostsPath
        $home1 = [Environment]::GetFolderPath('UserProfile')
        $own = Join-Path $sandbox 'own hosts\known_hosts'        # a space on purpose
        Assert-Equal $usual (& $files @('ConnectTimeout=5'))
        Assert-Equal "$own|second" (& $files @('ConnectTimeout=5', "UserKnownHostsFile=`"$own`" second"))
        Assert-Equal (Join-Path $home1 'kh_sw1') (& $files @('userknownhostsfile ~/kh_%h'))
        Assert-Equal $usual (& $files @('UserKnownHostsFile=NUL', 'UserKnownHostsFile=ignored')) 'ssh takes the first value'

        $profile = New-PSTermProfile; $profile.ssh.host = '127.0.0.1'; $profile.ssh.port = 1
        $profile.ssh.extraOptions = @("UserKnownHostsFile=`"$own`"")
        $probe = [PSTerm.Automation.HostKeyProbe]::Start((New-PSTermSshOptions -Profile $profile -User 'x'))
        Assert-True (Wait-Until { $probe.Done } 20000) 'the probe never finished'
        Assert-True (-not $probe.Known) 'known before anything was saved'
        # nothing answers on that port, so a key is put into the probe by hand
        $key = New-Object PSTerm.Automation.HostKeyInfo
        $key.KnownHostsLine = '[127.0.0.1]:1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
        $list = [PSTerm.Automation.HostKeyProbe].GetField('_keys', [System.Reflection.BindingFlags]'Instance,NonPublic').GetValue($probe)
        $list.Add($key)
        [PSTerm.Automation.HostKeyProbe]::Trust($probe)
        Assert-True (Test-Path -LiteralPath $own) 'the key was not saved in the connection''s own file'
        Assert-Equal $key.KnownHostsLine (@(Get-Content -LiteralPath $own)[0])

        $again = [PSTerm.Automation.HostKeyProbe]::Start((New-PSTermSshOptions -Profile $profile -User 'x'))
        Assert-True (Wait-Until { $again.Done } 20000) 'the second probe never finished'
        Assert-True $again.Known "the key saved in the connection's own file was not found: $($again.Error)"
    }

    Test-Case 'the real ssh.exe is used to read a public server''s host keys, without logging in' -Network {
        $profile = New-PSTermProfile; $profile.ssh.host = 'ssh.github.com'; $profile.ssh.port = 443
        $probe = [PSTerm.Automation.HostKeyProbe]::Start((New-PSTermSshOptions -Profile $profile -User 'git'))
        Assert-True (Wait-Until { $probe.Done } 25000) 'the probe never finished'
        if ($probe.Known) { return }           # already trusted on this PC: nothing to read
        Assert-True ($probe.Error.Length -eq 0) "error: $($probe.Error)"
        Assert-True (@($probe.Keys).Count -ge 1) 'no keys'
        Assert-True ($probe.Keys[0].Fingerprint -like 'SHA256:*') "fingerprint: $($probe.Keys[0].Fingerprint)"
        Assert-True ($probe.Keys[0].KnownHostsLine -like '*ssh.github.com*') 'the line to trust is not for this host'
    }

    Test-Case 'accept-new connects to an unknown host with no prompt in the terminal' -Network {
        $known = Join-Path $sandbox 'known_hosts_a'
        $profile = New-PSTermProfile; $profile.ssh.host = 'ssh.github.com'; $profile.ssh.port = 443
        $profile.ssh.autoAcceptHostKey = $true
        $profile.ssh.extraOptions = @("UserKnownHostsFile=$known", 'BatchMode=yes')
        $backend = New-PSTermBackend -Profile $profile -User 'git'
        $term = New-Object PSTerm.Vt.TerminalEmulator(100, 30, 100)
        $sink = New-Object PSTerm.EmulatorSink($term)
        $session = New-Object PSTerm.TerminalSession($backend, $sink, $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
        $session.Connect()
        [void](Wait-Until { $session.HasClosed } 25000)
        $text = (0..($term.Screen.TotalLines - 1) | ForEach-Object { $term.Screen.GetLineText($_) }) -join "`n"
        $session.Dispose()
        Assert-True ($text -notmatch 'Are you sure') "the prompt was shown: $text"
        Assert-True (Test-Path -LiteralPath $known) 'the key was not recorded'
        Assert-True ((Get-Content -Raw -LiteralPath $known) -match 'ssh.github.com') 'wrong host recorded'
    }

    Test-Case 'if ssh still asks, the prompt is recognized and handed to the window' -Network {
        $known = Join-Path $sandbox 'known_hosts_b'
        $profile = New-PSTermProfile; $profile.ssh.host = 'ssh.github.com'; $profile.ssh.port = 443
        $profile.ssh.extraOptions = @("UserKnownHostsFile=$known", 'StrictHostKeyChecking=ask')
        $backend = New-PSTermBackend -Profile $profile -User 'git'
        $term = New-Object PSTerm.Vt.TerminalEmulator(100, 30, 100)
        $sink = New-Object PSTerm.EmulatorSink($term)
        $session = New-Object PSTerm.TerminalSession($backend, $sink, $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
        $tab = [pscustomobject]@{ Profile = $profile; Password = $null; User = 'git' }
        Add-PSTermAutomation -State $state -Tab $tab -Session $session
        $script:asked = $false
        $session.Add_RuleMatched({ param($s, $e) if ($e.Message -eq 'hostkey-prompt') { $script:asked = $true; $s.Send("no`r") } })
        $session.SynchronizingObject = $form
        $session.Connect()
        Assert-True (Wait-Until { $script:asked } 25000) 'the prompt was not recognized'
        [void](Wait-Until { $session.HasClosed } 10000)
        $session.Dispose()
        Assert-True (-not (Test-Path -LiteralPath $known) -or (Get-Item -LiteralPath $known).Length -eq 0) 'answering no still recorded the key'
    }

    Write-Host "`nTerminal details" -ForegroundColor Yellow

    Test-Case 'Ctrl+C is told apart at a prompt and while a command is still printing' {
        $term = New-Object PSTerm.Render.TerminalControl
        $frm = New-Object System.Windows.Forms.Form; $frm.Controls.Add($term); $frm.Show(); Pump 200
        try {
            $flags = [System.Reflection.BindingFlags]'NonPublic,Instance'
            $running = $term.GetType().GetMethod('CommandLooksRunning', $flags)
            $term.Feed("sw1#"); Pump 100
            Assert-True (-not $running.Invoke($term, $null)) 'a prompt looked like a running command'
            $term.Feed("`r`n(config)#"); Pump 100
            Assert-True (-not $running.Invoke($term, $null)) 'a config prompt looked like a running command'
            $term.Feed("ping 10.0.0.1`r`nSending 5, 100-byte ICMP Echos`r`n!!!"); Pump 100
            Assert-True ($running.Invoke($term, $null)) 'a ping in progress looked like a prompt'
            $term.Feed("`r`n"); Pump 100
            Assert-True ($running.Invoke($term, $null)) 'a blank line after output looked like a prompt'
            $term.Feed(([string][char]27) + "[?1049h"); Pump 100
            Assert-True (-not $running.Invoke($term, $null)) 'a full-screen program was treated as a running command'
            $term.Feed(([string][char]27) + "[?1049l"); Pump 100

            # Something typed at a prompt and not sent yet: Ctrl+C throws it away and is a plain ^C.
            $note = $term.GetType().GetMethod('NotePrompt', $flags)
            $term.Feed("`r`nsw1#"); Pump 100
            [void]$note.Invoke($term, $null)
            $term.Feed("show run (all)"); Pump 100
            [void]$note.Invoke($term, $null)
            Assert-True (-not $running.Invoke($term, $null)) 'a half-typed command looked like a running one'
            $term.Feed(" | include x"); Pump 100
            Assert-True (-not $running.Invoke($term, $null)) 'typing on after a bracket looked like a running command'
            $term.Feed("`r`nSending 5, 100-byte ICMP Echos`r`n!!!"); Pump 100
            Assert-True ($running.Invoke($term, $null)) 'output after a typed command looked like a prompt'
        }
        finally { $frm.Close(); $frm.Dispose() }
    }
    Test-Case 'a selection stays on its text while the buffer scrolls and drops old lines' {
        $term = New-Object PSTerm.Render.TerminalControl
        $frm = New-Object System.Windows.Forms.Form; $frm.Controls.Add($term); $frm.Show(); Pump 200
        try {
            $flags = [System.Reflection.BindingFlags]'NonPublic,Instance'
            $chunk = (1..500 | ForEach-Object { "filler line $_" }) -join "`r`n"
            for ($i = 0; $i -lt 11; $i++) { $term.Feed($chunk + "`r`n") }       # the 5000-line buffer is full
            $term.Feed("MARKER")
            $t = $term.Terminal
            $abs = $t.Screen.TotalLines - $t.Rows + $t.CursorY
            $term.GetType().GetMethod('SelectWordAt', $flags).Invoke($term, @($abs, 0))
            Assert-Equal 'MARKER' $term.GetSelectedText() 'the selection was wrong before anything scrolled'
            for ($i = 0; $i -lt 2; $i++) { $term.Feed("`r`n" + $chunk) }          # 1000 more lines: every old line moves up
            Assert-Equal 'MARKER' $term.GetSelectedText() 'the selection moved off its text'
        }
        finally { $frm.Close(); $frm.Dispose() }
    }
    Test-Case 'a double click picks a word, a triple click the whole line, and dragging after either goes on by words or lines' {
        $term = New-Object PSTerm.Render.TerminalControl
        $frm = New-Object System.Windows.Forms.Form; $frm.ClientSize = New-Object System.Drawing.Size(900, 400); $frm.Controls.Add($term); $term.Dock = 'Fill'; $frm.Show(); Pump 300
        try {
            $term.CopyOnSelect = $false
            $flags = [System.Reflection.BindingFlags]'NonPublic,Instance'
            $type = $term.GetType()
            $cw = $type.GetField('_cellWidth', $flags).GetValue($term); $chh = $type.GetField('_cellHeight', $flags).GetValue($term)
            $esc = [string][char]27
            $term.Feed("${esc}[2J${esc}[Hsw1# show version now`r`nsecond row here`r`nthird`r`n"); Pump 150
            $at = { param($col, $row) New-Object System.Drawing.Point(([int]($col * $cw + $cw / 2)), ([int]($row * $chh + $chh / 2))) }
            $mouse = {
                param($name, $point, [int]$clicks = 1, $button = [System.Windows.Forms.MouseButtons]::Left)
                $args2 = [System.Windows.Forms.MouseEventArgs]::new($button, $clicks, $point.X, $point.Y, 0)
                $type.GetMethod($name, $flags).Invoke($term, @($args2)) | Out-Null
                Pump 30
            }
            $tick = $type.GetField('_lastDoubleTick', $flags)

            # Double click on "show": the word and nothing else.
            $p = & $at 7 0
            & $mouse 'OnMouseDown' $p 2; & $mouse 'OnMouseDoubleClick' $p 2; & $mouse 'OnMouseUp' $p 2
            Assert-Equal 'show' $term.GetSelectedText() 'a double click did not pick the word'

            # The third click, at once and on the same spot, picks the line (not the spaces after it).
            & $mouse 'OnMouseDown' $p 1; & $mouse 'OnMouseUp' $p 1
            Assert-Equal 'sw1# show version now' $term.GetSelectedText() 'a triple click did not pick the line'

            # A single click later only places the cursor: nothing stays selected.
            $tick.SetValue($term, 0)
            & $mouse 'OnMouseDown' $p 1; & $mouse 'OnMouseUp' $p 1
            Assert-Equal '' $term.GetSelectedText() 'a click after the triple click kept a selection'

            # Double click, hold and drag to the next word: both words are picked, not half of the second.
            & $mouse 'OnMouseDown' $p 2; & $mouse 'OnMouseDoubleClick' $p 2
            & $mouse 'OnMouseMove' (& $at 12 0)
            Assert-Equal 'show version' $term.GetSelectedText() 'dragging after a double click did not go on by words'
            & $mouse 'OnMouseMove' (& $at 3 0)
            Assert-Equal 'sw1# show' $term.GetSelectedText() 'dragging back did not keep the first word'
            & $mouse 'OnMouseUp' $p 2

            # Triple click, drag down: whole lines.
            $tick.SetValue($term, [Environment]::TickCount)
            $type.GetField('_lastDoublePoint', $flags).SetValue($term, $p)
            & $mouse 'OnMouseDown' $p 1
            & $mouse 'OnMouseMove' (& $at 2 1)
            Assert-Equal "sw1# show version now`r`nsecond row here" $term.GetSelectedText() 'dragging after a triple click did not go on by lines'
            & $mouse 'OnMouseUp' $p 1

            # A plain drag still selects by character, and a program that has the mouse is not given a selection.
            $tick.SetValue($term, 0)
            & $mouse 'OnMouseDown' (& $at 0 0); & $mouse 'OnMouseMove' (& $at 3 0); & $mouse 'OnMouseUp' (& $at 3 0)
            Assert-Equal 'sw1' $term.GetSelectedText() 'a plain drag changed'
            $term.ClearSelection()
            $term.Feed("${esc}[?1000h"); Pump 50
            & $mouse 'OnMouseDoubleClick' $p 2
            Assert-Equal '' $term.GetSelectedText() 'a double click selected text in a program that has taken the mouse'
        }
        finally { $frm.Close(); $frm.Dispose() }
    }
    Test-Case 'text in a color the background swallows is moved away from it; other colors, spaces and hidden text are left alone' {
        $dark = New-Object PSTerm.Render.TerminalPalette
        $black = $dark[0]
        $moved = [PSTerm.Render.TerminalPalette]::Readable($black, $dark.Background)
        Assert-True ([Math]::Abs([PSTerm.Render.TerminalPalette]::Luminance($moved) - [PSTerm.Render.TerminalPalette]::Luminance($dark.Background)) -ge [PSTerm.Render.TerminalPalette]::ReadableDifference) 'black on the dark background is still not readable'
        Assert-True ($moved.R -ge $black.R) 'the text was not lightened on a dark background'
        Assert-Equal $dark[1] ([PSTerm.Render.TerminalPalette]::Readable($dark[1], $dark.Background)) 'a color that reads well was changed'
        $light = New-Object PSTerm.Render.TerminalPalette; $light.LoadDefaultLight()
        $paler = [PSTerm.Render.TerminalPalette]::Readable($light[0], $light.Background)
        Assert-True ($paler.R -lt $light[0].R) 'white on the light background was not darkened'
        # A slightly tinted text keeps its tint: dark blue on a dark background becomes a lighter blue, not grey.
        $blue = [PSTerm.Render.TerminalPalette]::Readable([System.Drawing.Color]::FromArgb(0, 0, 90), $dark.Background)
        Assert-True ($blue.B -gt $blue.R -and $blue.B -gt $blue.G) 'the hue was lost'

        $term = New-Object PSTerm.Render.TerminalControl
        $frm = New-Object System.Windows.Forms.Form; $frm.Controls.Add($term); $frm.Show(); Pump 200
        try {
            $flags = [System.Reflection.BindingFlags]'NonPublic,Instance'
            $esc = [string][char]27
            $term.Feed("${esc}[2J${esc}[H${esc}[30mhidden${esc}[0m ${esc}[31mred${esc}[0m ${esc}[8mgone${esc}[0m ${esc}[30m${esc}[40m#${esc}[0m"); Pump 150
            $t = $term.Terminal
            $line = $t.Screen.GetAbsolute($t.Screen.HistoryCount)
            $resolve = $term.GetType().GetMethod('ResolveAt', $flags)
            $colours = {
                param($col)
                $a = [object[]]@($line, [int]$t.Screen.HistoryCount, [int]$col, $false, $null, $null)
                $resolve.Invoke($term, $a) | Out-Null
                @{ fore = $a[4]; back = $a[5] }
            }
            $one = & $colours 0
            Assert-True ([Math]::Abs([PSTerm.Render.TerminalPalette]::Luminance($one.fore) - [PSTerm.Render.TerminalPalette]::Luminance($one.back)) -ge [PSTerm.Render.TerminalPalette]::ReadableDifference) 'black text was painted in a color the background swallows'
            Assert-Equal $term.Palette[1] (& $colours 7).fore 'red text was changed'
            $gone = & $colours 11
            Assert-Equal $gone.back $gone.fore 'text hidden with SGR 8 was made visible'
            $block = & $colours 16
            Assert-Equal $term.Palette[0] $block.fore 'a character drawn black on black was changed'
            $term.KeepReadable = $false
            Assert-Equal $term.Palette[0] (& $colours 0).fore 'with the option off the color was still changed'
        }
        finally { $frm.Close(); $frm.Dispose() }
    }
    Test-Case 'a highlighted word is painted in its color, and the text, selection and copy are untouched' {
        $term = New-Object PSTerm.Render.TerminalControl
        $term.SetFont((New-Object System.Drawing.Font('Consolas', 14)))
        $frm = New-Object System.Windows.Forms.Form; $frm.ClientSize = New-Object System.Drawing.Size(700, 200); $frm.Controls.Add($term); $term.Dock = 'Fill'
        $frm.Show(); Pump 400
        try {
            $count = {
                param($t)
                $bmp = New-Object System.Drawing.Bitmap($t.ClientSize.Width, $t.ClientSize.Height)
                $t.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $bmp.Width, $bmp.Height)))
                $n = 0
                for ($x = 0; $x -lt [Math]::Min($bmp.Width, 12 * $t.CellWidth); $x++) { for ($y = 0; $y -lt $t.CellHeight; $y++) { $c = $bmp.GetPixel($x, $y); if ($c.R -gt 240 -and $c.G -lt 40 -and $c.B -lt 40) { $n++ } } }
                $bmp.Dispose(); $n
            }
            $term.Feed("ERROR foo bar"); Pump 300
            $before = & $count $term
            $rule = New-Object PSTerm.Render.HighlightRule; $rule.Pattern = 'ERROR'; $rule.Fore = [System.Drawing.Color]::FromArgb(255, 0, 0)
            $term.SetHighlights([PSTerm.Render.HighlightRule[]]@($rule)); Pump 300
            $after = & $count $term
            Assert-True ($after -gt 20 -and $after -gt $before) "red pixels: $before before, $after after"
            $term.SelectAll()
            Assert-True ($term.GetSelectedText() -match '^ERROR foo bar') 'the copied text changed'
            $term.SetHighlights($null); Pump 300
            Assert-Equal $before (& $count $term) 'the color stayed after the rules were removed'
        }
        finally { $frm.Close(); $frm.Dispose() }
    }
    Test-Case 'zooming changes the text size and the grid, stays within limits, and Ctrl+0 returns to the opening size' {
        $term = New-Object PSTerm.Render.TerminalControl
        $term.SetFont((New-Object System.Drawing.Font('Consolas', 10)))
        $frm = New-Object System.Windows.Forms.Form; $frm.ClientSize = New-Object System.Drawing.Size(700, 300); $frm.Controls.Add($term); $term.Dock = 'Fill'
        $frm.Show(); Pump 300
        try {
            $w0 = $term.CellWidth; $cols0 = $term.Terminal.Cols
            $term.ZoomFont(2); $term.ZoomFont(2); $term.ApplyZoom(); Pump 100
            Assert-Equal 14 $term.FontSize 'two clicks of +2 should be one change to 14'
            Assert-True ($term.CellWidth -gt $w0) 'the cells did not grow'
            Assert-True ($term.Terminal.Cols -lt $cols0) 'the grid did not shrink with larger text'
            for ($i = 0; $i -lt 40; $i++) { $term.ZoomFont(5) }
            $term.ApplyZoom(); Pump 100
            Assert-Equal 40 $term.FontSize 'the upper limit'
            for ($i = 0; $i -lt 40; $i++) { $term.ZoomFont(-5) }
            $term.ApplyZoom(); Pump 100
            Assert-Equal 6 $term.FontSize 'the lower limit'
            $term.ResetZoom(); $term.ApplyZoom(); Pump 100
            Assert-Equal 10 $term.FontSize 'Ctrl+0 did not return to the opening size'
            Assert-Equal $w0 $term.CellWidth
        }
        finally { $frm.Close(); $frm.Dispose() }
    }
    Test-Case 'the open sessions are kept at closing, without passwords, and opened again at the next start' {
        $settingsBefore = Import-PSTermSettings -Root $state.Root
        $strip = New-Object PSTerm.Render.TabStrip
        $saved = New-PSTermProfile -Name 'reopen-saved'; $saved.ssh.host = '192.0.2.10'
        [void](Set-PSTermProfile -Store $state.Store -Profile $saved)
        try {
            $typed = ConvertFrom-PSTermQuickConnect -Text 'netops@192.0.2.11'
            $typed.credentialKey = 'profile:secret'
            $tabs = New-Object System.Collections.ArrayList
            foreach ($p in @($typed, $saved)) { [void]$tabs.Add([pscustomobject]@{ Item = $strip.Add([string]$p.name, $null); Profile = $p; Mark = '' }) }
            $fake = [pscustomobject]@{ Root = $state.Root; Store = $state.Store; TabStrip = $strip; Tabs = $tabs; PendingSidebarWidth = 0; Collapsed = @{}; Theme = $state.Theme; Tree = $state.Tree }

            $s = Import-PSTermSettings -Root $state.Root; $s.reopenSessions = $false; Save-PSTermSettings -Root $state.Root -Settings $s
            Save-PSTermWindowLayout -State $fake -Closing
            Assert-Equal 0 @((Import-PSTermSettings -Root $state.Root).lastSessions).Count 'kept although the option is off'

            $s = Import-PSTermSettings -Root $state.Root; $s.reopenSessions = $true; Save-PSTermSettings -Root $state.Root -Settings $s
            Save-PSTermWindowLayout -State $fake -Closing
            $kept = @((Import-PSTermSettings -Root $state.Root).lastSessions)
            Assert-Equal 2 $kept.Count
            Assert-True ($kept[0].profileJson -match '192\.0\.2\.11') 'the typed-in session'
            Assert-True ($kept[0].profileJson -notmatch 'profile:secret') 'a password reference was kept'
            Assert-Equal ([string]$saved.id) ([string]$kept[1].id)

            $reopenedTabs = New-Object System.Collections.ArrayList
            function New-PSTermSessionTab { param($State, $Profile, [switch]$Temporary) [void]$reopenedTabs.Add(@([string]$Profile.ssh.host, [bool]$Temporary)) }
            $fake | Add-Member -NotePropertyName StatusLeft -NotePropertyValue (New-Object System.Windows.Forms.Label)
            Restore-PSTermLastSessions -State $fake
            Assert-Equal 2 $reopenedTabs.Count "status: $($fake.StatusLeft.Text)"
            Assert-Equal '192.0.2.11' $reopenedTabs[0][0]; Assert-True $reopenedTabs[0][1] 'the typed-in session came back as saved'
            Assert-Equal '192.0.2.10' $reopenedTabs[1][0]; Assert-True (-not $reopenedTabs[1][1]) 'the saved one came back as temporary'
        }
        finally {
            Remove-PSTermProfile -Store $state.Store -Id ([string]$saved.id) | Out-Null
            Save-PSTermSettings -Root $state.Root -Settings $settingsBefore
            $strip.Dispose()
        }
    }

    Test-Case 'a fixed width tells the device that many columns and scrolls sideways; a folder''s width is inherited' {
        $frm = New-Object System.Windows.Forms.Form
        $frm.ClientSize = New-Object System.Drawing.Size(500, 300)
        $term = New-Object PSTerm.Render.TerminalControl
        $term.Dock = 'Fill'
        $frm.Controls.Add($term)
        try {
            $frm.Show(); Pump 200
            $fit = $term.Cols
            $sizes = New-Object System.Collections.ArrayList
            $term.Add_TerminalResized({ param($s, $e) [void]$sizes.Add($e.Cols) }.GetNewClosure())
            $term.FixedColumns = 200; Pump 100
            Assert-Equal 200 $term.Cols
            Assert-True ($sizes -contains 200) 'the device was not told'
            $term.ScrollColumns(10)
            Assert-Equal (10 * $term.CellWidth) $term.HorizontalOffset
            $term.ScrollColumns(10000)
            Assert-True ($term.HorizontalOffset -le 200 * $term.CellWidth) 'scrolled past the end'
            $term.ScrollColumns(-10000)
            Assert-Equal 0 $term.HorizontalOffset
            $term.FixedColumns = 0; Pump 100
            Assert-Equal $fit $term.Cols 'back to fitting the window'
        }
        finally { $frm.Close(); $frm.Dispose() }

        Assert-Equal 0 (ConvertTo-PSTermColumns -Text 'Fit')
        Assert-Equal 132 (ConvertTo-PSTermColumns -Text ' 132 ')
        Assert-Equal 0 (ConvertTo-PSTermColumns -Text '5')
        $store = [pscustomobject]@{ profiles = @(); folders = @(); credentials = @() }
        $record = Add-PSTermFolder -Store $store -Path 'Core'
        $record.defaults = New-PSTermProfile
        $record.defaults.terminal.columns = '132'
        $p = New-PSTermProfile -Name 'x'; $p.folder = 'Core'
        $settings = New-PSTermDefaultSettings
        Assert-Equal 132 (Get-PSTermTerminalLook -Store $store -Profile $p -Settings $settings).Columns 'from the folder'
        $p.terminal.columns = 'Fit'
        Assert-Equal 0 (Get-PSTermTerminalLook -Store $store -Profile $p -Settings $settings).Columns 'the connection''s own'
        $q = New-PSTermProfile -Name 'y'; $settings.terminalColumns = '160'
        Assert-Equal 160 (Get-PSTermTerminalLook -Store $store -Profile $q -Settings $settings).Columns 'from the settings'
    }

    Test-Case 'a right click copies, pastes, does both or asks for a menu, as Settings says' {
        $frm = New-Object System.Windows.Forms.Form
        $frm.ClientSize = New-Object System.Drawing.Size(500, 300)
        $term = New-Object PSTerm.Render.TerminalControl
        $term.Dock = 'Fill'
        $frm.Controls.Add($term)
        $flags = [System.Reflection.BindingFlags]'NonPublic,Instance'
        $click = { [void][System.Windows.Forms.Control].GetMethod('OnMouseDown', $flags).Invoke($term, [object[]]@([System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::Right, 1, 10, 10, 0))) }
        $sent = New-Object System.Collections.ArrayList
        $menus = @{ Count = 0 }
        $term.Add_Input({ param($s, $e) if ($e.IsPaste) { [void]$sent.Add($e.Text) } }.GetNewClosure())
        $term.Add_MenuRequested({ $menus.Count++ }.GetNewClosure())
        try {
            $frm.Show(); Pump 200
            $term.Feed('show version'); Pump 50
            [System.Windows.Forms.Clipboard]::SetText('from the clipboard')

            $term.RightClick = 'CopyAndPaste'
            $term.SelectAll(); & $click
            Assert-Equal 1 $sent.Count 'nothing was typed in'
            Assert-True ($sent[0] -match 'show version') "typed: $($sent[0])"
            Assert-True ([System.Windows.Forms.Clipboard]::GetText() -match 'show version') 'not copied'
            Assert-True (-not $term.HasSelection) 'still selected'

            $sent.Clear(); $term.RightClick = 'Paste'
            $term.SelectAll(); & $click
            Assert-True ($sent[0] -match 'show version') 'Paste did not paste the clipboard'

            $sent.Clear(); $term.RightClick = 'CopyOrPaste'
            $term.SelectAll(); & $click
            Assert-Equal 0 $sent.Count 'copying also pasted'

            $term.RightClick = 'Menu'
            & $click
            Assert-Equal 1 $menus.Count
            Assert-Equal 0 $sent.Count 'the menu mode pasted'
        }
        finally { $frm.Close(); $frm.Dispose() }
    }

    Test-Case 'a background tab that printed something is marked until it is looked at' {
        $strip = New-Object PSTerm.Render.TabStrip
        $a = New-Object PSTerm.Render.TerminalControl; $b = New-Object PSTerm.Render.TerminalControl
        try {
            $tabs = New-Object System.Collections.ArrayList
            foreach ($pair in @(@('a', $a), @('b', $b))) {
                $item = $strip.Add($pair[0], $null)
                [void]$tabs.Add([pscustomobject]@{ Item = $item; Control = $pair[1]; SeenBytes = [long]0 })
            }
            $fake = @{ TabStrip = $strip; Tabs = $tabs }
            $strip.SelectedIndex = 0
            Update-PSTermTabActivity -State $fake
            Assert-True (-not $tabs[0].Item.Activity -and -not $tabs[1].Item.Activity) 'marked with nothing printed'
            $b.Feed("link flapped`r`n")
            Update-PSTermTabActivity -State $fake
            Assert-True $tabs[1].Item.Activity 'the background tab was not marked'
            Assert-True $tabs[1].Item.Busy 'the light was not lit while output arrived'
            Assert-True (-not $tabs[0].Item.Activity) 'the front tab was marked'
            Update-PSTermTabActivity -State $fake
            Assert-True $tabs[1].Item.Activity 'the mark was dropped without anyone looking'
            Assert-True (-not $tabs[1].Item.Busy) 'the light stayed lit with nothing arriving'
            Assert-Equal 1 (Get-PSTermActivityCount -State $fake)
            $titled = [pscustomobject]@{ TabStrip = $strip; Tabs = $tabs; Form = (New-Object System.Windows.Forms.Form) }
            $titled.Form.Text = 'sw1 - PSTerm'
            Update-PSTermWindowTitle -State $titled
            Assert-Equal '(1) sw1 - PSTerm' $titled.Form.Text
            Update-PSTermWindowTitle -State $titled
            Assert-Equal '(1) sw1 - PSTerm' $titled.Form.Text 'counted twice'
            $titled.Form.Dispose()
            $strip.SelectedIndex = 1
            Update-PSTermTabActivity -State $fake
            Assert-True (-not $tabs[1].Item.Activity) 'the mark stayed after the tab came to the front'
            $a.Feed("done`r`n")
            Update-PSTermTabActivity -State $fake
            Assert-True $tabs[0].Item.Activity 'the tab that went to the back was not marked when it printed'
        }
        finally { $a.Dispose(); $b.Dispose(); $strip.Dispose() }
    }
    Test-Case 'the broadcast window sends a line only to the ticked, connected tabs, and says who was skipped' {
        $strip = New-Object PSTerm.Render.TabStrip
        $sessions = @{}
        $makeTab = {
            param($name, $live)
            $item = $strip.Add($name, $null)
            $session = $null
            if ($live) {
                $session = [pscustomobject]@{ Name = $name; Log = (New-Object System.Collections.ArrayList) }
                $session | Add-Member -MemberType ScriptMethod -Name Send -Value { param($text) [void]$this.Log.Add($text) }
                $sessions[$name] = $session
            }
            [pscustomobject]@{ Item = $item; Session = $session; Closed = (-not $live); Control = $null }
        }
        $tabs = New-Object System.Collections.ArrayList
        foreach ($spec in @(@('a', $true), @('b', $true), @('c', $true), @('d', $false))) { [void]$tabs.Add((& $makeTab $spec[0] $spec[1])) }
        $savedTabs = $state.Tabs; $state.Tabs = $tabs
        $seen = @{ Ticks = 0; Found = $false; Error = ''; Result = '' }
        $t = New-Object System.Windows.Forms.Timer; $t.Interval = 250
        $t.Add_Tick({
            $seen.Ticks++
            $f = [System.Windows.Forms.Application]::OpenForms | Where-Object { $_.Text -eq 'Broadcast to several tabs' } | Select-Object -First 1
            try {
                if ($f) {
                    $seen.Found = $true
                    $checks = @{}; $buttons = @{}; $combo = $null; $labels = New-Object System.Collections.ArrayList
                    $stack = New-Object System.Collections.Stack; $stack.Push($f)
                    while ($stack.Count) {
                        $c = $stack.Pop()
                        if ($c -is [PSTerm.Render.ThemedCheckBox]) { $checks[$c.Text.Trim()] = $c }
                        if ($c -is [System.Windows.Forms.Button]) { $buttons[$c.Text] = $c }
                        if ($c -is [PSTerm.Render.ThemedComboBox]) { $combo = $c }
                        if ($c -is [System.Windows.Forms.Label]) { [void]$labels.Add($c) }
                        foreach ($k in $c.Controls) { $stack.Push($k) }
                    }
                    $checks['a'].Checked = $true; $checks['c'].Checked = $true
                    $combo.Text = 'show clock'
                    $buttons['Send'].PerformClick()
                    $seen.Result = (@($labels | ForEach-Object { $_.Text }) -join ' | ')
                }
            }
            catch { $seen.Error = "$_" }
            finally {
                if ($f -or $seen.Ticks -gt 40) {
                    $t.Stop()
                    foreach ($other in @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form })) { try { $other.Close() } catch { } }
                }
            }
        }.GetNewClosure())
        try {
            $t.Start(); Show-PSTermBroadcastDialog -State $state -SkipConfirm; $t.Dispose()
        }
        finally { $state.Tabs = $savedTabs; $strip.Dispose() }
        Assert-True $seen.Found 'the broadcast window did not open'
        Assert-True ($seen.Error -eq '') "the dialog code failed: $($seen.Error)"
        Assert-True ($seen.Result -match 'Sent to 2 tabs') "result: $($seen.Result)"
        Assert-Equal "show clock`r" ($sessions['a'].Log -join '') "a ticked tab did not get the line (result: $($seen.Result))"
        Assert-Equal "show clock`r" ($sessions['c'].Log -join '') 'a ticked tab did not get the line'
        Assert-Equal 0 $sessions['b'].Log.Count 'an unticked tab got the line'
        Assert-True (-not $sessions.ContainsKey('d')) 'the closed tab should have no session'
    }
    Test-Case 'the key fingerprint ssh printed is found on the screen, and nothing is made up when there is none' {
        $term = New-Object PSTerm.Render.TerminalControl
        try {
            $term.Feed("The authenticity of host 'sw1 (10.0.0.1)' can't be established.`r`nED25519 key fingerprint is SHA256:abcDEF123+/xyz=.`r`nAre you sure you want to continue connecting (yes/no/[fingerprint])? ")
            Assert-Equal 'SHA256:abcDEF123+/xyz=' (Get-PSTermFingerprintOnScreen -Control $term)
            $none = New-Object PSTerm.Render.TerminalControl
            try { $none.Feed("nothing to see here"); Assert-Equal '' (Get-PSTermFingerprintOnScreen -Control $none) } finally { $none.Dispose() }
        }
        finally { $term.Dispose() }
    }
    Test-Case 'tabs of a group stay together behind a chip, collapsing hides all of them and moves the tab in front out, and choosing a hidden tab opens its group' {
        $strip = New-Object PSTerm.Render.TabStrip
        $strip.Width = 900
        $t = 1..6 | ForEach-Object { $strip.Add("t$_", $null) }
        $strip.SelectedIndex = 0
        $group = $strip.CreateGroup([PSTerm.Render.TabStripItem[]]@($t[1], $t[3], $t[4]), 'core', [System.Drawing.Color]::Red)
        Assert-Equal 't1 t2 t4 t5 t3 t6' (($strip.Items | ForEach-Object { $_.Title }) -join ' ') 'the group is not in one piece'
        Assert-Equal 3 @($strip.ItemsOf($group)).Count
        $chip = $strip.ChipBounds($group)
        Assert-True ($chip.Width -gt 0 -and $strip.TabBounds(0).Right -le $chip.Left -and $chip.Right -le $strip.TabBounds(1).Left) "the chip is not between the first tab and the group: $chip"
        Assert-True ($strip.TabBounds(4).Width -eq 0 -or $strip.TabBounds(4).Left -ge $strip.TabBounds(3).Right) 'tabs overlap'

        $strip.SetCollapsed($group, $true)
        foreach ($i in 1, 2, 3) { Assert-Equal 0 $strip.TabBounds($i).Width "tab $i is not folded away" }
        Assert-True ($strip.TabBounds(0).Width -gt 0 -and $strip.TabBounds(4).Width -gt 0 -and $strip.TabBounds(5).Width -gt 0) 'a tab outside the group went too'
        Assert-True ($strip.ChipBounds($group).Width -gt 0) 'the chip went'

        $strip.SelectedIndex = 2     # a folded tab: its group comes back
        Assert-True (-not $group.Collapsed) 'the group stayed folded'
        Assert-True ($strip.TabBounds(1).Width -gt 0 -and $strip.TabBounds(3).Width -gt 0) 'the tabs did not come back'

        $strip.SetCollapsed($group, $true)
        Assert-Equal 4 $strip.SelectedIndex 'the tab in front did not move out of the collapsed group'
        foreach ($i in 1, 2, 3) { Assert-Equal 0 $strip.TabBounds($i).Width "tab $i stayed in sight" }

        # a group that loses its last tab is gone, and closing a tab keeps the rest together
        $strip.SetCollapsed($group, $false)
        $strip.RemoveAt(1); $strip.RemoveAt(1); $strip.RemoveAt(1)
        Assert-Equal 0 @($strip.Groups).Count 'an empty group is left'
        $strip.Dispose()
    }
    Test-Case 'a tab dragged into a group joins it, out of it leaves it, and does not land inside a folded one' {
        $strip = New-Object PSTerm.Render.TabStrip
        $strip.Width = 900
        $t = 1..5 | ForEach-Object { $strip.Add("t$_", $null) }
        $group = $strip.CreateGroup([PSTerm.Render.TabStripItem[]]@($t[1], $t[2]), 'g', [System.Drawing.Color]::Green)
        [void]$strip.MoveItemToPlace(4, 2)     # t5 between t2 and t3
        Assert-True ([object]::ReferenceEquals($t[4].Group, $group)) 'the tab dropped between two of the group did not join'
        [void]$strip.MoveItemToPlace(2, 4)     # and out again, to the end
        Assert-True ($null -eq $t[4].Group) 'the tab moved out of the group stayed in it'
        Assert-Equal 't1 t2 t3 t4 t5' (($strip.Items | ForEach-Object { $_.Title }) -join ' ')
        [void]$strip.MoveItemToPlace(1, 0)     # the first of the group, before every other tab
        Assert-True ($null -eq $t[1].Group) 'the tab moved out at the front stayed in the group'
        Assert-Equal 1 @($strip.ItemsOf($group)).Count

        $other = $strip.CreateGroup([PSTerm.Render.TabStripItem[]]@($t[3], $t[4]), 'folded', [System.Drawing.Color]::Blue)
        $strip.SetCollapsed($other, $true)
        $strip.SelectedIndex = 0
        $inside = $strip.IndexOf($t[3])
        $at = $strip.MoveItemToPlace($strip.IndexOf($t[1]), $inside)     # onto a folded group
        Assert-True ($null -eq $t[1].Group) 'a tab slipped into a folded group'
        $strip.Dispose()
    }
    Test-Case 'a dragged tab moves inside its group without leaving it, joins and leaves by where it is held, and a group moves as one' {
        $strip = New-Object PSTerm.Render.TabStrip
        $strip.Width = 1200
        $t = 1..5 | ForEach-Object { $strip.Add("t$_", $null) }
        $row = { ($strip.Items | ForEach-Object { $_.Title }) -join ' ' }
        $group = $strip.CreateGroup([PSTerm.Render.TabStripItem[]]@($t[1], $t[2]), 'g', [System.Drawing.Color]::Green)

        # What a drop would do is planned from the point, and applied on release: nothing moves before that.
        function Point-On($index, [double]$part) { $b = $strip.TabBounds($index); New-Object System.Drawing.Point(($b.Left + [int]($b.Width * $part)), 10) }
        function Drop($item, $point) { $strip.ApplyDrop($item, $strip.PlanDrop($item, $point)) }

        $strip.Width = 1200
        $plan = $strip.PlanDrop($t[2], (Point-On 1 0.1))     # the second of the group to the front of it
        Assert-Equal 'Move' ([string]$plan.Kind)
        Assert-Equal 't1 t2 t3 t4 t5' (& $row) 'planning moved something'
        Drop $t[2] (Point-On 1 0.1)
        Assert-Equal 't1 t3 t2 t4 t5' (& $row)
        Assert-Equal 2 @($strip.ItemsOf($group)).Count 'moving within the group took a tab out of it'
        Assert-Equal 'Join' ([string]$strip.PlanDrop($t[4], (Point-On 2 0.5)).Kind) 'the middle of a grouped tab'
        Drop $t[4] (Point-On 2 0.5)
        Assert-True ([object]::ReferenceEquals($t[4].Group, $group)) 'a tab dropped on a tab of the group did not join'
        Drop $t[4] (Point-On ($strip.IndexOf($t[3])) 0.9)     # beside a tab outside
        Assert-True ($null -eq $t[4].Group) 'a tab dropped beside a tab outside did not leave'
        Assert-Equal 'NewGroup' ([string]$strip.PlanDrop($t[4], (Point-On ($strip.IndexOf($t[0])) 0.5)).Kind) 'the middle of a lone tab'

        $chip = $strip.ChipBounds($group)
        Drop $t[0] (New-Object System.Drawing.Point(($chip.Left + [int]($chip.Width / 2)), 10))
        Assert-True ([object]::ReferenceEquals($t[0].Group, $group)) 'a tab dropped on the name did not join'
        $chip = $strip.ChipBounds($group)
        Drop $t[0] (New-Object System.Drawing.Point(($chip.Left + 1), 10))     # its near edge
        Assert-True ($null -eq $t[0].Group) 'a tab dropped before the name did not leave'
        Assert-Equal 't1 t3 t2 t4 t5' (& $row)

        $strip.DragGroupTo($group, $strip.TabBounds(4).Right - 2)
        Assert-Equal 't1 t4 t5 t3 t2' (& $row) 'the group did not move to the end in one piece'
        $strip.DragGroupTo($group, 1)
        Assert-Equal 't3 t2 t1 t4 t5' (& $row) 'the group did not move to the front'
        $strip.Dispose()
    }
    Test-Case 'a tab dropped on the middle of another makes a group of the two' {
        $strip = New-Object PSTerm.Render.TabStrip
        $strip.Width = 900
        $a = $strip.Add('one', $null); $b = $strip.Add('two', $null); $c = $strip.Add('three', $null)
        $at = $strip.TabBounds(0)
        $strip.ApplyDrop($c, $strip.PlanDrop($c, (New-Object System.Drawing.Point(($at.Left + [int]($at.Width / 2)), 10))))
        Assert-Equal 'one three two' (($strip.Items | ForEach-Object { $_.Title }) -join ' ')
        Assert-True ($a.Group -and [object]::ReferenceEquals($a.Group, $c.Group) -and $null -eq $b.Group) 'no group of the two'
        $strip.Dispose()
    }
    Test-Case 'a row that does not fit scrolls, and the first group name can be scrolled back into view' {
        $strip = New-Object PSTerm.Render.TabStrip
        $strip.Width = 420
        $items = 1..8 | ForEach-Object { $strip.Add("tab $_", $null) }
        $group = $strip.CreateGroup([PSTerm.Render.TabStripItem[]]@($items[0], $items[1]), 'first', [System.Drawing.Color]::Green)
        Assert-True $strip.Overflowing 'not overflowing'
        $strip.SelectedIndex = 7
        Assert-True ($strip.ScrollOffset -gt 0) 'the last tab was not scrolled to'
        $strip.SelectedIndex = 0
        Assert-Equal 0 $strip.ScrollOffset 'the group name stays cut off with its first tab in front'
        $strip.ScrollOffset = 100000
        Assert-True ($strip.TabBounds(7).Right -le 420) 'the end cannot be reached'
        $strip.ScrollOffset = 0
        Assert-True ($strip.ChipBounds($group).Left -ge 0) 'the name cannot be reached'
        $strip.Dispose()
    }
    Test-Case 'tabs on screen together are gathered without breaking up a group' {
        $strip = New-Object PSTerm.Render.TabStrip
        $strip.Width = 900
        $t = 'a', 'b', 'c', 'd', 'e' | ForEach-Object { $strip.Add($_, $null) }
        $group = $strip.CreateGroup([PSTerm.Render.TabStripItem[]]@($t[1], $t[2]), 'bc', [System.Drawing.Color]::Orange)
        $t[4].Shown = $true; $t[1].Shown = $true
        $strip.GatherShown()
        Assert-Equal 'a b c e d' (($strip.Items | ForEach-Object { $_.Title }) -join ' ') 'the shown tab did not move next to the group'
        Assert-Equal 2 @($strip.ItemsOf($group)).Count
        Assert-Equal 'bc' ((@($strip.ItemsOf($group)) | ForEach-Object { $_.Title }) -join '') 'the group lost a tab'
        $strip.Dispose()
    }
    Test-Case 'tab groups are kept with the open sessions, with their name, color and fold' {
        $settingsBefore = Import-PSTermSettings -Root $state.Root
        $strip = New-Object PSTerm.Render.TabStrip
        $a = New-PSTermProfile -Name 'grp-a'; $a.ssh.host = '192.0.2.21'
        $b = New-PSTermProfile -Name 'grp-b'; $b.ssh.host = '192.0.2.22'
        $c = New-PSTermProfile -Name 'grp-c'; $c.ssh.host = '192.0.2.23'
        foreach ($p in @($a, $b, $c)) { [void](Set-PSTermProfile -Store $state.Store -Profile $p) }
        try {
            $tabs = New-Object System.Collections.ArrayList
            foreach ($p in @($a, $b, $c)) { [void]$tabs.Add([pscustomobject]@{ Item = $strip.Add([string]$p.name, $null); Profile = $p; Mark = '' }) }
            $group = New-PSTermTabGroup -State ([pscustomobject]@{ TabStrip = $strip }) -Items @($tabs[1].Item, $tabs[2].Item) -Title 'edge' -Colour ([System.Drawing.Color]::FromArgb(245, 164, 66))
            $strip.SetCollapsed($group, $true)
            $fake = [pscustomobject]@{ Root = $state.Root; Store = $state.Store; TabStrip = $strip; Tabs = $tabs; PendingSidebarWidth = 0; Collapsed = @{}; Theme = $state.Theme; Tree = $state.Tree }
            $s = Import-PSTermSettings -Root $state.Root; $s.reopenSessions = $true; Save-PSTermSettings -Root $state.Root -Settings $s
            Save-PSTermWindowLayout -State $fake -Closing
            $kept = @((Import-PSTermSettings -Root $state.Root).lastSessions)
            Assert-Equal 3 $kept.Count
            Assert-True (-not $kept[0].PSObject.Properties['group']) 'a tab with no group was given one'
            Assert-Equal 'edge' ([string]$kept[1].group)
            Assert-Equal ([string]$kept[1].groupKey) ([string]$kept[2].groupKey) 'the two tabs are not in the same group'
            Assert-True ([bool]$kept[1].groupCollapsed) 'the fold was not kept'

            # opened again: new tabs, put together again
            $strip2 = New-Object PSTerm.Render.TabStrip
            $tabs2 = New-Object System.Collections.ArrayList
            $fake2 = [pscustomobject]@{ Root = $state.Root; Store = $state.Store; TabStrip = $strip2; Tabs = $tabs2; PendingSidebarWidth = 0; Collapsed = @{}; Theme = $state.Theme; Tree = $state.Tree }
            $fake2 | Add-Member -NotePropertyName StatusLeft -NotePropertyValue (New-Object System.Windows.Forms.Label)
            function New-PSTermSessionTab { param($State, $Profile, [switch]$Temporary) [void]$State.Tabs.Add([pscustomobject]@{ Item = $State.TabStrip.Add([string]$Profile.name, $null); Profile = $Profile }) }
            Restore-PSTermLastSessions -State $fake2
            Assert-Equal 3 $strip2.Count
            $groups = @($strip2.Groups)
            Assert-Equal 1 $groups.Count
            Assert-Equal 'edge' ([string]$groups[0].Title)
            Assert-Equal 2 @($strip2.ItemsOf($groups[0])).Count
            Assert-True $groups[0].Collapsed 'the fold was not restored'
            Assert-Equal ([System.Drawing.Color]::FromArgb(245, 164, 66).ToArgb()) $groups[0].Colour.ToArgb() 'the color changed'
            Remove-Item Function:\New-PSTermSessionTab -ErrorAction SilentlyContinue
        }
        finally {
            foreach ($p in @($a, $b, $c)) { try { [void](Remove-PSTermProfile -Store $state.Store -Id ([string]$p.id)) } catch { } }
            Save-PSTermSettings -Root $state.Root -Settings $settingsBefore
        }
    }
    Test-Case 'connections dragged from the list open in the tab row where they are let go, a folder as a group, and beside a pane' {
        $shellProfile = {
            param($name)
            $p = New-PSTermProfile -Name $name -Type 'Shell'
            $p.shell.commandLine = 'cmd.exe /q /k prompt sw1#'
            $p.folder = 'dropfolder'
            [void](Set-PSTermProfile -Store $state.Store -Profile $p)
            $p
        }
        $profiles = @('drop-1', 'drop-2', 'drop-3') | ForEach-Object { & $shellProfile $_ }
        $field = [PSTerm.Render.ThemedTreeView].GetField('_activeDrag', [System.Reflection.BindingFlags]'NonPublic,Static')
        $flags = [System.Reflection.BindingFlags]'Instance,NonPublic'
        $send = {
            param($control, $method, $nodes, $screen)
            $field.SetValue($null, [System.Windows.Forms.TreeNode[]]$nodes)
            $data = New-Object System.Windows.Forms.DataObject
            $data.SetData($nodes[0])
            [System.Windows.Forms.DragEventArgs]$e = New-Object System.Windows.Forms.DragEventArgs($data.PSObject.BaseObject, 0, $screen.X, $screen.Y, ([System.Windows.Forms.DragDropEffects]'Copy,Move'), [System.Windows.Forms.DragDropEffects]::Copy)
            [void]$control.GetType().GetMethod($method, $flags).Invoke($control, [object[]]@(,$e))
            $field.SetValue($null, $null)
            $e
        }
        $node = { param($p) $n = New-Object System.Windows.Forms.TreeNode([string]$p.name); $n.Tag = 'p:' + [string]$p.id; $n }
        $baseline = $state.TabStrip.Count
        $strip = $state.TabStrip
        try {
            # one connection, let go at the left end of the tab row
            $at = $strip.PointToScreen((New-Object System.Drawing.Point(3, [int]($strip.Height / 2))))
            $over = & $send $strip 'OnDragOver' @(& $node $profiles[0]) $at
            Assert-True ($over.Effect -eq [System.Windows.Forms.DragDropEffects]::Copy) 'the tab row did not take the drag'
            [void](& $send $strip 'OnDragDrop' @(& $node $profiles[0]) $at)
            Pump 1500
            Assert-Equal ($baseline + 1) $strip.Count 'no tab was opened'
            Assert-Equal 'drop-1' ([string]$strip.Items[0].Title) 'the tab did not go where it was let go'

            # a folder: all three, together, as a group named after it
            $folder = New-Object System.Windows.Forms.TreeNode('dropfolder'); $folder.Tag = 'f:dropfolder'
            foreach ($p in $profiles) { [void]$folder.Nodes.Add((& $node $p)) }
            $end = $strip.PointToScreen((New-Object System.Drawing.Point(([int]($strip.Width * 0.9)), [int]($strip.Height / 2))))
            [void](& $send $strip 'OnDragDrop' @($folder) $end)
            Pump 3000
            Assert-Equal ($baseline + 4) $strip.Count 'the folder did not open its connections'
            $groups = @($strip.Groups)
            Assert-Equal 1 $groups.Count 'no group'
            Assert-Equal 'dropfolder' ([string]$groups[0].Title)
            Assert-Equal 3 @($strip.ItemsOf($groups[0])).Count
            $names = @($strip.ItemsOf($groups[0]) | ForEach-Object { $_.Title })
            Assert-Equal 'drop-1 drop-2 drop-3' ($names -join ' ') 'the group is not in the order of the list'

            # beside a pane: a side of it makes a new pane there
            $host1 = $state.PaneHost
            Assert-Equal 1 $host1.PaneCount 'the test needs a single pane'
            $rect = $host1.RectangleToScreen($host1.ClientRectangle)
            $edge = New-Object System.Drawing.Point(($rect.Right - 6), [int](($rect.Top + $rect.Bottom) / 2))
            $before = $strip.Count
            [void](& $send $host1 'OnDragDrop' @(& $node $profiles[1]) $edge)
            Pump 2500
            Assert-Equal 2 $host1.PaneCount 'dropping on the side of a pane did not split it'
            Assert-Equal ($before + 1) $strip.Count 'no tab was opened for the drop on the pane'
            $right = @($host1.Panes)[1]
            $tab = @($state.Tabs) | Where-Object { [object]::ReferenceEquals($_.Control, $right) } | Select-Object -First 1
            Assert-True ($tab -and [string]$tab.Profile.name -eq 'drop-2') 'the new pane does not show the connection that was dropped'
        }
        finally {
            Set-PSTermPaneLayout -State $state -Layout 'Single' -NoSave
            while ($strip.Count -gt $baseline) { Close-PSTermTab -State $state -Index ($strip.Count - 1) -Force }
            foreach ($p in $profiles) { try { [void](Remove-PSTermProfile -Store $state.Store -Id ([string]$p.id)) } catch { } }
        }
    }
    Test-Case 'the resize pointer of the gap between panes does not stay over the terminals' {
        $baseline = $state.TabStrip.Count
        $paneHost = $state.PaneHost
        try {
            foreach ($n in 'ptr-1', 'ptr-2') {
                $p = New-PSTermProfile -Name $n -Type 'Shell'; $p.shell.commandLine = 'cmd.exe /q /k prompt sw1#'
                [void](New-PSTermSessionTab -State $state -Profile $p)
                Pump 300
                if ($paneHost.PaneCount -eq 1) { Set-PSTermPaneLayout -State $state -Layout 'Columns' -NoSave; Pump 300 }
            }
            Pump 800
            $panes = @($paneHost.Panes)
            Assert-Equal 2 $panes.Count 'two panes'
            Assert-True ($panes[0] -and $panes[1]) 'both panes need a terminal'
            $gapX = [int](($panes[0].Right + $panes[1].Left) / 2)
            $midY = [int]($panes[0].Top + $panes[0].Height / 2)

            # the messages Windows sends: a move in the gap, then "the mouse left" when it goes on into a terminal
            if (-not ('PSTerm.Tests.Msg' -as [type])) {
                Add-Type -Namespace PSTerm.Tests -Name Msg -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern System.IntPtr SendMessage(System.IntPtr h, int msg, System.IntPtr w, System.IntPtr l);'
            }
            $at = [IntPtr](($midY -shl 16) -bor $gapX)
            [void][PSTerm.Tests.Msg]::SendMessage($paneHost.Handle, 0x0200, [IntPtr]::Zero, $at)
            Assert-True ($paneHost.Cursor -eq [System.Windows.Forms.Cursors]::VSplit) "no resize pointer over the gap: $($paneHost.Cursor)"
            [void][PSTerm.Tests.Msg]::SendMessage($paneHost.Handle, 0x02A3, [IntPtr]::Zero, [IntPtr]::Zero)
            Assert-True ($panes[0].Cursor -ne [System.Windows.Forms.Cursors]::VSplit) 'the left terminal still shows the resize pointer'
            Assert-True ($panes[1].Cursor -ne [System.Windows.Forms.Cursors]::VSplit) 'the right terminal still shows the resize pointer'

            # a gap dragged and let go with the pointer over a terminal
            $bindings = [System.Reflection.BindingFlags]'Instance,NonPublic'
            $mouse = {
                param($method, $x)
                [System.Windows.Forms.MouseEventArgs]$ev = New-Object System.Windows.Forms.MouseEventArgs([System.Windows.Forms.MouseButtons]::Left, 1, $x, $midY, 0)
                [void]$paneHost.GetType().GetMethod($method, $bindings).Invoke($paneHost, [object[]]@(,$ev))
            }
            & $mouse 'OnMouseDown' $gapX
            & $mouse 'OnMouseMove' ($gapX + 40)
            & $mouse 'OnMouseUp' ($gapX + 160)
            Assert-True ($paneHost.Cursor -ne [System.Windows.Forms.Cursors]::VSplit) 'the resize pointer stayed after the drag'
        }
        finally {
            Set-PSTermPaneLayout -State $state -Layout 'Single' -NoSave
            while ($state.TabStrip.Count -gt $baseline) { Close-PSTermTab -State $state -Index ($state.TabStrip.Count - 1) -Force }
        }
    }
    Test-Case 'closing a tab to the left of the selected one keeps the same tab selected' {
        $strip = New-Object PSTerm.Render.TabStrip
        $a = $strip.Add('a', $null); $b = $strip.Add('b', $null); $c = $strip.Add('c', $null)
        $strip.SelectedIndex = 2
        $strip.RemoveAt(0)
        Assert-Equal 1 $strip.SelectedIndex 'the selected index did not follow its tab'
        Assert-True ([object]::ReferenceEquals($strip.Items[$strip.SelectedIndex], $c)) 'another tab became selected'
        $strip.RemoveAt(1)
        Assert-Equal 0 $strip.SelectedIndex 'closing the selected last tab should select the one before it'
        $strip.Dispose()
    }
    Test-Case 'an unfocused cursor draws only inside its own cell, so nothing is left behind when it moves' {
        $term = New-Object PSTerm.Render.TerminalControl
        $term.SetFont((New-Object System.Drawing.Font('Consolas', 12)))
        $frm = New-Object System.Windows.Forms.Form; $frm.ClientSize = New-Object System.Drawing.Size(600, 300); $frm.Controls.Add($term); $term.Dock = 'Fill'
        $frm.Show(); Pump 400
        try {
            $term.Feed("`r`n`r`nabc`r`nxyz"); Pump 300     # cursor ends on row 3
            $term.Parent.Focus() | Out-Null
            $cw = $term.CellWidth; $ch = $term.CellHeight
            $bmp = New-Object System.Drawing.Bitmap($term.ClientSize.Width, $term.ClientSize.Height)
            $term.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $bmp.Width, $bmp.Height)))
            $bg = $term.Palette.Background
            $cx = $term.Terminal.CursorX; $cy = $term.Terminal.CursorY
            $bad = 0
            # the row of pixels above the cursor cell, and the column to its left, must be background
            for ($x = $cx * $cw; $x -lt ($cx + 1) * $cw; $x++) { if ($cy -gt 0) { $c = $bmp.GetPixel($x, $cy * $ch - 1); if ($c.ToArgb() -ne $bg.ToArgb()) { $bad++ } } }
            for ($y = $cy * $ch; $y -lt ($cy + 1) * $ch; $y++) { if ($cx -gt 0) { $c = $bmp.GetPixel($cx * $cw - 1, $y); if ($c.ToArgb() -ne $bg.ToArgb() -and $y -ge $cy * $ch) { $bad++ } } }
            $bmp.Dispose()
            Assert-True ($bad -eq 0) "$bad pixels outside the cursor cell were painted"
        }
        finally { $frm.Close(); $frm.Dispose() }
    }

    Test-Case 'output that arrives between working out the changed rows and the paint still reaches the screen' {
        # The paint drew every changed row into its buffer and cleared them, but copied out only the part of the
        # window it had been asked for: the other rows stayed empty on screen until something forced a full copy.
        if (-not ('PsTermUpdateRect' -as [type])) {
            Add-Type -Namespace '' -Name PsTermUpdateRect -MemberDefinition @'
[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)] public struct UpdateBox { public int Left, Top, Right, Bottom; }
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool GetUpdateRect(System.IntPtr hWnd, out UpdateBox rect, bool erase);
'@
        }
        $term = New-Object PSTerm.Render.TerminalControl
        $term.SetFont((New-Object System.Drawing.Font('Consolas', 12)))
        $frm = New-Object System.Windows.Forms.Form; $frm.ClientSize = New-Object System.Drawing.Size(600, 300); $frm.Controls.Add($term); $term.Dock = 'Fill'
        $frm.Show(); Pump 400
        try {
            $term.Feed("$([char]27)[2J$([char]27)[H"); Pump 600
            $ch = $term.CellHeight
            $r = New-Object PsTermUpdateRect+UpdateBox
            [PsTermUpdateRect]::GetUpdateRect($term.Handle, [ref]$r, $false) | Out-Null
            Assert-True ($r.Right -le $r.Left) 'something was still waiting to be painted before the test began'
            $term.Feed('a')                                                  # row 0 changes and is asked for ...
            $term.Feed("$([char]27)[10;1HYYYYYYYYYYYYYYYYYYYY")              # ... then row 9 changes before the paint
            $bmp = New-Object System.Drawing.Bitmap($term.ClientSize.Width, $term.ClientSize.Height)
            $g = [System.Drawing.Graphics]::FromImage($bmp)
            $ask = New-Object System.Drawing.Rectangle(0, 0, $term.ClientSize.Width, $ch)
            [System.Windows.Forms.PaintEventArgs]$pe = New-Object System.Windows.Forms.PaintEventArgs($g, $ask)
            [PSTerm.Render.TerminalControl].GetMethod('OnPaint', [System.Reflection.BindingFlags]'Instance,NonPublic').Invoke($term, [object[]]@(,$pe)) | Out-Null
            $g.Dispose(); $bmp.Dispose()
            [PsTermUpdateRect]::GetUpdateRect($term.Handle, [ref]$r, $false) | Out-Null
            Assert-True ($r.Right -gt $r.Left -and $r.Top -le 9 * $ch -and $r.Bottom -ge 10 * $ch) "row 10 was drawn but never asked for again (waiting area: $($r.Left),$($r.Top),$($r.Right),$($r.Bottom))"
        }
        finally { $frm.Close(); $frm.Dispose() }
    }

    Write-Host "`nWindow furniture" -ForegroundColor Yellow

    function Get-SideButton([string]$Text) {
        foreach ($c in $state.TreeHost.Parent.Controls) {
            if ($c -is [System.Windows.Forms.TableLayoutPanel]) { foreach ($b in $c.Controls) { if ($b.AccessibleName -eq $Text -or ($Text -eq 'Pin' -and $b.AccessibleName -eq 'Unpin')) { return $b } } }
        }
    }

    Test-Case 'the session list switch is inside the list, and the way back is at the left of the tabs' {
        Assert-True ($state.SidebarButton.Parent -and $state.SidebarButton.Parent.Parent) 'the switch is not placed'
        $inPanel = $false; $p = $state.SidebarButton.Parent
        while ($p) { if ($p -eq $state.Split.Panel1) { $inPanel = $true }; $p = $p.Parent }
        Assert-True $inPanel 'the hide switch is not inside the session panel'
        Set-PSTermSidebar -State $state -Visible $false -NoSave; Pump 150
        Assert-True $state.Split.Panel1Collapsed 'not collapsed'
        Assert-True ($state.SidebarExpand.Visible -and $state.SidebarExpand.Width -gt 0) 'no way back'
        Assert-True ($state.SidebarExpand.Bounds.Left -le 4) "the show switch is not at the left edge: $($state.SidebarExpand.Bounds.Left)"
        Set-PSTermSidebar -State $state -Visible $true -NoSave; Pump 150
        Assert-True (-not $state.Split.Panel1Collapsed -and -not $state.SidebarExpand.Visible) 'not restored'
    }
    Test-Case 'Edit, Pin and Delete are all dimmed when nothing is selected, all lit for a connection' {
        Reset-Store
        $p = Add-TestProfile -Name 'only one'
        Update-PSTermTree -State $state
        $state.Tree.SelectedNode = $null
        Update-PSTermTreeButtons -State $state
        foreach ($name in 'Edit', 'Pin', 'Delete') { Assert-True (-not (Get-SideButton $name).Enabled) "$name is lit with nothing selected" }
        $node = $state.Tree.Nodes | ForEach-Object { $_ } | Where-Object { [string]$_.Tag -eq "p:$($p.id)" } | Select-Object -First 1
        if (-not $node) { $node = Find-PSTermTreeNode -Nodes $state.Tree.Nodes -Tag "p:$($p.id)" }
        $state.Tree.SelectedNode = $node
        Update-PSTermTreeButtons -State $state
        foreach ($name in 'Edit', 'Pin', 'Delete') { Assert-True ((Get-SideButton $name).Enabled) "$name is dimmed for a connection" }
    }
    Test-Case 'the find bar counts the matches, finds one across a wrapped line, and follows Enter and Esc' {
        $prof = New-PSTermProfile -Name 'findme' -Type 'Shell'; $prof.shell.commandLine = 'cmd.exe'
        [void](Set-PSTermProfile -Store $state.Store -Profile $prof)
        $tab = New-PSTermSessionTab -State $state -Profile $prof
        try {
            Pump 800
            $rows = $tab.Control.Terminal.Screen.Rows
            Show-PSTermFind -State $state
            $bar = $state.FindBar
            Pump 200
            Assert-True ($bar.Panel.Visible) 'the bar is not showing'
            Assert-Equal $rows $tab.Control.Terminal.Screen.Rows 'opening the bar resized the session'
            Assert-True ($state.PaneHost.Bounds.Contains($bar.Panel.Bounds)) "the bar is not over the terminal: $($bar.Panel.Bounds) in $($state.PaneHost.Bounds)"
            Assert-Equal $bar.Older.Height $bar.Input.Parent.Height 'the buttons are not as tall as the field'
            $cols = $tab.Control.Terminal.Screen.Cols
            $tab.Control.Feed("`r`nneedle one`r`n" + ('-' * ($cols - 3)) + "needle two`r`nNEEDLE three`r`n")
            Pump 200
            $bar.Input.Text = 'needle'
            Invoke-PSTermFindStep -State $state -Restart
            Assert-Equal '3 of 3' $bar.Result.Text 'the wrapped one is missed, or capitals are not ignored'
            Invoke-PSTermFindStep -State $state
            Assert-Equal '2 of 3' $bar.Result.Text
            Invoke-PSTermFindStep -State $state -Newer
            Assert-Equal '3 of 3' $bar.Result.Text
            $bar.Case.Checked = $true
            Assert-Equal '2 of 2' $bar.Result.Text 'match case is ignored'
            $bar.Regex.Checked = $true
            $bar.Input.Text = 'need(le) t[a-z]+'
            Invoke-PSTermFindStep -State $state -Restart
            Assert-Equal '1 of 1' $bar.Result.Text
            $bar.Input.Text = 'need('
            Invoke-PSTermFindStep -State $state -Restart
            Assert-True ($bar.Result.Text -and $bar.Result.Text -notmatch ' of ') "a broken pattern: $($bar.Result.Text)"
            Close-PSTermFind -State $state
            Assert-True (-not $bar.Panel.Visible) 'the bar stayed'
            Assert-Equal 0 $tab.Control.SearchCount 'the marks stayed'
        }
        finally { Close-PSTermFind -State $state; Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force }
    }
    Test-Case 'the scrollback can be saved, and a log started and stopped on an open tab' {
        $prof = New-PSTermProfile -Name 'keepme' -Type 'Shell'; $prof.shell.commandLine = 'cmd.exe /q /k echo from-the-device'
        [void](Set-PSTermProfile -Store $state.Store -Profile $prof)
        $tab = New-PSTermSessionTab -State $state -Profile $prof
        $folder = Join-Path ([System.IO.Path]::GetTempPath()) ('psterm-keep-' + [Guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Path $folder)
        try {
            Pump 1200
            $text = Join-Path $folder 'all.txt'
            Save-PSTermScrollback -State $state -Tab $tab -Path $text
            Assert-True ((Get-Content -Raw -LiteralPath $text) -match 'from-the-device') 'the scrollback was not saved'
            $log = Join-Path $folder 'session.log'
            Start-PSTermTabLog -State $state -Tab $tab -Path $log
            Assert-True ($null -ne $tab.Logger -and [object]::ReferenceEquals($tab.Session.Logger, $tab.Logger)) 'the session does not log'
            Assert-True (@(Get-PSTermLogEntries -State $state -Tab $tab).Text -contains 'Stop logging') 'no way to stop it'
            $tab.Session.Send("echo typed-after-start`r")
            Pump 1500
            Stop-PSTermTabLog -State $state -Tab $tab
            Assert-True ($null -eq $tab.Logger -and $null -eq $tab.Session.Logger) 'still logging'
            Assert-True ((Get-Content -Raw -LiteralPath $log) -match 'typed-after-start') 'the log does not hold what came after the start'
        }
        finally { Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force; Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Test-Case 'commands in the scrollback: typed and pasted ones are found, their output is copied, the view jumps between them' {
        $prof = New-PSTermProfile -Name 'marks' -Type 'Shell'; $prof.shell.commandLine = 'cmd.exe /q /k prompt sw1#'
        [void](Set-PSTermProfile -Store $state.Store -Profile $prof)
        $tab = New-PSTermSessionTab -State $state -Profile $prof
        try {
            Pump 1500
            $type = { param($text) $tab.Session.Send("$text`r"); Pump 1200 }
            & $type 'echo alpha output'
            & $type 'for /l %i in (1,1,60) do @echo line %i'
            & $type 'echo omega output'
            $commands = @($tab.Control.GetCommands())
            Assert-Equal 3 $commands.Count (($commands | ForEach-Object { $_.Command }) -join ' | ')
            Assert-Equal 'alpha output' $tab.Control.GetCommandOutput($commands[0]).Trim()
            Assert-Equal 60 @($tab.Control.GetCommandOutput($commands[1]).Trim() -split "`r`n").Count
            Assert-True ($commands[2].When -ne [datetime]::MinValue -and $commands[2].When -ge $commands[0].When) 'no times'
            Assert-Equal 'omega output' $tab.Control.GetCommandOutput($commands[2]).Trim()
            $back = $tab.Control.JumpToCommand($true)
            Assert-True ($back.Command -match '^for /l') "up went to $($back.Command)"
            Assert-Equal 'echo alpha output' $tab.Control.JumpToCommand($true).Command
            Assert-True ($tab.Control.JumpToCommand($false).Command -match '^for /l') 'down did not come back'
            Copy-PSTermCommandOutput -State $state -Tab $tab
            Assert-True ($state.StatusLeft.Text -match 'Copied the output of echo omega output: 1 line') $state.StatusLeft.Text
            Assert-True ((Get-PSTermKeyText -Settings (Import-PSTermSettings -Root $state.Root) -Action prevcommand) -eq 'Ctrl+Shift+Up') 'no key'
        }
        finally { Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force }
    }
    Test-Case 'links are found only for web addresses, a marked one is asked about, and the bell marks a tab behind' {
        $shell = { param($name) $p = New-PSTermProfile -Name $name -Type 'Shell'; $p.shell.commandLine = 'cmd.exe'; [void](Set-PSTermProfile -Store $state.Store -Profile $p); $p }
        $a = New-PSTermSessionTab -State $state -Profile (& $shell 'linkme')
        $b = New-PSTermSessionTab -State $state -Profile (& $shell 'front')
        try {
            Pump 1000
            Invoke-PSTermBell -State $state -Tab $a
            Assert-True ($a.Item.Activity -and $state.StatusLeft.Text -eq 'Bell: linkme') $state.StatusLeft.Text
            $state.TabStrip.SelectedIndex = $state.TabStrip.IndexOf($a.Item); Pump 200
            $e = [char]27
            $a.Control.Feed("$e[2J$e[Hsee https://example.com/a(1).`r`n$e]8;;file:///c:/x$e\file$e]8;;$e\ and $e]8;;https://example.org/y$e\docs$e]8;;$e\")
            Pump 200
            $cell = { param($col, $row) New-Object System.Drawing.Point([int](($col + 0.5) * $a.Control.CellWidth), [int](($row + 0.5) * $a.Control.CellHeight)) }
            $shown = ''
            Assert-Equal 'https://example.com/a(1)' $a.Control.LinkAt((& $cell 8 0), [ref]$shown) 'the written address'
            Assert-True ($null -eq $a.Control.LinkAt((& $cell 1 1), [ref]$shown)) 'a file: link was offered'
            Assert-Equal 'https://example.org/y' $a.Control.LinkAt((& $cell 10 1), [ref]$shown)
            Assert-Equal 'docs' $shown
            $opened = New-Object System.Collections.ArrayList
            $start = { param($u) [void]$opened.Add($u) }.GetNewClosure()
            Open-PSTermTerminalLink -State $state -Url 'https://example.com/x' -Shown 'https://example.com/x' -Start $start
            Open-PSTermTerminalLink -State $state -Url 'file:///c:/windows' -Start $start
            Assert-Equal 'https://example.com/x' ($opened -join '|')
        }
        finally { Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force; Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force }
    }
    Test-Case 'a tab opened again by hand keeps its log and its line speed; a late log gets the screen height' {
        $prof = New-PSTermProfile -Name 'kept' -Type 'Shell'; $prof.shell.commandLine = 'cmd.exe /q /k prompt sw1#'
        [void](Set-PSTermProfile -Store $state.Store -Profile $prof)
        $tab = New-PSTermSessionTab -State $state -Profile $prof
        $path = Join-Path $env:TEMP "psterm-kept-$PID.log"
        try {
            Pump 1500
            Start-PSTermTabLog -State $state -Tab $tab -Path $path
            foreach ($n in 1..3) { $tab.Session.Send("echo output-number-$n`r"); Pump 500 }
            $tab.BaudRate = 19200
            Restart-PSTermTab -State $state -Index ($state.TabStrip.Count - 1)
            $new = $state.Tabs[$state.Tabs.Count - 1]
            Pump 1500
            Assert-True ($new.ManualLog -eq $path -and $new.BaudRate -eq 19200) "$($new.ManualLog) $($new.BaudRate)"
            $text = Get-Content -LiteralPath $path -Raw
            foreach ($n in 1..3) { Assert-True ($text -match "(?m)^output-number-$n\s*$") "output $n is not in the log: $text" }
        }
        finally {
            Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        }
    }
    Test-Case 'the serial line menu changes speed and lines of a serial tab, and is not there for another one' {
        $backend = New-Object PSTerm.Backends.SerialBackend((New-Object PSTerm.Backends.SerialSettings))
        $tab = [pscustomobject]@{ Session = [pscustomobject]@{ Backend = $backend }; Closed = $false; BaudRate = 0 }
        $menu = New-PSTermMenu -Theme $state.Theme
        Add-PSTermSerialSubmenu -State $state -Tab $tab -Menu $menu
        Assert-Equal 'Serial line' $menu.Items[0].Text
        $items = @($menu.Items[0].DropDownItems)
        Assert-True (@($items | Where-Object { $_.Text -eq '9600 baud' })[0].Checked) 'the current speed is not ticked'
        @($items | Where-Object { $_.Text -eq '115200 baud' })[0].PerformClick()
        Assert-Equal 115200 $backend.Settings.BaudRate
        Assert-Equal 115200 $tab.BaudRate
        @($items | Where-Object { $_.Text -eq 'DTR' })[0].PerformClick()
        Assert-True (-not $backend.Settings.DtrEnable) 'DTR stayed on'
        $other = New-Object System.Windows.Forms.ContextMenuStrip
        Add-PSTermSerialSubmenu -State $state -Tab ([pscustomobject]@{ Session = $null; Closed = $false }) -Menu $other
        Assert-Equal 0 $other.Items.Count
        $menu.Dispose(); $other.Dispose()
    }
    Test-Case 'port forwarding is saved from its page of the connection editor' {
        $prof = New-PSTermProfile -Name 'fwd'; $prof.ssh.host = '10.0.0.9'
        $prof.ssh.localForwards = @('8443:10.0.0.5:443'); $prof.ssh.dynamicForwards = @('1080')
        [void](Set-PSTermProfile -Store $state.Store -Profile $prof)
        $options = New-PSTermSshOptions -Profile (Get-PSTermProfileById -Store $state.Store -Id $prof.id)
        Assert-Equal '8443:10.0.0.5:443' ($options.LocalForwards -join ',')
        Assert-Equal '1080' ($options.DynamicForwards -join ',')
        $read = @(ConvertFrom-PSTermSshConfig -Lines @('Host jump1', '  HostName 10.1.1.1', '  LocalForward 8080 10.0.0.5:80', '  LocalForward 9090 10.0.0.6:90', '  DynamicForward 1080'))[0]
        Assert-Equal '8080:10.0.0.5:80,9090:10.0.0.6:90' ($read.ssh.localForwards -join ',')
        Assert-Equal '1080' ($read.ssh.dynamicForwards -join ',')
    }
    Test-Case 'the serial speed can be typed, and a file copy runs in a thread of its own and says why it failed' {
        $backend = New-Object PSTerm.Backends.SerialBackend((New-Object PSTerm.Backends.SerialSettings))
        $tab = [pscustomobject]@{ Session = [pscustomobject]@{ Backend = $backend }; Closed = $false; BaudRate = 0 }
        function Show-PSTermInputDialog { [pscustomobject]@{ Value = ' 57600 '; Checked = $false } }
        Read-PSTermSerialSpeed -State $state -Tab $tab
        Assert-Equal 57600 $backend.Settings.BaudRate

        Assert-True ((Test-PSTermDeviceCopyPossible -Tab $null) -ne '') 'no tab'
        $ssh = New-PSTermProfile -Name 'copy'; $ssh.ssh.host = '10.0.0.9'
        Assert-Equal '' (Test-PSTermDeviceCopyPossible -Tab ([pscustomobject]@{ Profile = $ssh }))
        $file = Join-Path ([System.IO.Path]::GetTempPath()) "pst ui $([Guid]::NewGuid().ToString('N')).bin"
        [System.IO.File]::WriteAllText($file, 'x')
        try {
            $job = Start-PSTermDeviceCopyJob -Profile $ssh -Login ([pscustomobject]@{ User = 'a'; Password = 'b'; HostName = ''; TrustHostKey = $false }) `
                -Driver (Get-PSTermDriver -Name 'cisco-ios' -Root $state.Root) -Path $file -Destination 'flash:'
            $until = [DateTime]::Now.AddSeconds(30)
            while (-not $job.Status.Done -and [DateTime]::Now -lt $until) { Pump 100 }
            Close-PSTermDeviceCopyJob -Job $job
            Assert-True ($job.Status.Done -and $job.Status.Error -match 'cannot take the file name') $job.Status.Error
        }
        finally { Remove-Item -LiteralPath $file -Force }
    }
    Test-Case 'tell me when a tab goes quiet or prints a text, and the typed command does not count' {
        $prof = New-PSTermProfile -Name 'watched' -Type 'Shell'; $prof.shell.commandLine = 'cmd.exe /q /k prompt sw1#'
        [void](Set-PSTermProfile -Store $state.Store -Profile $prof)
        $tab = New-PSTermSessionTab -State $state -Profile $prof
        try {
            Pump 1500
            $tab.Session.Send("rem`r"); Pump 800
            Set-PSTermTabWatch -State $state -Tab $tab -Kind text -Text 'ALL DONE'
            $tab.Control.Feed("echo all done`r`n"); $tab.Control.Terminal.NoteCommandSent([DateTime]::Now)
            Update-PSTermTabWatches -State $state
            Assert-True ($null -ne $tab.Watch) 'the typed command answered'
            $tab.Control.Feed("`r`nCopy complete, All Done.`r`nsw1#")
            Update-PSTermTabWatches -State $state
            Assert-True ($null -eq $tab.Watch) 'the text was not seen'
            Assert-True ($state.StatusLeft.Text -match "printed 'ALL DONE'") $state.StatusLeft.Text

            Set-PSTermTabWatch -State $state -Tab $tab -Kind quiet
            $now = [DateTime]::Now
            Update-PSTermTabWatches -State $state -Now $now.AddSeconds(60)
            Assert-True ($null -ne $tab.Watch) 'quiet before anything was printed'
            $tab.Control.Feed("!!!!!"); Update-PSTermTabWatches -State $state -Now $now
            Update-PSTermTabWatches -State $state -Now $now.AddSeconds(5)
            Assert-True ($null -ne $tab.Watch) 'too early'
            Update-PSTermTabWatches -State $state -Now $now.AddSeconds(11)
            Assert-True ($null -eq $tab.Watch -and $state.StatusLeft.Text -match 'gone quiet') $state.StatusLeft.Text

            Switch-PSTermLineTimes -State $state
            Assert-True $tab.Control.ShowLineTimes 'line times'
            Switch-PSTermLineTimes -State $state
            Assert-True (-not $tab.Control.ShowLineTimes) 'line times off'
        }
        finally { Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force }
    }
    Test-Case 'a narrow window moves the toolbar buttons that do not fit into a More menu instead of cutting them off' {
        $oldWidth = $form.Width
        try {
            $form.Width = [int]($form.MinimumSize.Width * 1.0); Pump 250
            $narrow = $state.Ribbon.HiddenCount
            $form.Width = 2200; Pump 250
            $wide = $state.Ribbon.HiddenCount
            if ($form.Width -ge 2000) { Assert-Equal 0 $wide 'buttons are hidden although there is room' }
            else {
                # a small desktop (a hosted CI runner) will not let the window get that wide: then widening must at least not hide more
                Write-Host "        (the screen allows only $($form.Width) px)" -ForegroundColor DarkGray
                Assert-True ($wide -le $narrow) "wider window hides more buttons ($wide) than the narrow one ($narrow)"
            }
            Assert-True ($narrow -ge 0) 'count'
            $form.Width = 520; Pump 250
            Assert-True ($state.Ribbon.HiddenCount -gt 0) 'nothing moved to More at a very narrow width'
        }
        finally { $form.Width = $oldWidth; Pump 200 }
    }
    Test-Case 'the toolbar is tall enough for its captions at small and large font sizes' {
        foreach ($size in 8.0, 9.0, 12.0, 16.0) {
            $r = New-Object PSTerm.Render.RibbonBar
            $r.Font = New-Object System.Drawing.Font('Segoe UI', $size)
            $need = 4 + 4 + [Math]::Floor($r.Font.Height * 1.7) + 2 + ($r.Font.Height + 2) + 4 + ($r.Font.Height + 4) + 2
            Assert-True ($r.PreferredBarHeight() -ge $need) "at $size pt the bar is $($r.PreferredBarHeight()) px but needs $need"
            $r.Dispose()
        }
    }
    Test-Case 'the results grid keeps zeros and false values, and a column of zeros stays a number column' {
        $rows = @(
            [pscustomobject]@{ Device = 'a'; Crc = 0; Up = $false; Note = '' },
            [pscustomobject]@{ Device = 'b'; Crc = 0; Up = $true; Note = 'x' })
        $table = ConvertTo-PSTermDataTable -Row $rows
        Assert-Equal 'System.Int64' $table.Columns['Crc'].DataType.FullName 'a column of zeros is not numeric'
        Assert-True ($table.Rows[0]['Crc'] -isnot [System.DBNull]) 'a zero became blank'
        Assert-Equal '0' ([string]$table.Rows[0]['Crc'])
        Assert-Equal 'False' ([string]$table.Rows[0]['Up']) 'false became blank'
        Assert-True ($table.Rows[0]['Note'] -is [System.DBNull]) 'an empty string should still be blank'
    }
    Test-Case 'a very large result is cut at the row limit for the grid, says so, and a column of only empty values still exists' {
        $rows = @(1..250 | ForEach-Object { [pscustomobject]@{ N = $_; Name = "sw$_"; Empty = ''; Mixed = $(if ($_ % 2) { 1 } else { 'x' }); Ratio = 0.5 } })
        $table = ConvertTo-PSTermDataTable -Row $rows -MaxRows 100
        Assert-Equal 100 $table.Rows.Count
        Assert-Equal 250 ([int]$table.ExtendedProperties['TotalRows'])
        Assert-Equal 'N,Name,Empty,Mixed,Ratio' (($table.Columns | ForEach-Object { $_.ColumnName }) -join ',')
        Assert-Equal 'System.Int64' $table.Columns['N'].DataType.FullName
        Assert-Equal 'System.Double' $table.Columns['Ratio'].DataType.FullName
        Assert-Equal 'System.String' $table.Columns['Mixed'].DataType.FullName 'numbers and text in one column are text'
        Assert-Equal '1' ([string]$table.Rows[0]['Mixed'])
        Assert-Equal 0 (ConvertTo-PSTermDataTable -Row @()).Rows.Count
    }

    function Find-Field {
        # A shown field of a dialog, by its accessible name (a field with a label) or its text (a check box).
        param($Dialog, [string]$Name)
        $stack = New-Object System.Collections.Stack; $stack.Push($Dialog)
        while ($stack.Count) {
            $c = $stack.Pop()
            if ($c.Visible -and ($c.AccessibleName -eq $Name -or ($c -is [System.Windows.Forms.CheckBox] -and $c.Text -eq $Name))) { return $c }
            foreach ($k in $c.Controls) { $stack.Push($k) }
        }
        throw "the dialog shows no field '$Name'"
    }
    function Get-Mark {
        param($Control)
        $label = $Control.Parent.GetControlFromPosition(2, $Control.Parent.GetPositionFromControl($Control).Row)
        if ($label -and $label.Visible) { $label.Text } else { '' }
    }
    function Use-Editor {
        # The editor is modal: a timer looks at it, saves it, and closes it whatever happens.
        param([scriptblock]$Open, [scriptblock]$Inside)
        $seen = @{ Ticks = 0; Done = $false; Error = $null }
        $t = New-Object System.Windows.Forms.Timer; $t.Interval = 300
        $t.Add_Tick({
            $seen.Ticks++
            $f = @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form -and $_.Visible }) | Select-Object -Last 1
            if ($f -and -not $seen.Done) {
                $seen.Done = $true
                try { & $Inside $f; $f.AcceptButton.PerformClick() }
                catch { $seen.Error = $_.Exception.Message; $f.Close() }
            }
            elseif ($seen.Ticks -gt 40) {
                $t.Stop()
                foreach ($other in @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form })) { try { $other.Close() } catch { } }
            }
        })     # not a closure: the helpers above must be reachable from the tick, and this frame is still there
        try { $t.Start(); & $Open } finally { $t.Stop(); $t.Dispose() }
        if ($seen.Error) { throw $seen.Error }
        Assert-True $seen.Done 'the dialog did not open'
    }
    function Add-TrustingFolder {
        Reset-Store
        $record = Add-PSTermFolder -Store $state.Store -Path 'Lab'
        $d = New-PSTermProfile -Name 'Lab'; $d.ssh.user = 'netops'; $d.ssh.port = 2222; $d.ssh.autoAcceptHostKey = $true
        $d.credentialKey = 'folder:Lab'
        [void](Set-PSTermSecret -Root $sandbox -Key 'folder:Lab' -Value 'folder-secret')
        $record.defaults = $d
        [void](Add-PSTermFolder -Store $state.Store -Path 'Other')
    }
    $script:AcceptText = 'Accept new host keys automatically'

    Test-Case 'the editor marks what comes from the folder, and saving does not turn it into the connection''s own' {
        Add-TrustingFolder
        $p = Add-TestProfile 'sw1' 'Lab'
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
            param($f)
            $accept = Find-Field $f $script:AcceptText
            Assert-True ($accept.Checked -and -not $accept.Enabled) "trust: checked=$($accept.Checked) enabled=$($accept.Enabled)"
            Assert-Equal 'from folder' (Get-Mark $accept)
            Assert-Equal 'from folder' (Get-Mark (Find-Field $f 'User name')) 'an empty user name'
            Assert-Equal 'from folder' (Get-Mark (Find-Field $f 'Password')) 'an empty password'
            $port = Find-Field $f 'Port'
            Assert-Equal '' (Get-Mark $port) 'a port that differs'
            $port.Text = '2222'
            Assert-Equal 'same as folder' (Get-Mark $port)
            (Find-Field $f 'User name').Text = 'somebody'
            Assert-Equal '' (Get-Mark (Find-Field $f 'User name')) 'a user of its own'
            Assert-Equal '' (Get-Mark (Find-Field $f 'Password')) 'the folder password does not go with another user'
            (Find-Field $f 'User name').Text = ''

            $folder = Find-Field $f 'Folder'
            $folder.Text = 'Other'
            Assert-True ($accept.Enabled -and -not $accept.Checked) 'still on after moving to a folder that does not trust'
            Assert-Equal '' (Get-Mark $accept)
            Assert-Equal '' (Get-Mark $port)
            $folder.Text = 'Lab/Floor 1'
            Assert-True ($accept.Checked -and -not $accept.Enabled) 'a subfolder does not follow'
            $folder.Text = 'Lab'
        }
        $saved = Get-PSTermProfileById -Store (Import-PSTermProfiles -Root $sandbox) -Id $p.id
        Assert-True (-not $saved.ssh.autoAcceptHostKey) 'the folder''s trust was saved into the connection'
        Assert-Equal '' $saved.ssh.user
        Assert-Equal 2222 $saved.ssh.port
    }

    Test-Case 'Ctrl+C sends Cisco''s stop key only for a Cisco device type, and a shell is none unless chosen' {
        Reset-Store
        $p = Add-TestProfile 'local-shell' ''
        $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
        [void](Set-PSTermProfile -Store $state.Store -Profile $p); Save-PSTermProfiles -Root $sandbox -Store $state.Store
        $sends = {
            param($profile)
            $tab = New-PSTermSessionTab -State $state -Profile $profile
            Pump 100
            $on = $tab.Control.CtrlCAbort
            Close-PSTermTab -State $state -Index 0 -Force
            Pump 100
            $on
        }
        Assert-True (-not (& $sends $p)) 'a local shell that names no device type got the key'
        $cisco = 'Cisco IOS and IOS XE (Catalyst switches and routers)'
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
            param($f)
            $device = Find-Field $f 'Device type'
            Assert-Equal 'Not a network device' ([string]$device.SelectedItem)
            # It follows the type while it is the default, and the extra choice is a shell's alone.
            $type = Find-Field $f 'Type'
            $type.SelectedItem = 'SSH'
            Assert-Equal $cisco ([string]$device.SelectedItem)
            Assert-True (-not $device.Items.Contains('Not a network device')) 'offered for SSH'
            $type.SelectedItem = 'Shell'
            Assert-Equal 'Not a network device' ([string]$device.SelectedItem)
            $device.SelectedItem = $cisco
        }
        $saved = Get-PSTermProfileById -Store (Import-PSTermProfiles -Root $sandbox) -Id $p.id
        Assert-Equal 'cisco-ios' $saved.devicePreset 'Cisco chosen for a shell was not kept'
        Assert-True (& $sends $saved) 'a shell set up as a Cisco device did not get the key'
        $saved.devicePreset = 'vyos'
        Assert-True (-not (& $sends $saved)) 'another kind of device got the key'
        $saved.type = 'SSH'; $saved.devicePreset = ''
        Assert-True (Test-PSTermCiscoProfile -Profile $saved) 'an SSH connection that names no type is Cisco IOS'
    }

    Test-Case 'the editor says a folder''s logging reaches the connection, can leave it out, and saves the choice' {
        Add-TrustingFolder
        (Get-PSTermFolderRecord -Store $state.Store -Path 'Lab').defaults.logging.enabled = $true
        $p = Add-TestProfile 'sw1' 'Lab'
        $script:LogSeen = @{}
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
            param($f)
            $stack = New-Object System.Collections.Stack; $stack.Push($f); $strip = $null; $labels = @()
            while ($stack.Count) { $c = $stack.Pop(); if ($c -is [PSTerm.Render.TabStrip]) { $strip = $c }; if ($c -is [System.Windows.Forms.Label]) { $labels += $c }; foreach ($k in $c.Controls) { $stack.Push($k) } }
            $strip.SelectedIndex = 4   # Logging
            $on = Find-Field $f 'Log this session to a file'
            $follow = Find-Field $f 'Use folder''s log settings when logging is off here'
            $hint = @($labels | Where-Object { $_.Text -like "The folder 'Lab' has logging on*" })
            Assert-Equal 1 $hint.Count 'the page does not say the folder logs'
            Assert-True $hint[0].Visible
            Assert-True ($hint[0].Text -like '*this connection logs the same way*') $hint[0].Text
            $follow.Checked = $false
            Assert-True ($hint[0].Text -like '*left out*') $hint[0].Text
            $follow.Checked = $true
            $on.Checked = $true
            Assert-True (-not $hint[0].Visible) 'the note stays while the connection logs itself'
            $on.Checked = $false
            $follow.Checked = $false
        }
        $saved = Get-PSTermProfileById -Store (Import-PSTermProfiles -Root $sandbox) -Id $p.id
        Assert-True (-not $saved.logging.enabled) 'the folder''s logging was saved into the connection'
        Assert-True (-not $saved.logging.useFolder) 'leaving the folder''s logging out was not saved'
    }

    Test-Case 'a tab in a folder with logging on writes a log, one that opted out does not' {
        Reset-Store
        $record = Add-PSTermFolder -Store $state.Store -Path 'Lab'
        $d = New-PSTermProfile; $d.logging.enabled = $true; $d.logging.pathTemplate = 'Logs\folder-{name}.log'
        $record.defaults = $d
        $p = Add-TestProfile 'shell-in-folder' 'Lab'; $p.type = 'Shell'; $p.shell.commandLine = 'cmd.exe'
        $q = Add-TestProfile 'shell-opted-out' 'Lab'; $q.type = 'Shell'; $q.shell.commandLine = 'cmd.exe'; $q.logging.useFolder = $false
        Update-PSTermTree -State $state
        $tab = New-PSTermSessionTab -State $state -Profile $p
        Pump 500
        $other = New-PSTermSessionTab -State $state -Profile $q
        Pump 500
        $path = [string]$tab.LogPath
        $none = [string]$other.LogPath
        Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force
        Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force
        Pump 200
        Assert-True ($path -like '*folder-shell-in-folder.log') "the folder's logging did not start: '$path'"
        Assert-Equal '' $none 'a connection that opted out logged'
    }

    Test-Case 'a connection''s own host key setting can be switched off, and then the folder''s shows' {
        Add-TrustingFolder
        $p = Add-TestProfile 'sw1' 'Lab'; $p.ssh.autoAcceptHostKey = $true
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
            param($f)
            $accept = Find-Field $f $script:AcceptText
            Assert-True ($accept.Checked -and $accept.Enabled) 'its own setting is locked'
            Assert-Equal 'same as folder' (Get-Mark $accept)
            $accept.Checked = $false
            Assert-True ($accept.Checked -and -not $accept.Enabled) 'the folder''s setting does not show'
            Assert-Equal 'from folder' (Get-Mark $accept)
        }
        Assert-True (-not $p.ssh.autoAcceptHostKey) 'its own setting stayed on'
    }

    Test-Case 'a subfolder''s settings show the host key trust of the folder above without taking it over' {
        Add-TrustingFolder
        [void](Add-PSTermFolder -Store $state.Store -Path 'Lab/Floor 1')
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -FolderMode -FolderPath 'Lab/Floor 1') } {
            param($f)
            $accept = Find-Field $f $script:AcceptText
            Assert-True ($accept.Checked -and -not $accept.Enabled) 'the parent''s trust does not show'
            Assert-Equal 'from folder' (Get-Mark $accept)
        }
        $sub = Get-PSTermFolderRecord -Store $state.Store -Path 'Lab/Floor 1'
        Assert-True (-not $sub.defaults.ssh.autoAcceptHostKey) 'copied into the subfolder'
    }

    Test-Case 'a subfolder with settings of its own shows and passes on the login of the folder above' {
        Add-TrustingFolder
        $sub = Add-PSTermFolder -Store $state.Store -Path 'Lab/Floor 1'
        $sub.defaults = New-PSTermProfile
        $p = Add-TestProfile 'sw1' 'Lab/Floor 1'
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
            param($f)
            Assert-Equal 'from folder' (Get-Mark (Find-Field $f 'User name')) 'the connection: user'
            Assert-Equal 'from folder' (Get-Mark (Find-Field $f 'Password')) 'the connection: password'
        }
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -FolderMode -FolderPath 'Lab/Floor 1') } {
            param($f)
            $user = Find-Field $f 'User name'
            Assert-Equal 'from folder' (Get-Mark $user) 'the subfolder: user'
            Assert-Equal 'from folder' (Get-Mark (Find-Field $f 'Password')) 'the subfolder: password'
            $user.Text = 'somebody'
            Assert-Equal '' (Get-Mark $user)
            Assert-Equal '' (Get-Mark (Find-Field $f 'Password')) 'the password above does not go with another user'
            $user.Text = ''
        }
        $kept = (Get-PSTermFolderRecord -Store $state.Store -Path 'Lab/Floor 1').defaults
        Assert-Equal '' $kept.ssh.user 'the parent''s user was copied into the subfolder'
        Assert-Equal '' $kept.credentialKey
        $login = Resolve-PSTermLogin -Store $state.Store -Root $sandbox -Profile $p
        Assert-Equal 'netops/folder-secret' "$($login.User)/$($login.Password)"
    }

    Test-Case 'the boxes of the editor have their tooltip too, not only the labels beside them' {
        Reset-Store
        $p = Add-TestProfile 'sw1'
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
            param($f)
            Pump 200
            $attached = @([TipTools]::Windows())
            foreach ($name in 'Host', 'User name', 'Password', 'Port', 'Key file', 'Type', 'Folder', $script:AcceptText) {
                $box = Find-Field $f $name
                if ($box.Tag -is [System.Windows.Forms.TextBox]) { $box = $box.Tag }
                Assert-True ($attached -contains $box.Handle) "no tooltip on the '$name' box"
            }
        }
    }

    Test-Case '"First available port": chosen in the editor, the tab waits for an adapter, takes it, and the saved connection stays' {
        Reset-Store
        $made = @{}
        Use-Editor { $made.Profile = Invoke-PSTermEditProfile -State $state } {
            param($f)
            (Find-Field $f 'Type').SelectedItem = 'Serial'
            (Find-Field $f 'Serial port').SelectedItem = 'First available port'
        }
        $p = $made.Profile
        Assert-Equal 'auto' $p.serial.portName
        Assert-Equal 'Serial console' $p.name
        # Never the real ports of this computer: what is "plugged in" is what the test says.
        $plugged = @{ Port = '' }
        function Resolve-PSTermSerialPort { param($Busy) $plugged.Port }
        $tab = New-PSTermSessionTab -State $state -Profile $p
        try {
            Assert-True ($tab.WaitingForPort -and $null -eq $tab.Session) 'it did not wait'
            $plugged.Port = 'COM250'
            Resume-PSTermWaitingTabs -State $state
            Assert-True (-not $tab.WaitingForPort) 'still waiting'
            Assert-Equal 'COM250' $tab.Profile.serial.portName
            Assert-Equal 'auto' $p.serial.portName 'the saved connection was changed'
        }
        finally { Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force; Pump 200 }
    }

    function Get-LoginCombo { param($Dialog) $row = Find-Field $Dialog 'Saved credential'; if ($row -is [PSTerm.Render.ThemedComboBox]) { $row } else { $row.Tag } }
    function Test-FieldShown { param($Dialog, [string]$Name) try { [void](Find-Field $Dialog $Name); $true } catch { $false } }

    Test-Case 'saving the editor keeps what another PC changed while it was open' {
        Reset-Store
        $p = Add-TestProfile 'sw1' '' '10.0.0.1'
        $p.credentialKey = "profile:$($p.id)"
        [void](Set-PSTermSecret -Root $state.Root -Key $p.credentialKey -Value 'old-secret')
        Save-PSTermProfiles -Root $state.Root -Store $state.Store
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
            param($f)
            $other = Import-PSTermProfiles -Root $state.Root
            $theirs = Get-PSTermProfileById -Store $other -Id $p.id
            $theirs.ssh.host = '198.51.100.9'; $theirs.name = 'renamed-there'
            Save-PSTermProfiles -Root $state.Root -Store $other
            [void](Set-PSTermSecret -Root $state.Root -Key $p.credentialKey -Value 'new-secret')
            # A save here meanwhile (managing credentials, say) takes their changes in.
            Save-PSTermProfiles -Root $state.Root -Store $state.Store
            (Find-Field $f 'Port').Text = '2222'
        }
        $saved = Get-PSTermProfileById -Store (Import-PSTermProfiles -Root $state.Root) -Id $p.id
        Assert-Equal 2222 $saved.ssh.port 'the change made in the editor'
        Assert-Equal '198.51.100.9' $saved.ssh.host 'their host was undone'
        Assert-Equal 'renamed-there' $saved.name 'their name was undone'
        Assert-Equal 'new-secret' (Get-PSTermSecret -Root $state.Root -Key $saved.credentialKey) 'their password was undone'
    }

    Test-Case 'saving the editor works when the picked saved login was renamed meanwhile' {
        Reset-Store
        $c = Set-PSTermCredential -Store $state.Store -Root $state.Root -Name 'Core' -Username 'netadmin' -Secret 'core-secret'
        $p = Add-TestProfile 'sw1' '' '10.0.0.1'
        $p.loginCredentialId = $c.id
        Save-PSTermProfiles -Root $state.Root -Store $state.Store
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
            param($f)
            $other = Import-PSTermProfiles -Root $state.Root
            (Get-PSTermCredentialById -Store $other -Id $c.id).name = 'Core switches'
            Save-PSTermProfiles -Root $state.Root -Store $other
            Save-PSTermProfiles -Root $state.Root -Store $state.Store
            (Find-Field $f 'Port').Text = '2222'
        }
        $saved = Get-PSTermProfileById -Store (Import-PSTermProfiles -Root $state.Root) -Id $p.id
        Assert-Equal 2222 $saved.ssh.port
        Assert-Equal $c.id $saved.loginCredentialId 'the saved login was dropped'
    }

    Test-Case 'credentials: Show reads out the saved password (the box is empty by design), and does nothing where none is saved' {
        # Bug report: clicking Show made the ******** disappear and showed nothing.
        Reset-Store
        $null = Set-PSTermCredential -Store $state.Store -Root $state.Root -Name 'Core' -Username 'netadmin' -Secret 'core-secret'
        $null = Set-PSTermCredential -Store $state.Store -Root $state.Root -Name 'Bare' -Username 'nobody'
        Save-PSTermProfiles -Root $state.Root -Store $state.Store
        $got = @{}
        Use-Editor { Show-PSTermCredentialManager -State $state } {
            param($f)
            $all = New-Object System.Collections.ArrayList
            $stack = New-Object System.Collections.Stack; $stack.Push($f)
            while ($stack.Count) { $c = $stack.Pop(); [void]$all.Add($c); foreach ($k in $c.Controls) { $stack.Push($k) } }
            $list = @($all | Where-Object { $_ -is [System.Windows.Forms.ListBox] })[0]
            $box = @($all | Where-Object { $_ -is [System.Windows.Forms.TextBox] -and $_.UseSystemPasswordChar })[0]
            $show = @($all | Where-Object { $_ -is [System.Windows.Forms.Button] -and $_.Text -eq 'Show' })[0]
            $names = @($list.Items)
            $list.SelectedIndex = $names.IndexOf('Core')
            $got.Empty = $box.Text
            $show.PerformClick()
            $got.Shown = $box.Text; $got.Visible = -not $box.UseSystemPasswordChar; $got.Label = $show.Text
            $show.PerformClick()
            $got.Hidden = $box.UseSystemPasswordChar; $got.LabelAgain = $show.Text
            $list.SelectedIndex = $names.IndexOf('Bare')
            $got.BareAfterSwitch = $box.Text
            $show.PerformClick()
            $got.BareShown = $box.Text
            # left on Show, then another one picked
            if ($box.UseSystemPasswordChar) { $show.PerformClick() }
            $list.SelectedIndex = $names.IndexOf('Core')
            $got.SwitchHidden = $box.UseSystemPasswordChar; $got.SwitchLabel = $show.Text
        }
        Assert-Equal '' $got.Empty 'the saved password was put in the box without being asked for'
        Assert-Equal 'core-secret' $got.Shown 'Show did not read out the saved password'
        Assert-True $got.Visible 'the password stayed hidden after Show'
        Assert-Equal 'Hide' $got.Label
        Assert-True $got.Hidden 'Hide did not hide it again'
        Assert-Equal 'Show' $got.LabelAgain
        Assert-Equal '' $got.BareAfterSwitch 'the password of the other credential was still in the box'
        Assert-Equal '' $got.BareShown 'a credential without a password showed one'
        Assert-True $got.SwitchHidden 'the next credential was left unmasked'
        Assert-Equal 'Show' $got.SwitchLabel
    }

    Test-Case 'the editor offers the saved credentials: picking one replaces the typed user and password' {
        Reset-Store
        $c = Set-PSTermCredential -Store $state.Store -Root $state.Root -Name 'Core' -Username 'netadmin' -Secret 'core-secret'
        $p = Add-TestProfile 'sw1' '' '10.0.0.1'
        $p.ssh.user = 'typed'; $p.credentialKey = "profile:$($p.id)"
        [void](Set-PSTermSecret -Root $state.Root -Key $p.credentialKey -Value 'typed-secret')
        $got = @{}
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
            param($f)
            $got.Before = (Test-FieldShown $f 'User name') -and (Test-FieldShown $f 'Password')
            (Get-LoginCombo $f).SelectedItem = 'Core'
            $got.After = (Test-FieldShown $f 'User name') -or (Test-FieldShown $f 'Password')
        }
        Assert-True $got.Before 'the typed fields were not there to begin with'
        Assert-True (-not $got.After) 'the typed fields stayed beside the saved login'
        $saved = Get-PSTermProfileById -Store $state.Store -Id $p.id
        Assert-Equal $c.id $saved.loginCredentialId
        Assert-Equal '' $saved.ssh.user
        Assert-Equal '' $saved.credentialKey 'the connection kept a password of its own'
        $login = Resolve-PSTermLogin -Store $state.Store -Root $state.Root -Profile $saved
        Assert-Equal 'netadmin/core-secret' "$($login.User)/$($login.Password)"
        # Back to "(none)": the fields return, and nothing points at the credential.
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $saved) } {
            param($f)
            $combo = Get-LoginCombo $f
            $got.Shown = [string]$combo.SelectedItem
            $combo.SelectedItem = '(none)'
            (Find-Field $f 'User name').Text = 'again'
        }
        Assert-Equal 'Core' $got.Shown
        $saved = Get-PSTermProfileById -Store $state.Store -Id $p.id
        Assert-Equal '' $saved.loginCredentialId
        Assert-Equal 'again' $saved.ssh.user
    }

    Test-Case 'a folder can pick a saved credential, and the connections in it say where their login comes from' {
        Reset-Store
        $c = Set-PSTermCredential -Store $state.Store -Root $state.Root -Name 'Core' -Username 'netadmin' -Secret 'core-secret'
        $p = Add-TestProfile 'sw1' 'Lab' '10.0.0.1'
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -FolderMode -FolderPath 'Lab') } {
            param($f)
            (Get-LoginCombo $f).SelectedItem = 'Core'
        }
        $record = @($state.Store.folders) | Where-Object { $_.path -eq 'Lab' } | Select-Object -First 1
        Assert-Equal $c.id $record.defaults.loginCredentialId
        $got = @{}
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
            param($f)
            $got.Mark = Get-Mark (Find-Field $f 'User name')
            $got.Combo = [string](Get-LoginCombo $f).SelectedItem
        }
        Assert-Equal '(none)' $got.Combo
        Assert-Equal 'from folder' $got.Mark 'the user name is not marked as the folder''s'
        $login = Resolve-PSTermLogin -Store $state.Store -Root $state.Root -Profile (Get-PSTermProfileById -Store $state.Store -Id $p.id)
        Assert-Equal 'netadmin/core-secret' "$($login.User)/$($login.Password)"
    }

    Test-Case '"Connect as" lists the saved credentials and opens the connection with the one picked' {
        Reset-Store
        [void](Set-PSTermCredential -Store $state.Store -Root $state.Root -Name 'Core' -Username 'netadmin' -Secret 'core-secret')
        $c = Set-PSTermCredential -Store $state.Store -Root $state.Root -Name 'R&D' -Username 'lab' -Secret 'lab-secret'
        $p = Add-TestProfile 'sw1' '' '127.0.0.1'; $p.ssh.port = 9; $p.ssh.autoAcceptHostKey = $true
        $menu = New-PSTermMenu -Theme $state.Theme
        try {
            Add-PSTermConnectAsMenu -Menu $menu -State $state -Profile $p
            $as = $menu.Items[0]
            Assert-Equal 'Connect as' $as.Text
            $names = @($as.DropDownItems | ForEach-Object { [string]$_.Text }) -join '|'
            Assert-Equal 'Core  (netadmin)|R&&D  (lab)||Other user...|Manage credentials' $names
            $before = $state.Tabs.Count
            $as.DropDownItems[1].PerformClick()
            Pump 300
            Assert-Equal ($before + 1) $state.Tabs.Count 'no tab was opened'
            $tab = $state.Tabs[$state.Tabs.Count - 1]
            try {
                Assert-Equal $c.id $tab.Profile.loginCredentialId
                Assert-Equal 'lab' (Resolve-PSTermLogin -Store $state.Store -Root $state.Root -Profile $tab.Profile).User
                Assert-Equal '' ([string](Get-PSTermProfileById -Store $state.Store -Id $p.id).loginCredentialId) 'the saved connection was changed'
            }
            finally { Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force; Pump 200 }
        }
        finally { $menu.Dispose() }
    }

    function Get-PasswordBox {
        param($Dialog, [string]$Name)
        $field = Find-Field $Dialog $Name
        if ($field -is [System.Windows.Forms.TextBox]) { $field } else { $field.Tag }
    }

    Test-Case 'the master password window sets it, another PC is asked once, and saving there keeps what it cannot read' {
        Reset-Store
        $keys = $env:PSTERM_KEY_FOLDER
        try {
            $p = Add-TestProfile 'sw1' '' '10.0.0.1'
            $p.credentialKey = "profile:$($p.id)"
            [void](Set-PSTermSecret -Root $state.Root -Key $p.credentialKey -Value 'switch password')

            # two entries that differ only in case are not the same: the window stays open and nothing is set
            $got = @{ Refused = ''; Ticks = 0; Typed = $false }
            $t = New-Object System.Windows.Forms.Timer; $t.Interval = 300
            $t.Add_Tick({
                $got.Ticks++
                $open = @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form -and $_.Visible })
                if ($open.Count -eq 1 -and -not $got.Typed) {
                    $got.Typed = $true
                    (Get-PasswordBox $open[0] 'New password').Text = 'correct horse'
                    (Get-PasswordBox $open[0] 'Repeat').Text = 'Correct horse'
                    $open[0].AcceptButton.PerformClick()
                }
                elseif ($open.Count -eq 2 -and -not $got.Refused) {
                    $got.Refused = [string]$open[1].Text
                    $open[1].Close()
                }
                elseif (($got.Refused -and $open.Count -eq 1) -or $got.Ticks -gt 40) {
                    $t.Stop()
                    foreach ($other in $open) { $other.Close() }
                }
            })
            try { $t.Start(); Show-PSTermMasterPassword -State $state } finally { $t.Stop(); $t.Dispose() }
            Assert-Equal 'Master password' $got.Refused 'no warning for differing entries'
            Assert-Equal 'None' (Get-PSTermVaultState -Root $state.Root)

            Use-Editor { Show-PSTermMasterPassword -State $state } {
                param($f)
                (Get-PasswordBox $f 'New password').Text = 'correct horse'
                (Get-PasswordBox $f 'Repeat').Text = 'correct horse'
            }
            Assert-Equal 'Unlocked' (Get-PSTermVaultState -Root $state.Root)

            $env:PSTERM_KEY_FOLDER = Join-Path $sandbox 'keys-other-pc'
            Assert-Equal 'Locked' (Get-PSTermVaultState -Root $state.Root)
            Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } { param($f) }
            $saved = Get-PSTermProfileById -Store $state.Store -Id $p.id
            Assert-Equal "profile:$($p.id)" ([string]$saved.credentialKey) 'saving on a locked PC dropped the password'
            Assert-True (Test-PSTermSecretUnreadable -Root $state.Root -Key $saved.credentialKey) 'the saved password is gone'

            Use-Editor { Request-PSTermUnlock -State $state } {
                param($f)
                (Get-PasswordBox $f 'Master password').Text = 'correct horse'
            }
            Assert-Equal 'switch password' (Get-PSTermSecret -Root $state.Root -Key $saved.credentialKey)
            # nothing is asked the next time
            Request-PSTermUnlock -State $state
            Assert-Equal 0 @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form -and $_.Visible }).Count
        }
        finally {
            [void](Remove-PSTermVault -Root $state.Root)
            $env:PSTERM_KEY_FOLDER = $keys
        }
    }

    Test-Case 'the key options of the editor are saved, and the key file has a Browse button' {
        Reset-Store
        $c = Set-PSTermCredential -Store $state.Store -Root $state.Root -Name 'Key phrase' -Secret 'open sesame'
        $p = Add-TestProfile 'sw1' '' '10.0.0.1'
        $got = @{}
        Use-Editor { [void](Invoke-PSTermEditProfile -State $state -Profile $p) } {
            param($f)
            $row = (Find-Field $f 'Key file')
            if ($row -isnot [System.Windows.Forms.TableLayoutPanel]) { $row = $row.Parent }
            $got.Button = [string]$row.Controls[1].Text
            $row.Tag.Text = 'C:\keys\id_rsa'
            $strip = @($f.Controls | ForEach-Object { $_.Controls } | Where-Object { $_ -is [PSTerm.Render.TabStrip] })
            $stack = New-Object System.Collections.Stack; $stack.Push($f)
            while ($stack.Count) {
                $x = $stack.Pop()
                if ($x.AccessibleName -eq 'Key passphrase') { $x.SelectedItem = 'Key phrase' }
                if ($x.AccessibleName -eq 'Certificate file' -and $x -is [System.Windows.Forms.TextBox]) { $x.Text = 'C:\keys\id_rsa-cert.pub' }
                if ($x -is [System.Windows.Forms.CheckBox] -and $x.Text -eq 'Offer only this key') { $x.Checked = $true }
                if ($x -is [System.Windows.Forms.CheckBox] -and $x.Text -like 'Allow RSA with SHA-1*') { $x.Checked = $true }
                foreach ($k in $x.Controls) { $stack.Push($k) }
            }
        }
        Assert-Equal 'Browse...' $got.Button
        $saved = Get-PSTermProfileById -Store $state.Store -Id $p.id
        Assert-Equal 'C:\keys\id_rsa|C:\keys\id_rsa-cert.pub|True|True' "$($saved.ssh.identityFile)|$($saved.ssh.certificateFile)|$($saved.ssh.identitiesOnly)|$($saved.ssh.rsaSha1)"
        Assert-Equal $c.id $saved.ssh.passphraseCredentialId
    }

    Test-Case 'an open terminal takes the colors of its folder, and a change of the folder reaches it' {
        Reset-Store
        $record = Add-PSTermFolder -Store $state.Store -Path 'Prod'
        $record.defaults = New-PSTermProfile; $record.defaults.terminal.background = '#3B0D0D'
        $p = Add-TestProfile 'sw1' 'Prod' '127.0.0.1'; $p.ssh.port = 9; $p.ssh.autoAcceptHostKey = $true; $p.ssh.user = 'ops'
        $tab = New-PSTermSessionTab -State $state -Profile $p
        try {
            $got = @{}
            $got.Before = [PSTerm.Render.TerminalPalette]::ColorToHex($tab.Control.Palette.Background)
            Use-Editor { [void](Invoke-PSTermEditProfile -State $state -FolderMode -FolderPath 'Prod') } {
                param($f)
                $stack = New-Object System.Collections.Stack; $stack.Push($f)
                while ($stack.Count) {
                    $x = $stack.Pop()
                    if ($x.AccessibleName -eq 'Color scheme') { $x.SelectedItem = 'Blue' }
                    if ($x.AccessibleName -eq 'Background color' -and $x -is [System.Windows.Forms.TextBox]) { $x.Text = '' }
                    if ($x.AccessibleName -eq 'Text color' -and $x -is [System.Windows.Forms.TextBox]) { $x.Text = 'fc0' }
                    foreach ($k in $x.Controls) { $stack.Push($k) }
                }
            }
            Assert-Equal '#3B0D0D' $got.Before
            Assert-Equal '#012456' ([PSTerm.Render.TerminalPalette]::ColorToHex($tab.Control.Palette.Background))
            Assert-Equal '#FFCC00' ([PSTerm.Render.TerminalPalette]::ColorToHex($tab.Control.Palette.Foreground))
            Assert-Equal '#FFCC00' ((@($state.Store.folders) | Where-Object { $_.path -eq 'Prod' }).defaults.terminal.foreground)
        }
        finally { Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force; Pump 200 }
    }

    Test-Case 'the Window page of Settings changes the window colors, and emptying them brings PSTerm''s back' {
        $mode = [string]$state.Theme.Mode
        $original = $state.Theme.Surface
        $settingsBefore = Import-PSTermSettings -Root $state.Root
        try {
            Use-Editor { Show-PSTermSettings -State $state -Page Window } {
                param($f)
                $stack = New-Object System.Collections.Stack; $stack.Push($f)
                while ($stack.Count) {
                    $x = $stack.Pop()
                    if ($x.AccessibleName -eq 'Panels' -and $x -is [System.Windows.Forms.TextBox]) { $x.Text = '#203040' }
                    foreach ($k in $x.Controls) { $stack.Push($k) }
                }
            }
            Assert-Equal '#203040' ([PSTerm.Render.TerminalPalette]::ColorToHex($state.Theme.Surface))
            Assert-Equal '#203040' (Import-PSTermSettings -Root $state.Root)."ui${mode}Surface"
            Use-Editor { Show-PSTermSettings -State $state -Page Window } {
                param($f)
                $stack = New-Object System.Collections.Stack; $stack.Push($f)
                while ($stack.Count) {
                    $x = $stack.Pop()
                    if ($x.AccessibleName -eq 'Panels' -and $x -is [System.Windows.Forms.TextBox]) { $x.Text = '' }
                    foreach ($k in $x.Controls) { $stack.Push($k) }
                }
            }
            Assert-Equal ($original.ToArgb()) ($state.Theme.Surface.ToArgb())
        }
        finally {
            Save-PSTermSettings -Root $state.Root -Settings $settingsBefore
            $state.Theme = New-PSTermChromeTheme -Mode $settingsBefore.theme -Settings $settingsBefore
            Apply-PSTermTheme -State $state
        }
    }

    Test-Case 'one window color of your own is enough (each of the four, in both themes)' {
        foreach ($mode in 'Dark', 'Light') {
            foreach ($part in 'Background', 'Surface', 'Text', 'Accent') {
                $own = [pscustomobject]@{}
                $own | Add-Member -NotePropertyName "ui$mode$part" -NotePropertyValue '#7A1F1F'
                $made = New-PSTermChromeTheme -Mode $mode -Settings $own
                Assert-Equal '#7A1F1F' ([PSTerm.Render.TerminalPalette]::ColorToHex($made.$part)) "$mode $part"
            }
        }
    }

    Test-Case 'the Settings window keeps what is typed for both themes, and its previews follow the boxes' {
        $settingsBefore = Import-PSTermSettings -Root $state.Root
        $got = @{}
        try {
            $start = Import-PSTermSettings -Root $state.Root; $start.theme = 'Dark'; Save-PSTermSettings -Root $state.Root -Settings $start
            Use-Editor { Show-PSTermSettings -State $state -Page Window } {
                param($f)
                $all = New-Object System.Collections.ArrayList
                $stack = New-Object System.Collections.Stack; $stack.Push($f)
                while ($stack.Count) { $x = $stack.Pop(); [void]$all.Add($x); foreach ($k in $x.Controls) { $stack.Push($k) } }
                $box = { param($name) $all | Where-Object { $_.AccessibleName -eq $name -and $_ -is [System.Windows.Forms.TextBox] } | Select-Object -First 1 }
                $themeBox = $all | Where-Object { $_.AccessibleName -eq 'Theme' -and $_ -is [PSTerm.Render.ThemedComboBox] } | Select-Object -First 1
                (& $box 'Highlight').Text = '#C42B1C'
                $themeBox.SelectedItem = 'Light'
                $got.LightBox = (& $box 'Highlight').Text
                (& $box 'Highlight').Text = '#107C10'
                $themeBox.SelectedItem = 'Dark'
                $got.DarkBox = (& $box 'Highlight').Text
                $window = $all | Where-Object { $_.Tag -is [hashtable] -and $_.Tag.ContainsKey('Theme') } | Select-Object -First 1
                $got.WindowAccent = [PSTerm.Render.TerminalPalette]::ColorToHex($window.Tag.Theme.Accent)
                (& $box 'Cursor color').Text = '#FF00FF'
                $strip = $all | Where-Object { $_ -is [PSTerm.Render.TabStrip] } | Select-Object -First 1
                $strip.SelectedIndex = 1; Pump 200
                $terminal = $all | Where-Object { $_.Tag -is [hashtable] -and $_.Tag.ContainsKey('Palette') } | Select-Object -First 1
                $picture = New-Object System.Drawing.Bitmap($terminal.Width, $terminal.Height)
                $terminal.DrawToBitmap($picture, (New-Object System.Drawing.Rectangle(0, 0, $terminal.Width, $terminal.Height)))
                $c = $terminal.Tag.Cursor
                $got.CursorPixel = [PSTerm.Render.TerminalPalette]::ColorToHex($picture.GetPixel($c.X + [int]($c.Width / 2), $c.Y + [int]($c.Height / 2)))
                $picture.Dispose()
            }
            Assert-Equal '' $got.LightBox 'the dark color followed into the light theme'
            Assert-Equal '#C42B1C' $got.DarkBox 'the dark color was lost on the way back'
            Assert-Equal '#C42B1C' $got.WindowAccent 'window preview'
            Assert-Equal '#FF00FF' $got.CursorPixel 'the cursor in the terminal preview'
            $saved = Import-PSTermSettings -Root $state.Root
            Assert-Equal '#C42B1C' $saved.uiDarkAccent
            Assert-Equal '#107C10' $saved.uiLightAccent
            Assert-Equal '#FF00FF' $saved.terminalCursor
            Assert-Equal 'Dark' $saved.theme
        }
        finally {
            Save-PSTermSettings -Root $state.Root -Settings $settingsBefore
            $state.Theme = New-PSTermChromeTheme -Mode $settingsBefore.theme -Settings $settingsBefore
            Apply-PSTermTheme -State $state
        }
    }

    Test-Case 'Settings saved from the Terminal page keeps the theme and the lists (the Window page never opened)' {
        $settingsBefore = Import-PSTermSettings -Root $state.Root
        try {
            $start = Import-PSTermSettings -Root $state.Root; $start.theme = 'Light'; $start.pacePaste = 'Serial'; $start.pacePasteLines = 10
            Save-PSTermSettings -Root $state.Root -Settings $start
            Use-Editor { Show-PSTermSettings -State $state -Page Terminal } {
                param($f)
                $all = New-Object System.Collections.ArrayList
                $stack = New-Object System.Collections.Stack; $stack.Push($f)
                while ($stack.Count) { $x = $stack.Pop(); [void]$all.Add($x); foreach ($k in $x.Controls) { $stack.Push($k) } }
                ($all | Where-Object { $_.AccessibleName -eq 'Text color' -and $_ -is [System.Windows.Forms.TextBox] } | Select-Object -First 1).Text = '#FFAA00'
            }
            $saved = Import-PSTermSettings -Root $state.Root
            Assert-Equal 'Light' $saved.theme
            Assert-Equal 'Serial' $saved.pacePaste
            Assert-Equal 10 $saved.pacePasteLines
            Assert-Equal '#FFAA00' $saved.terminalForeground
        }
        finally {
            Save-PSTermSettings -Root $state.Root -Settings $settingsBefore
            $state.Theme = New-PSTermChromeTheme -Mode $settingsBefore.theme -Settings $settingsBefore
            Apply-PSTermTheme -State $state
        }
    }

    Test-Case 'keys set on the Keys page are saved and used; plain Ctrl+letter stays with the terminal' {
        $settingsBefore = Import-PSTermSettings -Root $state.Root
        $snippetFile = Get-PSTermSnippetPath -Root $state.Root
        $hadSnippets = Test-Path -LiteralPath $snippetFile
        $flags = [System.Reflection.BindingFlags]'NonPublic,Instance'
        $press = { param($control, [System.Windows.Forms.Keys]$keys)
            $e = [System.Windows.Forms.KeyEventArgs]::new($keys)
            [void][System.Windows.Forms.Control].GetMethod('OnKeyDown', $flags).Invoke($control, [object[]]@($e)); $e }
        try {
            Use-Editor { Show-PSTermSettings -State $state -Page Keys } {
                param($f)
                $all = New-Object System.Collections.ArrayList
                $stack = New-Object System.Collections.Stack; $stack.Push($f)
                while ($stack.Count) { $x = $stack.Pop(); [void]$all.Add($x); foreach ($k in $x.Controls) { $stack.Push($k) } }
                $boxes = @($all | Where-Object { $_ -is [System.Windows.Forms.TextBox] -and $_.AccessibleName })
                $sidebar = $boxes | Where-Object { $_.AccessibleName -eq 'Show or hide connection list' } | Select-Object -First 1
                [void](& $press $sidebar ([System.Windows.Forms.Keys]'Control, Shift, F9'))
                if ($sidebar.Text -ne 'Ctrl+Shift+F9') { throw "the box shows '$($sidebar.Text)'" }
                $palette = $boxes | Where-Object { $_.AccessibleName -eq 'Command palette' } | Select-Object -First 1
                [void](& $press $palette ([System.Windows.Forms.Keys]::Delete))
                if ($palette.Text) { throw 'Delete did not empty the box' }
                $first = @(Import-PSTermSnippets -Root $state.Root)[0]
                $snippetBox = $boxes | Where-Object { $_.AccessibleName -eq [string]$first.name } | Select-Object -First 1
                [void](& $press $snippetBox ([System.Windows.Forms.Keys]'Alt, F2'))
            }
            $saved = Import-PSTermSettings -Root $state.Root
            Assert-Equal 'Ctrl+Shift+F9' $saved.keyBindings.sidebar
            Assert-Equal '' $saved.keyBindings.palette
            Assert-Equal 1 @($saved.snippetKeys).Count
            $map = Get-PSTermKeyMap -Settings $saved
            $snippetId = @($saved.snippetKeys)[0].id
            Assert-Equal "snippet:$snippetId" $map[[int][System.Windows.Forms.Keys]'Alt, F2']
            Assert-True (@(Import-PSTermSnippets -Root $state.Root) | Where-Object { $_.id -eq $snippetId }) 'the snippet with that key is not kept'
            Assert-True (-not $map.ContainsKey([int][System.Windows.Forms.Keys]'Control, Shift, P')) 'the emptied command still has its key'

            $before = $state.Split.Panel1Collapsed
            $e = New-Object System.Windows.Forms.KeyEventArgs([System.Windows.Forms.Keys]'Control, Shift, F9')
            Invoke-PSTermShortcut -State $state -EventArgs $e
            Assert-True ($e.SuppressKeyPress -and $state.Split.Panel1Collapsed -ne $before) 'the new key did nothing'
            Set-PSTermSidebar -State $state -Visible $true

            # Ctrl+B again, by default: it toggles outside a terminal, and is left to a terminal that has the focus.
            $saved.keyBindings = [pscustomobject]@{}; Save-PSTermSettings -Root $state.Root -Settings $saved; $state.KeyMap = $null
            $term = New-Object PSTerm.Render.TerminalControl
            $state.TabHost.Controls.Add($term)
            try {
                $term.Focus() | Out-Null; Pump 100
                $e = New-Object System.Windows.Forms.KeyEventArgs([System.Windows.Forms.Keys]'Control, B')
                Invoke-PSTermShortcut -State $state -EventArgs $e
                Assert-True (-not $e.SuppressKeyPress) 'Ctrl+B was taken from the terminal'

                # Ctrl+Shift+6 stops a Cisco command: with six or more tabs open it must still reach the device.
                $strip = $state.TabStrip
                $state.TabStrip = [pscustomobject]@{ Count = 9; SelectedIndex = 0 }
                try {
                    $e = New-Object System.Windows.Forms.KeyEventArgs([System.Windows.Forms.Keys]'Control, Shift, D6')
                    Invoke-PSTermShortcut -State $state -EventArgs $e
                    Assert-True (-not $e.SuppressKeyPress -and $state.TabStrip.SelectedIndex -eq 0) 'Ctrl+Shift+6 was taken from the terminal'
                    $e = New-Object System.Windows.Forms.KeyEventArgs([System.Windows.Forms.Keys]'Control, Shift, D3')
                    Invoke-PSTermShortcut -State $state -EventArgs $e
                    Assert-True ($e.SuppressKeyPress -and $state.TabStrip.SelectedIndex -eq 2) 'Ctrl+Shift+3 no longer goes to tab 3'
                }
                finally { $state.TabStrip = $strip }
            }
            finally { $state.TabHost.Controls.Remove($term); $term.Dispose() }
            $state.QuickBox.Focus() | Out-Null; Pump 100
            $e = New-Object System.Windows.Forms.KeyEventArgs([System.Windows.Forms.Keys]'Control, B')
            Invoke-PSTermShortcut -State $state -EventArgs $e
            Assert-True $e.SuppressKeyPress 'Ctrl+B did nothing outside the terminal'
            Set-PSTermSidebar -State $state -Visible $true
        }
        finally {
            Save-PSTermSettings -Root $state.Root -Settings $settingsBefore
            if (-not $hadSnippets) { Remove-Item -LiteralPath $snippetFile -Force -ErrorAction SilentlyContinue }
            $state.KeyMap = $null
        }
    }

    Test-Case 'the color picker keeps the wheel, the numbers and the box in step' {
        $got = @{}
        $t = New-Object System.Windows.Forms.Timer; $t.Interval = 400
        $t.Add_Tick({
            $f = [System.Windows.Forms.Application]::OpenForms | Where-Object { $_.Text -eq 'Probe color' } | Select-Object -First 1
            if (-not $f) { return }
            $t.Stop()
            try {
                $all = New-Object System.Collections.ArrayList
                $stack = New-Object System.Collections.Stack; $stack.Push($f)
                while ($stack.Count) { $x = $stack.Pop(); [void]$all.Add($x); foreach ($k in $x.Controls) { $stack.Push($k) } }
                $box = { param($name) $all | Where-Object { $_.AccessibleName -eq $name -and $_ -is [System.Windows.Forms.TextBox] } | Select-Object -First 1 }
                $wheel = $all | Where-Object { $_ -is [PSTerm.Render.ColorWheel] } | Select-Object -First 1
                $got.Red = (& $box 'Red').Text; $got.Blue = (& $box 'Blue').Text
                $got.Wheel = [PSTerm.Render.TerminalPalette]::ColorToHex($wheel.Color)
                (& $box 'Green').Text = '128'
                $got.Hex = (& $box 'Color as #RRGGBB').Text
                # a click on the wheel: right of the middle is red, at the rim fully saturated
                $point = $wheel.PointOf(0, 0.99)
                $l = [IntPtr](($point.Y -shl 16) -bor $point.X)
                [void][System.Windows.Forms.Control].GetMethod('OnMouseDown', [System.Reflection.BindingFlags]'NonPublic,Instance').Invoke($wheel, [object[]]@([System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::Left, 1, $point.X, $point.Y, 0)))
                $got.Clicked = (& $box 'Color as #RRGGBB').Text
                $f.DialogResult = 'OK'
            }
            catch { $got.Error = $_.ToString(); $f.DialogResult = 'Cancel' }
        }.GetNewClosure())
        $t.Start()
        $got.Result = Show-PSTermColorPicker -State $state -Title 'Probe color' -Value '#204060'
        $t.Dispose()
        Assert-True (-not $got.ContainsKey('Error')) "$($got['Error'])"
        Assert-Equal '32' $got.Red; Assert-Equal '96' $got.Blue
        Assert-Equal '#204060' $got.Wheel
        Assert-Equal '#208060' $got.Hex
        Assert-True ($got.Clicked -match '^#8[0-9A-F]0[0-9A-F]0[0-9A-F]$') "clicked: $($got.Clicked)"
        Assert-Equal $got.Clicked $got.Result
    }

    Test-Case 'the More menu can be closed and opened again, and the toolbar survives a window narrower than itself' {
        $oldWidth = $form.Width
        $flags = [System.Reflection.BindingFlags]'NonPublic,Instance'
        try {
            $form.Width = 520; Pump 250
            Assert-True ($state.Ribbon.HiddenCount -gt 0) 'nothing in More'
            foreach ($i in 1..3) {
                [void][PSTerm.Render.RibbonBar].GetMethod('ShowMoreMenu', $flags).Invoke($state.Ribbon, @())
                Pump 150
                $menu = [PSTerm.Render.RibbonBar].GetField('_moreMenu', $flags).GetValue($state.Ribbon)
                Assert-True $menu.Visible "the menu did not open ($i)"
                $menu.Close()          # disposing the menu while it closed threw "disposed object" here
                Pump 150
            }
        }
        finally { $form.Width = $oldWidth; Pump 200 }
    }

    Test-Case 'dragging the bar beside the session list moves it once, and remembers the width' {
        $split = $state.Split
        $before = $split.SplitterDistance
        $pendingBefore = $state.PendingSidebarWidth
        $flags = [System.Reflection.BindingFlags]'NonPublic,Instance'
        $mouse = { param($method, $x) [void][System.Windows.Forms.Control].GetMethod($method, $flags).Invoke($split, [object[]]@([System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::Left, 1, $x, 50, 0))) }
        try {
            $from = $split.SplitterDistance + 1
            & $mouse 'OnMouseDown' $from
            Assert-True $split.Dragging 'the drag did not start'
            & $mouse 'OnMouseMove' ($from + 60)
            Assert-Equal $before $split.SplitterDistance 'the panels moved before the button was let go'
            & $mouse 'OnMouseUp' ($from + 60)
            Pump 100
            Assert-True (-not $split.Dragging) 'still dragging'
            Assert-Equal ($before + 60) $split.SplitterDistance
            Assert-True ($state.PendingSidebarWidth -ne $pendingBefore) 'the new width was not noted'
        }
        finally { $split.SplitterDistance = $before; Pump 100 }
    }

    Test-Case 'switching the profile folder while running takes the list along, and switching back finds the old one' {
        Reset-Store
        [void](Add-TestProfile 'stays' '' '10.0.0.1')
        Save-PSTermProfiles -Root $state.Root -Store $state.Store
        $elsewhere = Join-Path $state.Root 'moved'
        try {
            Switch-PSTermProfileFolder -State $state -Folder $elsewhere -Copy
            Assert-Equal $elsewhere (Get-PSTermProfileFolder -Root $state.Root)
            Assert-Equal 'stays' (@($state.Store.profiles | ForEach-Object { $_.name }) -join ',')
            [void](Add-TestProfile 'only-there' '' '10.0.0.2')
            Save-PSTermProfiles -Root $state.Root -Store $state.Store
            Switch-PSTermProfileFolder -State $state -Folder ''
            Assert-Equal 'stays' (@($state.Store.profiles | ForEach-Object { $_.name }) -join ',')
        }
        finally { Set-PSTermProfileFolder -Root $state.Root }
    }

    Test-Case 'a connection in a trusting folder is opened without the host key check' {
        Add-TrustingFolder
        $p = Add-TestProfile 'sw1' 'Lab' '127.0.0.1'; $p.ssh.port = 9
        $tab = New-PSTermSessionTab -State $state -Profile $p
        try {
            Assert-True ($null -eq $tab.Probe) 'the host key was checked and would have been asked about'
            Assert-True (-not $p.ssh.autoAcceptHostKey) 'the saved connection was changed'
        }
        finally { Close-PSTermTab -State $state -Index ($state.Tabs.Count - 1) -Force; Pump 200 }
    }

    Test-Case 'the toolbar has a Plugins button that opens the plugin window' {
        $item = $state.Ribbon.Find('plugins')
        Assert-True ($null -ne $item) 'there is no Plugins button'
        Assert-True ($item.Group -eq 'Automation') "it is in the group '$($item.Group)'"
    }
    Test-Case 'the settings dialog opens and offers the paste block sizes (and no sentence about testing)' {
        $seen = @{ Text = ''; Items = @(); Ticks = 0 }
        $t = New-Object System.Windows.Forms.Timer; $t.Interval = 250
        # A modal dialog blocks this script, so a timer has to be the one to close it - and it has to
        # close it whatever happens, or the whole run waits for ever.
        $t.Add_Tick({
            $seen.Ticks++
            $f = [System.Windows.Forms.Application]::OpenForms | Where-Object { $_.Text -eq 'Settings' } | Select-Object -First 1
            try {
                if ($f) {
                    $seen.Text = $f.Text
                    $stack = New-Object System.Collections.Stack; $stack.Push($f)
                    while ($stack.Count) { $c = $stack.Pop(); if ($c -is [PSTerm.Render.ThemedComboBox]) { $seen.Items += ,@($c.Items | ForEach-Object { [string]$_ }) }; foreach ($k in $c.Controls) { $stack.Push($k) } }
                }
            }
            finally {
                if ($f -or $seen.Ticks -gt 40) {
                    $t.Stop()
                    foreach ($other in @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form })) { try { $other.Close() } catch { } }
                }
            }
        }.GetNewClosure())
        $t.Start(); Show-PSTermSettings -State $state; $t.Dispose()
        Assert-Equal 'Settings' $seen.Text 'the dialog did not open'
        $flat = @($seen.Items | ForEach-Object { $_ -join '|' })
        Assert-True ($flat -contains 'Line by line|5 lines at a time|10 lines at a time|20 lines at a time|50 lines at a time') "combos: $($flat -join ' // ')"
        $src = [System.IO.File]::ReadAllText((Join-Path $root 'src\Ui\Tools.ps1'))
        Assert-True ($src -notmatch 'Catalyst switches this was tried on') 'the tooltip still talks about testing'
    }
    Test-Case 'credentials can be managed with no connection open, and there is no Copy button' {
        while ($state.Tabs.Count -gt 0) { Close-PSTermTab -State $state -Index 0 -Force }
        Update-PSTermStatus -State $state
        Assert-True ($state.Ribbon.Find('creds').Enabled) 'the Credentials button is dimmed without a connection'
        Assert-True ($null -eq $state.Ribbon.Find('copy')) 'the Copy button is still on the toolbar'
        # the menu itself: send entries are dimmed, Manage credentials is not
        Reset-Store
        [void](Set-PSTermCredential -Store $state.Store -Root $sandbox -Name 'Lab enable' -Secret 'x')
        $menuShown = $null
        $null = $state.Ribbon
        $m = New-PSTermMenu -Theme $state.Theme
        $item = $m.Items.Add('Manage credentials')
        Assert-True $item.Enabled 'the manage entry is dimmed'
        $m.Dispose()
    }
    Test-Case 'saving a credential twice in the manager updates it instead of adding a second one' {
        Reset-Store
        $seen = @{ Ticks = 0; Found = $false; Error = '' }
        $t = New-Object System.Windows.Forms.Timer; $t.Interval = 250
        $t.Add_Tick({
            $seen.Ticks++
            $f = [System.Windows.Forms.Application]::OpenForms | Where-Object { $_.Text -eq 'Credentials' } | Select-Object -First 1
            try {
                if ($f) {
                    $seen.Found = $true
                    $boxes = New-Object System.Collections.ArrayList; $buttons = @{}
                    $stack = New-Object System.Collections.Stack; $stack.Push($f)
                    while ($stack.Count) {
                        $c = $stack.Pop()
                        if ($c -is [System.Windows.Forms.TextBox]) { [void]$boxes.Add($c) }
                        if ($c -is [System.Windows.Forms.Button]) { $buttons[$c.Text] = $c }
                        foreach ($k in $c.Controls) { $stack.Push($k) }
                    }
                    $ordered = @($boxes | Sort-Object { $_.PointToScreen([System.Drawing.Point]::Empty).Y })
                    $ordered[0].Text = 'one'; $ordered[2].Text = 'secret-1'
                    $buttons['Save'].PerformClick()
                    $ordered[0].Text = 'two'
                    $buttons['Save'].PerformClick()
                }
            }
            catch { $seen.Error = "$_" }
            finally {
                if ($f -or $seen.Ticks -gt 40) {
                    $t.Stop()
                    foreach ($other in @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form })) { try { $other.Close() } catch { } }
                }
            }
        }.GetNewClosure())
        $t.Start(); Show-PSTermCredentialManager -State $state; $t.Dispose()
        Assert-True $seen.Found 'the credential manager did not open'
        Assert-True ($seen.Error -eq '') "the dialog code failed: $($seen.Error)"
        $creds = @($state.Store.credentials)
        Assert-Equal 1 $creds.Count "there are $($creds.Count) credentials"
        Assert-Equal 'two' ([string]$creds[0].name) 'the second save did not update the first'
    }
    Test-Case 'the toolbar has a Snippets button, and the snippet manager saves, updates and deletes' {
        Assert-True ($null -ne $state.Ribbon.Find('snippets')) 'there is no Snippets button'
        $file = Get-PSTermSnippetPath -Root $sandbox
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
        $seen = @{ Ticks = 0; Found = $false; Error = '' }
        $t = New-Object System.Windows.Forms.Timer; $t.Interval = 250
        $t.Add_Tick({
            $seen.Ticks++
            $f = [System.Windows.Forms.Application]::OpenForms | Where-Object { $_.Text -eq 'Snippets' } | Select-Object -First 1
            try {
                if ($f) {
                    $seen.Found = $true
                    $boxes = New-Object System.Collections.ArrayList; $buttons = @{}
                    $stack = New-Object System.Collections.Stack; $stack.Push($f)
                    while ($stack.Count) {
                        $c = $stack.Pop()
                        if ($c -is [System.Windows.Forms.TextBox]) { [void]$boxes.Add($c) }
                        if ($c -is [System.Windows.Forms.Button]) { $buttons[$c.Text] = $c }
                        foreach ($k in $c.Controls) { $stack.Push($k) }
                    }
                    $ordered = @($boxes | Sort-Object { $_.PointToScreen([System.Drawing.Point]::Empty).Y })
                    $buttons['New'].PerformClick()
                    $ordered[0].Text = 'my block'; $ordered[1].Text = "hostname {{h}}`r`ninterface Vlan1"
                    $buttons['Save'].PerformClick()
                    $ordered[0].Text = 'my block v2'
                    $buttons['Save'].PerformClick()
                }
            }
            catch { $seen.Error = "$_" }
            finally {
                if ($f -or $seen.Ticks -gt 40) {
                    $t.Stop()
                    foreach ($other in @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form })) { try { $other.Close() } catch { } }
                }
            }
        }.GetNewClosure())
        $t.Start(); Show-PSTermSnippetManager -State $state; $t.Dispose()
        Assert-True $seen.Found 'the snippet manager did not open'
        Assert-True ($seen.Error -eq '') "the dialog code failed: $($seen.Error)"
        $saved = @(Import-PSTermSnippets -Root $sandbox)
        Assert-Equal 1 @($saved | Where-Object { $_.name -like 'my block*' }).Count 'saving twice made a copy'
        $mine = $saved | Where-Object { $_.name -like 'my block*' } | Select-Object -First 1
        Assert-Equal 'my block v2' $mine.name 'the second save did not update the first'
        Assert-Equal "hostname {{h}}`ninterface Vlan1" $mine.text
    }
    # The Enter key as a window gets it: the button with the keyboard, or else the window's own, answers it.
    function Send-EnterTo {
        param($Window)
        [void][System.Windows.Forms.Form].GetMethod('ProcessDialogKey', [System.Reflection.BindingFlags]'NonPublic,Instance').Invoke($Window, [object[]]@([System.Windows.Forms.Keys]::Enter))
    }
    function Get-EveryControl {
        param($Root)
        $stack = New-Object System.Collections.Stack; $stack.Push($Root)
        while ($stack.Count) { $c = $stack.Pop(); $c; foreach ($k in $c.Controls) { $stack.Push($k) } }
    }
    function Use-Window {
        # The window $Open shows is modal. A timer runs one of $Steps at each tick, in it: a click that closes a window
        # takes effect only after the step, so what it did is looked at in the next one. Every question PSTerm asks
        # meanwhile is answered from $global:PSTermTestAsk, and what is still open at the end is closed, so nothing
        # ever waits for a person.
        param([scriptblock]$Open, [scriptblock[]]$Steps)
        $seen = @{ Ticks = 0; Step = 0; Window = $null; Error = $null; Forced = $false }
        $global:PSTermTestAsk = @{ Answer = 'Yes'; Questions = New-Object System.Collections.ArrayList }
        $real = ${function:Show-PSTermMessage}
        ${function:script:Show-PSTermMessage} = {
            param($Theme, $Owner, $Title, [string]$Message, $Buttons, $Level, $YesText, $NoText, [switch]$Monospace)
            [void]$global:PSTermTestAsk.Questions.Add($Message); $global:PSTermTestAsk.Answer
        }
        $t = New-Object System.Windows.Forms.Timer; $t.Interval = 300
        $t.Add_Tick({
            $seen.Ticks++
            if (-not $seen.Window) {
                $seen.Window = @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form -and $_.Visible }) | Select-Object -Last 1
                if (-not $seen.Window -and $seen.Ticks -le 40) { return }
            }
            if ($seen.Window -and $seen.Step -lt $Steps.Count -and -not $seen.Error) {
                $step = $Steps[$seen.Step]
                $seen.Step++
                try { & $step $seen.Window } catch { $seen.Error = "$_" }
                return
            }
            $seen.Forced = $true
            $global:PSTermTestAsk.Answer = 'Yes'
            foreach ($other in @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_ -ne $form })) { try { $other.Close() } catch { } }
        })     # not a closure: the helpers above must be reachable from the tick, and this frame is still there
        try { $t.Start(); & $Open }
        finally {
            $t.Stop(); $t.Dispose()
            ${function:script:Show-PSTermMessage} = $real
            Remove-Variable -Name PSTermTestAsk -Scope Global
        }
        if ($seen.Error) { throw $seen.Error }
        Assert-True ($null -ne $seen.Window) 'the window did not open'
        Assert-Equal $Steps.Count $seen.Step 'the window closed before the test was through with it'
        $seen
    }
    function Get-ManagerParts {
        # The text boxes of a manager window from the top down, and its buttons by their text.
        param($Window)
        $all = @(Get-EveryControl $Window)
        $button = @{}; foreach ($b in $all | Where-Object { $_ -is [System.Windows.Forms.Button] }) { $button[$b.Text] = $b }
        @{ Boxes = @($all | Where-Object { $_ -is [System.Windows.Forms.TextBox] } | Sort-Object { $_.PointToScreen([System.Drawing.Point]::Empty).Y }); Button = $button }
    }

    Test-Case 'Enter on the unknown host key dialog does not trust the key' {
        $got = @{}
        $seen = Use-Window {
            $got.Result = Show-PSTermHostKeyDialog -State $state -HostName 'lab-sw1' -Keys @([pscustomobject]@{ KeyType = 'ED25519'; Fingerprint = 'SHA256:made-up' })
        } {
            param($f)
            $got.Accept = $f.AcceptButton
            $got.Focused = [string]$f.ActiveControl.Text
            Send-EnterTo $f
        }
        Assert-True ($null -eq $got.Accept) 'the dialog has a button that Enter presses from anywhere'
        Assert-Equal 'Cancel' $got.Focused 'the keyboard does not start on Cancel'
        Assert-True (-not $seen.Forced) 'Enter did nothing'
        Assert-Equal 'Reject' $got.Result
    }
    Test-Case 'Enter on a yes/no question answers No, whatever it asks' {
        foreach ($level in 'Info', 'Warning', 'Danger') {
            $got = @{ Ticks = 0; Forced = $false }
            $t = New-Object System.Windows.Forms.Timer; $t.Interval = 300
            $t.Add_Tick({
                $got.Ticks++
                $f = @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_.Text -eq 'Question under test' }) | Select-Object -First 1
                if (-not $f) { return }
                if ($got.Ticks -lt 4) {
                    $got.Focused = [string]$f.ActiveControl.Text
                    $got.Accept = [string]$f.AcceptButton.Text
                    Send-EnterTo $f
                }
                else { $got.Forced = $true; $f.Close() }
            })
            try { $t.Start(); $got.Answer = Show-PSTermMessage -Theme $state.Theme -Owner $form -Title 'Question under test' -Message 'Trust it and continue connecting?' -Buttons YesNo -Level $level }
            finally { $t.Stop(); $t.Dispose() }
            Assert-True (-not $got.Forced) "$level`: Enter did nothing"
            Assert-Equal 'No' $got.Focused "$level`: the keyboard does not start on No"
            Assert-Equal 'No' $got.Accept "$level`: the question does not name No as what Enter presses"
            Assert-Equal 'No' $got.Answer "$level`: Enter did not answer No"
        }
    }
    function Get-ButtonRow {
        # The row the button reading $Ending stands in: how it reads from left to right, and the order Tab takes.
        param($Window, [string]$Ending)
        $last = @(Get-EveryControl $Window | Where-Object { $_ -is [System.Windows.Forms.Button] -and $_.Text -eq $Ending }) | Select-Object -First 1
        $row = @($last.Parent.Controls | Where-Object { $_ -is [System.Windows.Forms.Button] })
        [pscustomobject]@{
            Seen = @($row | Sort-Object Left | ForEach-Object { $_.Text }) -join ', '
            Tab  = @($row | Sort-Object TabIndex | ForEach-Object { $_.Text }) -join ', '
        }
    }
    Test-Case 'a dialog has the button that does it on the left and Cancel on the right, and Tab follows' {
        $got = @{}
        [void](Use-Window {
            $shell = New-PSTermDialogShell -State $state -Title 'Order under test' -OkText 'Do it'
            $more = New-Object System.Windows.Forms.Button; $more.Text = 'Reset'
            $shell.Flow.Controls.Add($more)
            [void](Show-PSTermDialogShell -Shell $shell -State $state)
        } {
            param($f)
            $got.Shell = Get-ButtonRow $f 'Cancel'
            $got.Enter = $f.AcceptButton.Text; $got.Escape = $f.CancelButton.Text
            $f.Close()
        })
        Assert-Equal 'Reset, Do it, Cancel' $got.Shell.Seen 'shell, seen'
        Assert-Equal 'Reset, Do it, Cancel' $got.Shell.Tab 'shell, Tab'
        Assert-Equal 'Do it' $got.Enter
        Assert-Equal 'Cancel' $got.Escape

        $ask = ${function:Show-PSTermMessage}     # the real one: Use-Window answers questions for itself
        [void](Use-Window { [void](& $ask -Theme $state.Theme -Owner $form -Title 'Order under test' -Message 'Delete it?' -Buttons YesNo -YesText 'Delete' -NoText 'Keep') } {
            param($f)
            $got.Message = Get-ButtonRow $f 'Keep'
            $f.Close()
        })
        Assert-Equal 'Delete, Keep' $got.Message.Seen 'message, seen'
        Assert-Equal 'Delete, Keep' $got.Message.Tab 'message, Tab'

        Reset-Store
        $saved = Add-TestProfile 'order-sw1'
        [void](Use-Window { Invoke-PSTermEditProfile -State $state -Profile $saved } {
            param($f)
            $got.Editor = Get-ButtonRow $f 'Cancel'
            $f.CancelButton.PerformClick()
        })
        Assert-Equal 'Save, Cancel' $got.Editor.Seen 'editor, seen'
        Assert-Equal 'Save, Cancel' $got.Editor.Tab 'editor, Tab'
    }
    Test-Case 'a Windows contrast theme takes the system colors, and nothing changes without one' {
        $before = $env:PSTERM_HIGH_CONTRAST
        try {
            $env:PSTERM_HIGH_CONTRAST = '0'
            $normal = New-PSTermChromeTheme -Mode Light
            Assert-True (-not $normal.HighContrast) 'contrast theme without one'
            Assert-Equal $normal.Text.ToArgb() $normal.SelectionText.ToArgb() 'text on a selected row changed'

            $env:PSTERM_HIGH_CONTRAST = '1'
            $system = New-PSTermChromeTheme -Mode Dark
            Assert-True $system.HighContrast 'the contrast theme was not taken'
            foreach ($pair in @(@('Surface', 'Window'), @('Background', 'Control'), @('Text', 'WindowText'), @('Selection', 'Highlight'), @('SelectionText', 'HighlightText'), @('TextDisabled', 'GrayText'))) {
                Assert-Equal ([System.Drawing.SystemColors]::($pair[1]).ToArgb()) $system.($pair[0]).ToArgb() $pair[0]
            }
            $made = New-PSTermContrastTheme -Colors @{ Window = [System.Drawing.Color]::Black; WindowText = [System.Drawing.Color]::White; Highlight = [System.Drawing.Color]::Aqua; HighlightText = [System.Drawing.Color]::Black }
            $controls = New-PSTermControlTheme -Theme $made
            Assert-Equal 'Dark' $made.Mode
            Assert-True $controls.IsHighContrast 'the controls do not know'
            Assert-Equal ([System.Drawing.Color]::Black.ToArgb()) $controls.OnSelection.ToArgb() 'text on the selection'
            Assert-Equal ([System.Drawing.Color]::White.ToArgb()) $controls.ControlOutline.ToArgb() 'outlines'
        }
        finally { $env:PSTERM_HIGH_CONTRAST = $before }
    }
    Test-Case 'the light theme outlines buttons, drop-downs and text boxes at 3:1' {
        $ratio = {
            param($One, $Two)
            $light = foreach ($c in $One, $Two) {
                $parts = foreach ($v in $c.R, $c.G, $c.B) { $s = $v / 255.0; if ($s -le 0.04045) { $s / 12.92 } else { [Math]::Pow(($s + 0.055) / 1.055, 2.4) } }
                0.2126 * $parts[0] + 0.7152 * $parts[1] + 0.0722 * $parts[2]
            }
            ([Math]::Max($light[0], $light[1]) + 0.05) / ([Math]::Min($light[0], $light[1]) + 0.05)
        }
        $before = $env:PSTERM_HIGH_CONTRAST
        $box = New-Object System.Windows.Forms.TextBox
        try {
            $env:PSTERM_HIGH_CONTRAST = '0'
            $light = New-PSTermChromeTheme -Mode Light
            $line = (New-PSTermControlTheme -Theme $light).ControlOutline
            foreach ($behind in 'Background', 'Surface') {
                $r = & $ratio $line $light.$behind
                Assert-True ($r -ge 3) "outline against $behind is $r"
            }
            Set-PSTermFormTheme -Control $box -Theme $light
            Assert-Equal $line.ToArgb() ([PSTerm.Render.TextBoxOutlines]::LineOf($box)).ToArgb() 'text box'
            $dark = New-PSTermChromeTheme -Mode Dark
            Assert-Equal $dark.Border.ToArgb() (New-PSTermControlTheme -Theme $dark).ControlOutline.ToArgb() 'the dark outlines changed'
            Set-PSTermFormTheme -Control $box -Theme $dark
            Assert-Equal $dark.Border.ToArgb() ([PSTerm.Render.TextBoxOutlines]::LineOf($box)).ToArgb() 'a dark text box is not outlined like a dark drop-down'
        }
        finally { $box.Dispose(); $env:PSTERM_HIGH_CONTRAST = $before }
    }
    Test-Case 'Enter in the credential manager saves the entry, and what is not saved is not dropped without a question' {
        Reset-Store
        $got = @{}
        $seen = Use-Window { Show-PSTermCredentialManager -State $state } {
            param($f)
            $p = Get-ManagerParts $f
            $p.Boxes[0].Text = 'one'; $p.Boxes[2].Text = 'secret-1'
            [void]$p.Boxes[2].Focus()
            Send-EnterTo $f
        }, {
            param($f)
            $p = Get-ManagerParts $f
            $got.OpenAfterEnter = $f.Visible
            $got.Saved = @($state.Store.credentials | Where-Object { $_.name -eq 'one' }).Count
            $got.AskedAfterSave = $global:PSTermTestAsk.Questions.Count
            $global:PSTermTestAsk.Answer = 'No'     # keep editing
            $p.Boxes[0].Text = 'changed'
            $p.Button['New'].PerformClick()
            $got.NameAfterNew = $p.Boxes[0].Text
            $p.Button['Close'].PerformClick()
        }, {
            param($f)
            $p = Get-ManagerParts $f
            $got.OpenAfterClose = $f.Visible
            $got.Questions = $global:PSTermTestAsk.Questions.Count
            $global:PSTermTestAsk.Answer = 'Yes'    # discard
            $p.Button['Close'].PerformClick()
        }
        Assert-True $got.OpenAfterEnter 'Enter closed the manager'
        Assert-Equal 1 $got.Saved 'Enter did not save'
        Assert-Equal 0 $got.AskedAfterSave 'a question although everything was saved'
        Assert-Equal 'changed' $got.NameAfterNew 'New dropped the change'
        Assert-True $got.OpenAfterClose 'closed although the answer was to keep editing'
        Assert-Equal 2 $got.Questions 'New and Close did not both ask'
        Assert-True (-not $seen.Forced) 'Discard did not close'
        Assert-Equal 'one' ([string]@($state.Store.credentials)[0].name) 'the discarded change was saved'
    }
    Test-Case 'the snippet manager saves on Enter and asks before it drops what is not saved' {
        $file = Get-PSTermSnippetPath -Root $sandbox
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
        $got = @{}
        $seen = Use-Window { Show-PSTermSnippetManager -State $state } {
            param($f)
            $p = Get-ManagerParts $f
            $p.Button['New'].PerformClick()
            $p.Boxes[0].Text = 'kept'; $p.Boxes[1].Text = 'show clock'
            [void]$p.Boxes[0].Focus()
            Send-EnterTo $f
        }, {
            param($f)
            $p = Get-ManagerParts $f
            $got.OpenAfterEnter = $f.Visible
            $global:PSTermTestAsk.Answer = 'No'
            $p.Boxes[1].Text = 'show version'
            $p.Button['Close'].PerformClick()
        }, {
            param($f)
            $p = Get-ManagerParts $f
            $got.OpenAfterClose = $f.Visible
            $got.Questions = $global:PSTermTestAsk.Questions.Count
            $global:PSTermTestAsk.Answer = 'Yes'
            $p.Button['Close'].PerformClick()
        }
        Assert-True $got.OpenAfterEnter 'Enter closed the manager'
        Assert-True $got.OpenAfterClose 'closed although the answer was to keep editing'
        Assert-Equal 1 $got.Questions
        Assert-True (-not $seen.Forced) 'Discard did not close'
        $mine = @(Import-PSTermSnippets -Root $sandbox | Where-Object { $_.name -eq 'kept' })
        Assert-Equal 1 $mine.Count 'Enter did not save'
        Assert-Equal 'show clock' $mine[0].text 'the discarded change was saved'
    }
    Test-Case 'the editor refuses what it cannot use, and shows the page it is on' {
        $cases = @(
            @{ Name = 'a serial line without a port'; Page = 0; Says = 'Serial port: choose'
               Set = { param($f) (Find-Field $f 'Type').SelectedItem = 'Serial'; (Find-Field $f 'Serial port').Text = '' } }
            @{ Name = 'a keep-alive that is no number'; Page = 0; Says = 'Keep-alive'
               Set = { param($f) (Find-Field $f 'Host').Text = 'lab-sw1'; (Find-Field $f 'Keep-alive (s)').Text = 'abc' } }
            @{ Name = 'scrollback lines such as 50k'; Page = 3; Says = 'Scrollback lines'
               Set = { param($f) (Find-Field $f 'Host').Text = 'lab-sw1'; $strip.SelectedIndex = 3; (Find-Field $f 'Scrollback lines').Text = '50k'; $strip.SelectedIndex = 0 } }
            @{ Name = 'a font size out of range'; Page = 3; Says = 'Font size'
               Set = { param($f) (Find-Field $f 'Host').Text = 'lab-sw1'; $strip.SelectedIndex = 3; (Find-Field $f 'Font size').Text = '500'; $strip.SelectedIndex = 0 } }
        )
        foreach ($case in $cases) {
            Reset-Store
            $got = @{}
            $seen = Use-Window { [void](Invoke-PSTermNewConnection -State $state) } {
                param($f)
                $strip = @(Get-EveryControl $f | Where-Object { $_ -is [PSTerm.Render.TabStrip] })[0]
                (Find-Field $f 'Name').Text = 'checked'
                & $case.Set $f
                $f.AcceptButton.PerformClick()
            }, {
                param($f)
                $got.Open = $f.Visible
                $got.Page = @(Get-EveryControl $f | Where-Object { $_ -is [PSTerm.Render.TabStrip] })[0].SelectedIndex
                $got.Said = [string]($global:PSTermTestAsk.Questions -join ' | ')
            }
            Assert-True $got.Open "$($case.Name): the editor closed"
            Assert-True ($got.Said -like "*$($case.Says)*") "$($case.Name): said '$($got.Said)'"
            Assert-Equal $case.Page $got.Page "$($case.Name): the wrong page"
            Assert-Equal 0 @($state.Store.profiles).Count "$($case.Name): it was saved"
        }
    }

    Test-Case 'hovering a menu item with a tooltip raises no error' {
        $m = New-PSTermMenu -Theme $state.Theme
        $item = $m.Items.Add('Entry'); $item.ToolTipText = 'A tip'
        $flags = [System.Reflection.BindingFlags]'NonPublic,Instance'
        foreach ($name in 'OnMouseEnter', 'OnMouseLeave') {
            [void]$item.GetType().GetMethod($name, $flags).Invoke($item, @([EventArgs]::Empty))
        }
        $m.Dispose()
    }
    Test-Case 'a menu item''s tooltip is the application''s own, not the system one' {
        $m = New-PSTermMenu -Theme $state.Theme
        Assert-True (-not $m.ShowItemToolTips) 'the system tooltip is still on for menus'
        $m.Dispose()
    }

    Write-Host "`nPlugin window" -ForegroundColor Yellow

    $fixtureDir = Join-Path $PSScriptRoot 'Fixtures\ios'
    function New-PluginDialog {
        param([string]$FailFor = '')
        Reset-Store
        $state.DetectedPorts = @()
        [void](Add-TestProfile -Name 'lab-core' -Folder 'Lab' -HostName '192.168.77.1')
        [void](Add-TestProfile -Name 'lab-edge' -Folder 'Lab' -HostName '192.168.77.2')
        $dlg = New-PSTermPluginDialog -State $state -SessionFactory (New-FakeSwitchFactoryText -FixtureDir $fixtureDir -FailFor $FailFor)
        $dlg.Form.Owner = $form
        $dlg.Form.Show()
        Pump 300
        $dlg
    }
    function Close-PluginDialog { param($Dlg) $Dlg.Timer.Stop(); $Dlg.Form.Close(); $Dlg.Form.Dispose(); $Dlg.Shell.Tips.Dispose() }
    function Select-Plugin { param($Dlg, [string]$Title)
        $i = -1; for ($k = 0; $k -lt $Dlg.PluginList.Items.Count; $k++) { if ([string]$Dlg.PluginList.Items[$k] -like "$Title*") { $i = $k } }
        Assert-True ($i -ge 0) "no plugin '$Title' in the list"
        $Dlg.PluginList.SelectedIndex = $i; Pump 150
    }
    function Wait-PluginRun { param($Dlg)
        Assert-True (Wait-Until { $Dlg.State.Run -and $Dlg.State.Run.Done -and $Dlg.RunButton.Enabled } 30000) "the run did not finish (status: '$($Dlg.Status.Text)'; run: $(if ($Dlg.State.Run) { 'started, done=' + $Dlg.State.Run.Done } else { 'never started' }))"
        Pump 200
    }

    Test-Case 'the window lists the built-in plugins and builds the form from the script' {
        $dlg = New-PluginDialog
        try {
            Assert-True ($dlg.PluginList.Items.Count -ge 5) "only $($dlg.PluginList.Items.Count) plugins"
            Select-Plugin $dlg 'Interface health'
            Assert-True ($dlg.State.Fields.ContainsKey('MinErrors') -and $dlg.State.Fields.ContainsKey('OnlyProblems')) "fields: $($dlg.State.Fields.Keys -join ', ')"
            Assert-Equal 'Lab|lab-core|lab-edge' (@($dlg.TargetList.Items | ForEach-Object { "$_" }) -join '|')
            Assert-True ($dlg.TargetList.Items[0].IsHeader -and -not $dlg.TargetList.Items[1].IsHeader) 'the folder is not a heading'
        }
        finally { Close-PluginDialog $dlg }
    }
    Test-Case 'the window follows the theme: muted text stays muted, lists and grid use the theme colors, it fits the screen' {
        $dlg = New-PluginDialog
        try {
            $theme = $state.Theme
            Set-PSTermFormTheme -Control $dlg.Form -Theme $theme    # what showing the dialog does
            Assert-True ($dlg.Status.ForeColor.ToArgb() -eq $theme.TextMuted.ToArgb()) 'the status line lost its muted color'
            Assert-Equal 'OwnerDrawFixed' ([string]$dlg.PluginList.DrawMode) 'the plugin list is drawn by the system (blue highlight)'
            Assert-Equal 'OwnerDrawFixed' ([string]$dlg.TargetList.DrawMode) 'the device list is drawn by the system (blue highlight)'
            Assert-True ($dlg.Grid.BackgroundColor.ToArgb() -eq $theme.Surface.ToArgb()) 'grid background'
            $buffered = [System.Windows.Forms.DataGridView].GetProperty('DoubleBuffered', [System.Reflection.BindingFlags]'NonPublic,Instance').GetValue($dlg.Grid, $null)
            Assert-True $buffered 'the results table is not double-buffered (scrolling flickers)'
            Assert-True ($dlg.Grid.ColumnHeadersDefaultCellStyle.BackColor.ToArgb() -eq $theme.Field.ToArgb()) 'grid header color'
            $area = [System.Windows.Forms.Screen]::FromControl($form).WorkingArea
            Assert-True ($dlg.Form.Width -le $area.Width -and $dlg.Form.Height -le $area.Height) "window $($dlg.Form.Width)x$($dlg.Form.Height) is larger than the screen $($area.Width)x$($area.Height)"
        }
        finally { Close-PluginDialog $dlg }
    }
    function Get-DeviceRows { param($Dlg) @($Dlg.TargetList.Items | ForEach-Object { $(if ($_.IsHeader) { "[$_]" } else { "$_" }) }) -join '|' }
    function Click-DeviceRow { param($Dlg, [int]$Index)
        $r = $Dlg.TargetList.GetItemRectangle($Index)
        $at = (($r.Top + [int]($r.Height / 2)) -shl 16) -bor ($r.Left + 20)
        [void][T.W]::SendMessage($Dlg.TargetList.Handle, 0x201, [IntPtr]1, [IntPtr]$at)
        Pump 100
    }

    Test-Case 'devices are listed by name under folder headings; the filter reads names and addresses, a heading picks its devices' {
        $dlg = New-PluginDialog
        try {
            Reset-Store
            [void](Add-TestProfile -Name 'lonely' -HostName '10.9.9.9')
            [void](Add-TestProfile -Name 'D-KLM-1' -Folder 'Cloud/Acme-KLM/Site A' -HostName '10.1.0.1')
            [void](Add-TestProfile -Name 'X-QR-2' -Folder 'Cloud/Acme-KLM/Site A' -HostName '10.1.0.2')
            [void](Add-TestProfile -Name 'Y-klm-3' -Folder 'Cloud/Acme-KLM/Site B' -HostName '10.2.0.3')
            $dlg.Filter.Focus() | Out-Null
            $dlg.Filter.Text = 'x'; $dlg.Filter.Text = ''; Pump 100
            $all = 'lonely|[Cloud/Acme-KLM/Site A]|D-KLM-1|X-QR-2|[Cloud/Acme-KLM/Site B]|Y-klm-3'
            Assert-Equal $all (Get-DeviceRows $dlg)
            $dlg.Filter.Text = 'klm'; Pump 100
            Assert-Equal '[Cloud/Acme-KLM/Site A]|D-KLM-1|[Cloud/Acme-KLM/Site B]|Y-klm-3' (Get-DeviceRows $dlg) 'a word in a folder name showed the whole folder'
            $dlg.Filter.Text = '10.2.'; Pump 100
            Assert-Equal '[Cloud/Acme-KLM/Site B]|Y-klm-3' (Get-DeviceRows $dlg) 'by address'
            $dlg.Filter.Text = ''; Pump 100

            Click-DeviceRow $dlg 1
            Assert-Equal 2 $dlg.State.Selected.Count 'the heading did not pick its two devices'
            Assert-True ($dlg.TargetList.GetSelected(2) -and $dlg.TargetList.GetSelected(3) -and -not $dlg.TargetList.GetSelected(5)) 'the wrong rows are marked'
            Click-DeviceRow $dlg 4
            Assert-Equal 3 $dlg.State.Selected.Count 'a second folder'
            Click-DeviceRow $dlg 1
            Assert-Equal 1 $dlg.State.Selected.Count 'the heading did not unpick its devices'
            # what is picked stays picked while the filter hides it
            $dlg.Filter.Text = 'lonely'; Pump 100
            $dlg.TargetList.SetSelected(0, $true); Pump 100
            $dlg.Filter.Text = ''; Pump 100
            Assert-Equal 2 $dlg.State.Selected.Count
            Assert-True ($dlg.TargetList.GetSelected(0) -and $dlg.TargetList.GetSelected(5)) 'the marks were lost'

            # the arrow keys pass over the headings
            $dlg.PickNone.PerformClick(); Pump 100
            $key = { param($code) [void][T.W]::SendMessage($dlg.TargetList.Handle, 0x100, [IntPtr]$code, [IntPtr]::Zero); Pump 80 }
            Click-DeviceRow $dlg 3
            [void][T.W]::SendMessage($dlg.TargetList.Handle, 0x202, [IntPtr]::Zero, [IntPtr]::Zero)
            & $key 40
            Assert-True $dlg.TargetList.GetSelected(5) "down from the last of a folder did not reach the next folder's first (picked: $($dlg.State.Selected.Count))"
            & $key 38
            Assert-True $dlg.TargetList.GetSelected(3) 'up did not come back'
            Assert-Equal 1 $dlg.State.Selected.Count
        }
        finally { Close-PluginDialog $dlg }
    }

    Test-Case 'the device list can be dragged wider and opens that wide the next time' {
        # The room the divider leaves the list: the output on its right keeps MinExtra.
        $most = { param($d) $d.DevicePanel.Parent.ClientSize.Width - $d.DevicePanel.Parent.Padding.Right - $d.DevicePanel.Left - $d.Splitter.Width - $d.Splitter.MinExtra }
        $dlg = New-PluginDialog
        try {
            # On a small screen (the hosted test runner's is 1024 wide) the window opens too narrow to widen the
            # list at all, so it is made as wide as the screen first.
            $area = [System.Windows.Forms.Screen]::FromControl($dlg.Form).WorkingArea
            if ($dlg.Form.Width -lt $area.Width) { $dlg.Form.Width = $area.Width; Pump 100 }
            $before = $dlg.DevicePanel.Width
            # Even then, the list's smallest width and the output's leave nothing over on such a screen where the
            # font is a little larger (the runner's). The output is given a smaller minimum there.
            if ((& $most $dlg) -le $before) { $dlg.Splitter.MinExtra = [int](250 * $dlg.Shell.Scale); $dlg.Form.Width -= 2; Pump 100; $dlg.Form.Width += 2; Pump 100; $before = $dlg.DevicePanel.Width }
            Assert-True ((& $most $dlg) -gt $before) "no room to widen the list: $(& $most $dlg) for a list $before wide, window $($dlg.Form.Width) on a screen $($area.Width) wide"
            $dlg.Splitter.SplitPosition = $before + 60; Pump 100
            $wider = $dlg.DevicePanel.Width
            Assert-True ($wider -gt $before) "width $before -> $wider"
            # a window made small takes the room back from the list, not all of the output
            $size = $dlg.Form.Size
            $dlg.Splitter.SplitPosition = 5000; Pump 100
            $dlg.Form.Size = $dlg.Form.MinimumSize; Pump 150
            $room = $dlg.DevicePanel.Parent.ClientSize.Width - $dlg.DevicePanel.Right - $dlg.Splitter.Width
            Assert-True ($room -ge 250) "only $room pixels left for the output"
            $dlg.Form.Size = $size; Pump 100
            $dlg.Splitter.SplitPosition = $wider; Pump 100
            $wider = $dlg.DevicePanel.Width
        }
        finally { Close-PluginDialog $dlg }
        $scale = $dlg.Shell.Scale
        $saved = [int](Import-PSTermSettings -Root $sandbox).pluginDeviceWidth
        Assert-True ([Math]::Abs($saved * $scale - $wider) -le 2) "kept $saved (x $scale) instead of $wider"
        $dlg = New-PluginDialog
        try {
            # As wide as it was left, as far as the window it opens in has room for (on a small screen it opens narrower).
            $expected = [Math]::Max($dlg.Splitter.MinSize, [Math]::Min($wider, (& $most $dlg)))
            Assert-True ([Math]::Abs($dlg.DevicePanel.Width - $expected) -le 2) "reopened $($dlg.DevicePanel.Width) wide instead of $expected (left at $wider)"
        }
        finally {
            Close-PluginDialog $dlg
            $settings = Import-PSTermSettings -Root $sandbox
            $settings.pluginDeviceWidth = 236
            Save-PSTermSettings -Root $sandbox -Settings $settings
        }
    }

    Test-Case 'detected serial ports are in the device list, and a port that a tab holds is refused clearly' {
        $dlg = New-PluginDialog
        try {
            $state.DetectedPorts = @([pscustomobject]@{ PortName = 'COM77'; Description = 'Test adapter' })
            $dlg.Form.Activate(); [void]$dlg.Form.Focus(); Pump 150
            # the list refreshes when the window is activated; do it directly as well
            $entries = @(Get-PSTermPluginTargetEntries -State $state)
            Assert-Equal 3 $entries.Count 'two saved connections and one detected port'
            $port = $entries | Where-Object { $_.Id -eq 'port:COM77' }
            Assert-True ($port.Folder -eq 'Detected serial ports' -and $port.Name -match 'COM77' -and $port.Name -match 'Test adapter') "$($port.Folder): $($port.Name)"
            Assert-Equal 'Serial' $port.Profile.type; Assert-Equal 'COM77' $port.Profile.serial.portName

            # a tab holds that port
            $held = New-PSTermProfile -Name 'console' -Type 'Serial'; $held.serial.portName = 'COM77'
            $state.Tabs.Add([pscustomobject]@{ Closed = $false; Profile = $held })
            try {
                $busy = @(Get-PSTermPluginTargetEntries -State $state | Where-Object { $_.Busy })
                Assert-Equal 1 $busy.Count; Assert-True ($busy[0].Busy -match "COM77 is open in the tab 'console'") $busy[0].Busy
                Select-Plugin $dlg 'Inventory'
                [void]$dlg.State.Selected.Add('port:COM77')
                $dlg.RunButton.PerformClick(); Pump 200
                Assert-True ($null -eq $dlg.State.Run) 'a run started on a port a tab holds'
                Assert-True ($dlg.Status.Text -match 'open in the tab') $dlg.Status.Text
            }
            finally { $state.Tabs.RemoveAt($state.Tabs.Count - 1) }
        }
        finally { $state.DetectedPorts = @(); Close-PluginDialog $dlg }
    }
    Test-Case 'running without a device picked says so and starts nothing' {
        $dlg = New-PluginDialog
        try {
            Select-Plugin $dlg 'Device health'
            $dlg.RunButton.PerformClick(); Pump 200
            Assert-True ($dlg.Status.Text -match 'Select at least one device') $dlg.Status.Text
            Assert-True ($null -eq $dlg.State.Run) 'a run started'
        }
        finally { Close-PluginDialog $dlg }
    }
    Test-Case 'a run fills the table, keeps the window alive and can be sorted' {
        $dlg = New-PluginDialog
        try {
            Select-Plugin $dlg 'Device health'
            $dlg.PickAll.PerformClick(); Pump 100
            $dlg.RunButton.PerformClick(); Pump 100
            Assert-True (-not $dlg.RunButton.Enabled -and $dlg.StopButton.Enabled) 'buttons did not change while running'
            Wait-PluginRun $dlg
            Assert-True ($dlg.Status.Text -match '2 of 2 devices answered') "status: $($dlg.Status.Text); hosts: $($dlg.State.Run.Hosts | Out-String)"
            Assert-Equal 2 $dlg.Grid.Rows.Count "(view $($dlg.ViewBox.SelectedItem), table rows $($dlg.State.Table.Rows.Count), source $($dlg.Grid.DataSource))"
            $cols = @($dlg.Grid.Columns | ForEach-Object { $_.Name })
            Assert-True ($cols[0] -eq 'Target' -and $cols -contains 'Cpu5m' -and $cols -contains 'Status') "columns: $($cols -join ',')"
            Assert-True ($dlg.Grid.Columns['Cpu5m'].ValueType -eq [long]) 'a numeric column is not numeric'
            $dlg.Grid.Sort($dlg.Grid.Columns['Target'], [System.ComponentModel.ListSortDirection]::Descending); Pump 100
            Assert-Equal 'lab-edge' ([string]$dlg.Grid.Rows[0].Cells['Target'].Value)
        }
        finally { Close-PluginDialog $dlg }
    }
    Test-Case 'the neighbor plugin shows a diagram' {
        $dlg = New-PluginDialog
        try {
            Select-Plugin $dlg 'Neighbors'
            $dlg.PickAll.PerformClick(); Pump 100
            $dlg.RunButton.PerformClick()
            Wait-PluginRun $dlg
            Assert-Equal 'Topology' ([string]$dlg.ViewBox.SelectedItem)
            Assert-True ($dlg.Picture.Visible -and $null -ne $dlg.Picture.Image -and $dlg.Picture.Image.Width -gt 200) 'no diagram'
            Assert-True (-not $dlg.Grid.Visible) 'the table is still showing'
        }
        finally { Close-PluginDialog $dlg }
    }
    Test-Case 'when every device fails the window shows why' {
        $dlg = New-PluginDialog -FailFor 'lab-core'
        try {
            Select-Plugin $dlg 'Inventory'
            $dlg.TargetList.SetSelected(1, $true); Pump 100    # row 0 is the folder's heading
            $dlg.RunButton.PerformClick()
            Wait-PluginRun $dlg
            Assert-Equal 'Devices' ([string]$dlg.ViewBox.SelectedItem) "status: $($dlg.Status.Text)"
            Assert-True ($dlg.Status.Text -match '1 failed') $dlg.Status.Text
            Assert-True ([string]$dlg.Grid.Rows[0].Cells['Error'].Value -match 'simulated connection failure') 'the error is not shown'
        }
        finally { Close-PluginDialog $dlg }
    }
    Test-Case 'Stop lets the devices go and the window is usable again' {
        $dlg = New-PluginDialog
        try {
            Select-Plugin $dlg 'Inventory'
            $dlg.PickAll.PerformClick(); Pump 100
            $dlg.RunButton.PerformClick(); Pump 50
            $dlg.StopButton.PerformClick(); Pump 300
            Assert-True ($dlg.RunButton.Enabled -and -not $dlg.StopButton.Enabled) 'the buttons did not come back'
            Assert-True ($dlg.State.Run.Done) 'the run is not finished'
        }
        finally { Close-PluginDialog $dlg }
    }

    Write-Host "`nRollout window" -ForegroundColor Yellow

    $global:RolloutAsked = $null
    function New-RolloutDialog {
        param([bool]$Answer = $true)
        Reset-Store
        $state.DetectedPorts = @()
        [void](Add-TestProfile -Name 'lab-core' -Folder 'Lab' -HostName '192.168.77.1')
        [void](Add-TestProfile -Name 'lab-edge' -Folder 'Lab' -HostName '192.168.77.2')
        $global:RolloutAsked = $null
        $answerBlock = [scriptblock]::Create("param(`$m) `$global:RolloutAsked = `$m; `$$Answer")
        $dlg = New-PSTermRolloutDialog -State $state -SessionFactory (New-FakeSwitchFactoryText -FixtureDir $fixtureDir) -Confirm $answerBlock
        $dlg.Form.Owner = $form
        $dlg.Form.Show()
        Pump 300
        $dlg.TemplateBox.Text = "interface GigabitEthernet0/1`r`n description {{descr}}"
        $dlg.ValuesBox.Text = "Host,descr`r`nlab-core,uplink`r`nlab-edge,access"
        Pump 100
        $dlg
    }
    function Close-RolloutDialog { param($Dlg) $Dlg.Timer.Stop(); $Dlg.Form.Close(); $Dlg.Form.Dispose(); $Dlg.Shell.Tips.Dispose() }
    function Wait-Rollout { param($Dlg, [int]$Ms = 40000)
        Assert-True (Wait-Until { $Dlg.State.Rollout -and $Dlg.State.Rollout.Done -and -not $Dlg.StopButton.Enabled } $Ms) "the rollout did not finish (status: '$($Dlg.Status.Text)')"
        Pump 200
    }

    Test-Case 'rollout: only Make plan is possible at first; the plan unlocks the dry run; the dry run unlocks Apply' {
        $dlg = New-RolloutDialog
        try {
            Assert-True ($dlg.PlanButton.Enabled -and -not $dlg.DryButton.Enabled -and -not $dlg.ApplyButton.Enabled -and -not $dlg.StopButton.Enabled) 'wrong buttons at the start'
            $dlg.PlanButton.PerformClick(); Pump 150
            Assert-True $dlg.State.Plan.CanBeApplied "plan: $($dlg.Status.Text)"
            Assert-True ($dlg.DryButton.Enabled -and -not $dlg.ApplyButton.Enabled) 'Apply was open before a dry run'
            Assert-Equal 2 $dlg.Grid.Rows.Count 'the plan view shows one row per device'
            $dlg.DryButton.PerformClick(); Pump 100
            Assert-True ($dlg.StopButton.Enabled -and -not $dlg.PlanButton.Enabled -and -not $dlg.TemplateBox.Enabled) 'the window did not lock while the dry run was going'
            Wait-Rollout $dlg
            Assert-True ($dlg.Status.Text -match 'Dry run passed: 2 of 2') $dlg.Status.Text
            Assert-True $dlg.ApplyButton.Enabled 'Apply stayed locked after a clean dry run'
            Assert-Equal 'Results' ([string]$dlg.ViewBox.SelectedItem)
        }
        finally { Close-RolloutDialog $dlg }
    }
    Test-Case 'rollout: changing the template after the dry run locks Apply again' {
        $dlg = New-RolloutDialog
        try {
            $dlg.PlanButton.PerformClick(); Pump 100
            $dlg.DryButton.PerformClick(); Wait-Rollout $dlg
            Assert-True $dlg.ApplyButton.Enabled 'precondition'
            $dlg.TemplateBox.Text = $dlg.TemplateBox.Text + "`r`n no shutdown"; Pump 100
            Assert-True (-not $dlg.ApplyButton.Enabled -and -not $dlg.DryButton.Enabled) 'Apply or the dry run stayed open on an edited template'
            Assert-True ($dlg.Status.Text -match 'make the plan again') $dlg.Status.Text
        }
        finally { Close-RolloutDialog $dlg }
    }
    Test-Case 'rollout: a plan with a problem says so and cannot be dry-run' {
        $dlg = New-RolloutDialog
        try {
            $dlg.ValuesBox.Text = "Host,descr`r`nno-such-device,x"; Pump 100
            $dlg.PlanButton.PerformClick(); Pump 150
            Assert-True (-not $dlg.State.Plan.CanBeApplied) 'a plan with an unknown device was accepted'
            Assert-True (-not $dlg.DryButton.Enabled) 'the dry run is open on a bad plan'
            Assert-True ($dlg.Status.Text -match 'problem') $dlg.Status.Text
            Assert-True ([string]$dlg.Grid.Rows[0].Cells['Problems'].Value -match 'No saved connection') 'the problem is not shown in the table'
        }
        finally { Close-RolloutDialog $dlg }
    }
    Test-Case 'rollout: the question before an apply names the canary, the timer and the audit log; "No" changes nothing' {
        $dlg = New-RolloutDialog -Answer $false
        try {
            $dlg.PlanButton.PerformClick(); Pump 100
            $dlg.DryButton.PerformClick(); Wait-Rollout $dlg
            $audit = Get-PSTermRolloutAuditPath -Root $state.Root
            $before = $(if (Test-Path -LiteralPath $audit) { @(Get-Content -LiteralPath $audit).Count } else { 0 })
            $dlg.ApplyButton.PerformClick(); Pump 300
            Assert-True ($global:RolloutAsked -match 'Canary first: lab-core' -and $global:RolloutAsked -match 'rollback timer' -and $global:RolloutAsked -match 'audit log') "question: $global:RolloutAsked"
            Assert-True ($dlg.State.Rollout.Mode -eq 'DryRun') 'an apply started although the answer was No'
            $after = $(if (Test-Path -LiteralPath $audit) { @(Get-Content -LiteralPath $audit).Count } else { 0 })
            Assert-Equal $before $after 'something was written to the audit log for an apply that was declined'
        }
        finally { Close-RolloutDialog $dlg }
    }
    Test-Case 'rollout: Apply changes the devices canary first, and the audit log holds every command' {
        $dlg = New-RolloutDialog -Answer $true
        try {
            $dlg.PlanButton.PerformClick(); Pump 100
            $dlg.DryButton.PerformClick(); Wait-Rollout $dlg
            $dlg.ApplyButton.PerformClick(); Pump 100
            Wait-Rollout $dlg
            Assert-True ($dlg.Status.Text -match 'Apply: 2 of 2 devices done') $dlg.Status.Text
            Assert-Equal 'Canary' $dlg.State.Rollout.Hosts[0].Stage
            Assert-Equal 'Rest' $dlg.State.Rollout.Hosts[1].Stage
            $audit = @(Get-Content -LiteralPath (Get-PSTermRolloutAuditPath -Root $state.Root)) -join "`n"
            Assert-True ($audit -match 'description uplink' -and $audit -match 'description access' -and $audit -match 'apply-end') 'the audit log is incomplete'
        }
        finally { Close-RolloutDialog $dlg }
    }
    Test-Case 'rollout: Stop during a dry run leaves the window usable and Apply locked' {
        $dlg = New-RolloutDialog
        try {
            $dlg.PlanButton.PerformClick(); Pump 100
            $dlg.DryButton.PerformClick(); Pump 50
            $dlg.StopButton.PerformClick(); Pump 400
            Assert-True ($dlg.State.Rollout.Done) 'not finished'
            Assert-True ($dlg.PlanButton.Enabled -and -not $dlg.ApplyButton.Enabled) 'wrong buttons after Stop'
        }
        finally { Close-RolloutDialog $dlg }
    }
    Write-Host "`
File transfer window" -ForegroundColor Yellow
    Test-Case 'transfer: the progress window shows a finished transfer, gives the line back and says how it went' {
        $data = New-Object byte[] 3000; (New-Object System.Random(4)).NextBytes($data)
        $dev = New-Object FakeTransferDevice('send-xmodem', $data, 'cfg.bin', '')
        $term = New-Object PSTerm.Vt.TerminalEmulator(80, 24, 100)
        $session = New-Object PSTerm.TerminalSession($dev, (New-Object PSTerm.EmulatorSink($term)), $term, (New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)))
        $session.Connect()
        $out = Join-Path $sandbox 'transfer-out.bin'
        $dev.StartPeer()
        $job = [PSTerm.Transfer.TransferJob]::StartReceive($session, 'xmodem', $out, $true, (New-Object PSTerm.Transfer.TransferOptions))
        Show-PSTermTransferProgress -State $state -Job $job -Tab $null
        Assert-True $job.Done 'the window closed before the transfer ended'
        Assert-True ($state.StatusLeft.Text -match 'Transfer finished') "status: $($state.StatusLeft.Text)"
        Assert-True (-not $session.TransferActive) 'the line is still taken'
        Assert-True ((Get-Item -LiteralPath $out).Length -ge 3000) 'no file'
        $session.Dispose()
    }
    Test-Case 'transfer: the toolbar has the Transfer button, also with nothing open (its menu says what is missing)' {
        Assert-True ($null -ne $state.Ribbon.Find('transfer')) 'no transfer item in the ribbon'
        while ($state.Tabs.Count) { Close-PSTermTab -State $state -Index 0 -Force }
        Update-PSTermStatus -State $state
        Assert-True $state.Ribbon.Find('transfer').Enabled 'the button is off with no tab open'
    }
    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'AccessibilityTests.ps1')

    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'FeatureUiTests.ps1')

    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'QuickBarUiTests.ps1')

    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'SnippetRunUiTests.ps1')

    . (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'WorkspaceBarUiTests.ps1')

    Test-Case 'rollout: the ribbon has the Rollout button' {
        Assert-True ($null -ne $state.Ribbon.Find('rollout')) 'no rollout item in the ribbon'
    }
}
finally {
    if ($form) { try { $form.Tag.MainTimer.Stop() } catch { }; try { $form.Tag.Ports.Dispose() } catch { } ; $form.Dispose() }
    Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host ("-" * 60)
$total = $script:Passed + $script:Failed
if ($script:Failed -eq 0) {
    Write-Host "All $total window tests passed$(if ($script:Skipped) { " ($($script:Skipped) skipped)" })." -ForegroundColor Green
    exit 0
}
Write-Host "$($script:Failed) of $total window tests FAILED." -ForegroundColor Red
Write-Host ""
foreach ($f in $script:Failures) { Write-Host $f -ForegroundColor Red }
exit 1
