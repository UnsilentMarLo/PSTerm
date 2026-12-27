# Run by Run-DpiTests.ps1 in a process of its own with PSTERM_UI_SCALE set: builds the main window and the
# windows that can be shown without a modal loop, and writes one JSON line per window about what it found:
# controls whose text does not fit, and whether the window fits the screen.
param([string]$ShotFolder = '')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
# An error in an event handler ends the probe; the default is a dialog that waits for a click nobody gives.
[System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::ThrowException)

$root = Split-Path -Parent $PSScriptRoot | Split-Path -Parent
. (Join-Path $root 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $root
# As PSTerm.ps1 does: a process that is not DPI aware sees a virtual screen, and the sizes would mean nothing.
[void][PSTerm.Render.NativeTheme]::EnableDpiAwareness()
foreach ($f in 'Settings', 'Secrets', 'Profiles', 'Store', 'Importers', 'CloudLmc', 'Connect', 'Device', 'DeviceParsers', 'DeviceParsersNet', 'TextFsm', 'SshNegotiation', 'HostKeyChange', 'Version', 'Update', 'Shortcuts', 'Compliance', 'Topology', 'Highlights', 'PasteGuard', 'Snippets', 'Workspaces', 'SnippetScript', 'Reconnect', 'Broadcast', 'Plugins', 'Rollout', 'RolloutRun') { . (Join-Path $root "src\$f.ps1") }
foreach ($f in 'Theme', 'Dialogs', 'Tools', 'CloudUi', 'UpdateUi', 'PluginDialog', 'RolloutDialog', 'TransferUi', 'SnippetRun', 'SnippetBar', 'Workspaces', 'SessionTree', 'PortsAndNames', 'Connections', 'Tabs', 'MainWindow') { . (Join-Path $root "src\Ui\$f.ps1") }

function Pump([int]$Ms) { $end = [DateTime]::UtcNow.AddMilliseconds($Ms); while ([DateTime]::UtcNow -lt $end) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 15 } }

function Get-ClippedControls {
    # Controls whose caption needs more room than the control has.
    param($Root)
    foreach ($c in @($Root.Controls)) {
        if ($c.Visible -and $c.Text -and ($c -is [System.Windows.Forms.Button] -or $c -is [System.Windows.Forms.Label] -or $c -is [System.Windows.Forms.CheckBox])) {
            $skip = ($c -is [System.Windows.Forms.Label] -and ($c.AutoSize -or $c.AutoEllipsis))
            $text = $c.Text -replace '&', ''
            if (-not $skip -and $c.Width -gt 0) {
                $flags = [System.Windows.Forms.TextFormatFlags]::WordBreak -bor [System.Windows.Forms.TextFormatFlags]::NoPrefix
                $avail = [Math]::Max(1, $c.ClientSize.Width - $c.Padding.Horizontal - $(if ($c -is [System.Windows.Forms.Button]) { 6 } else { 0 }))
                $m = [System.Windows.Forms.TextRenderer]::MeasureText($text, $c.Font, (New-Object System.Drawing.Size($avail, 0)), $flags)
                $tooTall = ($m.Height -gt ($c.ClientSize.Height - $c.Padding.Vertical + 2))
                $needsOneLine = ($c -is [System.Windows.Forms.Button] -or $c -is [System.Windows.Forms.CheckBox])
                $oneLine = [System.Windows.Forms.TextRenderer]::MeasureText($text, $c.Font, (New-Object System.Drawing.Size(100000, 0)), [System.Windows.Forms.TextFormatFlags]::NoPrefix)
                if ($tooTall -or ($needsOneLine -and $oneLine.Width -gt $avail + 2)) { "$($c.GetType().Name) '$text' needs $($oneLine.Width) px, has $avail" }
            }
        }
        Get-ClippedControls $c
    }
}

function Report {
    param([string]$Name, $Form)
    $area = [System.Windows.Forms.Screen]::FromControl($Form).WorkingArea
    $fits = ($Form.Width -le $area.Width -and $Form.Height -le $area.Height)
    $clipped = @(Get-ClippedControls $Form)
    [pscustomobject]@{ Window = $Name; Width = $Form.Width; Height = $Form.Height; FitsScreen = $fits; Clipped = $clipped; Scale = (Get-PSTermScale -Control $Form) } | ConvertTo-Json -Compress
    if ($ShotFolder) {
        $bmp = New-Object System.Drawing.Bitmap $Form.Width, $Form.Height
        $Form.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $Form.Width, $Form.Height)))
        $bmp.Save((Join-Path $ShotFolder ("{0}-{1}.png" -f $env:PSTERM_UI_SCALE, ($Name -replace '\W', '_')))); $bmp.Dispose()
    }
}

$wroot = Join-Path ([System.IO.Path]::GetTempPath()) ('dpi-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $wroot 'Profiles') -Force | Out-Null
$form = New-PSTermMainWindow -Root $wroot
try {
    $form.StartPosition = 'Manual'; $form.Location = New-Object System.Drawing.Point(10, 10)
    $form.Show(); Pump 700
    $state = $form.Tag
    Report 'main' $form
    # The window at its narrowest: the toolbar has to fold into "more", nothing may be cut off.
    $form.Size = $form.MinimumSize; Pump 400
    Report 'main-narrow' $form
    $form.WindowState = 'Normal'; $form.Size = New-Object System.Drawing.Size([int]($form.MinimumSize.Width * 1.6), [int]($form.MinimumSize.Height * 1.4)); Pump 300

    foreach ($spec in @(@('rollout', { New-PSTermRolloutDialog -State $state }), @('plugins', { New-PSTermPluginDialog -State $state }))) {
        $dlg = & $spec[1]
        $dlg.Form.Owner = $form; $dlg.Form.Show(); Pump 500
        Report $spec[0] $dlg.Form
        try { $dlg.Timer.Stop() } catch { }
        $dlg.Form.Close(); $dlg.Form.Dispose(); $dlg.Shell.Tips.Dispose()
    }
}
finally { $form.Close(); $form.Dispose(); Remove-Item -LiteralPath $wroot -Recurse -Force -ErrorAction SilentlyContinue }
