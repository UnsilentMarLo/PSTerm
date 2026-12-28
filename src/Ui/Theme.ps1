<#
.SYNOPSIS
    Colours, fonts and scaling for the application chrome.

.DESCRIPTION
    Two rules keep the interface consistent with the rest of Windows:

    1. The UI font comes from the system (SystemFonts.MessageBoxFont), not from a
       hard-coded face and size. That is what makes PSTerm follow the user's
       display scaling and text-size settings.

    2. Every size is expressed in logical units and multiplied by a scale factor
       derived from that font, with AutoScaleMode set to None so WinForms does
       not apply a second scaling pass on top. v1 used absolute pixels and broke
       above 100% scaling; scaling twice clips controls just as badly.

    Controls the framework refuses to theme - combo boxes, check boxes, menus -
    are owner-drawn in src/Core/Render/ThemedControls.cs.
#>

Set-StrictMode -Version Latest

function New-PSTermChromeTheme {
    <#
    .SYNOPSIS
        The palette for the window chrome (not the terminal grid, which has its own).
    #>
    param(
        [ValidateSet('Dark', 'Light')][string]$Mode = 'Dark',
        # The settings, for the colours the user chose instead of these.
        $Settings
    )

    # A Windows contrast theme is chosen to be able to read: it takes the place of these and the user's own.
    if (Test-PSTermHighContrast) { return New-PSTermContrastTheme }

    $theme = if ($Mode -eq 'Light') {
        [pscustomobject]@{
            Mode          = 'Light'
            Background    = [System.Drawing.Color]::FromArgb(243, 244, 247)
            Surface       = [System.Drawing.Color]::FromArgb(255, 255, 255)
            SurfaceAlt    = [System.Drawing.Color]::FromArgb(250, 250, 252)
            Field         = [System.Drawing.Color]::FromArgb(255, 255, 255)
            FieldHover    = [System.Drawing.Color]::FromArgb(240, 242, 246)
            Border        = [System.Drawing.Color]::FromArgb(214, 217, 223)
            BorderStrong  = [System.Drawing.Color]::FromArgb(160, 166, 176)
            Text          = [System.Drawing.Color]::FromArgb(26, 28, 32)
            TextMuted     = [System.Drawing.Color]::FromArgb(96, 102, 112)
            TextDisabled  = [System.Drawing.Color]::FromArgb(150, 156, 166)
            Accent        = [System.Drawing.Color]::FromArgb(0, 95, 184)
            AccentText    = [System.Drawing.Color]::White
            Selection     = [System.Drawing.Color]::FromArgb(205, 226, 252)
            Success       = [System.Drawing.Color]::FromArgb(16, 124, 16)
            Warning       = [System.Drawing.Color]::FromArgb(157, 93, 0)
            Danger        = [System.Drawing.Color]::FromArgb(196, 43, 28)
        }
    }
    else {
        [pscustomobject]@{
            Mode          = 'Dark'
            Background    = [System.Drawing.Color]::FromArgb(24, 26, 32)
            Surface       = [System.Drawing.Color]::FromArgb(32, 35, 43)
            SurfaceAlt    = [System.Drawing.Color]::FromArgb(38, 42, 52)
            Field         = [System.Drawing.Color]::FromArgb(43, 47, 58)
            FieldHover    = [System.Drawing.Color]::FromArgb(52, 57, 70)
            Border        = [System.Drawing.Color]::FromArgb(58, 63, 76)
            BorderStrong  = [System.Drawing.Color]::FromArgb(92, 100, 118)
            Text          = [System.Drawing.Color]::FromArgb(228, 231, 238)
            TextMuted     = [System.Drawing.Color]::FromArgb(150, 158, 172)
            TextDisabled  = [System.Drawing.Color]::FromArgb(108, 114, 128)
            Accent        = [System.Drawing.Color]::FromArgb(96, 176, 255)
            AccentText    = [System.Drawing.Color]::FromArgb(14, 16, 20)
            Selection     = [System.Drawing.Color]::FromArgb(45, 78, 128)
            Success       = [System.Drawing.Color]::FromArgb(108, 223, 108)
            Warning       = [System.Drawing.Color]::FromArgb(243, 212, 96)
            Danger        = [System.Drawing.Color]::FromArgb(255, 99, 99)
        }
    }

    if ($Settings) { Set-PSTermOwnColours -Theme $theme -Settings $Settings }
    # What a contrast theme sets differently; in these two they are the ordinary ones.
    $theme | Add-Member -NotePropertyName SelectionText -NotePropertyValue $theme.Text
    $theme | Add-Member -NotePropertyName HighContrast -NotePropertyValue $false
    $theme
}

function Test-PSTermHighContrast {
    <#
    .SYNOPSIS
        True while Windows is in a contrast theme. PSTERM_HIGH_CONTRAST set to 1 or 0 decides instead, for the
        tests and for looking at PSTerm without changing Windows.
    #>
    if ($env:PSTERM_HIGH_CONTRAST -eq '1') { return $true }
    if ($env:PSTERM_HIGH_CONTRAST -eq '0') { return $false }
    [System.Windows.Forms.SystemInformation]::HighContrast
}

function New-PSTermContrastTheme {
    <#
    .SYNOPSIS
        The window palette while Windows is in a contrast theme: the system's own colours.
    .PARAMETER Colors
        Colours to take instead of the system's, by SystemColors name, to look at a theme without switching to it.
    #>
    param([hashtable]$Colors = @{})

    # Taken as plain values: a system colour changes under whatever holds on to it.
    $take = {
        param([string]$name)
        $colour = $(if ($Colors.ContainsKey($name)) { $Colors[$name] } else { [System.Drawing.SystemColors]::$name })
        [System.Drawing.Color]::FromArgb($colour.ToArgb())
    }
    $window = & $take 'Window'
    $control = & $take 'Control'
    $text = & $take 'WindowText'
    $highlight = & $take 'Highlight'
    $onHighlight = & $take 'HighlightText'
    [pscustomobject]@{
        Mode          = $(if ([PSTerm.Render.TerminalPalette]::Luminance($window) -gt 0.5) { 'Light' } else { 'Dark' })
        Background    = $control
        Surface       = $window
        SurfaceAlt    = $control
        Field         = $window
        FieldHover    = $window
        Border        = $text
        BorderStrong  = $text
        Text          = $text
        TextMuted     = $text
        TextDisabled  = & $take 'GrayText'
        Accent        = $highlight
        AccentText    = $onHighlight
        Selection     = $highlight
        Success       = $text
        Warning       = $text
        Danger        = $text
        SelectionText = $onHighlight
        HighContrast  = $true
    }
}

function Set-PSTermOwnColours {
    <#
    .SYNOPSIS
        Put the user's own window colours into a theme, and derive the shades that go with them so
        text stays readable on fields, borders and selections.
    #>
    param([Parameter(Mandatory)]$Theme, [Parameter(Mandatory)]$Settings)

    $own = @{}
    foreach ($name in 'Background', 'Surface', 'Text', 'Accent') {
        $property = $Settings.PSObject.Properties["ui$($Theme.Mode)$name"]
        if ($property -and (Test-PSTermColorText -Text ([string]$property.Value))) { $own[$name] = [PSTerm.Render.TerminalPalette]::ColorFromHex((Format-PSTermColorText -Text ([string]$property.Value))) }
    }
    if ($own.Count -eq 0) { return }
    foreach ($name in @($own.Keys)) { $Theme.$name = $own[$name] }

    $mix = { param($a, $b, $weight) [PSTerm.Render.TerminalPalette]::Blend($a, $b, $weight) }
    # ContainsKey, not $own.Surface: with strict mode a key that is not there is an error.
    if ($own.ContainsKey('Surface') -or $own.ContainsKey('Text')) {
        $text = $Theme.Text; $surface = $Theme.Surface
        $Theme.SurfaceAlt   = & $mix $text $surface 0.03
        $Theme.Field        = & $mix $text $surface $(if ($Theme.Mode -eq 'Dark') { 0.06 } else { 0.0 })
        $Theme.FieldHover   = & $mix $text $surface 0.10
        $Theme.Border       = & $mix $text $surface 0.17
        $Theme.BorderStrong = & $mix $text $surface 0.34
        $Theme.TextMuted    = & $mix $text $surface 0.66
        $Theme.TextDisabled = & $mix $text $surface 0.46
    }
    $Theme.Selection = & $mix $Theme.Accent $Theme.Surface $(if ($Theme.Mode -eq 'Dark') { 0.38 } else { 0.22 })
    $Theme.AccentText = if ([PSTerm.Render.TerminalPalette]::Luminance($Theme.Accent) -gt 0.55) { [System.Drawing.Color]::FromArgb(14, 16, 20) } else { [System.Drawing.Color]::White }
}

function Test-PSTermColorText {
    <# Is it a colour as #RRGGBB or #RGB (the # may be left off)? #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    [bool]($Text -match '^\s*#?([0-9A-Fa-f]{6}|[0-9A-Fa-f]{3})\s*$')
}

function Format-PSTermColorText {
    <# A colour written one way (#RRGGBB), or '' for what is not one. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not (Test-PSTermColorText -Text $Text)) { return '' }
    $hex = $Text.Trim().TrimStart('#').ToUpperInvariant()
    if ($hex.Length -eq 3) { $hex = -join ($hex.ToCharArray() | ForEach-Object { "$_$_" }) }
    "#$hex"
}

# Terminal colour schemes beside Dark and Light: which of the two its 16 colours come from, and the three
# colours of its own.
$script:PSTermTerminalSchemes = [ordered]@{
    'Dark'            = $null
    'Light'           = $null
    'Black'           = @('Dark', '#000000', '#E5E5E5', '#E5E5E5')
    'Green on black'  = @('Dark', '#07100A', '#4AF272', '#4AF272')
    'Amber on black'  = @('Dark', '#120D03', '#FFB52E', '#FFB52E')
    'Blue'            = @('Dark', '#012456', '#EEEDF0', '#FFFFFF')
    'Solarized dark'  = @('Dark', '#002B36', '#93A1A1', '#93A1A1')
    'Solarized light' = @('Light', '#FDF6E3', '#586E75', '#586E75')
}

function Get-PSTermTerminalSchemeNames { @($script:PSTermTerminalSchemes.Keys) }

function New-PSTermControlTheme {
    <#
    .SYNOPSIS
        Convert a chrome theme into the colour set the owner-drawn controls use.
    #>
    param([Parameter(Mandatory)]$Theme)

    $ct = New-Object PSTerm.Render.ControlTheme
    $ct.Background   = $Theme.Background
    $ct.Surface      = $Theme.Surface
    $ct.Field        = $Theme.Field
    $ct.FieldHover   = $Theme.FieldHover
    $ct.Border       = $Theme.Border
    $ct.BorderStrong = $Theme.BorderStrong
    $ct.Text         = $Theme.Text
    $ct.TextMuted    = $Theme.TextMuted
    $ct.TextDisabled = $Theme.TextDisabled
    $ct.Accent       = $Theme.Accent
    $ct.AccentText   = $Theme.AccentText
    $ct.Selection    = $Theme.Selection
    $ct.Success      = $Theme.Success
    $ct.IsDark       = ($Theme.Mode -eq 'Dark')
    $ct.SelectionText = $Theme.SelectionText
    $ct.IsHighContrast = $Theme.HighContrast
    $ct
}

function New-PSTermTerminalPalette {
    <#
    .SYNOPSIS
        The terminal grid palette matching a theme name.
    #>
    param([string]$Name = 'Dark', [string]$Foreground = '', [string]$Background = '', [string]$Cursor = '')

    $palette = New-Object PSTerm.Render.TerminalPalette
    $scheme = $script:PSTermTerminalSchemes[$Name]
    $base = if ($scheme) { $scheme[0] } else { $Name }
    if ($base -eq 'Light') { $palette.LoadDefaultLight() } else { $palette.LoadDefaultDark() }

    $back = $(if ($scheme) { $scheme[1] } else { '' }); $fore = $(if ($scheme) { $scheme[2] } else { '' }); $caret = $(if ($scheme) { $scheme[3] } else { '' })
    if (Test-PSTermColorText -Text $Background) { $back = Format-PSTermColorText -Text $Background }
    if (Test-PSTermColorText -Text $Foreground) { $fore = Format-PSTermColorText -Text $Foreground }
    if (Test-PSTermColorText -Text $Cursor) { $caret = Format-PSTermColorText -Text $Cursor }
    if ($back) { $palette.Background = [PSTerm.Render.TerminalPalette]::ColorFromHex($back); $palette.CursorTextColor = $palette.Background }
    if ($fore) { $palette.Foreground = [PSTerm.Render.TerminalPalette]::ColorFromHex($fore) }
    if ($caret) { $palette.CursorColor = [PSTerm.Render.TerminalPalette]::ColorFromHex($caret) }
    $palette
}

function Get-PSTermLookPalette {
    <# The palette of a look as Get-PSTermTerminalLook describes it. #>
    param([Parameter(Mandatory)]$Look)
    New-PSTermTerminalPalette -Name $Look.Scheme -Foreground $Look.Foreground -Background $Look.Background -Cursor $Look.Cursor
}

function New-PSTermFont {
    <#
    .SYNOPSIS
        The system UI font, optionally resized relative to it.
    .DESCRIPTION
        Taking the face and size from Windows rather than naming "Segoe UI 9" is
        what makes the interface honour the user's text-size and scaling
        settings. -Relative nudges the size while keeping the system face.
    #>
    param(
        [float]$Relative = 1.0,
        [System.Drawing.FontStyle]$Style = [System.Drawing.FontStyle]::Regular
    )

    $base = [PSTerm.Render.NativeTheme]::GetUiFont()
    if ($Relative -eq 1.0 -and $Style -eq [System.Drawing.FontStyle]::Regular) { return $base }

    try {
        $font = New-Object System.Drawing.Font(
            $base.FontFamily, ($base.SizeInPoints * $Relative), $Style, [System.Drawing.GraphicsUnit]::Point)
        $base.Dispose()
        return $font
    }
    catch {
        return $base
    }
}

function Get-PSTermScale {
    <#
    .SYNOPSIS
        The layout scale factor, derived from the UI font.
    .DESCRIPTION
        Deriving it from the font Windows handed us works whether the process is
        DPI aware (the font comes back larger) or not (Windows scales the whole
        window, and the factor correctly stays 1). Reading DeviceDpi directly
        double-scales in the second case, which clips controls.
    #>
    param([System.Windows.Forms.Control]$Control)

    $font = if ($Control -and $Control.Font) { $Control.Font } else { [PSTerm.Render.NativeTheme]::GetUiFont() }
    [PSTerm.Render.NativeTheme]::GetScale($font)
}

function Set-PSTermAppChrome {
    <#
    .SYNOPSIS
        Give every window the application's icon and title-bar colours.
    .DESCRIPTION
        Dialogs are ThemedForms and take both from shared settings when their
        window is created, so nothing has to be repeated per dialog. Forms that are
        already open are updated too, which is what a theme change needs.
    #>
    param([Parameter(Mandatory)]$Theme, [string]$Root)

    if ($Root -and -not [PSTerm.Render.ThemedForm]::AppIcon) {
        $iconPath = Join-Path $Root 'src\icon.ico'
        if (Test-Path -LiteralPath $iconPath) {
            try { [PSTerm.Render.ThemedForm]::AppIcon = New-Object System.Drawing.Icon($iconPath) } catch { }
        }
    }
    [PSTerm.Render.FocusCues]::Install()
    # The button Enter presses is filled with the accent; a contrast theme keeps Windows' own marking of it.
    [PSTerm.Render.ThemedForm]::PrimaryBack = $(if ($Theme.HighContrast) { [System.Drawing.Color]::Empty } else { $Theme.Accent })
    [PSTerm.Render.ThemedForm]::PrimaryText = $Theme.AccentText
    # In a contrast theme the title bars are left to Windows.
    if ($Theme.HighContrast) { [PSTerm.Render.NativeTheme]::ApplyTitleBars($false, [System.Drawing.Color]::Empty, [System.Drawing.Color]::Empty) }
    else { [PSTerm.Render.NativeTheme]::ApplyTitleBars(($Theme.Mode -eq 'Dark'), $Theme.Surface, $Theme.Text) }
}

function Set-PSTermTitleBarTheme {
    param(
        [Parameter(Mandatory)][System.Windows.Forms.Form]$Form,
        [bool]$Dark
    )
    [PSTerm.Render.NativeTheme]::SetDarkTitleBar($Form, $Dark)
}

function Use-PSTermDarkScrollBars {
    <#
    .SYNOPSIS
        Give a control the dark variant of the system scroll bars, now and whenever it gets its window.
    .DESCRIPTION
        A scroll bar belongs to the control's own window, and a dialog is themed while it is built, before
        any of its controls has a window: asking only then is a no-op, and the scroll bar stays the light
        system one (a white strip in a dark window). So the request is repeated when the window is created.
        Only in dark mode; the light scroll bars are the system's own, and so are those of a contrast theme.
    #>
    param([Parameter(Mandatory)][System.Windows.Forms.Control]$Control, [Parameter(Mandatory)]$Theme)
    if ($Theme.Mode -ne 'Dark' -or $Theme.HighContrast) { return }
    try { [PSTerm.Render.NativeTheme]::UseDarkScrollBars($Control) } catch { }
    # The handler carries no outside variables: it runs long after this function has returned.
    $Control.Add_HandleCreated({ param($s, $e) try { [PSTerm.Render.NativeTheme]::UseDarkScrollBars($s) } catch { } })
}

function Use-PSTermThemedScrollBars {
    <#
    .SYNOPSIS
        Give a control the application's own thin scroll bars, in the colours of the theme.
    .DESCRIPTION
        The system's bar takes no colours, so the thin one is laid over it. The dark system bar is still asked
        for underneath: it is what shows for the instant before the thin one is in place.
    #>
    param([Parameter(Mandatory)][System.Windows.Forms.Control]$Control, [Parameter(Mandatory)]$Theme)
    Use-PSTermDarkScrollBars -Control $Control -Theme $Theme
    [PSTerm.Render.ScrollCover]::Attach($Control, (New-PSTermControlTheme -Theme $Theme))
}

function Set-PSTermFormTheme {
    <#
    .SYNOPSIS
        Apply chrome colours to a control and everything inside it.
    .DESCRIPTION
        WinForms has no theming of its own, so this walks the tree. Controls that
        paint their own content are handed the colour set rather than having
        BackColor poked, and the terminal is skipped entirely - it has its own
        palette.
    #>
    param(
        [Parameter(Mandatory)][System.Windows.Forms.Control]$Control,
        [Parameter(Mandatory)]$Theme,
        $ControlTheme
    )

    if ($Control -is [PSTerm.Render.TerminalControl]) { return }
    if (-not $ControlTheme) { $ControlTheme = New-PSTermControlTheme -Theme $Theme }

    # Field grids are built with layout suspended (every added row would otherwise
    # re-run the auto-size layout); this is the first point every dialog passes
    # through once it is complete.
    if ($Control -is [System.Windows.Forms.TableLayoutPanel]) { $Control.ResumeLayout($true) }

    # A panel that scrolls by itself (a long options list) has scroll bars of its own, with the same problem.
    if ($Control -is [System.Windows.Forms.ScrollableControl] -and $Control -isnot [System.Windows.Forms.Form] -and $Control.AutoScroll) {
        Use-PSTermThemedScrollBars -Control $Control -Theme $Theme
    }

    switch ($true) {
        ($Control -is [PSTerm.Render.FieldFrame]) {
            # The frame themes its own text box and its hint.
            $Control.ApplyTheme($ControlTheme)
            $Control.Input.ForeColor = $Theme.Text
            [PSTerm.Render.EditMenu]::Attach($Control.Input, $ControlTheme)
            return
        }
        ($Control -is [PSTerm.Render.RibbonBar]) {
            $Control.ApplyTheme($ControlTheme)
            return
        }
        ($Control -is [PSTerm.Render.ThemedComboBox]) {
            $Control.ApplyTheme($ControlTheme)
            if ($Control.DropDownStyle -ne 'DropDownList') { [PSTerm.Render.EditMenu]::Attach($Control, $ControlTheme) }
        }
        ($Control -is [PSTerm.Render.ThemedCheckBox]) {
            $Control.ApplyTheme($ControlTheme)
        }
        ($Control -is [PSTerm.Render.TabStrip]) {
            Set-PSTermTabStripTheme -Strip $Control -Theme $Theme
        }
        ($Control -is [PSTerm.Render.ThemedTreeView]) {
            $Control.ApplyTheme($ControlTheme)
        }
        ($Control -is [PSTerm.Render.ThinScrollBar]) {
            $Control.ApplyTheme($ControlTheme)
        }
        ($Control -is [PSTerm.Render.ThemedListBox]) {
            $Control.ApplyTheme($ControlTheme)
            Use-PSTermThemedScrollBars -Control $Control -Theme $Theme
            return
        }
        ($Control -is [System.Windows.Forms.TextBox]) {
            $Control.BackColor = $Theme.Field
            $Control.ForeColor = $Theme.Text
            if ($Control -is [PSTerm.Render.CueTextBox]) { $Control.CueColor = $Theme.TextMuted }
            $Control.BorderStyle = 'FixedSingle'
            # The frame Windows draws is brighter than the outline of a button or a drop-down, so it is painted
            # over in theirs, and like a drop-down it gets the stronger one under the pointer or with the focus.
            [PSTerm.Render.TextBoxOutlines]::Set($Control, $ControlTheme.ControlOutline, $Theme.Border, $ControlTheme.ControlOutlineHover)
            if ($Control.ShortcutsEnabled) { [PSTerm.Render.EditMenu]::Attach($Control, $ControlTheme) }
            if ($Control.Multiline -and [string]$Control.ScrollBars -ne 'None') { Use-PSTermThemedScrollBars -Control $Control -Theme $Theme }
        }
        ($Control -is [System.Windows.Forms.TreeView]) {
            $Control.BackColor = $Theme.Surface
            $Control.ForeColor = $Theme.Text
            $Control.BorderStyle = 'None'
            $Control.LineColor = $Theme.Border
            if (-not $Theme.HighContrast) { [PSTerm.Render.NativeTheme]::UseDarkScrollBars($Control) }
        }
        ($Control -is [System.Windows.Forms.ListBox]) {
            $Control.BackColor = $Theme.Surface
            $Control.ForeColor = $Theme.Text
            $Control.BorderStyle = 'None'
            Use-PSTermThemedScrollBars -Control $Control -Theme $Theme
        }
        ($Control -is [System.Windows.Forms.DataGridView]) {
            Set-PSTermGridTheme -Grid $Control -Theme $Theme
            [PSTerm.Render.ScrollCover]::Attach($Control, $ControlTheme)
            return
        }
        ($Control -is [System.Windows.Forms.PictureBox]) {
            $Control.BackColor = $Theme.Surface
            return
        }
        ($Control -is [System.Windows.Forms.Button]) {
            $Control.BackColor = $Theme.Field
            $Control.ForeColor = $Theme.Text
            $Control.FlatStyle = 'Flat'
            $Control.FlatAppearance.BorderSize = 1
            $Control.FlatAppearance.BorderColor = $ControlTheme.ControlOutline
            $Control.FlatAppearance.MouseOverBackColor = $Theme.FieldHover
            # A button's text keeps its colour while it is pressed, so a contrast theme must not put the highlight behind it.
            $Control.FlatAppearance.MouseDownBackColor = $(if ($Theme.HighContrast) { $Theme.FieldHover } else { $Theme.Selection })
            $Control.UseVisualStyleBackColor = $false
            if ($Control.Tag -eq 'slim') {
                # A button no higher than a text box: the flat style's own border cuts off the tails of
                # g and p, so the same outline is painted instead.
                $Control.FlatAppearance.BorderSize = 0
                $line = $ControlTheme.ControlOutline
                $Control.Add_Paint({
                    param($sender, $e)
                    $pen = New-Object System.Drawing.Pen($line)
                    try { $e.Graphics.DrawRectangle($pen, 0, 0, $sender.Width - 1, $sender.Height - 1) } finally { $pen.Dispose() }
                }.GetNewClosure())
            }
            [PSTerm.Render.DisabledButtons]::Attach($Control, (New-PSTermControlTheme -Theme $Theme))
        }
        ($Control -is [System.Windows.Forms.CheckBox]) {
            $Control.BackColor = [System.Drawing.Color]::Transparent
            $Control.ForeColor = $Theme.Text
        }
        ($Control -is [System.Windows.Forms.Label]) {
            $Control.BackColor = [System.Drawing.Color]::Transparent
            # A label tagged "muted" is secondary text (a hint, a status line); the walk
            # used to flatten it to the main text colour.
            $Control.ForeColor = $(if ($Control.Tag -eq 'muted') { $Theme.TextMuted } elseif ($Control.Tag -eq 'warning') { $Theme.Warning } else { $Theme.Text })
        }
        ($Control -is [System.Windows.Forms.SplitContainer]) {
            $Control.BackColor = $Theme.Border
            $Control.Panel1.BackColor = $Theme.Surface
            $Control.Panel2.BackColor = $Theme.Background
        }
        ($Control -is [System.Windows.Forms.Panel]) {
            # A progress bar is two panels: the track and the part that is done.
            $Control.BackColor = $(if ($Control.Tag -eq 'progress-track') { $Theme.Field } elseif ($Control.Tag -eq 'progress-fill') { $Theme.Accent } else { $Theme.Background })
            $Control.ForeColor = $Theme.Text
        }
        default {
            $Control.BackColor = $Theme.Background
            $Control.ForeColor = $Theme.Text
        }
    }

    foreach ($child in $Control.Controls) {
        Set-PSTermFormTheme -Control $child -Theme $Theme -ControlTheme $ControlTheme
    }
}

function Set-PSTermTabStripTheme {
    param(
        [Parameter(Mandatory)]$Strip,
        [Parameter(Mandatory)]$Theme
    )
    $Strip.StripBackground     = $Theme.Background
    $Strip.TabBackground       = $Theme.Background
    $Strip.ActiveTabBackground = $Theme.Surface
    $Strip.HoverTabBackground  = $Theme.SurfaceAlt
    $Strip.TextColor           = $Theme.Text
    $Strip.MutedTextColor      = $Theme.TextMuted
    $Strip.AccentColor         = $Theme.Accent
    $Strip.BorderColor         = $Theme.Border
    $Strip.ConnectedColor      = $Theme.Success
    $Strip.DisconnectedColor   = $Theme.TextMuted
    $Strip.FailedColor         = $Theme.Danger
    $Strip.ActivityColor       = $(if ($Theme.Mode -eq 'Dark') { [System.Drawing.Color]::FromArgb(255, 176, 32) } else { [System.Drawing.Color]::FromArgb(222, 128, 0) })
    if ($Theme.HighContrast) {
        # The system's colours only; the dots also differ in shape (a hollow one is disconnected).
        $Strip.ConnectedColor    = $Theme.Accent
        $Strip.DisconnectedColor = $Theme.TextDisabled
        $Strip.FailedColor       = [System.Drawing.Color]::FromArgb([System.Drawing.SystemColors]::HotTrack.ToArgb())
        $Strip.ActivityColor     = $Theme.Accent
    }
    $Strip.Invalidate()
}

function New-PSTermTerminalPreview {
    <#
    .SYNOPSIS
        A sample of a terminal, cursor included. Set .Tag.Palette and call Invalidate() to change it.
    #>
    param([Parameter(Mandatory)][System.Drawing.Font]$Font, [double]$Scale = 1.0)

    $panel = New-Object PSTerm.Render.ThemedPanel
    $pad = [int](8 * $Scale)
    $height = $Font.Height * 5 + 2 * $pad
    $panel.Height = $height
    $panel.MinimumSize = New-Object System.Drawing.Size(0, $height)
    $panel.Tag = @{ Palette = $null; Font = $Font; Pad = $pad; Cursor = [System.Drawing.Rectangle]::Empty }
    $panel.Add_Paint({
        param($sender, $e)
        $look = $sender.Tag
        $palette = $look.Palette
        if (-not $palette) { return }
        $g = $e.Graphics
        $brush = New-Object System.Drawing.SolidBrush($palette.Background)
        try { $g.FillRectangle($brush, $sender.ClientRectangle) } finally { $brush.Dispose() }
        $flags = [System.Windows.Forms.TextFormatFlags]'NoPadding, NoPrefix, SingleLine'
        $room = New-Object System.Drawing.Size(4000, 200)
        $line = $look.Font.Height
        $y = $look.Pad
        foreach ($text in 'sw1# show ip interface brief', 'Interface              Status   Protocol', 'GigabitEthernet0/1     up       up', 'GigabitEthernet0/2     down     down', 'sw1# ') {
            [System.Windows.Forms.TextRenderer]::DrawText($g, $text, $look.Font, (New-Object System.Drawing.Point($look.Pad, $y)), $palette.Foreground, $flags)
            $y += $line
        }
        # A block cursor after the last prompt, as in an active terminal.
        $at = $look.Pad + [System.Windows.Forms.TextRenderer]::MeasureText($g, 'sw1# ', $look.Font, $room, $flags).Width
        $width = [System.Windows.Forms.TextRenderer]::MeasureText($g, 'W', $look.Font, $room, $flags).Width
        $look.Cursor = New-Object System.Drawing.Rectangle($at, ($y - $line), $width, $line)
        $brush = New-Object System.Drawing.SolidBrush($palette.CursorColor)
        try { $g.FillRectangle($brush, $look.Cursor) } finally { $brush.Dispose() }
    })
    $panel
}

function New-PSTermWindowPreview {
    <#
    .SYNOPSIS
        A small drawing of the main window. Set .Tag.Theme (from New-PSTermChromeTheme) and call Invalidate().
    #>
    param([double]$Scale = 1.0)

    $panel = New-Object PSTerm.Render.ThemedPanel
    $height = [int](190 * $Scale)
    $panel.Height = $height
    $panel.MinimumSize = New-Object System.Drawing.Size(0, $height)
    $panel.Tag = @{ Theme = $null; Scale = $Scale; Font = (New-PSTermFont) }
    $panel.Add_Paint({
        param($sender, $e)
        $t = $sender.Tag.Theme
        if (-not $t) { return }
        $g = $e.Graphics
        $s = $sender.Tag.Scale
        $font = $sender.Tag.Font
        $w = $sender.ClientSize.Width
        $h = $sender.ClientSize.Height
        $fill = {
            param($colour, $x, $y, $width, $high)
            $brush = New-Object System.Drawing.SolidBrush($colour)
            try { $g.FillRectangle($brush, [int]$x, [int]$y, [int]$width, [int]$high) } finally { $brush.Dispose() }
        }
        $frame = {
            param($colour, $x, $y, $width, $high)
            $pen = New-Object System.Drawing.Pen($colour)
            try { $g.DrawRectangle($pen, [int]$x, [int]$y, [int]$width - 1, [int]$high - 1) } finally { $pen.Dispose() }
        }
        $write = {
            param([string]$text, $colour, $x, $y, $width, $high, [string]$align = 'Left')
            $rect = New-Object System.Drawing.Rectangle([int]$x, [int]$y, [int]$width, [int]$high)
            [System.Windows.Forms.TextRenderer]::DrawText($g, $text, $font, $rect, $colour, [System.Windows.Forms.TextFormatFlags]"$align, VerticalCenter, NoPrefix, EndEllipsis")
        }
        $row = $font.Height + [int](8 * $s)
        $gap = [int](6 * $s)

        & $fill $t.Background 0 0 $w $h
        # connect bar
        $buttonWidth = [int](84 * $s)
        $outline = (New-PSTermControlTheme -Theme $t).ControlOutline
        & $fill $t.Field $gap $gap ($w - $buttonWidth - 3 * $gap) $row
        & $frame $outline $gap $gap ($w - $buttonWidth - 3 * $gap) $row
        & $write 'Connect to  user@host' $t.TextMuted (2 * $gap) $gap ($w - $buttonWidth - 4 * $gap) $row
        & $fill $t.Field ($w - $buttonWidth - $gap) $gap $buttonWidth $row
        & $frame $outline ($w - $buttonWidth - $gap) $gap $buttonWidth $row
        & $write 'Connect' $t.Text ($w - $buttonWidth - $gap) $gap $buttonWidth $row 'HorizontalCenter'
        # toolbar
        $top = $row + 2 * $gap
        $bar = [int](48 * $s)
        & $fill $t.Surface 0 $top $w $bar
        $x = $gap
        $item = [int](74 * $s)
        foreach ($entry in @(@(0xE710, '+', 'New', $true), @(0xE72C, 'R', 'Reconnect', $false), @(0xE721, 'F', 'Find', $true), @(0xE790, 'T', 'Theme', $true))) {
            $ink = $(if ($entry[3]) { $t.Text } else { $t.TextDisabled })
            $accent = $(if ($entry[3]) { $t.Accent } else { $t.TextDisabled })
            [PSTerm.Render.IconFont]::Draw($g, [string][char]$entry[0], $entry[1], (New-Object System.Drawing.Rectangle($x, ($top + [int](4 * $s)), $item, [int](20 * $s))), $accent, [float](16 * $s))
            & $write $entry[2] $ink $x ($top + [int](26 * $s)) $item ($bar - [int](28 * $s)) 'HorizontalCenter'
            $x += $item
        }
        # session list
        $below = $top + $bar
        $side = [int](150 * $s)
        & $fill $t.Surface 0 ($below + 1) $side ($h - $below - 1)
        & $write 'Connections' $t.TextMuted $gap ($below + $gap) ($side - $gap) $row
        & $fill $t.Selection 0 ($below + $gap + $row) $side $row
        & $write 'core-sw1' $t.SelectionText (3 * $gap) ($below + $gap + $row) ($side - 3 * $gap) $row
        & $write 'access-sw2' $t.Text (3 * $gap) ($below + $gap + 2 * $row) ($side - 3 * $gap) $row
        # tab and terminal area
        $tab = [int](110 * $s)
        & $fill $t.Surface ($side + 1) ($below + 1) $tab $row
        & $fill $t.Accent ($side + 1) ($below + 1) $tab ([Math]::Max(2, [int](2 * $s)))
        & $write 'core-sw1' $t.Text ($side + 1) ($below + 1) $tab $row 'HorizontalCenter'
        & $frame $t.Border 0 0 $w $h
    })
    $panel
}

function New-PSTermKeyField {
    <#
    .SYNOPSIS
        A box that takes the keys pressed in it ("Ctrl+Shift+P") instead of text. Delete or Backspace empties it;
        Tab, Enter and Escape on their own keep their usual meaning in the dialog.
    #>
    param([string]$Value = '')

    $box = New-PSTermTextField $Value
    $box.ShortcutsEnabled = $false
    $box.Add_PreviewKeyDown({
        param($sender, $e)
        $plain = $e.Modifiers -eq [System.Windows.Forms.Keys]::None
        if (-not ($plain -and $e.KeyCode -in @([System.Windows.Forms.Keys]::Tab, [System.Windows.Forms.Keys]::Enter, [System.Windows.Forms.Keys]::Escape))) { $e.IsInputKey = $true }
    })
    $box.Add_KeyDown({
        param($sender, $e)
        $e.SuppressKeyPress = $true
        $e.Handled = $true
        if ($e.Modifiers -eq [System.Windows.Forms.Keys]::None -and $e.KeyCode -in @([System.Windows.Forms.Keys]::Delete, [System.Windows.Forms.Keys]::Back)) { $sender.Text = ''; return }
        $text = Format-PSTermKeys -Keys $e.KeyData
        if ($text) { $sender.Text = $text; $sender.SelectionStart = $sender.Text.Length }
    })
    $box
}

function New-PSTermPage {
    <# One page of a tabbed dialog: the controls stacked from the top, scrolling when they do not fit. #>
    param([Parameter(Mandatory)][System.Windows.Forms.Control[]]$Contents, [double]$Scale = 1.0)

    $page = New-Object PSTerm.Render.ThemedPanel
    $page.Dock = 'Fill'
    $page.AutoScroll = $true
    $page.Padding = New-Object System.Windows.Forms.Padding([int](4 * $Scale))
    $page.Visible = $false
    # Added in reverse: Dock=Top stacks in the opposite order to insertion.
    for ($i = $Contents.Count - 1; $i -ge 0; $i--) {
        $Contents[$i].Dock = 'Top'
        $page.Controls.Add($Contents[$i])
    }
    $page
}

function New-PSTermPageStrip {
    <# The tabs above the pages of a dialog, drawn like those of the connection editor. #>
    param([Parameter(Mandatory)][string[]]$Titles, [double]$Scale = 1.0, [Parameter(Mandatory)][System.Drawing.Font]$Font)

    $strip = New-Object PSTerm.Render.TabStrip
    $strip.Dock = 'Top'
    $strip.Height = [int]($Font.Height * 2.0)
    $strip.Font = New-PSTermFont
    $strip.ShowCloseButtons = $false
    $strip.ShowNewTabButton = $false
    $strip.ShowStateDots = $false
    $strip.SizeToContent = $true
    $strip.MinTabWidth = [int](84 * $Scale)
    $strip.MaxTabWidth = [int](190 * $Scale)
    foreach ($title in $Titles) { [void]$strip.Add($title, $null) }
    $strip
}

function New-PSTermMenu {
    <#
    .SYNOPSIS
        A context menu drawn in theme colours.
    .DESCRIPTION
        The default renderer paints a light gutter down the left of every menu
        and picks system colours for the highlighted item, which left the
        selected entry unreadable on a dark window.
    #>
    param([Parameter(Mandatory)]$Theme)

    $menu = New-Object System.Windows.Forms.ContextMenuStrip
    $menu.Renderer = New-Object PSTerm.Render.ThemedMenuRenderer((New-PSTermControlTheme -Theme $Theme))
    $menu.BackColor = $Theme.Surface
    $menu.ForeColor = $Theme.Text
    $menu.Font = New-PSTermFont
    $menu.ShowImageMargin = $false
    # Without a margin a ticked entry shows no tick, so a menu that has one gets it. Seen when it opens: ticks are set after entries are added.
    $menu.Add_Opening({
        param($sender, $e)
        if (@($sender.Items | Where-Object { $_ -is [System.Windows.Forms.ToolStripMenuItem] -and $_.Checked }).Count) { $sender.ShowImageMargin = $true }
    })

    # The system draws a menu item's tooltip itself, in white. Show the application's own
    # tip instead, beside the pointer like every other tip.
    $tip = New-Object PSTerm.Render.ThemedToolTip
    $tip.Apply((New-PSTermControlTheme -Theme $Theme))
    Set-PSTermMenuTips -Menu $menu -Tip $tip
    $menu.Add_Disposed({ $tip.Dispose() }.GetNewClosure())
    $menu
}

function Set-PSTermMenuTips {
    <#
    .SYNOPSIS
        Theme-coloured tips for the entries of a menu or submenu, also for greyed ones: that is where
        an entry says why it cannot be used.
    #>
    param([Parameter(Mandatory)]$Menu, [Parameter(Mandatory)]$Tip)

    $Menu.ShowItemToolTips = $false
    $Menu.Add_ItemAdded({
        param($sender, $e)
        # Local copies: a closure made here keeps this scope's variables, not the enclosing one's.
        $ownerMenu = $sender
        $ownerTip = $Tip
        $e.Item.Add_MouseEnter({
            param($item, $args2)
            if ($item.Enabled -and $item.ToolTipText) { $ownerTip.ShowAt($ownerMenu, $item.ToolTipText, [System.Drawing.Point]::Empty) }
        }.GetNewClosure())
        $e.Item.Add_MouseLeave({ $ownerTip.Hide($ownerMenu) }.GetNewClosure())
    }.GetNewClosure())

    # A greyed entry raises no events at all, so while the menu is open the pointer is looked up.
    $over = @{ Item = $null }
    $watch = New-Object System.Windows.Forms.Timer
    $watch.Interval = 150
    $watch.Add_Tick({ Update-PSTermGreyedTip -Menu $Menu -Tip $Tip -Over $over -Point ($Menu.PointToClient([System.Windows.Forms.Cursor]::Position)) }.GetNewClosure())
    $Menu.Add_Opened({ $watch.Start() }.GetNewClosure())
    $Menu.Add_Closed({ param($sender, $e) $watch.Stop(); $over.Item = $null; $Tip.Hide($sender) }.GetNewClosure())
    $Menu.Add_Disposed({ $watch.Dispose() }.GetNewClosure())
}

function Update-PSTermGreyedTip {
    <# Show the reason of the greyed entry under the pointer, once, and take it away when the pointer moves on. #>
    param([Parameter(Mandatory)]$Menu, [Parameter(Mandatory)]$Tip, [Parameter(Mandatory)][hashtable]$Over, [Parameter(Mandatory)][System.Drawing.Point]$Point)
    $item = $(if ($Menu.ClientRectangle.Contains($Point)) { $Menu.GetItemAt($Point) })
    if ($item -and -not $item.Enabled -and $item.ToolTipText) {
        if (-not [object]::ReferenceEquals($Over.Item, $item)) { $Over.Item = $item; $Tip.ShowAt($Menu, $item.ToolTipText, [System.Drawing.Point]::Empty) }
    }
    elseif ($Over.Item) { $Over.Item = $null; $Tip.Hide($Menu) }
}

function Set-PSTermSubMenu {
    <# A submenu of a themed menu: the same colours and tips. Call before adding its entries. #>
    param([Parameter(Mandatory)]$Menu, [Parameter(Mandatory)]$Item, [Parameter(Mandatory)]$Theme)
    $Item.DropDown.Renderer = $Menu.Renderer
    $Item.DropDown.BackColor = $Theme.Surface
    $Item.DropDown.ForeColor = $Theme.Text
    $tip = New-Object PSTerm.Render.ThemedToolTip
    $tip.Apply((New-PSTermControlTheme -Theme $Theme))
    Set-PSTermMenuTips -Menu $Item.DropDown -Tip $tip
    $Menu.Add_Disposed({ $tip.Dispose() }.GetNewClosure())
}

function Show-PSTermMessage {
    <#
    .SYNOPSIS
        A message box in theme colours.
    .DESCRIPTION
        The system MessageBox cannot be themed at all - it is drawn by the shell -
        so on a dark window every confirmation arrives as a white panel. This is a
        small form with the same shape and the same return values.
    .OUTPUTS
        'Yes', 'No' or 'OK'.
    #>
    param(
        [Parameter(Mandatory)]$Theme,
        [System.Windows.Forms.IWin32Window]$Owner,
        [string]$Title = 'PSTerm',
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('OK', 'YesNo')][string]$Buttons = 'OK',
        [ValidateSet('Info', 'Warning', 'Danger')][string]$Level = 'Info',
        [switch]$Monospace,
        # What the two buttons of a YesNo question say; the answer is still 'Yes' or 'No'.
        [string]$YesText = 'Yes',
        [string]$NoText = 'No'
    )

    $scale = [PSTerm.Render.NativeTheme]::GetScale([PSTerm.Render.NativeTheme]::GetUiFont())
    $rowHeight = [int]([PSTerm.Render.NativeTheme]::GetUiFont().Height * 1.85)

    $dialog = New-Object PSTerm.Render.ThemedForm
    $dialog.Text = $Title
    $dialog.FormBorderStyle = 'FixedDialog'
    $dialog.StartPosition = if ($Owner) { 'CenterParent' } else { 'CenterScreen' }
    $dialog.MinimizeBox = $false
    $dialog.MaximizeBox = $false
    $dialog.ShowInTaskbar = $false
    $dialog.Font = New-PSTermFont

    $body = New-Object PSTerm.Render.ThemedPanel
    $body.Dock = 'Fill'
    $body.Padding = New-Object System.Windows.Forms.Padding([int](16 * $scale))

    # A multiline TextBox only breaks on CRLF, and a here-string in a file saved
    # with Unix endings carries bare newlines, which ran every line together.
    $Message = $Message -replace "`r?`n", "`r`n"

    if ($Monospace) {
        # Preformatted text (the About box) keeps its alignment, and stays
        # selectable so it can be pasted into a bug report.
        $text = New-Object System.Windows.Forms.TextBox
        $text.Multiline = $true
        $text.ReadOnly = $true
        $text.BorderStyle = 'None'
        # No scroll bars: the dialog is sized to the content, and the system ones
        # are light and cannot be themed.
        $text.ScrollBars = 'None'
        $text.WordWrap = $false
        $text.Font = New-PSTermMonospaceFont -Family 'Consolas' -Size 9.5
        $text.Text = $Message
        $text.Dock = 'Fill'
        $text.BackColor = $Theme.Background
        $text.ForeColor = $Theme.Text
        $body.Controls.Add($text)

        # A read-only TextBox selects everything when it takes focus, which looks
        # like the dialog opened with the text highlighted.
        $dialog.Add_Shown({
            $text.SelectionStart = 0
            $text.SelectionLength = 0
        }.GetNewClosure())

        $measured = [System.Windows.Forms.TextRenderer]::MeasureText(
            $Message, $text.Font,
            (New-Object System.Drawing.Size([int]::MaxValue, [int]::MaxValue)),
            'NoPrefix')
        $width = [Math]::Max([int](380 * $scale), $measured.Width + [int](56 * $scale))
        $height = $measured.Height + $rowHeight + [int](64 * $scale)
    }
    else {
        $label = New-Object System.Windows.Forms.Label
        $label.Text = $Message
        # A name with '&' in it is shown as it is written, not read as a shortcut letter.
        $label.UseMnemonic = $false
        $label.AutoSize = $false
        $label.Dock = 'Fill'
        $label.TextAlign = 'MiddleLeft'
        $label.ForeColor = switch ($Level) {
            'Warning' { $Theme.Warning }
            'Danger'  { $Theme.Danger }
            default   { $Theme.Text }
        }
        $body.Controls.Add($label)

        $measured = [System.Windows.Forms.TextRenderer]::MeasureText(
            $Message, $dialog.Font,
            (New-Object System.Drawing.Size([int](460 * $scale), [int]::MaxValue)),
            'WordBreak')
        $width = [Math]::Max([int](340 * $scale), $measured.Width + [int](60 * $scale))
        $height = $measured.Height + $rowHeight + [int](86 * $scale)
    }

    $buttonRow = New-Object PSTerm.Render.ThemedPanel
    $buttonRow.Dock = 'Bottom'
    $buttonRow.Height = $rowHeight + [int](18 * $scale)

    $flow = New-Object System.Windows.Forms.FlowLayoutPanel
    $flow.Dock = 'Fill'
    $flow.FlowDirection = 'RightToLeft'
    $flow.Padding = New-Object System.Windows.Forms.Padding([int](12 * $scale), [int](9 * $scale), [int](12 * $scale), [int](9 * $scale))
    $buttonRow.Controls.Add($flow)

    $result = [ref]'OK'

    if ($Buttons -eq 'YesNo') {
        $no = New-Object System.Windows.Forms.Button
        $no.Text = $NoText; $no.DialogResult = 'No'
        $no.Width = [Math]::Max([int](96 * $scale), [System.Windows.Forms.TextRenderer]::MeasureText($NoText, $dialog.Font).Width + [int](28 * $scale)); $no.Height = $rowHeight

        $yes = New-Object System.Windows.Forms.Button
        $yes.Text = $YesText; $yes.DialogResult = 'Yes'
        $yes.Width = [Math]::Max([int](96 * $scale), [System.Windows.Forms.TextRenderer]::MeasureText($YesText, $dialog.Font).Width + [int](28 * $scale)); $yes.Height = $rowHeight

        $flow.Controls.AddRange(@($no, $yes))
        # Yes on the left, No on the right, and Tab in that order.
        $yes.TabIndex = 0; $no.TabIndex = 1
        # Every yes/no question starts on No: a key meant for the terminal must not trust, delete or send anything.
        $dialog.AcceptButton = $no
        $dialog.CancelButton = $no
        $dialog.Add_Shown({ $no.Focus() | Out-Null }.GetNewClosure())
    }
    else {
        $ok = New-Object System.Windows.Forms.Button
        $ok.Text = 'OK'; $ok.DialogResult = 'OK'
        $ok.Width = [int](96 * $scale); $ok.Height = $rowHeight
        $flow.Controls.Add($ok)
        $dialog.AcceptButton = $ok
        $dialog.CancelButton = $ok
    }

    $dialog.ClientSize = New-Object System.Drawing.Size($width, $height)
    $dialog.Controls.Add($body)
    $dialog.Controls.Add($buttonRow)

    Set-PSTermFormTheme -Control $dialog -Theme $Theme
    $dialog.Add_Shown({ Set-PSTermTitleBarTheme -Form $dialog -Dark ($Theme.Mode -eq 'Dark' -and -not $Theme.HighContrast) }.GetNewClosure())

    $answer = if ($Owner) { $dialog.ShowDialog($Owner) } else { $dialog.ShowDialog() }
    $dialog.Dispose()

    switch ($answer) {
        ([System.Windows.Forms.DialogResult]::Yes) { 'Yes' }
        ([System.Windows.Forms.DialogResult]::No)  { 'No' }
        default { 'OK' }
    }
}

# =============================================================================
# Placeholder text
# =============================================================================
# WinForms gained PlaceholderText only in .NET 5 and PSTerm targets 5.1 as well,
# so PSTerm.Render.CueTextBox paints it. The hint is never in Text, and it stays
# until something is typed, also while the box has the keyboard.

function Format-PSTermCount {
    <# "1 session", "3 sessions". -Many: for a plural that does not just take an s. #>
    param([Parameter(Mandatory)][long]$Count, [Parameter(Mandatory)][string]$One, [string]$Many = '')
    if ($Count -eq 1) { return "$Count $One" }
    "$Count $(if ($Many) { $Many } else { $One + 's' })"
}

function Set-PSTermPlaceholder {
    # -TextBox: a PSTerm.Render.CueTextBox, such as the one inside a FieldFrame.
    param(
        [PSTerm.Render.CueTextBox]$TextBox,
        [string]$Text,
        [Parameter(Mandatory)]$Theme
    )

    $TextBox.CueColor = $Theme.TextMuted
    $TextBox.Cue = $Text
    $TextBox.ForeColor = $Theme.Text
}

# =============================================================================
# Terminal fonts
# =============================================================================

function New-PSTermMonospaceFont {
    <#
    .SYNOPSIS
        A monospace font for the terminal grid, falling back through what Windows
        actually ships.
    #>
    param([string]$Family = 'Consolas', [float]$Size = 10.5)

    $candidates = @($Family, 'Cascadia Mono', 'Consolas', 'Lucida Console', 'Courier New')
    foreach ($name in $candidates) {
        if (-not $name) { continue }
        try {
            $font = New-Object System.Drawing.Font($name, $Size, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Point)
            # WinForms silently substitutes a default face for an unknown name, so
            # confirm we actually got what was asked for.
            if ($font.Name -eq $name) { return $font }
            $font.Dispose()
        }
        catch { }
    }
    New-Object System.Drawing.Font([System.Drawing.FontFamily]::GenericMonospace, $Size)
}

function Get-PSTermAvailableMonospaceFonts {
    <#
    .SYNOPSIS
        Installed fonts that are safe to use for a terminal grid.
    #>
    # Compiled and cached: probing every installed family from a PowerShell loop
    # froze the window for seconds each time the profile editor opened. The main
    # window starts the search in the background, so this normally returns at once.
    [PSTerm.Render.FontProbe]::GetMonospaceFamilies()
}
