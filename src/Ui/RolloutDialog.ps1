#region Rollout window

# The window for rollouts (src\Rollout.ps1, src\RolloutRun.ps1): a template with {{variables}}, a table of
# values, a plan, a dry run, then the apply - canary hosts first. Each step is only possible when the
# one before it has happened and is still current.

function New-PSTermRolloutDialog {
    <#
    .SYNOPSIS
        Build the rollout window and return it without showing it. Show-PSTermRolloutDialog shows it;
        the tests drive the same object.
    .PARAMETER SessionFactory
        Test hook, passed to the rollout (see Start-PSTermRollout).
    .PARAMETER Confirm
        Test hook: replaces the question asked before an apply (a script block that returns $true or $false).
    #>
    param([Parameter(Mandatory)]$State, [string]$SessionFactory = '', [scriptblock]$Confirm)

    $theme = $State.Theme
    $shell = New-PSTermDialogShell -State $State -Title 'Rollout' -Width 1100 -Height 700 -OkText 'Close' -NoCancel
    $scale = $shell.Scale
    $form = $shell.Form
    $form.FormBorderStyle = 'Sizable'
    $form.MinimizeBox = $false; $form.MaximizeBox = $false
    $form.MinimumSize = New-Object System.Drawing.Size([int](880 * $scale), [int](650 * $scale))
    $area = [System.Windows.Forms.Screen]::FromControl($State.Form).WorkingArea
    $form.ClientSize = New-Object System.Drawing.Size([Math]::Min($form.ClientSize.Width, [int]($area.Width * 0.88)), [Math]::Min($form.ClientSize.Height, [int]($area.Height * 0.84)))
    $tips = $shell.Tips
    $row = $shell.RowHeight
    $gap = [int](10 * $scale)

    $st = @{ Plan = $null; Rollout = $null; PlanTable = $null; LinesTable = $null; ResultTable = $null; HostsTable = $null; Rows = @() }

    $header = { param([string]$Text)
        $l = New-Object System.Windows.Forms.Label
        $l.Text = $Text; $l.AutoSize = $false; $l.Dock = 'Top'
        $l.Height = [int]($row * 0.85); $l.TextAlign = 'BottomLeft'
        $l.Padding = New-Object System.Windows.Forms.Padding(2, 0, 0, [int](3 * $scale))
        $l.ForeColor = $theme.TextMuted; $l.Tag = 'muted'
        $l
    }.GetNewClosure()

    $mono = New-Object System.Drawing.Font('Consolas', $form.Font.SizeInPoints)
    $newBox = { param([int]$Rows)
        $t = New-Object System.Windows.Forms.TextBox
        $t.Multiline = $true; $t.AcceptsReturn = $true; $t.AcceptsTab = $false; $t.WordWrap = $false
        $t.ScrollBars = 'Both'; $t.Font = $mono; $t.Dock = 'Top'
        $t.Height = [int]($mono.Height * $Rows) + [int](8 * $scale)
        # The scroll bars of a text box take the dark theme once the box has a window.
        if ($theme.Mode -eq 'Dark' -and -not $theme.HighContrast) {
            $t.Add_HandleCreated({ param($s, $e) try { [PSTerm.Render.NativeTheme]::UseDarkScrollBars($s) } catch { } })
        }
        $t
    }.GetNewClosure()

    # ---- left: template, values, options --------------------------------------------------
    $left = New-Object System.Windows.Forms.Panel
    $left.Dock = 'Left'; $left.Width = [int](380 * $scale); $left.AutoScroll = $true
    $left.Padding = New-Object System.Windows.Forms.Padding(0, 0, [int](14 * $scale), 0)

    $templateBox = & $newBox 8
    $templateBox.AccessibleName = 'Template: the configuration lines for one device'
    $tips.SetTip($templateBox, 'The configuration lines for one device. {{name}} marks a value taken from the table. Lines starting with ! are notes.')
    $valuesBox = & $newBox 7
    $valuesBox.AccessibleName = 'Values: a table with one line per device'
    $tips.SetTip($valuesBox, 'One heading line and one line per device, from a spreadsheet saved as CSV. A column called Host (or Device, Target, Name) names the connection; every other column is a {{variable}}.')

    $loadRow = New-Object System.Windows.Forms.FlowLayoutPanel
    $loadRow.Dock = 'Top'; $loadRow.Height = $row + [int](8 * $scale); $loadRow.WrapContents = $false
    $loadRow.Padding = New-Object System.Windows.Forms.Padding(0, [int](6 * $scale), 0, 0)
    $loadCsv = New-Object System.Windows.Forms.Button; $loadCsv.Text = 'Load CSV...'
    $loadTemplate = New-Object System.Windows.Forms.Button; $loadTemplate.Text = 'Load template...'
    foreach ($b in @($loadCsv, $loadTemplate)) { $b.Height = $row; $b.Width = [int](118 * $scale); $b.Margin = New-Object System.Windows.Forms.Padding(0, 0, [int](6 * $scale), 0) }
    $loadRow.Controls.AddRange(@($loadTemplate, $loadCsv))
    $tips.SetTip($loadCsv, 'Read the table of values from a CSV file (comma, semicolon or tab separated).')
    $tips.SetTip($loadTemplate, 'Read the template from a text file.')

    $optionsHeader = & $header 'Options'
    $optionsHeader.Height += $gap
    $grid1 = New-PSTermFieldGrid
    $grid1.Padding = New-Object System.Windows.Forms.Padding(0, [int](4 * $scale), 0, 0)
    $loginBox = Add-PSTermField $grid1 'Log in with' (New-PSTermComboField -Items @('(each connection''s own login)')) $theme -Tip 'A saved credential for the user name and password.' -Tips $tips
    $enableBox = Add-PSTermField $grid1 'Enable with' (New-PSTermComboField -Items @('(none)')) $theme -Tip 'A saved credential holding the enable password.' -Tips $tips
    $atOnce = Add-PSTermField $grid1 'Devices at once' (New-PSTermTextField '5') $theme -Tip 'How many devices are changed at the same time, after the canary devices.' -Tips $tips
    $canaryBox = Add-PSTermField $grid1 'Canary devices' (New-PSTermTextField '1') $theme -Tip 'The first devices of the table go alone. The others are only touched when every canary device came out clean. 0 = no canary.' -Tips $tips
    $minutesBox = Add-PSTermField $grid1 'Rollback after (min)' (New-PSTermTextField '5') $theme -Tip 'The device is told to reload in this many minutes before the first line. Every 20 lines of a device add a minute, so the timer outlasts the change itself. It is canceled only when the change is confirmed good.' -Tips $tips
    $safeCheck = New-PSTermCheckField -Text 'Rollback timer on each device' -Checked $true
    $verifyCheck = New-PSTermCheckField -Text 'Check by logging in again' -Checked $true
    $saveCheck = New-PSTermCheckField -Text 'Save the configuration afterward' -Checked $false
    foreach ($c in @($safeCheck, $verifyCheck, $saveCheck)) {
        $r = $grid1.RowCount; $grid1.RowCount = $r + 1
        [void]$grid1.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('AutoSize')))
        $c.Margin = New-Object System.Windows.Forms.Padding(3, 4, 3, 4)
        $grid1.Controls.Add($c, 0, $r); $grid1.SetColumnSpan($c, 2)
    }
    $tips.SetTip($safeCheck, 'Before anything is changed the device is told to take the change back by itself unless it is confirmed: "reload in N" on a Cisco device, a commit with a timer on VyOS and Junos. A device with no such timer (NX-OS, EOS) needs this switched off. Turning it off is recorded in the audit log.')
    $tips.SetTip($verifyCheck, 'After the change, open a second session to the device. Only if that works is the rollback timer canceled.')
    $tips.SetTip($saveCheck, 'Write the configuration to the device (write memory) once the change is confirmed good.')
    $grid1.ResumeLayout($true)

    $left.Controls.Add($grid1)
    $left.Controls.Add($optionsHeader)
    $left.Controls.Add($loadRow)
    $left.Controls.Add($valuesBox)
    $left.Controls.Add((& $header 'Values per device, e.g.:  Host,name  /  10.0.0.1,sw1'))
    $left.Controls.Add($templateBox)
    $left.Controls.Add((& $header 'Template, for example:  hostname {{name}}'))

    # ---- right: output --------------------------------------------------------------------
    $right = New-Object System.Windows.Forms.Panel
    $right.Dock = 'Fill'

    $topBar = New-Object System.Windows.Forms.Panel
    $topBar.Dock = 'Top'; $topBar.Height = $row + [int](6 * $scale)
    $viewBox = New-PSTermComboField -Items @('Plan', 'Plan lines', 'Results', 'Devices')
    $viewBox.Dock = 'Fill'
    $viewHost = New-Object System.Windows.Forms.Panel
    $viewHost.Dock = 'Right'; $viewHost.Width = [int](150 * $scale)
    $viewHost.Padding = New-Object System.Windows.Forms.Padding(0, 0, 0, [int](6 * $scale))
    $viewHost.Controls.Add($viewBox)
    $tips.SetTip($viewBox, 'Plan: one line per device. Plan lines: every line that would be sent. Results: what the dry run found or the apply sent. Devices: how each device went.')
    $status = New-Object System.Windows.Forms.Label
    $status.Dock = 'Fill'; $status.TextAlign = 'MiddleLeft'; $status.ForeColor = $theme.TextMuted; $status.Tag = 'muted'
    $status.Padding = New-Object System.Windows.Forms.Padding(2, 0, 0, [int](6 * $scale))
    $status.Text = 'Write the template, paste the values, then Make plan.'
    $topBar.Controls.Add($status)
    $topBar.Controls.Add($viewHost)

    $grid = New-Object System.Windows.Forms.DataGridView
    $grid.Dock = 'Fill'
    $grid.ReadOnly = $true; $grid.AllowUserToAddRows = $false; $grid.AllowUserToDeleteRows = $false
    $grid.RowHeadersVisible = $false; $grid.SelectionMode = 'FullRowSelect'
    $grid.AutoSizeColumnsMode = 'DisplayedCells'; $grid.AllowUserToResizeRows = $false
    $grid.ColumnHeadersHeightSizeMode = 'AutoSize'
    $grid.Font = $form.Font
    [System.Windows.Forms.DataGridView].GetProperty('DoubleBuffered', [System.Reflection.BindingFlags]'NonPublic,Instance').SetValue($grid, $true, $null)
    Set-PSTermGridTheme -Grid $grid -Theme $theme

    $actions = New-Object System.Windows.Forms.FlowLayoutPanel
    $actions.Dock = 'Bottom'; $actions.AutoSize = $true; $actions.AutoSizeMode = 'GrowAndShrink'
    $actions.Padding = New-Object System.Windows.Forms.Padding(0, $gap, 0, 0)
    $actions.WrapContents = $true
    $planButton = New-Object System.Windows.Forms.Button; $planButton.Text = 'Make plan'
    $dryButton = New-Object System.Windows.Forms.Button; $dryButton.Text = 'Dry run'
    $applyButton = New-Object System.Windows.Forms.Button; $applyButton.Text = 'Apply...'
    $stopButton = New-Object System.Windows.Forms.Button; $stopButton.Text = 'Stop'
    $csvButton = New-Object System.Windows.Forms.Button; $csvButton.Text = 'Save table...'
    $logButton = New-Object System.Windows.Forms.Button; $logButton.Text = 'Open log'
    $auditButton = New-Object System.Windows.Forms.Button; $auditButton.Text = 'Audit log'
    $buttons = @($planButton, $dryButton, $applyButton, $stopButton, $csvButton, $logButton, $auditButton)
    foreach ($b in $buttons) { $b.Height = $row; $b.Margin = New-Object System.Windows.Forms.Padding(0, 0, [int](6 * $scale), [int](4 * $scale)) }
    $planButton.Width = [int](96 * $scale); $dryButton.Width = [int](80 * $scale); $applyButton.Width = [int](90 * $scale); $stopButton.Width = [int](64 * $scale)
    $csvButton.Width = [int](110 * $scale); $logButton.Width = [int](90 * $scale); $auditButton.Width = [int](90 * $scale)
    $actions.Controls.AddRange($buttons)
    $tips.SetTip($planButton, 'Work out the exact lines for every device from the template and the table. Nothing is touched.')
    $tips.SetTip($dryButton, 'Log in to every device read-only, read its configuration and say which lines are already there. Nothing is changed. Apply is only possible after a dry run of this exact plan.')
    $tips.SetTip($applyButton, 'Change the devices: the canary devices first, each under a rollback timer, every command in the audit log. You are asked first.')
    $tips.SetTip($stopButton, 'Stop: devices not yet started are left alone. A device in the middle of its change is let go; its rollback timer brings it back.')
    $tips.SetTip($csvButton, 'Save the table in view as a CSV file (opens in Excel).')
    $tips.SetTip($logButton, 'The log of the last run: what was sent to which device.')
    $tips.SetTip($auditButton, 'The audit log of every rollout on this PC (Logs\audit.log).')

    $grid.AccessibleName = 'Output table'
    $viewBox.AccessibleName = 'View'
    $right.Controls.Add($grid)
    $right.Controls.Add($actions)
    $right.Controls.Add($topBar)
    $right.Controls.Add((& $header 'Output'))

    $shell.Body.Controls.Add($right)
    $shell.Body.Controls.Add($left)
    # The keyboard goes as the window reads: left before right, top to bottom. Docked controls are added
    # the other way round, so the order is said here.
    $left.TabIndex = 0; $right.TabIndex = 1
    $templateBox.TabIndex = 0; $valuesBox.TabIndex = 1; $loadRow.TabIndex = 2; $grid1.TabIndex = 3
    $topBar.TabIndex = 0; $grid.TabIndex = 1; $actions.TabIndex = 2

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 250

    # ---- behaviour ----------------------------------------------------------------------
    $setStatus = { param([string]$Text, [string]$Level = 'Info')
        $status.Text = $Text
        $status.Tag = $(if ($Level -eq 'Info') { 'muted' } else { '' })
        $status.ForeColor = switch ($Level) { 'Warning' { $theme.Warning } 'Danger' { $theme.Danger } 'Success' { $theme.Success } default { $theme.TextMuted } }
    }.GetNewClosure()

    $running = { [bool]($st.Rollout -and -not $st.Rollout.Done) }.GetNewClosure()

    $refresh = {
        $busy = (& $running)
        $plan = $st.Plan
        $valid = [bool]($plan -and $plan.CanBeApplied)
        $planButton.Enabled = -not $busy
        $dryButton.Enabled = (-not $busy) -and $valid
        $applyButton.Enabled = (-not $busy) -and $valid -and [bool]$plan.DryRunHash -and ($plan.DryRunHash -eq $plan.Hash)
        $stopButton.Enabled = $busy
        foreach ($c in @($templateBox, $valuesBox, $loadCsv, $loadTemplate, $loginBox, $enableBox, $atOnce, $canaryBox, $minutesBox, $safeCheck, $verifyCheck, $saveCheck)) { $c.Enabled = -not $busy }
        $csvButton.Enabled = (-not $busy) -and ($grid.DataSource -ne $null) -and ($grid.RowCount -gt 0)
        $logButton.Enabled = [bool]($st.Rollout -and @($st.Rollout.LogPaths).Count -gt 0)
        $auditButton.Enabled = (Test-Path -LiteralPath (Get-PSTermRolloutAuditPath -Root $State.Root))
    }.GetNewClosure()

    $showView = {
        $view = [string]$viewBox.SelectedItem
        if (-not $view) { $view = 'Plan' }
        # Assigned, not returned from an if-expression: PowerShell would unroll a DataTable into its rows.
        if ($view -eq 'Plan lines') { $table = $st.LinesTable } elseif ($view -eq 'Results') { $table = $st.ResultTable } elseif ($view -eq 'Devices') { $table = $st.HostsTable } else { $table = $st.PlanTable }
        $grid.DataSource = $table
        foreach ($col in $grid.Columns) {
            $col.SortMode = 'Automatic'
            if ($col.ValueType -in @([long], [double], [int])) { $col.DefaultCellStyle.Alignment = 'MiddleRight'; $col.HeaderCell.Style.Alignment = 'MiddleRight' }
        }
        & $refresh
    }.GetNewClosure()
    $viewBox.Add_SelectedIndexChanged($showView)

    $grid.Add_CellFormatting({
        param($sender, $e)
        if ($e.RowIndex -lt 0 -or $e.ColumnIndex -lt 0 -or $null -eq $e.Value) { return }
        $name = $sender.Columns[$e.ColumnIndex].Name
        if ($name -notin @('Status', 'Problems', 'Warnings', 'State', 'Error')) { return }
        $v = [string]$e.Value
        if ($v -match '^(Failed|TimedOut|refused)$' -or ($name -in @('Problems', 'Error') -and $v)) { $e.CellStyle.ForeColor = $theme.Danger }
        elseif ($v -match '^(Canceled|Skipped|not sent)$' -or ($name -eq 'Warnings' -and $v)) { $e.CellStyle.ForeColor = $theme.Warning }
        elseif ($v -match '^(OK|sent|present)$') { $e.CellStyle.ForeColor = $theme.Success }
    }.GetNewClosure())

    $invalidate = {
        if (& $running) { return }
        if ($st.Plan) {
            $st.Plan = $null
            & $setStatus 'The template or the table changed: make the plan again.' 'Warning'
        }
        & $refresh
    }.GetNewClosure()
    $templateBox.Add_TextChanged($invalidate)
    $valuesBox.Add_TextChanged($invalidate)

    $fillCredentials = {
        $loginBox.Items.Clear(); $enableBox.Items.Clear()
        [void]$loginBox.Items.Add('(each connection''s own login)'); [void]$enableBox.Items.Add('(none)')
        foreach ($c in @($State.Store.credentials)) { [void]$loginBox.Items.Add([string]$c.name); [void]$enableBox.Items.Add([string]$c.name) }
        $loginBox.SelectedIndex = 0; $enableBox.SelectedIndex = 0
    }.GetNewClosure()

    $readInt = { param($Box, [string]$Label, [int]$Min, [int]$Max)
        $n = 0
        if (-not [int]::TryParse($Box.Text.Trim(), [ref]$n) -or $n -lt $Min -or $n -gt $Max) { throw "${Label}: a number from $Min to $Max." }
        $n
    }.GetNewClosure()

    $makePlan = {
        try {
            $rows = @(ConvertFrom-PSTermRolloutTable -Text $valuesBox.Text)
            $profiles = @($State.Store.profiles | Where-Object { $_.type -ne 'Shell' })
            $plan = New-PSTermRolloutPlan -Template $templateBox.Text -Row $rows -Profile $profiles -Root $State.Root
        }
        catch { & $setStatus $_.Exception.Message 'Danger'; return $false }
        $st.Plan = $plan

        $planRows = @($plan.Items | ForEach-Object {
            [pscustomobject][ordered]@{ Row = $_.Index; Target = $_.Target; Lines = @($_.Lines).Count; Problems = (@($_.Problems) -join ' '); Warnings = (@($_.Warnings) -join ' ') }
        })
        foreach ($p in @($plan.Problems)) { $planRows = @([pscustomobject][ordered]@{ Row = 0; Target = '(the plan)'; Lines = 0; Problems = $p; Warnings = '' }) + $planRows }
        $lineRows = New-Object System.Collections.Generic.List[object]
        foreach ($i in $plan.Items) { foreach ($l in @($i.Lines)) { $lineRows.Add([pscustomobject][ordered]@{ Target = $i.Target; Line = $l }) } }
        $st.PlanTable = ConvertTo-PSTermDataTable -Row $planRows
        $st.LinesTable = ConvertTo-PSTermDataTable -Row $lineRows.ToArray()
        $viewBox.SelectedIndex = 0
        & $showView

        $bad = @($plan.Items | Where-Object { @($_.Problems).Count -gt 0 }).Count + @($plan.Problems).Count
        $warn = @($plan.Items | Where-Object { @($_.Warnings).Count -gt 0 }).Count
        if ($plan.CanBeApplied) {
            $total = @($plan.Items | ForEach-Object { @($_.Lines).Count } | Measure-Object -Sum).Sum
            & $setStatus ("Plan: $(Format-PSTermCount $total 'line') for $(Format-PSTermCount @($plan.Items).Count 'device')$(if ($warn) { ", $warn with a warning" }). Next: Dry run.") $(if ($warn) { 'Warning' } else { 'Info' })
        }
        else { & $setStatus "The plan has $(Format-PSTermCount $bad 'problem') (see the Plan view). Nothing can be run until $(if ($bad -eq 1) { 'it is' } else { 'they are' }) fixed." 'Danger' }
        & $refresh
        return $true
    }.GetNewClosure()

    $finish = {
        $timer.Stop()
        $ro = $st.Rollout
        $prepared = ''
        try {
            $st.ResultTable = ConvertTo-PSTermDataTable -Row @($ro.Rows)
            $st.HostsTable = ConvertTo-PSTermDataTable -Row @($ro.Hosts)
        }
        catch { $prepared = $_.Exception.Message; $st.ResultTable = ConvertTo-PSTermDataTable -Row @(); $st.HostsTable = ConvertTo-PSTermDataTable -Row @() }

        $ok = @($ro.Hosts | Where-Object { $_.Status -eq 'OK' }).Count
        $total = @($ro.Hosts).Count
        $secs = [Math]::Round(($ro.Finished - $ro.Started).TotalSeconds, 1)
        $level = 'Info'
        if ($ro.Mode -eq 'DryRun') {
            if ($ok -eq $total -and -not $ro.Cancelled) { $text = "Dry run passed: $ok of $total devices read in $secs s. Apply is now possible."; $level = 'Success' }
            else { $text = "Dry run: $ok of $total devices read. Apply stays locked until a dry run reads every device."; $level = 'Warning' }
        }
        else {
            $text = "Apply: $ok of $total devices done in $secs s"
            if ($ro.Halted) { $text += ". HALTED: $($ro.Halted)"; $level = 'Danger' }
            elseif ($ok -ne $total) { $text += ' - see the Devices view'; $level = 'Warning' }
            else { $level = 'Success' }
        }
        if ($ro.AuditError) { $text += ". The audit log could not be written: $($ro.AuditError)"; $level = 'Danger' }
        if ($prepared) { $text += ". The results could not be shown as a table: $prepared"; $level = 'Warning' }
        & $setStatus $text $level
        $viewBox.SelectedIndex = $(if ($ok -ne $total) { 3 } else { 2 })
        & $showView
    }.GetNewClosure()

    $timer.Add_Tick({
        $ro = $st.Rollout
        if (-not $ro) { $timer.Stop(); return }
        [void](Update-PSTermRollout -Rollout $ro)
        if ($ro.Done) { & $finish; return }
        $done = @($ro.Run.Jobs | Where-Object { $_.Done }).Count
        $stage = $ro.Stages[$ro.StageIndex].Name
        & $setStatus "$(if ($ro.Mode -eq 'DryRun') { 'Reading' } else { 'Changing' }) devices ($stage)... $done of $(@($ro.Run.Jobs).Count) done"
    }.GetNewClosure())

    $startRun = { param([string]$Mode)
        $plan = $st.Plan
        if (-not $plan -or -not $plan.CanBeApplied) { & $setStatus 'Make a plan without problems first.' 'Warning'; return $false }
        $opts = @{}
        try {
            $parallel = & $readInt $atOnce 'Devices at once' 1 64
            $canary = & $readInt $canaryBox 'Canary devices' 0 64
            $minutes = & $readInt $minutesBox 'Rollback after' 2 60
        }
        catch { & $setStatus $_.Exception.Message 'Warning'; return $false }

        if ($Mode -eq 'Apply') {
            $total = @($plan.Items | ForEach-Object { @($_.Lines).Count } | Measure-Object -Sum).Sum
            $warned = @($plan.Items | Where-Object { @($_.Warnings).Count -gt 0 } | ForEach-Object { "  $($_.Target): $(@($_.Warnings) -join ' ')" })
            $first = @($plan.Items | Select-Object -First $canary | ForEach-Object { $_.Target })
            $message = "This changes real devices.`r`n`r`n$total lines to $(@($plan.Items).Count) devices.`r`n" +
                $(if ($canary -gt 0 -and $canary -lt @($plan.Items).Count) { "Canary first: $($first -join ', '). The others only follow if every canary device comes out clean.`r`n" } else { "No canary: every device is changed at once.`r`n" }) +
                $(if ($safeCheck.Checked) { "Each device gets a rollback timer of $minutes minutes$(if ($verifyCheck.Checked) { ', canceled only after a second login works' } else { ', canceled without checking the way in (the second-login check is off)' }).`r`n" } else { "THE ROLLBACK TIMER IS OFF: a change that cuts you off stays.`r`n" }) +
                $(if ($saveCheck.Checked) { "The configuration is saved afterward.`r`n" } else { "The configuration is not saved; a reload undoes the change.`r`n" }) +
                $(if ($warned.Count -gt 0) { "`r`nWarnings:`r`n" + ($warned -join "`r`n") + "`r`n" } else { '' }) +
                "`r`nEvery command is written to the audit log. Apply now?"
            $go = $false
            if ($Confirm) { $go = [bool](& $Confirm $message) }
            else { $go = ((Show-PSTermMessage -Theme $theme -Owner $form -Title 'Apply the rollout?' -Buttons YesNo -Level Warning -Message $message) -eq 'Yes') }
            if (-not $go) { return $false }
        }

        $splat = @{
            Plan = $plan; Mode = $Mode; Store = $State.Store; Root = $State.Root; ThrottleLimit = $parallel
            Credential = $(if ($loginBox.SelectedIndex -gt 0) { [string]$loginBox.SelectedItem } else { '' })
            EnableCredential = $(if ($enableBox.SelectedIndex -gt 0) { [string]$enableBox.SelectedItem } else { '' })
        }
        if ($Mode -eq 'Apply') {
            $splat.CanaryCount = $canary; $splat.RollbackMinutes = $minutes; $splat.Safe = [bool]$safeCheck.Checked
            $splat.VerifyAgain = [bool]$verifyCheck.Checked; $splat.Save = [bool]$saveCheck.Checked; $splat.Confirmed = $true
        }
        if ($SessionFactory) { $splat.SessionFactory = $SessionFactory }
        try { $st.Rollout = Start-PSTermRollout @splat }
        catch { & $setStatus $_.Exception.Message 'Danger'; return $false }

        & $setStatus "$(if ($Mode -eq 'DryRun') { 'Reading' } else { 'Changing' }) devices... 0 of $(@($plan.Items).Count) done"
        & $refresh
        $timer.Start()
        return $true
    }.GetNewClosure()

    $planButton.Add_Click({ [void](& $makePlan) }.GetNewClosure())
    $dryButton.Add_Click({ [void](& $startRun 'DryRun') }.GetNewClosure())
    $applyButton.Add_Click({ [void](& $startRun 'Apply') }.GetNewClosure())
    $stopButton.Add_Click({ if ($st.Rollout -and -not $st.Rollout.Done) { Stop-PSTermRollout -Rollout $st.Rollout; if ($st.Rollout.Done) { & $finish } } }.GetNewClosure())

    $loadCsv.Add_Click({
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Filter = 'CSV or text file (*.csv;*.txt)|*.csv;*.txt|All files (*.*)|*.*'
        try { if ($dlg.ShowDialog($form) -eq 'OK') { $valuesBox.Text = [System.IO.File]::ReadAllText($dlg.FileName, [System.Text.Encoding]::UTF8) } }
        catch { & $setStatus "The file could not be read: $($_.Exception.Message)" 'Danger' }
        finally { $dlg.Dispose() }
    }.GetNewClosure())
    $loadTemplate.Add_Click({
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Filter = 'Text file (*.txt;*.cfg;*.conf)|*.txt;*.cfg;*.conf|All files (*.*)|*.*'
        try { if ($dlg.ShowDialog($form) -eq 'OK') { $templateBox.Text = [System.IO.File]::ReadAllText($dlg.FileName, [System.Text.Encoding]::UTF8) } }
        catch { & $setStatus "The file could not be read: $($_.Exception.Message)" 'Danger' }
        finally { $dlg.Dispose() }
    }.GetNewClosure())

    $csvButton.Add_Click({
        $table = $grid.DataSource
        if (-not $table -or $grid.RowCount -eq 0) { return }
        $out = New-Object System.Collections.Generic.List[object]
        foreach ($r in $table.Rows) { $o = [ordered]@{}; foreach ($c in $table.Columns) { $o[$c.ColumnName] = $(if ($r[$c] -is [System.DBNull]) { '' } else { $r[$c] }) }; $out.Add([pscustomobject]$o) }
        $dlg = New-Object System.Windows.Forms.SaveFileDialog
        $dlg.Filter = 'CSV file (*.csv)|*.csv'; $dlg.FileName = "rollout-$((Get-Date).ToString('yyyyMMdd-HHmm', [System.Globalization.CultureInfo]::InvariantCulture)).csv"
        try { if ($dlg.ShowDialog($form) -eq 'OK') { Export-PSTermPluginRows -Row $out.ToArray() -Path $dlg.FileName; & $setStatus "Saved $($dlg.FileName)" } }
        catch { & $setStatus "The file could not be saved: $($_.Exception.Message)" 'Danger' }
        finally { $dlg.Dispose() }
    }.GetNewClosure())

    $logButton.Add_Click({ if ($st.Rollout) { foreach ($p in @($st.Rollout.LogPaths)) { Start-Process notepad.exe -ArgumentList ('"' + $p + '"') } } }.GetNewClosure())
    $auditButton.Add_Click({
        $p = Get-PSTermRolloutAuditPath -Root $State.Root
        if (Test-Path -LiteralPath $p) { Start-Process notepad.exe -ArgumentList ('"' + $p + '"') }
    }.GetNewClosure())

    # Closing the window during a run lets the devices go; a rollback timer brings back any that were half-way.
    $form.Add_FormClosing({
        $timer.Stop()
        if ($st.Rollout -and -not $st.Rollout.Done) { try { Stop-PSTermRollout -Rollout $st.Rollout } catch { } }
    }.GetNewClosure())
    $form.Add_Shown({ $templateBox.Focus() | Out-Null }.GetNewClosure())

    & $fillCredentials
    $st.PlanTable = ConvertTo-PSTermDataTable -Row @(); $st.LinesTable = ConvertTo-PSTermDataTable -Row @()
    $st.ResultTable = ConvertTo-PSTermDataTable -Row @(); $st.HostsTable = ConvertTo-PSTermDataTable -Row @()
    $viewBox.SelectedIndex = 0
    & $refresh

    Set-PSTermFormTheme -Control $form -Theme $theme
    Set-PSTermGridTheme -Grid $grid -Theme $theme

    [pscustomobject]@{
        Shell = $shell; Form = $form; State = $st; Grid = $grid; Status = $status; ViewBox = $viewBox
        TemplateBox = $templateBox; ValuesBox = $valuesBox
        PlanButton = $planButton; DryButton = $dryButton; ApplyButton = $applyButton; StopButton = $stopButton
        CanaryBox = $canaryBox; AtOnce = $atOnce; SafeCheck = $safeCheck; VerifyCheck = $verifyCheck; SaveCheck = $saveCheck
        MakePlan = $makePlan; StartRun = $startRun; Timer = $timer
        Poll = { $timer.Stop(); [void](Update-PSTermRollout -Rollout $st.Rollout); if ($st.Rollout.Done) { & $finish } else { $timer.Start() } }.GetNewClosure()
    }
}

function Show-PSTermRolloutDialog {
    <#
    .SYNOPSIS
        Open the rollout window.
    #>
    param([Parameter(Mandatory)]$State)
    $dialog = New-PSTermRolloutDialog -State $State
    try { [void](Show-PSTermDialogShell -Shell $dialog.Shell -State $State) }
    finally { $dialog.Timer.Dispose() }
}

#endregion
