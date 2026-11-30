#region Snippets that wait

# The window side of src\SnippetScript.ps1: ask, then let a timer carry a script through a tab's connection.

function Get-PSTermScreenTail {
    <#
    .SYNOPSIS
        The rows on a terminal's screen (@wait looks at the last few that hold text).
    #>
    param([Parameter(Mandatory)]$Terminal, $SyncRoot = $null)

    # Every row that is on the screen: what a person looking at the window sees (the text may be at the top of it).
    # The reader thread writes the screen under its lock, so it is read under it too.
    if ($SyncRoot) { [System.Threading.Monitor]::Enter($SyncRoot) }
    try {
        $screen = $Terminal.Screen
        $first = [int]$screen.HistoryCount
        @(0..([int]$screen.Rows - 1) | ForEach-Object { [string]$screen.GetLineText($first + $_) })
    }
    finally { if ($SyncRoot) { [System.Threading.Monitor]::Exit($SyncRoot) } }
}

function Start-PSTermSnippetScript {
    <#
    .SYNOPSIS
        Show what a snippet with directives will do, and on a yes start it on the tab.
    .PARAMETER NoConfirm
        For the tests: do not ask.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [Parameter(Mandatory)]$Snippet, [Parameter(Mandatory)][string]$Text, [hashtable]$Value = @{}, [switch]$NoConfirm)

    $steps = $null
    try { $steps = @(ConvertTo-PSTermSnippetSteps -Text $Text -Value $Value) }
    catch {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title ([string]$Snippet.name) -Level Warning -Message "The snippet cannot be run: $($_.Exception.Message)")
        return $null
    }
    if ($steps.Count -eq 0) { Set-PSTermStatusMessage -State $State -Message 'The snippet has nothing to do.' -Level Warning; return $null }

    $existing = @($State.SnippetRuns | Where-Object { $_.Tab -eq $Tab -and $_.Run.Status -eq 'Running' })
    if ($existing.Count -gt 0) {
        Set-PSTermStatusMessage -State $State -Message "A snippet is already running in this tab: '$($existing[0].Run.Name)'. Stop it first." -Level Warning
        return $null
    }

    $lines = @(Format-PSTermSnippetSteps -Step $steps)
    $plain = @($steps | Where-Object { $_.Kind -eq 'send' } | ForEach-Object { $_.Lines } | ForEach-Object { $_ })
    $warning = Get-PSTermPasteWarning -Text ($plain -join "`n")
    if (-not $NoConfirm) {
        $shown = @($lines | Select-Object -First 16)
        $preview = ($shown -join "`r`n") + $(if ($lines.Count -gt $shown.Count) { "`r`n... and $($lines.Count - $shown.Count) more" } else { '' })
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title ([string]$Snippet.name) -Buttons YesNo -Level $(if ($warning) { 'Warning' } else { 'Info' }) `
            -Message ("Run this on '$($Tab.Profile.name)'? Lines are typed and run as if you had entered them; the lines in brackets are what PSTerm does between them. It can be stopped from the command palette.`r`n`r`n$preview" + $(if ($warning) { "`r`n`r`n$warning" } else { '' }))
        if ($answer -ne 'Yes') { return $null }
    }

    $run = New-PSTermSnippetRun -Step $steps -Name ([string]$Snippet.name)
    $entry = [pscustomobject]@{ Tab = $Tab; Run = $run; Clock = [System.Diagnostics.Stopwatch]::StartNew(); LastMessage = '' }
    [void]$State.SnippetRuns.Add($entry)
    if (-not $State.SnippetTimer) {
        $timer = New-Object System.Windows.Forms.Timer
        $timer.Interval = 100
        $timer.Add_Tick({ Update-PSTermSnippetRuns -State $State }.GetNewClosure())
        $State.SnippetTimer = $timer
    }
    $State.SnippetTimer.Start()
    Set-PSTermStatusMessage -State $State -Message "Snippet '$($Snippet.name)' is running..."
    $entry
}

function Update-PSTermSnippetRuns {
    <#
    .SYNOPSIS
        Carry every running snippet one step on; report the ones that ended. Called by the timer.
    #>
    param([Parameter(Mandatory)]$State)

    foreach ($entry in @($State.SnippetRuns)) {
        $tab = $entry.Tab; $run = $entry.Run
        if ($run.Status -eq 'Running') {
            if ($tab.Closed -or -not $tab.Session) { $run.Status = 'Failed'; $run.Message = 'The tab was closed.' }
            else {
                try {
                    $send = { param($t) $tab.Session.Send($t) }.GetNewClosure()
                    $secret = {
                        param($name)
                        $cred = @($State.Store.credentials) | Where-Object { $_.name -eq $name } | Select-Object -First 1
                        if ($cred) { Get-PSTermSecret -Root $State.Root -Key ([string]$cred.secretKey) } else { $null }
                    }.GetNewClosure()
                    [void](Step-PSTermSnippetRun -Run $run -Screen (Get-PSTermScreenTail -Terminal $tab.Control.Terminal -SyncRoot $(if ($tab.Control.PSObject.Properties['SyncRoot']) { $tab.Control.SyncRoot } else { $null })) -Chunks ([int]$tab.Session.DataChunks) -NowMs $entry.Clock.ElapsedMilliseconds -Send $send -GetSecret $secret)
                }
                catch { $run.Status = 'Failed'; $run.Message = $_.Exception.Message }
            }
        }
        if ($run.Status -eq 'Running') {
            if ($run.Message -and $run.Message -ne $entry.LastMessage) { $entry.LastMessage = $run.Message; Set-PSTermStatusMessage -State $State -Message "Snippet '$($run.Name)': $($run.Message)" }
        }
        else {
            [void]$State.SnippetRuns.Remove($entry)
            $level = $(if ($run.Status -eq 'Done') { 'Info' } else { 'Warning' })
            Set-PSTermStatusMessage -State $State -Message $(if ($run.Status -eq 'Done') { "Snippet '$($run.Name)' finished." } else { "Snippet '$($run.Name)' stopped: $($run.Message)" }) -Level $level
        }
    }
    if ($State.SnippetRuns.Count -eq 0 -and $State.SnippetTimer) { $State.SnippetTimer.Stop() }
}

function Stop-PSTermSnippetRun {
    <#
    .SYNOPSIS
        Stop the snippet that is running in the active tab (or in every tab with -All).
    #>
    param([Parameter(Mandatory)]$State, [switch]$All)

    $tab = Get-PSTermActiveTab -State $State
    $stopped = 0
    foreach ($entry in @($State.SnippetRuns)) {
        if ($All -or $entry.Tab -eq $tab) { $entry.Run.Status = 'Failed'; $entry.Run.Message = 'Stopped by you.'; $stopped++ }
    }
    if ($stopped -eq 0) { Set-PSTermStatusMessage -State $State -Message 'No snippet is running in this tab.' -Level Warning; return }
    Update-PSTermSnippetRuns -State $State
}

#endregion
