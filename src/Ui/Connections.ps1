<#
.SYNOPSIS
    Opening a connection in a tab: quick connect, the session tab, the connection attempt and the login automation.

.DESCRIPTION
    Split out of MainWindow.ps1 without a change to any function; they share the window's state object
    and are loaded together with it (PSTerm.ps1).
#>

Set-StrictMode -Version Latest

# What a device or ssh says when it refuses a login.
$script:PSTermAuthFailedPattern = '(permission denied|authentication failed|access denied|login invalid|login incorrect|bad passwords|too many authentication failures|no more authentication methods)'

function Invoke-PSTermQuickConnect {
    param([Parameter(Mandatory)]$State)

    $text = $State.QuickBox.Text.Trim()
    if (-not $text) { return }

    # An exact profile name wins over parsing, so saved sessions are reachable by name.
    $profile = Get-PSTermProfileByName -Store $State.Store -Name $text
    $temporary = $false
    if (-not $profile) {
        $profile = ConvertFrom-PSTermQuickConnect -Text $text
        $temporary = $true
    }

    if (-not $profile) {
        Set-PSTermStatusMessage -State $State -Message "Could not read '$text'. Type a host, user@host, host:port or COM3." -Level Warning
        return
    }

    if ($temporary -and $profile.type -in @('SSH', 'Telnet')) {
        $hostText = if ($profile.type -eq 'SSH') { [string]$profile.ssh.host } else { [string]$profile.telnet.host }
        if ([PSTerm.Automation.NameLookup]::LooksLikeAddress($hostText)) { $profile.autoName = $true }
    }

    $State.QuickBox.Text = ''
    New-PSTermSessionTab -State $State -Profile $profile -Temporary:$temporary
}

function Connect-PSTermProfileById {
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id)
    $profile = Get-PSTermProfileById -Store $State.Store -Id $Id
    if ($profile) { New-PSTermSessionTab -State $State -Profile $profile }
}

function Connect-PSTermProfileAs {
    <#
    .SYNOPSIS
        Open a saved connection with another login, this once: a saved credential, or a user name whose
        password is typed at the prompt. The saved connection is not changed.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$Id, $Credential, [string]$User = '')

    $saved = Get-PSTermProfileById -Store $State.Store -Id $Id
    if (-not $saved) { return }
    $copy = Copy-PSTermObject -Value $saved
    $copy.credentialKey = ''
    if ($Credential) {
        $copy.loginCredentialId = [string]$Credential.id
        if ($Credential.username) { $copy.ssh.user = '' }
    }
    else {
        if (-not $User) {
            $answer = Show-PSTermInputDialog -State $State -Title 'Connect as' -Prompt "User name to log in to $($copy.ssh.host) with:" -Tip 'The password is asked for by the device, in the terminal. No saved password is used.'
            if (-not $answer -or -not $answer.Value.Trim()) { return }
            $User = $answer.Value.Trim()
        }
        $copy.loginCredentialId = ''
        $copy.ssh.user = $User
        $copy | Add-Member -NotePropertyName askPassword -NotePropertyValue $true -Force
    }
    New-PSTermSessionTab -State $State -Profile $copy
}

function New-PSTermSessionTab {
    <#
    .SYNOPSIS
        Create a tab and its terminal, then start connecting.
    #>
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)]$Profile,
        # A connection that is not in the saved list (quick connect, a detected port).
        [switch]$Temporary,
        # What a tab being opened again had chosen for itself.
        [int]$BaudRate = 0,
        [string]$ManualLog = ''
    )

    $terminal = New-Object PSTerm.Render.TerminalControl
    $terminal.Dock = 'Fill'
    $look = Get-PSTermTerminalLook -Store $State.Store -Profile $Profile -Settings (Import-PSTermSettings -Root $State.Root)
    $terminal.Palette = Get-PSTermLookPalette -Look $look
    $terminal.KeyMap = New-PSTermKeyEncoder -Profile $Profile
    # Ctrl+Shift+6 goes along with Ctrl+C only where the device type is Cisco's: anything else prints it as ^^.
    $wanted = $(if ($Profile.terminal.PSObject.Properties['ctrlCAbort']) { [bool]$Profile.terminal.ctrlCAbort } else { $true })
    $terminal.CtrlCAbort = $wanted -and (Test-PSTermCiscoProfile -Profile $Profile)
    $terminal.SetFont((New-PSTermMonospaceFont -Family ([string]$Profile.terminal.fontFamily) -Size ([float]$Profile.terminal.fontSize)))
    Set-PSTermTerminalHighlights -State $State -Terminal $terminal -On $look.Highlight -Driver ([string]$Profile.devicePreset)
    $terminal.FixedColumns = [int]$look.Columns
    Set-PSTermMouseOptions -State $State -Terminal $terminal

    $State.PaneHost.Controls.Add($terminal)

    $item = $State.TabStrip.Add([string]$Profile.name, $null)
    # On screen at once, in a free pane or the active one, so the control below is made at its real size.
    $State.PaneHost.ShowNew($terminal, $item)
    $item.Tooltip = Get-PSTermProfileTarget -Profile $Profile
    $item.State = [PSTerm.Render.TabState]::Connecting
    if ($Profile.mark) {
        $item.Mark = Get-PSTermMarkColour -Name ([string]$Profile.mark)
    }

    # The control must be realised before its grid size is meaningful, so the
    # transport is told the real size rather than the 80x24 default.
    $terminal.CreateControl()
    [System.Windows.Forms.Application]::DoEvents()

    $tab = [pscustomobject]@{
        Item        = $item
        Control     = $terminal
        Session     = $null
        Profile     = $Profile
        Temp        = [bool]$Temporary
        Closed      = $false
        Logger      = $null
        # A log started by hand on this tab: it carries on over a reconnect.
        ManualLog   = $ManualLog
        LogPath     = ''
        RemoteTitle = ''
        AutoInputStarted = $false
        CustomTitle = $false
        # Automatic reconnection: when the session came up, whether the device refused the login, what was
        # last typed, how many attempts in a row, and the timer that waits between them.
        ConnectedAt = $null
        AuthFailed  = $false
        LastCommand = ''
        Typed       = @{ Buffer = '' }
        ReconnectAttempt = 0
        ReconnectTimer = $null
        SeenBytes   = 0
        User        = ''
        Password    = $null
        Probe       = $null
        # "First available port": the tab holds a copy of the connection with the port it took.
        AutoPort    = $false
        # A line speed chosen on the tab; 0 takes the connection's.
        BaudRate    = $BaudRate
        # The colour of this tab, by name or '#RRGGBB': the connection's when opened, or what was chosen on the tab.
        Mark        = [string]$Profile.mark
        # "Tell me when it goes quiet / prints ...": what is waited for, or nothing.
        Watch       = $null
        WaitingForPort = $false
        Backend     = $null
        # How often the "no matching algorithm" help was said yes to for this tab: the device can lack a key exchange,
        # then a host key type, a cipher and a MAC one after the other, and ssh reports only the first. At most four.
        NegotiationHelps = 0
        HostKeyHelps = 0
    }
    $State.Tabs.Add($tab)
    $item.Tag = $tab
    Show-PSTermTabContent -State $State

    # In the split view a click into a pane makes its tab the selected one, so the commands act on it.
    # The click, not the focus: Windows moves the focus to a neighbour when a terminal is closed.
    # Its pane becomes the active one first, so the tab stays where it is (an active empty pane would take it).
    $terminal.Add_MouseDown({
        if (-not $State.Tabs.Contains($tab)) { return }
        $pane = $State.PaneHost.IndexOfPane($terminal)
        if ($pane -ge 0 -and $State.PaneHost.ActivePane -ne $pane) { $State.PaneHost.ActivePane = $pane }
        if ($State.TabStrip.SelectedItem -ne $tab.Item) { $State.TabStrip.SelectedIndex = $State.TabStrip.IndexOf($tab.Item) }
    }.GetNewClosure())

    # Input, resize and the other handlers belong to the terminal, not to one
    # connection attempt, so they are wired once here.
    $terminal.Add_Input({
        param($sender, $e)
        $session = $tab.Session
        if (-not $session) { return }

        if ($e.IsPaste) {
            if ($session.IsPacing -or (Test-PSTermPacePaste -State $State -Tab $tab -Text $e.Text)) {
                $lines = [int](Import-PSTermSettings -Root $State.Root).pacePasteLines
                $session.SendPaced($e.Text, [Math]::Max(1, $lines))
                return
            }
        }
        elseif (-not $e.IsReply -and $session.IsPacing) {
            # Typing while a paste is being fed in means the operator wants it stopped.
            $session.CancelPaced()
        }
        if (-not $e.IsPaste -and -not $e.IsReply) {
            $typed = ConvertTo-PSTermTypedLine -State $tab.Typed -Text $e.Text
            if ($null -ne $typed -and $typed.Trim()) { $tab.LastCommand = $typed.Trim() }
        }
        $session.Send($e.Text)
    }.GetNewClosure())

    $terminal.Add_TerminalResized({
        param($sender, $e)
        if ($tab.Session) { $tab.Session.Resize($e.Cols, $e.Rows) }
        Update-PSTermStatus -State $State
    }.GetNewClosure())

    # Multi-line paste into a terminal that has not asked for bracketed paste runs
    # every line as it lands. Ask first.
    $terminal.Add_PasteRequested({
        param($sender, $e)
        $current = Import-PSTermSettings -Root $State.Root
        # Always asked when the text holds a command that can take the device out of service (reload,
        # erase, ...) or a character that is not what it looks like. The plain "this many lines" question
        # is for a paste that runs line by line, and can be turned off.
        $warning = Get-PSTermPasteWarning -Text $e.Text
        if (-not $warning -and ($e.Bracketed -or -not $current.confirmMultilinePaste -or ($e.LineCount -lt 2 -and $e.Text.IndexOf("`r") -ge 0))) { return }
        $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form `
            -Title 'Paste' -Buttons YesNo -Level $(if ($warning) { 'Warning' } else { 'Info' }) `
            -Message ($(if ($e.LineCount -lt 2) { 'Paste this line?' } elseif ($e.Bracketed) { "Paste $($e.LineCount) lines? The other end asked to receive a paste as one block, so it should wait for Enter." } else { "Paste $($e.LineCount) lines? Each line break is sent as Enter, so every line runs as soon as it arrives." }) + $(if ($warning) { "`r`n`r`n$warning" } else { '' }))
        if ($answer -ne 'Yes') { $e.Cancel = $true }
    }.GetNewClosure())

    $terminal.Add_TitleChanged({
        param($sender, $e)
        # Windows titles a console with the path of the program in it (ssh.exe): that says nothing.
        if (-not $e.Text -or $e.Text -match '[\\/][^\\/]+\.exe\s*$') { return }
        # The tab keeps the profile name: it is what the operator chose and it
        # fits. The host's own title goes where there is room for it.
        $tab.RemoteTitle = $e.Text
        $tab.Item.Tooltip = $e.Text
        Update-PSTermStatus -State $State
    }.GetNewClosure())

    $terminal.Add_LinkHovered({
        param($sender, $e)
        if ($e.Url) { Set-PSTermStatusMessage -State $State -Message "Ctrl+click opens $($e.Url)" }
        elseif ($State.StatusLeft.Text -like 'Ctrl+click opens *') { Set-PSTermStatusMessage -State $State -Message '' }
    }.GetNewClosure())
    $terminal.Add_LinkClicked({
        param($sender, $e)
        Open-PSTermTerminalLink -State $State -Url $e.Url -Shown $e.Shown
    }.GetNewClosure())
    $terminal.Add_BellRang({ Invoke-PSTermBell -State $State -Tab $tab }.GetNewClosure())

    Start-PSTermConnection -State $State -Tab $tab

    Update-PSTermPortMarks -State $State
    Update-PSTermStatus -State $State
    $terminal.Focus() | Out-Null
    $tab
}

function Test-PSTermPacePaste {
    <#
    .SYNOPSIS
        Whether a paste into this tab should be fed to the device in paced blocks.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [string]$Text = '')

    # A device that asked for bracketed paste takes the whole block as one unit.
    if ($Text.StartsWith([string][char]27 + '[200~', [System.StringComparison]::Ordinal)) { return $false }

    switch ([string](Import-PSTermSettings -Root $State.Root).pacePaste) {
        'All'   { return $true }
        'Off'   { return $false }
        'Serial' { return ($Tab.Profile.type -eq 'Serial') }
        # A console, or a prompt that looks like a switch's or router's: those print log messages into the paste.
        'Auto' {
            if ($Tab.Profile.type -eq 'Serial') { return $true }
            try { return [bool]$Tab.Session.LooksLikeNetworkDevice() } catch { return $false }
        }
        default { return $false }
    }
}

function Stop-PSTermConnectionAttempt {
    <#
    .SYNOPSIS
        End a tab's connection attempt before it started, saying why in the terminal.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [Parameter(Mandatory)][string]$Message, [string]$Level = 'Warning')

    $Tab.Closed = $true
    $Tab.Item.State = [PSTerm.Render.TabState]::Failed
    $State.TabStrip.Invalidate()
    try { $Tab.Control.Feed("`r`n  $Message`r`n") } catch { }
    Set-PSTermStatusMessage -State $State -Message $Message -Level $Level
    Update-PSTermStatus -State $State
}

function Start-PSTermConnection {
    <#
    .SYNOPSIS
        Work out who to log in as, check an unknown SSH host key, then connect.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)

    $profile = $Tab.Profile
    $Tab.User = ''
    $Tab.Password = $null

    if ($profile.type -eq 'Serial' -and ($Tab.AutoPort -or (Test-PSTermAutoPort -Name $profile.serial.portName))) {
        if (-not (Set-PSTermTabSerialPort -State $State -Tab $Tab)) { return }
        $profile = $Tab.Profile
    }

    if ($profile.type -ne 'SSH') {
        if ($profile.type -eq 'Telnet') {
            $login = Resolve-PSTermLogin -Store $State.Store -Root $State.Root -Profile $profile
            $Tab.Password = $login.Password
            # A saved credential also answers the user name prompt.
            if ($login.Credential) { $Tab.User = [string]$login.User }
        }
        Complete-PSTermConnection -State $State -Tab $Tab
        return
    }

    $login = Resolve-PSTermLogin -Store $State.Store -Root $State.Root -Profile $profile
    $user = [string]$login.User
    if (-not $user) { $user = [string](Import-PSTermSettings -Root $State.Root).defaultSshUser }

    # No user anywhere: ask, rather than letting ssh quietly use the Windows account
    # name - which a device with centralised logins treats as a failed attempt.
    if (-not $user) {
        $answer = Show-PSTermInputDialog -State $State -Title 'SSH user name' `
            -Prompt "Which user should PSTerm log in to $($profile.ssh.host) as?" `
            -CheckboxText 'Remember user name for this connection' `
            -Tip 'PSTerm does not guess your Windows user name, because that is rarely the account on a switch or router.'
        if (-not $answer -or -not $answer.Value.Trim()) {
            Stop-PSTermConnectionAttempt -State $State -Tab $Tab -Message 'Not connected: no user name was given.'
            return
        }
        $user = $answer.Value.Trim()
        if ($answer.Checked -and -not $Tab.Temp) {
            $stored = Get-PSTermProfileById -Store $State.Store -Id ([string]$profile.id)
            if ($stored) { $stored.ssh.user = $user; Save-PSTermProfiles -Root $State.Root -Store $State.Store }
        }
    }
    $Tab.User = $user
    $Tab.Password = $login.Password
    $Tab.Item.Tooltip = "$user@$(Get-PSTermProfileTarget -Profile $profile)" -replace '@[^@]*@', '@'

    # An unknown host key is asked about in a dialog, before the session exists, so
    # the question never lands in the middle of a login in the terminal.
    if (-not (Test-PSTermHostKeyTrust -Store $State.Store -Profile $profile) -and -not $profile.ssh.proxyJump) {
        # The host as ssh will be given it: a short name with the folder's DNS domain added.
        $hostName = [string](Get-PSTermConnectProfile -Store $State.Store -Profile $profile -Settings (Import-PSTermSettings -Root $State.Root)).ssh.host
        $Tab.Control.Feed("`r`n  Checking the host key of $hostName...`r`n")
        Set-PSTermStatusMessage -State $State -Message "Checking the host key of $hostName..."
        $probeProfile = Copy-PSTermObject -Value $profile
        $probeProfile.ssh.host = $hostName
        $probe = [PSTerm.Automation.HostKeyProbe]::Start((New-PSTermSshOptions -Profile $probeProfile -User $user))
        $Tab.Probe = $probe

        $timer = New-Object System.Windows.Forms.Timer
        $timer.Interval = 100
        $timer.Add_Tick({
            if (-not $probe.Done) { return }
            $timer.Stop(); $timer.Dispose()
            if ($Tab.Closed) { return }

            $keys = @($probe.Keys)
            if (-not $probe.Known -and $keys.Count -gt 0) {
                $decision = Show-PSTermHostKeyDialog -State $State -HostName $hostName -Keys $keys
                if ($decision -eq 'Reject') {
                    Stop-PSTermConnectionAttempt -State $State -Tab $Tab -Message "Not connected: the host key of $hostName was not trusted."
                    return
                }
                # The window is painted again before the connection is set up, so the answered question
                # does not seem to hang there while ssh is being started.
                Set-PSTermStatusMessage -State $State -Message "Connecting to $hostName..."
                $State.Form.Refresh()
                try { [PSTerm.Automation.HostKeyProbe]::Trust($probe) }
                catch {
                    # A connection's own known_hosts can be somewhere that cannot be written; ssh then asks in the terminal.
                    Set-PSTermStatusMessage -State $State -Message "The host key could not be saved: $($_.Exception.Message)"
                }
                if ($decision -eq 'Always') {
                    $profile.ssh.autoAcceptHostKey = $true
                    $stored = Get-PSTermProfileById -Store $State.Store -Id ([string]$profile.id)
                    if ($stored) { $stored.ssh.autoAcceptHostKey = $true; Save-PSTermProfiles -Root $State.Root -Store $State.Store }
                }
            }
            Complete-PSTermConnection -State $State -Tab $Tab
        }.GetNewClosure())
        $timer.Start()
        return
    }

    Complete-PSTermConnection -State $State -Tab $Tab
}

function Set-PSTermTabSerialPort {
    <#
    .SYNOPSIS
        Give a "first available port" tab a port. Without one the tab waits for an adapter to be plugged in.
    .OUTPUTS
        True when the tab has a port and can connect.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)

    if (-not $Tab.AutoPort) {
        # The saved connection keeps saying "first available"; only this tab learns which port that was.
        $Tab.Profile = Copy-PSTermObject -Value $Tab.Profile
        $Tab.AutoPort = $true
    }
    $busy = @($State.Tabs | Where-Object { $_ -ne $Tab -and -not $_.Closed -and $_.Profile.type -eq 'Serial' } | ForEach-Object { [string]$_.Profile.serial.portName })
    $port = Resolve-PSTermSerialPort -Busy $busy

    if (-not $port) {
        $Tab.Profile.serial.portName = $script:PSTermAutoPort
        if (-not $Tab.WaitingForPort) {
            $Tab.WaitingForPort = $true
            $Tab.Item.State = [PSTerm.Render.TabState]::Connecting
            try {
                $Tab.Control.Feed("`r`n  Waiting for a serial port. Plug in the adapter, or close the tab to give up.`r`n")
                foreach ($problem in @(Get-PSTermSerialAdapterProblems)) { $Tab.Control.Feed("  $($problem.Message)`r`n") }
            }
            catch { }
            Set-PSTermStatusMessage -State $State -Message 'Waiting for a serial port to be plugged in.'
        }
        return $false
    }

    $Tab.WaitingForPort = $false
    $Tab.Profile.serial.portName = $port
    $Tab.Item.Tooltip = Get-PSTermProfileTarget -Profile $Tab.Profile
    $true
}

function Complete-PSTermConnection {
    <#
    .SYNOPSIS
        Build the transport and the session, wire up automation, and connect.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)

    $Profile = $Tab.Profile
    $terminal = $Tab.Control
    $item = $Tab.Item

    try {
        $backend = New-PSTermBackend -Profile (Get-PSTermConnectProfile -Store $State.Store -Profile $Profile -Settings (Import-PSTermSettings -Root $State.Root)) -Cols $terminal.Cols -Rows $terminal.Rows -User $Tab.User
        if ($Tab.AutoPort) { $backend.Settings.FollowNewPort = $true }
        if ($Tab.BaudRate -and $backend -is [PSTerm.Backends.SerialBackend]) { $backend.Settings.BaudRate = [int]$Tab.BaudRate }
        $Tab.Backend = $backend

        $encoding = ConvertTo-PSTermEnum ([PSTerm.Vt.TerminalEncoding]) $Profile.terminal.encoding ([PSTerm.Vt.TerminalEncoding]::Utf8)
        $decoder = New-Object PSTerm.Vt.StreamDecoder($encoding)

        $session = New-Object PSTerm.TerminalSession($backend, $terminal, $terminal.Terminal, $decoder)
        $session.SynchronizingObject = $terminal
        $Tab.Session = $session

        $loggerFailure = ''
        # {user} in the log file name is whoever actually logs in.
        $logProfile = Get-PSTermLoggingProfile -Store $State.Store -Profile $Profile
        if ($Tab.User -and $Tab.User -ne [string]$Profile.ssh.user) { $logProfile = Copy-PSTermObject -Value $logProfile; $logProfile.ssh.user = $Tab.User }
        if ($Tab.ManualLog) { $logProfile = Get-PSTermLogProfile -Profile $logProfile -Path $Tab.ManualLog }
        $logger = New-PSTermLogger -Profile $logProfile -Root $State.Root -Failure ([ref]$loggerFailure)
        if ($logger) {
            $Tab.LogPath = $logger.Path
            $session.Logger = $logger
            $Tab.Logger = $logger
        }
        elseif ($loggerFailure) {
            $terminal.Feed("`r`n  Logging is on for this connection but could not be started:`r`n  $loggerFailure`r`n`r`n")
            Set-PSTermStatusMessage -State $State -Message "Logging could not be started: $loggerFailure" -Level Warning
        }

        Add-PSTermAutomation -State $State -Tab $Tab -Session $session

        $session.Add_PacingMessage({
            param($sender, $e)
            Set-PSTermStatusMessage -State $State -Message $e.Message
        }.GetNewClosure())

        $session.Add_RuleMatched({
            param($sender, $e)
            if ($e.Message -eq 'auth-failed') { $Tab.AuthFailed = $true; return }
            if ($e.Message -ne 'hostkey-prompt' -or $Tab.Closed) { return }
            # Only reached when the pre-flight check could not read the key (a jump host,
            # an algorithm the scanner does not offer): ssh itself is asking.
            # The fingerprint ssh printed just above its question, so the decision is about a key that can be seen.
            $fingerprint = Get-PSTermFingerprintOnScreen -Control $Tab.Control
            $shown = $(if ($fingerprint) { "`r`n`r`nFingerprint: $fingerprint`r`n`r`nCompare it with the one from the device (show ssh / crypto key) if you can." } else { "`r`n`r`nssh did not show a fingerprint. Only trust it if you are sure this is the device." })
            $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Unknown host key' -Buttons YesNo -Level Warning `
                -Message "The server's host key is not known yet.$shown`r`n`r`nTrust it and continue connecting?"
            $Tab.Session.Send($(if ($answer -eq 'Yes') { "yes`r" } else { "no`r" }))
        }.GetNewClosure())

        $session.Add_SessionClosed({
            param($sender, $e)
            Complete-PSTermTab -State $State -Tab $Tab -Reason $e.Reason -ExitCode $e.ExitCode
        }.GetNewClosure())

        $session.Add_StatusChanged({
            param($sender, $e)
            Set-PSTermStatusMessage -State $State -Message $e.Message
        }.GetNewClosure())

        # Raised when the link is actually up. Telnet connects in the background, so
        # Connect() returning says nothing about it; the dot stays amber until then.
        $session.Add_Connected({
            param($sender, $e)
            if ($Tab.Closed) { return }
            # The adapter may have come back under another port number.
            if ($Tab.AutoPort -and $Tab.Backend.Settings.PortName -ne $Tab.Profile.serial.portName) {
                $Tab.Profile.serial.portName = $Tab.Backend.Settings.PortName
                $Tab.Item.Tooltip = Get-PSTermProfileTarget -Profile $Tab.Profile
                Update-PSTermPortMarks -State $State
            }
            # "Connected" for ssh only means that ssh.exe runs; the tab turns green when the login is through.
            if ($Tab.Profile.type -eq 'SSH') { Wait-PSTermLogin -State $State -Tab $Tab }
            else { Set-PSTermTabConnected -State $State -Tab $Tab }

            if ($Tab.Profile.autoName) {
                Register-PSTermAutoName -State $State -Profile $Tab.Profile
                Start-PSTermPromptNameWatch -State $State -Tab $Tab
            }

            # Lines to send once connected. Never put a password here: profiles.json
            # is plain text.
            if (-not $Tab.AutoInputStarted) {
                $Tab.AutoInputStarted = $true
                $autoInput = @($Tab.Profile.autoInput | Where-Object { $_ })
                if ($autoInput.Count -gt 0) {
                    # Auto-enable gets the prompt first; the commands follow it.
                    $hold = if ($Tab.Profile.autoEnable.enabled) { [int]$Tab.Profile.autoEnable.delayMs + 3000 } else { 0 }
                    Start-PSTermAutoInput -Tab $Tab -Lines $autoInput -InitialDelayMs $hold -State $State
                }
            }
        }.GetNewClosure())

        $session.Connect()
    }
    catch {
        $Tab.Closed = $true
        $item.State = [PSTerm.Render.TabState]::Failed
        $State.TabStrip.Invalidate()
        # The message itself, not PowerShell's "Exception calling Connect with 0 argument(s)" around it.
        $message = $_.Exception.GetBaseException().Message
        $advice = 'Press Ctrl+Shift+R to try again, or Ctrl+Shift+W to close the tab.'
        if ($Tab.Profile.type -eq 'Serial') {
            $ports = @([System.IO.Ports.SerialPort]::GetPortNames() | Sort-Object)
            # What went wrong is already said above; this adds the one thing to look at when there is no port at all.
            $why = $(if (-not $ports.Count) { ' Is the adapter plugged in?' } else { '' })
            $advice = "Serial ports on this PC now: $(if ($ports.Count) { $ports -join ', ' } else { 'none' }).$why`r`n  $advice"
            # What Windows knows about an adapter that is not working (no driver, turned off, an old chip).
            foreach ($problem in @(Get-PSTermSerialAdapterProblems)) { $advice = "$($problem.Message)`r`n  $advice" }
        }
        $terminal.Feed("`r`n  Could not connect.`r`n`r`n  $message`r`n`r`n  $advice`r`n")
        Set-PSTermStatusMessage -State $State -Message $message -Level Danger -Tab $Tab
    }

    Update-PSTermStatus -State $State
}

function Get-PSTermTabScreenText {
    <#
    .SYNOPSIS
        The text of the last lines of a terminal (a line that was wrapped is joined again), or an empty string.
    #>
    param([Parameter(Mandatory)]$Control, [int]$Lines = 40)
    try {
        $t = $Control.Terminal; $s = $t.Screen
        $last = [int]$s.HistoryCount + [int]$t.CursorY
        $first = [Math]::Max(0, $last - $Lines)
        return [string]$s.GetText($first, 0, $last, [int]$s.Cols, $false)
    }
    catch { '' }
}

function Invoke-PSTermSshNegotiationHelp {
    <#
    .SYNOPSIS
        When ssh gave up because the device offers nothing it will speak, say what the device offers and offer to allow
        exactly that for this connection.
    .DESCRIPTION
        Returns $true when a reconnect has been started. Nothing is changed without the user's yes, and only the
        algorithms the device itself offers (and this ssh still has) are allowed: not a blanket list of old ones.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)

    if ($Tab.Profile.type -ne 'SSH' -or $Tab.NegotiationHelps -ge 4) { return $false }
    $info = ConvertFrom-PSTermSshNegotiationError -Text (Get-PSTermTabScreenText -Control $Tab.Control)
    if (-not $info) { return $false }

    $thing = switch ($info.Kind) { 'kex' { 'key exchange method' } 'hostkey' { 'host key type' } 'cipher' { 'cipher' } default { 'MAC (integrity check)' } }
    $kind = $(if ($info.Kind -eq 'hostkey') { 'key' } else { [string]$info.Kind })
    $supported = @(Get-PSTermSshSupportedAlgorithms -Kind $kind)
    $fix = Get-PSTermSshNegotiationFix -ErrorInfo $info -Supported $supported
    $version = Get-PSTermSshVersion
    $versionText = $(if ($version) { " ($version)" } else { '' })

    if (-not $fix.Fixable) {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title "No common $thing" -Level Warning `
            -Message ("The device at $($info.Address) offers only: $($info.Offer -join ', ').`r`n`r`n" +
                "The installed ssh$versionText does not have any of them, and PSTerm cannot turn them back on. " +
                "Update the device, or install an older OpenSSH client that still has them."))
        return $false
    }

    $weakText = $(if ($fix.Weak.Count -gt 0) { "`r`n`r`nWeak (old and breakable): $($fix.Weak -join ', '). Allow this only for a device you cannot update, on a network you control." } else { '' })
    $missingText = $(if ($fix.Missing.Count -gt 0) { "`r`n`r`nThis ssh no longer has: $($fix.Missing -join ', ')." } else { '' })
    $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title "No common $thing" -Buttons YesNo -Level Warning `
        -Message ("ssh and $($info.Address) have no $thing in common: the device offers only $($info.Offer -join ', ').`r`n`r`n" +
            "Allow $($fix.Allowed -join ', ') for this connection and try again?$weakText$missingText`r`n`r`n" +
            "This adds  $($fix.Option)  to the connection's extra SSH options and changes nothing else.")
    if ($answer -ne 'Yes') { return $false }
    $Tab.NegotiationHelps++

    if (Add-PSTermSshOption -Profile $Tab.Profile -Option $fix.Option) {
        # A "connect as" tab holds a copy: the saved connection learns it too.
        $stored = Get-PSTermProfileById -Store $State.Store -Id ([string]$Tab.Profile.id)
        if ($stored -and -not [object]::ReferenceEquals($stored, $Tab.Profile)) { [void](Add-PSTermSshOption -Profile $stored -Option $fix.Option) }
        if (-not $Tab.Temp) { try { Save-PSTermProfiles -Root $State.Root -Store $State.Store } catch { Set-PSTermStatusMessage -State $State -Message "The setting could not be saved: $($_.Exception.Message)" -Level Warning } }
    }
    $true
}

function Invoke-PSTermHostKeyChangedHelp {
    <#
    .SYNOPSIS
        When ssh refused a host because its key is not the remembered one, show both fingerprints and offer to forget
        the old key, so the next connection asks about the new one like about a new device.
    .DESCRIPTION
        Returns $true when the old key was removed and a reconnect should start. Nothing is removed without the user's
        yes, and the new key is not trusted here: the normal unknown-key dialog asks about it afterwards.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab)

    if ($Tab.Profile.type -ne 'SSH' -or $Tab.HostKeyHelps -ge 2) { return $false }
    $info = ConvertFrom-PSTermHostKeyChangedError -Text (Get-PSTermTabScreenText -Control $Tab.Control -Lines 60)
    if (-not $info) { return $false }

    $pattern = [string]$info.Pattern
    # A connection that keeps its key under its own name (HostKeyAlias) is named by the connection, not by that name.
    $alias = [PSTerm.Backends.SshArguments]::HostKeyAliasIn((New-PSTermSshOptions -Profile $Tab.Profile).ExtraOptions)
    if (-not $pattern) { $pattern = $(if ($alias) { $alias } else { Get-PSTermKnownHostsPattern -HostName ([string]$Tab.Profile.ssh.host) -Port ([int]$Tab.Profile.ssh.port) }) }
    $shown = $(if ($alias -and $pattern -eq $alias) { "the connection '$($Tab.Profile.name)'" } else { $pattern })
    $default = Get-PSTermDefaultKnownHostsFile
    $file = [string]$info.File
    $sameFile = $true
    if ($file) { try { $sameFile = ([System.IO.Path]::GetFullPath($file) -ieq [System.IO.Path]::GetFullPath($default)) } catch { $sameFile = $false } }

    if (-not $sameFile -or -not (Test-PSTermKnownHostsPattern -Pattern $pattern)) {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Host key changed' -Level Danger -Message (
            "The host key of $shown is not the one remembered, and ssh stopped.`r`n`r`n" +
            "The old key is in $(if ($file) { "$file (line $($info.Line))" } else { 'a known_hosts file' }), which is not PSTerm's own list ($default), so PSTerm will not change it. " +
            "If you know the device was replaced, remove that line yourself."))
        return $false
    }

    $old = @(Get-PSTermKnownHostKey -Pattern $pattern -File $default)
    $oldText = $(if ($old.Count -gt 0) { (@($old | ForEach-Object { "  $($_.KeyType)  $($_.Fingerprint)" }) -join "`r`n") } else { '  (could not be read)' })
    $newText = $(if ($info.NewFingerprint) { "  $($info.KeyType)  $($info.NewFingerprint)" } else { '  (ssh did not show it)' })

    $answer = Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Host key changed' -Buttons YesNo -Level Danger -Message (
        "The key of $shown is not the one PSTerm remembered.`r`n`r`n" +
        "Remembered:`r`n$oldText`r`n`r`nOffered now:`r`n$newText`r`n`r`n" +
        "This is normal after the device was replaced, reset or given a new key. It is also what someone intercepting the connection looks like. " +
        "Compare the new fingerprint with the device itself (on a switch: show ssh, or crypto key) before you go on.`r`n`r`n" +
        "Forget the old key and connect again? You are then asked about the new key as for a new device. The old list is kept as known_hosts.old.")
    if ($answer -ne 'Yes') { return $false }
    $Tab.HostKeyHelps++

    $result = Remove-PSTermKnownHostKey -Pattern $pattern -File $default
    if (-not $result.Removed) {
        [void](Show-PSTermMessage -Theme $State.Theme -Owner $State.Form -Title 'Host key changed' -Level Danger -Message "The old key could not be removed.`r`n`r`n$($result.Text)")
        return $false
    }
    Set-PSTermStatusMessage -State $State -Message "Forgot the old host key of $shown."
    $true
}

function Add-PSTermAutomation {
    <#
    .SYNOPSIS
        Teach a session to answer its login and enable prompts.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Tab, [Parameter(Mandatory)]$Session)

    $profile = $Tab.Profile

    # What a device says when it refuses a login. Seen once, it ends automatic reconnection for good:
    # a password that was refused is not typed again and again.
    if ($profile.type -in @('SSH', 'Telnet') -and $profile.autoReconnect) {
        $Session.AddRule('auth-failed', $script:PSTermAuthFailedPattern, $null, 0, $false, $true, 0, $null, $true)
    }

    # Telnet has no way to hand over a user name, so it is typed at the prompt for it.
    if ($profile.type -eq 'Telnet' -and $Tab.User) {
        $Session.AddRule('login-user', '(user ?name|login)[^:\r\n]*:\s*$', ($Tab.User + "`r"), 150, $true, $true, 90000, $null, $false)
    }

    # The saved passphrase of the key file, at ssh's question for it. The login password is then
    # only for the password prompt.
    $passphrase = Get-PSTermKeyPassphrase -Store $State.Store -Root $State.Root -Profile $profile
    if ($passphrase) {
        $Session.AddRule('key-passphrase', "Enter passphrase for key '[^']*':\s*$", ($passphrase + "`r"), 200, $true, $true, 90000, $null, $false)
    }

    # The login password, once, at the first password prompt.
    if ($Tab.Password -and $profile.type -in @('SSH', 'Telnet')) {
        $prompt = if ($passphrase) { 'password[^:\r\n]*:\s*$' } else { '(password|passphrase)[^:\r\n]*:\s*$' }
        $Session.AddRule('login-password', $prompt, ($Tab.Password + "`r"), 200, $true, $true, 90000, $null, $false)
    }

    # ssh asking about a key it does not know. The pre-flight check normally settles
    # this first; this is the safety net.
    if ($profile.type -eq 'SSH' -and -not (Test-PSTermHostKeyTrust -Store $State.Store -Profile $profile)) {
        # Only at the start of the session: a host that asks the same question twenty minutes in is not ssh.
        $Session.AddRule('hostkey-prompt', '\(yes/no(/\[fingerprint\])?\)\?', $null, 0, $true, $true, 60000, $null, $true)
    }

    # Entering privileged mode: when the user prompt (ending in >) appears, send the
    # command, then answer the password prompt that follows.
    if ($profile.autoEnable.enabled) {
        $credential = Get-PSTermCredentialById -Store $State.Store -Id ([string]$profile.autoEnable.credentialId)
        $secret = $null
        if ($credential) { $secret = Get-PSTermSecret -Root $State.Root -Key ([string]$credential.secretKey) }
        $command = if ($profile.autoEnable.command) { [string]$profile.autoEnable.command } else { 'enable' }
        $delay = [int]$profile.autoEnable.delayMs

        $arms = @('enable-password')
        if ($profile.autoEnable.useUsername -and $credential -and $credential.username) { $arms += 'enable-user' }

        $Session.AddRule('enable-start', '^[\w.\-/()]+>\s*$', ($command + "`r"), $delay, $true, $true, 0, [string[]]$arms, $false)
        if ($arms -contains 'enable-user') {
            $Session.AddRule('enable-user', '(user ?name|login)[^:\r\n]*:\s*$', ([string]$credential.username + "`r"), 150, $true, $false, 20000, $null, $false)
        }
        if ($null -ne $secret) {
            $Session.AddRule('enable-password', '(password|passcode)[^:\r\n]*:\s*$', ($secret + "`r"), 150, $true, $false, 20000, $null, $false)
        }
    }
}

function Set-PSTermTabConnected {
    param($State, $Tab)
    $Tab.ConnectedAt = [DateTime]::UtcNow
    $Tab.Item.State = [PSTerm.Render.TabState]::Connected
    $State.TabStrip.Invalidate()
    Update-PSTermStatus -State $State
    # A console says nothing until it is asked to, and at the wrong speed it says nonsense.
    $hint = $(if ($Tab.Profile.type -eq 'Serial') { ' - press Enter if nothing appears; garbled text means the speed is wrong (Serial line, Detect speed)' } else { '' })
    Set-PSTermStatusMessage -State $State -Message "Connected: $(Get-PSTermProfileTarget -Profile $Tab.Profile)$hint"
}

function Wait-PSTermLogin {
    <#
    .SYNOPSIS
        Mark an SSH tab as connected once its login is through. A session that ends before that never
        connected: it shows as failed and, on the first attempt, is not tried again by itself.
    #>
    param($State, $Tab)

    $session = $Tab.Session
    $since = [System.Diagnostics.Stopwatch]::StartNew()
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 200
    $timer.Add_Tick({
        # Closed, or replaced by a reconnect, which watches its own session.
        if ($Tab.Closed -or -not [object]::ReferenceEquals($Tab.Session, $session)) {
            $timer.Stop()
            $timer.Dispose()
            return
        }
        if (-not $session.LooksLoggedIn([int]$since.ElapsedMilliseconds)) { return }
        $timer.Stop()
        $timer.Dispose()
        Set-PSTermTabConnected -State $State -Tab $Tab
    }.GetNewClosure())
    $timer.Start()
}

function Start-PSTermAutoInput {
    <#
    .SYNOPSIS
        Send saved lines after connecting, one at a time, each when the device waits for a command.
    .DESCRIPTION
        A line goes out only at a command prompt (a device's or a shell's), after the device has
        gone quiet. Quiet alone is not enough: a slow TACACS or RADIUS server is quiet too, and a
        line typed then lands in the login or the password. A serial console or terminal server
        that says nothing, or asks for Return, is sent one bare Enter. When no prompt appears,
        nothing is sent and the status bar says so. A local shell has no login, so there any
        quiet line that is not a question will do.

        Uses a UI timer rather than Start-Sleep: blocking the UI thread here would
        freeze the window and stop the terminal painting the very output being
        waited for.
    #>
    param($Tab, [string[]]$Lines, [int]$InitialDelayMs = 0, $State, [int]$GiveUpMs = 90000)

    $queue = New-Object System.Collections.Generic.Queue[string]
    foreach ($line in $Lines) { $queue.Enqueue($line) }

    $type = 'SSH'
    if ($Tab.PSObject.Properties['Profile'] -and $Tab.Profile) { $type = [string]$Tab.Profile.type }

    $wait = [pscustomobject]@{
        Clock = [System.Diagnostics.Stopwatch]::StartNew()
        Seen  = $Tab.Session.DataChunks
        First = $true
        Woken = $false
        Hold  = $InitialDelayMs
    }

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 100
    $timer.Add_Tick({
        if ($queue.Count -eq 0 -or -not $Tab.Session -or $Tab.Closed -or $Tab.Session.HasClosed) {
            $timer.Stop()
            $timer.Dispose()
            return
        }
        if ($wait.Clock.ElapsedMilliseconds -lt $wait.Hold) { return }

        $session = $Tab.Session
        $elapsed = $wait.Clock.ElapsedMilliseconds - $wait.Hold
        $quiet = $session.IdleMilliseconds -ge 400
        # The first prompt may already be on the screen; every later line waits for the answer to the one before.
        $heard = $wait.First -or ($session.DataChunks -gt $wait.Seen)

        $ready = $false
        if ($quiet -and $heard) {
            if ($type -eq 'Shell') { $ready = (-not $session.ScreenIsEmpty() -and -not $session.QuestionAtCursor()) -or ($elapsed -ge 4000) }
            else { $ready = $session.AtCommandPrompt() }
        }

        if (-not $ready) {
            if (-not $wait.Woken -and $type -ne 'SSH' -and $type -ne 'Shell') {
                $silent = $session.ScreenIsEmpty() -and $elapsed -ge $(if ($type -eq 'Serial') { 4000 } else { 8000 })
                if ($silent -or ($quiet -and $session.AsksForReturn())) {
                    $wait.Woken = $true
                    $session.Send("`r")
                }
            }
            if ($elapsed -ge $GiveUpMs) {
                $timer.Stop()
                $timer.Dispose()
                if ($State) {
                    Set-PSTermStatusMessage -State $State -Level Warning -Message "No command prompt appeared, so $($queue.Count) of the commands to send after connecting were not sent."
                }
            }
            return
        }

        # Counted before sending: the answer can arrive before Send has returned.
        $wait.Seen = $session.DataChunks
        $session.Send(($queue.Dequeue() + "`r"))
        $wait.First = $false
        $wait.Hold = 0
        $wait.Clock.Restart()
    }.GetNewClosure())
    $timer.Start()
}
