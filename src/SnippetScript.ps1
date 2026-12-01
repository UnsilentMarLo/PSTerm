<#
.SYNOPSIS
    Snippets that wait: a few directive lines that turn a block of commands into a small expect script.

.DESCRIPTION
    A snippet is a block of commands. Lines that start with @ are not sent to the device; they tell PSTerm
    what to do between the commands:

        @wait <regular expression>     wait until the screen shows it (the last lines, new output only)
        @timeout <seconds>             how long a later @wait may take (default 30)
        @sleep <seconds>               wait a fixed time
        @secret <quick credential>     type the secret of a quick credential and press Enter
        @type <text>                   type text without pressing Enter

    Everything else is typed and run as before. A snippet without a directive behaves exactly as it always
    did. A directive that is not known is an error before anything is sent (a typo must not be typed into a
    router). A wait that runs out stops the snippet and says what it was waiting for. Nothing here evaluates
    anything: the pattern is a .NET regular expression with a match timeout, and the text is typed as written.

    The run is a small state machine that a timer advances (Step-PSTermSnippetRun): it holds no thread, takes
    the screen text and the time as arguments and can be tested without a window.
#>

Set-StrictMode -Version Latest

$script:PSTermSnippetDirective = '^\s*@(?<name>[A-Za-z][A-Za-z-]*)(?:\s+(?<arg>.*?))?\s*$'

function Test-PSTermSnippetHasDirective {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    # Any line that starts with @ is meant as a directive, well written or not: a typo must be an error, never text for the device.
    [bool]($Text -split "`r`n|`n|`r" | Where-Object { $_.TrimStart().StartsWith('@') } | Select-Object -First 1)
}

function ConvertTo-PSTermSnippetSteps {
    <#
    .SYNOPSIS
        The steps of a (variable-expanded) snippet: send (lines), type (text), wait (pattern, seconds),
        sleep (seconds), secret (credential name). Throws, naming the line, on anything it does not understand.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text, [hashtable]$Value = @{})

    # The text is the snippet as written, not expanded: what is a directive is decided before any {{variable}} is filled in,
    # so a value can never turn a line into one.
    $escaped = @{}
    foreach ($key in $Value.Keys) { $escaped[$key] = [regex]::Escape([string]$Value[$key]) }
    $steps = New-Object System.Collections.Generic.List[object]
    $lines = New-Object System.Collections.Generic.List[string]
    $timeout = 30
    $flush = { if ($lines.Count -gt 0) { $steps.Add([pscustomobject]@{ Kind = 'send'; Lines = $lines.ToArray() }); $lines.Clear() } }

    $number = 0
    foreach ($raw in @($Text -split "`r`n|`n|`r")) {
        $number++
        $line = $raw.TrimEnd()
        if (-not $line.Trim() -or $line.TrimStart().StartsWith('!')) { continue }
        $m = [regex]::Match($line, $script:PSTermSnippetDirective)
        if (-not $m.Success) {
            if ($line.TrimStart().StartsWith('@')) { throw "Line ${number}: '$($line.Trim())' starts with @ but is not a directive. Write the name, a space and the rest: @wait Password:" }
            $lines.Add((Expand-PSTermSnippet -Text $line -Value $Value))
            continue
        }

        $name = $m.Groups['name'].Value.ToLowerInvariant()
        # A pattern gets its values escaped (a name such as "R1(config)" is text there, not a group).
        $arg = $(if ($name -eq 'wait') { Expand-PSTermSnippet -Text $m.Groups['arg'].Value -Value $escaped } else { Expand-PSTermSnippet -Text $m.Groups['arg'].Value -Value $Value })
        switch ($name) {
            'wait' {
                if (-not $arg) { throw "Line ${number}: @wait needs a pattern, for example: @wait Password:" }
                try { [void](New-Object System.Text.RegularExpressions.Regex($arg, 'IgnoreCase', [TimeSpan]::FromMilliseconds(50))) }
                catch { throw "Line ${number}: the pattern '$arg' is not a valid regular expression ($($_.Exception.Message))." }
                & $flush
                $steps.Add([pscustomobject]@{ Kind = 'wait'; Pattern = $arg; Seconds = $timeout })
            }
            'timeout' {
                $n = 0
                if (-not [int]::TryParse($arg, [ref]$n) -or $n -lt 1 -or $n -gt 3600) { throw "Line ${number}: @timeout needs a number of seconds from 1 to 3600." }
                $timeout = $n
            }
            'sleep' {
                $d = 0.0
                if (-not [double]::TryParse($arg, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d) -or $d -le 0 -or $d -gt 600) { throw "Line ${number}: @sleep needs a number of seconds above 0 and up to 600." }
                & $flush
                $steps.Add([pscustomobject]@{ Kind = 'sleep'; Seconds = $d })
            }
            'secret' {
                if (-not $arg) { throw "Line ${number}: @secret needs the name of a quick credential." }
                & $flush
                $steps.Add([pscustomobject]@{ Kind = 'secret'; Name = $arg })
            }
            'type' {
                if ($arg -match '[\x00-\x1f\x7f]') { throw "Line ${number}: @type text may not hold control characters." }
                & $flush
                $steps.Add([pscustomobject]@{ Kind = 'type'; Text = $arg })
            }
            default { throw "Line ${number}: '@$name' is not a directive (the ones there are: @wait, @timeout, @sleep, @secret, @type)." }
        }
    }
    & $flush
    $steps.ToArray()
}

function Format-PSTermSnippetSteps {
    # What the person is asked to approve: the lines as typed, the directives as they will act, a secret never shown.
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]]$Step)
    foreach ($s in $Step) {
        switch ($s.Kind) {
            'send' { foreach ($l in $s.Lines) { $l } }
            'type' { "(types '$($s.Text)' without Enter)" }
            'secret' { "(types the secret of '$($s.Name)' and Enter)" }
            'sleep' { "(waits $($s.Seconds) s)" }
            'wait' { "(waits up to $($s.Seconds) s for: $($s.Pattern))" }
        }
    }
}

function New-PSTermSnippetRun {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]]$Step, [string]$Name = 'snippet')
    [pscustomobject]@{
        Name = $Name; Steps = @($Step); Index = 0; Status = 'Running'; Message = ''
        StepStartMs = $null; SentSinceWait = $false; ChunksAtSend = 0
    }
}

function Step-PSTermSnippetRun {
    <#
    .SYNOPSIS
        Do what can be done now. Call it from a timer every 100 ms or so; it never blocks.
    .PARAMETER Screen
        The last lines of the terminal, as text.
    .PARAMETER Chunks
        How many pieces of output the device has sent so far (a wait after a send only counts new output).
    .PARAMETER NowMs
        A clock in milliseconds (any origin).
    .PARAMETER Send
        Script block taking the text to type.
    .PARAMETER GetSecret
        Script block taking a quick credential name and returning its secret, or $null.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Run,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Screen,
        [Parameter(Mandatory)][int]$Chunks,
        [Parameter(Mandatory)][long]$NowMs,
        [Parameter(Mandatory)][scriptblock]$Send,
        [scriptblock]$GetSecret
    )

    while ($Run.Status -eq 'Running') {
        if ($Run.Index -ge $Run.Steps.Count) { $Run.Status = 'Done'; $Run.Message = 'Finished.'; break }
        $step = $Run.Steps[$Run.Index]

        switch ($step.Kind) {
            'send' {
                & $Send ((@($step.Lines) -join "`r") + "`r")
                $Run.SentSinceWait = $true; $Run.ChunksAtSend = $Chunks; $Run.Index++
            }
            'type' {
                & $Send $step.Text
                $Run.SentSinceWait = $true; $Run.ChunksAtSend = $Chunks; $Run.Index++
            }
            'secret' {
                $secret = $null
                if ($GetSecret) { $secret = & $GetSecret $step.Name }
                if ($null -eq $secret -or "$secret" -eq '') { $Run.Status = 'Failed'; $Run.Message = "The quick credential '$($step.Name)' has no secret that can be read."; break }
                & $Send ([string]$secret + "`r")
                $Run.SentSinceWait = $true; $Run.ChunksAtSend = $Chunks; $Run.Index++
            }
            'sleep' {
                if ($null -eq $Run.StepStartMs) { $Run.StepStartMs = $NowMs; $Run.Message = "Waiting $($step.Seconds) s..." }
                if (($NowMs - $Run.StepStartMs) -ge ($step.Seconds * 1000)) { $Run.StepStartMs = $null; $Run.Index++ } else { return $Run }
            }
            'wait' {
                if ($null -eq $Run.StepStartMs) { $Run.StepStartMs = $NowMs; $Run.Message = "Waiting for: $($step.Pattern)" }
                $tail = @($Screen | Where-Object { $_.Trim() } | Select-Object -Last 15) -join "`n"
                $matched = $false
                try { $matched = [regex]::IsMatch($tail, $step.Pattern, 'IgnoreCase', [TimeSpan]::FromMilliseconds(50)) }
                catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
                    $Run.Status = 'Failed'; $Run.Message = "The pattern '$($step.Pattern)' takes too long to match the screen; write it simpler. Nothing after that line was sent."
                    break
                }
                catch { $matched = $false }
                # Right after sending something, only output that arrived since counts: the pattern may be left over on the screen.
                if ($matched -and $Run.SentSinceWait -and $Chunks -le $Run.ChunksAtSend) { $matched = $false }
                if ($matched) { $Run.StepStartMs = $null; $Run.SentSinceWait = $false; $Run.Index++ }
                elseif (($NowMs - $Run.StepStartMs) -ge ($step.Seconds * 1000)) {
                    $Run.Status = 'Failed'; $Run.Message = "Waited $($step.Seconds) s for '$($step.Pattern)' and it did not appear. Nothing after that line was sent."
                }
                else { return $Run }
            }
        }
    }
    $Run
}
