<#
.SYNOPSIS
    PSTerm core test suite.

.DESCRIPTION
    Feeds byte and character streams through the terminal emulator and asserts the
    resulting screen. Deliberately dependency-free (no Pester) so it runs on a bare
    Windows machine, offline, on both Windows PowerShell 5.1 and PowerShell 7.

.EXAMPLE
    powershell -NoProfile -File tests\Run-Tests.ps1
#>
[CmdletBinding()]
param(
    [switch]$FailFast
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\Bootstrap.ps1')
Initialize-PSTermCore -Root $root

# ---------------------------------------------------------------- harness ----

$script:Passed = 0
$script:Failed = 0
$script:Failures = New-Object System.Collections.Generic.List[string]

function Test-Case {
    param([string]$Name, [scriptblock]$Body)
    try {
        & $Body
        $script:Passed++
        Write-Host "  PASS  $Name" -ForegroundColor DarkGreen
    }
    catch {
        $script:Failed++
        $msg = "  FAIL  $Name`n        $($_.Exception.Message)"
        $script:Failures.Add($msg)
        Write-Host $msg -ForegroundColor Red
        if ($FailFast) { throw }
    }
}

function Assert-Equal {
    param($Expected, $Actual, [string]$Because = '')
    if ($Expected -ne $Actual) {
        $e = if ($null -eq $Expected) { '<null>' } else { "'$Expected'" }
        $a = if ($null -eq $Actual)   { '<null>' } else { "'$Actual'" }
        throw "expected $e but got $a $Because"
    }
}

function Assert-True {
    param([bool]$Condition, [string]$Because = '')
    if (-not $Condition) { throw "expected true: $Because" }
}

# Build an emulator and feed it text.
function New-Term {
    param([int]$Cols = 20, [int]$Rows = 5, [int]$Scrollback = 100)
    New-Object PSTerm.Vt.TerminalEmulator($Cols, $Rows, $Scrollback)
}

function Write-Term {
    param($Term, [string]$Text)
    $Term.Write($Text)
}

# Visible row as trimmed text.
function Get-Row {
    param($Term, [int]$Row)
    $screen = $Term.Screen
    $abs = $screen.HistoryCount + $Row
    $screen.GetLineText($abs)
}

function Get-ScreenText {
    param($Term)
    $lines = @()
    for ($r = 0; $r -lt $Term.Rows; $r++) { $lines += (Get-Row $Term $r) }
    ($lines -join "`n")
}

$ESC = [char]27

Write-Host "`nPSTerm core tests" -ForegroundColor Cyan
Write-Host ("-" * 60)

# ------------------------------------------------------------ printing -------

Write-Host "`nPrinting and wrapping" -ForegroundColor Yellow

Test-Case 'plain text lands on row 0' {
    $t = New-Term
    Write-Term $t 'hello'
    Assert-Equal 'hello' (Get-Row $t 0)
    Assert-Equal 5 $t.CursorX
}

Test-Case 'CR LF moves to the next line' {
    $t = New-Term
    Write-Term $t "one`r`ntwo"
    Assert-Equal 'one' (Get-Row $t 0)
    Assert-Equal 'two' (Get-Row $t 1)
}

Test-Case 'bare LF does not return the carriage (no NewLineMode)' {
    $t = New-Term
    Write-Term $t "abc`ndef"
    Assert-Equal 'abc' (Get-Row $t 0)
    # Column is preserved, so 'def' starts at column 3.
    Assert-Equal '   def' (Get-Row $t 1)
}

Test-Case 'autowrap is deferred at the right margin' {
    $t = New-Term -Cols 5 -Rows 3
    Write-Term $t '12345'
    # After the 5th character the cursor stays on row 0 with wrap pending.
    Assert-Equal 0 $t.CursorY
    Write-Term $t '6'
    Assert-Equal '12345' (Get-Row $t 0)
    Assert-Equal '6' (Get-Row $t 1)
}

Test-Case 'autowrap off overwrites the last column' {
    $t = New-Term -Cols 5 -Rows 3
    Write-Term $t "$ESC[?7l"      # DECAWM off
    Write-Term $t '1234567'
    Assert-Equal 0 $t.CursorY
    Assert-Equal '12347' (Get-Row $t 0)
}

Test-Case 'backspace steps back and overwrites' {
    $t = New-Term
    Write-Term $t "abc`b`bX"
    Assert-Equal 'aXc' (Get-Row $t 0)
}

# ------------------------------------------------------- cursor addressing ---

Write-Host "`nCursor addressing" -ForegroundColor Yellow

Test-Case 'CUP positions the cursor (1-based)' {
    $t = New-Term
    Write-Term $t "$ESC[3;5Hx"
    Assert-Equal '    x' (Get-Row $t 2)
}

Test-Case 'CUP with omitted parameters homes the cursor' {
    $t = New-Term
    Write-Term $t "line0`r`nline1"
    Write-Term $t "$ESC[HX"
    Assert-Equal 'Xine0' (Get-Row $t 0)
}

Test-Case 'CUU/CUD/CUF/CUB move relatively' {
    $t = New-Term
    Write-Term $t "$ESC[5;10H"      # row 4, col 9
    Write-Term $t "$ESC[2A"         # up 2   -> row 2
    Write-Term $t "$ESC[3D"         # left 3 -> col 6
    Write-Term $t 'Z'
    Assert-Equal '      Z' (Get-Row $t 2)
}

Test-Case 'cursor movement clamps at screen edges' {
    $t = New-Term
    Write-Term $t "$ESC[999;999Hx"
    Assert-Equal 4 $t.CursorY
    # The cursor parks on the last column with wrap pending; it never sits past it.
    Assert-Equal 19 $t.CursorX
}

Test-Case 'VPA and CHA set row and column independently' {
    $t = New-Term
    Write-Term $t "$ESC[3d"    # row 2
    Write-Term $t "$ESC[7G"    # col 6
    Write-Term $t 'Q'
    Assert-Equal '      Q' (Get-Row $t 2)
}

# ------------------------------------------------------------- erasing ------

Write-Host "`nErasing" -ForegroundColor Yellow

Test-Case 'EL 0 erases from the cursor to end of line' {
    $t = New-Term
    Write-Term $t 'abcdefgh'
    Write-Term $t "$ESC[1;4H$ESC[0K"
    Assert-Equal 'abc' (Get-Row $t 0)
}

Test-Case 'EL 1 erases from line start to the cursor' {
    $t = New-Term
    Write-Term $t 'abcdefgh'
    Write-Term $t "$ESC[1;4H$ESC[1K"
    Assert-Equal '    efgh' (Get-Row $t 0)
}

Test-Case 'ED 2 clears the whole screen' {
    $t = New-Term
    Write-Term $t "aaa`r`nbbb`r`nccc"
    Write-Term $t "$ESC[2J"
    Assert-Equal '' (Get-ScreenText $t).Replace("`n", '')
}

Test-Case 'ECH erases n characters in place' {
    $t = New-Term
    Write-Term $t 'abcdefgh'
    Write-Term $t "$ESC[1;3H$ESC[3X"
    Assert-Equal 'ab   fgh' (Get-Row $t 0)
}

# ------------------------------------------------------- scroll regions -----

Write-Host "`nScroll regions and line editing" -ForegroundColor Yellow

Test-Case 'DECSTBM confines scrolling to the region' {
    $t = New-Term -Cols 10 -Rows 5
    Write-Term $t "r0`r`nr1`r`nr2`r`nr3`r`nr4"
    Write-Term $t "$ESC[2;4r"       # region = rows 1..3
    Write-Term $t "$ESC[4;1H"       # bottom of the region
    Write-Term $t "`n"              # scrolls the region only
    Assert-Equal 'r0' (Get-Row $t 0)   # untouched
    Assert-Equal 'r2' (Get-Row $t 1)   # scrolled up
    Assert-Equal 'r3' (Get-Row $t 2)
    Assert-Equal ''   (Get-Row $t 3)   # blanked
    Assert-Equal 'r4' (Get-Row $t 4)   # untouched
}

Test-Case 'DECSTBM homes the cursor' {
    $t = New-Term
    Write-Term $t "$ESC[2;4r"
    Assert-Equal 0 $t.CursorY
    Assert-Equal 0 $t.CursorX
}

Test-Case 'IL inserts blank lines within the region' {
    $t = New-Term -Cols 10 -Rows 4
    Write-Term $t "a`r`nb`r`nc"
    Write-Term $t "$ESC[2;1H$ESC[1L"
    Assert-Equal 'a' (Get-Row $t 0)
    Assert-Equal ''  (Get-Row $t 1)
    Assert-Equal 'b' (Get-Row $t 2)
}

Test-Case 'DL deletes lines and pulls the rest up' {
    $t = New-Term -Cols 10 -Rows 4
    Write-Term $t "a`r`nb`r`nc"
    Write-Term $t "$ESC[2;1H$ESC[1M"
    Assert-Equal 'a' (Get-Row $t 0)
    Assert-Equal 'c' (Get-Row $t 1)
}

Test-Case 'ICH and DCH shift within the line' {
    $t = New-Term
    Write-Term $t 'abcdef'
    Write-Term $t "$ESC[1;3H$ESC[2@"
    Assert-Equal 'ab  cdef' (Get-Row $t 0)
    $t2 = New-Term
    Write-Term $t2 'abcdef'
    Write-Term $t2 "$ESC[1;3H$ESC[2P"
    Assert-Equal 'abef' (Get-Row $t2 0)
}

Test-Case 'RI at the top of the region scrolls down' {
    $t = New-Term -Cols 10 -Rows 3
    Write-Term $t "x`r`ny`r`nz"
    Write-Term $t "$ESC[1;1H${ESC}M"
    Assert-Equal ''  (Get-Row $t 0)
    Assert-Equal 'x' (Get-Row $t 1)
}

# ------------------------------------------------- DEC line drawing ---------

Write-Host "`nDEC Special Graphics (vendor menu rendering)" -ForegroundColor Yellow

Test-Case 'ESC ( 0 switches G0 to the line-drawing set' {
    $t = New-Term
    Write-Term $t "$ESC(0lqqqk"
    # l q q q k  ->  upper-left, three horizontals, upper-right
    Assert-Equal "$([char]0x250C)$([char]0x2500)$([char]0x2500)$([char]0x2500)$([char]0x2510)" (Get-Row $t 0)
}

Test-Case 'SO/SI shift between G1 and G0 mid-line' {
    $t = New-Term
    # Designate G1 as line drawing, then shift in and out around a label.
    Write-Term $t "$ESC)0"
    Write-Term $t "$([char]14)x$([char]15)OK$([char]14)x"
    Assert-Equal "$([char]0x2502)OK$([char]0x2502)" (Get-Row $t 0)
}

Test-Case 'ESC ( B restores ASCII' {
    $t = New-Term
    Write-Term $t "$ESC(0q$ESC(Bq"
    Assert-Equal "$([char]0x2500)q" (Get-Row $t 0)
}

Test-Case 'UK charset maps hash to sterling' {
    $t = New-Term
    Write-Term $t "$ESC(A#"
    Assert-Equal ([char]0x00A3).ToString() (Get-Row $t 0)
}

# ------------------------------------------------------- alternate screen ---

Write-Host "`nAlternate screen" -ForegroundColor Yellow

Test-Case '1049 switches to a blank alternate screen and back' {
    $t = New-Term
    Write-Term $t 'primary content'
    Write-Term $t "$ESC[?1049h"
    Assert-True $t.IsAlternateScreen 'should be on the alternate screen'
    Assert-Equal '' (Get-Row $t 0)
    Write-Term $t 'alt content'
    Assert-Equal 'alt content' (Get-Row $t 0)
    Write-Term $t "$ESC[?1049l"
    Assert-True (-not $t.IsAlternateScreen) 'should be back on the primary screen'
    Assert-Equal 'primary content' (Get-Row $t 0)
}

Test-Case 'alternate screen keeps no scrollback' {
    $t = New-Term -Cols 10 -Rows 2
    Write-Term $t "$ESC[?1049h"
    Write-Term $t "a`r`nb`r`nc`r`nd"
    Assert-Equal 0 $t.Screen.HistoryCount
}

# --------------------------------------------------------------- SGR --------

Write-Host "`nRendition" -ForegroundColor Yellow

Test-Case 'SGR sets and resets bold' {
    $t = New-Term
    Write-Term $t "$ESC[1mB$ESC[0mN"
    $bold  = $t.Screen.GetCell(0, 0)
    $norm  = $t.Screen.GetCell(0, 1)
    $boldBit = [int][PSTerm.Vt.CellFlags]::Bold
    Assert-True (([int]$bold.Flags -band $boldBit) -ne 0) 'first cell bold'
    Assert-True (([int]$norm.Flags -band $boldBit) -eq 0) 'second cell not bold'
}

Test-Case 'SGR 31 sets an indexed foreground' {
    $t = New-Term
    Write-Term $t "$ESC[31mR"
    $c = $t.Screen.GetCell(0, 0)
    Assert-True $c.Fg.IsIndexed 'foreground is indexed'
    Assert-Equal 1 $c.Fg.Index
}

Test-Case 'SGR 38;5;n sets a 256-colour foreground' {
    $t = New-Term
    Write-Term $t "$ESC[38;5;196mX"
    $c = $t.Screen.GetCell(0, 0)
    Assert-Equal 196 $c.Fg.Index
}

Test-Case 'SGR 38;2;r;g;b sets a truecolor foreground' {
    $t = New-Term
    Write-Term $t "$ESC[38;2;10;20;30mX"
    $c = $t.Screen.GetCell(0, 0)
    Assert-True $c.Fg.IsRgb 'foreground is rgb'
    Assert-Equal 10 $c.Fg.R
    Assert-Equal 20 $c.Fg.G
    Assert-Equal 30 $c.Fg.B
}

Test-Case 'SGR 48;2 colon sub-parameter form does not corrupt the screen' {
    $t = New-Term
    # Some hosts emit the colon form; it must be consumed, not printed.
    Write-Term $t "$ESC[48:2::10:20:30mX"
    Assert-Equal 'X' (Get-Row $t 0)
}

Test-Case 'SGR colon forms: undercurl is an underline only, truecolor keeps its values, the underline color is ignored' {
    $t = New-Term
    $underline = [int][PSTerm.Vt.CellFlags]::Underline; $italic = [int][PSTerm.Vt.CellFlags]::Italic
    Write-Term $t "$ESC[4:3mA$ESC[0m"
    $c = $t.Screen.GetCell(0, 0)
    Assert-True (([int]$c.Flags -band $underline) -ne 0) 'no underline'
    Assert-True (([int]$c.Flags -band $italic) -eq 0) 'italic came with it'
    $t = New-Term
    Write-Term $t "$ESC[38:2::10:20:30mX$ESC[38:2:40:50:60mY$ESC[38:5:196mZ"
    $x = $t.Screen.GetCell(0, 0); $y = $t.Screen.GetCell(0, 1); $z = $t.Screen.GetCell(0, 2)
    Assert-True ($x.Fg.IsRgb -and $x.Fg.R -eq 10 -and $x.Fg.G -eq 20 -and $x.Fg.B -eq 30) 'with a color space slot'
    Assert-True ($y.Fg.IsRgb -and $y.Fg.R -eq 40 -and $y.Fg.G -eq 50 -and $y.Fg.B -eq 60) 'without a color space slot'
    Assert-Equal 196 $z.Fg.Index
    $t = New-Term
    Write-Term $t "$ESC[58:2::31:32:33mQ"
    Assert-True $t.Screen.GetCell(0, 0).Fg.IsDefault 'the underline color changed the foreground'
}

Test-Case 'private CSI markers other than ? are ignored, not run as ordinary sequences' {
    $t = New-Term
    $replies = New-Object System.Collections.ArrayList
    $t.add_Respond([Action[string]]{ param($s) [void]$replies.Add($s) }.GetNewClosure())
    Write-Term $t "ab$ESC[>4;2mcd$ESC[>0c$ESC[>1u$ESC[<ue"
    $flags = [int]$t.Screen.GetCell(0, 2).Flags
    Assert-Equal 0 $flags 'modifyOtherKeys switched attributes on'
    Assert-Equal 'abcde' (Get-Row $t 0) 'the cursor moved or text was lost'
    Assert-Equal 0 $replies.Count "a reply was sent: $($replies -join '|')"
}

Test-Case 'a huge tab count returns at once' {
    $t = New-Term -Cols 80
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Write-Term $t "$ESC[999999999I$ESC[999999999Zx"
    Assert-True ($sw.Elapsed.TotalSeconds -lt 2) "took $($sw.Elapsed.TotalSeconds) s"
    Assert-Equal 'x' (Get-Row $t 0)
}

Test-Case 'OSC ended by ESC backslash sets the title and a hyperlink ends cleanly' {
    $t = New-Term
    $script:title2 = $null
    $t.add_TitleChanged([Action[string]]{ param($s) $script:title2 = $s })
    Write-Term $t "$ESC]0;core-1$ESC\"
    Assert-Equal 'core-1' $script:title2
    Write-Term $t "$ESC]8;;http://example.test$ESC\link$ESC]8;;$ESC\plain"
    Assert-True ($t.Screen.GetCell(0, 0).LinkId -ne 0) 'the link text has no link'
    Assert-Equal 0 $t.Screen.GetCell(0, 5).LinkId 'text after the link end is still a link'
}

Test-Case 'a color query is answered, a color set is not' {
    $t = New-Term
    $replies = New-Object System.Collections.ArrayList
    $t.add_Respond([Action[string]]{ param($s) [void]$replies.Add($s) }.GetNewClosure())
    Write-Term $t "$ESC]11;?$([char]7)"
    Assert-Equal 1 $replies.Count 'the query got no reply'
    Write-Term $t "$ESC]11;rgb:0000/0000/0000$([char]7)"
    Assert-Equal 1 $replies.Count 'a set command was answered like a query'
}

Test-Case 'bright color codes 90-97 map to the upper palette' {
    $t = New-Term
    Write-Term $t "$ESC[92mX"
    Assert-Equal 10 $t.Screen.GetCell(0, 0).Fg.Index
}

# ------------------------------------------------------------- encoding -----

Write-Host "`nEncoding" -ForegroundColor Yellow

Test-Case 'UTF-8 split across two reads decodes intact' {
    # This is the v1 mojibake bug: 'ä' is 0xC3 0xA4 and was split by the 4 KB read.
    $dec = New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)
    $t = New-Term

    $n = 0
    $chars = $dec.Decode([byte[]]@(0x61, 0xC3), 0, 2, [ref]$n)
    $t.Write($chars, 0, $n)
    $chars = $dec.Decode([byte[]]@(0xA4, 0x62), 0, 2, [ref]$n)
    $t.Write($chars, 0, $n)

    Assert-Equal "a$([char]0x00E4)b" (Get-Row $t 0)
}

Test-Case 'invalid UTF-8 becomes a replacement char, not a dropped byte' {
    $dec = New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Utf8)
    $t = New-Term
    $n = 0
    $chars = $dec.Decode([byte[]]@(0x41, 0xFF, 0x42), 0, 3, [ref]$n)
    $t.Write($chars, 0, $n)
    $row = Get-Row $t 0
    Assert-Equal 3 $row.Length "got '$row'"
    Assert-Equal 'A' $row[0]
    Assert-Equal 'B' $row[2]
}

Test-Case 'Latin-1 maps every byte to the same code point' {
    $dec = New-Object PSTerm.Vt.StreamDecoder([PSTerm.Vt.TerminalEncoding]::Latin1)
    $t = New-Term
    $n = 0
    $chars = $dec.Decode([byte[]]@(0xE4), 0, 1, [ref]$n)
    $t.Write($chars, 0, $n)
    Assert-Equal ([char]0x00E4).ToString() (Get-Row $t 0)
}

# ------------------------------------------------- malformed input ----------

Write-Host "`nMalformed and hostile input" -ForegroundColor Yellow

Test-Case 'truncated CSI does not swallow following text' {
    $t = New-Term
    # A sequence cut short by a new ESC: the parser must abandon it, not hang.
    Write-Term $t "$ESC[12$ESC[1;1HOK"
    Assert-Equal 'OK' (Get-Row $t 0)
}

Test-Case 'unknown CSI final byte is discarded silently' {
    $t = New-Term
    Write-Term $t "$ESC[1;2;3{visible"
    Assert-Equal 'visible' (Get-Row $t 0)
}

Test-Case 'CAN aborts a sequence in progress' {
    $t = New-Term
    Write-Term $t "$ESC[1;1$([char]24)text"
    Assert-Equal 'text' (Get-Row $t 0)
}

Test-Case 'enormous parameter values are clamped, not overflowed' {
    $t = New-Term
    Write-Term $t "$ESC[99999999999999999999;1Hx"
    Assert-Equal 4 $t.CursorY   # clamped to the last row
}

Test-Case 'unterminated OSC does not consume the rest of the session' {
    $t = New-Term
    Write-Term $t "$ESC]0;title$ESC[1;1Hafter"
    Assert-Equal 'after' (Get-Row $t 0)
}

Test-Case 'OSC terminated by BEL sets the title' {
    $t = New-Term
    $script:title = $null
    $handler = [Action[string]]{ param($s) $script:title = $s }
    $t.add_TitleChanged($handler)
    Write-Term $t "$ESC]0;my-router$([char]7)"
    Assert-Equal 'my-router' $script:title
}

Test-Case 'NUL bytes in the stream are ignored' {
    $t = New-Term
    Write-Term $t "a$([char]0)b"
    Assert-Equal 'ab' (Get-Row $t 0)
}

# ----------------------------------------------------------- scrollback -----

Write-Host "`nScrollback" -ForegroundColor Yellow

Test-Case 'lines scrolled off the top enter history' {
    $t = New-Term -Cols 10 -Rows 3 -Scrollback 50
    for ($i = 0; $i -lt 6; $i++) { Write-Term $t "line$i`r`n" }
    Assert-True ($t.Screen.HistoryCount -ge 3) "history was $($t.Screen.HistoryCount)"
    Assert-Equal 'line0' $t.Screen.GetLineText(0)
}

Test-Case 'history is capped at the configured limit' {
    $t = New-Term -Cols 10 -Rows 3 -Scrollback 5
    for ($i = 0; $i -lt 40; $i++) { Write-Term $t "l$i`r`n" }
    Assert-True ($t.Screen.HistoryCount -le 5) "history was $($t.Screen.HistoryCount)"
}

Test-Case 'search: wrapped lines are one line, a widened one adds no blanks, and copying keeps the blank at the margin' {
    $t = New-Term -Cols 10 -Rows 4 -Scrollback 50
    Write-Term $t "abcdefghi second`r`nWORD word`r`n"
    $t.Resize(30, 4)
    $e = ''
    $hits = [PSTerm.Vt.ScrollbackSearch]::FindAll($t.Screen, 'i second', $false, $false, [ref]$e)
    Assert-Equal 1 $hits.Count 'the match over the margin'
    Assert-Equal 'abcdefghi second' ($t.Screen.GetText(0, 0, 1, 30, $false).TrimEnd()) 'copied text'
    Assert-Equal 2 ([PSTerm.Vt.ScrollbackSearch]::FindAll($t.Screen, 'word', $false, $false, [ref]$e).Count)
    Assert-Equal 1 ([PSTerm.Vt.ScrollbackSearch]::FindAll($t.Screen, 'word', $true, $false, [ref]$e).Count)
    Assert-Equal 2 ([PSTerm.Vt.ScrollbackSearch]::FindAll($t.Screen, 'w[o0]rd', $false, $true, [ref]$e).Count)
    Assert-Equal 0 ([PSTerm.Vt.ScrollbackSearch]::FindAll($t.Screen, 'w[', $false, $true, [ref]$e).Count)
    Assert-True ($e.Length -gt 0) 'a broken pattern gives no reason'
}
Test-Case 'commands: found from the lines Enter was pressed on, pasted ones too, and kept in place by a resize' {
    $t = New-Term -Cols 40 -Rows 5 -Scrollback 100
    $at = [datetime]'2026-12-14 10:00:00'
    Write-Term $t "banner # not a command`r`nsw1>enable"
    $t.NoteCommandSent($at)
    Write-Term $t "`r`nPassword: "
    $t.NoteCommandSent($at.AddSeconds(2))
    Write-Term $t "`r`nsw1#show clock"
    $t.NoteCommandSent($at.AddSeconds(5))
    Write-Term $t "`r`n10:00:05 UTC`r`nsw1#show users`r`nnobody # at all`r`nsw1#`r`n%LINK-3-UPDOWN: Gi0/1`r`nsw1(config)#no shutdown`r`nsw1(config)#"
    $find = { $t.Marks.Find($t.Screen, $t.Screen.ScrolledLines - $t.Screen.HistoryCount) }
    $c = @(& $find)
    Assert-Equal 'enable|show clock|show users|no shutdown' (($c | ForEach-Object { $_.Command }) -join '|')
    Assert-Equal '10:00:05 UTC' $t.Screen.GetText($c[1].OutputAbs, 0, $c[1].EndAbs - 1, 40, $false).Trim()
    Assert-Equal $at.AddSeconds(5) $c[2].When 'a pasted command takes the time of the Enter before it'
    Assert-Equal 'nobody # at all' $t.Screen.GetText($c[2].OutputAbs, 0, $c[2].EndAbs - 1, 40, $false).Trim() 'a bare prompt ends the output'
    $t.Resize(40, 12); $t.Resize(30, 3)
    $c = @(& $find)
    Assert-Equal 4 $c.Count 'after a resize'
    Assert-Equal $at $c[0].When
}
Test-Case 'the cursor stays on its line when the window is made shorter and taller again' {
    $t = New-Term -Cols 40 -Rows 24 -Scrollback 100
    Write-Term $t ((1..20 | ForEach-Object { "line $_" }) -join "`r`n")
    foreach ($rows in 10, 30, 8, 24) {
        $t.Resize(40, $rows)
        Assert-Equal 'line 20' $t.Screen.GetLineText($t.Screen.HistoryCount + $t.CursorY) "at $rows rows"
    }
}
Test-Case 'a full-screen program that ends after a resize leaves the cursor where it was' {
    $t = New-Term -Cols 40 -Rows 24 -Scrollback 100
    Write-Term $t ((1..20 | ForEach-Object { "line $_" }) -join "`r`n")
    Write-Term $t "$([char]27)[?1049h"
    $t.Resize(40, 10)
    Write-Term $t "$([char]27)[?1049l"
    Assert-Equal 'line 20' $t.Screen.GetLineText($t.Screen.HistoryCount + $t.CursorY)
}
Test-Case 'repeat, relative moves, wide symbols, combining accents and the color reports' {
    $e = [char]27
    $t = New-Term -Cols 20 -Rows 5 -Scrollback 10
    Write-Term $t "-$e[9b|$e[2a.$e[e_"
    Assert-Equal '----------|  .' $t.Screen.GetLineText(0)
    Assert-Equal '              _' $t.Screen.GetLineText(1)
    $t = New-Term -Cols 20 -Rows 5 -Scrollback 10
    Write-Term $t "$([char]0x2705)a$([char]0x274C)b$([char]0x26A0)c"
    Assert-Equal 8 $t.CursorX 'check mark and cross take two cells, the plain warning sign one'
    $t = New-Term -Cols 4 -Rows 5 -Scrollback 10
    Write-Term $t "abce$([char]0x0301)"
    Assert-Equal "abc$([char]0x00E9)" $t.Screen.GetLineText(0) 'the accent on the last column'
    $t = New-Term -Cols 20 -Rows 5 -Scrollback 10
    $t.BackgroundRgb = 0x1E2A3B
    $seen = New-Object System.Collections.Generic.List[string]
    $t.add_Respond([Action[string]] { param($s) $seen.Add($s) }.GetNewClosure())
    Write-Term $t "$e]11;?$([char]7)"
    Assert-Equal "$e]11;rgb:1e1e/2a2a/3b3b$e\" ($seen -join '')
}
Test-Case 'a new connection on the same screen forgets the modes the last far end asked for' {
    $t = New-Term -Cols 20 -Rows 4 -Scrollback 10
    Write-Term $t "kept$([char]27)[?2004h$([char]27)[?1000h$([char]27)[?1h"
    Assert-True ($t.BracketedPaste -and $t.ApplicationCursorKeys) 'the modes were not set'
    $t.ResetRemoteModes()
    Assert-True (-not $t.BracketedPaste -and -not $t.ApplicationCursorKeys -and [string]$t.Mouse -eq 'Off') 'a mode stayed'
    Assert-Equal 'kept' $t.Screen.GetLineText(0).TrimEnd()
}
Test-Case 'port forwarding: the forms ssh takes are passed on, anything else is refused' {
    $o = New-Object PSTerm.Backends.SshLaunchOptions
    $o.Host = 'sw1'
    $o.LocalForwards.Add('8443:10.0.0.5:443'); $o.LocalForwards.Add(' 127.0.0.1:8080   [fe80::1]:80 ')
    $o.RemoteForwards.Add('*:2222:localhost:22'); $o.DynamicForwards.Add('1080')
    $line = [PSTerm.Backends.SshArguments]::Build($o) -join ' '
    Assert-True ($line -match '-L 8443:10\.0\.0\.5:443 -L 127\.0\.0\.1:8080:\[fe80::1\]:80 -R \*:2222:localhost:22 -D 1080 ') $line
    foreach ($bad in '8443', '0:host:80', '80:host:70000', '-oProxyCommand=x:1:2', "80:host:80`n-X", 'a:b:c', '80:ho st:80') {
        $spec = ''
        Assert-True ($null -ne [PSTerm.Backends.SshArguments]::CheckForward($bad, $false, [ref]$spec)) "'$bad' was taken"
    }
    $o.DynamicForwards.Add('proxy')
    $threw = $false
    try { [void][PSTerm.Backends.SshArguments]::Build($o) } catch { $threw = $true }
    Assert-True $threw 'a broken forwarding was passed on'
}
Test-Case 'legacy algorithms name DSA only to an ssh that knows it, and each ssh present takes the list' {
    $o = New-Object PSTerm.Backends.SshLaunchOptions
    $o.Host = 'sw1'; $o.AllowLegacyAlgorithms = $true
    Assert-True (([PSTerm.Backends.SshArguments]::Build($o) -join ' ') -match 'HostKeyAlgorithms=\+ssh-rsa( |$)') 'DSA was named without knowing the program'
    $programs = @([PSTerm.Backends.ConPtyCommands]::FindSsh(), (Join-Path $env:ProgramFiles 'Git\usr\bin\ssh.exe')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    foreach ($ssh in $programs) {
        $o.SshProgram = $ssh
        $arguments = [PSTerm.Backends.SshArguments]::Build($o)
        # -G only reads the configuration; nothing is connected to.
        $given = @('-G', '-F', 'none') + @($arguments | Where-Object { $_ -ne '-t' })
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        try { $answer = & $ssh $given 2>&1 | Out-String; $code = $LASTEXITCODE } finally { $ErrorActionPreference = $old }
        Assert-Equal 0 $code "$ssh refused the list: $answer"
        $knows = @(& $ssh -Q key) -contains 'ssh-dss'
        Assert-Equal $knows (($arguments -join ' ') -match 'ssh-rsa,ssh-dss') "DSA with $ssh"
    }
}
Test-Case 'ssh: a host or user name with a control character is refused' {
    foreach ($bad in @("sw1`n-x", "sw1$([char]27)")) {
        $o = New-Object PSTerm.Backends.SshLaunchOptions
        $o.Host = $bad
        $threw = $false
        try { [void][PSTerm.Backends.SshArguments]::Build($o) } catch { $threw = $true }
        Assert-True $threw 'the host was taken'
        $o.Host = 'sw1'; $o.User = $bad
        $threw = $false
        try { [void][PSTerm.Backends.SshArguments]::Build($o) } catch { $threw = $true }
        Assert-True $threw 'the user was taken'
    }
}
Test-Case 'serial: speed, DTR and RTS are kept for the next opening, RTS is the driver''s with flow control' {
    $s = New-Object PSTerm.Backends.SerialSettings
    $s.PortName = 'COM250'
    $b = New-Object PSTerm.Backends.SerialBackend($s)
    Assert-True ($b.SetBaudRate(115200) -and $s.BaudRate -eq 115200) 'speed'
    Assert-True (-not $b.SetBaudRate(0)) 'speed 0'
    Assert-True ($b.SetDtr($false) -and -not $s.DtrEnable) 'DTR'
    Assert-True ($b.SetRts($false) -and -not $s.RtsEnable) 'RTS'
    $s.Handshake = [System.IO.Ports.Handshake]::RequestToSend
    Assert-True (-not $b.SetRts($true) -and -not $s.RtsEnable) 'RTS with flow control'
}
Test-Case 'serial: a port that cannot be opened is explained in plain words' {
    $explain = { param($Failure, [string[]]$Present) [PSTerm.Backends.SerialBackend]::DescribeOpenFailure('COM7', $Failure, $Present) }
    $win32 = { param([int]$Code) New-Object System.IO.IOException('Windows says it in its own language', (0x80070000 + $Code)) }
    Assert-Equal 'The port COM7 does not exist on this computer.' (& $explain (& $win32 2) @('COM1'))
    Assert-Equal 'The port COM7 does not exist on this computer.' (& $explain (New-Object System.IO.IOException('x')) @('COM1'))
    Assert-Equal 'Access to COM7 was denied. Another program is probably using the port.' (& $explain (New-Object System.UnauthorizedAccessException) @('com7'))
    Assert-Equal 'COM7 is in use by another program.' (& $explain (& $win32 32) @('COM7'))
    Assert-True ((& $explain (New-Object System.ArgumentOutOfRangeException('BaudRate')) @('COM7')) -like 'COM7 does not accept these settings*') 'settings'
    Assert-Equal 'COM7 could not be opened. Check the adapter and its driver, then try again. (Windows error 31)' (& $explain (& $win32 31) @('COM7'))
    Assert-Equal 'COM7 could not be opened. Check the adapter and its driver, then try again.' (& $explain (New-Object System.InvalidOperationException('x')) $null)

    $s = New-Object PSTerm.Backends.SerialSettings
    $s.PortName = 'COM250'
    $said = ''
    try { (New-Object PSTerm.Backends.SerialBackend($s)).Connect() } catch { $said = $_.Exception.GetBaseException().Message; $thrown = $_.Exception.InnerException }
    Assert-True ($thrown -is [PSTerm.Backends.SerialOpenException]) "thrown: $said"
    Assert-Equal 'The port COM250 does not exist on this computer.' $thrown.Message
}
Test-Case 'scp gets the connection''s settings, the old protocol, and no terminal, agent or forwardings' {
    $o = New-Object PSTerm.Backends.SshLaunchOptions
    $o.Host = 'fe80::1'; $o.User = 'admin'; $o.Port = 2222; $o.ForwardAgent = $true; $o.ProxyJump = 'jump'; $o.IdentityFile = 'C:\k'
    $o.LocalForwards.Add('1:h:2'); $o.ExtraOptions.Add('ServerAliveInterval=5')
    $args = [PSTerm.Backends.SshArguments]::BuildScp($o, 'C:\images\x y.bin', 'flash:/x.bin') -join '|'
    Assert-Equal '-O|-P|2222|-i|C:\k|-J|jump|-o|ServerAliveInterval=5|--|C:\images\x y.bin|admin@[fe80::1]:flash:/x.bin' $args
}
Test-Case 'a line knows when text was first put on it, and forgets when it is erased' {
    $t = New-Term -Cols 20 -Rows 4 -Scrollback 10
    $before = [DateTime]::Now.Ticks
    Write-Term $t "one`r`n`r`ntwo"
    $first = $t.Screen.GetAbsolute(0).Time
    Assert-True ($first -ge $before -and $first -le [DateTime]::Now.Ticks) 'no time'
    Assert-Equal 0 $t.Screen.GetAbsolute(1).Time 'an empty line'
    Write-Term $t "$([char]27)[H$([char]27)[2K"
    Assert-Equal 0 $t.Screen.GetAbsolute(0).Time 'erased'
}
Test-Case 'a noncharacter followed by a combining mark does not end the session' {
    $t = New-Term -Cols 20 -Rows 4 -Scrollback 10
    Write-Term $t ('a' + [char]0xFFFF + [char]0x0301 + 'b' + [char]0xFFFE + [char]0x0301 + 'c')
    Assert-True ($t.Screen.GetLineText(0).EndsWith('c')) $t.Screen.GetLineText(0)
}

Test-Case 'ED 3 clears the scrollback' {
    $t = New-Term -Cols 10 -Rows 3 -Scrollback 50
    for ($i = 0; $i -lt 10; $i++) { Write-Term $t "l$i`r`n" }
    Write-Term $t "$ESC[3J"
    Assert-Equal 0 $t.Screen.HistoryCount
}

# --------------------------------------------------------------- resize -----

Write-Host "`nResize" -ForegroundColor Yellow

Test-Case 'the log of a Latin-1 or code page session keeps its umlauts' {
    foreach ($case in @(@('Latin1', 28591), @('Oem', 437), @('Utf8', 65001))) {
        $path = Join-Path ([IO.Path]::GetTempPath()) ('psterm-enc-' + [guid]::NewGuid().ToString('N') + '.log')
        try {
            $options = New-Object PSTerm.Io.SessionLoggerOptions
            $options.PathTemplate = $path
            $logger = New-Object PSTerm.Io.SessionLogger($options, $null)
            $logger.DeviceEncoding = [PSTerm.Vt.TerminalEncoding]$case[0]
            $text = 'description B' + [char]0xFC + 'ro M' + [char]0xFC + 'nchen'
            $bytes = [Text.Encoding]::GetEncoding([int]$case[1]).GetBytes($text + "`r`n")
            $logger.WriteFromHost($bytes, 0, $bytes.Length)
            $logger.Close()
            Assert-Equal $text ([IO.File]::ReadAllText($path, [Text.Encoding]::UTF8).Trim([char]0xFEFF, "`r", "`n")) "as $($case[0])"
        }
        finally { Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue }
    }
}

Test-Case 'narrowing hides the end of long lines and widening shows it again' {
    $t = New-Term -Cols 20 -Rows 4 -Scrollback 50
    Write-Term $t "abcdefghij`r`nklmno`r`n"
    for ($i = 0; $i -lt 8; $i++) { Write-Term $t "0123456789ABCDEF $i`r`n" }
    $first = $t.Screen.GetLineText(0)
    $t.Resize(5, 4)
    $t.Resize(30, 4)
    Assert-Equal $first ($t.Screen.GetLineText(0)) 'a line in the scrollback'
    Assert-Equal 'abcdefghij' ($t.Screen.GetLineText(0))
    Assert-Equal '0123456789ABCDEF 7' ($t.Screen.GetLineText($t.Screen.HistoryCount + 2)) 'a row still on the screen'
}

Test-Case 'a row written to while the window is narrow keeps nothing of what was hidden' {
    $t = New-Term -Cols 20 -Rows 3 -Scrollback 10
    Write-Term $t "abcdefghij"
    $t.Resize(5, 3)
    Write-Term $t "$ESC[1;1H$ESC[2Kxy"
    $t.Resize(20, 3)
    Assert-Equal 'xy' (Get-Row $t 0)
    Write-Term $t "$ESC[1;1Habcdefghij"
    $t.Resize(5, 3)
    Write-Term $t "$ESC[1;1HZ"
    $t.Resize(20, 3)
    Assert-Equal 'Zbcde' (Get-Row $t 0)
}

Test-Case 'growing the height pulls lines back out of history' {
    $t = New-Term -Cols 10 -Rows 3 -Scrollback 50
    for ($i = 0; $i -lt 6; $i++) { Write-Term $t "l$i`r`n" }
    $before = $t.Screen.HistoryCount
    $t.Resize(10, 6)
    Assert-True ($t.Screen.HistoryCount -lt $before) 'history should shrink as rows grow'
}

Test-Case 'resize keeps the cursor inside the grid' {
    $t = New-Term -Cols 20 -Rows 10
    Write-Term $t "$ESC[9;18Hx"
    $t.Resize(5, 3)
    Assert-True ($t.CursorY -lt 3) "cursor row $($t.CursorY)"
    Assert-True ($t.CursorX -lt 5) "cursor col $($t.CursorX)"
}

Test-Case 'a terminal grown past its start-up size still scrolls into history' {
    # Start-up is 80x24 and the real window arrives later. The scroll region used
    # to stay at the old bottom row, so output scrolled inside it and never
    # reached the scrollback.
    $t = New-Term -Cols 20 -Rows 5 -Scrollback 100
    $t.Resize(20, 12)
    for ($i = 1; $i -le 40; $i++) { Write-Term $t "line $i`r`n" }
    Assert-True ($t.Screen.HistoryCount -ge 28) "history was $($t.Screen.HistoryCount)"
    Assert-Equal 'line 1' ($t.Screen.GetLineText(0))
}

Test-Case 'shrinking drops blank lines below the cursor instead of the output above it' {
    $t = New-Term -Cols 20 -Rows 10 -Scrollback 50
    Write-Term $t "first`r`nsecond"
    $t.Resize(20, 4)
    Assert-Equal 0 $t.Screen.HistoryCount
    Assert-Equal 'first' (Get-Row $t 0)
    Assert-Equal 'second' (Get-Row $t 1)
}

Test-Case 'shrinking past the cursor moves the top lines into history' {
    $t = New-Term -Cols 20 -Rows 6 -Scrollback 50
    for ($i = 1; $i -le 6; $i++) { Write-Term $t "r$i`r`n" }
    $t.Resize(20, 3)
    Assert-True ($t.Screen.HistoryCount -ge 3) "history was $($t.Screen.HistoryCount)"
    Assert-True ($t.CursorY -lt 3) "cursor row $($t.CursorY)"
}

Test-Case 'a scrolled-off line is counted even once the ring is full' {
    $t = New-Term -Cols 10 -Rows 3 -Scrollback 4
    for ($i = 0; $i -lt 30; $i++) { Write-Term $t "x$i`r`n" }
    Assert-True ($t.Screen.ScrolledLines -ge 28) "scrolled $($t.Screen.ScrolledLines)"
    Assert-Equal 4 $t.Screen.HistoryCount
}

# ---------------------------------------------------------------- reports ---

Write-Host "`nDevice reports" -ForegroundColor Yellow

Test-Case 'DSR 6 reports the cursor position' {
    $t = New-Term
    $script:reply = ''
    $t.add_Respond([Action[string]]{ param($s) $script:reply += $s })
    Write-Term $t "$ESC[3;7H$ESC[6n"
    Assert-Equal "$ESC[3;7R" $script:reply
}

Test-Case 'DA1 identifies as a VT220-class terminal' {
    $t = New-Term
    $script:reply = ''
    $t.add_Respond([Action[string]]{ param($s) $script:reply += $s })
    Write-Term $t "$ESC[c"
    Assert-True ($script:reply.StartsWith("$ESC[?62;")) "got '$($script:reply)'"
}

Test-Case 'DSR 5 reports terminal OK' {
    $t = New-Term
    $script:reply = ''
    $t.add_Respond([Action[string]]{ param($s) $script:reply += $s })
    Write-Term $t "$ESC[5n"
    Assert-Equal "$ESC[0n" $script:reply
}

# ------------------------------------------------------------ key encoding --

Write-Host "`nKeyword highlighting" -ForegroundColor Yellow

Add-Type -AssemblyName System.Drawing
function New-Rule { param([string]$Pattern, [string]$Colour = '#ff0000', [bool]$IgnoreCase = $true)
    $r = New-Object PSTerm.Render.HighlightRule; $r.Pattern = $Pattern; $r.Fore = [System.Drawing.ColorTranslator]::FromHtml($Colour); $r.IgnoreCase = $IgnoreCase; $r }
function Get-HitMap { param($Highlighter, [string]$Text)
    $map = New-Object 'int[]' $Text.Length
    [void]$Highlighter.Map($Text, $map)
    ,$map }

Test-Case 'a rule colors exactly the characters it matches' {
    $h = New-Object PSTerm.Render.Highlighter(,[PSTerm.Render.HighlightRule[]]@((New-Rule '\bdown\b')))
    $text = 'Gi1/0/1 is down, line protocol is down'
    $map = Get-HitMap $h $text
    $first = $text.IndexOf('down')
    foreach ($i in $first..($first + 3)) { Assert-Equal 0 $map[$i] "at $i" }
    Assert-Equal -1 $map[0] 'the start of the row'
    Assert-Equal -1 ($map[$first + 4]) 'the comma'
    Assert-Equal 0 $map[$text.LastIndexOf('down')] 'the second match'
    $none = Get-HitMap $h 'shutdown countdown'
    Assert-True (-not ($none -ne -1).Count) 'a word that merely contains down was colored'
}

Test-Case 'where rules overlap the earlier one wins, and a blank row is skipped' {
    $rules = [PSTerm.Render.HighlightRule[]]@((New-Rule 'err-disabled' '#ff0000'), (New-Rule 'err' '#00ff00'))
    $h = New-Object PSTerm.Render.Highlighter(,$rules)
    $map = Get-HitMap $h 'port err-disabled'
    Assert-Equal 0 $map[5] 'the first rule did not win'
    Assert-Equal -1 $map[0]
    Assert-True (-not $h.Map('      ', (New-Object 'int[]' 6))) 'a blank row matched'
}

Test-Case 'an invalid pattern is skipped and reported, and a runaway pattern costs little' {
    $rules = [PSTerm.Render.HighlightRule[]]@((New-Rule '(unclosed'), (New-Rule '(a+)+$'), (New-Rule 'ok'))
    $h = New-Object PSTerm.Render.Highlighter(,$rules)
    Assert-Equal 2 $h.Count 'the invalid rule was kept'
    Assert-Equal 1 @($h.Errors).Count
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $text = ('a' * 40) + '!'
    $map = Get-HitMap $h ($text + ' ok')
    Assert-True ($sw.Elapsed.TotalSeconds -lt 2) "took $($sw.Elapsed.TotalSeconds) s"
    Assert-Equal 1 $map[$text.Length + 1] 'the rule after the runaway one still worked'
}

Test-Case 'two hundred rows against ten rules take a small fraction of a second' {
    $rules = [PSTerm.Render.HighlightRule[]]@(1..10 | ForEach-Object { New-Rule ("\b(down|err-disabled|notconnect|rule$_)\b") })
    $h = New-Object PSTerm.Render.Highlighter(,$rules)
    $row = 'Gi1/0/12   Uplink to core-1          connected    1         a-full a-1000 10/100/1000BaseTX'
    $map = New-Object 'int[]' 160
    $sw = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt 200; $i++) { [void]$h.Map($row, $map) }
    Assert-True ($sw.Elapsed.TotalMilliseconds -lt 500) "took $($sw.Elapsed.TotalMilliseconds) ms"
}

Test-Case 'the text size is kept between 6 and 40 points' {
    Assert-Equal 6 ([PSTerm.Render.TerminalControl]::ClampFontSize(2))
    Assert-Equal 40 ([PSTerm.Render.TerminalControl]::ClampFontSize(400))
    Assert-Equal 12.5 ([PSTerm.Render.TerminalControl]::ClampFontSize(12.5))
}

Test-Case 'a log file name built from a device name cannot climb out of its folder' {
    $tokens = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    $tokens['name'] = '..'; $tokens['host'] = '...'; $tokens['user'] = 'ops. '
    $path = [PSTerm.Io.SessionLogger]::ExpandTemplate('Logs\{host}\{name}-{user}.log', $tokens)
    Assert-True ($path -notmatch '(^|[\/])\.\.([\/]|$)') "path: $path"
    Assert-Equal 'Logs\_\_-ops.log' $path
    $tokens['name'] = 'core-1'; $tokens['host'] = '10.0.0.1'; $tokens['user'] = ''
    Assert-Equal 'Logs\10.0.0.1\core-1-unknown.log' ([PSTerm.Io.SessionLogger]::ExpandTemplate('Logs\{host}\{name}-{user}.log', $tokens))
}

Write-Host "`nLine assembler limits" -ForegroundColor Yellow

Test-Case 'a stream of cursor-forward sequences cannot grow a line without limit' {
    $la = New-Object PSTerm.Io.LineAssembler
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt 2000; $i++) { $la.Feed("$ESC[10000C$ESC[10000@x", $lines) }
    $la.Feed("end`n", $lines)
    Assert-True ($sw.Elapsed.TotalSeconds -lt 10) "took $($sw.Elapsed.TotalSeconds) s"
    Assert-True ($lines.Count -eq 1) "lines: $($lines.Count)"
    Assert-True ($lines[0].Length -le 4096) "the line is $($lines[0].Length) characters"
}

Test-Case 'text with no line end is capped, and the next line is read normally' {
    $la = New-Object PSTerm.Io.LineAssembler
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $la.Feed(('a' * 200000), $lines)
    $la.Feed("`nnext`n", $lines)
    Assert-Equal 2 $lines.Count
    Assert-True ($lines[0].Length -le 4096) "first line is $($lines[0].Length) characters"
    Assert-Equal 'next' $lines[1]
}

Write-Host "`nKey encoding" -ForegroundColor Yellow

$ke = New-Object PSTerm.Vt.KeyEncoder(( New-Object PSTerm.Vt.KeyEncoderSettings ))
$K = [PSTerm.Vt.TermKey]
$M = [PSTerm.Vt.TermModifiers]

Test-Case 'Escape reaches the device (v1 stole it for quit)' {
    Assert-Equal "$ESC" ($ke.Encode($K::Escape, [char]0, $M::None, $false, $false))
}

Test-Case 'arrows use CSI normally and SS3 in application mode' {
    Assert-Equal "$ESC[A"  ($ke.Encode($K::Up, [char]0, $M::None, $false, $false))
    Assert-Equal "${ESC}OA" ($ke.Encode($K::Up, [char]0, $M::None, $true,  $false))
}

Test-Case 'modified arrows use the CSI 1;m form even in application mode' {
    Assert-Equal "$ESC[1;5A" ($ke.Encode($K::Up, [char]0, $M::Control, $true, $false))
    Assert-Equal "$ESC[1;2A" ($ke.Encode($K::Up, [char]0, $M::Shift,   $false, $false))
}

Test-Case 'backspace mode is selectable' {
    $s = New-Object PSTerm.Vt.KeyEncoderSettings
    $s.Backspace = [PSTerm.Vt.BackspaceMode]::Delete
    $d = New-Object PSTerm.Vt.KeyEncoder($s)
    Assert-Equal "$([char]0x7F)" ($d.Encode($K::Backspace, [char]0, $M::None, $false, $false))

    $s2 = New-Object PSTerm.Vt.KeyEncoderSettings
    $s2.Backspace = [PSTerm.Vt.BackspaceMode]::Backspace
    $b = New-Object PSTerm.Vt.KeyEncoder($s2)
    Assert-Equal "$([char]8)" ($b.Encode($K::Backspace, [char]0, $M::None, $false, $false))
}

Test-Case 'Home and End use the xterm forms' {
    Assert-Equal "$ESC[H" ($ke.Encode($K::Home, [char]0, $M::None, $false, $false))
    Assert-Equal "$ESC[F" ($ke.Encode($K::End,  [char]0, $M::None, $false, $false))
}

Test-Case 'Delete sends CSI 3 tilde' {
    Assert-Equal "$ESC[3~" ($ke.Encode($K::Delete, [char]0, $M::None, $false, $false))
}

Test-Case 'function keys F1-F4 use SS3, F5+ use CSI tilde' {
    Assert-Equal "${ESC}OP"  ($ke.Encode($K::F1, [char]0, $M::None, $false, $false))
    Assert-Equal "$ESC[15~" ($ke.Encode($K::F5, [char]0, $M::None, $false, $false))
    Assert-Equal "$ESC[24~" ($ke.Encode($K::F12, [char]0, $M::None, $false, $false))
}

Test-Case 'Linux console function keys F1-F4 are ESC [ [ A..D, not the cursor keys' {
    $s = New-Object PSTerm.Vt.KeyEncoderSettings
    $s.FunctionKeys = [PSTerm.Vt.FunctionKeyMode]::LinuxConsole
    $v = New-Object PSTerm.Vt.KeyEncoder($s)
    Assert-Equal "$ESC[[A" ($v.Encode($K::F1, [char]0, $M::None, $false, $false))
    Assert-Equal "$ESC[[D" ($v.Encode($K::F4, [char]0, $M::None, $false, $false))
}

Test-Case 'VT220 function key mode changes F1-F4' {
    $s = New-Object PSTerm.Vt.KeyEncoderSettings
    $s.FunctionKeys = [PSTerm.Vt.FunctionKeyMode]::Vt220
    $v = New-Object PSTerm.Vt.KeyEncoder($s)
    Assert-Equal "$ESC[11~" ($v.Encode($K::F1, [char]0, $M::None, $false, $false))
}

Test-Case 'Ctrl+letter produces the control code' {
    Assert-Equal "$([char]3)"  ($ke.Encode($K::Char, 'c', $M::Control, $false, $false))
    Assert-Equal "$([char]26)" ($ke.Encode($K::Char, 'z', $M::Control, $false, $false))
}

Test-Case 'Ctrl+punctuation produces the classic codes' {
    Assert-Equal "$ESC"        ($ke.Encode($K::Char, '[',  $M::Control, $false, $false))
    Assert-Equal "$([char]29)" ($ke.Encode($K::Char, ']',  $M::Control, $false, $false))
    Assert-Equal "$([char]28)" ($ke.Encode($K::Char, '\',  $M::Control, $false, $false))
    Assert-Equal "$([char]0)"  ($ke.Encode($K::Space, ' ', $M::Control, $false, $false))
}

Test-Case 'Alt prefixes with ESC' {
    Assert-Equal "${ESC}x" ($ke.Encode($K::Char, 'x', $M::Alt, $false, $false))
}

Test-Case 'Shift+Tab sends back-tab' {
    Assert-Equal "$ESC[Z" ($ke.Encode($K::Tab, [char]0, $M::Shift, $false, $false))
}

Test-Case 'keypad changes in application mode' {
    Assert-Equal '5'       ($ke.Encode($K::Keypad5, [char]0, $M::None, $false, $false))
    Assert-Equal "${ESC}Ou" ($ke.Encode($K::Keypad5, [char]0, $M::None, $false, $true))
}

Test-Case 'SGR mouse encoding works past column 223' {
    $enc = [PSTerm.Vt.KeyEncoder]::EncodeMouse(
        [PSTerm.Vt.MouseMode]::Click, [PSTerm.Vt.MouseEncoding]::Sgr,
        0, $true, 300, 5, $M::None)
    Assert-Equal "$ESC[<0;301;6M" $enc
}

Test-Case 'X10 mouse encoding refuses coordinates it cannot express' {
    $enc = [PSTerm.Vt.KeyEncoder]::EncodeMouse(
        [PSTerm.Vt.MouseMode]::Click, [PSTerm.Vt.MouseEncoding]::X10,
        0, $true, 300, 5, $M::None)
    Assert-Equal $null $enc
}

# ------------------------------------------------------------- selection ----

Write-Host "`nText extraction" -ForegroundColor Yellow

Test-Case 'wrapped lines copy back as one logical line' {
    $t = New-Term -Cols 5 -Rows 4
    Write-Term $t 'abcdefgh'
    $text = $t.Screen.GetText(0, 0, 1, 3, $false)
    Assert-Equal 'abcdefgh' $text
}

Test-Case 'hard-wrapped lines keep their newline' {
    $t = New-Term -Cols 10 -Rows 4
    Write-Term $t "ab`r`ncd"
    $text = $t.Screen.GetText(0, 0, 1, 2, $false)
    Assert-Equal "ab`r`ncd" $text
}

Test-Case 'rectangular selection takes the same columns from each row' {
    $t = New-Term -Cols 10 -Rows 4
    Write-Term $t "12345`r`nabcde`r`nvwxyz"
    $text = $t.Screen.GetText(0, 1, 2, 4, $true)
    Assert-Equal "234`r`nbcd`r`nwxy" $text
}


# ------------------------------------------------------ telnet protocol ----

Write-Host "`nTelnet protocol" -ForegroundColor Yellow

$IAC=255; $DONT=254; $DO=253; $WONT=252; $WILL=251; $SB=250; $SE=240; $NOP=241
$O_BIN=0; $O_ECHO=1; $O_SGA=3; $O_TTYPE=24; $O_NAWS=31

function New-Telnet {
    param([switch]$NoBinary)
    $cfg = New-Object PSTerm.Backends.TelnetSettings
    $cfg.Host = 'test'
    if ($NoBinary) { $cfg.Binary = $false }
    $be = New-Object PSTerm.Backends.TelnetBackend($cfg)
    $ms = New-Object System.IO.MemoryStream
    $be.TestCaptureOutput($ms)
    [pscustomobject]@{ Backend = $be; Sink = $ms }
}

function Get-Sent { param($T) ,$T.Sink.ToArray() }

function Assert-Contains3 {
    param([byte[]]$Bytes, [int]$A, [int]$B, [int]$C, [string]$Label)
    for ($i = 0; $i -le $Bytes.Length - 3; $i++) {
        if ($Bytes[$i] -eq $A -and $Bytes[$i+1] -eq $B -and $Bytes[$i+2] -eq $C) { return }
    }
    throw "expected $Label in the telnet stream; got: $(($Bytes | ForEach-Object { $_ }) -join ',')"
}

function Invoke-Telnet {
    # NOTE: the parameter cannot be called $Input - that is PowerShell's automatic
    # pipeline-enumerator variable and binding to it silently yields an enumerator.
    param($T, [byte[]]$Bytes)
    $out = New-Object byte[] 8192
    $n = $T.Backend.TestProcessIncoming($Bytes, $Bytes.Length, $out)
    if ($n -le 0) { return '' }
    [System.Text.Encoding]::ASCII.GetString($out, 0, $n)
}

Test-Case 'plain data passes through untouched' {
    $t = New-Telnet
    Assert-Equal 'hello' (Invoke-Telnet $t ([byte[]][char[]]'hello'))
}

Test-Case 'a doubled IAC becomes one literal 0xFF data byte' {
    $t = New-Telnet
    $out = New-Object byte[] 64
    $n = $t.Backend.TestProcessIncoming([byte[]]@(65, $IAC, $IAC, 66), 4, $out)
    Assert-Equal 3 $n
    Assert-Equal 65 $out[0]
    Assert-Equal 255 $out[1]
    Assert-Equal 66 $out[2]
}

Test-Case 'negotiation commands are stripped from the data stream' {
    $t = New-Telnet
    Assert-Equal 'AB' (Invoke-Telnet $t ([byte[]]@(65, $IAC, $WILL, $O_ECHO, 66)))
}

Test-Case 'sub-negotiation is stripped from the data stream' {
    $t = New-Telnet
    $bytes = [byte[]]@(65, $IAC, $SB, $O_TTYPE, 1, $IAC, $SE, 66)
    Assert-Equal 'AB' (Invoke-Telnet $t $bytes)
}

Test-Case 'a command split across two reads is still handled' {
    # The v1 parser had no state, so a sequence straddling a read corrupted output.
    $t = New-Telnet
    $first  = Invoke-Telnet $t ([byte[]]@(65, $IAC))
    $second = Invoke-Telnet $t ([byte[]]@($WILL, $O_ECHO, 66))
    Assert-Equal 'A' $first
    Assert-Equal 'B' $second
}

Test-Case 'active negotiation offers the options equipment needs' {
    # v1 offered none of these, which is why vendor gear misbehaved.
    $t = New-Telnet
    $t.Backend.TestStartNegotiation()
    $sent = Get-Sent $t
    Assert-Contains3 $sent $IAC $WILL $O_TTYPE 'WILL TERMINAL-TYPE'
    Assert-Contains3 $sent $IAC $WILL $O_NAWS  'WILL NAWS'
    Assert-Contains3 $sent $IAC $DO   $O_SGA   'DO SUPPRESS-GO-AHEAD'
    Assert-Contains3 $sent $IAC $DO   $O_ECHO  'DO ECHO'
    Assert-Contains3 $sent $IAC $WILL $O_BIN   'WILL BINARY'
}

Test-Case 'WILL ECHO from the host is accepted with DO ECHO' {
    $t = New-Telnet
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $WILL, $O_ECHO)))
    Assert-Contains3 (Get-Sent $t) $IAC $DO $O_ECHO 'DO ECHO'
    Assert-True $t.Backend.RemoteEcho 'remote echo should be recorded'
}

Test-Case 'an unsupported option is refused, not accepted blindly' {
    $t = New-Telnet
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $WILL, 99)))
    Assert-Contains3 (Get-Sent $t) $IAC $DONT 99 'DONT for an unknown option'
}

Test-Case 'DO TERMINAL-TYPE is answered with WILL' {
    $t = New-Telnet
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $DO, $O_TTYPE)))
    Assert-Contains3 (Get-Sent $t) $IAC $WILL $O_TTYPE 'WILL TERMINAL-TYPE'
}

Test-Case 'the terminal type is reported when the host asks for it' {
    $t = New-Telnet
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $DO, $O_TTYPE)))
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $SB, $O_TTYPE, 1, $IAC, $SE)))
    $sent = [System.Text.Encoding]::ASCII.GetString((Get-Sent $t))
    Assert-True ($sent -match 'xterm-256color') "terminal type not sent; got '$sent'"
}

Test-Case 'the window size is sent after NAWS is agreed' {
    $t = New-Telnet
    $t.Backend.SetInitialSize(132, 43)
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $DO, $O_NAWS)))
    $sent = Get-Sent $t
    # IAC SB NAWS 0 132 0 43 IAC SE
    Assert-Contains3 $sent $IAC $SB $O_NAWS 'NAWS sub-negotiation'
    $found = $false
    for ($i = 0; $i -le $sent.Length - 7; $i++) {
        if ($sent[$i] -eq $IAC -and $sent[$i+1] -eq $SB -and $sent[$i+2] -eq $O_NAWS -and
            $sent[$i+3] -eq 0 -and $sent[$i+4] -eq 132 -and $sent[$i+5] -eq 0 -and $sent[$i+6] -eq 43) { $found = $true }
    }
    Assert-True $found 'NAWS should carry 132x43 as big-endian 16-bit values'
}

Test-Case 'a resize re-sends the window size' {
    $t = New-Telnet
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $DO, $O_NAWS)))
    $before = (Get-Sent $t).Length
    $t.Backend.Resize(100, 30)
    Assert-True ((Get-Sent $t).Length -gt $before) 'resize should put a NAWS update on the wire'
}

Test-Case 'a 0xFF byte in user input is escaped' {
    $t = New-Telnet
    $t.Backend.TestWriteEscaped([byte[]]@(65, 255, 66))
    $sent = Get-Sent $t
    Assert-Equal 4 $sent.Length
    Assert-Equal 255 $sent[1]
    Assert-Equal 255 $sent[2]
}

Test-Case 'a bare CR is sent as CR NUL until binary mode is agreed, and a CR LF is left alone' {
    $t = New-Telnet
    $t.Backend.TestWriteEscaped([byte[]]@(97, 13))
    Assert-Equal '97,13,0' ((Get-Sent $t) -join ',')
    $t2 = New-Telnet
    $t2.Backend.TestWriteEscaped([byte[]]@(97, 13, 10, 98, 13, 99))
    Assert-Equal '97,13,10,98,13,0,99' ((Get-Sent $t2) -join ',')
    # the peer asks us for binary (DO BINARY) and we agree: from then on a CR is just a byte
    $t3 = New-Telnet
    [void](Invoke-Telnet $t3 ([byte[]]@($IAC, $DO, $O_BIN)))
    $before = (Get-Sent $t3).Length
    $t3.Backend.TestWriteEscaped([byte[]]@(97, 13))
    $sent = Get-Sent $t3
    Assert-Equal '97,13' (($sent[$before..($sent.Length - 1)]) -join ',')
}

Test-Case 'binary mode can be declined by configuration' {
    $t = New-Telnet -NoBinary
    $t.Backend.TestStartNegotiation()
    $sent = Get-Sent $t
    $hasBinary = $false
    for ($i = 0; $i -le $sent.Length - 3; $i++) {
        if ($sent[$i] -eq $IAC -and $sent[$i+1] -eq $WILL -and $sent[$i+2] -eq $O_BIN) { $hasBinary = $true }
    }
    Assert-True (-not $hasBinary) 'binary should not be offered when disabled'
}

Test-Case 'a NOP command is consumed without producing data' {
    $t = New-Telnet
    Assert-Equal 'AB' (Invoke-Telnet $t ([byte[]]@(65, $IAC, $NOP, 66)))
}

Test-Case 'a WONT for an option that was never on is not answered' {
    # Answering it is what lets two ends that both answer everything loop forever.
    $t = New-Telnet
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $WONT, 99)))
    Assert-Equal 0 (Get-Sent $t).Length
}

Test-Case 'an unsupported option is refused once, however often it is offered' {
    $t = New-Telnet
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $WILL, 99)))
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $WILL, 99)))
    Assert-Equal 3 (Get-Sent $t).Length
}

Test-Case 'a WONT after the option was agreed is acknowledged' {
    $t = New-Telnet
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $WILL, $O_ECHO)))
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $WONT, $O_ECHO)))
    Assert-Contains3 (Get-Sent $t) $IAC $DONT $O_ECHO 'DONT ECHO'
    Assert-True (-not $t.Backend.RemoteEcho) 'remote echo should be cleared'
}

Test-Case 'the host answering our own requests is not answered in turn' {
    $t = New-Telnet
    $t.Backend.TestStartNegotiation()
    $before = (Get-Sent $t).Length
    # The host agrees to everything we asked for.
    [void](Invoke-Telnet $t ([byte[]]@(
        $IAC, $WILL, $O_SGA,  $IAC, $DO, $O_SGA,
        $IAC, $WILL, $O_ECHO, $IAC, $DO, $O_TTYPE,
        $IAC, $WILL, $O_BIN,  $IAC, $DO, $O_BIN)))
    Assert-Equal $before (Get-Sent $t).Length 'agreeing to a request must not produce a further reply'
}

Test-Case 'a host refusing our request is not answered' {
    $t = New-Telnet
    $t.Backend.TestStartNegotiation()
    $before = (Get-Sent $t).Length
    [void](Invoke-Telnet $t ([byte[]]@($IAC, $WONT, $O_ECHO, $IAC, $DONT, $O_TTYPE)))
    Assert-Equal $before (Get-Sent $t).Length
}

# ------------------------------------------------- Ctrl and Alt key path ----

Write-Host "`nCtrl and Alt keys" -ForegroundColor Yellow

$KC = [System.Windows.Forms.Keys]
$TC = [PSTerm.Render.TerminalControl]

Test-Case 'Ctrl+letter is translated to the letter, for the encoder to turn into a control code' {
    Assert-Equal 'c' ($TC::ModifiedKeyChar($KC::C, $M::Control))
    Assert-Equal 'z' ($TC::ModifiedKeyChar($KC::Z, $M::Control -bor $M::Shift))
    Assert-Equal "$([char]3)" ($ke.Encode($K::Char, $TC::ModifiedKeyChar($KC::C, $M::Control), $M::Control, $false, $false))
}

Test-Case 'Alt+letter keeps its case and gets the ESC prefix' {
    Assert-Equal 'f' ($TC::ModifiedKeyChar($KC::F, $M::Alt))
    Assert-Equal 'F' ($TC::ModifiedKeyChar($KC::F, $M::Alt -bor $M::Shift))
    Assert-Equal "${ESC}f" ($ke.Encode($K::Char, 'f', $M::Alt, $false, $false))
}

Test-Case 'Ctrl+Alt is AltGr and is left to produce its character' {
    Assert-Equal ([char]0) ($TC::ModifiedKeyChar($KC::Q, $M::Control -bor $M::Alt))
    Assert-Equal ([char]0) ($TC::ModifiedKeyChar($KC::D7, $M::Control -bor $M::Alt))
}

Test-Case 'Ctrl+Space is NUL, Alt+Space is left to Windows' {
    Assert-Equal ' ' ($TC::ModifiedKeyChar($KC::Space, $M::Control))
    Assert-Equal ([char]0) ($TC::ModifiedKeyChar($KC::Space, $M::Alt))
}

Test-Case 'only the Ctrl+digits that have a control code are translated' {
    Assert-Equal '2' ($TC::ModifiedKeyChar($KC::D2, $M::Control))
    Assert-Equal '8' ($TC::ModifiedKeyChar($KC::D8, $M::Control))
    Assert-Equal ([char]0) ($TC::ModifiedKeyChar($KC::D1, $M::Control))
    Assert-Equal ([char]0) ($TC::ModifiedKeyChar($KC::D9, $M::Control))
}

Test-Case 'a plain key is not a modified key' {
    Assert-Equal ([char]0) ($TC::ModifiedKeyChar($KC::C, $M::None))
    Assert-Equal ([char]0) ($TC::ModifiedKeyChar($KC::ControlKey, $M::Control))
}

# ------------------------------------------------------------------ paste ---

Write-Host "`nPaste" -ForegroundColor Yellow

Test-Case 'pasted text cannot carry the escape that ends a bracketed paste' {
    $hostile = "ls${ESC}[201~; rm -rf ~"
    $clean = $TC::StripPasteControls($hostile)
    Assert-True ($clean -notmatch "$ESC") 'ESC must not survive'
    Assert-Equal 'ls[201~; rm -rf ~' $clean
}

Test-Case 'tabs and line breaks survive paste sanitising, other controls do not' {
    $text = "a`tb`rc$([char]3)$([char]127)d"
    Assert-Equal "a`tb`rcd" ($TC::StripPasteControls($text))
}

Test-Case 'ordinary text is returned untouched' {
    # Built from code points: Windows PowerShell reads a BOM-less script as ANSI.
    $text = "plain text, $([char]0x00FC)n$([char]0x00EF)code $([char]0x2713)"
    Assert-Equal $text ($TC::StripPasteControls($text))
}

# ------------------------------------------------------ split view layout ---

Write-Host "`nSplit view layout" -ForegroundColor Yellow

function New-PaneRect { param([int]$X, [int]$Y, [int]$W, [int]$H) New-Object PSTerm.Layout.PaneRect $X, $Y, $W, $H }
function Get-PaneBounds { param($Tree, [int]$W = 1000, [int]$H = 600, [int]$Gap = 4) $Tree.Layout((New-PaneRect 0 0 $W $H), $Gap) }
function Get-LeafText { param($Tree) (@($Tree.Leaves() | ForEach-Object { [string]$_.Content }) -join ',') }

Test-Case 'layouts are written down and read back, the old names too, and nonsense is refused' {
    $P = [PSTerm.Layout.PaneTree]
    foreach ($spec in 'p', 'c(p,p)', 'r(p,p,p)', 'r(c(p,p):0.7,p:0.3)', 'c(p:0.6,r(p,p):0.4)') {
        Assert-Equal $spec ($P::Parse($spec).ToSpec())
    }
    Assert-Equal 'r(c(p,p),c(p,p))' ($P::Parse('Grid').ToSpec()) 'the old name for four'
    Assert-Equal 'c(p,p)' ($P::Parse('columns').ToSpec())
    Assert-Equal 'p' ($P::Parse(' p ').ToSpec())
    foreach ($bad in '', 'x', 'c(', 'c(p', 'c()', 'c(p,)', 'p p', 'c(p:0,p)', 'c(p:-1,p)', 'c(p:abc,p)') {
        Assert-True ($null -eq $P::Parse($bad)) "'$bad' was accepted"
    }
    Assert-True ($null -eq $P::Parse($null)) 'null'
    # A split inside one running the same way is part of it; a split with one child is that child.
    Assert-Equal 'c(p:0.25,p:0.25,p:0.5)' ($P::Parse('c(c(p,p),p)').ToSpec()) 'the inner two keep their half between them'
    Assert-Equal 'c(p,p)' ($P::Parse('c(r(p),p)').ToSpec())
    foreach ($name in $P::PresetNames) { Assert-True ($null -ne $P::Preset($name)) "preset $name" }
    Assert-Equal 9 ($P::Parse('Grid9').Count)
    # A layout with far too many panes is not taken.
    $many = 'c(' + ((1..70 | ForEach-Object { 'p' }) -join ',') + ')'
    Assert-True ($null -eq $P::Parse($many)) 'more panes than allowed'
}

Test-Case 'panes fill the area with a gap between them, and the dividers lie in the gaps' {
    $tree = [PSTerm.Layout.PaneTree]::Parse('c(p,r(p,p))')
    $r = Get-PaneBounds $tree 1004 600 4
    Assert-Equal 3 $r.Leaves.Count
    Assert-Equal 500 $r.Bounds[0].Width 'left half'
    Assert-Equal 500 $r.Bounds[1].Width 'right half'
    Assert-Equal 298 $r.Bounds[1].Height 'upper right'
    Assert-Equal 298 $r.Bounds[2].Height 'lower right'
    Assert-Equal 302 $r.Bounds[2].Y 'lower right starts under the gap'
    Assert-Equal 2 $r.Dividers.Count
    $vertical = @($r.Dividers | Where-Object { $_.Vertical })[0]
    Assert-Equal 500 $vertical.Bounds.X
    Assert-Equal 4 $vertical.Bounds.Width
    Assert-Equal 600 $vertical.Bounds.Height
    Assert-Equal 1000 $vertical.Span 'both sides, without the gap'
    # The shares add up to the whole area with nothing lost to rounding.
    $odd = Get-PaneBounds ([PSTerm.Layout.PaneTree]::Parse('c(p,p,p)')) 1000 100 4
    Assert-Equal 992 ($odd.Bounds[0].Width + $odd.Bounds[1].Width + $odd.Bounds[2].Width)
    Assert-Equal 1000 $odd.Bounds[2].Right
}

Test-Case 'dragging a divider changes the two neighbors only, and keeps them from vanishing' {
    $tree = [PSTerm.Layout.PaneTree]::Parse('c(p,p,p)')
    $r = Get-PaneBounds $tree 1008 100 4
    $first = $r.Dividers[0]
    [PSTerm.Layout.PaneTree]::SetBeforeSize($first, 200, 50)
    $r = Get-PaneBounds $tree 1008 100 4
    Assert-Equal 200 $r.Bounds[0].Width
    Assert-Equal 333 $r.Bounds[2].Width 'the third pane did not move'
    Assert-Equal 467 $r.Bounds[1].Width
    [PSTerm.Layout.PaneTree]::SetBeforeSize($first, 1, 50)
    Assert-Equal 50 (Get-PaneBounds $tree 1008 100 4).Bounds[0].Width 'under the minimum'
    [PSTerm.Layout.PaneTree]::SetBeforeSize($first, 100000, 50)
    Assert-Equal 50 (Get-PaneBounds $tree 1008 100 4).Bounds[1].Width 'the one after it under the minimum'
    [PSTerm.Layout.PaneTree]::Equalise($first)
    $r = Get-PaneBounds $tree 1008 100 4
    Assert-True ([Math]::Abs($r.Bounds[0].Width - $r.Bounds[1].Width) -le 1) 'equal again'
    Assert-Equal 'c(p,p,p)' $tree.ToSpec() 'equal shares are not written'
}

Test-Case 'splitting a pane puts the new one beside it, joining the split that runs that way' {
    $tree = [PSTerm.Layout.PaneTree]::Parse('c(p,p)')
    $leaves = $tree.Leaves(); $leaves[0].Content = 'a'; $leaves[1].Content = 'b'
    $c = $tree.Split($leaves[0], [PSTerm.Layout.DockEdge]::Right, 'c')
    Assert-Equal 'a,c,b' (Get-LeafText $tree)
    Assert-Equal 'c(p:0.25,p:0.25,p:0.5)' $tree.ToSpec() 'a half of a half'
    $d = $tree.Split($leaves[1] , [PSTerm.Layout.DockEdge]::Left, 'd')
    $null = $d
    Assert-Equal 'a,c,d,b' (Get-LeafText $tree)
    # Across the split: the pane and the new one become a split of their own.
    $tree2 = [PSTerm.Layout.PaneTree]::Parse('c(p,p)')
    $l2 = $tree2.Leaves(); $l2[0].Content = 'a'; $l2[1].Content = 'b'
    [void]$tree2.Split($l2[1], [PSTerm.Layout.DockEdge]::Bottom, 'c')
    Assert-Equal 'c(p,r(p,p))' $tree2.ToSpec()
    Assert-Equal 'a,b,c' (Get-LeafText $tree2)
    [void]$tree2.Split($l2[1], [PSTerm.Layout.DockEdge]::Top, 'x')
    Assert-Equal 'c(p,r(p:0.25,p:0.25,p:0.5))' $tree2.ToSpec() 'beside a pane in a split that runs that way'
    Assert-Equal 'a,x,b,c' (Get-LeafText $tree2)
    Assert-True ($null -eq $tree2.Split($l2[0], [PSTerm.Layout.DockEdge]::Centre, 'z')) 'the middle is not a side'
    # The limit.
    $big = New-Object PSTerm.Layout.PaneTree
    $leaf = $big.Leaves()[0]
    $made = 1
    while ($null -ne ($next = $big.Split($leaf, [PSTerm.Layout.DockEdge]::Right, $null))) { $made++; $leaf = $next }
    Assert-Equal 64 $made 'the most panes'
}

Test-Case 'closing a pane gives its room to a neighbor, and a split left with one child goes away' {
    $tree = [PSTerm.Layout.PaneTree]::Parse('c(p,r(p,p))')
    $l = $tree.Leaves(); 0..2 | ForEach-Object { $l[$_].Content = "p$_" }
    Assert-True $tree.Remove($l[2]) 'remove'
    Assert-Equal 'c(p,p)' $tree.ToSpec() 'the row of two became one pane'
    Assert-Equal 'p0,p1' (Get-LeafText $tree)
    Assert-True $tree.Remove($l[0]) 'remove the first'
    Assert-Equal 'p' $tree.ToSpec()
    Assert-True (-not $tree.Remove($tree.Leaves()[0])) 'the last pane stays'
    # A split that ends up inside one running the same way is folded into it.
    $t2 = [PSTerm.Layout.PaneTree]::Parse('c(p,r(p,c(p,p)))')
    $l2 = $t2.Leaves(); 0..3 | ForEach-Object { $l2[$_].Content = "q$_" }
    Assert-True $t2.Remove($l2[1]) 'remove the upper one of the middle column'
    Assert-Equal 'c(p:0.5,p:0.25,p:0.25)' $t2.ToSpec()
    Assert-Equal 'q0,q2,q3' (Get-LeafText $t2)
}

Test-Case 'a pane moved to the side of another, or swapped with it' {
    $tree = [PSTerm.Layout.PaneTree]::Parse('c(p,p,p)')
    $l = $tree.Leaves(); 'a', 'b', 'c' | ForEach-Object -Begin { $i = 0 } -Process { $l[$i].Content = $_; $i++ }
    $moved = $tree.Move($l[2], $l[0], [PSTerm.Layout.DockEdge]::Bottom)
    Assert-Equal 'c' $moved.Content
    Assert-Equal 'a,c,b' (Get-LeafText $tree) 'c under a'
    Assert-Equal 'c(r(p,p):0.333,p:0.667)' $tree.ToSpec()
    $l = $tree.Leaves()
    [void]$tree.Move($l[0], $l[2], [PSTerm.Layout.DockEdge]::Centre)
    Assert-Equal 'b,c,a' (Get-LeafText $tree) 'swapped'
    Assert-True ($null -eq $tree.Move($l[0], $l[0], [PSTerm.Layout.DockEdge]::Left)) 'onto itself'
    # Moving the only pane's neighbour away and back keeps every pane.
    $t = [PSTerm.Layout.PaneTree]::Parse('r(c(p,p),c(p,p))')
    $ls = $t.Leaves(); 1..4 | ForEach-Object { $ls[$_ - 1].Content = "n$_" }
    [void]$t.Move($ls[0], $ls[3], [PSTerm.Layout.DockEdge]::Right)
    Assert-Equal 4 $t.Count 'no pane was lost'
    Assert-Equal 'n1,n2,n3,n4' ((@($t.Leaves() | ForEach-Object { $_.Content } | Sort-Object)) -join ',')
}

Test-Case 'which part of a pane a point is over, and which pane lies next to another' {
    $T = [PSTerm.Layout.PaneTree]
    $pane = New-PaneRect 100 100 400 200
    Assert-Equal 'Centre' ([string]$T::ZoneAt($pane, 300, 200))
    Assert-Equal 'Left' ([string]$T::ZoneAt($pane, 110, 200))
    Assert-Equal 'Right' ([string]$T::ZoneAt($pane, 490, 200))
    Assert-Equal 'Top' ([string]$T::ZoneAt($pane, 300, 105))
    Assert-Equal 'Bottom' ([string]$T::ZoneAt($pane, 300, 295))
    Assert-Equal 'Top' ([string]$T::ZoneAt($pane, 120, 102)) 'the corner goes to the nearer side'
    Assert-Equal 'Centre' ([string]$T::ZoneAt($pane, 10, 10)) 'outside'
    $grid = (Get-PaneBounds ($T::Parse('Grid'))).Bounds
    Assert-Equal 1 ($T::Neighbour($grid, 0, [PSTerm.Layout.DockEdge]::Right))
    Assert-Equal 2 ($T::Neighbour($grid, 0, [PSTerm.Layout.DockEdge]::Bottom))
    Assert-Equal 1 ($T::Neighbour($grid, 3, [PSTerm.Layout.DockEdge]::Top))
    Assert-Equal -1 ($T::Neighbour($grid, 0, [PSTerm.Layout.DockEdge]::Left)) 'nothing beyond the edge'
}

# ----------------------------------------------------------- loading ------

Write-Host "`nLoading the core" -ForegroundColor Yellow

Test-Case 'a share is recognized as one' {
    Assert-True (Test-PSTermNetworkPath -Path '\\server\share\PSTerm') 'a \\server path'
    Assert-True (-not (Test-PSTermNetworkPath -Path $env:SystemRoot)) 'the system drive'
}

Test-Case 'on a share the key of the compiled core comes from the folder listing, and still changes with the files' {
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('usk-' + [guid]::NewGuid().ToString('N'))
    try {
        [void][System.IO.Directory]::CreateDirectory($work)
        $file = Join-Path $work 'a.cs'
        [System.IO.File]::WriteAllText($file, 'class A { }')
        $key = { param([switch]$ByListing) Get-PSTermSourceHash -Sources @(Get-ChildItem -LiteralPath $work -File) -ByListing:$ByListing }
        $content = & $key; $listing = & $key -ByListing
        # A file another program holds cannot be opened: the listing does not need to.
        $held = [System.IO.File]::Open($file, 'Open', 'Read', 'None')
        try { Assert-Equal $listing (& $key -ByListing) 'the listing key' } finally { $held.Dispose() }
        [System.IO.File]::SetLastWriteTimeUtc($file, [datetime]::UtcNow.AddMinutes(5))
        Assert-Equal $content (& $key) 'the content key changed with the date alone'
        Assert-True ($listing -ne (& $key -ByListing)) 'a newer file kept the old key'
        [System.IO.File]::WriteAllText($file, 'class Ab { }')
        Assert-True ($content -ne (& $key)) 'changed content kept the old key'
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

Test-Case 'the start log writes each step as it happens and keeps the last 10 starts' {
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('usl-' + [guid]::NewGuid().ToString('N'))
    try {
        $log = Join-Path $work 'startup.log'
        [void][System.IO.Directory]::CreateDirectory($work)
        [System.IO.File]::WriteAllText($log, "2026-12-01 08:00:00  total 3.0 s  (core 1.0)  the one-line note of an older version`r`n")
        foreach ($i in 1..12) {
            Start-PSTermStartLog -Before 1.5 -Path $log
            Write-PSTermStartNote "start $i began"
            Write-PSTermStartNote "start $i`r`nsecond line"
        }
        $lines = @(Get-Content -LiteralPath $log)
        Assert-Equal 10 @($lines | Where-Object { $_ -like '=== PSTerm start *' }).Count 'starts kept'
        Assert-Equal 30 $lines.Count 'lines'
        Assert-True ($lines[1] -match 'at +1\.\d\d s  \(\+1\.\d\d\)  start 3 began$') $lines[1]
        Assert-True ($lines[-1] -match 'start 12 \| second line$') $lines[-1]
        Start-PSTermStartLog -Path (Join-Path $work 'startup.log\not-possible')    # must not throw
        Write-PSTermStartNote 'nowhere'
        Assert-Equal 30 @(Get-Content -LiteralPath $log).Count 'a note went to the log of an earlier start'
    }
    finally {
        $script:PSTermStartLog = $null
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Test-Case 'PSTerm on a share, or with a DLL Windows blocks, builds and loads the core on this PC' {
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('usc-' + [guid]::NewGuid().ToString('N'))
    try {
        $copy = Join-Path $work 'PSTerm'
        New-Item -ItemType Directory -Path $copy -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $root 'src') -Destination $copy -Recurse
        # A process of its own for each start: the types can be loaded once only.
        $probe = Join-Path $work 'probe.ps1'
        Set-Content -LiteralPath $probe -Encoding UTF8 -Value @'
param($Copy, $Cache, $Network)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
. (Join-Path $Copy 'src\Bootstrap.ps1')
$env:PSTERM_CORE_CACHE = $Cache
if ($Network -eq 'yes') { function Test-PSTermNetworkPath { param($Path) $true } }
Initialize-PSTermCore -Root $Copy
('PSTerm.Vt.TerminalEmulator' -as [type]).Assembly.Location
'@
        $shell = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' })
        $start = { param($cache, $network) [string](@(& $shell -NoProfile -ExecutionPolicy Bypass -File $probe $copy $cache $network) | Select-Object -Last 1) }

        $cache = Join-Path $work 'share-cache'
        $from = & $start $cache 'yes'
        Assert-True ($from.StartsWith($cache, [System.StringComparison]::OrdinalIgnoreCase)) "on a share it loaded from: $from"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $copy 'bin'))) 'something was written beside PSTerm on the share'

        $other = Join-Path $work 'local-cache'
        $from = & $start $other 'no'
        Assert-True ($from.StartsWith((Join-Path $copy 'bin'), [System.StringComparison]::OrdinalIgnoreCase)) "on this PC it loaded from: $from"

        # Marked as from the internet: Windows PowerShell refuses it with the error a share gives.
        Set-Content -LiteralPath $from -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
        $from = & $start $other 'no'
        Assert-True ($from.EndsWith('.dll')) "with a blocked DLL beside it: $from"
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

. (Join-Path (Join-Path $PSScriptRoot 'Fixtures') 'BaudTests.ps1')

# ---------------------------------------------------------------- summary ---


Write-Host ""
Write-Host ("-" * 60)
$total = $script:Passed + $script:Failed
if ($script:Failed -eq 0) {
    Write-Host "All $total tests passed." -ForegroundColor Green
    exit 0
}
else {
    Write-Host "$($script:Failed) of $total tests FAILED." -ForegroundColor Red
    Write-Host ""
    foreach ($f in $script:Failures) { Write-Host $f -ForegroundColor Red }
    exit 1
}
