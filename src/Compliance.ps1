<#
.SYNOPSIS
    Check a device configuration against a list of rules.

.DESCRIPTION
    Pure functions over text: nothing here touches a device. A configuration is read as blocks
    (a top-level line and the indented lines under it), and a rule is one of three kinds:

        present      some line of the configuration matches Pattern
        absent       no line of the configuration matches Pattern
        block        every block whose header matches Block must contain a line matching MustHave
                     and none matching MustNotHave (for example: every "line vty" allows only ssh)

    Rules live in a JSON file (see src\Plugins\compliance-check\rules.json): id, title, severity,
    type, pattern / block / mustHave / mustNotHave, hint.
#>

Set-StrictMode -Version Latest

function Get-PSTermConfigBlocks {
    <#
    .SYNOPSIS
        Split a configuration into blocks: each top-level line with the indented lines under it.
        Lines that are only "!" separators end a block.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Line)

    $blocks = New-Object System.Collections.Generic.List[object]
    $current = $null
    foreach ($l in $Line) {
        if ($l -match '^\s*!') { $current = $null; continue }
        if ($l.Trim().Length -eq 0) { continue }
        if ($l -match '^\S') {
            $current = [pscustomobject]@{ Header = $l.TrimEnd(); Lines = (New-Object System.Collections.Generic.List[string]) }
            $blocks.Add($current)
        }
        elseif ($null -ne $current) { $current.Lines.Add($l.TrimEnd()) }
    }
    $blocks.ToArray()
}

function Get-PSTermComplianceRules {
    <#
    .SYNOPSIS
        Read a rules file. A rule that is malformed is returned with a Problem instead of being
        dropped, so a typo is seen rather than silently turning a check off.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { throw "The rules file '$Path' does not exist." }
    $data = Get-Content -Raw -LiteralPath $Path -Encoding UTF8 | ConvertFrom-Json
    foreach ($r in @($data)) {
        # A rule written by hand may lack any field; under strict mode a missing one must not throw.
        $get = { param($name) if ($r.PSObject.Properties[$name] -and $null -ne $r.$name) { [string]$r.$name } else { '' } }
        $rule = [ordered]@{
            Id = (& $get 'id'); Title = (& $get 'title'); Severity = $(if (& $get 'severity') { & $get 'severity' } else { 'medium' })
            Type = (& $get 'type'); Pattern = ''; Block = ''; MustHave = ''; MustNotHave = ''
            Hint = (& $get 'hint'); Problem = ''
        }
        $names = @{ pattern = 'Pattern'; block = 'Block'; mustHave = 'MustHave'; mustNotHave = 'MustNotHave' }
        foreach ($k in $names.Keys) { if ($r.PSObject.Properties[$k] -and $r.$k) { $rule[$names[$k]] = [string]$r.$k } }
        if (-not $rule.Id) { $rule.Problem = 'The rule has no id.' }
        elseif ($rule.Type -notin 'present', 'absent', 'block') { $rule.Problem = "The type '$($rule.Type)' is not present, absent or block." }
        elseif ($rule.Type -ne 'block' -and -not $rule.Pattern) { $rule.Problem = 'The rule has no pattern.' }
        elseif ($rule.Type -eq 'block' -and (-not $rule.Block -or (-not $rule.MustHave -and -not $rule.MustNotHave))) { $rule.Problem = 'A block rule needs block and mustHave or mustNotHave.' }
        else {
            foreach ($k in 'Pattern', 'Block', 'MustHave', 'MustNotHave') {
                if ($rule[$k]) { try { [void][regex]::new($rule[$k]) } catch { $rule.Problem = "$k is not a valid expression: $($_.Exception.Message)" } }
            }
        }
        [pscustomobject]$rule
    }
}

function Test-PSTermCompliance {
    <#
    .SYNOPSIS
        Evaluate rules against configuration text. One result per rule: Pass, Fail, NotApplicable
        (a block rule with no such block) or Invalid (the rule itself is wrong).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Config,
        [Parameter(Mandatory)][object[]]$Rule
    )

    $lines = @($Config | ForEach-Object { $_.TrimEnd() })
    $blocks = $null
    $ms = [TimeSpan]::FromSeconds(2)

    foreach ($rule in $Rule) {
        $result = 'Pass'; $detail = ''
        if ($rule.Problem) { $result = 'Invalid'; $detail = $rule.Problem }
        else {
            switch ($rule.Type) {
                'present' {
                    $rx = New-Object System.Text.RegularExpressions.Regex($rule.Pattern, 'IgnoreCase, Multiline', $ms)
                    $hit = @($lines | Where-Object { $rx.IsMatch($_.Trim()) } | Select-Object -First 1)
                    if ($hit.Count -eq 0) { $result = 'Fail'; $detail = $(if ($rule.Hint) { $rule.Hint } else { 'No line matches ' + $rule.Pattern }) }
                }
                'absent' {
                    $rx = New-Object System.Text.RegularExpressions.Regex($rule.Pattern, 'IgnoreCase', $ms)
                    $hit = @($lines | Where-Object { $rx.IsMatch($_.Trim()) } | Select-Object -First 3)
                    if ($hit.Count -gt 0) { $result = 'Fail'; $detail = "Found: $(($hit | ForEach-Object { $_.Trim() }) -join ' | ')" + $(if ($rule.Hint) { ". $($rule.Hint)" } else { '' }) }
                }
                'block' {
                    if ($null -eq $blocks) { $blocks = @(Get-PSTermConfigBlocks -Line $lines) }
                    $header = New-Object System.Text.RegularExpressions.Regex($rule.Block, 'IgnoreCase', $ms)
                    $have = $(if ($rule.MustHave) { New-Object System.Text.RegularExpressions.Regex($rule.MustHave, 'IgnoreCase', $ms) } else { $null })
                    $not = $(if ($rule.MustNotHave) { New-Object System.Text.RegularExpressions.Regex($rule.MustNotHave, 'IgnoreCase', $ms) } else { $null })
                    $mine = @($blocks | Where-Object { $header.IsMatch($_.Header) })
                    if ($mine.Count -eq 0) { $result = 'NotApplicable'; $detail = 'No such block in the configuration.' }
                    else {
                        $bad = @()
                        foreach ($b in $mine) {
                            $text = @($b.Lines | ForEach-Object { $_.Trim() })
                            if ($have -and -not @($text | Where-Object { $have.IsMatch($_) }).Count) { $bad += "$($b.Header): missing '$($rule.MustHave)'" }
                            elseif ($not) {
                                $found = @($text | Where-Object { $not.IsMatch($_) } | Select-Object -First 1)
                                if ($found.Count) { $bad += "$($b.Header): has '$($found[0])'" }
                            }
                        }
                        if ($bad.Count) { $result = 'Fail'; $detail = ($bad | Select-Object -First 3) -join ' | ' }
                    }
                }
            }
        }
        [pscustomobject][ordered]@{ Rule = $rule.Id; Title = $rule.Title; Severity = $rule.Severity; Result = $result; Detail = $detail }
    }
}

function Protect-PSTermConfigText {
    <#
    .SYNOPSIS
        Replace the secrets in configuration text with <removed>: passwords, secrets, SNMP
        communities, pre-shared and authentication keys. The rest of the line is kept, so a
        saved copy still shows what is configured.
    .DESCRIPTION
        A secret that changes therefore does not show as a change. The match is by keyword and
        the word that follows it (after an optional encryption type digit), which covers
        "username x secret 9 $9$...", "enable secret 5 ...", "snmp-server community xyz RO",
        "tacacs-server key 7 ...", "key-string ...", "authentication-key ..." and
        "pre-shared-key ...". Lines of a certificate (long hexadecimal blocks) are left alone.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Line)

    $skip = New-Object System.Text.RegularExpressions.Regex('^\s*(key chain|key \d+$|crypto (key|pki)|ip ssh|ssh-key|show )', 'IgnoreCase')
    $secret = New-Object System.Text.RegularExpressions.Regex('^(?<head>.*?\b(?:password|secret|key-string|authentication-key|pre-shared-key|community|md5|key)\s+(?:level\s+\d+\s+)?(?:[0-9]\s+)?)(?<value>\S+)(?<tail>.*)$', 'IgnoreCase')
    # "snmp-server host 10.1.1.1 [traps|informs] [version 1|2c] <community>" - the community has no keyword of its own.
    $snmpHost = New-Object System.Text.RegularExpressions.Regex('^(?<head>\s*snmp-server host\s+\S+\s+(?:(?:traps|informs)\s+)?(?:version\s+(?:1|2c)\s+)?)(?<value>\S+)(?<tail>.*)$', 'IgnoreCase')
    # "snmp-server user u g v3 auth sha <key> priv aes 128 <key>" - the keys follow the algorithm.
    $authKey = New-Object System.Text.RegularExpressions.Regex('(?<head>\bauth\s+(?:md5|sha|sha256|sha384|sha512)\s+)(?!<removed>)\S+', 'IgnoreCase')
    $privKey = New-Object System.Text.RegularExpressions.Regex('(?<head>\bpriv\s+(?:des|3des|aes)(?:\s+(?:128|192|256))?\s+)(?!<removed>)\S+', 'IgnoreCase')
    $md5 = New-Object System.Text.RegularExpressions.Regex('^(?<head>.*?\bmd5\s+(?:[0-9]\s+)?)(?<value>\S+)(?<tail>.*)$', 'IgnoreCase')
    foreach ($l in $Line) {
        if ($skip.IsMatch($l)) { $l; continue }
        $out = $l
        $ms = $snmpHost.Match($out)
        if ($ms.Success -and $ms.Groups['value'].Value -ne '<removed>' -and $out -notmatch '\bversion\s+3\b') { $out = $ms.Groups['head'].Value + '<removed>' + $ms.Groups['tail'].Value }
        $out = $authKey.Replace($out, '${head}<removed>')
        $out = $privKey.Replace($out, '${head}<removed>')
        # An md5 key is named by the word md5, whatever came before it (message-digest-key 1 md5 7 ...).
        $m5 = $md5.Match($out)
        if ($m5.Success) { $m5.Groups['head'].Value + '<removed>' + $m5.Groups['tail'].Value; continue }
        $m = $secret.Match($out)
        if ($m.Success -and $m.Groups['value'].Value -ne '<removed>') { $m.Groups['head'].Value + '<removed>' + $m.Groups['tail'].Value }
        else { $out }
    }
}