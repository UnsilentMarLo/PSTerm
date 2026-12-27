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
        "pre-shared-key ...". Also the forms of other makers: FortiOS "set password ENC ...", AOS-CX
        "ciphertext ...", Huawei "cipher ..." and "irreversible-cipher ...", RouterOS "password=...",
        and private key blocks. Lines of a certificate (long hexadecimal blocks) are left alone.
        LANCOM: LCOS SX forms, and LCOS scripts (readscript), whose tables give their column names
        once and then only values, so a secret is found by the column it is in.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Line)

    $skip = New-Object System.Text.RegularExpressions.Regex('^\s*(key chain|key \d+$|crypto (key|pki)|ip ssh|ssh-key|show )', 'IgnoreCase')
    # A word that only says how the secret is written (ENC, cipher, ciphertext, ascii-text, ...) stays with the head.
    $secret = New-Object System.Text.RegularExpressions.Regex('^(?<head>.*?\b(?:password|passwd|secret|psksecret|ppk-secret|auth-pass|priv-pass|auth-pwd|priv-pwd|key-string|keystring|authentication-key|pre-shared-key|community|md5|key)\s+(?:level\s+\d+\s+)?(?:(?:read|write)\s+(?=cipher\s))?(?:[0-9]\s+(?:level\s+\d+\s+)?)?(?:(?:ENC|ciphertext|plaintext|irreversible-cipher|cipher|simple|ascii-text|hexadecimal|encrypted|unencrypted)\s+)?)(?!(?:add|set)\s+[\w-]+=)(?<value>"(?:[^"\\]|\\.)*"|\S+)(?<tail>.*)$', 'IgnoreCase')
    # RouterOS writes name=value.
    $assigned = New-Object System.Text.RegularExpressions.Regex('(?<head>(?:password|passwd|secret|passphrase|pre-?shared-key|private-key|authentication-key|auth-key|encryption-key)=)(?!<removed>|""(?:\s|$))(?:"(?:[^"\\]|\\.)*"|\S+)', 'IgnoreCase')
    # Hashes and ciphertext that are recognised by their own shape: Junos "$9$...", Huawei "%^%#...%^%#".
    $shaped = New-Object System.Text.RegularExpressions.Regex('%\^%#.*?%\^%#|%@%@.*?%@%@|(?<=")\$[0-9]\$[^"]*(?=")')
    $community = New-Object System.Text.RegularExpressions.Regex('^(?<head>\s*snmp-agent\s+community\s+(?:read|write)\s+(?:cipher\s+)?)(?!cipher\b|<removed>)(?<value>\S+)(?<tail>.*)$', 'IgnoreCase')
    # "snmp-server host 10.1.1.1 [traps|informs] [version 1|2c] <community>" - the community has no keyword of its own.
    $snmpHost = New-Object System.Text.RegularExpressions.Regex('^(?<head>\s*snmp-server host\s+\S+\s+(?:(?:traps|informs)\s+)?(?:version\s+(?:1|2c)\s+)?)(?<value>\S+)(?<tail>.*)$', 'IgnoreCase')
    # "snmp-server user u g v3 auth sha <key> priv aes 128 <key>" - the keys follow the algorithm.
    $authKey = New-Object System.Text.RegularExpressions.Regex('(?<head>\bauth\s+(?:md5|sha|sha256|sha384|sha512)\s+)(?!<removed>|auth-pass\b)\S+', 'IgnoreCase')
    $privKey = New-Object System.Text.RegularExpressions.Regex('(?<head>\bpriv\s+(?:des|3des|aes)(?:\s+(?:128|192|256))?\s+(?:encrypted\s+)?)(?!<removed>|priv-pass\b|encrypted\b)\S+', 'IgnoreCase')
    # LANCOM LCOS SX forms in which the word before the secret is not the secret's own keyword.
    $lancom = @(
        '^(?<head>\s*radius server key (?:auth|acct)\s+\S+\s+(?:encrypted\s+)?)(?!<removed>|encrypted\b)\S+'
        '^(?<head>\s*snmp-server community-group\s+)(?!<removed>)\S+'
        '^(?<head>\s*snmp-server community v[23]c?\s+)(?!<removed>)\S+'
        '^(?<head>\s*snmp-server community\s+\S+\s+encrypted\s+)(?!<removed>)\S+'
        '^(?<head>\s*ntp authentication-key\s+\d+\s+\S+\s+(?:encrypted\s+|[0-9]\s+)?)(?!<removed>|encrypted\b)\S+'
        '^(?<head>\s*ip (?:ospf|rip) authentication (?:simple|encrypt)\s+)(?!<removed>)\S+'
        '(?<head>\bpassword\s+encryption-type\s+\S+\s+)(?!<removed>)\S+'
        '^(?<head>\s*snmp-server user\s+\S+\s+engine-id\s+\S+\s+(?:md5|sha)\s+(?:encrypted\s+)?)(?!<removed>|encrypted\b)\S+'
        '^(?<head>\s*snmp-server user\s+\S+\s+engine-id\s.*\spriv\s+(?:aes|des)\s+(?:encrypted\s+)?)(?!<removed>|encrypted\b)\S+'
    ) | ForEach-Object { New-Object System.Text.RegularExpressions.Regex($_, 'IgnoreCase') }
    $snmpUser = New-Object System.Text.RegularExpressions.Regex('(?<head>\b(?:auth-md5|auth-sha|priv-des|priv-aes128)(?:-key)?\s+)(?!<removed>|-)\S+', 'IgnoreCase')
    # LANCOM LCOS scripts: which column or setting names hold a secret.
    $secretName = New-Object System.Text.RegularExpressions.Regex('passw|passphrase|secret|shared-?sec(?!.*file)|psk|community|^key$|^key-?[1-4]$|-key$|key-value', 'IgnoreCase')
    $plainName = New-Object System.Text.RegularExpressions.Regex('length|count|type|algorithm|exchange|usage|present|enforce|rules|interval|management|file|expir|change|required|-id$|max|min|age|time|mode|policy|enabled|allow|strength|check|renew|lifetime', 'IgnoreCase')
    $lcos = @{ Path = ''; Columns = $null }
    $isSecret = {
        param([string]$n)
        $n = $n.Trim('{', '}', '"')
        if ($lcos.Path -match '/Communities$' -and $n -eq 'Name') { return $true }
        $secretName.IsMatch($n) -and -not $plainName.IsMatch($n)
    }
    $row = {
        param([string]$l)
        $tokens = @([regex]::Matches($l, '\{[^}]*\}|"(?:[^"\\]|\\.)*"|\S+'))
        $verb = $tokens[0].Value.ToLowerInvariant()
        $hide = New-Object System.Collections.Generic.List[object]
        $named = @($tokens | Select-Object -Skip 1 | Where-Object { $_.Value.StartsWith('{') })
        if ($named.Count) {
            # "set <row> {Column} value"
            for ($i = 1; $i -lt $tokens.Count - 1; $i++) {
                if ($tokens[$i].Value.StartsWith('{') -and (& $isSecret $tokens[$i].Value)) { $hide.Add($tokens[$i + 1]) }
            }
        }
        elseif ($lcos.Columns -and $tokens.Count -gt 1 -and -not $tokens[1].Value.StartsWith('/')) {
            for ($i = 1; $i -lt $tokens.Count -and $i -le $lcos.Columns.Count; $i++) {
                if (& $isSecret $lcos.Columns[$i - 1]) { $hide.Add($tokens[$i]) }
            }
        }
        elseif ($verb -eq 'set' -and $tokens.Count -gt 2) {
            $name = ($tokens[1].Value.Trim('"') -split '/')[-1]
            if (& $isSecret $name) { $hide.Add($tokens[2]) }
        }
        $out = $l
        for ($i = $hide.Count - 1; $i -ge 0; $i--) {
            $t = $hide[$i]
            if ($t.Value -eq '""' -or $t.Value -eq '*') { continue }
            $out = $out.Substring(0, $t.Index) + '<removed>' + $out.Substring($t.Index + $t.Length)
        }
        $out
    }
    # AOS-CX names both keys of an SNMPv3 user with words of their own.
    $passes = New-Object System.Text.RegularExpressions.Regex('(?<head>\b(?:auth-pass|priv-pass)\s+(?:(?:ciphertext|plaintext)\s+)?)(?!<removed>|ciphertext\b|plaintext\b)\S+', 'IgnoreCase')
    $md5 = New-Object System.Text.RegularExpressions.Regex('^(?<head>.*?\bmd5\s+(?:[0-9]\s+)?)(?<value>\S+)(?<tail>.*)$', 'IgnoreCase')
    $inKey = $false
    $whole = New-Object System.Collections.Generic.List[string]
    $mask = {
        param([string]$l)
        if ($skip.IsMatch($l)) { return $l }
        $out = $l
        $out = $shaped.Replace($out, '<removed>')
        $out = $assigned.Replace($out, '${head}<removed>')
        foreach ($rx in $lancom) { $out = $rx.Replace($out, '${head}<removed>') }
        if ($out -match '^\s*snmp-server user\s') {
            $hidden = $snmpUser.Replace($out, '${head}<removed>')
            if ($hidden -cne $out) { return $hidden }
        }
        # A line one of the forms above has dealt with is finished: the keyword rules would take another word of it.
        if ($out -cne $l -and $out -match '^\s*(radius server key|ntp authentication-key|snmp-server community v[23]c?|snmp-server user\s+\S+\s+engine-id)\b|\bpassword\s+encryption-type\b') { return $out }
        $ms = $community.Match($out)
        if ($ms.Success) { return $ms.Groups['head'].Value + '<removed>' + $ms.Groups['tail'].Value }
        $ms = $snmpHost.Match($out)
        if ($ms.Success -and $ms.Groups['value'].Value -ne '<removed>' -and $out -notmatch '\bversion\s+3\b') { $out = $ms.Groups['head'].Value + '<removed>' + $ms.Groups['tail'].Value }
        $passed = $passes.Replace($out, '${head}<removed>')
        if ($passed -cne $out) { return $passed }
        $out = $authKey.Replace($out, '${head}<removed>')
        $out = $privKey.Replace($out, '${head}<removed>')
        # An md5 key is named by the word md5, whatever came before it (message-digest-key 1 md5 7 ...).
        $m5 = $md5.Match($out)
        if ($m5.Success) { return $m5.Groups['head'].Value + '<removed>' + $m5.Groups['tail'].Value }
        $m = $secret.Match($out)
        if ($m.Success -and -not $m.Groups['value'].Value.StartsWith('<removed>')) { return $m.Groups['head'].Value + '<removed>' + $m.Groups['tail'].Value }
        $out
    }
    foreach ($l in $Line) {
        # LANCOM LCOS scripts: "cd <path>", "tab <column names>", then rows of values in that order.
        if ($l -match '^\s*cd\s+(/\S*)\s*$') { $lcos.Path = $Matches[1]; $lcos.Columns = $null; $l; continue }
        if ($lcos.Path -match '^/(Setup|Status)' -and $l -match '^\s*tab\s+(\S.*)$') { $lcos.Columns = @($Matches[1].Trim() -split '\s+'); $l; continue }
        if ($l -match '^\s*(add|set)\s' -and ($lcos.Path -match '^/Setup' -or $l -match '^\s*set\s+"?/Setup/')) { $assigned.Replace((& $row $l), '${head}<removed>'); continue }
        # A private key block (FortiOS keeps them in the configuration): one line stands for all of it.
        if ($inKey) { if ($l -match 'END [A-Z ]*PRIVATE KEY') { $inKey = $false }; continue }
        if ($l -match '^(?<head>.*?)"?-----BEGIN [A-Z ]*PRIVATE KEY') {
            $head = $Matches['head']
            $inKey = $l -notmatch 'END [A-Z ]*PRIVATE KEY'
            "$head<removed>"
            continue
        }
        if ($l -match '^#private-encryption-key=') { '#private-encryption-key=<removed>'; continue }
        # RouterOS wraps a long line with a backslash, which can cut a secret in two: looked at as one line,
        # and written as one when there is something to hide in it.
        if ($l.EndsWith('\')) { $whole.Add($l); continue }
        if ($whole.Count) {
            $whole.Add($l)
            $joined = (@($whole | ForEach-Object { $_.TrimEnd('\').TrimStart() }) -join '')
            $masked = & $mask $joined
            if ($masked -cne $joined) { $masked } else { foreach ($part in $whole) { & $mask $part } }
            $whole.Clear()
            continue
        }
        & $mask $l
    }
    foreach ($part in $whole) { & $mask $part }
}