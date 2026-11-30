# Dot-sourced by Run-DeviceTests.ps1 (it uses that script's Test-Case and asserts): the comparison of two copies of a
# configuration by block.
Write-Host "`nConfiguration comparison (by block)" -ForegroundColor Yellow

. (Join-Path $root 'src\ConfigDiff.ps1')

function Get-DiffText { param($Old, $New) @(Format-PSTermConfigDiff -Change @(Compare-PSTermConfig -Old $Old -New $New)) -join "`n" }

Test-Case 'config diff: a line is only the same in its own block (a "no shutdown" moved to another interface is a change)' {
    $old = @('interface GigabitEthernet1/0/1', ' no shutdown', 'interface GigabitEthernet1/0/2', ' shutdown')
    $new = @('interface GigabitEthernet1/0/1', ' shutdown', 'interface GigabitEthernet1/0/2', ' no shutdown')
    $changes = @(Compare-PSTermConfig -Old $old -New $new)
    Assert-Equal 4 $changes.Count 'two lines out, two in'
    $added = @($changes | Where-Object { $_.Change -eq 'Added' })
    Assert-True (@($added | Where-Object { $_.Line -eq 'no shutdown' -and $_.Path[0] -eq 'interface GigabitEthernet1/0/2' }).Count -eq 1) 'the no shutdown that arrived on port 2 is not named'
    # the old comparison, line by line over the whole file, saw nothing here
    Assert-Equal 0 @(Compare-Object -ReferenceObject $old -DifferenceObject $new).Count 'sanity check of the example'
}
Test-Case 'config diff: noise that changes on every look is not a change, a real change next to it is' {
    $old = @('Building configuration...', 'Current configuration : 1200 bytes', '! Last configuration change at 10:00:01 UTC Mon Nov 30 2026', 'hostname sw1', 'ntp clock-period 36028797', 'end')
    $new = @('Building configuration...', 'Current configuration : 1262 bytes', '! Last configuration change at 11:30:44 UTC Mon Nov 30 2026', 'hostname sw2', 'ntp clock-period 36028804', 'end')
    $changes = @(Compare-PSTermConfig -Old $old -New $new)
    Assert-Equal 2 $changes.Count (Get-DiffText $old $new)
    Assert-True (@($changes | Where-Object { $_.Line -like 'hostname*' }).Count -eq 2) 'the host name change is missing'
    Assert-Equal 0 @(Compare-PSTermConfig -Old $old -New $old).Count 'a copy differs from itself'
}
Test-Case 'config diff: a new block and a removed block are reported line by line, header first' {
    $old = @('hostname sw1', 'interface Vlan10', ' ip address 10.0.10.1 255.255.255.0')
    $new = @('hostname sw1', 'interface Vlan20', ' ip address 10.0.20.1 255.255.255.0', ' description users')
    $text = Get-DiffText $old $new
    $expected = @('- interface Vlan10', '    - ip address 10.0.10.1 255.255.255.0') -join "`n"
    Assert-True ($text.Contains('- interface Vlan10')) $text
    Assert-True ($text.Contains('+ interface Vlan20')) $text
    Assert-True ($text.Contains('+ description users')) $text
    Assert-True ($text -notmatch 'hostname') 'an unchanged line is shown'
}
Test-Case 'config diff: the order of the blocks does not matter, the order of the lines of an access list does' {
    $old = @('interface Gi1', ' description a', 'interface Gi2', ' description b', 'ip access-list extended EDGE', ' permit tcp any any eq 22', ' deny ip any any')
    $moved = @('interface Gi2', ' description b', 'interface Gi1', ' description a', 'ip access-list extended EDGE', ' permit tcp any any eq 22', ' deny ip any any')
    Assert-Equal 0 @(Compare-PSTermConfig -Old $old -New $moved).Count 'blocks in another order are not a change'
    $reordered = @('interface Gi1', ' description a', 'interface Gi2', ' description b', 'ip access-list extended EDGE', ' deny ip any any', ' permit tcp any any eq 22')
    $changes = @(Compare-PSTermConfig -Old $old -New $reordered)
    Assert-True ($changes.Count -ge 2) 'a different order of access list entries must show'
    Assert-True (@($changes | Where-Object { $_.Path[0] -eq 'ip access-list extended EDGE' }).Count -eq $changes.Count) 'the change is not named after the access list'
}
Test-Case 'config diff: nested blocks name every level' {
    $old = @('router ospf 1', ' area 0', '  network 10.0.0.0 0.0.0.255')
    $new = @('router ospf 1', ' area 0', '  network 10.0.1.0 0.0.0.255')
    $c = @(Compare-PSTermConfig -Old $old -New $new)
    Assert-Equal 2 $c.Count
    Assert-Equal 'router ospf 1|area 0' ($c[0].Path -join '|') 'the path of the change'
}
Test-Case 'config diff: a huge comparison still finishes' {
    $old = @(1..2500 | ForEach-Object { "ip route 10.$($_ % 250).$([int]($_ / 250)).0 255.255.255.0 192.0.2.1" })
    $new = @($old | Select-Object -Skip 3) + 'ip route 172.16.0.0 255.255.240.0 192.0.2.9'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $c = @(Compare-PSTermConfig -Old $old -New $new)
    Assert-True ($sw.Elapsed.TotalSeconds -lt 60) "took $($sw.Elapsed.TotalSeconds) s"
    Assert-Equal 4 $c.Count 'three routes removed and one added'
}

Test-Case 'version: one number in version.txt, read by Get-PSTermVersion' {
    . (Join-Path $root 'src\Version.ps1')
    $file = (Get-Content -Raw (Join-Path (Join-Path $root 'src') 'version.txt')).Trim()
    Assert-True ($file -match '^\d+\.\d+\.\d+$') "version.txt: '$file'"
    Assert-Equal $file (Get-PSTermVersion)
}

Test-Case 'backup copies: devices and dated copies are listed, newest first, and two copies compare by block' {
    $folder = Join-Path ([System.IO.Path]::GetTempPath()) ('psterm-bk-' + [guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Path (Join-Path $folder 'core-sw\sub'), (Join-Path $folder 'empty') -Force | Out-Null
        $write = { param($name, $lines) [System.IO.File]::WriteAllLines((Join-Path $folder $name), $lines, (New-Object System.Text.UTF8Encoding($false))) }
        & $write 'core-sw\core-sw-20261101-080000.cfg' @('hostname core-sw', 'interface Gi1', ' no shutdown', 'end')
        & $write 'core-sw\core-sw-20261130-171500.cfg' @('hostname core-sw', 'interface Gi1', ' shutdown', 'interface Gi2', ' description new', 'end')
        & $write 'core-sw\notes.txt' @('not a copy')
        $devices = @(Get-PSTermBackupDevice -Folder $folder)
        Assert-Equal 1 $devices.Count 'a folder without copies is not a device'
        Assert-Equal 'core-sw' $devices[0].Name
        Assert-Equal 2 $devices[0].Copies
        $copies = @(Get-PSTermBackupCopy -Folder $folder -Device 'core-sw')
        Assert-Equal 2 $copies.Count
        Assert-Equal '2026-11-30 17:15:00' $copies[0].Label 'newest first, time from the file name'
        Assert-Equal 0 @(Get-PSTermBackupCopy -Folder $folder -Device '..\core-sw').Count 'a device name cannot leave the folder'
        $r = Compare-PSTermBackupCopy -OldPath $copies[1].Path -NewPath $copies[0].Path
        Assert-Equal 3 $r.Added "added: $($r.DiffText)"      # shutdown, interface Gi2, description new
        Assert-Equal 1 $r.Removed 'no shutdown'
        Assert-Equal 2 $r.Blocks
        Assert-True ($r.DiffText -match 'interface Gi2') $r.DiffText
        $threw = $false; try { Compare-PSTermBackupCopy -OldPath (Join-Path $folder 'nope.cfg') -NewPath $copies[0].Path | Out-Null } catch { $threw = $true }
        Assert-True $threw 'a missing copy was compared'
    }
    finally { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
}
