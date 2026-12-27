# Dot-sourced by Run-ProfileTests.ps1 inside its main try block (it uses that script's helpers and $sandbox).
Write-Host "`nWorkspaces and snippet buttons" -ForegroundColor Yellow

# A folder of its own per test: what one saves is not there for the next.
function New-WorkspaceRoot {
    $folder = Join-Path $sandbox ('ws-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path (Join-Path $folder 'Profiles') -Force | Out-Null
    $folder
}
function New-TestWorkspace {
    param([string]$Name, [object[]]$Session = @([pscustomobject]@{ id = 'a'; name = 'sw-a' }))
    [pscustomobject]@{ id = [guid]::NewGuid().ToString('N'); name = $Name; layout = 'p'; panes = @(0); selected = 0; sessions = @($Session) }
}

Test-Case 'a workspace is saved and read back, with its sessions, groups and layout' {
    $r = New-WorkspaceRoot
    Assert-Equal 0 @(Import-PSTermWorkspaces -Root $r).Count
    $w = New-TestWorkspace 'Core' @(
        [pscustomobject]@{ id = 'a'; name = 'sw-a'; group = 'Core'; groupColour = '#3B8EEA'; groupCollapsed = $true; groupKey = '1' },
        [pscustomobject]@{ id = 'b'; name = 'sw-b'; group = 'Core'; groupColour = '#3B8EEA'; groupCollapsed = $true; groupKey = '1' })
    $w.layout = 'c(p,p)'; $w.panes = @(1, 0); $w.selected = 1
    Assert-Equal 'saved' (Save-PSTermWorkspace -Root $r -Workspace $w)
    $back = @(Import-PSTermWorkspaces -Root $r)
    Assert-Equal 1 $back.Count
    Assert-Equal 'Core' $back[0].name
    Assert-Equal 'c(p,p)' $back[0].layout
    Assert-Equal '1,0' (@($back[0].panes) -join ',')
    Assert-Equal 1 $back[0].selected
    Assert-Equal 'a,b' (@($back[0].sessions | ForEach-Object { $_.id }) -join ',')
    Assert-True ([bool]$back[0].sessions[0].groupCollapsed)
}

Test-Case 'one session and one pane stay lists in the file' {
    $r = New-WorkspaceRoot
    [void](Save-PSTermWorkspace -Root $r -Workspace (New-TestWorkspace 'One'))
    $text = [System.IO.File]::ReadAllText((Get-PSTermWorkspacePath -Root $r))
    Assert-True ($text.TrimStart().StartsWith('[')) 'the file is not a list'
    Assert-True ($text -match '"sessions":\s*\[') 'sessions is not a list'
    Assert-True ($text -match '"panes":\s*\[') 'panes is not a list'
    Assert-Equal 1 @(@(Import-PSTermWorkspaces -Root $r)[0].sessions).Count
}

Test-Case 'a typed-in session is kept without anything that could be a password' {
    $p = New-PSTermProfile -Name 'admin:hunter2@192.0.2.1'
    $p.ssh.host = '192.0.2.1'; $p.ssh.user = 'admin:hunter2'
    $p.credentialKey = 'secret-key'
    $p.autoInput = @('enable', 'letmein')
    $p | Add-Member -NotePropertyName askPassword -NotePropertyValue $true
    $entry = [pscustomobject]@{ profileJson = ($p | ConvertTo-Json -Depth 10 -Compress); group = 'g'; groupKey = '7' }
    $kept = ConvertTo-PSTermWorkspaceSession -Entry $entry
    foreach ($secret in 'hunter2', 'secret-key', 'letmein', '"askPassword"') { Assert-True ($kept.profileJson -notmatch $secret) "'$secret' was kept" }
    $back = Merge-PSTermProfileDefaults -Profile ($kept.profileJson | ConvertFrom-Json)
    Assert-Equal '192.0.2.1' $back.ssh.host
    Assert-Equal 'admin' $back.ssh.user
    Assert-Equal 'g' $kept.group
    $saved = ConvertTo-PSTermWorkspaceSession -Entry ([pscustomobject]@{ id = 'abc' }) -Name 'sw-9'
    Assert-Equal 'abc|sw-9' "$($saved.id)|$($saved.name)"
}

Test-Case 'a name taken is said, and -Replace puts the new one in its place' {
    $r = New-WorkspaceRoot
    $first = New-TestWorkspace 'Lab'
    [void](Save-PSTermWorkspace -Root $r -Workspace $first)
    [void](Save-PSTermWorkspace -Root $r -Workspace (New-TestWorkspace 'Office'))
    $again = New-TestWorkspace 'lab' @([pscustomobject]@{ id = 'z'; name = 'sw-z' })
    Assert-Equal 'taken' (Save-PSTermWorkspace -Root $r -Workspace $again)
    Assert-Equal 2 @(Import-PSTermWorkspaces -Root $r).Count
    Assert-Equal 'saved' (Save-PSTermWorkspace -Root $r -Workspace $again -Replace)
    $all = @(Import-PSTermWorkspaces -Root $r)
    Assert-Equal 2 $all.Count
    $lab = Find-PSTermWorkspace -Workspace $all -Name 'LAB'
    Assert-Equal $first.id $lab.id
    Assert-Equal 'z' $lab.sessions[0].id
}

Test-Case 'two PCs on one folder: saving, renaming and deleting change only the one workspace' {
    $r = New-WorkspaceRoot
    $a = New-TestWorkspace 'From PC A'
    [void](Save-PSTermWorkspace -Root $r -Workspace $a)
    # Both PCs have read the list here. Each then changes it; neither writes back what it read.
    $b = New-TestWorkspace 'From PC B'
    [void](Save-PSTermWorkspace -Root $r -Workspace $b)
    Assert-Equal 'renamed' (Rename-PSTermWorkspace -Root $r -Id $a.id -Name 'Renamed on B')
    # PC A saves over it, under the name it knows: the new name stays.
    $over = New-TestWorkspace 'From PC A' @([pscustomobject]@{ id = 'new'; name = 'sw-new' })
    Assert-Equal 'Renamed on B' (Update-PSTermWorkspaceSessions -Root $r -Id $a.id -Workspace $over)
    $all = @(Import-PSTermWorkspaces -Root $r)
    Assert-Equal 'From PC B|Renamed on B' (@($all | ForEach-Object { $_.name }) -join '|')
    Assert-Equal 'new' (Find-PSTermWorkspace -Workspace $all -Name 'Renamed on B').sessions[0].id
    Assert-Equal 'taken' (Rename-PSTermWorkspace -Root $r -Id $b.id -Name 'renamed on b')
    Assert-True (Remove-PSTermWorkspace -Root $r -Id $a.id)
    Assert-True (-not (Remove-PSTermWorkspace -Root $r -Id $a.id)) 'deleted twice'
    Assert-Equal 'gone' (Rename-PSTermWorkspace -Root $r -Id $a.id -Name 'Back')
    Assert-Equal 'From PC B' (@(Import-PSTermWorkspaces -Root $r | ForEach-Object { $_.name }) -join '|')
}

Test-Case 'a workspaces.json that cannot be understood is kept aside before anything is written' {
    $r = New-WorkspaceRoot
    $path = Get-PSTermWorkspacePath -Root $r
    [System.IO.File]::WriteAllText($path, '{ this is not json')
    $said = ''
    try { [void](Import-PSTermWorkspaces -Root $r) } catch { $said = $_.Exception.Message }
    Assert-True ([bool]$said) 'reading it was not reported'
    Assert-Equal '{ this is not json' ([System.IO.File]::ReadAllText($path)) 'reading changed it'
    [void](Save-PSTermWorkspace -Root $r -Workspace (New-TestWorkspace 'New') -WarningAction SilentlyContinue)
    Assert-Equal 'New' (@(Import-PSTermWorkspaces -Root $r)[0].name)
    $kept = @(Get-ChildItem -LiteralPath (Split-Path -Parent $path) -Filter 'workspaces.json.corrupt-*')
    Assert-Equal 1 $kept.Count
    Assert-Equal '{ this is not json' ([System.IO.File]::ReadAllText($kept[0].FullName))
}

Test-Case 'a workspaces.json that cannot be opened is not written over' {
    $r = New-WorkspaceRoot
    [void](Save-PSTermWorkspace -Root $r -Workspace (New-TestWorkspace 'Held'))
    $path = Get-PSTermWorkspacePath -Root $r
    $held = [System.IO.File]::Open($path, 'Open', 'ReadWrite', 'None')
    try {
        $said = ''
        try { [void](Save-PSTermWorkspace -Root $r -Workspace (New-TestWorkspace 'Other')) } catch { $said = $_.Exception.Message }
        Assert-True ([bool]$said) 'the save went ahead'
    }
    finally { $held.Dispose() }
    Assert-Equal 'Held' (@(Import-PSTermWorkspaces -Root $r | ForEach-Object { $_.name }) -join '|')
}

Test-Case 'workspaces.json goes along to another profile folder' {
    $r = New-WorkspaceRoot
    [void](Save-PSTermWorkspace -Root $r -Workspace (New-TestWorkspace 'Moving'))
    $to = Join-Path $r 'elsewhere'
    Copy-PSTermProfileFiles -From (Join-Path $r 'Profiles') -To $to
    Assert-True (Test-Path -LiteralPath (Join-Path $to 'workspaces.json'))
}

Test-Case 'a workspace name is checked' {
    Assert-Equal '' (Test-PSTermWorkspaceName -Name 'Branch office')
    foreach ($bad in '', '   ', ('x' * 81), "a`r`nb") { Assert-True ([bool](Test-PSTermWorkspaceName -Name $bad)) "'$bad' was accepted" }
}

Test-Case 'snippet buttons are pinned, unpinned and moved in order' {
    $pins = @(Edit-PSTermSnippetPins -Pinned @() -Id 'a' -Action Pin)
    $pins = @(Edit-PSTermSnippetPins -Pinned $pins -Id 'gone' -Action Pin)
    $pins = @(Edit-PSTermSnippetPins -Pinned $pins -Id 'b' -Action Pin)
    $pins = @(Edit-PSTermSnippetPins -Pinned $pins -Id 'b' -Action Pin)
    Assert-Equal 'a,gone,b' ($pins -join ',')
    # A pin whose snippet is not there is stepped over, and kept.
    $moved = @(Edit-PSTermSnippetPins -Pinned $pins -Id 'b' -Action Left -Existing @('a', 'b'))
    Assert-Equal 'b,gone,a' ($moved -join ',')
    Assert-Equal 'b,gone,a' (@(Edit-PSTermSnippetPins -Pinned $moved -Id 'b' -Action Left -Existing @('a', 'b')) -join ',')
    Assert-Equal 'a,gone,b' (@(Edit-PSTermSnippetPins -Pinned $moved -Id 'b' -Action Right -Existing @('a', 'b')) -join ',')
    Assert-Equal 'a,b' (@(Edit-PSTermSnippetPins -Pinned $pins -Id 'gone' -Action Unpin) -join ',')
    $snippets = @([pscustomobject]@{ id = 'a'; name = 'A'; text = '' }, [pscustomobject]@{ id = 'b'; name = 'B'; text = '' })
    Assert-Equal 'B,A' (@(Get-PSTermPinnedSnippets -Snippet $snippets -Pinned $moved | ForEach-Object { $_.name }) -join ',')
    Assert-Equal 0 @(Get-PSTermPinnedSnippets -Snippet $snippets -Pinned @()).Count
}

Test-Case 'the buttons are off until asked for, and one pinned button is kept as a list' {
    $r = New-WorkspaceRoot
    $settings = Import-PSTermSettings -Root $r
    Assert-True (-not $settings.snippetBarVisible)
    Assert-Equal 0 @($settings.snippetButtons).Count
    $settings.snippetButtons = @('only')
    $settings.snippetBarVisible = $true
    Save-PSTermSettings -Root $r -Settings $settings
    $text = [System.IO.File]::ReadAllText((Get-PSTermSettingsPath -Root $r))
    Assert-True ($text -match '"snippetButtons":\s*\[') 'snippetButtons is not a list'
    $back = Import-PSTermSettings -Root $r
    Assert-True ([bool]$back.snippetBarVisible)
    Assert-Equal 'only' (@($back.snippetButtons) -join ',')
}

Test-Case 'the example snippets keep their ids, so a button stays on one before there is a snippets.json' {
    $r = New-WorkspaceRoot
    $one = @(Import-PSTermSnippets -Root $r | ForEach-Object { $_.id })
    $two = @(Import-PSTermSnippets -Root $r | ForEach-Object { $_.id })
    Assert-Equal ($one -join ',') ($two -join ',')
    Assert-Equal $one.Count @($one | Select-Object -Unique).Count
}
