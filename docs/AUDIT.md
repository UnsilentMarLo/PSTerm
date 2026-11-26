# Audit, November 2026

Three independent read-throughs (the native core, the PowerShell layer, security) were made of
the whole code base after the four reported bugs were fixed. This page says what they found,
what was done about it, and what is still open. Every fix has a test; the suites pass on Windows
PowerShell 5.1 and PowerShell 7 (`tests\Run-AllTests.ps1 -BothEditions`).

## Fixed

**Data safety**
- The credential manager and the CSV import kept their state in `$script:` variables that their
  own event handlers could not see: *Delete* did nothing, *Save* made a copy every time, and the
  CSV import imported nothing. They now share one object.
- Saves of the connection file, the settings, the credential store, the plugin approvals and the
  snippets go through one atomic writer (`Write-PSTermFileAtomic`): `Move-Item -Force` deleted the
  old file first. The previous copy is kept as `.bak`.
- A settings, credential or connection file that cannot be read is copied to `.corrupt-<time>`
  before anything is written over it, and a connection file is restored from `.bak` when there is
  one.

**Security**
- Read-only sessions (used by every plugin) are decided by an **allow-list**: printable ASCII,
  look-only commands, and pipes only into `begin`, `include`, `exclude`, `section`, `count`. The old
  deny-list was bypassed by IOS abbreviations (`| redi`) and by DEL characters.
- Importing a session file can no longer name a stored password (folder defaults included), run a
  command line, pass extra `ssh` options, forward the agent, accept host keys, or log to an
  arbitrary path; the dialog lists what was left out. `ProxyCommand`, `LocalCommand` and similar
  `ssh` options are refused at connect time.
- Plugins no longer get the secret store, the settings code or the login in their runspace, their
  files are hashed again just before every run, and the documents and the approval dialog say
  plainly that a plugin is PowerShell with your rights, not a sandbox.
- The late "unknown host key" question shows the fingerprint and only works during the first minute.
- Log file names built from a device name cannot climb out of the log folder (`..`).
- Build: the output folder is checked before it is emptied; signing no longer skips everything under
  `dist`, no longer picks up any certificate it finds, and can timestamp.

**Terminal engine**
- OSC strings ended with `ESC \` are dispatched (titles, hyperlinks, colour queries).
- CSI sequences with `>`, `<` or `=` markers (modifyOtherKeys, kitty keyboard) no longer change
  attributes, move the cursor or get answered as ordinary ones.
- SGR colon forms (`4:3`, `38:2::r:g:b`, `58:...`) are read correctly.
- `CSI 999999999 I` no longer stalls the reader; lines are capped; regular expressions on device
  output have a timeout.
- Selections follow their text while the buffer scrolls and drops old lines.
- Closing a background tab no longer switches to another tab.
- Telnet and serial teardown is complete (sockets, timers, a port reopened after a close), telnet
  writes time out, a resize after the link is gone no longer throws, and the logger reports a fault
  instead of crashing the process.
- A closing pseudo-console keeps being drained, so closing a tab during heavy output cannot hang.
- Culture-sensitive string checks that misbehave on PowerShell 7 (ICU treats control characters as
  ignorable, and `"\r\n".EndsWith("\n")` is false) are ordinal now.

**PowerShell layer**
- `Send-PSTermConfig` checks that the device really entered and left configuration mode, and says
  loudly when the rollback timer could not be cancelled.
- Folder names and filter text with `[`, `*` or `?` are plain text (renaming `Lab [old]` no longer
  corrupts the store; deleting `Test*` no longer deletes `Testing`).
- Results grid keeps `0` and `False`; a failed result no longer disables the window; topology
  pictures wrap instead of becoming 150,000 pixels wide.
- Login resolution pairs a user with its own password and uses the default SSH user everywhere.
- Plugin runs: devices still queued are not started after *Stop*, a device that finished is not
  reported as stopped, commands sent are recorded for devices that timed out, timing no longer
  wraps, `false` typed into a check box is false.

## Not done

- A plugin is not sandboxed. That is a design limit of running PowerShell in-process; the answer is
  the approval by hash and reading the plugin.
- The user interface still builds all results of a plugin run on the window thread; a run of 500
  devices times 500 lines is slow.
- The logger masks fewer prompts than the code answers automatically (affects logs with
  `includeInput`).
- `ssh_config` import does not understand `Key=value`, several host aliases on one line or `Match`.
- Duplicate connection names are allowed; plugin results and backups are keyed by name.
- `Import-PSTermProfiles` still assumes the `profiles` property exists in a hand-edited file.
- Rendering holds the screen lock for the whole frame (a fast serial line could wait a few
  milliseconds per frame).
