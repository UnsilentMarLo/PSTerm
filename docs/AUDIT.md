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

## Fixed in the second pass

- **Results table.** The table behind a plugin's results is built in one walk over the rows (about
  twice as fast: 100,000 rows of six columns took 24 s on Windows PowerShell 5.1, now about 11 s) and
  only the first 20,000 rows go into the grid. The status line says so, and the CSV export and the
  log keep every row.
- **Logger masking.** Input typed after a pass code, token, PIN, verification code or one-time code
  prompt is masked, as it already was after password prompts; so is a prompt such as
  `Password (user@host):`. The match is the same shape as the one the automatic login answers.
- **ssh_config import.** `Key=value`, `Key = value`, several aliases on one `Host` line, quoted
  values and quoted aliases are understood. The first value for a keyword wins, as in ssh. A
  `Match` block is not applied (it depends on conditions only ssh can evaluate), a `HostName` with a
  `%` token is not used, and a port outside 1 to 65535 is ignored.
- **Duplicate names.** A name is used by one connection only (compared without regard to case, as
  file names are). The editor, "Duplicate" and the importers add a number: `Core (2)`. Existing
  duplicates in a file are not renamed behind your back.
- **Hand-edited profile files.** A connection file with a missing section, a number or a string
  where a list belongs, or entries of the wrong kind loads what is usable instead of throwing, and a
  file that is not a connection list at all is set aside like any unreadable one.
- **Screen lock.** Measured instead of guessed: repainting a full 171 x 50 screen takes about 1 ms
  and a typed character about 0.02 ms, which is how long the lock is held. A serial line would wait
  that long at most. No change was made; copying the screen out of the lock would add code to the
  paint path for no gain you could see.

## Found by the network lab

A container on the Proxmox cluster (see `tests\Lab\README.md`) that acts as a switch over real SSH and
Telnet found a fault the simulators could not show:

- **A slow login was reported as a wrong password.** After 400 ms of silence the login code sent a bare
  Enter to wake a serial console. A Telnet device that needs a second to show its login prompt took that
  Enter for an empty user name; PSTerm then typed the password at the wrong prompt and reported "The
  password was refused". A password check that takes seconds (RADIUS, TACACS+) was reported the same
  way, because the old prompt was still on the line while the server thought. Now: SSH and Telnet wait
  4 s before waking a silent device (a serial console still 0.4 s), no Enter is sent while a password is
  being checked, and a password prompt that is still on screen is only "asked again" after new output.
  This also hit plugin runs, which use the same login code.

## Found by real IOS XE

Cisco Modeling Labs, running real IOS XE 26.02 switches, was the first test against actual Cisco
software and found two more faults:

- **A refused command over SSH looked like a timeout, and SSH logs were damaged.** The pseudo-console
  starts the next line with an absolute cursor move, not a line break; the line assembler took it for a
  carriage return and wrote the prompt over the error line. The assembler now follows the row when it
  knows the screen height, which the device layer (60 rows) and the logger (the terminal's rows, for a
  pseudo-console only) pass in.
- **`Send-PSTermConfig` reported key generation as failed.** IOS prints information with a leading `%`
  (`% The key modulus size is 2048 bits`). The Cisco driver's error pattern exempts the known
  informational lines.

- **The logger could lose the last line of a log.** `Close()` could set the stop flag between the writer
  thread's final flush and its exit check, with the queue empty, so the thread left without writing the
  line still being drawn (usually the prompt). About one close in forty. The writer now writes the rest
  after its loop ends. This was behind a test that failed now and then and had been put down to timing.

It also confirmed, on real IOS: Ctrl+C alone does not stop a ping while Ctrl+C with Ctrl+Shift+6 does;
every look-only filter form the read-only session allows (`| i`, `| inc`, `| include`, `| begin`,
`| exclude`, `| section`, `| count`) runs; a paced paste is not lost while the device prints link
messages. `tests\Run-NetLabTests.ps1` repeats these checks.

The plugins were run against the two real switches as well (`cdp-topology`, `config-backup`,
`compliance-check`, `run-commands`, `interface-health`, `device-health`, `inventory`, `find-endpoint`):

- **`find-endpoint` could not name an uplink on IOS XE.** The MAC table calls the port `Et0/1` while
  `show interfaces description` calls it `Ethernet0/1`; the code shortened the latter to `Eth0/1`, so
  the two never matched. One function (`Get-PSTermPortKey`) now makes both forms the same key.

A tab with automatic reconnection was also tried against a real reload: the switch was reloaded from
an SSH tab, the tab announced "Reconnecting in N s (attempt 1 of 5)", logged in again once the switch
was back (about a minute) and answered a command. Two notes from setting that up: IOL refuses `reload`
over SSH until `config-register 0x2102` is set, and a test that closes a window holding a live tab has
to close the tab first, or PSTerm's exit question waits for an answer for ever.

## Not done

- A plugin is not sandboxed. That is a design limit of running PowerShell in-process; the answer is
  the approval by hash and reading the plugin.
- The window still builds its table, and the topology of a topology plugin, from the finished rows on
  its own thread. The table is capped at 20,000 rows; the topology is not.

## Open items closed afterwards

- **Joining the rows of a big plugin run.** Each row used to be rebuilt on the window's thread at the
  end of a run only to put the device name in front. The workers now do that as they produce the rows,
  and the window's thread only joins the lists (100,000 rows in a fraction of a second; the test has a
  limit of 1.5 s).
- **`Include` in `ssh_config`.** Files named by an Include line are read where the line stands:
  relative to the config file, `~`, wildcards (alphabetical order), nested files up to 16 levels deep,
  a loop skipped, a missing file ignored, and an Include inside a Host block continues that block.
- **Duplicate names already in a connection file.** When the file is loaded, the second and later
  connections with a name that is already used (case ignored) become "name (2)", "name (3)" and so on;
  the first keeps its name, a warning lists what changed, and the file is saved so it happens once.

## Second round (November 2026): features, and what building them found

Built after the audit, each against real devices where there was one: **rollouts**, **file transfer**, **device
presets** (with an ASA driver), **snippets that wait**, **accessibility** and a **display scaling test**
(`tests\Run-DpiTests.ps1`). See the README and the ROADMAP. A **GitHub Actions workflow** runs the suites on both
PowerShell editions; it had not been pushed when this was written. It is on GitHub now and runs on every push.

What building them found:

- **Telnet put the NUL of CR NUL into the data.** A bare carriage return is sent as CR NUL, and PSTerm passed the NUL on.
  The terminal ignored it; a file transfer cannot. The parser now drops it unless the device agreed to binary mode.
- **YMODEM with lrzsz**: `rb` leaves after the first file, so the block that ends a batch gets no answer. It cost a
  110-second hang before the sender learned that the end of the batch is not part of the file.
- **An ASA asks `Save? [Y]es/[N]o:`** when a reload timer is armed after a change. The IOS question pattern did not match
  it, so the timer could not be armed. The ASA driver has its own pattern and the answer is always no.
- **An ASA refuses passwords under 8 characters**, silently, in a day-0 configuration.
- **Combo boxes were too short for their text at large display scalings**: the row height was measured with the
  framework's default font before the dialog font existed. Found by `Run-DpiTests.ps1`; every dialog that builds its fields
  with the common helper was affected, not only the new ones.
- **The main window could be larger than a small screen**: a laptop at 200 percent has about 960 x 540 usable units and the
  window asked for 1180 x 760. It is now kept within the working area.
- A plan hash is the gate in front of every write: editing the template or the table after the dry run makes the apply
  refuse, and a canary that fails leaves the other devices untouched (checked on two real switches).

A review of the new code by a second reader found, and these were fixed:

- A secret in a rollout line reached the run log, the result table and the error text in the clear (only the audit log was masked).
- The filter for `reload`, `erase`, `delete` and friends was beaten by the abbreviations IOS accepts (`rel in 5`, `wr er`,
  `copy run start`), and `end` and `do ...` could leave configuration mode. All refused now.
- The audit entry for the lines about to be sent is written before the devices of a stage start (a failure stops the stage), a
  failure to write it halts the rollout before the next stage, and the plan is checked against its hash again before that stage.
- A connection name with a tab or line break could forge an audit line; `{{host}}` was `user@host:port` instead of the address; a
  table row with a stray comma silently shifted its values; two connections with one address counted as two devices.
- A failed XMODEM or YMODEM receive destroyed the file it was to replace (the data now goes to a `.part` file that is moved into place
  when whole), and a YMODEM file that arrived shorter than announced counted as a success.
- Stray bytes restarted the wait for a block's answer, so a chatty device could hold a transfer for ever; the wait and the settling
  after a damaged block now have deadlines, and an exception sends CAN so the device does not stay in transfer mode.
- A line starting with `@` that is not a well-formed directive (`@wait:Password:`) was typed into the device; a value could turn a
  line into a directive; a backtracking `@wait` pattern could freeze the window. The screen is read under its lock now.

Not changed: the rollback timer (5 minutes) can be shorter than a long template needs (there is no estimate of the run time yet);
a Telnet device that does not agree to binary mode still gets bare CRs unmarked on the way out, and PSTerm does not warn about it.

Still open: reconnection and `Run-LabTests.ps1` on the physical switches; the audit log is an ordinary file that anyone with the
user's rights could edit (it is append-only by how PSTerm uses it, not by the file system); live output is not announced to a
screen reader; the window-thread table and topology build; no NX-OS, Junos or EOS image to test drivers against.
