# PSTerm: what could improve it next (research run, 2026-11-30)

Read-only run. Nothing in the repo was changed.

Legend: **[V]** verified by reading PSTerm source (path given). **[W]** read on the web only. **[M]** from my own background knowledge, not re-checked in this run.
Effort = working days for one person including tests. Impact = value for a network engineer.

Honest limits of the evidence: reddit.com (r/networking, r/sysadmin) could not be fetched from here (WebFetch refuses old.reddit.com; web search returned no threads). Demand signals therefore come from GitHub issue reaction counts (public API), vendor release notes, vendor forums and review sites. Review sites of competing products (ctrlops.io, termai.sh) are not neutral. MobaXterm has no public issue tracker, so its evidence is thin.

## Ranked list (value for effort)

| # | Item | Impact | Effort |
|---|------|--------|--------|
| 1 | TextFSM engine + bundled ntc-templates ("parse any show command into a table") | High | 4-5 d |
| 2 | SSH negotiation-failure assistant + Advanced SSH tab (algorithms, extra options, ssh.exe version) | High | 2-3 d |
| 3 | Inventory import: SecureCRT sessions, MobaXterm, NetBox API | High | 4-5 d |
| 4 | Block-aware config diff, compare dialog, backup history | Med-High | 2-3 d |
| 5 | Documentation repair (README contradicts itself, corrupted path, stale headers) + getting-started page | Med | 0.5-1 d |
| 6 | Release pipeline: version constant, tag-driven GitHub Release zip + SHA256, winget manifest (zip + portable), signing, AV false-positive plan | High (adoption) | 3-4 d |
| 7 | Changed host key: guided replace; host key dialog also for ProxyJump | Med-High | 1.5-2 d |
| 8 | Scripting entry: a real module (PSTerm.psd1) + headless loader + docs | Med-High | 1-2 d |
| 9 | Secret storage: SecretManagement / Credential Manager provider, optional passphrase layer | Med-High | 3 d |
| 10 | SSH tunnels (L/R/D forwards) as profile fields | Med | 2-3 d |
| 11 | Terminal fidelity pack (OSC 10/11 real colours, emoji width, alt-scroll, OSC 8 click, opt-in OSC 52) | Med | 3 d |
| 12 | Built-in TFTP server for ROMMON recovery and image pushes | Med-High | 3 d |
| 13 | Workspaces (restore tabs on start / snapshots) + ssh:// telnet:// URL handler + single instance | Med | 3-4 d |
| 14 | Find: regex, whole word, highlight all; "open this tab's log"; save scrollback; search across Logs | Med | 2-3 d |
| 15 | Diagnostics bundle ("Copy diagnostics", telemetry-free) | Med | 1 d |
| 16 | Opt-in "Check for updates" (manual click, GitHub API only) | Low-Med | 1 d |
| 17 | Split panes in one tab | Med | 6-8 d |
| 18 | Audit log: hash chain, and record manual plugin/snippet actions | Low-Med | 1-1.5 d |
| 19 | FIDO2 / security key and ssh-agent verification + hints | Low-Med | 1 d |
| 20 | Compliance: rule packs (CIS-style), CSV/HTML report | Low-Med | 2 d |
| 21 | Drivers for NX-OS, Junos, EOS (needs images; TextFSM from #1 helps) | Med | 3 d each + lab |
| 22 | Type-to-all (live multi-exec) mode in Broadcast | Low-Med | 1.5 d |
| 23 | Do NOT build now: sixel/Kitty graphics | Low | n/a |
| 24 | Do NOT build now: Mosh, tmux -CC | Low | n/a |
| 25 | Do NOT build now: MSIX package | Low | n/a |

---

## Top 10 in detail

### 1. TextFSM engine + ntc-templates
- **What.** A TextFSM interpreter (Value lines with Filldown/Required/List/Key, states, rules with Next/Continue/Record/Clear/Clearall/Error) plus a bundled subset of ntc-templates and its `index` file (command abbreviation expansion like `sh[[ow]] ver[[sion]]`). Expose `ConvertFrom-PSTermTextFsm`, `Invoke-PSTermCommand -Parse`, and a "Parse as table" option in the *Run commands* plugin, so any `show` command becomes rows you can sort and save as CSV.
- **Why.** ntc-templates is the de facto standard: v9.4.0 released 2026-11-19 and the template folder holds roughly 980 entries (GitHub API, [W]). Netmiko `use_textfsm`, Ansible `ansible.netcommon.parse_cli_textfsm` and Nornir all use it ([Ansible docs](https://docs.ansible.com/projects/ansible/latest/collections/ansible/netcommon/parse_cli_textfsm_filter.html), [ntc-templates](https://github.com/networktocode/ntc-templates)). PSTerm today has hand-written IOS-only parsers [V]: `src\DeviceParsers.ps1` (355 lines) and `src\DeviceParsersNet.ps1` (82 lines), fixtures only for IOS (`tests\Fixtures\ios`). Every new vendor currently needs a lab image (ROADMAP says so); TextFSM gives Junos, EOS, NX-OS, HP, Fortinet, Palo Alto show-command parsing without hardware.
- **Where.** New `src\TextFsm.ps1` (or C# in `src\Core\Automation\TextFsm.cs` with regex match timeouts, C# 5 only) + `src\Templates\ntc\` snapshot + `src\Plugins\run-commands\main.ps1`. Driver JSON (`src\Drivers\*.json`) gains a `platform` key (cisco_ios, cisco_asa) for index lookup.
- **Risks.** Template regexes are Python `re`; .NET differs on a few constructs (`(?P<name>` must become `(?<name>`; `$$`). Apache-2.0 attribution needed in LICENSE/NOTICE. "Nothing is downloaded" rule: ship a pinned snapshot, refresh manually. Large inputs: keep the regex timeout the code already uses for device output. Template quality varies; show "no template" rather than guess.

### 2. SSH negotiation-failure assistant + Advanced SSH tab
- **What.** (a) Recognise ssh's "Unable to negotiate ... no matching key exchange method / host key type / cipher / MAC found. Their offer: ..." text and show a plain message with one button, "Allow exactly these for this connection", which writes `KexAlgorithms=+x`, `HostKeyAlgorithms=+y`, `Ciphers=+z` taken from the "Their offer" line, instead of the blanket list. (b) An *Advanced* area in the connection editor for extra ssh options, algorithms, IdentityAgent. (c) Print the ssh.exe version in About and in the `-NoWindow` check.
- **Why.** Legacy-device key exchange is the standard complaint on current OpenSSH: APNIC's July 2026 post on exactly this ([blog.apnic.net](https://blog.apnic.net/2026/07/03/ssh-key-exchange-failures-when-managing-legacy-network-devices/)) recommends per-host `+` overrides and a backlog of devices that need them. OpenSSH 10.0 removed DSA support and 10.1 added a warning for non-post-quantum key agreement ([OpenSSH release notes](https://www.openssh.org/releasenotes.html), [W]); Win32-OpenSSH Preview 10.4.0.0p1 exists ([releases](https://github.com/PowerShell/Win32-OpenSSH/releases), [W]), so the version on a given PC varies. In PSTerm: the legacy switch is one blanket list including `ssh-dss` and `diffie-hellman-group1-sha1` (`src\Core\Backends\ConPtyBackend.cs:397-404`) [V], which is dead weight on a client without DSA; there is no UI for `extraOptions` (grep of `src\Ui` finds none) [V]; there is no handling of "no matching" text (grep finds only the `auth-failed` rule at `src\Ui\Connections.ps1:404`) [V]; About shows the ssh.exe path but not its version (`src\Ui\Dialogs.ps1:1107`) [V].
- **Where.** `src\Ui\Connections.ps1` (add a session rule next to `auth-failed`), `src\Ui\Dialogs.ps1` (editor, About), `src\Core\Backends\ConPtyBackend.cs` (`BuildSshCommandLine`), `src\Profiles.ps1` (schema: `ssh.extraOptions` already exists).
- **Risks.** The error text arrives through ConPTY, parse it from the screen as the existing rules do. Keep the ban on `ProxyCommand`, `LocalCommand`, `SecurityKeyProvider` etc. (`ConPtyBackend.cs:418`). Offering weaker algorithms must stay per connection and visible.

### 3. Inventory import: SecureCRT, MobaXterm, NetBox API
- **What.** Importers that keep the folder tree: SecureCRT `Sessions\` folder of `.ini` files (host, port, user, firewall/jump, folder path from the directory; never passwords), MobaXterm `.mxtsessions` / bookmarks export, and a NetBox REST import (`/api/dcim/devices/?...` with a token kept in the DPAPI store, mapping site/role to folders, primary IP to host). Keep CSV.
- **Why.** Migration is the first barrier for people leaving SecureCRT ($119 one-time per Capterra-class pages, [W]). Evidence of demand: community NetBox-to-SecureCRT sync tool ([jysk-oss/netbox-securecrt-inventory](https://awesome.ecosyste.ms/projects/github.com%2Fjysk-oss%2Fnetbox-securecrt-inventory)), [securecrt-tools](https://securecrt-tools.readthedocs.io/en/devel/README.html), VanDyke's own import wizard ([importsessions](https://vandyke.com/support/tips/importsessions.html)), and Royal TS users building NetBox-driven dynamic folders ([Devolutions forum](https://forum.devolutions.net/topics/38204/dynamic-inventory-from-script-or-api)). PSTerm today imports only CSV, `.psterm`, the PuTTY registry and `~/.ssh/config` (`src\Store.ps1`, `src\Profiles.ps1:537,624`) [V].
- **Where.** `src\Store.ps1` (new `Import-PSTermSecureCrt`, `Import-PSTermMobaXterm`, `Import-PSTermNetBox`), menu entries and command-palette commands in `src\Ui\Dialogs.ps1:657-658`, tests with sanitized sample files.
- **Risks.** SecureCRT's `.ini` stores most values hex-encoded (`D:"[SSH2] Port"=00000016`) and passwords encrypted: skip passwords, say so. MobaXterm's session line format is cryptic [M]; test with a real export. NetBox needs TLS handling and paging; the token must never go into `profiles.json` (same rule the session-file import already follows).

### 4. Block-aware config diff, compare dialog, backup history
- **What.** Replace the set-based line difference with a real ordered diff that knows the block a line is in (`interface Gi1/0/1` > `no shutdown`), with noise rules (clock-period, `ntp clock-period`, "Last configuration change", byte counts). A *Compare...* dialog that picks two copies from the dated backups (or a copy against the live running config) and shows an added/removed view. Optional `git init` of the backup folder.
- **Why.** `Save-PSTermConfigBackup` uses `Compare-Object` on lines (`src\Device.ps1:402-430`) [V]: it is order-blind and context-blind, so a `no shutdown` moved from one interface to another reports "no change", and added/removed lines come without the interface they belong to. `Get-PSTermConfigBlocks` already exists (`src\Compliance.ps1:20`) [V] and is unused here. ROADMAP item 3 lists "diff against a saved copy" as not done [V]. Config backup with diff is the core of Oxidized/RANCID-style workflows [M].
- **Where.** `src\Device.ps1`, `src\Compliance.ps1` (reuse blocks), new `src\Ui\DiffDialog.ps1`, `src\Plugins\config-backup\main.ps1`.
- **Risks.** Secrets in saved configs (masking exists: `Protect-PSTermConfigText`); apply masking before diffing/committing. Large configs: diff must be O(n*m) bounded (use LCS with a size cap).

### 5. Documentation repair and getting-started page
- **What.** Fix contradictions and add a short "first 10 minutes" and a troubleshooting page.
- **Why.** Verified defects [V]: README lines 335-349 say credentials.dat is "not yet used to log in" and "PSTerm does not store or send passwords today", while lines 96-101 describe stored, DPAPI-encrypted passwords that are typed at the prompt; `src\Secrets.ps1` header (lines 18-21) says the same stale thing; README line 416 contains a corrupted path (`.github\workflows<TAB>ests.yml`, a `\t` escape); README says suites "run on every push" while `docs\AUDIT.md` says the workflow had not been pushed; the About box and README have no version number. ROADMAP "What to build next" still lists items already done.
- **Where.** `README.md`, `docs\`, `src\Secrets.ps1` header.
- **Risks.** None; do it before any release (#6).

### 6. Release pipeline, winget, signing, AV
- **What.** `PSTERM_VERSION` constant (shown in About, `-NoWindow`, zip name); a tag-triggered workflow that runs `build\Build.ps1 -Zip`, writes `SHA256SUMS`, and uploads a GitHub Release; a winget manifest using `InstallerType: zip` with `NestedInstallerType: portable` and a `PortableCommandAlias`; code signing; a note on Mark-of-the-Web.
- **Why.** [V] there are no git tags (`git tag` empty), no release workflow (`.github\workflows\tests.yml` only), the build hard-codes `version = '2.0.0.0'` only for the optional ps2exe path (`build\Build.ps1`), and the launcher starts a hidden PowerShell with `-ExecutionPolicy Bypass -WindowStyle Hidden` (`PSTerm.cmd`), a pattern defenders treat suspiciously. [W] Defender flags unsigned PowerShell tools as trojans often enough that there are recurring threads ([PowerShell discussion 15415](https://github.com/PowerShell/PowerShell/discussions/15415)); Microsoft's advice is to submit a false-positive report. winget-pkgs documents zip packages (since client 1.5) and portable (since 1.3) with nested installers ([installer schema](https://github.com/microsoft/winget-pkgs/blob/master/doc/manifest/schema/1.12.0/installer.md)); the manifest guide says all tools must support silent install and submissions are scanned ([manifest docs](https://learn.microsoft.com/en-us/windows/package-manager/package/manifest)). Azure Artifact Signing (renamed Trusted Signing) Basic is $9.99/month ([pricing](https://azure.microsoft.com/pricing/details/artifact-signing/)); whether an individual open-source maintainer qualifies I could not confirm. SignPath Foundation's free OSS signing is [M], verify.
- **Where.** New `.github\workflows\release.yml`, `build\Build.ps1`, `build\Sign-PSTerm.ps1`, `src\Ui\Dialogs.ps1` (About), a `winget\` folder with manifests.
- **Risks.** The build only compiles the core for the edition that ran it (`Build.ps1` says so), so the zip must work with first-run compilation on the other edition. A zip-with-portable winget package unpacks to a user folder where `Profiles\` and `Logs\` live next to the code; an upgrade must not delete them. Signing .ps1 does not stop SmartScreen on the zip itself; reputation builds slowly. An MSIX (item 25) would fight the "everything next to the script" design.

### 7. Changed host key: guided replace; ProxyJump host key dialog
- **What.** When ssh says "REMOTE HOST IDENTIFICATION HAS CHANGED" (device replaced, RMA, reimaged), show old and new fingerprints and offer "Remove the old key and trust the new one" (`ssh-keygen -R`) after explicit confirmation. Also run the host key dialog for ProxyJump connections.
- **Why.** [V] grep finds no handler for that message; with a changed key PSTerm's early dialog never fires (the key is known), so the user lands in a raw ssh error. [V] `src\Ui\Connections.ps1:250` skips the whole probe when `proxyJump` is set, so jump-host connections fall back to a `yes/no` question inside the terminal, the exact thing the dialog was built to avoid, and that can collide with auto-typed passwords. Tabby's jump-host handling is also a recurring discussion topic ([#8330](https://github.com/Eugeny/tabby/discussions/8330), [W]).
- **Where.** `src\Core\Automation\HostKeyProbe.cs` (already has `SiblingTool("ssh-keygen")`, line 86), `src\Ui\Connections.ps1`, `src\Ui\Tools.ps1:228` (`Show-PSTermHostKeyDialog`).
- **Risks.** Never auto-remove; the existing rule "a key that later changes is still refused" is a security property. ProxyJump probe needs `-J` in the probe options (`HostKeyProbe.cs:183` already copies `ProxyJump`).

### 8. A real scripting entry point (module)
- **What.** A `PSTerm.psd1` / `PSTerm.psm1` that loads the core and the non-UI scripts, exports `Connect-PSTermDevice`, `Invoke-PSTermCommand`, `Send-PSTermConfig`, `Save-PSTermConfigBackup`, parsers; plus a documented `Import-Module .\PSTerm`. Optional `PSTerm.ps1 -Run <snippet> -On <connection>` for scheduled tasks.
- **Why.** README advertises the scripting API (lines 129-137) but never says how to load it; [V] the only loader is the dot-source list in `PSTerm.ps1:98-140`, and there is no `.psd1`/`.psm1` in the repo. Netmiko/Nornir/Ansible are what people script with; the differentiator is "no Python, no install, in the box PowerShell" ([Netmiko issue tracker](https://github.com/ktbyers/netmiko) shows pager and keep-alive handling are recurring asks, which the drivers already solve).
- **Where.** New `PSTerm.psm1`/`.psd1`, reuse `src\Bootstrap.ps1`; docs in `docs\SCRIPTING.md`.
- **Risks.** Strict mode and `$script:` state in the dot-sourced files (the audit already found `$script:` handler bugs); needs a headless smoke test on both editions. Keep the UI files out of the module.

### 9. Secret storage
- **What.** Resolve a quick credential from an external vault when present: `Microsoft.PowerShell.SecretManagement` (KeePass, Bitwarden, 1Password extensions) and Windows Credential Manager; optional app passphrase mixed into DPAPI entropy.
- **Why.** [V] `src\Secrets.ps1` uses `ProtectedData` CurrentUser with no entropy: any process running as the user can decrypt `credentials.dat`. Credential dumpers for MobaXterm exist because of the same property ([Rapid7 module](https://www.rapid7.com/db/vulnerabilities/post/windows/gather/credentials/moba_xterm), [W]). Tabby users ask for KeePassXC / central password management ([#9684](https://github.com/Eugeny/tabby/issues/9684), 6 reactions, [W]); SecureCRT 9.7 added a separate personal data folder for credentials ([vandyke new-in](https://vandyke.com/products/securecrt/new-in.html), [W]); Royal TS has dynamic credentials from vaults ([Royal Apps](https://docs.royalapps.com/r2023/scripting/rjson/dynamic-folders.html), [W]).
- **Where.** `src\Secrets.ps1`, `src\Ui\Tools.ps1:287` (credential manager), `src\Device.ps1` (`Resolve-PSTermDeviceLogin`).
- **Risks.** The SecretManagement module is not in the box: keep it optional and detected, so "nothing is downloaded" stays true. A passphrase layer needs a lock/unlock UX and loses secrets if forgotten; document the trade-off. Plugins must still never receive the secret (current rule).

### 10. SSH tunnels (port forwarding)
- **What.** Profile fields for local (`-L`), remote (`-R`) and dynamic (`-D`) forwards, and a "tunnel only" connection type that runs `ssh -N` and shows state in a tab.
- **Why.** Reaching a device's web UI or a management port through a bastion is routine. [V] the command builder has `-J`, `-A`, `-C`, keep-alive but no forwards (`ConPtyBackend.cs:380-424`); only hand-editing `extraOptions` in `profiles.json` works, since the editor has no field. Tabby, MobaXterm and SecureCRT all have forward UIs ([Tabby feature list](https://github.com/Eugeny/tabby), [W]).
- **Where.** `ConPtyBackend.cs` (`SshLaunchOptions`, `BuildSshCommandLine`), `src\Profiles.ps1` schema, `src\Ui\Dialogs.ps1` editor, `src\Ui\Connections.ps1`.
- **Risks.** Binding to `0.0.0.0` exposes the PC: default to `127.0.0.1`, refuse non-loopback binds without a confirmation. `-R` on a shared bastion is a security matter; imported session files must not carry forwards (they already refuse extra ssh options).

---

## Items 11-25 (short)

11. **Terminal fidelity pack** (3 d, Med). [V] `TerminalEmulator.cs:1056-1057` answers OSC 10/11 with fixed white and black whatever the theme, so vim, bat, delta and less pick the wrong palette in the light theme; reply with the real theme colours (and OSC 4 queries). [V] `CharSet.cs:104-121` `IsWide` covers only CJK/Hangul/fullwidth ranges and `Print(char)` handles UTF-16 units one at a time: BMP emoji such as the check mark and cross (U+2705, U+274C) used by modern CLIs count as 1 cell and astral characters become two single cells (inferred from the code; not run), so tables drift. [V] `OnMouseWheel` (`TerminalControl.cs:862-891`) never sends arrow keys for the wheel on the alternate screen when mouse reporting is off (xterm alternate-scroll 1007 not implemented). [V] OSC 8 hyperlinks are stored (`Cell.LinkId`, `GetLink`) but nothing opens them, and plain URLs are not clickable. [V] OSC 52 is deliberately off (comment at `TerminalEmulator.cs:1059`); an opt-in write-only mode helps yank from tmux/vim over SSH. Note: SSH runs inside ConPTY, which filters sequences it does not understand, so sixel/Kitty cannot reach PSTerm over SSH anyway ([microsoft/terminal #1173](https://www.github.com/microsoft/terminal/issues/1173), [W]).
12. **TFTP server** (3 d, Med-High). ROADMAP names it as a later accelerator [V]; ROMMON recovery (`tftpdnld`) and image pushes need one, and PSTerm has XMODEM only. UDP 69 in C# (`src\Core\Io\`), bind to a chosen interface, one folder, read-only by default, auto-stop. Risk: firewall prompt, exposure of the folder.
13. **Workspaces + URL handler** (3-4 d, Med). [V] no restore/snapshot/workspace code, no `ssh://` or `telnet://` parsing (`-Connect` takes one string, `PSTerm.ps1:203-209`), each launch is a new process. Evidence: SecureCRT 9.7 snapshots (saved session groups and layout) ([new-in](https://vandyke.com/products/securecrt/new-in.html)); Tabby "restore terminals on app start" ([#2806](https://github.com/Eugeny/tabby/issues/2806), 6 reactions); users asking SecureCRT to be the `ssh`/`telnet` handler ([Devolutions forum](https://forum.devolutions.net/topics/16245/allow-use-of-securecrt-as-handler-for-telnet-ssh)). Needs a single-instance pipe so a click opens a tab, not a window. Risk: serial ports cannot be opened twice; never auto-reconnect to devices on restore without asking.
14. **Find and logs** (2-3 d, Med). [V] Find has only a case checkbox (`TerminalControl.cs:2040`, `Dialogs.ps1:859-928`); no regex, no highlight all; no command to open a tab's log or save the scrollback; no search across `Logs\`. Windows-Terminal-class users expect regex find. Risk: regex timeouts (the code already uses them for device output).
15. **Diagnostics bundle** (1 d, Med). A menu item that copies versions (PSTerm, PowerShell, ssh.exe, Windows build, ConPTY), settings with secrets removed, the last lines of `Logs\psterm-errors.log`, and the host/driver of the open tab. No network. [V] today only `-NoWindow` and the error log exist.
16. **Opt-in update check** (1 d, Low-Med). Menu item that reads the GitHub Releases API on click, never in the background; fits "nothing is downloaded" as long as it is an explicit click and opens the release page rather than self-updating. Needs #6.
17. **Split panes** (6-8 d, Med). Tabby has them; Tabby's most-reacted open issues are drag tabs to a new window (#581, 55 reactions) and Mosh (#593, 50) ([GitHub search API, W](https://github.com/Eugeny/tabby/issues)). [V] `SplitContainer` exists only for the session list (`MainWindow.ps1:233`); tabs hold one `TerminalControl`. A cheaper step: "Open tab in new window" via a second process (1 d), with the serial-port exception.
18. **Audit log hardening** (1-1.5 d, Low-Med). [V] the audit log is plain append-only text (`RolloutRun.ps1:27-63`, AUDIT.md "still open"); add `prev=<sha256 of the previous line>` per line and a verify command; extend entries to plugin runs and snippet runs. Does not stop deletion; says so.
19. **FIDO2 / agent** (1 d, Low-Med). Everything is inherited from ssh.exe [V] (`ConPtyBackend.cs:10`); verify `ed25519-sk` and `ecdsa-sk` touch/PIN prompts work through ConPTY and add a hint when the `ssh-agent` service is disabled. Win32-OpenSSH 10.4 Preview lists a FIDO2 keygen fix and libfido2 1.17 ([releases](https://github.com/PowerShell/Win32-OpenSSH/releases), [W]); Windows Hello keys are ecdsa-sk only and have open bugs ([Win32-OpenSSH #2040](https://github.com/PowerShell/Win32-OpenSSH/issues/2040), [W]). Test, do not promise.
20. **Compliance packs** (2 d, Low-Med). [V] engine and one `rules.json` exist (`src\Compliance.ps1`, `src\Plugins\compliance-check`); add CIS-style packs per driver, CSV/HTML report, and exceptions per device.
21. **More drivers** (3 d each + lab, Med). NX-OS, Junos, EOS. ROADMAP rule: only after confirming quirks on a real device. TextFSM (#1) covers parsing; the driver only carries prompts/pager/errors.
22. **Type-to-all** (1.5 d, Low-Med). SecureCRT users praise sending to several sessions at once ([TrustRadius reviewer quote via search](https://www.trustradius.com/products/vandyke-software)); PSTerm Broadcast is whole-line only by design [V] (README). Keep the whole-line rule; add a "mirror my typing" mode with a visible banner and the existing risky-command guard (`src\PasteGuard.ps1`).
23. **Skip sixel/Kitty graphics.** Tabby #9819 has 23 reactions [W] but no network-device use, and ConPTY drops DCS/APC over SSH.
24. **Skip Mosh and tmux -CC.** Need a server-side component; devices do not have it.
25. **Skip MSIX.** Needs signing, virtualises writes, and fights the portable "everything next to the script" design; use winget zip+portable (#6).

## Things checked and found already fine (do not spend time here)
- Pager handling, prompt detection, keep-alive, ProxyJump, `-A`, certificates and agent via in-box ssh.exe, keyword highlighting, serial hot-plug, XMODEM/YMODEM, mouse reporting modes 1000/1002/1003/1005/1006/1015 (`TerminalEmulator.cs:869-875`, `KeyEncoder.cs:296`), Shift to bypass mouse reporting (`TerminalControl.cs:1720,1803`), bracketed paste, focus reporting.
- Tabby's other top asks (keyword highlighting #632, 42 reactions) are already in PSTerm.

## Evidence index (web)
- Tabby top open issues by reactions: GitHub search API, `repo:Eugeny/tabby is:issue is:open sort:reactions` (queried 2026-11-30).
- ntc-templates latest release and template count: GitHub API (`networktocode/ntc-templates`).
- Netmiko open issues by reactions: GitHub API (`ktbyers/netmiko`).
- OpenSSH 10.x release notes: https://www.openssh.org/releasenotes.html (only the first 100k characters of 740k were read, so 9.x notes were not read).
- winget zip/portable: https://github.com/microsoft/winget-pkgs/blob/master/doc/manifest/schema/1.12.0/installer.md
- APNIC legacy SSH: https://blog.apnic.net/2026/07/03/ssh-key-exchange-failures-when-managing-legacy-network-devices/
- Azure Artifact Signing price: https://azure.microsoft.com/pricing/details/artifact-signing/ (individual eligibility not confirmed).
- SecureCRT 9.7: https://vandyke.com/products/securecrt/new-in.html
- Royal TS dynamic folders: https://docs.royalapps.com/r2023/scripting/rjson/dynamic-folders.html
- PuTTY 0.83 added post-quantum key exchange, 0.84 (2026-05) was a security release: https://lists.tartarus.org/pipermail/putty-announce/2026/000042.html (via search summary only).
