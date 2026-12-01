# PSTerm on macOS and Linux - research report (read-only, 2026-11-30)

Repo: C:\Users\plays\Documents\GitHub\PSTerm. Nothing in the repo was changed. The only thing I ran was a throw-away compile of subsets of src\Core with PowerShell 7.6.10's Roslyn into the scratchpad (see Q3).

## 0. A correction to the brief

There is no "own SSH client". SSH is the operating system's `ssh` binary run inside a pseudo-console:

- src\Core\Backends\ConPtyBackend.cs:8-12 says it explicitly ("Running ssh.exe rather than linking an SSH library is a deliberate trade").
- docs\ROADMAP.md says "Headless sessions run the in-box ssh.exe inside a pseudo-console".
- The command line is built in `ConPtyCommands.BuildSshCommandLine` (ConPtyBackend.cs:354+): `-t -t`, `-J`, `-i`, `-o KexAlgorithms=+...`, and so on.

This helps a port. The "no third-party SSH library" rule is already met by construction, and macOS and nearly every Linux ship OpenSSH. What is missing is a Unix pseudo-terminal in place of ConPTY. Cisco legacy-algorithm switches work only as far as the local OpenSSH still compiles those algorithms in (current OpenSSH has removed or disabled some of them; I did not check by version).

## 1. Inventory: what is Windows-only today

### Size

| Area | Files | Lines | Verdict |
|---|---|---|---|
| src\Core\Vt (emulator, parser, screen, key encoder, charsets) | 7 | 2,706 | portable as is |
| src\Core\Io (logger, line assembler, XMODEM/YMODEM) | 4 | 1,938 | portable as is |
| src\Core\Automation (expect, DeviceSession, watchers, host-key probe) | 5 | 1,425 | portable except about 3 spots (below) |
| src\Core\TerminalSession.cs | 1 | 616 | portable except 1 line (162) |
| src\Core\Backends Telnet, Serial, ITerminalBackend | 3 | 1,140 | portable (Serial via System.IO.Ports) |
| **Portable subtotal** | **20** | **7,825 (53% of 14,791)** | |
| src\Core\Render (WinForms/GDI: terminal control, ribbon, tabs, tree, themed controls, accessibility, box drawing, font probe, palette, highlighter) | 11 | 6,133 | Windows only |
| src\Core\Interop\ConPty.cs + Backends\ConPtyBackend.cs | 2 | 833 | Windows only (ConPTY) |
| **Windows-only C# subtotal** | **13** | **6,966 (47%)** | |

PowerShell layer:

- Non-UI scripts in src\: 20 files, 5,902 lines. These are Profiles, Store, Settings, Connect, Device, parsers, Plugins, Rollout, RolloutRun, Compliance, Topology, Snippets, Broadcast, Reconnect, and so on. They are mostly portable (details below).
- UI scripts in src\Ui\: 12 files, 6,748 lines of WinForms. There are 442 hits for `Add-Type`, `System.Windows.Forms`, `System.Drawing` or `[PSTerm.Render` across 16 .ps1 files, almost all in Ui\ (Theme 96, MainWindow 65, Tools 68, PluginDialog 59, Dialogs 51, RolloutDialog 40).
- PSTerm.ps1 (258 lines) is the WinForms entry point.
- Plugins: 9 plugins, 382 lines of main.ps1, plus 2 JSON drivers. These are portable, being pure PowerShell over DeviceSession.
- Tests: 6,762 lines in tests\*.ps1, with a Windows-only CI (.github\workflows\tests.yml:10 `windows-latest`).

### Windows-specific items, by kind

1. **WinForms, GDI and GDI+** (Core\Render, all 11 files, 6,133 lines).
   - Raw GDI P/Invoke: gdi32 ExtTextOut, CreateDIBSection, BitBlt and others, 11 imports, at Render\TerminalControl.cs:70-130 (batched text path). `System.Drawing` is also used everywhere else.
   - `System.Drawing.Common` is Windows-only since .NET 6. On other OSes it throws TypeInitializationException/PlatformNotSupportedException, and the escape switch was removed in .NET 7 (Microsoft Learn, "System.Drawing.Common only supported on Windows"). This applies to PSTerm.Render only if it were ever pulled into a non-Windows process.
   - Topology.ps1 draws the PNG of the topology with System.Drawing (16 hits; PNG at Topology.ps1:246-315, fonts 'Segoe UI'). The SVG path is pure text and portable, but PNG export is Windows-only.
2. **Window chrome and DPI** (Render\ThemedControls.cs:689-701, 799, 867; ThemedTree.cs:60).
   - dwmapi (dark title bars), uxtheme, user32, shcore (DPI awareness; PSTerm.ps1:79 calls `NativeTheme.EnableDpiAwareness()`).
3. **Segoe MDL2 / Fluent icon font glyphs** for every toolbar button (Ribbon.cs:6-7 and :36 "Segoe Fluent Icons"/"Segoe MDL2 Assets"; glyph codes in Ui\MainWindow.ps1:198-201). Fonts: Consolas / Cascadia Mono / Lucida Console (Ui\Theme.ps1:592-594, FontProbe.cs:57,92). Not present on macOS or Linux.
4. **MSAA / IAccessible** (Render\Accessibility.cs, 283 lines): `Control.ControlAccessibleObject`, `AccessibleObject`; the build references `Accessibility.dll` (Bootstrap.ps1:64). It is WinForms-only, and the UI test suite checks it through IAccessible. The oleacc P/Invoke itself is not in Core (grep for `oleacc` finds nothing); the test script drives it.
5. **ConPTY** (Interop\ConPty.cs, 378 lines, 14 kernel32 imports, plus ConPtyBackend.cs, 455 lines). It is used for SSH and for local shells.
   - `FindSsh()` hard-codes `System32\OpenSSH\ssh.exe`, `Sysnative` and `ssh.exe` on PATH split by `;` (ConPtyBackend.cs:269-296).
   - `Quote()` implements Windows CommandLineToArgvW quoting and the whole `BuildSshCommandLine` returns a single string (ConPtyBackend.cs:354-440). Unix needs an argv list.
6. **DPAPI** (Secrets.ps1:46-87): `ProtectedData.Protect/Unprotect` CurrentUser. This is the only secret mechanism; `credentials.dat` is a JSON file of base64 DPAPI blobs. The functions to replace are `Protect-PSTermString` and `Unprotect-PSTermString`, and `Test-PSTermDpapiAvailable` (Secrets.ps1:31-43).
7. **Registry**:
   - Serial adapter friendly names from `HKLM\SYSTEM\CurrentControlSet\Enum` (Core\Automation\Watchers.cs:147-190). It is wrapped in try/catch, so it degrades to empty names on Unix.
   - PuTTY session import from `HKCU:\Software\SimonTatham\PuTTY\Sessions` (Profiles.ps1:548).
8. **Serial**: `System.IO.Ports` (SerialBackend.cs). It is cross-platform, but see Q2 for the Unix limits. `ComparePorts` assumes "COMn" names (Watchers.cs, ComparePorts).
9. **Paths and OS assumptions in PowerShell**:
   - 32 dot-source lines with `src\...` in PSTerm.ps1, plus about 10 `Join-Path` calls with backslashes (Settings.ps1:42 `'Profiles\settings.json'`, Secrets.ps1 `'Profiles\credentials.dat'`, Device.ps1 `"Drivers\$Name.json"`, Bootstrap.ps1:`src\Core`). I believe PowerShell's file cmdlets normalise `\` on Unix but .NET calls such as `[IO.File]::ReadAllBytes` do not; I did not test this.
   - `$env:USERPROFILE` for `~/.ssh/config` (Profiles.ps1:635, 674). On Unix it is `$HOME`.
   - Hard-coded shells `powershell.exe`, `cmd.exe`, `wsl.exe`, `bash.exe` (Connect.ps1:126, 239-243; Profiles.ps1:436, 440).
   - `explorer.exe` and `notepad.exe` for "open folder" and "open log" (Ui\Dialogs.ps1:660, 986; PluginDialog.ps1:703; RolloutDialog.ps1:398-401).
   - `GlobalKnownHostsFile=NUL` (HostKeyProbe.cs:107) and `name + ".exe"` (HostKeyProbe.cs:208-213).
10. **Where data lives**: everything is written under the install folder (`$Root\Profiles`, `$Root\Logs`, `$Root\bin` for the compile cache). That is fine for a portable Windows folder, wrong for an AppImage, a .deb in /opt or a macOS .app (read-only or signed bundle). A per-user data directory is needed.
11. **Build and tooling**: PSTerm.cmd, build\Build.ps1 (ps2exe, zip), build\Sign-PSTerm.ps1 (Authenticode), the Bootstrap compile step that references WinForms/Drawing from `$PSHOME` (Bootstrap.ps1:53-150). `Add-Type -AssemblyName System.Windows.Forms` is at PSTerm.ps1:68 and there is a Win32 `GetConsoleWindow/ShowWindow` hide at PSTerm.ps1:236+.
12. **The in-box ConPTY quirk**: the logger is told the screen height because ConPTY moves lines with absolute cursor positions (TerminalSession.cs:157-163, `LineAssembler`). A Unix PTY sends plain LF, so it is harmless there.

### What does NOT depend on Windows (good news)

- The emulator, KeyEncoder (it has its own `TermKey` enum, not WinForms `Keys`), parser, DEC charsets, scrollback model, logging, XMODEM/YMODEM, Telnet (RFC 854 etc.), serial read loop, expect engine, DeviceSession, drivers (JSON), parsers, plugin host (runspace pool), rollouts, compliance, snippets, reconnect logic, paste guard.
- `TerminalSession` marshals back to the UI via `ISynchronizeInvoke` (TerminalSession.cs:77,139,570-582), which is a System.ComponentModel interface; it needs no WinForms.
- Plugins and rollouts open their own headless sessions. They do not use tab sessions, which matters for hosting (Q2).

## 2. Options for a macOS/Linux build

### Facts that frame all options (verified on the web, 2026)

- **.NET**: .NET 10 is the LTS. PowerShell 7.6 (GA 2026-03-18) is the LTS built on .NET 10; support ends 2028-11-14. PowerShell 7.4 (.NET 8) ends 2026-11-10 (Microsoft Learn, PowerShell support lifecycle). So: target net10.0 for apps, netstandard2.0 for the shared library.
- **Avalonia 12** is out (announced 2026-04-07; later 12.x releases on NuGet) and requires .NET 8+ (drops .NET Framework and netstandard; .NET 10 recommended). Vendor says 12.0 ships a native Linux accessibility backend (AT-SPI2) and screen-reader support on Windows/macOS/Linux; I did not find independent confirmation, and a custom-drawn terminal control still needs its own automation peer. Source: avaloniaui.net/blog/avalonia-12, docs.avaloniaui.net breaking changes.
- **System.IO.Ports on Unix** (dotnet/runtime source, SerialPort.Unix.cs and SerialStream.Unix.cs):
  - Linux `GetPortNames` uses /sys/class/tty heuristics (ttyS* only with device/id, ttyUSB*, ttyACM*...), with a /dev name-scan fallback.
  - macOS returns `/dev/tty.*` and `/dev/cu.*` with no presence checks.
  - `BreakState = true` sends a fixed-duration break and the comment says this is platform-dependent. PSTerm's `SendBreak(ms)` (SerialBackend.cs:263-271) sets true, sleeps, sets false, so the requested duration will not be honoured on Unix.
  - `RtsEnable` throws when the handshake is RTS/CTS. Parity Mark/Space and StopBits 1.5 depend on the native layer. `PinChanged` is polled. `DiscardInBuffer` may not work on some hardware.
  - Linux users need `dialout`/`uucp` group membership or a udev rule. macOS callers should use `/dev/cu.*`, because opening `/dev/tty.*` can block waiting for carrier (my knowledge, not verified in the sources above).
- **PTY**: .NET has no built-in PTY. Existing NuGet packages are Porta.Pty (native shim over forkpty/openpty), Ghostflyby.Pty (pure P/Invoke, posix_openpt + fork/exec, net10.0), MiniPty, Terminal.Pty and others. Calling `fork()` from a multi-threaded managed runtime is hazardous (only async-signal-safe calls are allowed between fork and exec), which is why the libraries use native shims or posix_spawn. I did not verify any of these packages' maturity or licences; evaluate before depending. An in-repo shim would be small: openpty, a tiny C `forkpty` wrapper built per RID, TIOCSWINSZ for resize. A real controlling TTY is required because `ssh` reads passwords from /dev/tty and uses the PTY size for SIGWINCH.
- **Credential stores**: cross-platform .NET options exist (Devlooped.CredentialManager, which packages Git Credential Manager's store as a netstandard2.0 library; ktsu.CredentialCache; GnomeStack.Os.Secrets). They are small community packages. On Linux a running Secret Service (GNOME Keyring, KWallet bridge) is required, so headless boxes have none. Microsoft's macOS publishing guide says apps that save keychain access decisions must run from a signed apphost with a stable code-signing identifier; an unsigned or ad-hoc-signed app will re-prompt.
- **macOS signing**: Apple Developer account required; the apphost must be signed with a Developer ID certificate and notarized; non-AOT .NET apps need the `com.apple.security.cs.allow-jit` entitlement; Native AOT needs none; universal binaries come from `lipo`-merging two single-file publishes (Microsoft Learn, "Publish .NET apps for macOS"). Notarytool/stapler details and the roughly $99 per year fee are from my own knowledge.
- **CI runners** (GitHub docs and changelog): `macos-latest` moved to macOS 15 in Aug 2025 and, per runner-images, to macOS 26 in June 2026. macOS 13 is retired. A changelog titled "macOS 14 runner image retirement" is dated 2026-10-01 (one result gives 2026-11-02 as the date). Intel macOS survives as `macos-15-intel` and `macos-26-intel` until the macOS 15 image retires in fall 2027. `ubuntu-24.04-arm` and `windows-11-arm` exist. I could not confirm from official docs that arm64 runners are free for public repos; check billing.

### (a) .NET class library + Avalonia UI

- **What it is**: split the C# into PSTerm.Core (netstandard2.0, portable) and keep Render in the Windows UI. The new Avalonia app (net10.0) has a new terminal control, tabs, ribbon, tree and dialogs.
- **Reused unchanged**: all of Vt, Io, Automation, Telnet, Serial, TerminalSession, DeviceSession (7,825 lines), plus the drivers, parsers, plugin/rollout scripts and all 9 plugins.
- **Rewritten**:
  - TerminalControl (2,108 lines). Selection, rectangular selection, scrollback viewport, search, mouse reporting, paste handling, IME and wide-glyph placement all live in the WinForms control (TerminalControl.cs:202-203, 1311-1442, 1741-1913). The emulator is separate, but this logic is not.
  - BoxDrawing (484 lines, System.Drawing geometry), Highlighter overlay, Palette, ThemedControls (892), Ribbon (662), TabStrip (589), ThemedTree (618).
  - All of Ui\*.ps1 (6,748 lines of WinForms PowerShell) as XAML/C#.
  - Accessibility (283 lines) via Avalonia automation peers.
- **How the .ps1 plugins/rollouts/drivers are hosted** (the real fork):
  1. In-process: embed the PowerShell SDK (`Microsoft.PowerShell.SDK`) in the Avalonia app. Microsoft's docs say it is the way to rehost PowerShell; its transitive dependencies are large (a Microsoft Q&A thread reports bloat), and I found no evidence that trimming, Native AOT or single-file are supported. Expect a large self-contained app (my estimate: +50-100 MB; not measured).
  2. Out-of-process worker: the app starts `pwsh` running a worker script (JSON lines over stdio). This works because plugins and rollouts open their own headless sessions (Plugins.ps1:414 and RolloutRun.ps1:209 create runspace pools with their own sessions; they do not touch tab sessions). The app stays small, but needs pwsh 7.4+ on the machine or bundled (Homebrew: `brew install powershell`).
  3. Port Profiles/Store/Settings (about 2,000 lines of PS) to C# so the UI does not call PowerShell for ordinary actions.
  - I recommend (2) for plugins/rollouts and (3) for the stores, with the PS functions kept for Windows. This costs about 3-4 weeks and doubles the number of places a profile-store bug can live.
- **Serial / keychain**: System.IO.Ports package (netstandard2.0 asset) plus a small `/sys` and `ioreg`/`system_profiler` reader for adapter names. Secrets: see section 2.5.
- **Effort (one developer, weeks)**: core split and csproj 1-2; PTY backend and ssh argv 2-3; serial/secrets/paths 2; terminal control 5-7; shell (ribbon, tabs, tree with drag and drop, themes, tooltips) 5-7; dialogs (connection editor, settings, credentials, import, snippets, broadcast, transfer, plugin, rollout) 8-12; PowerShell worker 2-4; accessibility 2-3; packaging/signing/CI 3-4; porting the 6.7k lines of tests 3-4. **Total roughly 33-48 weeks for parity. A usable "tabs, connect, scrollback, logging" is about 10-12 weeks.** These are my estimates, not measurements.
- **Risks**: pixel and feel parity with the current WinForms design is not achievable (Segoe icons and Consolas are absent on mac/Linux; use bundled SVG icons and a bundled mono font); text rendering speed in Avalonia needs a GlyphRun-based path to match the GDI batching; IME and wide-character behaviour; Avalonia custom-control accessibility; two UIs to maintain.
- **Size**: my estimates, unmeasured. Avalonia self-contained single-file, trimmed: roughly 40-60 MB. With the PowerShell SDK in-process: add 50-100 MB. Out-of-process worker: not counted if pwsh is a prerequisite.
- **Packaging**: macOS .app in a .dmg (create-dmg) and/or .pkg; Homebrew cask in your own tap; sign with Developer ID, notarize, staple. Linux: AppImage, .deb/.rpm (nfpm), Flatpak (sandbox must allow `--device=all` for /dev/tty*). Windows: keep the zip; add a winget "portable" manifest or MSIX (needs a signing certificate). Do not use Native AOT with the PowerShell SDK.
- **CI matrix**: ubuntu-24.04, ubuntu-24.04-arm, macos-26 (arm64), macos-15-intel (until fall 2027), windows-latest (PS 5.1 and 7, existing job), windows-11-arm.

### (b) Headless/TUI front end on PowerShell 7 over the same core

- **What it is**: a console client. Two levels: (i) pass-through, with stdin and stdout wired to the backend and a prefix key (Ctrl-A style) for break, send file, log toggle, quit; (ii) full TUI with tabs, which renders the emulator's screen to the host terminal.
- **Reused unchanged**: everything in Core except Render and ConPty, plus every .ps1 including plugins, rollouts, drivers and the whole non-UI PowerShell layer. This path hosts plugins naturally, because pwsh is the host.
- **Rewritten**: a PTY backend (about 300-500 lines), ssh argv building, the path and `$HOME` fixes, a secrets provider, a `Bootstrap` that loads a prebuilt DLL, and the TUI itself.
- **Effort**: (i) pass-through and headless automation on Linux/macOS 1-2 weeks, a first demo in days; (ii) TUI with tabs and a session picker 3-5 weeks; menus for settings, credentials, plugins, rollouts 6-8 weeks.
- **Risks**: it is a different product, not "the UI as it is". A nested emulator renders poorly over a remote terminal for DEC line drawing, 24-bit colour and mouse unless the host terminal is modern. Windows PowerShell 5.1 cannot run it (not an issue, as Windows keeps the GUI).
- **Packaging**: tar.gz, Homebrew formula, .deb. No signing or notarization is needed for a script plus a DLL that the user runs under their own pwsh. A notarized .pkg is needed only if the DLL is shipped as a downloaded binary that Gatekeeper quarantines (quarantine applies to browser downloads; it does not apply to `brew install` or `curl | tar`; knowledge, not verified).
- **Self-contained single-file**: a small `dotnet publish` console app of just the portable core (NativeAOT possible, about 10-20 MB my estimate) can replace pwsh for the pass-through mode. NativeAOT with `System.IO.Ports` and the reflection-using parts is unverified.

### (c) Electron / Tauri / web UI over the same core

- **What it is**: a .NET sidecar (core plus PowerShell worker) with a JSON/WebSocket protocol; the UI in HTML/TypeScript with xterm.js.
- **Reused**: the same as (a), minus the emulator: xterm.js replaces Vt and TerminalControl, so 2,706 lines of tested VT work and the DEC and box-drawing behaviour that has been verified against real switches would be duplicated or dropped. DeviceSession still needs the C# emulator for prompt and screen state, so both remain.
- **Rewritten**: the whole UI (about 6.1k C# plus 6.7k PS lines of UI), plus the IPC layer.
- **Effort**: 28-42 weeks to parity (estimate).
- **Pros**: web accessibility (ARIA) is mature; CSS can reproduce the theme.
- **Cons**: Electron adds roughly 100 MB or more (knowledge); Tauri uses the system WebView (WebKitGTK on Linux, WKWebView on macOS) with variable performance; a second language and toolchain (TypeScript, and Rust for Tauri); more signing surfaces on macOS (helper binaries need entitlements).
- **Verdict**: no advantage over (a) for this app, and a bigger rewrite.

### (d) WinForms through Mono or Wine

- Mono WinForms: the control paints with raw gdi32 P/Invoke (`ExtTextOut`, `CreateDIBSection`, `BitBlt`: TerminalControl.cs:70-130) and uses dwmapi, uxtheme, shcore and MSAA. Mono's System.Windows.Forms is a reimplementation on libgdiplus/X11 and is unmaintained in practice (my knowledge), and Microsoft's own page calls libgdiplus's quality "not viable". It would not give the Windows look.
- Wine: it could run the unchanged Windows app, but it needs ConPTY in Wine, Windows PowerShell 5.1 under Wine (fragile), COM-port mapping through dosdevices, and there is no notarization story. Not shippable. I did not test any of this.
- **Verdict**: reject both.

### 2.5 Secrets on macOS and Linux (replacing DPAPI, for any option)

The seam is two functions in Secrets.ps1 (Protect/Unprotect at :46 and :70) and the file `credentials.dat`.

- Recommended design: one random 256-bit master key held in the OS store, and every secret in `credentials.dat` encrypted with AES-GCM under it. This avoids one keychain item and one permission prompt per secret.
  - macOS: the key goes in the login Keychain. The `security` CLI is simple, but `add-generic-password -w` puts the secret in argv, where other processes can read it; calling Security.framework (`SecItemAdd`) through P/Invoke avoids that but is more code. Either way the access decision is tied to the signing identity (Microsoft Learn), so sign consistently.
  - Linux: `secret-tool store` reads the secret from stdin; it needs libsecret and a running Secret Service. Without one (headless server, WSL, a bare window manager), fall back to a passphrase-derived key or a 0600 key file, and say plainly that this is weaker.
- Do not use the cross-platform NuGet stores unless they pass review. They are small projects (see the facts above).
- `Test-PSTermDpapiAvailable` and the backing-store name must be explicit, so a profile folder copied between OSes shows "passwords need to be re-entered" instead of failing silently (the same rule as today when the DPAPI blob cannot be decrypted).

## 3. Can the C# 5 core be compiled by a modern SDK unchanged?

**Evidence (an actual compile).** With PowerShell 7.6.10's Roslyn (`Add-Type`, references taken from `$PSHOME\ref` plus System.IO.Ports.dll; output to the scratchpad):

| Source set | Result |
|---|---|
| Core without Render, Interop, ConPtyBackend, HostKeyProbe (19 files) | one error: TerminalSession.cs:162 names `ConPtyBackend` |
| Core without Render, Interop, ConPtyBackend (20 files) | one error: HostKeyProbe.cs:57 needs `SshLaunchOptions` (defined in ConPtyBackend.cs) |
| Core without Render only (22 files, includes ConPty.cs and ConPtyBackend.cs) | **compiled OK, 143 KB DLL** |

My probe ran Roslyn at its default language level. I also passed `/langversion:5` and it still reported OK, but I did not verify that Add-Type honoured the option.

So:

- C# 5 source compiles under a modern compiler, because C# 5 is a subset of later versions. A csproj can pin `<LangVersion>5</LangVersion>`; I did not test an SDK build, because only runtimes (6.0, 8.0), no SDK, are installed here.
- What breaks is only references: `System.Windows.Forms`, `System.Drawing` and `Accessibility.dll` (all of Render), and the 2 seam spots above. Everything else (Registry, System.IO.Ports) is available from packages on netstandard2.0 (`Microsoft.Win32.Registry`, `System.IO.Ports` both list netstandard2.0 assets as far as I could see; the registry package I did not check).
- PS 5.1 compatibility is unaffected if the same sources are still what `Add-Type` compiles on Windows.

### Proposed seam

**PSTerm.Core (portable, netstandard2.0, namespaces unchanged)**
- Vt\*, Io\*, Automation\* (HostKeyProbe, Watchers included), TerminalSession.cs, Backends\ITerminalBackend.cs, TelnetBackend.cs, SerialBackend.cs.
- New: `IPtyLauncher` or `IPtyBackend` with a `ProcessPtyBackend` base. `SshLaunchOptions` and the argv builder move here, returning `List<string>` (the Windows `Quote()` join stays in the Windows part). `TerminalSession.cs:162` becomes `_backend is IPtyBackend`. HostKeyProbe uses `PlatformTools.FindSsh()`, `/dev/null` instead of `NUL`, and `ssh-keygen` without `.exe`.
- New: `PosixPtyBackend` (openpty/forkpty, `TIOCSWINSZ`) and `SerialPortWatcher` friendly names by platform (registry on Windows, sysfs/ioreg elsewhere).

**PSTerm.Windows (stays an Add-Type compile on Windows; the Windows UI is untouched)**
- Render\* (all 11 files), Interop\ConPty.cs, Backends\ConPtyBackend.cs, `ConPtyCommands` (quoting and System32 lookup).
- Namespaces stay `PSTerm.Render`, `PSTerm.Backends`, `PSTerm.Interop`, so PowerShell code that says `[PSTerm.Backends.ConPtyBackend]` keeps working.

**Build mechanics**
- Bootstrap.ps1 compiles `Core` (portable) and `Windows` as two assemblies on Windows, or one assembly, as the cache key already separates fx and core editions. Edge: `PSTerm.Vt.Color` vs `System.Drawing.Color`, handled today with aliases (Palette.cs:15-25; TerminalControl.cs:25-36). With two assemblies this stays valid.
- On macOS/Linux, ship a prebuilt `PSTerm.Core.dll` from CI. Compiling at first run through pwsh's Roslyn also works (my probe), but needs reference assemblies at `$PSHOME\ref`; I did not verify that this folder exists in Linux/macOS pwsh packages, so do not rely on it.
- The Windows rule "C# 5 and ASCII only" still holds for the Windows-compiled part, so the portable part needs it as well. With one pinned LangVersion the rule is enforced by the compiler, not by a comment.

PowerShell-level changes (all must stay valid on 5.1 and 7):
- Use `[System.IO.Path]::Combine` or `Join-Path` with a single segment per call, instead of backslash literals.
- `$IsLinux`/`$IsMacOS` do not exist on Windows PowerShell 5.1, and with `Set-StrictMode -Version Latest` (set in Bootstrap.ps1 and most files) referencing them is an error. Use `[System.Environment]::OSVersion.Platform` or `$PSVersionTable.Platform` guarded with `Test-Path variable:`.
- A `Get-PSTermDataRoot` function (`PSTERM_HOME`, else the install folder on Windows, `~/.config/psterm` or `~/Library/Application Support/PSTerm` elsewhere).

## 4. Recommendation (one path) and staged plan

**Path: split the portable core first, deliver a headless/console client on pwsh 7 for Linux and macOS, then build an Avalonia front end on the same core only if the demand is there.** This is option (b) as stage 1-2 and option (a) as stage 3. The reasons:

- The portable part (7,825 lines of C# and about 5,900 lines of PS) delivers what network engineers on Linux and macOS need most: serial/SSH/Telnet consoles, logging, XMODEM, plugins, rollouts, safe apply, backups. It works on jump hosts and CI.
- Stage 1 costs days to two weeks, and nothing on Windows changes.
- An Avalonia UI is a 10-week-plus rewrite with a design that cannot match pixel for pixel; deciding that late, with a working core and real users, is cheaper than deciding it now.

### Stage 0 - seam (2-4 days)
1. New `src\Core.Portable` project file(s) (csproj, netstandard2.0, `LangVersion 5`) compiling the portable file list; no moves of files, so the Windows Add-Type path keeps compiling the same files.
2. Pull `SshLaunchOptions` out of ConPtyBackend.cs; change TerminalSession.cs:162 to an interface check; add the 3 HostKeyProbe tweaks.
3. CI job: `dotnet build` of the portable project on ubuntu and macOS; keep the Windows job untouched.

### Stage 1 - demo on Linux (about 1 week; a first demo within days)
1. `PosixPtyBackend` (own P/Invoke over openpty and a small native or posix_spawn launcher, or an evaluated NuGet package) running `ssh` with argv; `/bin/bash` local shells.
2. A `psterm` console tool: `psterm ssh admin@host`, `psterm telnet host 2004`, `psterm serial /dev/ttyUSB0 -b 9600`. Pass-through mode, prefix key menu (break, XMODEM send/receive, log on/off, quit), session logging.
3. pwsh path: `Connect-PSTermDevice`, `Invoke-PSTermCommand`, the plugin host and rollouts on Linux. This needs a PS bootstrap that loads the DLL (no WinForms), the path fixes, and a stub for secrets (an environment variable or an unencrypted 0600 file, clearly labelled as a development stage).
4. Test on Linux with the existing fake switch over a pty pair or socat; real serial hardware (an FTDI/CP210x adapter and the two Catalysts) on a Linux box.

### Stage 2 - macOS and real secrets (2-4 weeks)
- macOS pty and serial (`/dev/cu.*`), the Keychain-backed master key and the Linux Secret Service key, XDG/Application Support data directories.
- Prebuilt DLLs per RID from CI; a Homebrew formula/tap and a .deb. Sign and notarize a .pkg only if a binary is shipped (Developer ID, allow-jit unless NativeAOT).
- `SendBreak` correctness check on real hardware (see Q1, serial limits).

### Stage 3 - decision gate, then Avalonia (10-12 weeks to a usable app; 33-48 for parity)
Only if there are users who need a GUI on macOS/Linux. Build the terminal control first (it is the risk), then tabs and the connection editor. Host plugins out-of-process in pwsh (see option (a)). Re-use the Core.Portable DLL.

## 5. What would not work, and what I could not verify

Would not work, or will not look the same:
- The Windows UI cannot run on macOS or Linux. In particular, pixel-identical rendering is impossible (no Segoe icon font, no Consolas, no DWM title bars, no GDI).
- "Copy the folder and run PSTerm.cmd" has no equivalent: there is no in-box compiler or in-box pwsh on macOS/Linux. A prebuilt DLL and a pwsh install (or a published binary) are required.
- The `ssh -t -t` plus `StrictHostKeyChecking` behaviour is the platform's own OpenSSH; its feature set differs by version and distribution, and legacy algorithms may be compiled out.
- Serial: `SendBreak` duration, DTR/RTS combinations with hardware flow control, and adapter names need real hardware tests; macOS needs `/dev/cu.*`; Linux needs group rights.
- PNG topology export (System.Drawing) is Windows-only until replaced (SVG still works).
- MSAA-based accessibility tests do not transfer; a screen-reader review per platform is needed.
- Windows PowerShell 5.1 does not exist elsewhere, so the "both editions" CI matrix is Windows-only; Linux and macOS test only PS 7.

Not verified:
- Any SDK-based `dotnet build` (no SDK installed; I only used PowerShell 7.6.10's Roslyn).
- Whether `$PSHOME\ref` exists in Linux/macOS pwsh packages (needed only for first-run compile).
- How PowerShell file cmdlets and `Join-Path` treat backslashes on Unix.
- The maturity, licences and fork-safety of the PTY NuGet packages (Porta.Pty, Ghostflyby.Pty, MiniPty); posix_spawn controlling-terminal behaviour.
- Whether `Microsoft.PowerShell.SDK` can be trimmed or single-file published today; all size figures (Avalonia, PowerShell SDK, Electron, NativeAOT) are estimates.
- Avalonia accessibility claims beyond the vendor's blog; Avalonia text rendering performance for a terminal; Avalonia's licence (I believe MIT, did not check).
- The exact macOS 14 runner retirement date (two sources differ), whether arm64 Linux/Windows runners are free for public repos, the Apple Developer Program fee, Mono's current maintenance state and Wine ConPTY support.
- All effort estimates are mine, for one developer who knows the code; they carry no measurement.

## Sources

- https://avaloniaui.net/blog/avalonia-12
- https://docs.avaloniaui.net/docs/avalonia12-breaking-changes
- https://learn.microsoft.com/en-us/powershell/scripting/install/powershell-support-lifecycle
- https://devblogs.microsoft.com/powershell/announcing-powershell-7-6/
- https://learn.microsoft.com/en-us/dotnet/core/deploying/macos
- https://learn.microsoft.com/en-us/dotnet/core/compatibility/core-libraries/6.0/system-drawing-common-windows-only
- https://github.com/dotnet/runtime (System.IO.Ports: SerialPort.Unix.cs, SerialStream.Unix.cs)
- https://learn.microsoft.com/en-us/powershell/scripting/dev-cross-plat/choosing-the-right-nuget-package
- https://www.nuget.org/packages/Porta.Pty , https://www.nuget.org/packages/Ghostflyby.Pty , https://www.nuget.org/packages/Devlooped.CredentialManager
- https://docs.github.com/en/actions/reference/runners/github-hosted-runners
- https://github.blog/changelog/2025-09-19-github-actions-macos-13-runner-image-is-closing-down/
