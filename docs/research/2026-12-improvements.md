# PSTerm 2.6.0: capability check and research (14 December 2026)

Three passes: the windows captured with made-up data in both themes, a check of the code for gaps and faults, and web
research on other terminals. Nothing in the program was changed by the research.

**Afterwards, the same day, on top of 2.7.0:** the faults in section 1, the items in section 2 and features 1 to 8 were
worked through in the order given here, and the documents in section 4 corrected. Of feature 7 only the SCP way was
built, not a TFTP server. The text below is the findings as they were.

How sure each item is: **[run]** reproduced by running the code, **[seen]** seen in a capture of the real window,
**[code]** read in the source, not run. Size: S small, M medium, L large.

## Summary

The November list is mostly done. What this round found is less about missing features and more about faults in
things that already exist. Seven of them can lose output, lock an account or answer a device's question by itself.
Fix those first, then the everyday UI, then add features.

## 1. Faults to fix first

| # | What happens | Proof | Size |
|---|---|---|---|
| 1 | **Commands "sent after connecting" are typed into the password prompt.** They go out after a short quiet, without looking for a prompt. With a saved password and a slow TACACS or RADIUS server they can arrive during the login. Can end in a locked account. (`src\Ui\Connections.ps1`, `Start-PSTermAutoInput`) | [run] against a local fake Telnet server: it sat at `Password:` and received both commands | S-M |
| 2 | **Paced paste answers questions.** A line ending in `]`, `?` or `:` counts as a prompt, so the next pasted line becomes the answer to `[confirm]` or `Destination filename?`. It also carries on after `% Invalid input`. (`src\Core\TerminalSession.cs`) | [code] | M |
| 3 | **Making the window narrower cuts off scrollback for good.** A 107-character line is 60 characters after narrowing and widening again. Split view, zoom and dragging the window all do this. | [run] | M |
| 4 | **Session logs damage umlauts** from devices that send Latin-1 or the OEM code page: the screen is right, the log is not. | [run] | S |
| 5 | **An SSH tab counts as connected as soon as `ssh.exe` starts.** The dot turns green before login, and a first connection that fails is retried, although the README says it never is. | [run] against a closed port | S-M |
| 6 | **Auto-reconnect gives up after 90 seconds of waiting**, less than a switch takes to reload. | [run] for the 90 s; reload time from experience | S |
| 7 | **Large lists are slow.** 5,000 connections take 31 s to load (almost all of it one line, `src\Profiles.ps1:264`). Each letter typed in the search box costs 0.7 s at 1,000 connections and 3 s at 5,000. | [run] | S-M |

## 2. Everyday UX and UI

| # | What is wrong | Proof | Size |
|---|---|---|---|
| 8 | A failed connection shows PowerShell's wrapper text ("Ausnahme beim Aufrufen von \"Connect\" mit 0 Argument(en)...") and no next step. | [seen] | S |
| 9 | **The session search is a dead end from the keyboard.** Enter, Down and Esc do nothing, no key jumps to it, and no hit is just a blank panel. | [seen], [code] | S |
| 10 | Disabled buttons are nearly invisible in Dark and look almost enabled in Light (Rollout, the buttons under the list). | [seen] | S-M |
| 11 | Drop-downs are taller than text boxes; editable ones draw their text at the top and highlight it in system blue; Broadcast's *Send* is taller than the box beside it. | [seen] | S-M |
| 12 | A refused SSH login looks like a normal disconnect. "exit code 255" stays in the status bar while you look at another, connected tab, and the window title can show a program path. | [seen] | S |
| 13 | The editor saves an empty form as a connection called "New connection". | [seen], [code] | S |
| 14 | The command palette finds nothing for "core sw" although `hq-core-sw01` exists, and lacks Broadcast, Snippets, Rollout, Duplicate, Edit and About. | [seen] | S |
| 15 | First start is bare: the hint in the connect box is hidden while it has focus, and the empty area offers nothing (New, Import, Scan, detected ports would fit there). | [seen] | S-M |
| 16 | At about 1270 units wide the toolbar overflows even when maximised (*Theme* is hidden). | [seen] | M |
| 17 | The connection editor and tool windows are not limited to the screen height and may not fit a laptop. | [code] | S |
| 18 | A greyed menu item never says why (the reason is set as a tooltip that is not shown). | [code] | S |

Smaller: the connect box should complete saved names; the menu has ten import entries in a row and no PuTTY `.reg`
one; F2 should edit a connection, not only folders; *Yes/No* questions could name the action; Find should search while
typing and show a count; long credential names are cut off; CSV import flattens `Headquarters/Core` into
`Headquarters-Core`.

## 3. Features worth building

In order of value for the work.

1. **Before/after change check** (M). Capture chosen show commands on chosen devices, repeat after the change, ignore
   uptimes and counters, report what differs per device. Builds on Run commands, TextFSM and config drift.
   [netamp](https://netamp.io/) offers this; several small tools exist only for it.
2. **Find and logs** (M). A find bar instead of a dialog, regex, match count, matches across wrapped lines (today they
   are missed [run]), "open this tab's log", save scrollback, start and stop logging on an open tab. Xshell moved to a
   find bar this month.
3. **Command marks in the scrollback** (M). The drivers already know the prompts: jump from command to command, copy one
   command's output, see when it ran. [Windows Terminal](https://learn.microsoft.com/en-us/windows/terminal/tutorials/shell-integration)
   needs the far end to cooperate, which network devices cannot, so this would be better than what others have.
4. **Terminal fidelity** (M). Clickable links, the bell (ignored today), wheel scrolling inside `less`, real colours in
   answer to colour queries, wide check marks and crosses, combining accents, the `REP` sequence.
5. **Serial controls** (S-M). Change the speed on an open tab, show CTS/DSR/CD, toggle DTR/RTS. The code exists but
   nothing calls it, although the README claims the status lines.
6. **Port forwarding fields** (M). Only possible today by typing ssh options.
7. **Getting images onto devices** (M). `scp -O` with a free-space check and MD5 verify, and/or the built-in TFTP server.
8. **Small ones** (S each): warn about zero-width characters and smart quotes in a paste; tell me when a background tab
   goes quiet or prints a given text; timestamps beside lines on screen
   ([asked for in Windows Terminal](https://github.com/microsoft/terminal/issues/9331)); highlight the selected text.

Still open from November and unchanged: `ssh://` and `telnet://` links with a single window, a diagnostics bundle,
a hash chain for the audit log.

**Mac and Linux** share the core, so faults 3 and 4 apply there too, and the terminal gaps matter more. It also lacks
renaming a tab, adding separator lines, PuTTY registry import and updating itself. Not built or run in this round.

*Since 2.7.0 the Mac and Linux app has separator lines, `.reg` import and updates itself; renaming a tab is still
missing. The new window features of this round (find bar, command marks, serial line menu, forwarding page, SCP copy,
line times, "tell me when") are in the Windows app only.*

## 4. Documents that are wrong

- README: says the Mac and Linux app has only the basics; it has nearly everything.
- README, *Your files elsewhere*: still says a running PSTerm saves its own list over the file. 2.6.0 changed that.
- README: claims modem status lines; "nine" plugins (there are ten); "three suites"; a failed first connection is never
  retried (not true for SSH, fault 5).
- ROADMAP: paced paste is "Off by default" (it is Auto). AUDIT: the test workflow "has not run yet".

## 5. Not worth building

RDP, VNC or web tabs; inline graphics; a built-in AI chat (it needs keys and sends device data out); an SFTP file
browser; tear-off tabs until someone asks. A read-only MCP endpoint for AI tools is something vendors are adding, but
no user requests for it turned up.

## Not checked

Real serial hardware and devices, the lab, the Mac and Linux app, mouse hover and drag and drop, the file transfer
window, running scan, plugin and rollout results, the update button, a real 190 percent display (rendered at that scale
on a 175 percent one). Demand evidence is thin where no reaction counts exist; Reddit and forums could not be read.
