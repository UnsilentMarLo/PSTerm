# Usability, wording and further ideas, 27 December 2026

Three reviews (wording, Windows screens, Mac/Linux screens rendered headless) and two research passes (interface rules,
further features). The clear faults are fixed in the working tree. What is left below needs a decision.

## Fixed

**Safety and data loss**
- Enter on an unknown host key trusted it (Windows and Mac). The safe answer is now the default.
- Enter in the Credentials and Snippets windows closed them and dropped what was typed. Unsaved edits are now asked about.
- A bad keep-alive, scrollback, delay or roll-over number was silently replaced, and a serial connection could be saved with no port.
- Ctrl+Shift+6, the Cisco stop key, jumped to tab 6 when six or more tabs were open (Windows).

**Usability**
- Windows: wrong editor page on a bad font size or color, reversed Tab order, lost muted and warning colors, cut-off
  text, faint check boxes, a first-start hint that was hidden, an unthemed box in the Layout menu, a command palette
  with no visible search box.
- Mac/Linux: underscores vanished from names, the NetBox window opened with its buttons cut off, placeholders were
  nearly invisible, several commands had no visible way in on Linux, button order was mixed.

**Wording**
- American English throughout; "check" instead of "tick".
- One word per thing: connection (saved), session (open), credential, snippet, toolbar, folder, group.
- "..." only where the command needs more input or a confirmation. Sentence case, except the macOS menu bar.
- Drop-downs show "UTF-8", "RTS/CTS" and so on instead of code names; stored values are unchanged.

No misspelled words were found.

## The open questions, now settled

| Question | What was done |
|---|---|
| Faint outlines in the light theme | darkened to about 3:1, both apps |
| Button order in Windows dialogs | action left, Cancel right everywhere (Mac keeps its own order) |
| Delete questions on the Mac accept Enter | left as is |
| Folder settings | now say they are defaults for the connections inside |
| Empty areas in one-field dialogs, snippet values, Broadcast | windows size to their content |
| Mac: Rollout's safety options below the fold | taller window |
| Mac: transfer window ignores Esc | left as is |
| Gaps in the command palette | left as is |

Also done: Windows contrast themes are followed, the toolbar's "..." menu shows what is on, and a serial port that
will not open says why in plain words.

## Further ideas, now built

| Idea | Built | Not verified |
|---|---|---|
| Connection notes | editor field, list tooltip, search and command palette | |
| Paced paste for Junos, RouterOS, VRP, FortiGate | prompts and error lines from vendor documentation | no real devices |
| Screen readers and passwords | Windows marks a password prompt as protected. Avalonia cannot, so the Mac does not | not tried with any screen reader |
| Announce new output | setting, off by default (Windows and macOS; Linux has no support) | not heard through a screen reader |
| `{folder}` in log paths | yes | |
| Host key per connection | checkbox, off by default | not tried against a real SSH server |
| Console adapter with no driver | warning on Windows | no faulty adapter to hand |
| FortiOS, AOS-CX, RouterOS and VRP drivers | read-only: backup and show commands, no changes | no real devices |
| LANCOM drivers (asked for afterwards): LCOS, LCOS LX, LCOS SX 4 and 5 | read-only; none for LCOS FX or SX 3 | no real devices |
| Scratchpad | in the Snippets menu and command palette | Cmd+Enter on a real Mac |
| Site handover report | a plugin: one HTML file, secrets masked | only simulated devices |

## Rules used

- Windows ellipsis and buttons: [menus](https://learn.microsoft.com/en-us/windows/win32/uxguide/cmd-menus),
  [command buttons](https://learn.microsoft.com/en-us/windows/win32/uxguide/ctrl-command-buttons). These pages are old.
- Apple: [menus](https://developer.apple.com/design/human-interface-guidelines/menus),
  [buttons](https://developer.apple.com/design/human-interface-guidelines/buttons).
- GNOME: [writing style](https://developer.gnome.org/hig/guidelines/writing-style.html).

## Not checked

- Nothing has been run on a real Mac or Linux desktop: the Mac app was rendered on Windows.
- No live device was used.
- Screens were looked at on one display scale, about 190 %.
- No screen reader, and no real Windows contrast theme.
