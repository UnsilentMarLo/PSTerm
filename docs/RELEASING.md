# Making a release

The version is one line in `src\version.txt` (for example `2.0.0`). The build, the About box, the installation check
(`PSTerm.ps1 -NoWindow`), the macOS and Linux app and the release workflow all read it.

## Steps

1. Change `src\version.txt` (and `ModuleVersion` in `PSTerm.psd1`).
2. Write what is new in `docs\release-notes\<version>.md`, for example `docs\release-notes\2.1.0.md`. It becomes the
   text of the release, and PSTerm's update window shows it as it is, without rendering Markdown: use plain headings and
   `-` lists, and indent a command by four spaces.
3. Commit.
4. Tag the commit with the same number and push the tag:
   ```powershell
   git tag v2.0.0
   git push origin v2.0.0
   ```
5. `.github\workflows\release.yml` then checks that the tag equals `src\version.txt` and that the notes file is there,
   builds the macOS packages (Apple Silicon and Intel) and the Linux package (x64), runs the tests on both PowerShell
   editions, builds the Windows package (`build\Build.ps1 -Zip`), writes one `SHA256SUMS` over all of them, and creates
   a GitHub Release with the notes and these files:

   - `PSTerm-<version>.zip` (Windows)
   - `PSTerm-<version>-macos-arm64.zip` and `PSTerm-<version>-macos-x64.zip`
   - `PSTerm-<version>-linux-x64.tar.gz`
   - `SHA256SUMS`

   The release is published once, with everything. If a check or one of the builds fails, nothing is published.

The workflow that runs is the one in the tagged commit. A release that is already published keeps its text: change that
on its page on GitHub.

By hand, the same thing is `.\build\Build.ps1 -Zip` (the package is `dist\PSTerm.zip`).

## Installed copies see it

PSTerm asks GitHub for the **latest published release** (not a draft or pre-release) and offers it when its number is
higher than its own. It installs only from the package of its system (the names above) checked against `SHA256SUMS`, so
keep those names. Until a first release exists, nobody is offered anything.

## macOS: not notarized

The Mac app is signed ad hoc only. A copy downloaded with a browser is stopped by macOS at its first start: the user
allows it once under *System Settings > Privacy & Security > Open Anyway*. Updates installed by PSTerm itself are not
stopped. Removing that first prompt needs an Apple Developer ID: sign with it and notarize in the `macos` job.

## What a user does with the zip

Unzip anywhere and run `PSTerm.cmd`, or where `cmd` is disabled `powershell -ExecutionPolicy Bypass -File .\PSTerm.ps1`
once (after that `PSTerm.lnk`, which PSTerm makes). Check the download against `SHA256SUMS`:
`(Get-FileHash .\PSTerm-2.0.0.zip).Hash` must equal the first column of the line for that file.

Windows marks a downloaded zip (Mark of the Web) and so the scripts inside. `PSTerm.cmd` starts PowerShell with
`-ExecutionPolicy Bypass`, which is why they run anyway; `Unblock-File` on the zip before unzipping, or unzipping with a tool
that does not pass the mark on, avoids the SmartScreen prompt for the individual files.

## Known limits

- The build only pre-compiles the native core for the PowerShell edition that ran it. The package works on both: the other
  edition compiles it on first start (a few seconds, the compiler is part of Windows).
- Nothing is signed. `build\Sign-PSTerm.ps1` signs the scripts when a code-signing certificate is available; an unsigned
  PowerShell tool that starts a hidden PowerShell is the kind of thing virus scanners sometimes flag. If a scanner does,
  send the zip to the scanner's false-positive form (Microsoft: https://www.microsoft.com/en-us/wdsi/filesubmission) and
  link the release. Signing the scripts does not remove the SmartScreen warning for the zip itself; that reputation builds
  with downloads.
- **winget is not set up, deliberately.** A winget portable package installs a *link* to one file in a Links folder, and
  `PSTerm.cmd` finds `PSTerm.ps1` next to itself (`%~dp0`), which through a link is the Links folder, not the install. It
  needs an `.exe` launcher that resolves its own real location (what `-Exe` in the build makes with the ps2exe module)
  before a manifest is worth submitting. Do that first, then write the manifest with `InstallerType: zip`,
  `NestedInstallerType: portable` and `winget validate`.
