#!/bin/bash
# Builds PSTerm for Linux (this machine's architecture, or the one given: x64, arm64) into
# dist/PSTerm-<version>-linux-<arch>.tar.gz, the version being the one in src/version.txt. Run it on Linux: the pseudo-terminal helper is C and is
# compiled with this machine's cc.
#
#   macos-linux/build-linux.sh            # this machine's architecture
#   macos-linux/build-linux.sh arm64
#
# Needs the .NET 10 SDK and a C compiler (build-essential). The result is self-contained: the
# machine it runs on needs no .NET, only what any desktop has (X11 or XWayland, fontconfig).
set -euo pipefail
cd "$(dirname "$0")"

if [ "$(uname -s)" != "Linux" ]; then
  echo "Run this on Linux: the pseudo-terminal helper is built with the local C compiler." >&2
  exit 2
fi

arch="${1:-$(uname -m)}"
case "$arch" in
  x64|x86_64)    rid=linux-x64;   arch=x64 ;;
  arm64|aarch64) rid=linux-arm64; arch=arm64 ;;
  *) echo "Unknown architecture '$arch' (use x64 or arm64)." >&2; exit 2 ;;
esac

dotnet=${DOTNET:-dotnet}
command -v "$dotnet" >/dev/null 2>&1 || dotnet="$HOME/.dotnet/dotnet"

version=$(tr -d '[:space:]' < ../src/version.txt)
publish="out/publish-$rid"
name="PSTerm-linux-$arch"
stage="out/$name"

rm -rf "$publish" "$stage"
"$dotnet" publish PSTerm.Desktop/PSTerm.Desktop.csproj -c Release -r "$rid" --self-contained true -o "$publish" -nologo -v q

mkdir -p "$stage" dist
cp -R "$publish/." "$stage/"
rm -f "$stage/"*.pdb
cp ../icon.png "$stage/psterm.png"
# The updater replaces only a folder that has this file.
echo "$version" > "$stage/package.txt"

# Adds PSTerm to the desktop's application menu for this user (no root needed).
cat > "$stage/install-menu-entry.sh" <<'SH'
#!/bin/sh
# Adds PSTerm to this user's application menu, pointing at this folder.
here="$(cd "$(dirname "$0")" && pwd)"
apps="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$apps"
cat > "$apps/psterm.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=PSTerm
Comment=SSH, Telnet and serial consoles
Exec="$here/PSTerm"
Icon=$here/psterm.png
Terminal=false
Categories=System;TerminalEmulator;Network;
EOF
echo "Added PSTerm to the application menu ($apps/psterm.desktop)."
SH
chmod +x "$stage/install-menu-entry.sh" "$stage/PSTerm"

package="dist/PSTerm-$version-linux-$arch.tar.gz"
tar -C out -czf "$package" "$name"
echo "Built $package ($rid, version $version)"
