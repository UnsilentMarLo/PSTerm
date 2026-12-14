#!/bin/bash
# Builds PSTerm.app for this Mac (or the architecture given: arm64, x64) into dist/, and the release
# package dist/PSTerm-<version>-macos-<arch>.zip. The version is the one in src/version.txt.
#
#   macos-linux/build-app.sh            # this Mac's architecture
#   macos-linux/build-app.sh x64        # an Intel build
#
# Needs the .NET 10 SDK and the Xcode command line tools (clang, for the
# pseudo-terminal helper). The app is self-contained: the Mac it runs on needs
# nothing installed. It is signed ad hoc only, which is enough on the Mac that
# built it; a copy given to other Macs needs a Developer ID signature and
# notarization, or the user has to allow it under System Settings > Privacy & Security.
set -euo pipefail
cd "$(dirname "$0")"

arch="${1:-$(uname -m)}"
case "$arch" in
  arm64|aarch64) rid=osx-arm64 ;;
  x64|x86_64)    rid=osx-x64 ;;
  *) echo "Unknown architecture '$arch' (use arm64 or x64)." >&2; exit 2 ;;
esac

dotnet=${DOTNET:-dotnet}
command -v "$dotnet" >/dev/null 2>&1 || dotnet="$HOME/.dotnet/dotnet"

version=$(tr -d '[:space:]' < ../src/version.txt)
publish="out/publish-$rid"
app="dist/PSTerm.app"

rm -rf "$publish" "$app"
"$dotnet" publish PSTerm.Desktop/PSTerm.Desktop.csproj -c Release -r "$rid" --self-contained true -o "$publish" -nologo -v q

mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp -R "$publish/." "$app/Contents/MacOS/"
rm -f "$app/Contents/MacOS/"*.pdb
# PowerShell's modules are folders with dots in their names (Microsoft.PowerShell.Utility), which codesign
# takes for broken bundles inside Contents/MacOS. They live in Resources; PowerShell finds them through a link.
if [ -d "$app/Contents/MacOS/Modules" ]; then
  mv "$app/Contents/MacOS/Modules" "$app/Contents/Resources/Modules"
  ln -s ../Resources/Modules "$app/Contents/MacOS/Modules"
fi
find "$app/Contents/MacOS/runtimes" -type d -empty -delete 2>/dev/null || true

# The icon, from the same 1024 px PNG the Windows build uses.
iconset="out/PSTerm.iconset"
rm -rf "$iconset" && mkdir -p "$iconset"
for size in 16 32 128 256 512; do
  sips -z $size $size ../icon.png --out "$iconset/icon_${size}x${size}.png" >/dev/null
  sips -z $((size * 2)) $((size * 2)) ../icon.png --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/PSTerm.icns"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>PSTerm</string>
  <key>CFBundleDisplayName</key><string>PSTerm</string>
  <key>CFBundleIdentifier</key><string>io.github.psterm</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleExecutable</key><string>PSTerm</string>
  <key>CFBundleIconFile</key><string>PSTerm.icns</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$app" >/dev/null 2>&1 || echo "Ad-hoc signing failed; the app may not open on Apple Silicon." >&2
echo "Built $app ($rid, version $version)"

# The release package, as the updater expects it. ditto keeps the links and permissions inside the app.
package="dist/PSTerm-$version-macos-${rid#osx-}.zip"
rm -f "$package"
ditto -c -k --keepParent "$app" "$package"
echo "Built $package"
