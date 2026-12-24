#!/bin/sh
# Builds "dist/Rever Browser.app" and a .dmg of it.
#
#   scripts/package-macos.sh           the release build (a full Servo compile the first time)
#   scripts/package-macos.sh --debug   the debug build, to check the bundle quickly
#
# The app is signed ad hoc: it runs on this Mac, and on another one after the user
# allows it in System Settings. A Developer ID signature and notarization are not done here.
#
# SIGN_IDENTITY="Developer ID Application: ..." signs with that identity instead of ad hoc.
set -eu
cd "$(dirname "$0")/.."

profile=release
if [ "${1:-}" = "--debug" ]; then
  profile=debug
  cargo build -p rever -p revb
else
  # rustc writes the path of every source file into the program, and with it the account name
  # of this machine. The names below take the place of the folders, the last match counts.
  # Crash messages keep the file and the line.
  sep=$(printf '\037')
  remap="--remap-path-prefix=$HOME=/home"
  remap="$remap$sep--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
  remap="$remap$sep--remap-path-prefix=$(pwd -P)=/rever"
  CARGO_ENCODED_RUSTFLAGS="$remap" cargo build -p rever -p revb --release
  for program in rever revb; do
    if LC_ALL=C grep -qaF "$HOME/" "target/release/$program"; then
      echo "package-macos: target/release/$program contains paths of $HOME" >&2
      exit 1
    fi
  done
fi

name="Rever Browser"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
app="dist/$name.app"
binary="$app/Contents/MacOS/rever"

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$app/Contents/Frameworks"
cp "target/$profile/rever" "$binary"
cp resources/icon.icns "$app/Contents/Resources/icon.icns"
# License notices travel with the app.
cp LICENSE NOTICE "$app/Contents/Resources/"
cp "target/$profile/revb" "$app/Contents/MacOS/revb"
if [ -f THIRD_PARTY_LICENSES.html ]; then
  cp THIRD_PARTY_LICENSES.html "$app/Contents/Resources/"
fi
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>$name</string>
  <key>CFBundleDisplayName</key><string>$name</string>
  <key>CFBundleIdentifier</key><string>io.greekr4.reverbrowser</string>
  <key>CFBundleExecutable</key><string>rever</string>
  <key>CFBundleIconFile</key><string>icon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

# Libraries from Homebrew (dav1d) are not on another Mac: they travel inside the app.
otool -L "$binary" | awk 'NR > 1 { print $1 }' | grep -v -e '^/System/' -e '^/usr/lib/' |
  while read -r library; do
    file=$(basename "$library")
    cp "$library" "$app/Contents/Frameworks/$file"
    chmod u+w "$app/Contents/Frameworks/$file"
    install_name_tool -id "@executable_path/../Frameworks/$file" "$app/Contents/Frameworks/$file"
    install_name_tool -change "$library" "@executable_path/../Frameworks/$file" "$binary"
    # One level is carried; a library that needs another one outside the system stops here.
    if otool -L "$app/Contents/Frameworks/$file" | awk 'NR > 2 { print $1 }' |
      grep -v -e '^/System/' -e '^/usr/lib/' -e '^@'; then
      echo "package-macos: $file needs the libraries above, which are not bundled" >&2
      exit 1
    fi
  done

# The old SDK on the build machine makes macOS draw the old, small window buttons.
if vtool=$(xcrun --find vtool 2>/dev/null); then
  minos=$("$vtool" -show-build "$binary" | awk '
    $1 == "minos" { minos = $2 }
    $1 == "sdk" {
      split($2, sdk, ".")
      if (sdk[1] < 26 || (sdk[1] == 26 && sdk[2] < 2)) print minos
    }')
  if [ -n "$minos" ]; then
    "$vtool" -set-build-version macos "$minos" 26.2 -replace -output "$binary" "$binary"
  fi
else
  echo "package-macos: vtool not found, skipping SDK stamp" >&2
fi

# Changing the load paths broke the signatures; Apple Silicon runs nothing unsigned.
# The hardened runtime (--options runtime) blocks JIT, so the JS engine needs the
# entitlements; sign before the dmg is built so it carries the signed app.
identity="${SIGN_IDENTITY:--}"
entitlements=resources/rever.entitlements
if [ "$identity" = "-" ]; then
  # An ad hoc signature has no Team ID, so library validation would refuse the bundled
  # libdav1d and the app would die at launch. Developer ID signing keeps the file as is.
  entitlements=$(mktemp -t rever-entitlements)
  # Removed on any exit, so a failed codesign under set -e leaves no copy behind.
  trap 'rm -f "$entitlements"' EXIT
  cp resources/rever.entitlements "$entitlements"
  /usr/libexec/PlistBuddy -c "Add :com.apple.security.cs.disable-library-validation bool true" "$entitlements"
fi
codesign --force --deep --options runtime \
  --entitlements "$entitlements" \
  --sign "$identity" "$app"

dmg="dist/rever-browser-$version-$(uname -m).dmg"
rm -f "$dmg"
hdiutil create -quiet -volname "$name" -srcfolder "$app" -format UDZO "$dmg"
echo "$app"
echo "$dmg ($(du -h "$dmg" | cut -f1))"
