#!/usr/bin/env bash
# Builds installable UIKit versions of DemoGame (v1 = 1.0, v2 = 1.1) for the on-device demo:
#   dist/DemoGame-1.0.ipa, dist/DemoGame-1.1.ipa  (unsigned; LiveContainer signs guest apps itself)
set -euo pipefail
cd "$(dirname "$0")"
TC=${THEOS:-$HOME/theos}/toolchain/linux/iphone/bin
CC=${CC:-$TC/clang}
SDK=${SDK:-$(ls -d ${THEOS:-$HOME/theos}/sdks/iPhoneOS1[5-9]*.sdk | sort -V | tail -1)}
LDID=${LDID:-$TC/ldid}
mkdir -p dist
for spec in "1.0 GAME_V1" "1.1 GAME_V2"; do
  set -- $spec; ver=$1; def=$2
  app=dist/build/Payload/DemoGame.app
  rm -rf dist/build && mkdir -p "$app"
  "$CC" -target arm64-apple-ios14.0 -isysroot "$SDK" -fobjc-arc -O2 -D$def -DGAME_UI \
        -o "$app/DemoGame" src/game.m src/ui.m -framework Foundation -framework UIKit -framework CoreGraphics
  "$LDID" -S "$app/DemoGame"
  cat > "$app/Info.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.lcstudio.demogame</string>
<key>CFBundleExecutable</key><string>DemoGame</string>
<key>CFBundleName</key><string>DemoGame</string>
<key>CFBundleDisplayName</key><string>DemoGame</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$ver</string>
<key>CFBundleVersion</key><string>$ver</string>
<key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array>
<key>MinimumOSVersion</key><string>14.0</string>
<key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array>
<key>UILaunchScreen</key><dict/>
<key>UIRequiredDeviceCapabilities</key><array><string>arm64</string></array>
</dict></plist>
PL
  (cd dist/build && rm -f ../DemoGame-$ver.ipa && zip -qrX ../DemoGame-$ver.ipa Payload)
done
rm -rf dist/build
ls -la dist
