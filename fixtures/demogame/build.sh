#!/usr/bin/env bash
# Builds fixtures/demogame/{v1,v2}/DemoGame.ipa (stripped, like an App Store build) plus
# unstripped copies (*.sym) used only as ground truth by the tests. Needs Theos' Linux toolchain
# (or Xcode: set CC/STRIP/SDK). Output is committed so tests run without a toolchain.
set -euo pipefail
cd "$(dirname "$0")"
TC=${THEOS:-$HOME/theos}/toolchain/linux/iphone/bin
CC=${CC:-$TC/clang}
STRIP=${STRIP:-$TC/strip}
SDK=${SDK:-${THEOS:-$HOME/theos}/sdks/iPhoneOS15.6.sdk}
build() { # ver define minos extra
  local v=$1 def=$2 minos=$3; shift 3
  rm -rf "$v"; mkdir -p "$v/Payload/DemoGame.app"
  "$CC" -target arm64-apple-ios$minos -isysroot "$SDK" -fobjc-arc -O2 -D$def "$@" \
        -o "$v/DemoGame.sym" src/game.m -framework Foundation
  cp "$v/DemoGame.sym" "$v/Payload/DemoGame.app/DemoGame"
  "$STRIP" "$v/Payload/DemoGame.app/DemoGame"
  local ver=$([ "$v" = v1 ] && echo 1.0 || echo 1.1)
  cat > "$v/Payload/DemoGame.app/Info.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.lcstudio.demogame</string>
<key>CFBundleExecutable</key><string>DemoGame</string>
<key>CFBundleName</key><string>DemoGame</string>
<key>CFBundleShortVersionString</key><string>$ver</string>
<key>CFBundleVersion</key><string>$ver</string>
<key>MinimumOSVersion</key><string>$minos</string>
</dict></plist>
PL
  (cd "$v" && rm -f DemoGame.ipa && TZ=UTC touch -t 202601010000 Payload/DemoGame.app/* && zip -qrX DemoGame.ipa Payload)
  rm -rf "$v/Payload"
}
build v1 GAME_V1 14.0                      # classic dyld_info binds (older Xcode style)
build v2 GAME_V2 15.0 -Wl,-fixup_chains    # chained fixups (current Xcode style)
ls -la v1 v2
