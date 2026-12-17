#!/usr/bin/env bash
# Builds "LC Studio": upstream LiveContainer (pinned) + LCStudio agent built in.
#   - applies livecontainer/*.patch (TweakLoader loads Frameworks/LCStudio.dylib into every guest)
#   - copies the agent into LiveContainer.app/Frameworks so it is signed with LiveContainer itself
#     (no JIT-less signing needed for the agent; it loads even with an empty Tweaks folder)
#   - display name "LC Studio" so it can sit next to a stock LiveContainer
# Output: dist/LCStudio-LiveContainer-unsigned.ipa  (sign it with your certificate before installing)
# Needs macOS + Xcode. Usage: livecontainer/build.sh [AGENT_DYLIB]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
UPSTREAM=${LC_UPSTREAM:-https://github.com/LiveContainer/LiveContainer.git}
REF=${LC_REF:-$(cat "$HERE/UPSTREAM_REF")}
AGENT=$(realpath "${1:-$ROOT/agent/build/LCStudio.dylib}" 2>/dev/null || echo "${1:-$ROOT/agent/build/LCStudio.dylib}")
WORK=${WORK:-$ROOT/livecontainer/work}
OUT=$ROOT/livecontainer/dist
[ -f "$AGENT" ] || make -C "$ROOT/agent"
rm -rf "$WORK" && mkdir -p "$WORK" "$OUT"
git -C "$WORK" init -q src
git -C "$WORK/src" remote add origin "$UPSTREAM"
git -C "$WORK/src" fetch -q --depth 1 origin "$REF"
git -C "$WORK/src" checkout -q FETCH_HEAD
git -C "$WORK/src" submodule update -q --init --recursive --depth 1
for p in "$HERE"/*.patch; do git -C "$WORK/src" apply --whitespace=nowarn "$p"; echo "applied $(basename "$p")"; done
cd "$WORK/src"
set -o pipefail
xcodebuild archive -project LiveContainer.xcodeproj -scheme LiveContainer -archivePath "$WORK/archive" \
  -sdk iphoneos -arch arm64 -configuration Release \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" 2>&1 | tee "$WORK/xcodebuild.log" | grep -E "error:|warning: .*TweakLoader|ARCHIVE (SUCCEEDED|FAILED)" || true
grep -q "ARCHIVE SUCCEEDED" "$WORK/xcodebuild.log" || { tail -60 "$WORK/xcodebuild.log"; exit 1; }
APP=$(ls -d "$WORK"/archive.xcarchive/Products/Applications/*.app)
cp "$AGENT" "$APP/Frameworks/LCStudio.dylib"
PB=/usr/libexec/PlistBuddy
$PB -c "Set :CFBundleDisplayName LC Studio" "$APP/Info.plist"
$PB -c "Set :UIFileSharingEnabled true" "$APP/Info.plist" 2>/dev/null || $PB -c "Add :UIFileSharingEnabled bool true" "$APP/Info.plist"
$PB -c "Add :LCStudioAgentVersion string $(sed -n 's/.*LCS_AGENT_VERSION "\(.*\)"/\1/p' "$ROOT/agent/src/LCSAgent.h")" "$APP/Info.plist"
$PB -c "Add :LCStudioUpstreamRef string $REF" "$APP/Info.plist"
$PB -c "Add :LCStudioBundledAgents array" "$APP/Info.plist"
$PB -c "Add :LCStudioBundledAgents:0 string Frameworks/LCStudio.dylib" "$APP/Info.plist"
rm -rf "$WORK/Payload" && mkdir "$WORK/Payload" && cp -R "$APP" "$WORK/Payload/"
(cd "$WORK" && rm -f "$OUT/LCStudio-LiveContainer-unsigned.ipa" && zip -qry "$OUT/LCStudio-LiveContainer-unsigned.ipa" Payload)
ls -la "$OUT"
unzip -l "$OUT/LCStudio-LiveContainer-unsigned.ipa" | grep -E "LCStudio.dylib|TweakLoader.dylib|LiveProcess.appex/LiveProcess$|CydiaSubstrate$"
