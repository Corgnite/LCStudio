#!/usr/bin/env bash
# End-to-end update demo with no device and no Xcode:
#   old game IPA -> hook table + mod -> game updates -> diff + hooks update -> regenerated mod
# Uses the committed DemoGame fixtures (v1 = 1.0, v2 = 1.1, stripped like App Store builds).
# Usage: examples/demo-offline.sh [WORKDIR]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WS=${1:-$(mktemp -d)}
export PYTHONPATH=$ROOT${PYTHONPATH:+:$PYTHONPATH}
L="python3 -m lcstudio --compact"
V1=$ROOT/fixtures/demogame/v1/DemoGame.ipa
V2=$ROOT/fixtures/demogame/v2/DemoGame.ipa
step() { printf '\n== %s\n' "$*"; }

step "1. workspace (git repo = source of truth)"
$L init "$WS"
cd "$WS"

step "2. hook table for the OLD build (1.0)"
$L hooks init "$V1"

step "3. hooks: two ObjC methods, one stripped C function (found earlier in a disassembler / via trace), one patch"
# In real life the address comes from `lcstudio trace`, Ghidra or `lcstudio sdisasm`. Here we take
# it from the unstripped build so the demo is reproducible; the hook itself is stored as a signature.
DMG=$($L sig "$ROOT/fixtures/demogame/v1/DemoGame.sym" _compute_damage | python3 -c 'import json,sys; print(json.load(sys.stdin)["addr"])')
CLAMP=$(python3 -c "print(hex($DMG + 4))")
$L hooks add infinite_ammo '-[Weapon consumeAmmo:]' --note "always succeed"
$L hooks add god_mode '-[Player takeHit:]' --note "ignore damage"
$L hooks add damage "$DMG" --note "compute_damage(base, armor, crit)"
$L hooks add no_min_damage "$CLAMP" --kind patch --patch 1F2003D5 --note "nop the d<1 clamp"
$L hooks add coins '-[Player addCoins:]'
$L hooks list

step "4. mod source for 1.0 (dynamic resolvers, no offsets)"
$L hooks gen --name DemoMod

step "5. the game updates to 1.1: diff old vs new (with hook impact)"
$L diff "$V1" "$V2" --hooks "apps/dev.lcstudio.demogame/hooks.json" -o "apps/dev.lcstudio.demogame/reports/diff-1.0-1.1.json"

step "6. re-discover every hook in 1.1 and commit the updated table"
$L hooks update "$V2" || true

step "7. regenerate the mod for 1.1"
$L hooks gen --name DemoMod --force

if [ -x "$WS/mods/DemoMod/build.sh" ] && { command -v xcrun >/dev/null || [ -x "${THEOS:-$HOME/theos}/toolchain/linux/iphone/bin/clang" ]; }; then
  step "8. compile the mod"
  "$WS/mods/DemoMod/build.sh"
fi

step "git history"
git -C "$WS" log --oneline
echo
echo "workspace: $WS"
