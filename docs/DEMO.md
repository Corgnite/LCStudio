# End-to-end demo: mod a game, update the game, carry the mod over

Target: **DemoGame**, a tiny offline single-player UIKit game in `fixtures/demogame` (two builds:
1.0 and 1.1, where 1.1 shifts every address, adds a class, changes `-[Player addCoins:]` from
`int` to `long long`, removes `-[Player legacyBonus]`, renames an exported C function and changes
a function body).

## Offline (no phone)

```bash
examples/demo-offline.sh /tmp/demo
```

Creates a workspace, builds a hook table for 1.0 (two ObjC hooks, one stripped C function by
signature, one code patch, one ObjC hook that will change prototype), generates the mod, diffs
1.0→1.1, re-discovers every hook in 1.1 (`moved`/`resolved`/`prototype_changed`), commits, and
regenerates + compiles the mod. No offsets are typed anywhere after the first `hooks add`.

## On the phone

```bash
fixtures/demogame/build-ui.sh                       # dist/DemoGame-1.0.ipa, DemoGame-1.1.ipa
scripts/lc-deploy.sh tweak                          # agent into Tweaks/ (all guest apps)
scripts/lc-deploy.sh app fixtures/demogame/dist/DemoGame-1.0.ipa
```

Launch DemoGame from LiveContainer (keep it in the foreground), then:

```bash
lcstudio connect usb --token <token from the alert>
lcstudio info                                       # version 1.0, code_sha256, jit
lcstudio classlist --image main                     # DGAppDelegate, DGViewController, Player, Weapon
lcstudio methods Player
lcstudio trace '-[Player takeHit:]' --seconds 5     # live calls: args, return value, self
lcstudio instances Player --keep                    # -> "$1"
lcstudio getivar '$1' _health
lcstudio setivar '$1' _health 999                   # watch the HP counter
lcstudio hook '-[Weapon consumeAmmo:]' --action return --value true   # infinite ammo, no JIT
lcstudio pull -o DemoGame-1.0.bin                   # the exact binary that is running

lcstudio init ws && cd ws
lcstudio hooks init ../DemoGame-1.0.bin             # or the .ipa
lcstudio hooks add god_mode '-[Player takeHit:]'
lcstudio hooks add infinite_ammo '-[Weapon consumeAmmo:]'
lcstudio hooks gen --name DemoMod                   # edit new_god_mode/new_infinite_ammo bodies
mods/DemoMod/build.sh && ../scripts/lc-deploy.sh mod mods/DemoMod/DemoMod.dylib
lcstudio hooks check-device                         # table ↔ live process
```

Update the game:

```bash
../scripts/lc-deploy.sh app ../fixtures/demogame/dist/DemoGame-1.1.ipa
# relaunch: the agent records a version_changed event (lcstudio log)
lcstudio pull -o DemoGame-1.1.bin
lcstudio diff ../DemoGame-1.0.bin DemoGame-1.1.bin --hooks apps/dev.lcstudio.demogame/hooks.json
lcstudio hooks update DemoGame-1.1.bin              # new table, committed to git
lcstudio hooks gen --name DemoMod --force && mods/DemoMod/build.sh
lcstudio hooks check-device                         # ok: true
```
