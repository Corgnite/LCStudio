# LiveContainer Studio (LCStudio)

A jailbreak-replacement **mod development rig for stock iPhones**, built on
[LiveContainer](https://github.com/LiveContainer/LiveContainer). Reverse-engineer an app, build a
mod, test it live, and carry the mod across app updates — from a Linux laptop, no Xcode, no root.

```
 Linux laptop (lcstudio)                         iPhone (stock) — LiveContainer
 ┌──────────────────────────────┐   JSON-RPC    ┌───────────────────────────────────────┐
 │ offline: Mach-O/ObjC parser, │◄────────────► │ guest app process                     │
 │ diff, signatures, hook       │ LAN / USB /   │  ├─ TweakLoader → LCStudio.dylib      │
 │ re-discovery, mod codegen    │ file mailbox  │  │   (agent: introspect, scan, trace, │
 │ git workspace = truth        │               │  │    hook, call, patch, fingerprint) │
 └──────────────────────────────┘               │  └─ YourMod.dylib (generated)         │
                                                └───────────────────────────────────────┘
```

| Part | Where | What |
|---|---|---|
| **Agent** `LCStudio.dylib` | `agent/` (ObjC/C + arm64 asm) | Loaded into every guest app by TweakLoader. Fingerprints the guest binary, serves JSON-RPC, never touches anything until asked. |
| **Laptop package** `lcstudio` | `lcstudio/` (pure Python, no deps) | CLI + REPL + client; offline Mach-O analysis, diff, hook tables, signature re-discovery, mod generation. |
| **Pipeline** | `.github/workflows/build.yml`, `codemagic.yaml`, `scripts/lc-deploy.sh` | CI builds everything on macOS runners; deploy pushes dylibs/apps into LiveContainer over USB. |

## Quick start

```bash
# laptop
pip install -e .            # or just: python3 -m lcstudio ...
make -C agent               # Linux needs Theos (~/theos); or download LCStudio.dylib from CI
scripts/lc-deploy.sh tweak  # copies the agent into LiveContainer/Documents/Tweaks (global)
```

Open LiveContainer, launch any guest app. The first launch shows an alert with the address and
token (also in the app's `Documents/LCStudio/config.json`). Then:

```bash
lcstudio connect usb --token <token>      # or: connect 192.168.1.23 --token <token>
lcstudio info                             # identity, sha256, code_sha256, JIT, images
lcstudio classlist --image main           # every ObjC class in the guest executable
lcstudio methods Player
lcstudio trace '-[Player takeHit:]'       # streams calls as JSON lines (args, return, self)
lcstudio call '+[NSProcessInfo processInfo]'
lcstudio repl
```

Mod lifecycle (works fully offline):

```bash
lcstudio init mymods && cd mymods
lcstudio hooks init Game-1.0.ipa
lcstudio hooks add god_mode '-[Player takeHit:]'
lcstudio hooks add dmg 0x1000075a8            # stored as a masked signature + fingerprint, not an offset
lcstudio hooks gen                            # mods/GameMod/GameMod.m + build.sh
# ... game updates ...
lcstudio diff Game-1.0.ipa Game-1.1.ipa --hooks apps/<bundle>/hooks.json
lcstudio hooks update Game-1.1.ipa            # re-discovers every hook, commits the new table
lcstudio hooks gen --force
```

`examples/demo-offline.sh` runs this whole flow on the bundled DemoGame fixtures; `docs/DEMO.md`
does it on a phone.

## Design rules

1. **No hardcoded offsets.** Hooks are resolved by ObjC runtime name, symbol, or masked AOB
   signature (ARM64 branch/ADRP/page-offset immediates wildcarded at bit level). Generated mods
   resolve at load time; RVAs only appear in comments and in derived "resolved" records.
2. **Version-aware everywhere.** Every report carries `uuid`, `sha256` (file slice) and
   `code_sha256` (SHA-256 over the `__TEXT` section contents). `code_sha256` is the version key: it
   is identical in the IPA, on disk after LiveContainer patches/re-signs the app, and in live
   memory — the file hash is not. The agent emits `version_changed` when the build changes.
3. **Machine-readable.** Every RPC result, CLI output, diff and update report is JSON.
4. **Linux-only workflow.** Static analysis, diff, re-discovery and codegen need nothing but Python;
   building dylibs uses Theos on Linux or CI.

## What makes it robust

- **Works without JIT** (the normal case on iOS 26+): ObjC hooks/traces use `_objc_msgForward` +
  `forwardInvocation:` (any signature), C functions are traced/overridden by **import rebinding**
  through 64 pre-assembled trampolines in the agent's own signed `__TEXT`. With JIT, the same
  trampolines are installed inline via `MSHookFunction`. Patches to code report `needs_jit`
  instead of crashing.
- **Can't crash the game by reading:** memory access goes through `vm_read_overwrite`; writes
  check region protections; code pages are refused unless JIT is on; patches verify the expected
  original bytes.
- **Crash-loop guards** in the agent and in generated mods (3 launches that don't survive → off,
  `safe_mode` file to disable mods without deleting them).
- **Re-discovery cascade:** ObjC/symbol → unique signature → signature hits disambiguated by
  context → fuzzy match on anchors (referenced strings, selectors, imported calls, class refs),
  instruction-shape similarity and neighbouring functions. Every hook gets a status: `unchanged`,
  `moved`, `resolved`, `renamed`, `relocated_fuzzy`, `prototype_changed` (ObjC type encoding
  changed → your C prototype is wrong), `ambiguous`, `vanished`.
- **Three transports:** TCP on the LAN, **usbmux** (USB or Wi-Fi-paired — no Local Network
  permission needed), and a file **mailbox** in `Documents/LCStudio/mailbox` for anything that can
  sync files.
- **Token auth** on by default (loopback/USB trusted), max-client limit, per-feature switches
  (`allow_write`, `allow_patch`, `allow_call`) in `config.json`.
- **`lcstudio pull`** downloads the exact decrypted binary the app is running and proves it by
  hash, so analysis never runs on the wrong build. `hooks check-device` verifies a table against
  the live process.
- Fixtures cover **classic dyld_info and chained-fixup** binaries, relative method lists, stripped
  symbols; the agent's C core is unit-tested natively and cross-checked against the Python
  implementation; the decoder is cross-checked against capstone.

## Non-goals

No root, no other processes, no system daemons or SpringBoard hooks, no debugger attach, and **no
online/multiplayer cheating** — use it on your own apps and offline single-player games.

## Docs

- `docs/INSTALL.md` — LiveContainer + SideStore, signing, JIT options, deploying over USB
- `docs/PROTOCOL.md` — every RPC method and event
- `docs/HOOKS.md` — hook table format, statuses, generated mod runtime
- `docs/DEMO.md` — end-to-end demo on a phone

## License

AGPL-3.0-or-later (same family as LiveContainer, AGPL-3.0). See `LICENSE`.
