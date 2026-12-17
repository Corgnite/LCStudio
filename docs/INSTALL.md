# Install, signing, JIT

## 1. LiveContainer on a stock iPhone

Use the official LiveContainer (SideStore/AltStore source, or the `livecontainer` CI job here for
an unsigned build you sign yourself). LCStudio is a plain tweak, so it does **not** need a fork —
you keep receiving upstream LiveContainer updates.

- **SideStore + free Apple ID** (recommended): install LiveContainer from SideStore ("Keep App
  Extensions" on if you want multitasking). In LiveContainer settings, import the certificate from
  SideStore so it can sign guest apps and tweaks itself ("JIT-less mode").
- **Developer certificate (.p12 + profile)**: sign the LiveContainer IPA with it (ESign/KSign,
  DeezSigner, zsign) and import the same p12 into LiveContainer for JIT-less signing.
- **TrollStore** devices can install LiveContainer directly.

## 2. Put the agent in place

- Over USB from Linux (libimobiledevice `afcclient`, works for SideStore-signed apps):
  ```bash
  scripts/lc-deploy.sh tweak                      # Documents/Tweaks/LCStudio.dylib → every guest app
  scripts/lc-deploy.sh tweak agent/build/LCStudio.dylib LCStudio   # or only apps using folder "LCStudio"
  scripts/lc-deploy.sh status
  ```
- On the phone: LiveContainer → Tweaks → `+` → Import, pick `LCStudio.dylib` (from the CI
  artifact `LCStudio-tweak-*.zip`).

Root of `Tweaks` = loaded into every guest app; a subfolder = only apps whose *Tweak Folder*
setting points at it. LiveContainer signs changed tweaks automatically before launch.
`packaging/LCStudio.json` next to the dylib sets defaults for all apps; per-app overrides live in
the guest's `Documents/LCStudio/config.json`.

## 3. Connect

| route | command | notes |
|---|---|---|
| USB | `lcstudio connect usb --token T` | needs usbmuxd (or a Wi-Fi pairing via iloader/netmuxd); no Local Network prompt |
| LAN | `lcstudio connect 192.168.1.23 --token T` | phone and laptop on the same Wi-Fi; app in foreground |
| files | `lcstudio connect mailbox:/path/synced/to/Documents/LCStudio/mailbox` | anything that syncs the folder |

The token is printed in the first-launch alert ("Copy command") and stored in
`Documents/LCStudio/config.json`. Pull every guest's agent files over USB with
`scripts/lc-deploy.sh reports`.

## 4. JIT (optional)

Without JIT (the normal case, and on iOS 26+ even JIT does not bypass code signing):

| feature | no JIT | JIT |
|---|---|---|
| introspection, scan, read, data writes, `call`, ivars, instances | ✅ | ✅ |
| ObjC method hooks / traces (`objc_hook`, `trace '-[C s]'`) | ✅ (forwarding engine) | ✅ |
| C function trace/override | ✅ for calls through import tables (`mode: rebind`) | ✅ inline (`MSHookFunction`) |
| code patches (`patch`, `lcs_patch` in mods) | ❌ reports `needs_jit` | ✅ (non-TXM devices) |

JIT enablers: StikDebug / SideStore / JitStreamer (see LiveContainer docs). Multitasked guest apps
need an enabler that attaches by PID. `lcstudio info` shows `"jit": true/false`.

## 5. Mods

`lcstudio hooks gen` writes `mods/<Name>/<Name>.m`, `lcs_mod.h` and `build.sh` (Theos on Linux,
Xcode on macOS). Deploy with `scripts/lc-deploy.sh mod mods/<Name>/<Name>.dylib`. Each mod writes
`Documents/LCStudio/mods/<Name>.json` with the per-hook result (resolved via objc/symbol/aob,
`needs_jit`, `ambiguous`, …) and disables itself after 3 launches that crash early; create
`Documents/LCStudio/safe_mode` (or `lcstudio rpc safe_mode '{"enable":true}'`) to switch all mods
off without deleting them.

## 6. Recovering

- Agent disabled itself (crash loop): delete `Documents/LCStudio/launching`.
- Turn the agent off for one app: create `Documents/LCStudio/disabled`, or add the bundle id to
  `exclude` in `LCStudio.json`.
- Remove it everywhere: `scripts/lc-deploy.sh rm-tweak LCStudio.dylib`.
