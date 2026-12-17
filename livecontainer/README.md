# LC Studio — LiveContainer with the LCStudio agent built in

`build.sh` (macOS + Xcode, or CI) checks out upstream LiveContainer at `UPSTREAM_REF`, applies the
patches here and puts `LCStudio.dylib` into `LiveContainer.app/Frameworks`. TweakLoader then loads
the agent into every guest app, before any tweak, even when the Tweaks folder is empty. Because the
agent is part of the LiveContainer bundle it is signed together with LiveContainer and never needs
LiveContainer's runtime (JIT-less) signing.

Patches:
- `0001-load-lcstudio-agent.patch` — TweakLoader loads `Frameworks/LCStudio.dylib` unless the guest
  has `LCStudioDisabled` set or "Don't inject TweakLoader" is on. Load errors appear in the existing
  "Failed to load tweaks" alert.

Updating upstream: change `UPSTREAM_REF`, run `build.sh`; if a patch no longer applies, refresh it
against the new TweakLoader.m. Everything else in LiveContainer is unchanged.

The output IPA is unsigned. Sign it with the same certificate you import into LiveContainer's
JIT-less settings (guest apps must be signed by the same team as LiveContainer itself), e.g.
`scripts/sign-ipa.sh` with a developer .p12 + profile, or install it with iloader/SideStore.
