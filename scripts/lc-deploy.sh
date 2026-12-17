#!/usr/bin/env bash
# Push LCStudio / mods / guest apps into LiveContainer over USB (or Wi-Fi paired usbmuxd) with
# libimobiledevice's afcclient (house_arrest VendContainer — works for SideStore-signed apps).
#
#   lc-deploy.sh status                     list Tweaks + Applications + agent reports
#   lc-deploy.sh tweak  [DYLIB] [FOLDER]    install agent (default build/LCStudio.dylib) into Tweaks/[FOLDER]
#                                           (root of Tweaks = loaded into every guest app)
#   lc-deploy.sh mod    DYLIB [FOLDER]      install a generated mod dylib
#   lc-deploy.sh app    APP.ipa|APP.app     copy a guest app into Documents/Applications
#   lc-deploy.sh rm-tweak NAME [FOLDER]     remove a tweak file
#   lc-deploy.sh reports [OUTDIR]           pull Documents/LCStudio from every guest data container
# Env: LC_BUNDLE (default: auto-detect com.kdt.livecontainer*), UDID
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
UDIDARG=${UDID:+-u $UDID}
detect() {
  if [ -n "${LC_BUNDLE:-}" ]; then echo "$LC_BUNDLE"; return; fi
  for b in $(ls ~/.cache/libimobiledevice/icons 2>/dev/null | sed -n 's/^\(com\.kdt\.livecontainer[^ ]*\)\.png$/\1/p') com.kdt.livecontainer; do
    if afcclient $UDIDARG --container "$b" ls /Documents >/dev/null 2>&1; then echo "$b"; return; fi
  done
  echo "LiveContainer not found; set LC_BUNDLE=<its bundle id> (SideStore appends your team id)" >&2; exit 1
}
LC=$(detect)
afc() { afcclient $UDIDARG --container "$LC" -- "$@"; }
cmd=${1:-status}; shift || true
case "$cmd" in
  status)
    echo "LiveContainer: $LC"
    echo "Tweaks:"; afc ls /Documents/Tweaks | sed 's/^/  /'
    echo "Applications:"; afc ls /Documents/Applications | sed 's/^/  /'
    for d in $(afc ls /Documents/Data/Application 2>/dev/null); do
      if afc ls "/Documents/Data/Application/$d/Documents/LCStudio" >/dev/null 2>&1; then
        echo "agent data: Data/Application/$d/Documents/LCStudio"
      fi
    done ;;
  tweak|mod)
    src=${1:-$ROOT/agent/build/LCStudio.dylib}; folder=${2:-}
    [ -f "$src" ] || { echo "no $src (run make -C agent)" >&2; exit 1; }
    dest=/Documents/Tweaks${folder:+/$folder}
    [ -n "$folder" ] && afc mkdir "$dest" >/dev/null 2>&1 || true
    afc put -f "$src" "$dest/$(basename "$src")"
    echo "installed $(basename "$src") -> $LC:$dest (LiveContainer re-signs it before the next launch)" ;;
  rm-tweak)
    afc rm "/Documents/Tweaks${2:+/$2}/$1" ;;
  app)
    src=$(realpath "$1"); tmp=$(mktemp -d)
    if [[ "$src" == *.ipa ]]; then (cd "$tmp" && unzip -q "$src"); app=$(ls -d "$tmp"/Payload/*.app); else app=$src; fi
    name=$(basename "$app")
    afc put -rf "$app" "/Documents/Applications/$name"
    rm -rf "$tmp"
    echo "copied $name -> $LC:/Documents/Applications (open LiveContainer; if it is not listed, import the .ipa with + instead)" ;;
  reports)
    out=${1:-$ROOT/cache/device-reports}; mkdir -p "$out"
    for d in $(afc ls /Documents/Data/Application 2>/dev/null); do
      p="/Documents/Data/Application/$d/Documents/LCStudio"
      if afc ls "$p" >/dev/null 2>&1; then mkdir -p "$out/$d"; afc get -rf "$p" "$out/$d/" >/dev/null && echo "$out/$d"; fi
    done ;;
  *) sed -n '2,15p' "$0"; exit 1 ;;
esac
