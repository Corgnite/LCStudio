#!/usr/bin/env python3
"""Add DeezAgent (the in-app AI agent overlay) to an LC Studio IPA.

Builds DeezAgentInject.framework from a local DeezAgent source folder with the Theos toolchain
(arm64, like LiveContainer itself), puts it in LiveContainer.app/Frameworks and appends it to
LCStudioBundledAgents so TweakLoader loads it into every guest app next to the LCStudio agent.
The LCStudio agent then registers its RPC surface as DeezAgent's `lcstudio` tool.

DeezAgent's source is not part of this repository; point --src at your copy.

usage: add_deezagent.py IN.ipa OUT.ipa [--src DIR] [--framework PREBUILT_BINARY]
"""
import argparse
import glob
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import zipfile

FW = "DeezAgentInject.framework"
REL = f"Frameworks/{FW}/DeezAgentInject"


def build(src: str, out: str) -> str:
    theos = os.environ.get("THEOS", os.path.expanduser("~/theos"))
    tc = os.path.join(theos, "toolchain/linux/iphone/bin")
    sdks = sorted(glob.glob(os.path.join(theos, "sdks/iPhoneOS1[5-9]*.sdk")))
    if not sdks:
        sys.exit("no iPhoneOS SDK in $THEOS/sdks")
    sdk = os.environ.get("SDK", sdks[0])
    objs = []
    os.makedirs(out, exist_ok=True)
    for f in sorted(glob.glob(os.path.join(src, "*.m"))):
        o = os.path.join(out, os.path.basename(f)[:-2] + ".o")
        subprocess.run([f"{tc}/clang", "-target", "arm64-apple-ios14.0", "-isysroot", sdk, "-fobjc-arc", "-fmodules", "-O2", "-g0",
                        "-Wno-unused-function", "-Wno-unguarded-availability-new", "-fvisibility=hidden", "-I", src, "-c", f, "-o", o],
                       check=True)
        objs.append(o)
    binary = os.path.join(out, "DeezAgentInject")
    subprocess.run([f"{tc}/clang", "-target", "arm64-apple-ios14.0", "-isysroot", sdk, "-dynamiclib", "-fobjc-arc",
                    "-install_name", f"@rpath/{FW}/DeezAgentInject", "-framework", "UIKit", "-framework", "Foundation",
                    "-framework", "JavaScriptCore", "-framework", "Security", "-framework", "QuartzCore", "-framework", "CoreGraphics",
                    "-lsqlite3", *objs, "-o", binary], check=True)
    subprocess.run([f"{tc}/ldid", "-S", binary], check=True)
    return binary


def version_of(src: str) -> str:
    try:
        for line in open(os.path.join(src, "DIShared.h")):
            if line.startswith("#define DI_VERSION"):
                return line.split('"')[1]
    except OSError:
        pass
    return "1.0"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ipa")
    ap.add_argument("out")
    ap.add_argument("--src", default=os.path.expanduser("~/Claude/DeezSigner/Vendor/DeezAgent"))
    ap.add_argument("--framework", help="prebuilt DeezAgentInject binary (skip building)")
    a = ap.parse_args()
    tmp = tempfile.mkdtemp()
    binary = a.framework or build(a.src, os.path.join(tmp, "build"))
    with zipfile.ZipFile(a.ipa) as z:
        z.extractall(os.path.join(tmp, "x"))
    apps = glob.glob(os.path.join(tmp, "x", "Payload", "*.app"))
    if len(apps) != 1:
        sys.exit("expected one Payload/*.app")
    app = apps[0]
    fw = os.path.join(app, "Frameworks", FW)
    shutil.rmtree(fw, ignore_errors=True)
    os.makedirs(fw)
    shutil.copy(binary, os.path.join(fw, "DeezAgentInject"))
    ver = version_of(a.src)
    with open(os.path.join(fw, "Info.plist"), "wb") as f:
        plistlib.dump({"CFBundleExecutable": "DeezAgentInject", "CFBundleIdentifier": "com.deezmods.deezagentinject",
                       "CFBundleName": "DeezAgentInject", "CFBundlePackageType": "FMWK", "CFBundleShortVersionString": ver,
                       "CFBundleVersion": ver, "CFBundleSupportedPlatforms": ["iPhoneOS"], "MinimumOSVersion": "14.0"}, f)
    ip = os.path.join(app, "Info.plist")
    with open(ip, "rb") as f:
        info = plistlib.load(f)
    agents = [x for x in info.get("LCStudioBundledAgents", ["Frameworks/LCStudio.dylib"]) if x != REL]
    info["LCStudioBundledAgents"] = agents + [REL]
    info["LCStudioDeezAgentVersion"] = ver
    with open(ip, "wb") as f:
        plistlib.dump(info, f)
    if os.path.exists(a.out):
        os.remove(a.out)
    root = os.path.join(tmp, "x")
    with zipfile.ZipFile(a.out, "w", zipfile.ZIP_DEFLATED) as z:
        for d, _dirs, files in os.walk(root):
            for fn in files:
                p = os.path.join(d, fn)
                rel = os.path.relpath(p, root)
                if os.path.islink(p):
                    zi = zipfile.ZipInfo(rel)
                    zi.external_attr = 0o120777 << 16
                    z.writestr(zi, os.readlink(p))
                else:
                    z.write(p, rel)
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"{a.out}: added DeezAgent {ver} ({REL}); bundled agents = {info['LCStudioBundledAgents']}")


if __name__ == "__main__":
    main()
