# SPDX-License-Identifier: AGPL-3.0-or-later
"""Load the main executable (or a named framework/dylib) from an .ipa, .app dir, or raw Mach-O."""
from __future__ import annotations

import os
import plistlib
import posixpath
import zipfile
from dataclasses import dataclass
from typing import Dict, List, Optional

from .macho import MachO, MachOError, load


@dataclass
class Binary:
    macho: MachO
    path: str               # source file (ipa/app/binary)
    member: str             # path inside the bundle
    info: Dict              # Info.plist (may be {})
    images: List[str]       # other Mach-O members in the bundle

    @property
    def bundle_id(self) -> Optional[str]:
        return self.info.get("CFBundleIdentifier")

    @property
    def version(self) -> Optional[str]:
        v = self.info.get("CFBundleShortVersionString")
        b = self.info.get("CFBundleVersion")
        if v and b and b != v:
            return f"{v} ({b})"
        return v or b

    def identity(self) -> Dict:
        m = self.macho
        return {"bundle_id": self.bundle_id, "name": self.info.get("CFBundleDisplayName") or self.info.get("CFBundleName"),
                "version": self.version, "image": self.member, "arch": m.arch, "uuid": m.uuid,
                "sha256": m.sha256(), "code_sha256": m.code_sha256(), "encrypted": m.is_encrypted}


def _is_macho(head: bytes) -> bool:
    return head[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")


def open_binary(path: str, image: Optional[str] = None, arch: Optional[str] = None) -> Binary:
    """path: .ipa / .app dir / Mach-O. image: executable name or bundle-relative path of a
    framework binary (e.g. 'Frameworks/UnityFramework.framework/UnityFramework')."""
    if os.path.isdir(path):
        return _open_app_dir(path, image, arch)
    with open(path, "rb") as f:
        head = f.read(4)
    if _is_macho(head):
        with open(path, "rb") as f:
            data = f.read()
        return Binary(load(data, arch), path, os.path.basename(path), {}, [])
    if zipfile.is_zipfile(path):
        return _open_ipa(path, image, arch)
    raise MachOError(f"{path}: not an ipa, .app or Mach-O")


def _open_ipa(path: str, image: Optional[str], arch: Optional[str]) -> Binary:
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        apps = sorted({n.split("/")[1] for n in names if n.startswith("Payload/") and n.count("/") >= 2
                       and n.split("/")[1].endswith(".app")})
        if not apps:
            raise MachOError(f"{path}: no Payload/*.app")
        app = f"Payload/{apps[0]}/"
        info = {}
        if app + "Info.plist" in names:
            info = plistlib.loads(z.read(app + "Info.plist"))
        exe = info.get("CFBundleExecutable") or apps[0][:-4]
        images = []
        for n in names:
            if not n.startswith(app) or n.endswith("/"):
                continue
            rel = n[len(app):]
            base = posixpath.basename(rel)
            if rel.endswith(".dylib") or (".framework/" in rel and base == posixpath.basename(rel.split(".framework/")[0])) \
                    or rel == exe:
                images.append(rel)
        member = image or exe
        if member not in [n[len(app):] for n in names if n.startswith(app)]:
            cand = [i for i in images if posixpath.basename(i) == member or i.startswith(member)]
            if not cand:
                raise MachOError(f"{path}: no image {member!r}; have {images[:20]}")
            member = cand[0]
        data = z.read(app + member)
    return Binary(load(data, arch), path, member, info, images)


def _open_app_dir(path: str, image: Optional[str], arch: Optional[str]) -> Binary:
    info = {}
    ip = os.path.join(path, "Info.plist")
    if os.path.exists(ip):
        with open(ip, "rb") as f:
            info = plistlib.load(f)
    exe = info.get("CFBundleExecutable") or os.path.splitext(os.path.basename(path.rstrip("/")))[0]
    member = image or exe
    full = os.path.join(path, member)
    if not os.path.exists(full):
        raise MachOError(f"{path}: no image {member!r}")
    with open(full, "rb") as f:
        data = f.read()
    images = []
    for root, _dirs, files in os.walk(path):
        for fn in files:
            p = os.path.join(root, fn)
            try:
                with open(p, "rb") as f:
                    if _is_macho(f.read(4)):
                        images.append(os.path.relpath(p, path))
            except OSError:
                pass
    return Binary(load(data, arch), path, member, info, sorted(images))
