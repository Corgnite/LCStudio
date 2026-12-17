# SPDX-License-Identifier: AGPL-3.0-or-later
"""Git-backed workspace: the source of truth for signatures, hook tables, diff reports and mods.

    lcstudio.json                     workspace config (current app, devices are kept outside git)
    apps/<bundle_id>/hooks.json       hook table
    apps/<bundle_id>/builds.json      every binary seen (identity: version, uuid, code_sha256, sha256)
    apps/<bundle_id>/reports/*.json   diff / update / device-check reports
    mods/<Name>/                      generated + hand-edited mod sources
    cache/                            pulled/extracted binaries (git-ignored)
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from typing import Optional

CONFIG = "lcstudio.json"
GITIGNORE = "cache/\n*.ipa\n*.dylib\nbuild/\n__pycache__/\n"


def find_root(start: Optional[str] = None) -> Optional[str]:
    d = os.path.abspath(start or os.getcwd())
    while True:
        if os.path.exists(os.path.join(d, CONFIG)):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


class Workspace:
    def __init__(self, root: str):
        self.root = root
        with open(os.path.join(root, CONFIG)) as f:
            self.cfg = json.load(f)

    @classmethod
    def init(cls, root: str) -> "Workspace":
        os.makedirs(root, exist_ok=True)
        p = os.path.join(root, CONFIG)
        if not os.path.exists(p):
            with open(p, "w") as f:
                json.dump({"schema": 1, "current_app": None}, f, indent=2)
                f.write("\n")
        gi = os.path.join(root, ".gitignore")
        if not os.path.exists(gi):
            with open(gi, "w") as f:
                f.write(GITIGNORE)
        for d in ("apps", "mods", "cache"):
            os.makedirs(os.path.join(root, d), exist_ok=True)
        if shutil.which("git") and not os.path.exists(os.path.join(root, ".git")):
            subprocess.run(["git", "init", "-q"], cwd=root, check=False)
        ws = cls(root)
        ws.commit("lcstudio: init workspace")
        return ws

    @classmethod
    def find(cls, start: Optional[str] = None) -> Optional["Workspace"]:
        r = find_root(start)
        return cls(r) if r else None

    def save(self) -> None:
        with open(os.path.join(self.root, CONFIG), "w") as f:
            json.dump(self.cfg, f, indent=2)
            f.write("\n")

    # app paths --------------------------------------------------------------
    def app_dir(self, bundle_id: Optional[str] = None) -> str:
        bid = bundle_id or self.cfg.get("current_app")
        if not bid:
            raise ValueError("no app selected: run `lcstudio hooks init <binary>` first")
        d = os.path.join(self.root, "apps", bid)
        os.makedirs(os.path.join(d, "reports"), exist_ok=True)
        return d

    def table_path(self, bundle_id: Optional[str] = None) -> str:
        return os.path.join(self.app_dir(bundle_id), "hooks.json")

    def record_build(self, identity: dict) -> None:
        p = os.path.join(self.app_dir(identity.get("bundle_id")), "builds.json")
        builds = []
        if os.path.exists(p):
            with open(p) as f:
                builds = json.load(f)
        if not any(b.get("code_sha256") == identity.get("code_sha256") for b in builds):
            builds.append({**identity, "recorded": int(time.time())})
            with open(p, "w") as f:
                json.dump(builds, f, indent=2)
                f.write("\n")

    def write_report(self, name: str, data: dict, bundle_id: Optional[str] = None) -> str:
        p = os.path.join(self.app_dir(bundle_id), "reports", name)
        with open(p, "w") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        return p

    def cache_path(self, name: str) -> str:
        d = os.path.join(self.root, "cache")
        os.makedirs(d, exist_ok=True)
        return os.path.join(d, name)

    # git --------------------------------------------------------------------
    def commit(self, message: str) -> Optional[str]:
        if not os.path.exists(os.path.join(self.root, ".git")) or not shutil.which("git"):
            return None
        subprocess.run(["git", "add", "-A", "."], cwd=self.root, check=False, capture_output=True)
        r = subprocess.run(["git", "commit", "-q", "-m", message], cwd=self.root, check=False, capture_output=True, text=True)
        if r.returncode != 0:
            return None
        h = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=self.root, capture_output=True, text=True)
        return h.stdout.strip() or None


# devices (tokens) live outside the workspace so they never get committed ----------
def devices_path() -> str:
    d = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    p = os.path.join(d, "lcstudio")
    os.makedirs(p, exist_ok=True)
    return os.path.join(p, "devices.json")


def load_devices() -> dict:
    p = devices_path()
    if os.path.exists(p):
        with open(p) as f:
            return json.load(f)
    return {"default": None, "devices": {}}


def save_device(target: str, token: Optional[str], make_default: bool = True) -> None:
    d = load_devices()
    d["devices"][target] = {"token": token, "saved": int(time.time())}
    if make_default:
        d["default"] = target
    p = devices_path()
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=2)
