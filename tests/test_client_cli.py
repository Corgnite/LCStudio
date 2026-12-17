# SPDX-License-Identifier: AGPL-3.0-or-later
"""Client transports against the mock agent, the CLI workspace flow end to end, and codegen
compilation (when the Theos/Xcode toolchain is present)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

from lcstudio.client import Client, RPCError, TransportError
from tests.mock_agent import MockAgent

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FX = os.path.join(ROOT, "fixtures", "demogame")


class TestClient(unittest.TestCase):
    def setUp(self):
        self.agent = MockAgent(token="secret")

    def tearDown(self):
        self.agent.close()

    def test_auth_and_call(self):
        c = Client(f"127.0.0.1:{self.agent.port}", token="secret")
        self.assertTrue(c.hello["auth_required"])
        self.assertEqual(c.call("info")["identity"]["bundle_id"], "dev.lcstudio.demogame")
        self.assertEqual(c.call("echo", {"x": [1, 2]}), {"x": [1, 2]})
        with self.assertRaises(RPCError) as e:
            c.call("nope")
        self.assertEqual(e.exception.code, -32601)
        c.close()

    def test_missing_or_bad_token(self):
        with self.assertRaises(TransportError):
            Client(f"127.0.0.1:{self.agent.port}", token="")
        with self.assertRaises(RPCError):
            Client(f"127.0.0.1:{self.agent.port}", token="wrong")

    def test_streamed_events(self):
        c = Client(f"127.0.0.1:{self.agent.port}", token="secret")
        c.call("trace", {"target": "-[Player takeHit:]"})
        evs = [e for e in c.events(timeout=2) if e.get("type") == "trace"]
        self.assertEqual([e["args"] for e in evs], [[0], [1], [2]])
        c.close()

    def test_unreachable(self):
        with self.assertRaises(TransportError):
            Client("127.0.0.1:1", token="x", timeout=1)

    def test_mailbox(self):
        d = tempfile.mkdtemp()
        stop = threading.Event()
        t = threading.Thread(target=self.agent.serve_mailbox, args=(d, stop), daemon=True)
        t.start()
        try:
            c = Client(f"mailbox:{d}", token="secret")
            self.assertEqual(c.call("info", timeout=5)["identity"]["version"], "1.0")
            bad = Client(f"mailbox:{d}", token="nope")
            with self.assertRaises(RPCError):
                bad.call("info", timeout=5)
        finally:
            stop.set()


def lcs(*args, cwd, env=None):
    r = subprocess.run([sys.executable, "-m", "lcstudio", *args], cwd=cwd, capture_output=True, text=True,
                       env={**os.environ, "PYTHONPATH": ROOT, **(env or {})})
    try:
        return r.returncode, json.loads(r.stdout)
    except ValueError:
        raise AssertionError(f"non-JSON output for {args}: {r.stdout}\n{r.stderr}")


class TestCLIWorkflow(unittest.TestCase):
    def test_end_to_end(self):
        ws = tempfile.mkdtemp()
        env = {"LCSTUDIO_CACHE": os.path.join(ws, ".idx"), "XDG_CONFIG_HOME": os.path.join(ws, ".cfg"),
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        v1, v2 = os.path.join(FX, "v1", "DemoGame.ipa"), os.path.join(FX, "v2", "DemoGame.ipa")
        self.assertEqual(lcs("init", ws, cwd=ws, env=env)[0], 0)
        rc, r = lcs("hooks", "init", v1, cwd=ws, env=env)
        self.assertEqual(rc, 0, r)
        # address of compute_damage found by signature from the unstripped build (a user would get it from disasm)
        sym = json.loads(subprocess.run([sys.executable, "-m", "lcstudio", "sig", os.path.join(FX, "v1", "DemoGame.sym"), "_compute_damage"],
                                        capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ROOT, **env}).stdout)
        for args in (("ammo", "-[Weapon consumeAmmo:]"), ("damage", sym["addr"]), ("coins", "-[Player addCoins:]")):
            rc, r = lcs("hooks", "add", *args, cwd=ws, env=env)
            self.assertEqual(rc, 0, r)
        rc, r = lcs("diff", v1, v2, "--hooks", "apps/dev.lcstudio.demogame/hooks.json", "-o", "d.json", cwd=ws, env=env)
        self.assertEqual(rc, 0, r)
        self.assertEqual(r["summary"]["hooks_need_review"], ["coins"])
        rc, r = lcs("hooks", "update", v2, cwd=ws, env=env)
        self.assertEqual(rc, 0, r)
        self.assertEqual(r["counts"], {"resolved": 1, "moved": 1, "prototype_changed": 1})
        self.assertTrue(r["commit"])
        rc, r = lcs("hooks", "gen", cwd=ws, env=env)
        self.assertEqual(rc, 0, r)
        log = subprocess.run(["git", "log", "--oneline"], cwd=ws, capture_output=True, text=True).stdout
        self.assertIn("hooks: update 1.0 -> 1.1", log)
        self.assertIn("mods: generate", log)
        src = open(os.path.join(ws, "mods", "DemoGameMod", "DemoGameMod.m")).read()
        self.assertIn("long long a0", src)            # prototype follows the new type encoding
        self.assertNotIn("0x1000", src.split("// ----")[0] + "".join(l for l in src.splitlines() if not l.strip().startswith("//")))
        # compile it when a toolchain is available
        theos = os.environ.get("THEOS", os.path.expanduser("~/theos"))
        if shutil.which("xcrun") or os.path.exists(os.path.join(theos, "toolchain/linux/iphone/bin/clang")):
            b = subprocess.run([os.path.join(ws, "mods", "DemoGameMod", "build.sh")], capture_output=True, text=True)
            self.assertEqual(b.returncode, 0, b.stderr)
            self.assertTrue(os.path.exists(os.path.join(ws, "mods", "DemoGameMod", "DemoGameMod.dylib")))


if __name__ == "__main__":
    unittest.main()
