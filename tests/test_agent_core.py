# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-checks the device agent's portable C core (agent/src/lcs_core.c) against the Python
implementation, by running agent/tests/core_cli.c natively on the fixture binaries."""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from lcstudio import arm64, sig
from lcstudio.ipa import open_binary

ROOT = os.path.join(os.path.dirname(__file__), "..")
FX = os.path.join(ROOT, "fixtures", "demogame")
CLI = os.path.join(ROOT, "agent", "build", "core_cli")


def _sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def build_cli():
    if os.path.exists(CLI):
        return CLI
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        return None
    os.makedirs(os.path.dirname(CLI), exist_ok=True)
    r = subprocess.run([cc, "-O1", "-Wall", "-o", CLI, os.path.join(ROOT, "agent", "tests", "core_cli.c"),
                        os.path.join(ROOT, "agent", "src", "lcs_core.c")], capture_output=True, text=True)
    return CLI if r.returncode == 0 else None


class TestAgentCore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cli = build_cli()
        if not cls.cli:
            raise unittest.SkipTest("no host C compiler")
        cls.tmp = tempfile.mkdtemp()
        for v in ("v1", "v2"):
            b = open_binary(os.path.join(FX, v, "DemoGame.ipa"))
            with open(os.path.join(cls.tmp, v), "wb") as f:
                f.write(b.macho.data)

    def run_cli(self, *a):
        r = subprocess.run([self.cli, *a], capture_output=True, text=True, check=True)
        return r.stdout

    def test_sha256(self):
        p = os.path.join(FX, "v1", "DemoGame.sym")
        self.assertEqual(self.run_cli("sha", p).strip(), _sha(p))

    def test_image_parse_matches_python(self):
        for v in ("v1", "v2"):
            for path in (os.path.join(self.tmp, v), os.path.join(FX, v, "DemoGame.sym")):
                j = json.loads(self.run_cli("map", path))
                m = open_binary(path).macho
                self.assertEqual(j["uuid"], m.uuid)
                self.assertEqual(j["code_sha256"], m.code_sha256(), path)
                self.assertEqual([m.base + x for x in j["function_starts"]], m.function_starts())
                py = {k: v_ - m.base for k, v_ in m.exports().items()}
                self.assertEqual({n: a for n, a, _k in j["exports"]}, py)
                syms = {s.name: s.addr - m.base for s in m.symbols() if s.kind != "import"}
                self.assertEqual({n: a for n, a, _k in j["symbols"]}, syms)

    def test_scan_matches_python(self):
        v1 = open_binary(os.path.join(FX, "v1", "DemoGame.sym")).macho
        t = v1.defined_symbols()
        for name in ("_compute_damage", "-[Player takeHit:]"):
            s = sig.make_signature(v1, t[name])
            hits = json.loads(self.run_cli("scan", os.path.join(FX, "v1", "DemoGame.sym"), s["bytes"], s["mask"]))
            self.assertEqual([v1.base + h for h in hits], [t[name] - s["offset"]])
        # text pattern with wildcards
        hits = json.loads(self.run_cli("scan", os.path.join(self.tmp, "v2"), "FD 7B ?? A9"))
        py = sig.scan_macho(open_binary(os.path.join(FX, "v2", "DemoGame.ipa")).macho, sig.Pattern.parse("FD 7B ?? A9"))
        self.assertEqual(len(hits), len(py))

    def test_decode_matches_python(self):
        m = open_binary(os.path.join(FX, "v2", "DemoGame.ipa")).macho
        t = m.text_section()
        code = m.read(t.addr, min(t.size, 4096))
        words = code.hex()
        res = json.loads(self.run_cli("decode", words, hex(t.addr)))
        py = arm64.analyze(code, t.addr)
        self.assertEqual(len(res), len(py))
        for c, p in zip(res, py):
            self.assertEqual(c["kind"], p.kind, hex(p.addr))
            self.assertEqual(c["mask"], p.mask, hex(p.addr))
            if p.target is not None:
                self.assertEqual(c["target"], p.target, hex(p.addr))

    def test_bad_patterns_rejected(self):
        for bad in ("ZZ", "", "F"):
            r = subprocess.run([self.cli, "scan", os.path.join(self.tmp, "v1"), bad], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, bad)


if __name__ == "__main__":
    unittest.main()
