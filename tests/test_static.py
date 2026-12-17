# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline analysis tests on the committed DemoGame fixtures (v1: classic binds, v2: chained fixups).
Ground truth comes from the unstripped *.sym builds; the analysis itself only sees stripped IPAs."""
import os
import struct
import unittest

from lcstudio import arm64, hooks, sig
from lcstudio.diff import diff_binaries
from lcstudio.ipa import open_binary
from lcstudio.objc import ObjCReader, parse_method_spec

HERE = os.path.dirname(__file__)
FX = os.path.join(HERE, "..", "fixtures", "demogame")
V1, V2 = os.path.join(FX, "v1", "DemoGame.ipa"), os.path.join(FX, "v2", "DemoGame.ipa")
os.environ.setdefault("LCSTUDIO_CACHE", os.path.join(HERE, ".cache"))


def truth(v):
    return open_binary(os.path.join(FX, v, "DemoGame.sym")).macho.defined_symbols()


class TestMachO(unittest.TestCase):
    def test_identity(self):
        for p, fixups, ver in ((V1, False, "1.0"), (V2, True, "1.1")):
            b = open_binary(p)
            self.assertEqual(b.bundle_id, "dev.lcstudio.demogame")
            self.assertEqual(b.version, ver)
            self.assertEqual(b.macho.arch, "arm64")
            self.assertEqual(b.macho.has_chained_fixups, fixups)
            self.assertFalse(b.macho.is_encrypted)
            self.assertEqual(len(b.identity()["code_sha256"]), 64)

    def test_code_sha_survives_strip_and_header_edits(self):
        # stripping and LiveContainer-style header edits must not change code_sha256
        stripped, full = open_binary(V2).macho, open_binary(os.path.join(FX, "v2", "DemoGame.sym")).macho
        self.assertNotEqual(stripped.sha256(), full.sha256())
        self.assertEqual(stripped.code_sha256(), full.code_sha256())
        data = bytearray(stripped.data)
        struct.pack_into("<I", data, 12, 6)          # MH_EXECUTE -> MH_DYLIB like LiveContainer
        from lcstudio.macho import MachO
        self.assertEqual(MachO(bytes(data)).code_sha256(), stripped.code_sha256())

    def test_function_starts_and_stubs(self):
        m = open_binary(V2).macho
        self.assertGreater(len(m.function_starts()), 15)
        names = set(m.stub_names().values())
        self.assertIn("_objc_msgSend", names)
        self.assertIn("_arc4random_uniform", names)

    def test_objc_both_fixup_styles(self):
        for p in (V1, V2):
            cs = ObjCReader(open_binary(p).macho).classes()
            self.assertIn("Player", cs)
            self.assertIn("Weapon", cs)
            self.assertEqual(cs["Player"].superclass, "NSObject")
            sels = {m.spec for m in cs["Weapon"].all_methods()}
            self.assertTrue({"-consumeAmmo:", "-damageAgainstArmor:crit:", "-ammo", "-setAmmo:"} <= sels)
            ivars = {i.name: i for i in cs["Player"].ivars}
            self.assertIn("_health", ivars)
            self.assertEqual(ivars["_health"].type, "i")
        self.assertIn("Telemetry", ObjCReader(open_binary(V2).macho).classes())
        tel = ObjCReader(open_binary(V2).macho).classes()["Telemetry"]
        self.assertEqual([m.spec for m in tel.class_methods], ["+ping:"])

    def test_objc_imps_match_symbols(self):
        for v, p in (("v1", V1), ("v2", V2)):
            t = truth(v)
            cs = ObjCReader(open_binary(p).macho).classes()
            for c in ("Player", "Weapon"):
                for m in cs[c].methods:
                    self.assertEqual(m.imp, t[f"-[{c} {m.name}]"], f"{v} -[{c} {m.name}]")

    def test_method_spec(self):
        self.assertEqual(parse_method_spec("-[Player takeHit:]"), ("Player", "takeHit:", False))
        self.assertEqual(parse_method_spec("+[Telemetry ping:]"), ("Telemetry", "ping:", True))
        self.assertEqual(parse_method_spec("Player +foo"), ("Player", "foo", True))


class TestArm64AndSig(unittest.TestCase):
    def test_decode_against_capstone(self):
        try:
            import capstone
        except ImportError:
            self.skipTest("capstone not installed")
        m = open_binary(V2).macho
        t = m.text_section()
        code = m.read(t.addr, t.size)
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        cs = {i.address: i for i in md.disasm(code, t.addr)}
        n = 0
        for ins in arm64.iter_insns(code, t.addr):
            c = cs.get(ins.addr)
            if not c:
                continue
            if ins.kind in ("b", "bl", "bcond", "cbz", "tbz", "adrp", "adr"):
                self.assertTrue(c.mnemonic.startswith(ins.kind[:1]) or c.mnemonic.startswith("c") or c.mnemonic.startswith("t"),
                                (hex(ins.addr), ins.kind, c.mnemonic))
                tgt = int(c.op_str.split("#")[-1], 16)
                self.assertEqual(tgt, ins.target, (hex(ins.addr), c.mnemonic, c.op_str))
                n += 1
        self.assertGreater(n, 30)

    def test_pattern_parse(self):
        p = sig.Pattern.parse("FD 7B ?? A9 9?")
        self.assertEqual(p.data, bytes([0xFD, 0x7B, 0, 0xA9, 0x90]))
        self.assertEqual(p.mask, bytes([0xFF, 0xFF, 0, 0xFF, 0xF0]))
        self.assertEqual(sig.Pattern.parse("fd7b").data, b"\xfd\x7b")
        with self.assertRaises(ValueError):
            sig.Pattern.parse("ZZ")

    def test_signature_unique_and_masked(self):
        b = open_binary(V1)
        t = truth("v1")
        for name in ("_compute_damage", "_apply_gravity", "-[Player takeHit:]"):
            s = sig.make_signature(b.macho, t[name])
            self.assertIsNotNone(s, name)
            self.assertEqual(sig.locate(b.macho, s), [t[name]])
            self.assertGreaterEqual(s["length"], sig.MIN_SIG)

    def test_branch_immediates_are_wildcarded(self):
        b = open_binary(V1)
        addr = truth("v1")["-[Weapon damageAgainstArmor:crit:]"]
        insns = arm64.analyze(b.macho.read(addr, 16), addr)
        kinds = [i.kind for i in insns]
        self.assertIn("b", kinds + ["bl"] if "bl" in kinds else kinds)
        for i in insns:
            if i.kind in ("b", "bl"):
                self.assertEqual(i.mask, 0xFC000000)


class TestHooks(unittest.TestCase):
    def make_table(self):
        v1 = open_binary(V1)
        t1 = truth("v1")
        t = hooks.new_table(v1)
        hooks.add_hook(t, v1, "ammo", {"objc": "-[Weapon consumeAmmo:]"})
        hooks.add_hook(t, v1, "coins", {"objc": "-[Player addCoins:]"})
        hooks.add_hook(t, v1, "bonus", {"objc": "-[Player legacyBonus]"})
        hooks.add_hook(t, v1, "damage", {"address": hex(t1["_compute_damage"])})
        hooks.add_hook(t, v1, "gravity", {"address": hex(t1["_apply_gravity"])})
        hooks.add_hook(t, v1, "ver", {"symbol": "_game_version"})
        hooks.add_hook(t, v1, "clamp", {"address": hex(t1["_compute_damage"] + 4)}, kind="patch", patch="1F2003D5")
        return t

    def test_add_never_stores_bare_offsets(self):
        t = self.make_table()
        for h in t["hooks"]:
            self.assertNotIn("address", h["target"], h["id"])
            self.assertTrue(h["signature"] or "objc" in h["target"], h["id"])

    def test_update_v1_to_v2(self):
        t = self.make_table()
        rep = hooks.update_table(t, open_binary(V2))
        t2 = truth("v2")
        st = {h["id"]: h for h in rep["hooks"]}
        self.assertEqual(st["ammo"]["status"], "resolved")
        self.assertEqual(int(st["ammo"]["new"], 16), t2["-[Weapon consumeAmmo:]"])
        self.assertEqual(st["coins"]["status"], "prototype_changed")
        self.assertEqual(st["coins"]["new_types"], "v24@0:8q16")
        self.assertEqual(st["bonus"]["status"], "vanished")
        self.assertEqual(st["damage"]["status"], "moved")
        self.assertEqual(int(st["damage"]["new"], 16), t2["_compute_damage"])
        self.assertEqual(int(st["gravity"]["new"], 16), t2["_apply_gravity"])
        self.assertEqual(st["ver"]["status"], "renamed")
        self.assertEqual(int(st["ver"]["new"], 16), t2["_game_build_version"])
        self.assertEqual(int(st["clamp"]["new"], 16), t2["_compute_damage"] + 4)
        self.assertEqual(set(rep["needs_review"]), {"coins", "bonus"})
        # table now tracks v2 and every surviving hook has a fresh unique signature there
        self.assertEqual(t["binary"]["version"], "1.1")
        m2 = open_binary(V2).macho
        for h in t["hooks"]:
            if h["resolved"]["addr"] and h["signature"]:
                self.assertEqual(sig.locate(m2, h["signature"]), [int(h["resolved"]["addr"], 16)], h["id"])

    def test_fuzzy_relocation_when_signature_breaks(self):
        t = self.make_table()
        g = next(h for h in t["hooks"] if h["id"] == "gravity")
        g["signature"]["bytes"] = "00" * (len(g["signature"]["bytes"]) // 2)   # simulate a broken signature
        g["signature"]["mask"] = "ff" * (len(g["signature"]["mask"]) // 2)
        rep = hooks.update_table(t, open_binary(V2))
        r = next(h for h in rep["hooks"] if h["id"] == "gravity")
        self.assertEqual(r["status"], "relocated_fuzzy")
        self.assertEqual(int(r["new"], 16), truth("v2")["_apply_gravity"])
        self.assertGreater(r["confidence"], 0.55)

    def test_idempotent_update(self):
        t = self.make_table()
        v1 = open_binary(V1)
        rep = hooks.update_table(t, v1)
        for h in rep["hooks"]:
            self.assertIn(h["status"], ("unchanged", "resolved"), h)


class TestDiff(unittest.TestCase):
    def test_diff_report(self):
        rep = diff_binaries(open_binary(V1), open_binary(V2))
        s = rep["summary"]
        self.assertEqual(rep["objc"]["classes_added"], ["Telemetry"])
        self.assertEqual(rep["objc"]["methods_removed"], ["-[Player legacyBonus]"])
        self.assertEqual(rep["objc"]["types_changed"], [{"method": "-[Player addCoins:]", "old": "v20@0:8i16", "new": "v24@0:8q16"}])
        self.assertIn({"old": "_game_version", "new": "_game_build_version", "old_addr": rep["symbols"]["renamed"][0]["old_addr"],
                       "new_addr": rep["symbols"]["renamed"][0]["new_addr"]}, rep["symbols"]["renamed"])
        self.assertIn("-[Player addCoins:]", rep["objc"]["body_changed"])
        self.assertGreater(s["symbols_moved"], 0)
        self.assertNotIn("-[Weapon consumeAmmo:]", rep["objc"]["body_changed"])
        import json
        json.dumps(rep)   # machine readable

    def test_diff_with_hooks(self):
        t = TestHooks().make_table()
        rep = diff_binaries(open_binary(V1), open_binary(V2), t)
        self.assertEqual(set(rep["summary"]["hooks_need_review"]), {"coins", "bonus"})
        self.assertEqual(t["binary"]["version"], "1.0")   # diff never mutates the table


if __name__ == "__main__":
    unittest.main()
