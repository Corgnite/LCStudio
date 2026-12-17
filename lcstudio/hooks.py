# SPDX-License-Identifier: AGPL-3.0-or-later
"""Hook tables: the source of truth for where mods attach.

A hook never stores a bare offset as its definition. It stores *how to find* the location
(ObjC method, symbol, AOB signature) plus fingerprint context; the resolved address per binary
SHA-256 is recorded only as a derived, verifiable result.

Schema (JSON, version 1):
{
  "schema": 1,
  "app": {"bundle_id", "name", "image"},
  "binary": {identity of the binary the table was last resolved against},
  "hooks": [{
     "id": "infinite_ammo",
     "kind": "function" | "objc" | "patch",
     "target": {"objc": "-[Weapon consumeAmmo:]"} | {"symbol": "_foo"} | {"address": "0x..."} ,
     "patch": {"bytes": "1F2003D5"},            # kind == patch only
     "signature": {pattern, bytes, mask, offset, section, align},
     "context": {function fingerprint, anchors, neighbors, shape},
     "objc_types": "v24@0:8i16",                # for objc targets, detects prototype changes
     "resolved": {"sha256", "uuid", "version", "addr", "rva", "status", "via", "confidence"},
     "history": [resolved...]
  }]
}
"""
from __future__ import annotations

import json
import os
import time
from typing import Dict, List, Optional

from . import sig as sigmod
from .index import FuncIndex, align_offset, features, find_function, window_words
from .ipa import Binary
from .objc import ObjCReader, parse_method_spec

SCHEMA = 1

# statuses
UNCHANGED = "unchanged"            # same address and signature
MOVED = "moved"                    # signature still unique, address drifted
RESOLVED = "resolved"              # found by objc/symbol; signature regenerated
RELOCATED = "relocated_fuzzy"      # signature broken, found by fingerprint (review recommended)
AMBIGUOUS = "ambiguous"            # several plausible matches; needs a human
VANISHED = "vanished"              # class/method/symbol gone and nothing similar
PROTO_CHANGED = "prototype_changed"  # found, but the ObjC type encoding changed: fix the hook's C prototype
RENAMED = "renamed"                # symbol target renamed; found by signature, target updated
OK_STATUSES = {UNCHANGED, MOVED, RESOLVED, RENAMED}


class HookError(Exception):
    pass


def new_table(b: Binary) -> dict:
    return {"schema": SCHEMA, "app": {"bundle_id": b.bundle_id, "name": b.identity()["name"], "image": b.member},
            "binary": b.identity(), "hooks": []}


def load_table(path: str) -> dict:
    with open(path) as f:
        t = json.load(f)
    if t.get("schema") != SCHEMA:
        raise HookError(f"{path}: unsupported hook table schema {t.get('schema')}")
    return t


def save_table(t: dict, path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(t, f, indent=2, sort_keys=False)
        f.write("\n")
    os.replace(tmp, path)


class Resolver:
    """Resolves hook targets against one binary."""

    def __init__(self, b: Binary):
        self.b = b
        self.m = b.macho
        if self.m.is_encrypted:
            raise HookError(f"{b.path}: binary is FairPlay-encrypted (cryptid=1); decrypt it first "
                            "(or pull the decrypted image from the device with `lcstudio dump`)")
        self.objc = ObjCReader(self.m)
        self._idx: Optional[FuncIndex] = None
        self._syms: Optional[Dict[str, int]] = None

    @property
    def idx(self) -> FuncIndex:
        if self._idx is None:
            self._idx = FuncIndex(self.m)
        return self._idx

    def symbols(self) -> Dict[str, int]:
        if self._syms is None:
            self._syms = self.m.defined_symbols()
        return self._syms

    def by_objc(self, spec: str):
        cls, sel, meta = parse_method_spec(spec)
        meth = self.objc.find_method(cls, sel, meta)
        return (meth.imp, meth.types) if meth and meth.imp else (None, None)

    def by_symbol(self, name: str) -> Optional[int]:
        s = self.symbols()
        if name in s:
            return s[name]
        if not name.startswith("_") and "_" + name in s:
            return s["_" + name]
        return None

    def target_addr(self, target: dict) -> Optional[int]:
        if "objc" in target:
            return self.by_objc(target["objc"])[0]
        if "symbol" in target:
            return self.by_symbol(target["symbol"])
        if "address" in target:
            a = int(str(target["address"]), 16) if isinstance(target["address"], str) else int(target["address"])
            if "rva" in target:
                a += self.m.base
            return a
        if "rva" in target:
            return self.m.base + int(str(target["rva"]), 16)
        raise HookError(f"bad target {target}")

    # -------------------------------------------------------------------
    def fingerprint(self, addr: int) -> dict:
        """signature + context for a code address."""
        t = self.m.text_section()
        if not t or not t.contains(addr):
            raise HookError(f"{addr:#x} is not inside __TEXT,__text")
        s = sigmod.make_signature(self.m, addr)
        f = self.idx.containing(addr)
        ctx = features(self.idx, f) if f else {}
        if f:
            ctx["func_offset"] = addr - f.start
        return {"signature": s, "context": ctx}

    def record(self, hook: dict, addr: int, status: str, via: str, confidence: float = 1.0,
               extra: Optional[dict] = None) -> None:
        ident = self.b.identity()
        r = {"code_sha256": ident["code_sha256"], "sha256": ident["sha256"], "uuid": ident["uuid"], "version": ident["version"],
             "addr": hex(addr), "rva": hex(addr - self.m.base), "status": status, "via": via,
             "confidence": round(confidence, 3), "time": int(time.time())}
        if extra:
            r.update(extra)
        hook["resolved"] = r


def add_hook(table: dict, b: Binary, hook_id: str, target: dict, kind: str = "function",
             patch: Optional[str] = None, note: str = "") -> dict:
    if any(h["id"] == hook_id for h in table["hooks"]):
        raise HookError(f"hook {hook_id!r} already exists")
    r = Resolver(b)
    addr = r.target_addr(target)
    if addr is None:
        raise HookError(f"target {target} not found in {b.member}")
    if "objc" in target and kind == "function":
        kind = "objc"
    hook = {"id": hook_id, "kind": kind, "target": target, "note": note}
    if patch:
        pb = bytes.fromhex(patch.replace(" ", ""))
        hook["patch"] = {"bytes": pb.hex(), "original": r.m.read(addr, len(pb)).hex()}
    if "objc" in target:
        hook["objc_types"] = r.by_objc(target["objc"])[1]
    fp = r.fingerprint(addr)
    if not fp["signature"]:
        hook["signature"] = None
        hook["warning"] = "no unique signature within 192 bytes; relying on context + target"
    else:
        hook["signature"] = fp["signature"]
    hook["context"] = fp["context"]
    # address targets are converted to a symbolic description where possible
    if "address" in target or "rva" in target:
        nm = r.m.symbol_at(addr)
        imps = r.objc.imp_index().get(addr)
        hook["target"] = {"aob": True}
        if imps:
            hook["target"]["objc_hint"] = imps[0]
        if nm:
            hook["target"]["symbol_hint"] = nm
    r.record(hook, addr, RESOLVED, "add")
    if table.get("binary", {}).get("version") and not hook["resolved"].get("version"):
        hook["resolved"]["version"] = table["binary"]["version"]
    hook["history"] = [dict(hook["resolved"])]
    table["hooks"].append(hook)
    if not table.get("binary"):
        table["binary"] = b.identity()
    return hook


def resolve_hook(r: Resolver, hook: dict, prev_addr: Optional[int] = None) -> dict:
    """re-discover one hook in r's binary; mutates hook['resolved'] / signature. Returns a report."""
    target = hook.get("target", {})
    sig = hook.get("signature")
    ctx = hook.get("context") or {}
    report = {"id": hook["id"], "kind": hook.get("kind"), "old": (hook.get("resolved") or {}).get("addr")}
    old_rva = (hook.get("resolved") or {}).get("rva")
    found = None
    via = None
    confidence = 1.0
    notes = []

    # 1. ObjC / symbol: authoritative when present
    if "objc" in target:
        addr, types = r.by_objc(target["objc"])
        if addr is not None:
            off = ctx.get("func_offset", 0)
            found, via = addr + off, "objc"
            if hook.get("objc_types") and types != hook["objc_types"]:
                notes.append(f"type encoding changed {hook['objc_types']} -> {types}")
                report["new_types"] = types
        else:
            notes.append(f"{target['objc']} not found")
    elif "symbol" in target:
        addr = r.by_symbol(target["symbol"])
        if addr is not None:
            found, via = addr + ctx.get("func_offset", 0), "symbol"
        else:
            notes.append(f"symbol {target['symbol']} not found")

    # 2. signature
    sig_hits: List[int] = []
    if sig:
        sig_hits = sigmod.locate(r.m, sig)
        report["signature_hits"] = len(sig_hits)
        if found is None and len(sig_hits) == 1:
            found, via = sig_hits[0], "aob"
        elif found is not None and sig_hits and found not in sig_hits:
            notes.append("signature matches elsewhere than the ObjC/symbol target")

    # 3. fingerprint (fuzzy)
    ranked = []
    if found is None and ctx:
        ranked = find_function(r.idx, ctx)
        if sig_hits and len(sig_hits) > 1:
            # disambiguate multiple signature hits by context
            best = None
            for h in sig_hits:
                f = r.idx.containing(h)
                for sc, g, _b in ranked:
                    if f and g.start == f.start and (best is None or sc > best[0]):
                        best = (sc, h)
            if best:
                found, via, confidence = best[1], "aob+context", best[0]
        if found is None and ranked:
            top = ranked[0]
            second = ranked[1][0] if len(ranked) > 1 else 0.0
            if top[0] >= 0.55 and top[0] - second >= 0.08:
                f = top[1]
                off = ctx.get("func_offset", 0)
                addr = f.start + off if off < f.end - f.start else None
                if sig and off:
                    a2 = align_offset(r.idx, f, window_words(sig), sig.get("offset", 0))
                    if a2 is not None:
                        addr = a2
                if addr is not None:
                    found, via, confidence = addr, "fuzzy", top[0]
            report["candidates"] = [{"func": hex(f.start), "score": sc, "breakdown": bd, "name": f.name}
                                    for sc, f, bd in ranked[:3]]

    # status
    if found is None:
        status = AMBIGUOUS if (ranked and ranked[0][0] >= 0.4) or len(sig_hits) > 1 else VANISHED
        report.update(status=status, notes=notes)
        hook["resolved"] = {**(hook.get("resolved") or {}), "status": status,
                            "code_sha256": r.b.identity()["code_sha256"], "sha256": r.b.identity()["sha256"],
                            "version": r.b.identity()["version"],
                            "addr": None, "rva": None}
        hook.setdefault("history", []).append(dict(hook["resolved"]))
        return report

    if via == "fuzzy" or via == "aob+context":
        status = RELOCATED
    elif "new_types" in report:
        status = PROTO_CHANGED
    elif via in ("objc", "symbol"):
        status = RESOLVED
    else:
        status = MOVED
    if "symbol" in target and via != "symbol":
        nm = r.m.symbol_at(found - ctx.get("func_offset", 0))
        if nm and nm != target["symbol"] and status in (MOVED, RELOCATED):
            notes.append(f"symbol renamed {target['symbol']} -> {nm}")
            report["renamed_from"] = target["symbol"]
            target["symbol"] = nm
            if status == MOVED:
                status = RENAMED
    new_rva = hex(found - r.m.base)
    if status in (MOVED, RESOLVED) and old_rva == new_rva and sig and len(sig_hits) == 1:
        status = UNCHANGED

    # regenerate signature + context at the new location (keeps the table fresh)
    try:
        fp = r.fingerprint(found)
        if fp["signature"]:
            hook["signature"] = fp["signature"]
        hook["context"] = fp["context"]
    except HookError as e:
        notes.append(str(e))
    if "new_types" in report:
        hook["objc_types"] = report["new_types"]
    if hook.get("kind") == "patch" and hook.get("patch"):
        cur = r.m.read(found, len(bytes.fromhex(hook["patch"]["bytes"]))).hex()
        if cur != hook["patch"].get("original"):
            notes.append(f"bytes at patch site differ from the original ({hook['patch'].get('original')} -> {cur}); "
                         "verify the patch still makes sense")
            report["patch_original_changed"] = True
            hook["patch"]["original"] = cur
    r.record(hook, found, status, via, confidence)
    hook.setdefault("history", []).append(dict(hook["resolved"]))
    report.update(status=status, via=via, new=hex(found), rva=new_rva, confidence=round(confidence, 3), notes=notes)
    return report


def update_table(table: dict, b: Binary) -> dict:
    """re-resolve every hook against binary b. Returns a JSON report."""
    r = Resolver(b)
    old_ident = table.get("binary", {})
    reports = [resolve_hook(r, h) for h in table["hooks"]]
    table["binary"] = b.identity()
    counts: Dict[str, int] = {}
    for rep in reports:
        counts[rep["status"]] = counts.get(rep["status"], 0) + 1
    needs_review = [rep["id"] for rep in reports if rep["status"] not in OK_STATUSES]
    return {"old": old_ident, "new": b.identity(), "counts": counts, "needs_review": needs_review,
            "ok": not needs_review, "hooks": reports}


def verify_table(table: dict, b: Binary) -> dict:
    """read-only check: does every hook still resolve in b? (no mutation)"""
    t = json.loads(json.dumps(table))
    return update_table(t, b)
