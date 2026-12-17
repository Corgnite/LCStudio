# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-function index of a binary: masked body hash + version-stable anchors (strings, selectors,
imported calls, class refs). Used by diff (rename/body-change detection) and by hook re-discovery
(fuzzy matching when a signature no longer matches). Cached on disk per binary SHA-256.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from . import arm64
from .macho import MachO
from .objc import ObjCReader

CACHE_VERSION = 3


def cache_dir() -> str:
    d = os.environ.get("LCSTUDIO_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "lcstudio")
    os.makedirs(d, exist_ok=True)
    return d


@dataclass
class Func:
    start: int
    end: int
    hash: str
    n: int
    strings: List[str] = field(default_factory=list)
    sels: List[str] = field(default_factory=list)
    calls: List[str] = field(default_factory=list)
    classes: List[str] = field(default_factory=list)
    name: Optional[str] = None

    def anchors(self) -> Set[str]:
        return ({"s:" + s for s in self.strings} | {"m:" + s for s in self.sels} |
                {"c:" + s for s in self.calls} | {"k:" + s for s in self.classes})

    def to_json(self) -> dict:
        return {"start": self.start, "end": self.end, "hash": self.hash, "n": self.n, "strings": self.strings,
                "sels": self.sels, "calls": self.calls, "classes": self.classes, "name": self.name}

    @classmethod
    def from_json(cls, j: dict) -> "Func":
        return cls(**j)


class FuncIndex:
    def __init__(self, m: MachO, use_cache: bool = True):
        self.m = m
        self.funcs: List[Func] = []
        self.by_start: Dict[int, Func] = {}
        self._objc = ObjCReader(m)
        self._names = None
        loaded = False
        path = os.path.join(cache_dir(), f"idx-{CACHE_VERSION}-{m.sha256()}.json")
        if use_cache and os.path.exists(path):
            try:
                with open(path) as f:
                    self.funcs = [Func.from_json(x) for x in json.load(f)]
                loaded = True
            except (OSError, ValueError, TypeError):
                loaded = False
        if not loaded:
            self._build()
            if use_cache:
                try:
                    tmp = path + ".tmp"
                    with open(tmp, "w") as f:
                        json.dump([x.to_json() for x in self.funcs], f)
                    os.replace(tmp, path)
                except OSError:
                    pass
        self.by_start = {f.start: f for f in self.funcs}

    # ------------------------------------------------------------------
    def ref_names(self) -> Dict[int, str]:
        """address -> label for things code references (stubs, selrefs, classrefs, symbols)."""
        if self._names is None:
            names: Dict[int, str] = {}
            for a, n in self.m.stub_names().items():
                names[a] = n
            for a, n in self.m.defined_symbols().items():
                names.setdefault(a, n)
            self._names = names
        return self._names

    def _string_at(self, addr: int) -> Optional[str]:
        sec = self.m.section_for(addr)
        if not sec:
            return None
        if sec.sectname in ("__cstring", "__objc_methname", "__objc_classname", "__swift5_reflstr", "__oslogstring"):
            s = self.m.read_cstr(addr, 256)
            return s if s else None
        if sec.sectname == "__cfstring":
            # struct { isa; flags; char *str; long len }
            base = addr - ((addr - sec.addr) % 32)
            t = self.m.ptr_target(base + 16)
            return self.m.read_cstr(t, 256) if t else None
        return None

    def _build(self) -> None:
        m = self.m
        t = m.text_section()
        if not t:
            return
        starts = [s for s in m.function_starts() if t.contains(s)]
        if not starts:
            starts = [t.addr]
        selrefs = self._objc.selrefs()
        classrefs = self._objc.classrefs()
        stubs = m.stub_names()
        objc_imps = self._objc.imp_index()
        syms = {}
        for n, a in m.defined_symbols().items():
            syms.setdefault(a, n)
        text_off = m.addr_to_off(t.addr)
        data = m.data
        for i, s in enumerate(starts):
            e = starts[i + 1] if i + 1 < len(starts) else t.addr + t.size
            if e <= s:
                continue
            code = data[text_off + (s - t.addr):text_off + (e - t.addr)]
            insns = arm64.analyze(code, s)
            pat, msk = arm64.masked_bytes(insns)
            h = hashlib.sha1(pat).hexdigest()[:20]
            strings: List[str] = []
            sels: List[str] = []
            calls: List[str] = []
            classes: List[str] = []
            for ins in insns:
                tg = ins.target
                if tg is None:
                    continue
                if ins.kind in ("bl", "b") and not (s <= tg < e):
                    nm = stubs.get(tg)
                    if nm:
                        calls.append(nm)
                    elif tg in objc_imps:
                        calls.append(objc_imps[tg][0])
                    elif tg in syms and not syms[tg].startswith("ltmp"):
                        calls.append(syms[tg])
                elif ins.kind in ("add_imm", "adr", "ldst_uimm", "ldr_lit"):
                    if tg in selrefs:
                        sels.append(selrefs[tg])
                    elif tg in classrefs:
                        classes.append(classrefs[tg])
                    elif tg in stubs:
                        calls.append(stubs[tg])
                    else:
                        st = self._string_at(tg)
                        if st:
                            strings.append(st)
            name = syms.get(s)
            if s in objc_imps:
                name = objc_imps[s][0]
            self.funcs.append(Func(s, e, h, len(insns), _uniq(strings), _uniq(sels), _uniq(calls),
                                   _uniq(classes), name))

    # ------------------------------------------------------------------
    def containing(self, addr: int) -> Optional[Func]:
        import bisect
        keys = [f.start for f in self.funcs]
        i = bisect.bisect_right(keys, addr) - 1
        if i >= 0 and self.funcs[i].start <= addr < self.funcs[i].end:
            return self.funcs[i]
        return None

    def masked_words(self, f: Func, limit: int = 1500) -> List[int]:
        code = self.m.read(f.start, min(f.end - f.start, limit * 4))
        return [i.word & i.mask for i in arm64.analyze(code, f.start)]

    def by_hash(self) -> Dict[str, List[Func]]:
        out: Dict[str, List[Func]] = {}
        for f in self.funcs:
            out.setdefault(f.hash, []).append(f)
        return out


def _uniq(xs: List[str]) -> List[str]:
    seen = set()
    out = []
    for x in xs:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def features(idx: FuncIndex, f: Func, neighbors: int = 2) -> dict:
    """the 'context' stored with a hook so it can be re-found after an update."""
    i = idx.funcs.index(f)
    def nb(j):
        if 0 <= j < len(idx.funcs):
            g = idx.funcs[j]
            return {"hash": g.hash, "n": g.n, "anchors": sorted(g.anchors())[:24]}
        return None
    return {"func_hash": f.hash, "func_size": f.end - f.start, "n": f.n,
            "strings": f.strings[:32], "sels": f.sels[:32], "calls": f.calls[:48], "classes": f.classes[:16],
            "name": f.name,
            "prev": [nb(i - k) for k in range(1, neighbors + 1)],
            "next": [nb(i + k) for k in range(1, neighbors + 1)],
            "shape": _shape_digest(idx.masked_words(f, 400))}


def _shape_digest(words: List[int]) -> str:
    # compact opcode-class sequence (top 8 bits of each masked word) for similarity scoring
    return bytes((w >> 24) & 0xFF for w in words).hex()


def _anchor_set(ctx: dict) -> Set[str]:
    return ({"s:" + s for s in ctx.get("strings", [])} | {"m:" + s for s in ctx.get("sels", [])} |
            {"c:" + s for s in ctx.get("calls", [])} | {"k:" + s for s in ctx.get("classes", [])})


def _jaccard(a: Set[str], b: Set[str]) -> float:
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


def find_function(idx: FuncIndex, ctx: dict, top: int = 5) -> List[Tuple[float, Func, dict]]:
    """rank functions in idx that look like the one described by ctx. Returns
    [(score 0..1, func, breakdown)] best first."""
    want_hash = ctx.get("func_hash")
    exact = [f for f in idx.funcs if f.hash == want_hash]
    if len(exact) == 1:
        return [(1.0, exact[0], {"exact_body": True})]
    anchors = _anchor_set(ctx)
    shape = bytes.fromhex(ctx.get("shape", ""))
    size = ctx.get("func_size") or 1
    cands: List[Func]
    if anchors:
        cands = [f for f in idx.funcs if f.anchors() & anchors]
    else:
        cands = []
    if exact:
        cands = list({id(f): f for f in exact + cands}.values())
    if not cands:
        # no shared anchors: neighbor heuristic, then size-similar functions
        cands = _neighbor_candidates(idx, ctx)
        if not cands:
            cands = [f for f in idx.funcs if 0.6 <= (f.end - f.start) / size <= 1.6][:4000]
    scored = []
    for f in cands:
        a = _jaccard(anchors, f.anchors()) if anchors else 0.0
        fs = bytes((w >> 24) & 0xFF for w in idx.masked_words(f, 400))
        sh = difflib.SequenceMatcher(None, shape, fs, autojunk=False).ratio() if shape and fs else 0.0
        sz = min(size, f.end - f.start) / max(size, f.end - f.start)
        nbs = _neighbor_score(idx, f, ctx)
        if anchors:
            score = 0.45 * a + 0.35 * sh + 0.1 * sz + 0.1 * nbs
        else:
            score = 0.6 * sh + 0.15 * sz + 0.25 * nbs
        if f.hash == want_hash:
            score = max(score, 0.97)
        scored.append((round(score, 4), f, {"anchors": round(a, 3), "shape": round(sh, 3), "size": round(sz, 3),
                                            "neighbors": round(nbs, 3)}))
    scored.sort(key=lambda x: -x[0])
    return scored[:top]


def _neighbor_candidates(idx: FuncIndex, ctx: dict) -> List[Func]:
    hashes = idx.by_hash()
    out = []
    for side, step in (("prev", 1), ("next", -1)):
        for k, nb in enumerate(ctx.get(side) or [], start=1):
            if not nb:
                continue
            hits = hashes.get(nb["hash"], [])
            if len(hits) == 1:
                j = idx.funcs.index(hits[0]) + k * step
                if 0 <= j < len(idx.funcs):
                    out.append(idx.funcs[j])
    return list({id(f): f for f in out}.values())


def _neighbor_score(idx: FuncIndex, f: Func, ctx: dict) -> float:
    i = idx.funcs.index(f)
    total = hit = 0
    for side, step in (("prev", -1), ("next", 1)):
        for k, nb in enumerate(ctx.get(side) or [], start=1):
            if not nb:
                continue
            total += 1
            j = i + k * step
            if 0 <= j < len(idx.funcs):
                g = idx.funcs[j]
                if g.hash == nb["hash"] or (nb.get("anchors") and set(nb["anchors"]) & g.anchors()):
                    hit += 1
    return hit / total if total else 0.0


def align_offset(idx: FuncIndex, f: Func, old_window: List[int], old_off_in_window: int) -> Optional[int]:
    """find where the old signature window (masked words) best aligns inside function f; returns the
    hook address in the new function."""
    words = idx.masked_words(f, 20000)
    n = len(old_window)
    if not n or not words:
        return None
    best = (-1, None)
    for i in range(0, max(1, len(words) - n + 1)):
        seg = words[i:i + n]
        sc = sum(1 for a, b in zip(seg, old_window) if a == b)
        if sc > best[0]:
            best = (sc, i)
    if best[1] is None or best[0] < max(2, n // 3):
        return None
    return f.start + best[1] * 4 + old_off_in_window


def window_words(sig: dict) -> List[int]:
    d = bytes.fromhex(sig["bytes"])
    return [struct.unpack_from("<I", d, i)[0] for i in range(0, len(d) - len(d) % 4, 4)]
