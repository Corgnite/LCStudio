# SPDX-License-Identifier: AGPL-3.0-or-later
"""AOB signatures: parse/format patterns with bit masks, scan, and generate unique signatures.

Pattern text: hex bytes separated by spaces; '??' = any byte, '9?'/'?4' = nibble wildcard.
Precise form: {"pattern": "<hex>", "mask": "<hex>"} where mask bits set = must match. Generated
signatures always carry the precise mask (ARM64 immediates are not byte aligned).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from . import arm64
from .macho import MachO

MIN_SIG = 16
MAX_SIG = 192


@dataclass
class Pattern:
    data: bytes
    mask: bytes

    def __post_init__(self):
        if len(self.data) != len(self.mask):
            raise ValueError("pattern/mask length mismatch")
        if not self.data:
            raise ValueError("empty pattern")

    @classmethod
    def parse(cls, text: str, mask: Optional[str] = None) -> "Pattern":
        text = text.strip()
        if mask is not None:
            d = bytes.fromhex(re.sub(r"\s+", "", text.replace("?", "0")))
            m = bytes.fromhex(re.sub(r"\s+", "", mask))
            return cls(bytes(a & b for a, b in zip(d, m)), m)
        toks = text.split() if " " in text else [text[i:i + 2] for i in range(0, len(text), 2)]
        d = bytearray()
        m = bytearray()
        for t in toks:
            if t in ("?", "??", "**"):
                d.append(0)
                m.append(0)
                continue
            if len(t) != 2 or not re.fullmatch(r"[0-9A-Fa-f?]{2}", t):
                raise ValueError(f"bad pattern token {t!r}")
            hi, lo = t[0], t[1]
            mm = (0xF0 if hi != "?" else 0) | (0x0F if lo != "?" else 0)
            dd = (int(hi, 16) << 4 if hi != "?" else 0) | (int(lo, 16) if lo != "?" else 0)
            d.append(dd)
            m.append(mm)
        return cls(bytes(d), bytes(m))

    @property
    def text(self) -> str:
        """human form; bytes with a partial non-nibble mask are shown as '??' (looser)."""
        out = []
        for b, m in zip(self.data, self.mask):
            if m == 0xFF:
                out.append(f"{b:02X}")
            elif m == 0xF0:
                out.append(f"{b >> 4:X}?")
            elif m == 0x0F:
                out.append(f"?{b & 0xF:X}")
            else:
                out.append("??")
        return " ".join(out)

    def to_json(self) -> dict:
        return {"pattern": self.text, "bytes": self.data.hex(), "mask": self.mask.hex(), "length": len(self.data)}

    @classmethod
    def from_json(cls, j: dict) -> "Pattern":
        if "bytes" in j and "mask" in j:
            return cls(bytes.fromhex(j["bytes"]), bytes.fromhex(j["mask"]))
        return cls.parse(j["pattern"], j.get("mask_hex"))

    def matches(self, buf: bytes, off: int) -> bool:
        if off < 0 or off + len(self.data) > len(buf):
            return False
        d, m = self.data, self.mask
        for i in range(len(d)):
            if (buf[off + i] & m[i]) != d[i]:
                return False
        return True

    def anchor(self) -> Tuple[int, bytes]:
        """longest run of fully fixed bytes -> (offset, bytes) used with bytes.find."""
        best = (0, b"")
        cur_start = None
        for i, m in enumerate(self.mask + b"\0"):
            if m == 0xFF and i < len(self.mask):
                if cur_start is None:
                    cur_start = i
            else:
                if cur_start is not None and i - cur_start > len(best[1]):
                    best = (cur_start, self.data[cur_start:i])
                cur_start = None
        return best


def scan(buf: bytes, pat: Pattern, align: int = 1, limit: int = 100000, start: int = 0,
         end: Optional[int] = None) -> List[int]:
    """offsets in buf where pat matches."""
    end = len(buf) if end is None else end
    hits: List[int] = []
    aoff, anc = pat.anchor()
    if len(anc) == 0:
        # all wildcards at byte level: brute force
        for o in range(start, end - len(pat.data) + 1):
            if (align == 1 or (o - start) % align == 0) and pat.matches(buf, o):
                hits.append(o)
                if len(hits) >= limit:
                    break
        return hits
    pos = start + aoff
    while True:
        i = buf.find(anc, pos, end)
        if i < 0:
            break
        o = i - aoff
        pos = i + 1
        if o < start or o + len(pat.data) > end:
            continue
        if align > 1 and (o - start) % align:
            continue
        if pat.matches(buf, o):
            hits.append(o)
            if len(hits) >= limit:
                break
    return hits


def text_region(m: MachO, section: str = "__TEXT,__text") -> Tuple[int, int, int]:
    """(file offset, size, vmaddr) of a section."""
    seg, sect = section.split(",") if "," in section else (None, section)
    s = m.section(seg, sect)
    if not s:
        raise ValueError(f"no section {section}")
    off = m.addr_to_off(s.addr)
    return off, s.size, s.addr


def scan_macho(m: MachO, pat: Pattern, section: str = "__TEXT,__text", align: int = 4,
               limit: int = 1000) -> List[int]:
    off, size, addr = text_region(m, section)
    return [addr + (h - off) for h in scan(m.data, pat, align, limit, off, off + size)]


def masked_window(m: MachO, start: int, length: int, ctx_start: Optional[int] = None) -> Pattern:
    """mask position-dependent bits of [start, start+length). ctx_start: decode from here so that
    ADRP pairs that begin before the window are recognised."""
    cs = start if ctx_start is None else min(ctx_start, start)
    cs -= (cs - start) % 4
    code = m.read(cs, (start - cs) + length)
    insns = arm64.analyze(code, cs)
    insns = [i for i in insns if i.addr >= start]
    pat, msk = arm64.masked_bytes(insns)
    return Pattern(pat, msk)


def make_signature(m: MachO, addr: int, section: str = "__TEXT,__text",
                   min_len: int = MIN_SIG, max_len: int = MAX_SIG) -> Optional[dict]:
    """shortest unique masked signature covering addr. Windows stay inside the containing function
    (so neighbouring code can't break it) and prefer starting at addr; if the code after addr is too
    generic they start earlier (offset > 0). Crossing the function end is a last resort."""
    if addr % 4:
        raise ValueError("arm64 code addresses are 4-byte aligned")
    off, size, sect_addr = text_region(m, section)
    sect_end = sect_addr + size
    bounds = m.function_bounds(addr)
    fstart, fend = bounds if bounds else (addr, sect_end)
    for limit_end in (fend, sect_end):
        backs = [0] + [b for b in (8, 16, 32, 64, 128, 256) if addr - b >= max(fstart, sect_addr)]
        if limit_end != fend:
            backs = [0, 8, 16, 32]
        for back in backs:
            wstart = addr - back
            if wstart < sect_addr:
                continue
            hits = None
            length = max(min_len, back + 4)
            while length <= max_len and wstart + length <= limit_end:
                p = masked_window(m, wstart, length, ctx_start=min(fstart, wstart))
                if hits is None:
                    hits = scan_macho(m, p, section, 4, limit=5000)
                else:
                    hits = [h for h in hits if p.matches(m.data, m.addr_to_off(h))]
                if hits == [wstart]:
                    fixed = sum(bin(x).count("1") for x in p.mask)
                    return {**p.to_json(), "offset": back, "section": section, "align": 4,
                            "fixed_bits": fixed, "crosses_function_end": wstart + length > fend}
                if wstart not in hits:
                    break
                length += 4 if length < 48 else 16
            # window hit the function end before becoming unique: try the full length that fits
            if hits and wstart + length > limit_end and limit_end - wstart >= min_len:
                p = masked_window(m, wstart, limit_end - wstart, ctx_start=min(fstart, wstart))
                h2 = [h for h in hits if p.matches(m.data, m.addr_to_off(h))]
                if h2 == [wstart]:
                    return {**p.to_json(), "offset": back, "section": section, "align": 4,
                            "fixed_bits": sum(bin(x).count("1") for x in p.mask),
                            "crosses_function_end": limit_end != fend}
    return None


def locate(m: MachO, sig: dict, limit: int = 50) -> List[int]:
    """addresses (signature start + offset) where a stored signature matches."""
    p = Pattern.from_json(sig)
    hits = scan_macho(m, p, sig.get("section", "__TEXT,__text"), sig.get("align", 4), limit)
    return [h + sig.get("offset", 0) for h in hits]
