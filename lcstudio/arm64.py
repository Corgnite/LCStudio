# SPDX-License-Identifier: AGPL-3.0-or-later
"""Small AArch64 decoder: just enough to (1) wildcard the position-dependent bits of instructions
when building AOB signatures, (2) follow branches/ADRP pairs to find what a function references,
and (3) give `disasm` a readable fallback when capstone isn't installed.

The same classification is implemented in the device agent (agent/src/lcs_disasm.c); the unit
tests check both against capstone where available.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Tuple


def _sx(v: int, bits: int) -> int:
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


@dataclass
class Insn:
    addr: int
    word: int
    kind: str                 # b, bl, bcond, cbz, tbz, adr, adrp, ldr_lit, add_imm, ldst_uimm, ret, br, blr, other
    target: Optional[int] = None
    rd: Optional[int] = None
    rn: Optional[int] = None
    imm: Optional[int] = None
    mask: int = 0xFFFFFFFF    # bits that are stable across relinking

    @property
    def is_call(self) -> bool:
        return self.kind == "bl"

    @property
    def is_branch(self) -> bool:
        return self.kind in ("b", "bl", "bcond", "cbz", "tbz", "br", "blr", "ret")


CONDS = ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]


def decode(word: int, addr: int) -> Insn:
    w = word
    if (w & 0x7C000000) == 0x14000000:
        kind = "bl" if w & 0x80000000 else "b"
        return Insn(addr, w, kind, target=addr + _sx(w & 0x3FFFFFF, 26) * 4, mask=0xFC000000)
    if (w & 0xFF000010) == 0x54000000:
        return Insn(addr, w, "bcond", target=addr + _sx((w >> 5) & 0x7FFFF, 19) * 4, imm=w & 0xF, mask=0xFF00001F)
    if (w & 0x7E000000) == 0x34000000:
        return Insn(addr, w, "cbz", target=addr + _sx((w >> 5) & 0x7FFFF, 19) * 4, rd=w & 0x1F, mask=0xFF00001F)
    if (w & 0x7E000000) == 0x36000000:
        return Insn(addr, w, "tbz", target=addr + _sx((w >> 5) & 0x3FFF, 14) * 4, rd=w & 0x1F, mask=0xFFF8001F)
    if (w & 0x1F000000) == 0x10000000:
        imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
        if w & 0x80000000:
            return Insn(addr, w, "adrp", target=(addr & ~0xFFF) + _sx(imm, 21) * 4096, rd=w & 0x1F, mask=0x9F00001F)
        return Insn(addr, w, "adr", target=addr + _sx(imm, 21), rd=w & 0x1F, mask=0x9F00001F)
    if (w & 0x3B000000) == 0x18000000:
        return Insn(addr, w, "ldr_lit", target=addr + _sx((w >> 5) & 0x7FFFF, 19) * 4, rd=w & 0x1F, mask=0xFF00001F)
    if (w & 0x7F800000) == 0x11000000:   # ADD (immediate), shift 0
        return Insn(addr, w, "add_imm", rd=w & 0x1F, rn=(w >> 5) & 0x1F, imm=(w >> 10) & 0xFFF)
    if (w & 0x3B000000) == 0x39000000:   # LDR/STR (unsigned immediate)
        size = w >> 30
        scale = size
        if (w >> 26) & 1 and ((w >> 23) & 1):  # 128-bit SIMD
            scale = 4
        return Insn(addr, w, "ldst_uimm", rd=w & 0x1F, rn=(w >> 5) & 0x1F, imm=((w >> 10) & 0xFFF) << scale)
    if w in (0xD65F03C0, 0xD65F0BFF, 0xD65F0FFF):
        return Insn(addr, w, "ret")
    if (w & 0xFFFFFC1F) == 0xD61F0000 or (w & 0xFEFFF800) == 0xD61F0800:
        return Insn(addr, w, "br", rn=(w >> 5) & 0x1F)
    if (w & 0xFFFFFC1F) == 0xD63F0000 or (w & 0xFEFFF800) == 0xD63F0800:
        return Insn(addr, w, "blr", rn=(w >> 5) & 0x1F)
    return Insn(addr, w, "other")


def iter_insns(code: bytes, addr: int) -> Iterator[Insn]:
    for i in range(0, len(code) - len(code) % 4, 4):
        yield decode(struct.unpack_from("<I", code, i)[0], addr + i)


def analyze(code: bytes, addr: int) -> List[Insn]:
    """decode + resolve ADRP pairs: ADD/LDR/STR using an ADRP'd register get .target and their
    page-offset bits masked (they change whenever data moves)."""
    insns = list(iter_insns(code, addr))
    pages: Dict[int, Tuple[int, int]] = {}    # reg -> (page, index)
    for i, ins in enumerate(insns):
        if ins.kind == "adrp":
            pages[ins.rd] = (ins.target, i)
            continue
        if ins.kind in ("add_imm", "ldst_uimm") and ins.rn in pages:
            page, j = pages[ins.rn]
            if i - j <= 8:
                ins.target = page + ins.imm
                ins.mask = 0xFFC003FF   # wildcard imm12
            if ins.rd == ins.rn:          # page register overwritten
                pages.pop(ins.rn, None)
        elif ins.rd is not None and ins.rd in pages and ins.kind in ("adr", "ldr_lit", "add_imm"):
            pages.pop(ins.rd, None)
        if ins.kind in ("bl", "blr", "b", "br", "ret"):
            pages.clear()
    return insns


def masked_bytes(insns: List[Insn]) -> Tuple[bytes, bytes]:
    pat = bytearray()
    msk = bytearray()
    for ins in insns:
        pat += struct.pack("<I", ins.word & ins.mask)
        msk += struct.pack("<I", ins.mask)
    return bytes(pat), bytes(msk)


def fmt(ins: Insn, names: Optional[Dict[int, str]] = None) -> str:
    """tiny textual rendering (capstone is used instead when available)."""
    def nm(a):
        if names and a in names:
            return f"{a:#x} <{names[a]}>"
        return hex(a)
    k = ins.kind
    if k in ("b", "bl"):
        return f"{k} {nm(ins.target)}"
    if k == "bcond":
        return f"b.{CONDS[ins.imm]} {nm(ins.target)}"
    if k in ("cbz", "tbz"):
        return f"{k} x{ins.rd}, {nm(ins.target)}"
    if k in ("adrp", "adr", "ldr_lit"):
        return f"{k} x{ins.rd}, {nm(ins.target)}"
    if k == "add_imm":
        t = f" ; ={nm(ins.target)}" if ins.target is not None else ""
        return f"add x{ins.rd}, x{ins.rn}, #{ins.imm:#x}{t}"
    if k == "ldst_uimm":
        t = f" ; ={nm(ins.target)}" if ins.target is not None else ""
        return f"ldr/str x{ins.rd}, [x{ins.rn}, #{ins.imm:#x}]{t}"
    if k in ("br", "blr"):
        return f"{k} x{ins.rn}"
    if k == "ret":
        return "ret"
    return f".word {ins.word:#010x}"


def disasm_lines(code: bytes, addr: int, names: Optional[Dict[int, str]] = None) -> List[Dict]:
    try:
        import capstone  # type: ignore
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        out = []
        for i in md.disasm(code, addr):
            txt = f"{i.mnemonic} {i.op_str}".strip()
            if names and i.mnemonic in ("bl", "b", "adrp") and i.op_str.startswith("#"):
                try:
                    t = int(i.op_str.split("#")[-1], 16)
                    if t in names:
                        txt += f" <{names[t]}>"
                except ValueError:
                    pass
            out.append({"addr": hex(i.address), "bytes": i.bytes.hex(), "text": txt})
        if out:
            return out
    except ImportError:
        pass
    return [{"addr": hex(i.addr), "bytes": struct.pack("<I", i.word).hex(), "text": fmt(i, names)}
            for i in analyze(code, addr)]
