# SPDX-License-Identifier: AGPL-3.0-or-later
"""Dependency-free Mach-O parser (thin + fat, 64-bit).

Covers what LCStudio needs for offline analysis: segments/sections, symtab,
export trie, indirect symbols (stubs -> import names), LC_FUNCTION_STARTS,
chained fixups (all userland pointer formats) and classic dyld_info binds,
UUID, encryption info, build version and linked dylibs.

Everything works on vmaddrs (unslid). Pointers stored in the file are decoded
on demand with `read_ptr`, which understands chained fixups, so ObjC metadata
can be walked in both old and new style binaries.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Tuple

FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_MAGIC_64 = 0xFEEDFACF
MH_MAGIC = 0xFEEDFACE

CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_X86_64 = 0x01000007
CPU_SUBTYPE_MASK = 0x00FFFFFF
CPU_SUBTYPE_ARM64E = 2

LC_REQ_DYLD = 0x80000000
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD
LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD
LC_RPATH = 0x1C | LC_REQ_DYLD
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x22 | LC_REQ_DYLD
LC_VERSION_MIN_IPHONEOS = 0x25
LC_FUNCTION_STARTS = 0x26
LC_MAIN = 0x28 | LC_REQ_DYLD
LC_ENCRYPTION_INFO_64 = 0x2C
LC_BUILD_VERSION = 0x32
LC_DYLD_EXPORTS_TRIE = 0x33 | LC_REQ_DYLD
LC_DYLD_CHAINED_FIXUPS = 0x34 | LC_REQ_DYLD

DYLIB_CMDS = {LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB}

S_NON_LAZY_SYMBOL_POINTERS = 0x6
S_LAZY_SYMBOL_POINTERS = 0x7
S_SYMBOL_STUBS = 0x8
SECTION_TYPE = 0xFF
INDIRECT_SYMBOL_LOCAL = 0x80000000
INDIRECT_SYMBOL_ABS = 0x40000000

N_STAB = 0xE0
N_TYPE = 0x0E
N_EXT = 0x01
N_SECT = 0x0E

PLATFORMS = {1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 6: "maccatalyst", 7: "ios-simulator",
             8: "tvos-simulator", 9: "watchos-simulator", 11: "visionos", 12: "visionos-simulator"}

# chained fixup pointer formats
DYLD_CHAINED_PTR_ARM64E = 1
DYLD_CHAINED_PTR_64 = 2
DYLD_CHAINED_PTR_32 = 3
DYLD_CHAINED_PTR_64_OFFSET = 6
DYLD_CHAINED_PTR_ARM64E_KERNEL = 7
DYLD_CHAINED_PTR_64_KERNEL_CACHE = 8
DYLD_CHAINED_PTR_ARM64E_USERLAND = 9
DYLD_CHAINED_PTR_ARM64E_FIRMWARE = 10
DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE = 11
DYLD_CHAINED_PTR_ARM64E_USERLAND24 = 12
_ARM64E_FORMATS = {DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_KERNEL, DYLD_CHAINED_PTR_ARM64E_USERLAND,
                   DYLD_CHAINED_PTR_ARM64E_FIRMWARE, DYLD_CHAINED_PTR_ARM64E_USERLAND24}


class MachOError(Exception):
    pass


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("utf-8", "replace")


def read_uleb(data: bytes, off: int) -> Tuple[int, int]:
    result = shift = 0
    while True:
        if off >= len(data):
            raise MachOError("truncated uleb128")
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7
        if shift > 70:
            raise MachOError("uleb128 too long")


def read_sleb(data: bytes, off: int) -> Tuple[int, int]:
    result = shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            if b & 0x40:
                result -= 1 << shift
            return result, off


@dataclass
class Section:
    sectname: str
    segname: str
    addr: int
    size: int
    offset: int
    flags: int
    reserved1: int
    reserved2: int

    @property
    def type(self) -> int:
        return self.flags & SECTION_TYPE

    @property
    def full(self) -> str:
        return f"{self.segname},{self.sectname}"

    def contains(self, addr: int) -> bool:
        return self.addr <= addr < self.addr + self.size


@dataclass
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    sections: List[Section] = field(default_factory=list)

    def contains(self, addr: int) -> bool:
        return self.vmaddr <= addr < self.vmaddr + self.vmsize


@dataclass
class Symbol:
    name: str
    addr: int
    kind: str          # "local" | "external" | "export" | "import"
    sect: int = 0
    library: Optional[str] = None


@dataclass
class Fixup:
    kind: str          # "rebase" | "bind"
    target: int = 0    # vmaddr for rebases
    name: Optional[str] = None
    addend: int = 0
    auth: bool = False


class MachO:
    """One thin 64-bit Mach-O slice. `data` is the slice bytes (offsets are slice-relative)."""

    def __init__(self, data: bytes, arch_hint: str = ""):
        self.data = data
        if len(data) < 32:
            raise MachOError("file too small")
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic == MH_MAGIC:
            raise MachOError("32-bit Mach-O is not supported")
        if magic != MH_MAGIC_64:
            raise MachOError(f"not a 64-bit Mach-O (magic {magic:#x})")
        (_, self.cputype, self.cpusubtype, self.filetype, self.ncmds, self.sizeofcmds,
         self.flags, _) = struct.unpack_from("<8I", data, 0)
        self.segments: List[Segment] = []
        self.sections: List[Section] = []
        self.dylibs: List[str] = []
        self.rpaths: List[str] = []
        self.uuid: Optional[str] = None
        self.install_name: Optional[str] = None
        self.entry_off: Optional[int] = None
        self.encryption: Optional[Dict] = None
        self.build: Optional[Dict] = None
        self._symtab = None
        self._dysymtab = None
        self._dyld_info = None
        self._exports_trie = None
        self._chained = None
        self._fstarts = None
        self._codesig = None
        self._parse_load_commands()
        self._symbols: Optional[List[Symbol]] = None
        self._exports: Optional[Dict[str, int]] = None
        self._func_starts: Optional[List[int]] = None
        self._imports_by_ordinal: Optional[List[Tuple[str, int]]] = None
        self._seg_ptr_format: Dict[int, int] = {}
        self._classic_binds: Optional[Dict[int, str]] = None
        self._stub_names: Optional[Dict[int, str]] = None
        self._sym_by_addr: Optional[Dict[int, str]] = None
        if self._chained:
            self._parse_chained_header()

    # ------------------------------------------------------------------ basics
    @property
    def arch(self) -> str:
        if self.cputype == CPU_TYPE_ARM64:
            return "arm64e" if (self.cpusubtype & CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E else "arm64"
        if self.cputype == CPU_TYPE_X86_64:
            return "x86_64"
        return f"cpu{self.cputype:#x}"

    @property
    def is_encrypted(self) -> bool:
        return bool(self.encryption and self.encryption["cryptid"])

    @property
    def base(self) -> int:
        for s in self.segments:
            if s.fileoff == 0 and s.filesize:
                return s.vmaddr
        return self.segments[0].vmaddr if self.segments else 0

    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def segment(self, name: str) -> Optional[Segment]:
        for s in self.segments:
            if s.name == name:
                return s
        return None

    def section(self, segname: Optional[str], sectname: str) -> Optional[Section]:
        for s in self.sections:
            if s.sectname == sectname and (segname is None or s.segname == segname):
                return s
        return None

    def sections_named(self, sectname: str) -> List[Section]:
        return [s for s in self.sections if s.sectname == sectname]

    def text_section(self) -> Optional[Section]:
        return self.section("__TEXT", "__text")

    def segment_for(self, addr: int) -> Optional[Segment]:
        for s in self.segments:
            if s.contains(addr):
                return s
        return None

    def section_for(self, addr: int) -> Optional[Section]:
        for s in self.sections:
            if s.contains(addr):
                return s
        return None

    def addr_to_off(self, addr: int) -> Optional[int]:
        for s in self.segments:
            if s.vmaddr <= addr < s.vmaddr + s.filesize:
                return s.fileoff + (addr - s.vmaddr)
        return None

    def off_to_addr(self, off: int) -> Optional[int]:
        for s in self.segments:
            if s.filesize and s.fileoff <= off < s.fileoff + s.filesize:
                return s.vmaddr + (off - s.fileoff)
        return None

    def read(self, addr: int, size: int) -> bytes:
        off = self.addr_to_off(addr)
        if off is None:
            return b""
        return self.data[off:off + size]

    def read_u32(self, addr: int) -> Optional[int]:
        b = self.read(addr, 4)
        return struct.unpack("<I", b)[0] if len(b) == 4 else None

    def read_i32(self, addr: int) -> Optional[int]:
        b = self.read(addr, 4)
        return struct.unpack("<i", b)[0] if len(b) == 4 else None

    def read_u64(self, addr: int) -> Optional[int]:
        b = self.read(addr, 8)
        return struct.unpack("<Q", b)[0] if len(b) == 8 else None

    def read_cstr(self, addr: int, limit: int = 4096) -> Optional[str]:
        off = self.addr_to_off(addr)
        if off is None:
            return None
        end = self.data.find(b"\0", off, off + limit)
        if end < 0:
            end = min(off + limit, len(self.data))
        return self.data[off:end].decode("utf-8", "replace")

    # ------------------------------------------------------------ load commands
    def _parse_load_commands(self) -> None:
        d = self.data
        off = 32
        end = off + self.sizeofcmds
        if end > len(d):
            raise MachOError("load commands exceed file")
        for _ in range(self.ncmds):
            if off + 8 > end:
                raise MachOError("truncated load command")
            cmd, size = struct.unpack_from("<II", d, off)
            if size < 8 or off + size > end:
                raise MachOError(f"bad load command size {size} at {off:#x}")
            if cmd == LC_SEGMENT_64:
                segname = _cstr(d[off + 8:off + 24])
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<4Q", d, off + 24)
                maxprot, initprot, nsects, _flags = struct.unpack_from("<4I", d, off + 56)
                seg = Segment(segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot)
                so = off + 72
                for _i in range(nsects):
                    sectname = _cstr(d[so:so + 16])
                    sseg = _cstr(d[so + 16:so + 32])
                    addr, ssize = struct.unpack_from("<2Q", d, so + 32)
                    soff, _align, _reloff, _nreloc, flags, r1, r2, _r3 = struct.unpack_from("<8I", d, so + 48)
                    sec = Section(sectname, sseg, addr, ssize, soff, flags, r1, r2)
                    seg.sections.append(sec)
                    self.sections.append(sec)
                    so += 80
                self.segments.append(seg)
            elif cmd == LC_SYMTAB:
                self._symtab = struct.unpack_from("<4I", d, off + 8)  # symoff nsyms stroff strsize
            elif cmd == LC_DYSYMTAB:
                self._dysymtab = struct.unpack_from("<18I", d, off + 8)
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                self._dyld_info = struct.unpack_from("<10I", d, off + 8)
            elif cmd == LC_DYLD_EXPORTS_TRIE:
                self._exports_trie = struct.unpack_from("<2I", d, off + 8)
            elif cmd == LC_DYLD_CHAINED_FIXUPS:
                self._chained = struct.unpack_from("<2I", d, off + 8)
            elif cmd == LC_FUNCTION_STARTS:
                self._fstarts = struct.unpack_from("<2I", d, off + 8)
            elif cmd == LC_CODE_SIGNATURE:
                self._codesig = struct.unpack_from("<2I", d, off + 8)
            elif cmd == LC_UUID:
                u = d[off + 8:off + 24].hex().upper()
                self.uuid = f"{u[0:8]}-{u[8:12]}-{u[12:16]}-{u[16:20]}-{u[20:32]}"
            elif cmd in DYLIB_CMDS or cmd == LC_ID_DYLIB:
                name_off = struct.unpack_from("<I", d, off + 8)[0]
                name = _cstr(d[off + name_off:off + size])
                if cmd == LC_ID_DYLIB:
                    self.install_name = name
                else:
                    self.dylibs.append(name)
            elif cmd == LC_RPATH:
                p = struct.unpack_from("<I", d, off + 8)[0]
                self.rpaths.append(_cstr(d[off + p:off + size]))
            elif cmd == LC_MAIN:
                self.entry_off = struct.unpack_from("<Q", d, off + 8)[0]
            elif cmd == LC_ENCRYPTION_INFO_64:
                cryptoff, cryptsize, cryptid = struct.unpack_from("<3I", d, off + 8)
                self.encryption = {"cryptoff": cryptoff, "cryptsize": cryptsize, "cryptid": cryptid}
            elif cmd == LC_BUILD_VERSION:
                platform, minos, sdk = struct.unpack_from("<3I", d, off + 8)
                self.build = {"platform": PLATFORMS.get(platform, str(platform)),
                              "minos": _ver(minos), "sdk": _ver(sdk)}
            elif cmd == LC_VERSION_MIN_IPHONEOS and not self.build:
                ver, sdk = struct.unpack_from("<2I", d, off + 8)
                self.build = {"platform": "ios", "minos": _ver(ver), "sdk": _ver(sdk)}
            off += size

    # ---------------------------------------------------------------- symbols
    def symbols(self) -> List[Symbol]:
        """symtab entries (non-stab) with addresses; imports have addr 0."""
        if self._symbols is not None:
            return self._symbols
        out: List[Symbol] = []
        if self._symtab:
            symoff, nsyms, stroff, strsize = self._symtab
            d = self.data
            if symoff + nsyms * 16 > len(d) or stroff + strsize > len(d):
                raise MachOError("symtab out of range")
            strtab = d[stroff:stroff + strsize]
            for i in range(nsyms):
                strx, ntype, nsect, ndesc, value = struct.unpack_from("<IBBHQ", d, symoff + i * 16)
                if ntype & N_STAB:
                    continue
                name = _cstr(strtab[strx:strx + 1024]) if strx < strsize else ""
                if not name:
                    continue
                t = ntype & N_TYPE
                if t == N_SECT:
                    out.append(Symbol(name, value, "external" if ntype & N_EXT else "local", nsect))
                elif t == 0 and ntype & N_EXT:
                    lib_ord = (ndesc >> 8) & 0xFF
                    out.append(Symbol(name, 0, "import", 0, self._lib_name(lib_ord)))
        self._symbols = out
        return out

    def _lib_name(self, ordinal: int) -> Optional[str]:
        if 1 <= ordinal <= len(self.dylibs):
            return self.dylibs[ordinal - 1]
        return {0: "self", 0xFE: "dynamic-lookup", 0xFF: "main-executable"}.get(ordinal)

    def defined_symbols(self) -> Dict[str, int]:
        """name -> vmaddr for every defined symbol (symtab + exports)."""
        res: Dict[str, int] = {}
        for s in self.symbols():
            if s.kind != "import" and s.addr:
                res.setdefault(s.name, s.addr)
        for n, a in self.exports().items():
            res.setdefault(n, a)
        return res

    def symbol_at(self, addr: int) -> Optional[str]:
        if self._sym_by_addr is None:
            self._sym_by_addr = {}
            for n, a in self.defined_symbols().items():
                cur = self._sym_by_addr.get(a)
                # prefer non-ltmp, shorter names
                if cur is None or (cur.startswith("ltmp") and not n.startswith("ltmp")):
                    self._sym_by_addr[a] = n
        return self._sym_by_addr.get(addr)

    def exports(self) -> Dict[str, int]:
        if self._exports is not None:
            return self._exports
        res: Dict[str, int] = {}
        trie = None
        if self._exports_trie and self._exports_trie[1]:
            trie = self._exports_trie
        elif self._dyld_info and self._dyld_info[9]:
            trie = (self._dyld_info[8], self._dyld_info[9])
        if trie:
            off, size = trie
            blob = self.data[off:off + size]
            base = self.base
            stack = [(0, "")]
            seen = set()
            while stack:
                node, prefix = stack.pop()
                if node in seen or node >= len(blob):
                    continue
                seen.add(node)
                tsize, p = read_uleb(blob, node)
                if tsize:
                    flags, q = read_uleb(blob, p)
                    if flags & 0x08:      # re-export
                        pass
                    else:
                        value, q = read_uleb(blob, q)
                        kind = flags & 0x3
                        res[prefix] = value if kind == 2 else base + value
                p += tsize
                nchild = blob[p]
                p += 1
                for _ in range(nchild):
                    e = blob.index(b"\0", p)
                    label = blob[p:e].decode("utf-8", "replace")
                    child, p = read_uleb(blob, e + 1)
                    stack.append((child, prefix + label))
        self._exports = res
        return res

    def function_starts(self) -> List[int]:
        if self._func_starts is not None:
            return self._func_starts
        res: List[int] = []
        if self._fstarts and self._fstarts[1]:
            off, size = self._fstarts
            blob = self.data[off:off + size]
            text = self.segment("__TEXT")
            addr = text.vmaddr if text else self.base
            p = 0
            while p < len(blob):
                delta, p = read_uleb(blob, p)
                if delta == 0:
                    break
                addr += delta
                res.append(addr)
        if not res:
            # fall back to symbol addresses inside __text
            t = self.text_section()
            if t:
                res = sorted({s.addr for s in self.symbols() if s.kind != "import" and t.contains(s.addr)})
        self._func_starts = res
        return res

    def function_bounds(self, addr: int) -> Optional[Tuple[int, int]]:
        """(start, end) of the function containing addr, from LC_FUNCTION_STARTS."""
        import bisect
        starts = self.function_starts()
        t = self.text_section()
        if not starts or not t:
            return None
        i = bisect.bisect_right(starts, addr) - 1
        if i < 0:
            return None
        start = starts[i]
        end = starts[i + 1] if i + 1 < len(starts) else t.addr + t.size
        end = min(end, t.addr + t.size) if t.contains(start) else end
        return start, end

    # ----------------------------------------------------- indirect / stubs
    def _indirect_table(self) -> List[int]:
        if not self._dysymtab:
            return []
        indirectsymoff, nindirect = self._dysymtab[12], self._dysymtab[13]
        if not nindirect:
            return []
        return list(struct.unpack_from(f"<{nindirect}I", self.data, indirectsymoff))

    def stub_names(self) -> Dict[int, str]:
        """stub/GOT slot vmaddr -> imported symbol name (via the indirect symbol table)."""
        if self._stub_names is not None:
            return self._stub_names
        res: Dict[int, str] = {}
        ind = self._indirect_table()
        if ind and self._symtab:
            symoff, nsyms, stroff, strsize = self._symtab
            strtab = self.data[stroff:stroff + strsize]

            def name_of(i: int) -> Optional[str]:
                if i & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS) or i >= nsyms:
                    return None
                strx = struct.unpack_from("<I", self.data, symoff + i * 16)[0]
                return _cstr(strtab[strx:strx + 1024]) if strx < strsize else None

            for s in self.sections:
                t = s.type
                if t == S_SYMBOL_STUBS and s.reserved2:
                    n = s.size // s.reserved2
                    for k in range(n):
                        j = s.reserved1 + k
                        if j < len(ind):
                            nm = name_of(ind[j])
                            if nm:
                                res[s.addr + k * s.reserved2] = nm
                elif t in (S_LAZY_SYMBOL_POINTERS, S_NON_LAZY_SYMBOL_POINTERS):
                    for k in range(s.size // 8):
                        j = s.reserved1 + k
                        if j < len(ind):
                            nm = name_of(ind[j])
                            if nm:
                                res[s.addr + k * 8] = nm
        self._stub_names = res
        return res

    # ------------------------------------------------------- chained fixups
    def _parse_chained_header(self) -> None:
        off, size = self._chained
        d = self.data
        if not size or off + 28 > len(d):
            return
        (_ver, starts_off, imports_off, symbols_off, imports_count, imports_format,
         _sym_fmt) = struct.unpack_from("<7I", d, off)
        self._chained_hdr = (starts_off, imports_off, symbols_off, imports_count, imports_format)
        # imports
        imps: List[Tuple[str, int]] = []
        sym_base = off + symbols_off
        ip = off + imports_off
        for i in range(imports_count):
            if imports_format == 1:      # DYLD_CHAINED_IMPORT
                v = struct.unpack_from("<I", d, ip + i * 4)[0]
                name_off = v >> 9
                addend = 0
            elif imports_format == 2:    # DYLD_CHAINED_IMPORT_ADDEND
                v, addend = struct.unpack_from("<Ii", d, ip + i * 8)
                name_off = v >> 9
            elif imports_format == 3:    # DYLD_CHAINED_IMPORT_ADDEND64
                v, addend = struct.unpack_from("<Qq", d, ip + i * 16)
                name_off = v >> 32
            else:
                raise MachOError(f"unknown chained import format {imports_format}")
            e = d.find(b"\0", sym_base + name_off)
            imps.append((d[sym_base + name_off:e].decode("utf-8", "replace"), addend))
        self._imports_by_ordinal = imps
        # starts per segment
        si = off + starts_off
        seg_count = struct.unpack_from("<I", d, si)[0]
        self._chain_starts: List[Optional[dict]] = []
        for i in range(seg_count):
            so = struct.unpack_from("<I", d, si + 4 + i * 4)[0]
            if so == 0:
                self._chain_starts.append(None)
                continue
            b = si + so
            ssize, page_size, ptr_fmt = struct.unpack_from("<IHH", d, b)
            seg_offset, max_valid, page_count = struct.unpack_from("<QIH", d, b + 8)
            pages = list(struct.unpack_from(f"<{page_count}H", d, b + 22))
            self._chain_starts.append({"page_size": page_size, "format": ptr_fmt, "seg_offset": seg_offset,
                                       "pages": pages})
            if i < len(self.segments):
                self._seg_ptr_format[i] = ptr_fmt

    @property
    def has_chained_fixups(self) -> bool:
        return bool(self._chained)

    def _decode_chained(self, raw: int, fmt: int) -> Tuple[Fixup, int]:
        """returns (fixup, next-stride-count)"""
        if fmt in _ARM64E_FORMATS:
            nxt = (raw >> 51) & 0x7FF
            auth = bool(raw >> 63)
            bind = bool((raw >> 62) & 1)
            if bind:
                ordinal = raw & (0xFFFFFF if fmt == DYLD_CHAINED_PTR_ARM64E_USERLAND24 else 0xFFFF)
                addend = 0 if auth else _sext((raw >> 32) & 0x7FFFF, 19)
                name, iadd = self._import(ordinal)
                return Fixup("bind", name=name, addend=addend + iadd, auth=auth), nxt
            if auth:
                target = raw & 0xFFFFFFFF
                return Fixup("rebase", target=self.base + target, auth=True), nxt
            target = raw & 0x7FFFFFFFFFF
            high8 = (raw >> 43) & 0xFF
            if fmt == DYLD_CHAINED_PTR_ARM64E:
                val = target | (high8 << 56)          # vmaddr
            else:
                val = (self.base + target) | (high8 << 56)
            return Fixup("rebase", target=val), nxt
        if fmt in (DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET):
            nxt = (raw >> 51) & 0xFFF
            if raw >> 63:
                ordinal = raw & 0xFFFFFF
                addend = (raw >> 24) & 0xFF
                name, iadd = self._import(ordinal)
                return Fixup("bind", name=name, addend=addend + iadd), nxt
            target = raw & 0xFFFFFFFFF
            high8 = (raw >> 36) & 0xFF
            if fmt == DYLD_CHAINED_PTR_64_OFFSET:
                target += self.base
            return Fixup("rebase", target=target | (high8 << 56)), nxt
        raise MachOError(f"unsupported chained pointer format {fmt}")

    def _import(self, ordinal: int) -> Tuple[Optional[str], int]:
        imps = self._imports_by_ordinal or []
        if 0 <= ordinal < len(imps):
            return imps[ordinal]
        return None, 0

    def iter_chained_fixups(self) -> Iterator[Tuple[int, Fixup]]:
        """walk every chain; yields (vmaddr, Fixup)."""
        if not self._chained:
            return
        for idx, st in enumerate(self._chain_starts):
            if not st or idx >= len(self.segments):
                continue
            fmt = st["format"]
            stride = 8 if fmt in _ARM64E_FORMATS else 4
            seg = self.segments[idx]
            for pi, start in enumerate(st["pages"]):
                if start == 0xFFFF:
                    continue
                addr = self.base + st["seg_offset"] + pi * st["page_size"] + start
                for _ in range(1 << 16):
                    raw = self.read_u64(addr)
                    if raw is None:
                        break
                    fx, nxt = self._decode_chained(raw, fmt)
                    yield addr, fx
                    if not nxt:
                        break
                    addr += nxt * stride
                    if not seg.contains(addr):
                        break

    def _classic_bind_map(self) -> Dict[int, str]:
        if self._classic_binds is not None:
            return self._classic_binds
        res: Dict[int, str] = {}
        if self._dyld_info:
            (_ro, _rs, bind_off, bind_size, wbo, wbs, lazy_off, lazy_size, _eo, _es) = self._dyld_info
            for off, size in ((bind_off, bind_size), (wbo, wbs), (lazy_off, lazy_size)):
                if size:
                    try:
                        self._run_bind_opcodes(self.data[off:off + size], res)
                    except (IndexError, MachOError, struct.error):
                        pass
        self._classic_binds = res
        return res

    def _run_bind_opcodes(self, ops: bytes, out: Dict[int, str]) -> None:
        p = 0
        seg_i = 0
        seg_off = 0
        sym = None
        while p < len(ops):
            b = ops[p]
            p += 1
            op, imm = b & 0xF0, b & 0x0F
            if op == 0x00:          # DONE (lazy streams continue)
                continue
            elif op in (0x10, 0x30):   # SET_DYLIB_ORDINAL_IMM / SPECIAL
                pass
            elif op == 0x20:        # SET_DYLIB_ORDINAL_ULEB
                _, p = read_uleb(ops, p)
            elif op == 0x40:        # SET_SYMBOL_TRAILING_FLAGS_IMM
                e = ops.index(b"\0", p)
                sym = ops[p:e].decode("utf-8", "replace")
                p = e + 1
            elif op == 0x50:        # SET_TYPE_IMM
                pass
            elif op == 0x60:        # SET_ADDEND_SLEB
                _, p = read_sleb(ops, p)
            elif op == 0x70:        # SET_SEGMENT_AND_OFFSET_ULEB
                seg_i = imm
                seg_off, p = read_uleb(ops, p)
            elif op == 0x80:        # ADD_ADDR_ULEB
                v, p = read_uleb(ops, p)
                seg_off = (seg_off + v) & 0xFFFFFFFFFFFFFFFF
            elif op == 0x90:        # DO_BIND
                out[self.segments[seg_i].vmaddr + seg_off] = sym
                seg_off += 8
            elif op == 0xA0:        # DO_BIND_ADD_ADDR_ULEB
                out[self.segments[seg_i].vmaddr + seg_off] = sym
                v, p = read_uleb(ops, p)
                seg_off = (seg_off + 8 + v) & 0xFFFFFFFFFFFFFFFF
            elif op == 0xB0:        # DO_BIND_ADD_ADDR_IMM_SCALED
                out[self.segments[seg_i].vmaddr + seg_off] = sym
                seg_off += 8 + imm * 8
            elif op == 0xC0:        # DO_BIND_ULEB_TIMES_SKIPPING_ULEB
                count, p = read_uleb(ops, p)
                skip, p = read_uleb(ops, p)
                for _ in range(count):
                    out[self.segments[seg_i].vmaddr + seg_off] = sym
                    seg_off += 8 + skip
            else:
                raise MachOError(f"bad bind opcode {b:#x}")

    def read_ptr(self, addr: int) -> Optional[Fixup]:
        """decode the pointer stored at vmaddr; None if unreadable, Fixup('rebase', 0) for NULL."""
        raw = self.read_u64(addr)
        if raw is None:
            return None
        if self._chained:
            seg = self.segment_for(addr)
            if seg is not None:
                idx = self.segments.index(seg)
                fmt = self._seg_ptr_format.get(idx)
                if fmt is not None:
                    if raw == 0:
                        return Fixup("rebase", target=0)
                    return self._decode_chained(raw, fmt)[0]
            return Fixup("rebase", target=raw)
        if raw == 0:
            nm = self._classic_bind_map().get(addr)
            if nm:
                return Fixup("bind", name=nm)
        return Fixup("rebase", target=raw)

    def ptr_target(self, addr: int) -> int:
        """pointer value as a vmaddr (0 for binds/null); strips tag/high bits."""
        f = self.read_ptr(addr)
        if not f or f.kind != "rebase":
            return 0
        return f.target & 0x00FFFFFFFFFFFFFF

    # ------------------------------------------------------------- summary
    def summary(self) -> Dict:
        t = self.text_section()
        return {
            "arch": self.arch,
            "filetype": {2: "execute", 6: "dylib", 8: "bundle"}.get(self.filetype, self.filetype),
            "uuid": self.uuid,
            "sha256": self.sha256(),
            "code_sha256": self.code_sha256(),
            "encrypted": self.is_encrypted,
            "build": self.build,
            "install_name": self.install_name,
            "base": hex(self.base),
            "text": {"addr": hex(t.addr), "size": t.size} if t else None,
            "segments": [{"name": s.name, "vmaddr": hex(s.vmaddr), "vmsize": s.vmsize,
                          "fileoff": s.fileoff, "filesize": s.filesize} for s in self.segments],
            "dylibs": self.dylibs,
            "chained_fixups": self.has_chained_fixups,
            "functions": len(self.function_starts()),
            "symbols": len(self.symbols()),
            "exports": len(self.exports()),
        }

    def code_sha256(self) -> Optional[str]:
        """SHA-256 over the contents of every __TEXT section, in load-command order.

        This is the version key. Unlike the file hash it survives what LiveContainer/signers do to an
        imported app (MH_EXECUTE->MH_DYLIB, extra load commands, re-signing), and the device agent
        computes the identical value from live memory (__TEXT is never rebased), so a mismatch on an
        otherwise identical build means the code was patched at runtime."""
        seg = self.segment("__TEXT")
        if not seg:
            return None
        h = hashlib.sha256()
        for s in seg.sections:
            if s.flags & 0xFF in (0x1, 0xC):    # S_ZEROFILL / S_GB_ZEROFILL have no file bytes
                continue
            h.update(self.data[s.offset:s.offset + s.size])
        return h.hexdigest()


def _ver(v: int) -> str:
    return f"{v >> 16}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def _sext(v: int, bits: int) -> int:
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


# --------------------------------------------------------------- containers
def slices(data: bytes) -> List[Tuple[str, int, int]]:
    """[(arch, offset, size)] for a fat or thin file."""
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        n = struct.unpack_from(">I", data, 4)[0]
        if n > 64:
            raise MachOError("implausible fat arch count")
        out = []
        for i in range(n):
            if magic_be == FAT_MAGIC:
                cpu, sub, off, size, _al = struct.unpack_from(">5I", data, 8 + i * 20)
            else:
                cpu, sub, off, size, _al, _r = struct.unpack_from(">2I2Q2I", data, 8 + i * 32)
            arch = "arm64e" if cpu == CPU_TYPE_ARM64 and (sub & CPU_SUBTYPE_MASK) == 2 else \
                "arm64" if cpu == CPU_TYPE_ARM64 else "x86_64" if cpu == CPU_TYPE_X86_64 else f"cpu{cpu:#x}"
            out.append((arch, off, size))
        return out
    m = MachO(data)
    return [(m.arch, 0, len(data))]


def load(data: bytes, arch: Optional[str] = None) -> MachO:
    """pick a slice: requested arch, else arm64 (what LiveContainer runs), else the first 64-bit one."""
    sl = slices(data)
    if arch:
        for a, off, size in sl:
            if a == arch:
                return MachO(data[off:off + size])
        raise MachOError(f"no {arch} slice (have {', '.join(a for a, _, _ in sl)})")
    order = sorted(sl, key=lambda s: {"arm64": 0, "arm64e": 1}.get(s[0], 2))
    last = None
    for a, off, size in order:
        try:
            return MachO(data[off:off + size])
        except MachOError as e:
            last = e
    raise last or MachOError("no usable slice")


def load_file(path: str, arch: Optional[str] = None) -> MachO:
    with open(path, "rb") as f:
        return load(f.read(), arch)
