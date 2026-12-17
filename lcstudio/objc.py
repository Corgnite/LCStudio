# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static ObjC metadata reader (classes, metaclasses, categories, methods, ivars, properties).

Handles pointer and relative ("small") method lists, chained-fixup pointers and Swift class bits.
Method IMPs are vmaddrs, so a hook declared as "-[Class sel]" can be resolved statically to an
address and then fingerprinted for re-discovery.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .macho import MachO

RO_META = 0x1
SMALL_METHOD_LIST = 0x80000000
DIRECT_SELECTORS = 0x40000000


@dataclass
class Method:
    name: str
    types: str
    imp: int
    meta: bool = False

    @property
    def spec(self) -> str:
        return ("+" if self.meta else "-") + self.name


@dataclass
class Ivar:
    name: str
    type: str
    offset: Optional[int]
    size: int


@dataclass
class Prop:
    name: str
    attributes: str


@dataclass
class ObjCClass:
    name: str
    addr: int
    superclass: Optional[str]
    instance_size: int = 0
    swift: bool = False
    methods: List[Method] = field(default_factory=list)
    class_methods: List[Method] = field(default_factory=list)
    ivars: List[Ivar] = field(default_factory=list)
    props: List[Prop] = field(default_factory=list)
    protocols: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)

    def all_methods(self) -> List[Method]:
        return self.methods + self.class_methods

    def find(self, sel: str, meta: bool = False) -> Optional[Method]:
        for m in (self.class_methods if meta else self.methods):
            if m.name == sel:
                return m
        return None

    def to_json(self, detail: bool = True) -> Dict:
        d = {"name": self.name, "addr": hex(self.addr), "superclass": self.superclass,
             "instance_size": self.instance_size, "swift": self.swift}
        if detail:
            d["methods"] = [{"sel": m.spec, "types": m.types, "imp": hex(m.imp)} for m in self.all_methods()]
            d["ivars"] = [{"name": i.name, "type": i.type, "offset": i.offset, "size": i.size} for i in self.ivars]
            d["props"] = [{"name": p.name, "attributes": p.attributes} for p in self.props]
            d["protocols"] = self.protocols
            if self.categories:
                d["categories"] = self.categories
        return d


class ObjCReader:
    def __init__(self, macho: MachO):
        self.m = macho
        self._classes: Optional[Dict[str, ObjCClass]] = None
        self._by_addr: Dict[int, ObjCClass] = {}
        self._imp_index: Optional[Dict[int, List[str]]] = None

    # pointer helpers ---------------------------------------------------------
    def _ptr(self, addr: int) -> int:
        return self.m.ptr_target(addr)

    def _str_at_ptr(self, addr: int) -> Optional[str]:
        t = self._ptr(addr)
        return self.m.read_cstr(t) if t else None

    def _class_name_ref(self, addr: int) -> Optional[str]:
        """name for a class pointer field (rebase -> local class, bind -> _OBJC_CLASS_$_Name)."""
        f = self.m.read_ptr(addr)
        if not f:
            return None
        if f.kind == "bind":
            n = f.name or ""
            for p in ("_OBJC_CLASS_$_", "_OBJC_METACLASS_$_"):
                if n.startswith(p):
                    return n[len(p):]
            return n or None
        if not f.target:
            return None
        c = self._class_at(f.target & 0x00FFFFFFFFFFFFFF)
        return c.name if c else None

    # parsing -------------------------------------------------------------
    def classes(self) -> Dict[str, ObjCClass]:
        if self._classes is not None:
            return self._classes
        self._classes = {}
        for sec in self.m.sections_named("__objc_classlist"):
            for i in range(sec.size // 8):
                ca = self._ptr(sec.addr + i * 8)
                if ca:
                    c = self._class_at(ca)
                    if c:
                        self._classes.setdefault(c.name, c)
        for sec in self.m.sections_named("__objc_catlist"):
            for i in range(sec.size // 8):
                cat = self._ptr(sec.addr + i * 8)
                if cat:
                    self._apply_category(cat)
        return self._classes

    def _class_at(self, addr: int, meta: bool = False) -> Optional[ObjCClass]:
        if addr in self._by_addr:
            return self._by_addr[addr]
        data = self.m.ptr_target(addr + 32)
        if not data:
            return None
        swift = bool(data & 0x3)
        ro = data & ~0x7
        flags = self.m.read_u32(ro)
        if flags is None:
            return None
        name = self._str_at_ptr(ro + 24) or f"<anon@{addr:#x}>"
        c = ObjCClass(name=name, addr=addr, superclass=None, swift=swift)
        c.instance_size = self.m.read_u32(ro + 8) or 0
        self._by_addr[addr] = c
        if meta:
            return c
        c.superclass = self._class_name_ref(addr + 8)
        c.methods = self._methods(self._ptr(ro + 32), False)
        c.ivars = self._ivars(self._ptr(ro + 48))
        c.props = self._props(self._ptr(ro + 64))
        c.protocols = self._protocols(self._ptr(ro + 40))
        isa = self._ptr(addr)
        if isa:
            mdata = self.m.ptr_target(isa + 32) & ~0x7
            if mdata:
                c.class_methods = self._methods(self._ptr(mdata + 32), True)
        return c

    def _apply_category(self, cat: int) -> None:
        name = self._str_at_ptr(cat) or "?"
        cls = self._class_name_ref(cat + 8)
        if not cls:
            return
        target = self._classes.get(cls)
        if target is None:
            # category on an external class: record it as a pseudo class so its methods are visible
            target = self._classes.setdefault(cls, ObjCClass(name=cls, addr=0, superclass=None))
        target.categories.append(name)
        target.methods += self._methods(self._ptr(cat + 16), False)
        target.class_methods += self._methods(self._ptr(cat + 24), True)
        target.props += self._props(self._ptr(cat + 40))

    def _methods(self, ml: int, meta: bool) -> List[Method]:
        if not ml:
            return []
        hdr = self.m.read_u32(ml)
        count = self.m.read_u32(ml + 4)
        if hdr is None or count is None or count > 100000:
            return []
        entsize = hdr & 0xFFFC
        out: List[Method] = []
        base = ml + 8
        if hdr & SMALL_METHOD_LIST:
            for i in range(count):
                e = base + i * entsize
                no, to, io = (self.m.read_i32(e), self.m.read_i32(e + 4), self.m.read_i32(e + 8))
                if no is None:
                    break
                if hdr & DIRECT_SELECTORS:
                    name = self.m.read_cstr(e + no)
                else:
                    name = self._str_at_ptr(e + no)
                types = self.m.read_cstr(e + 4 + to) or ""
                out.append(Method(name or "?", types, (e + 8 + io) if io else 0, meta))
        else:
            for i in range(count):
                e = base + i * entsize
                name = self._str_at_ptr(e) or "?"
                types = self._str_at_ptr(e + 8) or ""
                imp = self._ptr(e + 16)
                out.append(Method(name, types, imp, meta))
        return out

    def _ivars(self, il: int) -> List[Ivar]:
        if not il:
            return []
        entsize = (self.m.read_u32(il) or 32)
        count = self.m.read_u32(il + 4) or 0
        out = []
        for i in range(min(count, 100000)):
            e = il + 8 + i * entsize
            offp = self._ptr(e)
            off = self.m.read_u32(offp) if offp else None
            out.append(Ivar(self._str_at_ptr(e + 8) or "?", self._str_at_ptr(e + 16) or "",
                            off, self.m.read_u32(e + 28) or 0))
        return out

    def _props(self, pl: int) -> List[Prop]:
        if not pl:
            return []
        entsize = self.m.read_u32(pl) or 16
        count = self.m.read_u32(pl + 4) or 0
        return [Prop(self._str_at_ptr(pl + 8 + i * entsize) or "?",
                     self._str_at_ptr(pl + 8 + i * entsize + 8) or "") for i in range(min(count, 100000))]

    def _protocols(self, pl: int) -> List[str]:
        if not pl:
            return []
        count = self.m.read_u64(pl) or 0
        out = []
        for i in range(min(count, 10000)):
            f = self.m.read_ptr(pl + 8 + i * 8)
            if f and f.kind == "rebase" and f.target:
                out.append(self._str_at_ptr((f.target & 0x00FFFFFFFFFFFFFF) + 8) or "?")
            elif f and f.kind == "bind":
                out.append((f.name or "?").replace("__OBJC_PROTOCOL_$_", ""))
        return out

    # lookups -------------------------------------------------------------
    def find_method(self, cls: str, sel: str, meta: bool = False) -> Optional[Method]:
        c = self.classes().get(cls)
        return c.find(sel, meta) if c else None

    def imp_index(self) -> Dict[int, List[str]]:
        """imp vmaddr -> ["-[Class sel]", ...]"""
        if self._imp_index is None:
            idx: Dict[int, List[str]] = {}
            for c in self.classes().values():
                for m in c.all_methods():
                    if m.imp:
                        idx.setdefault(m.imp, []).append(f"{'+' if m.meta else '-'}[{c.name} {m.name}]")
            self._imp_index = idx
        return self._imp_index

    def selrefs(self) -> Dict[int, str]:
        """__objc_selrefs slot vmaddr -> selector string (stable anchors for fuzzy matching)."""
        out: Dict[int, str] = {}
        for sec in self.m.sections_named("__objc_selrefs"):
            for i in range(sec.size // 8):
                s = self._str_at_ptr(sec.addr + i * 8)
                if s:
                    out[sec.addr + i * 8] = s
        return out

    def classrefs(self) -> Dict[int, str]:
        out: Dict[int, str] = {}
        for sec in self.m.sections_named("__objc_classrefs") + self.m.sections_named("__objc_superrefs"):
            for i in range(sec.size // 8):
                n = self._class_name_ref(sec.addr + i * 8)
                if n:
                    out[sec.addr + i * 8] = n
        return out


def parse_method_spec(spec: str):
    """'-[Class sel:]', '+[Class sel]', 'Class sel:', 'Class +sel' -> (class, sel, meta)."""
    s = spec.strip()
    meta = False
    if s[:2] in ("-[", "+["):
        meta = s[0] == "+"
        s = s[2:].rstrip("]")
    parts = s.split()
    if len(parts) != 2:
        raise ValueError(f"bad method spec {spec!r}; use '-[Class sel:]' or 'Class sel:'")
    cls, sel = parts
    if sel[0] in "+-":
        meta = sel[0] == "+"
        sel = sel[1:]
    if cls.startswith("+"):
        meta, cls = True, cls[1:]
    return cls, sel, meta
