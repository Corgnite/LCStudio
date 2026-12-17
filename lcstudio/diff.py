# SPDX-License-Identifier: AGPL-3.0-or-later
"""Binary diff (old vs new app build) -> machine-readable JSON report."""
from __future__ import annotations

from typing import Dict, List, Optional

from .index import FuncIndex
from .ipa import Binary
from .objc import ObjCReader


def _body_hash_by_addr(idx: FuncIndex) -> Dict[int, str]:
    return {f.start: f.hash for f in idx.funcs}


def diff_binaries(old: Binary, new: Binary, table: Optional[dict] = None, max_list: int = 0) -> dict:
    mo, mn = old.macho, new.macho
    rep: dict = {"old": old.identity(), "new": new.identity()}
    for b, side in ((old, "old"), (new, "new")):
        if b.macho.is_encrypted:
            rep.setdefault("warnings", []).append(f"{side} binary is encrypted; code diff is meaningless")
    rep["same_binary"] = mo.sha256() == mn.sha256()

    io, inew = FuncIndex(mo), FuncIndex(mn)
    ho, hn = _body_hash_by_addr(io), _body_hash_by_addr(inew)

    # --- symbols ---------------------------------------------------------
    so, sn = mo.defined_symbols(), mn.defined_symbols()
    so = {k: v for k, v in so.items() if not k.startswith(("ltmp", "l_", "lCPI"))}
    sn = {k: v for k, v in sn.items() if not k.startswith(("ltmp", "l_", "lCPI"))}
    added = sorted(set(sn) - set(so))
    removed = sorted(set(so) - set(sn))
    moved, body_changed = [], []
    unchanged = 0
    for name in sorted(set(so) & set(sn)):
        a, b = so[name] - mo.base, sn[name] - mn.base
        if ho.get(so[name]) and hn.get(sn[name]) and ho[so[name]] != hn[sn[name]]:
            body_changed.append(name)
        if a != b:
            moved.append({"name": name, "old": hex(so[name]), "new": hex(sn[name]), "delta": b - a})
        else:
            unchanged += 1
    # renames: removed + added whose bodies hash the same (unique on both sides)
    rem_by_hash: Dict[str, List[str]] = {}
    for n in removed:
        h = ho.get(so[n])
        if h:
            rem_by_hash.setdefault(h, []).append(n)
    renamed = []
    for n in added:
        h = hn.get(sn[n])
        if h and len(rem_by_hash.get(h, [])) == 1:
            renamed.append({"old": rem_by_hash[h][0], "new": n, "old_addr": hex(so[rem_by_hash[h][0]]),
                            "new_addr": hex(sn[n])})
    rn_old = {r["old"] for r in renamed}
    rn_new = {r["new"] for r in renamed}
    rep["symbols"] = {"added": [n for n in added if n not in rn_new], "removed": [n for n in removed if n not in rn_old],
                      "renamed": renamed, "moved": moved, "body_changed": body_changed, "unchanged": unchanged}

    # --- objc ------------------------------------------------------------
    co, cn = ObjCReader(mo).classes(), ObjCReader(mn).classes()
    oc = {"classes_added": sorted(set(cn) - set(co)), "classes_removed": sorted(set(co) - set(cn)),
          "methods_added": [], "methods_removed": [], "types_changed": [], "body_changed": [], "imp_drift": [],
          "ivars_changed": []}
    for name in sorted(set(co) & set(cn)):
        a, b = co[name], cn[name]
        ma = {m.spec: m for m in a.all_methods()}
        mb = {m.spec: m for m in b.all_methods()}
        for s in sorted(set(mb) - set(ma)):
            oc["methods_added"].append(f"{s[0]}[{name} {s[1:]}]")
        for s in sorted(set(ma) - set(mb)):
            oc["methods_removed"].append(f"{s[0]}[{name} {s[1:]}]")
        for s in sorted(set(ma) & set(mb)):
            x, y = ma[s], mb[s]
            label = f"{s[0]}[{name} {s[1:]}]"
            if x.types != y.types:
                oc["types_changed"].append({"method": label, "old": x.types, "new": y.types})
            if x.imp and y.imp:
                if ho.get(x.imp) and hn.get(y.imp) and ho[x.imp] != hn[y.imp]:
                    oc["body_changed"].append(label)
                d = (y.imp - mn.base) - (x.imp - mo.base)
                if d:
                    oc["imp_drift"].append({"method": label, "old": hex(x.imp), "new": hex(y.imp), "delta": d})
        iva = {i.name: i for i in a.ivars}
        ivb = {i.name: i for i in b.ivars}
        for n in sorted(set(iva) | set(ivb)):
            x, y = iva.get(n), ivb.get(n)
            if not x or not y or x.offset != y.offset or x.type != y.type:
                oc["ivars_changed"].append({"class": name, "ivar": n,
                                            "old": {"offset": x.offset, "type": x.type} if x else None,
                                            "new": {"offset": y.offset, "type": y.type} if y else None})
    rep["objc"] = oc

    # --- functions / layout ----------------------------------------------
    hashes_o = {f.hash for f in io.funcs}
    hashes_n = {f.hash for f in inew.funcs}
    rep["functions"] = {"old": len(io.funcs), "new": len(inew.funcs),
                        "bodies_only_in_old": len(hashes_o - hashes_n), "bodies_only_in_new": len(hashes_n - hashes_o),
                        "bodies_shared": len(hashes_o & hashes_n)}
    segs = []
    for s in mn.segments:
        o = mo.segment(s.name)
        segs.append({"name": s.name, "old_vmaddr": hex(o.vmaddr) if o else None, "new_vmaddr": hex(s.vmaddr),
                     "old_size": o.vmsize if o else None, "new_size": s.vmsize})
    rep["segments"] = segs
    rep["dylibs"] = {"added": sorted(set(mn.dylibs) - set(mo.dylibs)), "removed": sorted(set(mo.dylibs) - set(mn.dylibs))}

    # --- hooks -----------------------------------------------------------
    if table is not None:
        from .hooks import verify_table
        rep["hooks"] = verify_table(table, new)

    rep["summary"] = {
        "symbols_added": len(rep["symbols"]["added"]), "symbols_removed": len(rep["symbols"]["removed"]),
        "symbols_renamed": len(renamed), "symbols_moved": len(moved), "symbols_body_changed": len(body_changed),
        "classes_added": len(oc["classes_added"]), "classes_removed": len(oc["classes_removed"]),
        "methods_added": len(oc["methods_added"]), "methods_removed": len(oc["methods_removed"]),
        "methods_types_changed": len(oc["types_changed"]), "methods_body_changed": len(oc["body_changed"]),
        "ivars_changed": len(oc["ivars_changed"]),
    }
    if table is not None:
        rep["summary"]["hooks"] = rep["hooks"]["counts"]
        rep["summary"]["hooks_need_review"] = rep["hooks"]["needs_review"]
    if max_list:
        _truncate(rep, max_list)
    return rep


def _truncate(o, n):
    if isinstance(o, dict):
        for k, v in list(o.items()):
            if isinstance(v, list) and len(v) > n:
                o[k] = v[:n] + [f"... {len(v) - n} more"]
            else:
                _truncate(v, n)
    elif isinstance(o, list):
        for x in o:
            _truncate(x, n)
