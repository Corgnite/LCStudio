# SPDX-License-Identifier: AGPL-3.0-or-later
"""lcstudio command line. Every command prints JSON (machine-readable) unless noted.

Device (needs the agent running in a guest app):
  connect TARGET [--token T]    TARGET = IP[:PORT] | usb[:PORT] | mailbox:DIR ; saves it as default
  info | selftest | fingerprint | images | segments [IMAGE] | regions
  classlist [FILTER] [--image main] | methods CLASS | ivars CLASS | props CLASS
  symbols [--image I] [--filter F] | scan PATTERN [--mask M] [--image I]
  disasm ADDR [LEN] | read ADDR [LEN] | readstr ADDR | write ADDR HEX | patch ADDR HEX | unpatch ID
  hook TARGET [--action trace|return|block] [--value V] | trace TARGET | trace --class C | unhook ID | hooks
  log [--follow] | call SPEC [ARG...] [--target $n] | instances CLASS | getivar OBJ IVAR | setivar OBJ IVAR VALUE | dump OBJ
  pull [--out FILE] | rpc METHOD [JSON] | repl
Offline (no device):
  inspect BIN | classes BIN [FILTER] | sig BIN ADDR|SPEC | find BIN PATTERN | sdisasm BIN ADDR [LEN]
  diff OLD NEW [--hooks TABLE] [-o OUT]
  init [DIR] | hooks init BIN | hooks add ID TARGET [--patch HEX] | hooks list | hooks update NEW
  hooks verify BIN | hooks gen [--out DIR] | hooks check-device
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shlex
import sys
import time
from typing import Any, List, Optional

from . import __version__


def out(obj: Any, args=None) -> None:
    compact = getattr(args, "compact", False)
    sys.stdout.write(json.dumps(obj, indent=None if compact else 2, default=str) + "\n")
    sys.stdout.flush()


def die(msg: str, code: int = 1, **extra) -> None:
    sys.stdout.write(json.dumps({"error": msg, **extra}) + "\n")
    sys.exit(code)


# ------------------------------------------------------------------ device helpers
def _client(args):
    from .client import Client, TransportError
    from .workspace import load_devices
    target = getattr(args, "device", None) or os.environ.get("LCSTUDIO_DEVICE")
    devs = load_devices()
    if not target:
        target = devs.get("default")
    if not target:
        die("no device: run `lcstudio connect <ip>` (or set LCSTUDIO_DEVICE)")
    token = getattr(args, "token", None) or os.environ.get("LCSTUDIO_TOKEN") or devs["devices"].get(target, {}).get("token")
    try:
        return Client(target, token=token, timeout=getattr(args, "timeout", 15) or 15)
    except (TransportError, OSError) as e:
        die(str(e), 2, target=target)


def _rpc(args, method: str, params: Optional[dict] = None, timeout: Optional[float] = None):
    from .client import RPCError, TransportError
    c = _client(args)
    try:
        return c.call(method, params or {}, timeout=timeout)
    except RPCError as e:
        die(e.message, 3, code=e.code, method=method)
    except TransportError as e:
        die(str(e), 2, method=method)
    finally:
        c.close()


def _num_or_str(v: str):
    try:
        return json.loads(v)
    except ValueError:
        return v


# ------------------------------------------------------------------ device commands
def cmd_connect(args):
    from .client import Client, RPCError, TransportError
    from .workspace import save_device
    try:
        c = Client(args.target, token=args.token, timeout=args.timeout or 15)
        info = c.call("info")
        c.close()
    except (TransportError, RPCError, OSError) as e:
        die(str(e), 2, target=args.target, hints=[
            "keep the guest app in the foreground (iOS suspends background apps)",
            "check Documents/LCStudio/endpoint.json + config.json in the app's container for port/token",
            "LAN blocked? try `lcstudio connect usb` (usbmuxd/iloader pairing) or `mailbox:<synced dir>`"])
    save_device(args.target, args.token)
    out({"connected": args.target, "saved_as_default": True, "hello": c.hello, "info": info}, args)


def cmd_simple(method, keymap=None, mainthread=False):
    def run(args):
        params = {}
        for k, v in (keymap or {}).items():
            val = getattr(args, v, None)
            if val is not None:
                params[k] = val
        out(_rpc(args, method, params), args)
    return run


def cmd_hook(args):
    p = {"target": args.target, "action": args.action}
    if args.value is not None:
        p["value"] = _num_or_str(args.value)
    if args.float:
        p["float"] = True
    if args.mode:
        p["mode"] = args.mode
    out(_rpc(args, "hook", p), args)


def cmd_trace(args):
    from .client import RPCError
    c = _client(args)
    try:
        if args.cls:
            r = c.call("trace", {"class": args.cls, "filter": args.filter, "stream": True}, timeout=60)
        else:
            r = c.call("trace", {"target": args.target, "stream": True, "describe": args.describe})
        out({"installed": r}, args)
        if args.seconds == 0:
            return
        end = time.time() + args.seconds if args.seconds > 0 else None
        for ev in c.events(timeout=None if end is None else max(0.1, end - time.time())):
            if ev.get("type") in ("trace", "version_changed", "lifecycle"):
                sys.stdout.write(json.dumps(ev) + "\n")
                sys.stdout.flush()
            if end and time.time() > end:
                break
    except RPCError as e:
        die(e.message, 3, code=e.code)
    except KeyboardInterrupt:
        pass
    finally:
        if args.remove and 'r' in dir():
            ids = [h["id"] for h in (r.get("hooks") or [])] if isinstance(r, dict) and "hooks" in r else [r.get("id")] if isinstance(r, dict) else []
            for i in ids:
                try:
                    c.call("unhook", {"id": i})
                except Exception:
                    pass
        c.close()


def cmd_log(args):
    c = _client(args)
    try:
        last = 0
        r = c.call("trace_read", {"since": args.since, "limit": args.limit})
        for ev in r["events"]:
            sys.stdout.write(json.dumps(ev) + "\n")
        last = r["last_seq"]
        if not args.follow:
            return
        c.call("log_stream", {"enable": True})
        for ev in c.events():
            sys.stdout.write(json.dumps(ev) + "\n")
            sys.stdout.flush()
    except KeyboardInterrupt:
        pass
    finally:
        c.close()


def cmd_call(args):
    p = {"method": args.spec, "args": [_num_or_str(a) for a in args.args], "describe": args.describe}
    if args.target:
        p["target"] = args.target
    out(_rpc(args, "call", p, timeout=30), args)


def cmd_pull(args):
    from .macho import load
    c = _client(args)
    try:
        ident = c.call("info")["identity"]
        buf = bytearray()
        off = 0
        while True:
            r = c.call("pull", {"path": args.path, "offset": off, "len": 4 << 20}, timeout=120)
            chunk = base64.b64decode(r["data"])
            buf += chunk
            off += len(chunk)
            sys.stderr.write(f"\rpull {off}/{r['size']}")
            if r["eof"] or not chunk:
                break
        sys.stderr.write("\n")
    finally:
        c.close()
    data = bytes(buf)
    res = {"path": args.path, "size": len(data), "sha256_file": hashlib.sha256(data).hexdigest()}
    try:
        m = load(data)
        res["code_sha256"] = m.code_sha256()
        res["uuid"] = m.uuid
        res["matches_live_image"] = m.code_sha256() == ident.get("code_sha256")
    except Exception as e:  # noqa: BLE001
        res["parse_error"] = str(e)
    dest = args.out
    if not dest:
        from .workspace import Workspace
        ws = Workspace.find()
        name = f"{ident.get('bundle_id')}-{(res.get('code_sha256') or 'x')[:12]}.bin"
        dest = ws.cache_path(name) if ws else name
    with open(dest, "wb") as f:
        f.write(data)
    res["saved"] = os.path.abspath(dest)
    out(res, args)


def cmd_rpc(args):
    params = json.loads(args.params) if args.params else {}
    out(_rpc(args, args.method, params, timeout=args.timeout), args)


def cmd_repl(args):
    """interactive: `method {json}` or any CLI device subcommand, e.g. `methods Player`."""
    c = _client(args)
    c.on_event = lambda ev: sys.stdout.write("\n[event] " + json.dumps(ev) + "\n> ") if ev.get("type") != "hello" else None
    print(json.dumps({"connected": c.target, "hello": c.hello}))
    try:
        import readline  # noqa: F401
    except ImportError:
        pass
    parser = build_parser()
    while True:
        try:
            line = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not line:
            continue
        if line in ("quit", "exit"):
            break
        first, _, rest = line.partition(" ")
        if rest.strip().startswith("{") or (not rest and first in ("ping", "help", "info", "hooks", "selftest", "fingerprint")):
            try:
                print(json.dumps(c.call(first, json.loads(rest) if rest else {}, timeout=60), indent=2))
            except Exception as e:  # noqa: BLE001
                print(json.dumps({"error": str(e)}))
            continue
        try:
            a = parser.parse_args(shlex.split(line))
            a.device = c.target
            a.token = c.token
            a.func(a)
        except SystemExit:
            pass
        except Exception as e:  # noqa: BLE001
            print(json.dumps({"error": str(e)}))
    c.close()


# ------------------------------------------------------------------ offline commands
def _bin(path, image=None):
    from .ipa import open_binary
    from .macho import MachOError
    try:
        return open_binary(path, image=image)
    except (MachOError, OSError, KeyError) as e:
        die(f"{path}: {e}")


def cmd_inspect(args):
    b = _bin(args.binary, args.image)
    s = b.macho.summary()
    s["identity"] = b.identity()
    s["images_in_bundle"] = b.images
    out(s, args)


def cmd_classes(args):
    from .objc import ObjCReader
    b = _bin(args.binary, args.image)
    cs = ObjCReader(b.macho).classes()
    names = sorted(n for n in cs if not args.filter or args.filter.lower() in n.lower())
    if args.detail:
        out({"count": len(names), "classes": [cs[n].to_json() for n in names]}, args)
    else:
        out({"count": len(names), "classes": names}, args)


def _resolve_static(b, target: str):
    from .hooks import Resolver
    r = Resolver(b)
    if target.startswith(("-[", "+[")) or (" " in target and not target.startswith("0x")):
        a = r.by_objc(target)[0]
        return a, {"objc": target}
    if target.startswith("sym:") or target.startswith("_"):
        name = target[4:] if target.startswith("sym:") else target
        return r.by_symbol(name), {"symbol": name}
    if target.startswith("rva:"):
        return b.macho.base + int(target[4:], 16), {"rva": target[4:]}
    return int(target, 16) if target.startswith("0x") else int(target), {"address": target}


def cmd_sig(args):
    from .hooks import Resolver
    b = _bin(args.binary, args.image)
    addr, tgt = _resolve_static(b, args.target)
    if addr is None:
        die(f"{args.target} not found")
    fp = Resolver(b).fingerprint(addr)
    out({"target": tgt, "addr": hex(addr), "rva": hex(addr - b.macho.base), **fp, "binary": b.identity()}, args)


def cmd_find(args):
    from . import sig
    b = _bin(args.binary, args.image)
    p = sig.Pattern.parse(args.pattern, args.mask)
    hits = sig.scan_macho(b.macho, p, args.section, 4 if args.section.endswith("__text") else 1, args.limit)
    out({"pattern": p.to_json(), "count": len(hits),
         "hits": [{"addr": hex(h), "rva": hex(h - b.macho.base), "symbol": b.macho.symbol_at(h)} for h in hits]}, args)


def cmd_sdisasm(args):
    from . import arm64
    from .index import FuncIndex
    b = _bin(args.binary, args.image)
    addr, _ = _resolve_static(b, args.addr)
    if addr is None:
        die("address not found")
    if args.function:
        bnd = b.macho.function_bounds(addr)
        if bnd:
            addr, length = bnd[0], bnd[1] - bnd[0]
        else:
            length = args.len
    else:
        length = args.len
    names = FuncIndex(b.macho).ref_names()
    out({"addr": hex(addr), "lines": arm64.disasm_lines(b.macho.read(addr, length), addr, names)}, args)


def cmd_diff(args):
    from .diff import diff_binaries
    from .hooks import load_table
    old, new = _bin(args.old, args.image), _bin(args.new, args.image)
    table = load_table(args.hooks) if args.hooks else None
    rep = diff_binaries(old, new, table, max_list=args.max_list)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(rep, f, indent=2)
        out({"written": args.output, "summary": rep["summary"]}, args)
    else:
        out(rep, args)


# hook table commands ------------------------------------------------------------
def _ws():
    from .workspace import Workspace
    ws = Workspace.find()
    if not ws:
        die("not in an lcstudio workspace: run `lcstudio init` first")
    return ws


def _table_path(args, ws=None):
    if getattr(args, "table", None):
        return args.table
    ws = ws or _ws()
    return ws.table_path()


def _cache_build(ws, b) -> Optional[str]:
    """keep the exact slice a table was resolved against (git-ignored) so `hooks add` can use it."""
    if not ws:
        return None
    p = ws.cache_path(f"{b.identity()['code_sha256'][:16]}.macho")
    if not os.path.exists(p):
        with open(p, "wb") as f:
            f.write(b.macho.data)
    return p


def _tracked_binary(ws, t) -> Optional[str]:
    if not ws:
        return None
    p = ws.cache_path(f"{(t['binary'].get('code_sha256') or '')[:16]}.macho")
    return p if os.path.exists(p) else None


def cmd_init(args):
    from .workspace import Workspace
    ws = Workspace.init(args.dir)
    out({"workspace": ws.root, "git": os.path.exists(os.path.join(ws.root, ".git"))}, args)


def cmd_hooks_init(args):
    from .hooks import new_table, save_table
    from .workspace import Workspace
    b = _bin(args.binary, args.image)
    if b.macho.is_encrypted:
        die("binary is FairPlay-encrypted; use a decrypted IPA or `lcstudio pull` from the device")
    ws = None if args.table else _ws()
    if ws:
        ws.cfg["current_app"] = b.bundle_id or os.path.basename(args.binary)
        ws.save()
    path = args.table or ws.table_path(ws.cfg["current_app"])
    if os.path.exists(path) and not args.force:
        die(f"{path} exists (use --force to replace)")
    t = new_table(b)
    save_table(t, path)
    if ws:
        ws.record_build(b.identity())
        _cache_build(ws, b)
        ws.commit(f"hooks: init table for {b.bundle_id} {b.version}")
    out({"table": path, "binary": b.identity()}, args)


def cmd_hooks_add(args):
    from .hooks import HookError, add_hook, load_table, save_table
    path = _table_path(args)
    t = load_table(path)
    ws = None if args.table else _ws()
    binpath = args.binary or _tracked_binary(ws, t)
    if not binpath:
        die("--binary is required (the build the table currently tracks)")
    b = _bin(binpath, args.image or t["app"].get("image"))
    if b.identity()["code_sha256"] != t["binary"].get("code_sha256"):
        die("this binary is not the one the table was last resolved against; run `hooks update` first",
            table=t["binary"].get("version"), given=b.version)
    _, tgt = _resolve_static(b, args.target)
    try:
        h = add_hook(t, b, args.id, tgt, kind=args.kind, patch=args.patch, note=args.note or "")
    except HookError as e:
        die(str(e))
    save_table(t, path)
    if ws:
        ws.commit(f"hooks: add {args.id}")
    out({"added": h}, args)


def cmd_hooks_list(args):
    from .hooks import load_table
    t = load_table(_table_path(args))
    out({"binary": t["binary"], "hooks": [{"id": h["id"], "kind": h["kind"], "target": h["target"],
                                            "status": (h.get("resolved") or {}).get("status"),
                                            "rva": (h.get("resolved") or {}).get("rva"),
                                            "signature": (h.get("signature") or {}).get("pattern")} for h in t["hooks"]]}, args)


def cmd_hooks_update(args):
    from .hooks import load_table, save_table, update_table
    path = _table_path(args)
    t = load_table(path)
    b = _bin(args.binary, args.image or t["app"].get("image"))
    old_ver = t["binary"].get("version")
    rep = update_table(t, b)
    ws = None if args.table else _ws()
    if not args.dry_run:
        save_table(t, path)
        if ws:
            ws.record_build(b.identity())
            _cache_build(ws, b)
            name = f"update-{old_ver}-to-{b.version}-{int(time.time())}.json".replace(" ", "_").replace("/", "_")
            rep["report_path"] = ws.write_report(name, rep)
            rep["commit"] = ws.commit(f"hooks: update {old_ver} -> {b.version} ({rep['counts']})")
    rep["table"] = path
    out(rep, args)
    if rep["needs_review"] and args.strict:
        sys.exit(4)


def cmd_hooks_verify(args):
    from .hooks import load_table, verify_table
    t = load_table(_table_path(args))
    b = _bin(args.binary, args.image or t["app"].get("image"))
    out(verify_table(t, b), args)


def cmd_hooks_gen(args):
    from .codegen import generate
    from .hooks import load_table
    t = load_table(_table_path(args))
    outdir = args.out
    ws = None
    if not outdir:
        ws = _ws()
        outdir = os.path.join(ws.root, "mods", args.name or (t["app"].get("name") or "App") + "Mod")
    files = generate(t, outdir, args.name or "", force=args.force)
    if ws:
        ws.commit(f"mods: generate {os.path.basename(outdir)}")
    out({"generated": files, "build": os.path.join(outdir, "build.sh")}, args)


def cmd_hooks_check_device(args):
    """compare the live binary with the hook table and verify each hook resolves to the same place."""
    from .client import RPCError
    from .hooks import load_table
    t = load_table(_table_path(args))
    c = _client(args)
    res = {"table_binary": t["binary"], "hooks": []}
    try:
        live = c.call("info")["identity"]
        res["live"] = live
        same = live.get("code_sha256") == t["binary"].get("code_sha256")
        res["same_build"] = same
        if not same:
            res["action"] = "build differs: `lcstudio pull` then `lcstudio hooks update <pulled file>`"
            out(res, args)
            return
        base = int(live["base"], 16)
        for h in t["hooks"]:
            r = {"id": h["id"]}
            exp = (h.get("resolved") or {}).get("rva")
            r["expected_rva"] = exp
            s = h.get("signature")
            if s:
                try:
                    sc = c.call("scan", {"pattern": s["bytes"], "mask": s["mask"], "image": "main", "limit": 8})
                    hits = [hex(int(x["rva"], 16) + s.get("offset", 0)) for x in sc["hits"]]
                    r["signature_hits"] = hits
                except RPCError as e:
                    r["scan_error"] = e.message
            if "objc" in h.get("target", {}):
                from .objc import parse_method_spec
                cls, sel, meta = parse_method_spec(h["target"]["objc"])
                try:
                    m = c.call("methods", {"class": cls})
                    lst = m["class_methods"] if meta else m["instance"]
                    hit = [x for x in lst if x["sel"] == sel]
                    r["live_imp_rva"] = hit[0].get("rva") if hit else None
                except RPCError as e:
                    r["objc_error"] = e.message
            ok = (exp in (r.get("signature_hits") or []) if s else True) and \
                 (r.get("live_imp_rva") in (None, hex(int(exp, 16) - (h.get("context") or {}).get("func_offset", 0))) if exp and "objc" in h.get("target", {}) else True)
            r["ok"] = bool(exp) and ok
            res["hooks"].append(r)
        res["ok"] = all(x["ok"] for x in res["hooks"])
        res["base"] = hex(base)
    finally:
        c.close()
    out(res, args)


# ------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="lcstudio", description="LiveContainer Studio: runtime probe + offline mod tooling")
    ap.add_argument("--version", action="version", version=f"lcstudio {__version__}")
    ap.add_argument("--device", "-d", help="device target (default: last `connect`)")
    ap.add_argument("--token", help="agent auth token")
    ap.add_argument("--timeout", type=float, default=15)
    ap.add_argument("--compact", action="store_true", help="one-line JSON output")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--device", "-d", default=argparse.SUPPRESS)
    common.add_argument("--token", default=argparse.SUPPRESS)
    common.add_argument("--timeout", type=float, default=argparse.SUPPRESS)
    common.add_argument("--compact", action="store_true", default=argparse.SUPPRESS)
    sp = ap.add_subparsers(dest="cmd", metavar="COMMAND")

    def add(name, func, help_, *argdefs):
        p = sp.add_parser(name, help=help_, parents=[common])
        for a, kw in argdefs:
            p.add_argument(*a, **kw)
        p.set_defaults(func=func)
        return p

    A = lambda *a, **kw: (a, kw)  # noqa: E731
    add("connect", cmd_connect, "connect to an agent and save it as default", A("target"))
    add("info", cmd_simple("info", {"images": "images"}), "guest identity, sha256/code_sha256, jit", A("--images", action="store_true", default=None))
    add("selftest", cmd_simple("selftest"), "agent self checks in the live process")
    add("fingerprint", cmd_simple("fingerprint"), "live code hash vs launch identity + build history")
    add("images", cmd_simple("images", {"filter": "filter"}), "loaded images", A("filter", nargs="?"))
    add("segments", cmd_simple("image_segments", {"image": "image"}), "segments/sections with live addresses", A("image", nargs="?", default="main"))
    add("regions", cmd_simple("memory_regions", {"filter": "filter"}), "VM regions", A("--filter"))
    add("classlist", cmd_simple("classlist", {"filter": "filter", "image": "image"}), "ObjC classes", A("filter", nargs="?"), A("--image"))
    add("methods", cmd_simple("methods", {"class": "cls", "inherited": "inherited"}), "methods of a class", A("cls"), A("--inherited", action="store_true", default=None))
    add("ivars", cmd_simple("ivars", {"class": "cls"}), "ivars of a class", A("cls"))
    add("props", cmd_simple("props", {"class": "cls"}), "properties of a class", A("cls"))
    add("symbols", cmd_simple("symbols", {"image": "image", "filter": "filter", "limit": "limit"}), "symbols of an image",
        A("--image", default="main"), A("--filter"), A("--limit", type=int))
    add("scan", cmd_simple("scan", {"pattern": "pattern", "mask": "mask", "image": "image", "section": "section", "limit": "limit"}),
        "AOB scan live memory", A("pattern"), A("--mask"), A("--image", default="main"), A("--section"), A("--limit", type=int))
    add("disasm", cmd_simple("disasm", {"addr": "addr", "len": "len"}), "decode live code", A("addr"), A("len", nargs="?", type=int, default=64))
    add("read", cmd_simple("read", {"addr": "addr", "len": "len"}), "read memory (hex)", A("addr"), A("len", nargs="?", type=int, default=64))
    add("readstr", cmd_simple("readstr", {"addr": "addr"}), "read C string", A("addr"))
    add("write", cmd_simple("write", {"addr": "addr", "bytes": "hex"}), "write data memory", A("addr"), A("hex"))
    add("patch", cmd_simple("patch", {"addr": "addr", "bytes": "hex", "expect": "expect"}), "patch code (JIT)", A("addr"), A("hex"), A("--expect"))
    add("unpatch", cmd_simple("unpatch", {"id": "id"}), "revert a patch", A("id"))
    add("hook", cmd_hook, "hook C function or ObjC method", A("target"), A("--action", default="trace", choices=["trace", "return", "block", "return_after"]),
        A("--value"), A("--float", action="store_true"), A("--mode", choices=["inline", "rebind"]))
    add("trace", cmd_trace, "trace calls and stream them (Ctrl-C to stop)", A("target", nargs="?"), A("--class", dest="cls"), A("--filter"),
        A("--seconds", type=float, default=-1, help="stream for N seconds (0 = install only, -1 = until Ctrl-C)"),
        A("--describe", action="store_true"), A("--remove", action="store_true", help="remove the hooks when done"))
    add("unhook", cmd_simple("unhook", {"id": "id"}), "remove hook", A("id"))
    add("hooks-live", cmd_simple("hooks"), "hooks installed in the live process")
    add("log", cmd_log, "read recorded events (trace hits, version changes)", A("--follow", "-f", action="store_true"), A("--since", type=int, default=0), A("--limit", type=int, default=500))
    add("call", cmd_call, "call an ObjC method", A("spec"), A("args", nargs="*"), A("--target"), A("--describe", action="store_true"))
    add("instances", cmd_simple("instances", {"class": "cls", "limit": "limit", "keep": "keep"}), "live instances of a class",
        A("cls"), A("--limit", type=int), A("--keep", action="store_true", default=None))
    add("getivar", cmd_simple("getivar", {"object": "obj", "ivar": "ivar"}), "read ivar", A("obj"), A("ivar"))
    add("setivar", lambda a: out(_rpc(a, "setivar", {"object": a.obj, "ivar": a.ivar, "value": _num_or_str(a.value)}), a), "write ivar", A("obj"), A("ivar"), A("value"))
    add("dump", cmd_simple("dump", {"object": "obj"}), "object ivars", A("obj"))
    add("pull", cmd_pull, "download the live guest binary (decrypted, as loaded)", A("--path", default="main"), A("--out", "-o"))
    add("rpc", cmd_rpc, "raw JSON-RPC call", A("method"), A("params", nargs="?"))
    add("repl", cmd_repl, "interactive session")

    add("inspect", cmd_inspect, "summary of a binary/ipa", A("binary"), A("--image"))
    add("classes", cmd_classes, "static ObjC classes", A("binary"), A("filter", nargs="?"), A("--detail", action="store_true"), A("--image"))
    add("sig", cmd_sig, "make a unique masked signature", A("binary"), A("target"), A("--image"))
    add("find", cmd_find, "scan a binary for a pattern", A("binary"), A("pattern"), A("--mask"), A("--section", default="__TEXT,__text"),
        A("--limit", type=int, default=100), A("--image"))
    add("sdisasm", cmd_sdisasm, "static disassembly", A("binary"), A("addr"), A("len", nargs="?", type=int, default=64),
        A("--function", "-f", action="store_true"), A("--image"))
    add("diff", cmd_diff, "diff two builds", A("old"), A("new"), A("--hooks"), A("--output", "-o"), A("--max-list", type=int, default=0), A("--image"))
    add("init", cmd_init, "create a git-backed workspace", A("dir", nargs="?", default="."))

    hp = sp.add_parser("hooks", help="hook table management", parents=[common])
    hs = hp.add_subparsers(dest="hcmd", metavar="SUBCOMMAND")
    def hadd(name, func, help_, *argdefs):
        p = hs.add_parser(name, help=help_, parents=[common])
        p.add_argument("--table", help="hook table path (default: workspace current app)")
        for a, kw in argdefs:
            p.add_argument(*a, **kw)
        p.set_defaults(func=func)
    hadd("init", cmd_hooks_init, "new table for a binary", A("binary"), A("--image"), A("--force", action="store_true"))
    hadd("add", cmd_hooks_add, "add a hook", A("id"), A("target", help="'-[Class sel]' | _symbol | 0xADDR | rva:0x..."),
         A("--binary", "-b"), A("--kind", default="function", choices=["function", "objc", "patch"]), A("--patch"), A("--note"), A("--image"))
    hadd("list", cmd_hooks_list, "list hooks")
    hadd("update", cmd_hooks_update, "re-discover every hook in a new build", A("binary"), A("--image"), A("--dry-run", action="store_true"),
         A("--strict", action="store_true", help="exit 4 when any hook needs review"))
    hadd("verify", cmd_hooks_verify, "check hooks against a build (read-only)", A("binary"), A("--image"))
    hadd("gen", cmd_hooks_gen, "generate mod source", A("--out"), A("--name"), A("--force", action="store_true"))
    hadd("check-device", cmd_hooks_check_device, "verify the table against the live app")
    return ap


def main(argv: Optional[List[str]] = None) -> None:
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        sys.exit(1)
    args.func(args)


if __name__ == "__main__":
    main()
