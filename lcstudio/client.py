# SPDX-License-Identifier: AGPL-3.0-or-later
"""JSON-RPC client for the LCStudio device agent.

Transports (all newline-delimited JSON-RPC 2.0):
  tcp      host:port on the LAN (default port 7420; the agent tries 7420-7429 when several guest
           apps run at once)
  usbmux   USB (or Wi-Fi paired) through usbmuxd/netmuxd — no Local Network permission involved
  mailbox  a directory synced with the agent's Documents/LCStudio/mailbox (ifuse/house_arrest,
           iloader/AFC copies, iCloud…) — slow but works when no socket can be opened

Server-pushed notifications (method "event": trace hits, log stream, version_changed) are queued
and available through `events()` / `on_event`.
"""
from __future__ import annotations

import json
import os
import plistlib
import queue
import socket
import struct
import threading
import time
import uuid
from typing import Any, Callable, Dict, Iterator, List, Optional

DEFAULT_PORT = 7420
PORT_RANGE = range(7420, 7430)


class RPCError(Exception):
    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(f"{message} (code {code})")
        self.code, self.message, self.data = code, message, data


class TransportError(Exception):
    pass


# --------------------------------------------------------------- usbmux
USBMUXD_SOCKET = os.environ.get("USBMUXD_SOCKET_ADDRESS", "/var/run/usbmuxd")


def _usbmux_sock() -> socket.socket:
    addr = USBMUXD_SOCKET
    if addr.startswith("UNIX:"):
        addr = addr[5:]
    if ":" in addr and not addr.startswith("/"):
        h, p = addr.rsplit(":", 1)
        return socket.create_connection((h, int(p)), timeout=5)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(addr)
    return s


def _usbmux_req(s: socket.socket, msg: dict, tag: int = 1) -> dict:
    body = plistlib.dumps({**msg, "ClientVersionString": "lcstudio", "ProgName": "lcstudio"})
    s.sendall(struct.pack("<IIII", 16 + len(body), 1, 8, tag) + body)
    hdr = _recvn(s, 16)
    length = struct.unpack("<I", hdr[:4])[0]
    return plistlib.loads(_recvn(s, length - 16))


def _recvn(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise TransportError("connection closed")
        buf += c
    return buf


def usbmux_devices() -> List[dict]:
    try:
        s = _usbmux_sock()
    except OSError as e:
        raise TransportError(f"usbmuxd not reachable at {USBMUXD_SOCKET}: {e}")
    with s:
        r = _usbmux_req(s, {"MessageType": "ListDevices"})
    return [{"id": d["DeviceID"], "udid": d["Properties"].get("SerialNumber"),
             "connection": d["Properties"].get("ConnectionType")} for d in r.get("DeviceList", [])]


def usbmux_connect(port: int, udid: Optional[str] = None) -> socket.socket:
    devs = usbmux_devices()
    if udid:
        devs = [d for d in devs if d["udid"] == udid]
    if not devs:
        raise TransportError("no device in usbmuxd (plug in USB or pair with iloader/netmuxd)")
    devs.sort(key=lambda d: d["connection"] != "USB")
    s = _usbmux_sock()
    r = _usbmux_req(s, {"MessageType": "Connect", "DeviceID": devs[0]["id"],
                        "PortNumber": socket.htons(port)})
    if r.get("Number", 1) != 0:
        s.close()
        raise TransportError(f"usbmux connect to device port {port} refused (agent not running?)")
    return s


# --------------------------------------------------------------- client
class Client:
    def __init__(self, target: str, token: Optional[str] = None, timeout: float = 15.0,
                 on_event: Optional[Callable[[dict], None]] = None):
        """target: 'tcp:HOST[:PORT]' | 'HOST[:PORT]' | 'usb[:PORT][@UDID]' | 'mailbox:DIR'"""
        self.target = target
        self.token = token if token is not None else os.environ.get("LCSTUDIO_TOKEN")
        self.timeout = timeout
        self.on_event = on_event
        self._events: "queue.Queue[dict]" = queue.Queue()
        self._pending: Dict[Any, "queue.Queue[dict]"] = {}
        self._lock = threading.Lock()
        self._id = 0
        self._sock: Optional[socket.socket] = None
        self._reader: Optional[threading.Thread] = None
        self._mailbox: Optional[str] = None
        self.hello: Optional[dict] = None
        self._connect()

    # transport ----------------------------------------------------------
    def _connect(self) -> None:
        t = self.target
        if t.startswith("mailbox:"):
            self._mailbox = t[8:]
            os.makedirs(os.path.join(self._mailbox, "inbox"), exist_ok=True)
            return
        if t.startswith("usb"):
            rest = t[3:].lstrip(":")
            udid = None
            if "@" in rest:
                rest, udid = rest.split("@", 1)
            ports = [int(rest)] if rest else list(PORT_RANGE)
            last = None
            for p in ports:
                try:
                    self._sock = usbmux_connect(p, udid)
                    break
                except TransportError as e:
                    last = e
            if not self._sock:
                raise last or TransportError("usb connect failed")
        else:
            if t.startswith("tcp:"):
                t = t[4:]
            host, _, port = t.partition(":")
            ports = [int(port)] if port else list(PORT_RANGE)
            last = None
            for p in ports:
                try:
                    self._sock = socket.create_connection((host, p), timeout=3 if not port else self.timeout)
                    break
                except OSError as e:
                    last = e
            if not self._sock:
                raise TransportError(f"can't reach {host} on {ports[0]}-{ports[-1]}: {last}. Is the guest app "
                                     "in the foreground? (iOS suspends background apps within seconds)")
        self._sock.settimeout(None)
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        self.hello = self._wait_hello()
        if self.token or (self.hello or {}).get("auth_required"):
            if not self.token:
                raise TransportError("agent requires a token: pass --token or set LCSTUDIO_TOKEN "
                                     "(see Documents/LCStudio/config.json on the device)")
            self.call("auth", {"token": self.token})

    def _wait_hello(self) -> Optional[dict]:
        try:
            ev = self._events.get(timeout=self.timeout)
        except queue.Empty:
            raise TransportError("agent did not greet (wrong port or not an LCStudio agent)")
        if ev.get("params", {}).get("type") == "hello":
            return ev["params"]
        self._events.put(ev)
        return None

    def _read_loop(self) -> None:
        f = self._sock.makefile("rb")
        try:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if "id" in msg and msg["id"] is not None and ("result" in msg or "error" in msg):
                    q = self._pending.get(msg["id"])
                    if q:
                        q.put(msg)
                elif msg.get("method") == "event":
                    if self.on_event:
                        try:
                            self.on_event(msg["params"])
                        except Exception:
                            pass
                    self._events.put(msg)
        except OSError:
            pass
        finally:
            for q in list(self._pending.values()):
                q.put({"error": {"code": -32000, "message": "connection lost (app suspended or closed?)"}})

    def close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    # rpc -----------------------------------------------------------------
    def call(self, method: str, params: Optional[dict] = None, timeout: Optional[float] = None) -> Any:
        if self._mailbox:
            return self._mailbox_call(method, params or {}, timeout or 120)
        with self._lock:
            self._id += 1
            mid = self._id
        q: "queue.Queue[dict]" = queue.Queue()
        self._pending[mid] = q
        data = json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}}) + "\n"
        try:
            self._sock.sendall(data.encode())
        except OSError as e:
            self._pending.pop(mid, None)
            raise TransportError(f"send failed: {e}")
        try:
            msg = q.get(timeout=timeout or self.timeout)
        except queue.Empty:
            raise TransportError(f"{method}: no reply within {timeout or self.timeout}s")
        finally:
            self._pending.pop(mid, None)
        if "error" in msg:
            e = msg["error"]
            raise RPCError(e.get("code", -1), e.get("message", "error"), e.get("data"))
        return msg.get("result")

    def _mailbox_call(self, method: str, params: dict, timeout: float) -> Any:
        rid = uuid.uuid4().hex[:12]
        inbox = os.path.join(self._mailbox, "inbox")
        outbox = os.path.join(self._mailbox, "outbox")
        req = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
        if self.token:
            req["token"] = self.token
        tmp = os.path.join(inbox, f".{rid}.tmp")
        with open(tmp, "w") as f:
            json.dump(req, f)
        os.replace(tmp, os.path.join(inbox, f"{rid}.json"))
        deadline = time.time() + timeout
        path = os.path.join(outbox, f"{rid}.json")
        while time.time() < deadline:
            if os.path.exists(path):
                with open(path) as f:
                    msg = json.load(f)
                os.remove(path)
                if "error" in msg:
                    e = msg["error"]
                    raise RPCError(e.get("code", -1), e.get("message", "error"), e.get("data"))
                return msg.get("result")
            time.sleep(0.5)
        raise TransportError(f"mailbox: no reply to {method} within {timeout}s (is the app running "
                             "and the folder synced?)")

    def events(self, timeout: Optional[float] = None) -> Iterator[dict]:
        end = None if timeout is None else time.time() + timeout
        while True:
            left = None if end is None else max(0, end - time.time())
            if left == 0:
                return
            try:
                yield self._events.get(timeout=left)["params"]
            except queue.Empty:
                return

    # helpers --------------------------------------------------------------
    def read_all(self, addr: int, size: int, chunk: int = 1 << 20) -> bytes:
        import base64
        out = bytearray()
        while len(out) < size:
            n = min(chunk, size - len(out))
            r = self.call("read", {"addr": hex(addr + len(out)), "len": n, "encoding": "base64"}, timeout=60)
            b = base64.b64decode(r["data"])
            if not b:
                break
            out += b
        return bytes(out)
