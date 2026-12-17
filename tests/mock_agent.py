# SPDX-License-Identifier: AGPL-3.0-or-later
"""Protocol-faithful mock of the LCStudio device agent (hello event, token auth, NDJSON JSON-RPC,
streamed trace events, mailbox transport). Used by the tests and handy for developing clients
without a phone: `python3 tests/mock_agent.py [port]`."""
import json
import os
import socket
import threading
import time

IDENT = {"bundle_id": "dev.lcstudio.demogame", "version": "1.0", "code_sha256": "ab" * 32, "uuid": "UUID",
         "base": "0x104000000", "arch": "arm64"}


class MockAgent:
    def __init__(self, token="secret", port=0, identity=None):
        self.token = token
        self.identity = identity or IDENT
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.seq = 0
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def handle(self, method, p, state):
        if method == "ping":
            return {"pong": True}
        if method == "auth":
            if p.get("token") != self.token:
                raise RPCErr(-32001, "bad token")
            state["authed"] = True
            return {"ok": True}
        if not state["authed"]:
            raise RPCErr(-32001, "auth required")
        if method == "info":
            return {"identity": self.identity, "jit": False}
        if method == "trace":
            state["stream"] = True
            def emit():
                for i in range(3):
                    time.sleep(0.05)
                    self.seq += 1
                    state["send"]({"jsonrpc": "2.0", "method": "event",
                                   "params": {"type": "trace", "hook": "o1", "seq": self.seq, "args": [i]}})
            threading.Thread(target=emit, daemon=True).start()
            return {"id": "o1", "name": p.get("target")}
        if method == "echo":
            return p
        raise RPCErr(-32601, f"unknown method {method}")

    def _serve(self, c):
        state = {"authed": not self.token, "stream": False}
        lock = threading.Lock()

        def send(msg):
            with lock:
                c.sendall((json.dumps(msg) + "\n").encode())
        state["send"] = send
        send({"jsonrpc": "2.0", "method": "event", "params": {"type": "hello", "agent": "LCStudio", "auth_required": bool(self.token),
                                                               **self.identity}})
        f = c.makefile("rb")
        for line in f:
            try:
                req = json.loads(line)
            except ValueError:
                send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "invalid JSON"}})
                continue
            try:
                send({"jsonrpc": "2.0", "id": req.get("id"), "result": self.handle(req.get("method"), req.get("params") or {}, state)})
            except RPCErr as e:
                send({"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": e.code, "message": e.msg}})

    def serve_mailbox(self, directory, stop):
        inbox, outbox = os.path.join(directory, "inbox"), os.path.join(directory, "outbox")
        os.makedirs(inbox, exist_ok=True)
        os.makedirs(outbox, exist_ok=True)
        while not stop.is_set():
            for fn in sorted(os.listdir(inbox)):
                if not fn.endswith(".json") or fn.startswith("."):
                    continue
                p = os.path.join(inbox, fn)
                with open(p) as fh:
                    req = json.load(fh)
                os.remove(p)
                state = {"authed": req.get("token") == self.token, "stream": False, "send": lambda m: None}
                try:
                    resp = {"jsonrpc": "2.0", "id": req["id"], "result": self.handle(req["method"], req.get("params") or {}, state)}
                except RPCErr as e:
                    resp = {"jsonrpc": "2.0", "id": req["id"], "error": {"code": e.code, "message": e.msg}}
                with open(os.path.join(outbox, f"{req['id']}.json"), "w") as f:
                    json.dump(resp, f)
            time.sleep(0.05)

    def close(self):
        self.sock.close()


class RPCErr(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code, self.msg = code, msg


if __name__ == "__main__":
    import sys
    a = MockAgent(port=int(sys.argv[1]) if len(sys.argv) > 1 else 7420)
    print(f"mock agent on 127.0.0.1:{a.port} token=secret")
    threading.Event().wait()
