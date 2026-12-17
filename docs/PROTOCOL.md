# Agent protocol

Newline-delimited **JSON-RPC 2.0** over TCP (default port 7420; the agent takes the first free
port in 7420–7429 so several guest apps can run at once), usbmux (same ports, through USB or a
Wi-Fi-paired usbmuxd) or the file mailbox.

## Session

1. On connect the agent sends a notification:
   `{"jsonrpc":"2.0","method":"event","params":{"type":"hello","agent":"LCStudio","agent_version":"1.0.0","bundle_id":…,"version":…,"code_sha256":…,"uuid":…,"auth_required":true}}`
2. If `auth_required`, call `auth {"token": "…"}` first (token: `Documents/LCStudio/config.json`
   in the guest's data container, also shown in the first-launch alert). Loopback/USB peers are
   trusted when `trust_loopback` is true.
3. Requests: `{"jsonrpc":"2.0","id":1,"method":"methods","params":{"class":"Player"}}`
   Responses: `{"jsonrpc":"2.0","id":1,"result":{…}}` or `{"…","error":{"code":-32004,"message":"…"}}`.
4. Any request may pass `"thread":"main"` or `"thread":"any"` and `"timeout"` (seconds, for main).

## Addresses

Numbers, `"0x1a2b"`, `"main+0x10"` (image-relative; `main` = the guest executable even under
LiveContainer), `"UnityFramework+0x10"`, `"sym:_name"` / `"sym:Image!_name"`, and `"$n"` handles.

## Objects and values

Objects are returned as `{"ptr","class","value"?,"description"?}`; results of `call` that are
objects get a handle (`"$3"`) that keeps them alive and can be used as `target`/argument later.
Arguments are converted from JSON by the method's type encoding (numbers, bools, strings →
NSString, `{"class":"Name"}`, `"$n"`, `"0x…"` pointers, CGRect/CGPoint/CGSize/NSRange dicts,
`{"hex":"…"}` for other structs).

## Errors

| code | meaning |
|---|---|
| -32700 / -32600 / -32601 / -32602 / -32603 | JSON-RPC standard |
| -32001 | auth required / bad token |
| -32004 | not found (class, method, image, symbol) |
| -32005 | denied by config or unsafe (e.g. hooking `dealloc`) |
| -32010 | needs JIT (code patch / inline hook) |
| -32011 | main thread timeout (app busy or suspended) |
| -32012 | ObjC exception (name: reason) |
| -32013 | memory not readable/writable |

## Events (`method: "event"`)

| type | when |
|---|---|
| `hello` | on connect |
| `trace` | a traced/hooked function or method ran (only to connections with streaming on: `trace`, `log_stream`, `hook {stream:true}`) |
| `version_changed` | the guest binary differs from the previous launch (`old`/`new` identity) |
| `launch`, `lifecycle` | agent start, app background/foreground |

All events are also kept in memory (`trace_read {since}`) and non-trace events are appended to
`Documents/LCStudio/events.jsonl`; trace events go to `trace.jsonl` when `trace_file` is on.

## Files in `Documents/LCStudio`

`config.json` (port, token, switches), `report.json`, `endpoint.json`, `fingerprint.json` (build
history), `events.jsonl`, `trace.jsonl`, `agent.log`, `mailbox/{inbox,outbox}`, `mods/*.json`
(per-mod hook status written by generated mods), `safe_mode`, `disabled`, `launching`.

## Methods

<!-- methods:start -->
| method | params -> result | default thread |
|---|---|---|
| `ping` | -> {pong, time} | any |
| `help` | -> {method: usage} | any |
| `auth` | {token} -> {ok} | any |
| `info` | -> identity, arch, sha256/code_sha256, jit, images | any |
| `images` | {filter?} -> [{index,name,path,base,slide,main}] | any |
| `image_segments` | {image='main'} -> segments + sections with live addresses | any |
| `fingerprint` | -> {uuid, code_sha256 (live), sha256 (disk), changed_this_launch, patched} | any |
| `symbols` | {image='main', filter?, kind=all\|exports\|symtab, limit=5000} -> [{name, addr, rva}] | any |
| `scan` | {pattern, mask?, image='main', section='__TEXT,__text', align=4, limit=100} -> {hits:[{addr,rva}]} | any |
| `read` | {addr, len<=16MB, encoding=hex\|base64} -> {addr, data} | any |
| `readstr` | {addr, max=4096} -> {string} | any |
| `write` | {addr, bytes(hex)} -> data pages only (use patch for code) | any |
| `patch` | {addr, bytes, expect?(hex), id?} -> in-memory code patch (JIT), reversible with unpatch | any |
| `unpatch` | {id} -> restore original bytes | any |
| `disasm` | {addr, len=64} -> raw bytes + basic arm64 decode (full disasm on the laptop) | any |
| `memory_regions` | {limit=4000, filter?} -> [{start,end,prot,maxprot,tag,image?}] | any |
| `hook` | {target: addr\|sym:_name\|'-[C s]', action=trace\|return\|block, value?, float?, mode=auto\|inline\|rebind, stream?} -> {id} | any |
| `trace` | {target: '-[C s]' \| addr \| sym:_x, class?: 'C' (all methods), stream=true} -> {ids} | any |
| `unhook` | {id} -> remove a hook (c* = C, o* = ObjC) | any |
| `hooks` | -> active hooks with call counts | any |
| `trace_read` | {since=0, limit=500, hook?, type?} -> {events, last_seq} | any |
| `log_stream` | {enable=true, file?} -> stream events (trace hits, logs) to this connection as JSON lines | any |
| `pull` | {path='main' \| sandbox path, offset=0, len<=8MB} -> {size, data(base64), eof} | any |
| `report` | -> rewrite Documents/LCStudio/report.json and return it | any |
| `selftest` | -> run the agent's internal checks against the live process | any |
| `safe_mode` | {enable} -> create/remove Documents/LCStudio/safe_mode (generated mods skip their hooks) | any |
| `classlist` | {filter?, image?('main'\|name\|'*'), limit=50000} -> {count, classes} | any |
| `methods` | {class, inherited=false} -> {instance:[{sel,types,imp,rva,image}], class:[...]} | any |
| `ivars` | {class} -> [{name, type, offset}] | any |
| `props` | {class} -> [{name, attributes}] | any |
| `call` | {method:'+[C sel:]'\|'-[C sel:]', target? (for -), args=[], describe?, thread=main} -> boxed result ($n handle for objects) | main |
| `handles` | {release?:true} -> list/release objects kept alive for chaining | any |
| `objc_hook` | {method:'-[C sel:]', action=trace\|return\|block\|return_after, value?, describe?, stream?} -> {id} | any |
| `objc_trace_class` | {class, filter?, include_class_methods?, stream=true} -> trace every method of a class | any |
| `instances` | {class, subclasses=false, limit=50, keep=false} -> live heap objects (best effort) | any |
| `getivar` | {object, ivar, describe?} -> value | any |
| `setivar` | {object, ivar, value} -> previous value | main |
| `dump` | {object, describe?} -> class, ivar values, description | any |
<!-- methods:end -->
