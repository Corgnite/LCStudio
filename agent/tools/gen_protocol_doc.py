#!/usr/bin/env python3
"""Regenerate the method table in docs/PROTOCOL.md from the LCSRegister(...) calls in agent/src."""
import glob, os, re
root = os.path.join(os.path.dirname(__file__), "..", "..")
rows = []
for f in sorted(glob.glob(os.path.join(root, "agent", "src", "*.m"))):
    src = open(f).read()
    for m in re.finditer(r'LCSRegister\(@"([^"]+)",\s*@"((?:[^"\\]|\\.)*)",\s*(YES|NO)', src):
        rows.append((m.group(1), m.group(2).replace("|", "\\|"), "main" if m.group(3) == "YES" else "any"))
table = "| method | params -> result | default thread |\n|---|---|---|\n" + "\n".join(f"| `{a}` | {b} | {c} |" for a, b, c in rows)
doc = os.path.join(root, "docs", "PROTOCOL.md")
text = open(doc).read()
start, end = "<!-- methods:start -->", "<!-- methods:end -->"
text = text[:text.index(start) + len(start)] + "\n" + table + "\n" + text[text.index(end):]
open(doc, "w").write(text)
print(f"{len(rows)} methods")
