#!/usr/bin/env python3
"""Idempotently add the /memory/ reverse-proxy location to nginx site configs.

Targets the server block whose root matches the site's document root, so the
domain file's 80->443 redirect block is left untouched.
"""
import re
import shutil
import sys
import time
from pathlib import Path

TARGETS = [
    ("/etc/nginx/sites-available/default", "/var/www/html"),
    ("/etc/nginx/sites-available/memory.net.ai.conf", "/opt/site"),
]

BLOCK = """    # memory-hub (multi-user memory service, 127.0.0.1:3190)
    location = /memory { return 301 /memory/; }
    location /memory/ {
        proxy_pass http://127.0.0.1:3190/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
        client_max_body_size 2m;
    }
"""


def strip_code(line: str) -> str:
    """Drop comments and quoted strings so braces inside them do not count."""
    out = []
    quote = ""
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            continue
        if ch == "#":
            break
        out.append(ch)
        i += 1
    return "".join(out)


def server_blocks(lines):
    blocks = []
    depth = 0
    start = None
    base = 0
    for idx, line in enumerate(lines):
        code = strip_code(line)
        if start is None and re.match(r"\s*server\s*\{", code):
            start = idx
            base = depth
        depth += code.count("{") - code.count("}")
        if start is not None and depth == base:
            blocks.append((start, idx))
            start = None
    if start is not None:
        blocks.append((start, len(lines) - 1))
    return blocks


def main() -> int:
    changed = 0
    for path_text, doc_root in TARGETS:
        path = Path(path_text)
        if not path.exists():
            print(f"skip (missing file): {path}")
            continue
        text = path.read_text(encoding="utf-8")
        if "location /memory/" in text or "location = /memory" in text:
            print(f"skip (already routed): {path}")
            continue
        lines = text.splitlines(keepends=True)
        block = None
        for start, end in server_blocks(lines):
            candidate = "".join(lines[start:end + 1])
            if f"root {doc_root};" in candidate:
                block = (start, end)
                break
        if block is None:
            print(f"skip (no server block with root {doc_root}): {path}")
            continue
        end = block[1]
        insert = BLOCK.splitlines(keepends=True)
        lines[end:end] = insert
        backup = path.with_name(path.name + ".bak-memoryhub-" + time.strftime("%Y%m%d-%H%M%S"))
        shutil.copy2(path, backup)
        path.write_text("".join(lines), encoding="utf-8")
        print(f"patched {path} (backup {backup})")
        changed += 1
    print(f"done, {changed} file(s) changed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
