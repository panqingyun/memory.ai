#!/bin/bash
set -euo pipefail

DATA_DIR="${MEMORY_HUB_DATA:-/srv/memory-hub}"
BACKUP_ROOT="${DATA_DIR}/backups"
RETENTION_DAYS="${MEMORY_HUB_BACKUP_DAYS:-14}"
TS="$(date +%Y%m%d-%H%M%S)"
DEST="${BACKUP_ROOT}/${TS}"

mkdir -p "$DEST"
chmod 700 "$BACKUP_ROOT" "$DEST"
cd "$DATA_DIR"

python3 - "$DATA_DIR" "$DEST" <<'PY'
import os
import sqlite3
import sys
from pathlib import Path

data_dir = Path(sys.argv[1])
dest_dir = Path(sys.argv[2])

def hot_backup(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_con = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=30)
    dst_con = sqlite3.connect(str(dst), timeout=30)
    try:
        src_con.backup(dst_con)
        row = dst_con.execute("PRAGMA integrity_check").fetchone()
        if not row or row[0] != "ok":
            raise RuntimeError(f"integrity_check failed for {dst}: {row}")
    finally:
        dst_con.close()
        src_con.close()
    os.chmod(dst, 0o600)

hub_db = data_dir / "hub.sqlite3"
if hub_db.is_file():
    hot_backup(hub_db, dest_dir / "hub.sqlite3")

users_dir = data_dir / "users"
if users_dir.is_dir():
    for udir in sorted(users_dir.iterdir()):
        mem_db = udir / "memory.sqlite3"
        if mem_db.is_file():
            hot_backup(mem_db, dest_dir / "users" / udir.name / "memory.sqlite3")
PY

find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -mtime "+${RETENTION_DAYS}" -exec rm -rf {} +
