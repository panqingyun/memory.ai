"""End-to-end encrypted memory store helpers for memory-hub.

Each entry is stored as a JSON payload such as:

    {"id": "<uuid>", "created_at": "...", "supersedes": null,
     "enc": {"v": 1, "alg": "AES-256-GCM", "nonce": "<b64 12 bytes>",
             "ct": "<b64 ciphertext || 16-byte tag>"}}

The content fields (topic, body, kind, tags, projects, sources) are encrypted
by the client (AES-256-GCM, AAD = "memory-hub:entry:v1:" + id). The server only
sees ciphertext, ids, timestamps and the supersedes relationship; it never
sees the key or the plaintext. The SHA-256 hash chain protects the ciphertext
from tampering, and the append-only triggers are unchanged.
"""
from __future__ import annotations

import base64
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOLS_DIR = HERE / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import memory  # tools/memory.py: schema, canonical(), digest(), connect(), snapshot()
from store_lock import locked  # cross-platform reentrant writer lock

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
ENC_ALG = "AES-256-GCM"
MAX_CT_BYTES = 512 * 1024
FIELDS = ("topic", "body", "kind", "tags", "projects", "sources")


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _b64(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(field + " 必须是非空 base64 字符串")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        raise ValueError(field + " 不是合法 base64")
    return raw


def validate_envelope(envelope) -> dict:
    if not isinstance(envelope, dict):
        raise ValueError("enc 必须是对象")
    extra = set(envelope) - {"v", "alg", "nonce", "ct"}
    if extra:
        raise ValueError("enc 含未知字段：" + ", ".join(sorted(extra)))
    if envelope.get("v") != 1:
        raise ValueError("enc.v 必须为 1")
    if envelope.get("alg") != ENC_ALG:
        raise ValueError("enc.alg 必须为 " + ENC_ALG)
    nonce = _b64(envelope.get("nonce"), "enc.nonce")
    if len(nonce) != 12:
        raise ValueError("enc.nonce 必须是 12 字节")
    ct = _b64(envelope.get("ct"), "enc.ct")
    if len(ct) < 16:
        raise ValueError("enc.ct 太短")
    if len(ct) > MAX_CT_BYTES:
        raise ValueError("enc.ct 过大")
    return {"v": 1, "alg": ENC_ALG, "nonce": envelope["nonce"], "ct": envelope["ct"]}


def _row_item(row, successors):
    try:
        payload = json.loads(row["payload"])
    except (TypeError, ValueError):
        payload = {}
    item = {
        "seq": row["seq"],
        "id": row["id"],
        "hash": row["hash"],
        "created_at": payload.get("created_at"),
        "supersedes": row["supersedes"],
        "superseded_by": successors.get(row["id"]),
    }
    enc = payload.get("enc")
    if isinstance(enc, dict):
        item["enc"] = enc
        item["encrypted"] = True
    else:
        for field in ("topic", "body", "kind", "tags", "projects", "sources", "assets"):
            if field in payload:
                item[field] = payload[field]
        item["encrypted"] = False
    return item


def _all_items(root, history=False):
    with memory.connect(root) as con:
        rows = con.execute(
            "SELECT seq,id,payload,supersedes,hash FROM entries ORDER BY seq ASC"
        ).fetchall()
        successors = {r["supersedes"]: r["id"] for r in rows if r["supersedes"]}
        latest_seq = max((int(r["seq"]) for r in rows), default=0)
    items = []
    for row in rows:
        if not history and row["id"] in successors:
            continue
        items.append(_row_item(row, successors))
    return items, latest_seq


def entries(root, limit=200, offset=0, history=False, after_seq=None):
    limit = max(1, min(int(limit), 500))
    if after_seq is not None:
        after_seq = int(after_seq)
        if after_seq < 0:
            raise ValueError("after_seq 必须是非负整数")
        with memory.connect(root) as con:
            max_row = con.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM entries").fetchone()
            latest_seq = int(max_row["max_seq"] if max_row else 0)
            if after_seq >= latest_seq:
                return {
                    "items": [],
                    "afterSeq": after_seq,
                    "nextSeq": after_seq,
                    "latestSeq": latest_seq,
                    "hasMore": False,
                    "limit": limit,
                }
            rows = con.execute(
                "SELECT seq,id,payload,supersedes,hash FROM entries WHERE seq > ? ORDER BY seq ASC LIMIT ?",
                (after_seq, limit + 1),
            ).fetchall()
            has_more = len(rows) > limit
            page_rows = rows[:limit]
            successors = {}
            if page_rows:
                placeholders = ",".join("?" for _ in page_rows)
                ids = [r["id"] for r in page_rows]
                succ_rows = con.execute(
                    f"SELECT supersedes, id FROM entries WHERE supersedes IN ({placeholders})",
                    ids,
                ).fetchall()
                successors = {r["supersedes"]: r["id"] for r in succ_rows if r["supersedes"]}
        items = []
        for row in page_rows:
            if not history and row["id"] in successors:
                continue
            items.append(_row_item(row, successors))
        next_seq = int(page_rows[-1]["seq"]) if page_rows else after_seq
        return {
            "items": items,
            "afterSeq": after_seq,
            "nextSeq": next_seq,
            "latestSeq": latest_seq,
            "hasMore": has_more,
            "limit": limit,
        }
    offset = max(0, int(offset))
    all_items, latest_seq = _all_items(root, history=history)
    return {
        "items": all_items[offset:offset + limit],
        "total": len(all_items),
        "latestSeq": latest_seq,
        "limit": limit,
        "offset": offset,
    }


def latest(root, n=8, history=False):
    n = max(1, min(int(n), 50))
    items, _latest_seq = _all_items(root, history=history)
    return list(reversed(items))[:n]


DEFAULT_KEEP_SNAPSHOTS = 10


def _snapshot_keep_limit(root: Path, keep: int | None = None) -> int:
    if keep is not None:
        return max(1, int(keep))
    policy_path = Path(root) / "retention-policy.json"
    try:
        if policy_path.is_file():
            data = json.loads(policy_path.read_text(encoding="utf-8"))
            val = int(data.get("backupRecent", DEFAULT_KEEP_SNAPSHOTS))
            if val >= 1:
                return val
    except (OSError, ValueError, TypeError):
        pass
    return DEFAULT_KEEP_SNAPSHOTS


def prune_snapshots(root: Path, keep: int | None = None) -> int:
    """Keep only the newest `keep` (default 10 / retention-policy backupRecent) per-write snapshots."""
    bdir = Path(root) / "Backups"
    if not bdir.is_dir():
        return 0
    limit = _snapshot_keep_limit(Path(root), keep=keep)
    files = []
    for p in bdir.iterdir():
        try:
            if p.is_symlink() or not p.is_file() or p.suffix != ".sqlite3":
                continue
            files.append((p.stat().st_mtime_ns, p.name, p))
        except OSError:
            continue
    files.sort(key=lambda t: (t[0], t[1]), reverse=True)
    removed = 0
    for _mtime, _name, old in files[limit:]:
        try:
            old.unlink()
            removed += 1
        except OSError:
            pass
    return removed


def append_envelope(root, entry_id, envelope, supersedes=None, created_at=None, snapshot=True):
    """Insert one encrypted record. Mirrors tools/memory.py append semantics."""
    if not isinstance(entry_id, str) or not UUID_RE.fullmatch(entry_id):
        raise ValueError("id 必须是 uuid")
    enc = validate_envelope(envelope)
    if supersedes is not None and not isinstance(supersedes, str):
        raise ValueError("supersedes 必须是记录 id")
    root = Path(root)
    payload = {
        "id": entry_id,
        "created_at": created_at or utcnow_iso(),
        "supersedes": supersedes,
        "enc": enc,
    }
    backup = None
    warning = None
    with locked(root):
        con = memory.connect(root, True)
        try:
            con.execute("BEGIN IMMEDIATE")
            if con.execute("SELECT 1 FROM entries WHERE id=?", (entry_id,)).fetchone():
                raise ValueError("记录 id 已存在")
            if supersedes:
                if not con.execute("SELECT 1 FROM entries WHERE id=?", (supersedes,)).fetchone():
                    raise ValueError("被纠正的记录不存在")
                if con.execute("SELECT 1 FROM entries WHERE supersedes=?", (supersedes,)).fetchone():
                    raise ValueError("该记录已被纠正过，请指向最新版本")
            last = con.execute("SELECT hash FROM entries ORDER BY seq DESC LIMIT 1").fetchone()
            prev = last["hash"] if last else "0" * 64
            sha = memory.digest({"prev_hash": prev, "payload": payload})
            cur = con.execute(
                "INSERT INTO entries(id,payload,supersedes,prev_hash,hash) VALUES(?,?,?,?,?)",
                (entry_id, memory.canonical(payload), supersedes, prev, sha),
            )
            seq = int(cur.lastrowid or 0)
            con.commit()
        finally:
            con.close()
        if snapshot:
            try:
                backup = memory.snapshot(root, "after-" + sha)
                prune_snapshots(root)
            except (OSError, ValueError, Exception) as exc:  # noqa: BLE001 - report via warning
                warning = "记录已提交，但备份失败：" + str(exc)
    return {"id": entry_id, "seq": seq, "hash": sha, "backup": backup, "warning": warning}


def verify(root):
    """Verify hash chain, triggers and envelope/legacy payload shape."""
    issues = []
    prev = "0" * 64
    count = 0
    with memory.connect(root) as con:
        integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            issues.append(integrity)
        for row in con.execute("PRAGMA foreign_key_check"):
            issues.append("Foreign key violation: " + str(tuple(row)))
        for row in con.execute("SELECT * FROM entries ORDER BY seq").fetchall():
            count += 1
            try:
                payload = json.loads(row["payload"])
            except (TypeError, ValueError):
                issues.append("Invalid payload JSON: " + row["id"])
                continue
            if payload.get("id") != row["id"]:
                issues.append("Identity mismatch: " + row["id"])
            if payload.get("supersedes") != row["supersedes"]:
                issues.append("Supersedes mismatch: " + row["id"])
            if row["prev_hash"] != prev or memory.digest({"prev_hash": prev, "payload": payload}) != row["hash"]:
                issues.append("Hash chain mismatch: " + row["id"])
            prev = row["hash"]
            if "enc" in payload:
                try:
                    validate_envelope(payload["enc"])
                except ValueError as exc:
                    issues.append("Invalid envelope (%s): %s" % (row["id"], exc))
            elif not isinstance(payload.get("topic"), str) or not isinstance(payload.get("body"), str):
                issues.append("Missing plaintext fields: " + row["id"])
            for asset in payload.get("assets", []) or []:
                target = (Path(root) / str(asset.get("path", ""))).resolve()
                if not target.is_relative_to(Path(root).resolve()) or not target.is_file():
                    issues.append("Missing asset: " + row["id"])
        triggers = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        expected = {"entries_no_update", "entries_no_delete", "entries_no_replace"}
        if not expected <= triggers:
            issues.append("Append-only guard missing")
    return {"ok": not issues, "entries": count, "head_hash": prev, "issues": issues}


def build_encrypted_store(root, records):
    """Build a fresh encrypted store from records [{id, created_at, supersedes, enc}]."""
    root = Path(root)
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)
    memory.initialize(root)
    seen = {}
    successors = set()
    for rec in records:
        if not isinstance(rec, dict):
            raise ValueError("每条记录必须是对象")
        entry_id = str(rec.get("id") or "")
        if not UUID_RE.fullmatch(entry_id):
            raise ValueError("非法记录 id: " + entry_id[:60])
        if entry_id in seen:
            raise ValueError("重复的记录 id: " + entry_id)
        created_at = rec.get("created_at")
        if not isinstance(created_at, str) or not created_at:
            raise ValueError("记录缺少 created_at: " + entry_id)
        supersedes = rec.get("supersedes")
        if supersedes is not None:
            if not isinstance(supersedes, str) or supersedes not in seen:
                raise ValueError("supersedes 指向的记录不存在或不在前面: " + str(supersedes))
            if supersedes in successors:
                raise ValueError("同一记录被多次纠正: " + supersedes)
        append_envelope(root, entry_id, rec.get("enc"), supersedes, created_at=created_at, snapshot=False)
        seen[entry_id] = True
        if supersedes:
            successors.add(supersedes)
    report = verify(root)
    if not report["ok"]:
        raise ValueError("新库校验失败：" + "; ".join(report["issues"][:5]))
    (root / "Assets").mkdir(exist_ok=True)
    (root / "Backups").mkdir(exist_ok=True)
    return report
