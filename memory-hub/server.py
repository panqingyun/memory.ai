#!/usr/bin/env python3
"""memory-hub: multi-user long-term memory service (stdlib only).

Accounts (username + scrypt password) live in hub.sqlite3; every user gets an
isolated memory root under <data>/users/<username>/ holding the existing
append-only memory.sqlite3 store (see tools/memory.py).

HTTP API is served on 127.0.0.1 behind nginx (https://memory.net.ai/memory/).
No OS account is needed by API users.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import zipfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

import encstore
import totp_qr

VERSION = "2.7.0"
HERE = Path(__file__).resolve().parent
TOOLS_DIR = HERE / "tools"
MEMORY_TOOL = TOOLS_DIR / "memory.py"
WEB_DIR = HERE / "web"
POLICY_FILE = HERE / "retention-policy.json"
GUIDE_FILE = HERE / "guide" / "integration.md"
SKILL_DIR = HERE / "skill" / "ai-memory"

DATA_DIR = Path(os.environ.get("MEMORY_HUB_DATA", "/srv/memory-hub"))
HOST = os.environ.get("MEMORY_HUB_HOST", "127.0.0.1")
PORT = int(os.environ.get("MEMORY_HUB_PORT", "3190"))
SESSION_DAYS = int(os.environ.get("MEMORY_HUB_SESSION_DAYS", "30"))
API_TOKEN_DAYS = int(os.environ.get("MEMORY_HUB_API_TOKEN_DAYS", "180"))
MAX_API_TOKENS = 20
TRUSTED_DEVICE_DAYS = int(os.environ.get("MEMORY_HUB_TRUSTED_DEVICE_DAYS", "30"))
MAX_TRUSTED_DEVICES = 10
ALLOW_REGISTER = os.environ.get("MEMORY_HUB_ALLOW_REGISTER", "1").strip().lower() not in ("0", "false", "no", "off")

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
SCRYPT_N, SCRYPT_R, SCRYPT_P = 16384, 8, 1
MAX_BODY = 1_000_000
KINDS = ("fact", "decision", "preference", "progress", "hypothesis", "correction")

FAIL_WINDOW = 600
FAIL_MAX = 10
FAILURES: dict[str, list[float]] = {}
FAIL_LOCK = threading.Lock()
USED_TOTP: dict[tuple[int, int], float] = {}
TOTP_LOCK = threading.Lock()


# --------------------------------------------------------------------------- errors
class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


# --------------------------------------------------------------------------- time / db
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def db_path() -> Path:
    return DATA_DIR / "hub.sqlite3"


def db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_path(), timeout=20)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


def init_db() -> None:
    with db() as con:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                disabled INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                last_login_at TEXT,
                auth_scheme TEXT NOT NULL DEFAULT 'legacy'
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                label TEXT
            );
            CREATE TABLE IF NOT EXISTS recovery (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                blob TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vaults (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                envelope TEXT NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS totp (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                secret TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 0,
                recovery_hashes TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS trusted_devices (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                label TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        columns = {row[1] for row in con.execute("PRAGMA table_info(sessions)")}
        if "label" not in columns:
            con.execute("ALTER TABLE sessions ADD COLUMN label TEXT")
        user_cols = {row[1] for row in con.execute("PRAGMA table_info(users)")}
        if "auth_scheme" not in user_cols:
            con.execute("ALTER TABLE users ADD COLUMN auth_scheme TEXT NOT NULL DEFAULT 'legacy'")
        con.execute("PRAGMA journal_mode=WAL")
    (DATA_DIR / "users").mkdir(parents=True, exist_ok=True)


def is_register_allowed(con: sqlite3.Connection) -> bool:
    try:
        row = con.execute("SELECT value FROM settings WHERE key = 'allow_register'").fetchone()
        if row is not None and row["value"] is not None:
            return str(row["value"]).strip().lower() not in ("0", "false", "no", "off")
    except sqlite3.OperationalError:
        pass
    return ALLOW_REGISTER


def set_register_allowed(con: sqlite3.Connection, allowed: bool) -> bool:
    val = "1" if allowed else "0"
    con.execute(
        "INSERT INTO settings(key, value, updated_at) VALUES('allow_register', ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        (val, iso(utcnow())),
    )
    con.commit()
    return bool(allowed)


# --------------------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return "scrypt${}${}${}${}${}".format(
        SCRYPT_N, SCRYPT_R, SCRYPT_P,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        kind, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if kind != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def is_zk1_secret(value) -> bool:
    if not isinstance(value, str) or not value.startswith("zk1$") or len(value) != 48:
        return False
    try:
        return len(base64.b64decode(value[4:], validate=True)) == 32
    except Exception:
        return False


def validate_credentials(username: str, password: str) -> None:
    if not USERNAME_RE.fullmatch(username or ""):
        raise ApiError(400, "用户名需为 3-32 位字母、数字、点、下划线或短横线，且以字母或数字开头")
    if not isinstance(password, str) or not (8 <= len(password) <= 200):
        raise ApiError(400, "密码长度需为 8-200 个字符")


def validate_vault_envelope(envelope) -> dict:
    """Validate an E2E-encrypted ai-vault-v1 envelope (never accepts plaintext)."""
    if not isinstance(envelope, dict):
        raise ApiError(400, "vault envelope 必须是 JSON 对象")
    if set(envelope) - {"format", "kdf", "enc", "updated_at"}:
        raise ApiError(400, "vault envelope 包含未知或明文字段")
    if envelope.get("format") != "ai-vault-v1":
        raise ApiError(400, "vault format 必须为 ai-vault-v1")

    kdf = envelope.get("kdf")
    if not isinstance(kdf, dict):
        raise ApiError(400, "vault.kdf 必须是对象")
    alg = kdf.get("alg")
    try:
        salt = base64.b64decode(str(kdf.get("salt") or ""), validate=True)
    except Exception:
        raise ApiError(400, "vault.kdf.salt 不是合法 base64")
    if not (16 <= len(salt) <= 64):
        raise ApiError(400, "vault.kdf.salt 长度不合法")

    if alg == "pbkdf2-sha256":
        if set(kdf) - {"alg", "iterations", "salt"}:
            raise ApiError(400, "vault.kdf 含未知字段")
        try:
            iters = int(kdf.get("iterations"))
        except (TypeError, ValueError):
            raise ApiError(400, "vault.kdf.iterations 必须是整数")
        if not (100_000 <= iters <= 2_000_000):
            raise ApiError(400, "vault.kdf.iterations 需在 100000-2000000 之间")
        clean_kdf = {"alg": "pbkdf2-sha256", "iterations": iters, "salt": kdf["salt"]}
    elif alg == "scrypt":
        if set(kdf) - {"alg", "n", "r", "p", "salt"}:
            raise ApiError(400, "vault.kdf 含未知字段")
        try:
            n = int(kdf.get("n"))
            r = int(kdf.get("r"))
            p = int(kdf.get("p"))
        except (TypeError, ValueError):
            raise ApiError(400, "vault.kdf scrypt 参数必须是整数")
        if n < 16384 or n > 262144 or (n & (n - 1)) != 0 or not (1 <= r <= 32) or not (1 <= p <= 16):
            raise ApiError(400, "vault.kdf scrypt 参数超出允许范围")
        clean_kdf = {"alg": "scrypt", "n": n, "r": r, "p": p, "salt": kdf["salt"]}
    else:
        raise ApiError(400, "vault.kdf.alg 必须为 pbkdf2-sha256 或 scrypt")

    enc = envelope.get("enc")
    if not isinstance(enc, dict):
        raise ApiError(400, "vault.enc 必须是对象")
    if set(enc) - {"v", "alg", "nonce", "ct"}:
        raise ApiError(400, "vault.enc 含未知字段")
    if enc.get("v") != 1 or enc.get("alg") != "AES-256-GCM":
        raise ApiError(400, "vault.enc.v 必须为 1 且 alg=AES-256-GCM")
    try:
        nonce = base64.b64decode(str(enc.get("nonce") or ""), validate=True)
        ct = base64.b64decode(str(enc.get("ct") or ""), validate=True)
    except Exception:
        raise ApiError(400, "vault.enc.nonce / ct 不是合法 base64")
    if len(nonce) != 12 or not (16 <= len(ct) <= 500_000):
        raise ApiError(400, "vault.enc 长度不合法")

    now = iso(utcnow())
    return {
        "format": "ai-vault-v1",
        "kdf": clean_kdf,
        "enc": {"v": 1, "alg": "AES-256-GCM", "nonce": enc["nonce"], "ct": enc["ct"]},
        "updated_at": str(envelope.get("updated_at") or now),
    }


# --------------------------------------------------------------------------- sessions
def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(con: sqlite3.Connection, user_id: int, days: int | None = None, label: str | None = None) -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    now = utcnow()
    expires = iso(now + timedelta(days=days if days is not None else SESSION_DAYS))
    con.execute(
        "INSERT INTO sessions(token_hash, user_id, created_at, expires_at, label) VALUES(?,?,?,?,?)",
        (token_hash(token), user_id, iso(now), expires, label),
    )
    con.execute("DELETE FROM sessions WHERE expires_at <= ?", (iso(now),))
    return token, expires


def create_trusted_device(con: sqlite3.Connection, user_id: int, label: str = "Desktop") -> tuple[str, str]:
    tok = secrets.token_urlsafe(32)
    now = utcnow()
    now_iso = iso(now)
    expires = iso(now + timedelta(days=TRUSTED_DEVICE_DAYS))
    clean_label = (label or "Desktop").strip()[:80] or "Desktop"
    con.execute("DELETE FROM trusted_devices WHERE expires_at <= ?", (now_iso,))
    con.execute(
        "INSERT INTO trusted_devices(token_hash, user_id, label, created_at, last_used_at, expires_at) "
        "VALUES(?,?,?,?,?,?)",
        (token_hash(tok), user_id, clean_label, now_iso, now_iso, expires),
    )
    rows = con.execute(
        "SELECT token_hash FROM trusted_devices WHERE user_id = ? ORDER BY last_used_at DESC",
        (user_id,),
    ).fetchall()
    if len(rows) > MAX_TRUSTED_DEVICES:
        for old in rows[MAX_TRUSTED_DEVICES:]:
            con.execute("DELETE FROM trusted_devices WHERE token_hash = ?", (old["token_hash"],))
    return tok, expires


def verify_trusted_device(con: sqlite3.Connection, user_id: int, device_token: str) -> bool:
    if not device_token:
        return False
    now_iso = iso(utcnow())
    th = token_hash(device_token)
    row = con.execute(
        "SELECT token_hash FROM trusted_devices WHERE token_hash = ? AND user_id = ? AND expires_at > ?",
        (th, user_id, now_iso),
    ).fetchone()
    if row is None:
        return False
    con.execute("UPDATE trusted_devices SET last_used_at = ? WHERE token_hash = ?", (now_iso, th))
    return True


def session_user(con: sqlite3.Connection, token: str):
    if not token:
        return None
    row = con.execute(
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ? AND s.expires_at > ?",
        (token_hash(token), iso(utcnow())),
    ).fetchone()
    if row is None:
        return None
    return row


def user_public(row) -> dict:
    return {
        "id": row["id"],
        "username": row["username"],
        "isAdmin": bool(row["is_admin"]),
        "createdAt": row["created_at"],
        "lastLoginAt": row["last_login_at"],
    }


# --------------------------------------------------------------------------- memory store helpers
def user_dir(username: str) -> Path:
    return DATA_DIR / "users" / username


def run_memory_tool(root: Path, *args: str, stdin_text: str | None = None, timeout: int = 60):
    cmd = [sys.executable, "-X", "utf8", str(MEMORY_TOOL), "--root", str(root), *args]
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    return subprocess.run(
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        cwd=str(TOOLS_DIR),
        env=env,
    )


def clean_error(stderr: str) -> str:
    text = (stderr or "").strip()
    for marker in ("错误：", "错误:"):
        if text.startswith(marker):
            text = text[len(marker):]
    return text.strip()


def init_user_store(username: str) -> Path:
    root = user_dir(username)
    root.mkdir(parents=True, exist_ok=True)
    if not (root / "memory.sqlite3").exists():
        proc = run_memory_tool(root, "init")
        if proc.returncode != 0:
            raise RuntimeError(clean_error(proc.stderr) or "初始化记忆库失败")
    if not (root / "retention-policy.json").exists() and POLICY_FILE.exists():
        shutil.copyfile(POLICY_FILE, root / "retention-policy.json")
    for folder in ("Assets", "Backups"):
        (root / folder).mkdir(exist_ok=True)
    return root


def count_entries(root: Path):
    path = root / "memory.sqlite3"
    if not path.exists():
        return 0
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
        try:
            return con.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
        finally:
            con.close()
    except sqlite3.Error:
        return None


def latest_items(root: Path, n: int):
    if not (root / "memory.sqlite3").exists():
        return []
    try:
        return encstore.latest(root, n)
    except (sqlite3.Error, ValueError):
        return []


def verify_user_store(root: Path):
    report = encstore.verify(root)
    return (0 if report["ok"] else 1), report


# --------------------------------------------------------------------------- rate limit
def client_ip(handler: "Handler") -> str:
    real = handler.headers.get("X-Real-IP")
    if real:
        return real.strip()
    return handler.client_address[0]


def too_many_failures(ip: str) -> bool:
    now = time.time()
    with FAIL_LOCK:
        recent = [t for t in FAILURES.get(ip, []) if now - t < FAIL_WINDOW]
        FAILURES[ip] = recent
        return len(recent) >= FAIL_MAX


def record_failure(ip: str) -> None:
    with FAIL_LOCK:
        FAILURES.setdefault(ip, []).append(time.time())


def clear_failures(ip: str) -> None:
    with FAIL_LOCK:
        FAILURES.pop(ip, None)


def verify_user_totp_or_backup(con: sqlite3.Connection, user_id: int, row, code: str) -> bool:
    """Verify a 6-digit TOTP code (with anti-replay) or single-use backup code."""
    step = totp_qr.verify_totp_code(row["secret"], code, window=1)
    if step is not None:
        now = time.time()
        with TOTP_LOCK:
            expired = [k for k, ts in USED_TOTP.items() if now - ts > 120]
            for k in expired:
                USED_TOTP.pop(k, None)
            key = (int(user_id), int(step))
            if key in USED_TOTP:
                return False
            USED_TOTP[key] = now
        return True
    try:
        hashes = json.loads(row["recovery_hashes"] or "[]")
    except ValueError:
        hashes = []
    if not isinstance(hashes, list):
        return False
    ok, remaining = totp_qr.consume_backup_code(code, hashes)
    if ok:
        con.execute(
            "UPDATE totp SET recovery_hashes = ?, updated_at = ? WHERE user_id = ?",
            (json.dumps(remaining, separators=(",", ":")), iso(utcnow()), user_id),
        )
        return True
    return False


# --------------------------------------------------------------------------- HTTP handler
@contextmanager
def api_db():
    con = db()
    try:
        yield con
    finally:
        con.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "memory-hub/" + VERSION

    # -- plumbing ----------------------------------------------------------
    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def _dispatch(self, method: str):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        with api_db() as con:
            try:
                if path in ("/", "/index.html"):
                    if method != "GET":
                        raise ApiError(405, "method not allowed")
                    return self._serve_html(WEB_DIR / "index.html")
                if path in ("/guide", "/guide.html", "/guide.md", "/llms.txt"):
                    if method != "GET":
                        raise ApiError(405, "method not allowed")
                    return self._serve_markdown(GUIDE_FILE)
                if path == "/downloads/guide.md":
                    if method != "GET":
                        raise ApiError(405, "method not allowed")
                    return self._download(GUIDE_FILE, "text/markdown; charset=utf-8", "memory-hub-guide.md", "接入指南.md")
                if path == "/downloads/ai-memory-skill.zip":
                    if method != "GET":
                        raise ApiError(405, "method not allowed")
                    return self._skill_zip()
                if path == "/favicon.ico":
                    return self._send(204, b"", "image/x-icon")
                if not path.startswith("/api/"):
                    raise ApiError(404, "not found")
                self._route(path[len("/api/"):], method, con, query)
            except ApiError as exc:
                self._json(exc.status, {"error": exc.message})
            except Exception:
                traceback.print_exc()
                self._json(500, {"error": "服务内部错误，请稍后重试"})

    def _send(self, status: int, body: bytes = b"", content_type: str = "application/json; charset=utf-8", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload):
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _serve_html(self, target: Path):
        if not target.exists():
            raise ApiError(404, "web page missing")
        body = target.read_bytes()
        self._send(
            200,
            body,
            "text/html; charset=utf-8",
            {
                "Content-Security-Policy": (
                    "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; "
                    "script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; "
                    "form-action 'none'; frame-ancestors 'none'"
                ),
                "X-Frame-Options": "DENY",
            },
        )

    def _serve_markdown(self, target: Path):
        if not target.is_file():
            raise ApiError(404, "guide missing")
        self._send(200, target.read_bytes(), "text/markdown; charset=utf-8")

    def _download(self, target: Path, content_type: str, ascii_name: str, utf8_name: str = ""):
        if not target.is_file():
            raise ApiError(404, "file missing")
        disposition = 'attachment; filename="%s"' % ascii_name
        if utf8_name:
            disposition += "; filename*=UTF-8''" + quote(utf8_name)
        self._send(200, target.read_bytes(), content_type, {"Content-Disposition": disposition})

    def _skill_zip(self):
        if not SKILL_DIR.is_dir():
            raise ApiError(404, "skill package missing")
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for file in sorted(SKILL_DIR.rglob("*")):
                if not file.is_file():
                    continue
                if "__pycache__" in file.parts or file.suffix == ".pyc":
                    continue
                arcname = "ai-memory/" + file.relative_to(SKILL_DIR).as_posix()
                archive.write(file, arcname)
        self._send(
            200,
            buffer.getvalue(),
            "application/zip",
            {"Content-Disposition": 'attachment; filename="ai-memory-skill.zip"'},
        )

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "Content-Length 不合法")
        if length > MAX_BODY:
            raise ApiError(413, "请求体过大")
        raw = self.rfile.read(length) if length > 0 else b""
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, ValueError):
            raise ApiError(400, "请求体不是合法 JSON")
        if not isinstance(data, dict):
            raise ApiError(400, "请求体必须是 JSON 对象")
        return data

    def _require_user(self, con: sqlite3.Connection):
        header = self.headers.get("Authorization", "")
        token = header[7:].strip() if header[:7].lower() == "bearer " else ""
        row = session_user(con, token)
        if row is None:
            raise ApiError(401, "未登录或登录已过期，请重新登录")
        if row["disabled"]:
            raise ApiError(403, "账号已停用")
        return row

    def _require_admin(self, con: sqlite3.Connection):
        row = self._require_user(con)
        if not row["is_admin"]:
            raise ApiError(403, "需要管理员权限")
        return row

    # -- routes -------------------------------------------------------------
    def _route(self, route: str, method: str, con: sqlite3.Connection, query: dict):
        if route == "health" and method == "GET":
            return self._json(200, {"ok": True, "service": "memory-hub", "version": VERSION})

        if route == "register":
            if method != "POST":
                raise ApiError(405, "method not allowed")
            return self._register(con)

        if route == "login":
            if method != "POST":
                raise ApiError(405, "method not allowed")
            return self._login(con)

        if route == "logout":
            if method != "POST":
                raise ApiError(405, "method not allowed")
            user = self._require_user(con)
            header = self.headers.get("Authorization", "")
            token = header[7:].strip() if header[:7].lower() == "bearer " else ""
            con.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash(token),))
            con.commit()
            return self._json(200, {"ok": True, "user": user["username"]})

        if route == "me" and method == "GET":
            user = self._require_user(con)
            has_recovery = con.execute("SELECT 1 FROM recovery WHERE user_id = ?", (user["id"],)).fetchone() is not None
            vault_row = con.execute("SELECT version, updated_at FROM vaults WHERE user_id = ?", (user["id"],)).fetchone()
            totp_row = con.execute("SELECT enabled, recovery_hashes FROM totp WHERE user_id = ?", (user["id"],)).fetchone()
            totp_enabled = bool(totp_row and totp_row["enabled"])
            backup_rem = 0
            if totp_enabled:
                try:
                    backup_rem = len(json.loads(totp_row["recovery_hashes"] or "[]"))
                except ValueError:
                    backup_rem = 0
            trusted_count = con.execute(
                "SELECT COUNT(*) FROM trusted_devices WHERE user_id = ? AND expires_at > ?",
                (user["id"], iso(utcnow())),
            ).fetchone()[0]
            return self._json(
                200,
                {
                    "user": user_public(user),
                    "stats": {
                        "entries": count_entries(user_dir(user["username"])),
                        "sessionDays": SESSION_DAYS,
                        "allowRegister": is_register_allowed(con),
                        "hasRecovery": has_recovery,
                        "hasVault": vault_row is not None,
                        "vaultVersion": int(vault_row["version"]) if vault_row is not None else 0,
                        "vaultUpdatedAt": vault_row["updated_at"] if vault_row is not None else None,
                        "totpEnabled": totp_enabled,
                        "totpBackupRemaining": backup_rem,
                        "trustedDevices": int(trusted_count),
                        "trustedDeviceDays": TRUSTED_DEVICE_DAYS,
                        "authScheme": user["auth_scheme"] if "auth_scheme" in user.keys() else "legacy",
                    },
                },
            )

        if route == "totp/setup":
            if method != "POST":
                raise ApiError(405, "method not allowed")
            user = self._require_user(con)
            existing = con.execute("SELECT enabled FROM totp WHERE user_id = ?", (user["id"],)).fetchone()
            if existing and existing["enabled"]:
                raise ApiError(400, "已开启两步验证，请先关闭后再重新绑定")
            secret = totp_qr.generate_totp_secret()
            now = iso(utcnow())
            con.execute(
                "INSERT INTO totp(user_id, secret, enabled, recovery_hashes, updated_at) VALUES(?,?,0,'[]',?) "
                "ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, enabled = 0, recovery_hashes = '[]', updated_at = excluded.updated_at",
                (user["id"], secret, now),
            )
            con.commit()
            uri = totp_qr.make_otpauth_uri("memory.net.ai", user["username"], secret)
            svg = totp_qr.qr_svg(uri, pixel_size=200)
            return self._json(
                200,
                {
                    "secret": secret,
                    "otpauthUri": uri,
                    "qrSvg": svg,
                    "issuer": "memory.net.ai",
                    "account": user["username"],
                },
            )

        if route == "totp/enable":
            if method != "POST":
                raise ApiError(405, "method not allowed")
            user = self._require_user(con)
            data = self._read_json()
            code = str(data.get("code") or "").strip()
            row = con.execute("SELECT * FROM totp WHERE user_id = ?", (user["id"],)).fetchone()
            if row is None:
                raise ApiError(400, "请先生成两步验证二维码")
            if row["enabled"]:
                raise ApiError(400, "两步验证已经开启")
            step = totp_qr.verify_totp_code(row["secret"], code, window=1)
            if step is None:
                raise ApiError(400, "验证码不正确，请核对手机/验证器时间后重试")
            plains, hashes = totp_qr.generate_backup_codes(8)
            now = iso(utcnow())
            con.execute(
                "UPDATE totp SET enabled = 1, recovery_hashes = ?, updated_at = ? WHERE user_id = ?",
                (json.dumps(hashes, separators=(",", ":")), now, user["id"]),
            )
            con.commit()
            with TOTP_LOCK:
                USED_TOTP[(int(user["id"]), int(step))] = time.time()
            return self._json(200, {"ok": True, "totpEnabled": True, "backupCodes": plains})

        if route == "totp/disable":
            if method != "POST":
                raise ApiError(405, "method not allowed")
            user = self._require_user(con)
            data = self._read_json()
            password = str(data.get("password") or "")
            legacy_pw = str(data.get("legacyPassword") or "")
            code = str(data.get("code") or "").strip()
            stored_scheme = user["auth_scheme"] if "auth_scheme" in user.keys() else "legacy"
            pw_ok = verify_password(password, user["password_hash"])
            if not pw_ok and stored_scheme == "legacy" and legacy_pw:
                pw_ok = verify_password(legacy_pw, user["password_hash"])
            if not pw_ok:
                raise ApiError(400, "当前密码不正确")
            row = con.execute("SELECT * FROM totp WHERE user_id = ? AND enabled = 1", (user["id"],)).fetchone()
            if row is None:
                raise ApiError(400, "当前未开启两步验证")
            if not verify_user_totp_or_backup(con, user["id"], row, code):
                raise ApiError(400, "两步验证码或备用恢复码不正确")
            con.execute("DELETE FROM totp WHERE user_id = ?", (user["id"],))
            con.execute("DELETE FROM trusted_devices WHERE user_id = ?", (user["id"],))
            con.commit()
            return self._json(200, {"ok": True, "totpEnabled": False})

        if route == "devices":
            if method != "GET":
                raise ApiError(405, "method not allowed")
            user = self._require_user(con)
            now_iso = iso(utcnow())
            con.execute("DELETE FROM trusted_devices WHERE expires_at <= ?", (now_iso,))
            rows = con.execute(
                "SELECT token_hash, label, created_at, last_used_at, expires_at FROM trusted_devices "
                "WHERE user_id = ? AND expires_at > ? ORDER BY last_used_at DESC",
                (user["id"], now_iso),
            ).fetchall()
            con.commit()
            devices = [
                {
                    "id": r["token_hash"],
                    "label": r["label"],
                    "createdAt": r["created_at"],
                    "lastUsedAt": r["last_used_at"],
                    "expiresAt": r["expires_at"],
                }
                for r in rows
            ]
            return self._json(200, {"devices": devices, "trustedDays": TRUSTED_DEVICE_DAYS})

        if route == "devices/revoke":
            if method != "POST":
                raise ApiError(405, "method not allowed")
            user = self._require_user(con)
            data = self._read_json()
            if data.get("all"):
                cur = con.execute("DELETE FROM trusted_devices WHERE user_id = ?", (user["id"],))
                con.commit()
                return self._json(200, {"ok": True, "revokedCount": cur.rowcount})
            dev_id = str(data.get("id") or "").strip()
            if not dev_id:
                raise ApiError(400, "缺少 id")
            cur = con.execute(
                "DELETE FROM trusted_devices WHERE token_hash = ? AND user_id = ?",
                (dev_id, user["id"]),
            )
            con.commit()
            return self._json(200, {"ok": True, "revoked": cur.rowcount > 0})

        if route == "vault":
            user = self._require_user(con)
            if method == "GET":
                row = con.execute(
                    "SELECT envelope, version, updated_at FROM vaults WHERE user_id = ?", (user["id"],)
                ).fetchone()
                if row is None:
                    return self._json(200, {"vault": None, "version": 0, "updatedAt": None})
                try:
                    env_obj = json.loads(row["envelope"])
                except (TypeError, ValueError):
                    raise ApiError(500, "密码本数据损坏")
                return self._json(200, {"vault": env_obj, "version": int(row["version"]), "updatedAt": row["updated_at"]})
            if method in ("PUT", "POST"):
                data = self._read_json()
                clean = validate_vault_envelope(data.get("envelope"))
                expected = data.get("expectedVersion")
                if expected is not None:
                    try:
                        expected = int(expected)
                    except (TypeError, ValueError):
                        raise ApiError(400, "expectedVersion 必须是整数")
                now = iso(utcnow())
                clean["updated_at"] = now
                row = con.execute("SELECT version FROM vaults WHERE user_id = ?", (user["id"],)).fetchone()
                current = int(row["version"]) if row is not None else 0
                if expected is not None and expected != current:
                    return self._json(
                        409,
                        {"error": "云端密码本已在其他设备更新，请先拉取最新版本再保存", "version": current},
                    )
                next_ver = current + 1
                con.execute(
                    "INSERT INTO vaults(user_id, envelope, version, updated_at) VALUES(?,?,?,?) "
                    "ON CONFLICT(user_id) DO UPDATE SET envelope = excluded.envelope, version = excluded.version, updated_at = excluded.updated_at",
                    (user["id"], json.dumps(clean, ensure_ascii=False, separators=(",", ":")), next_ver, now),
                )
                con.commit()
                return self._json(200, {"ok": True, "version": next_ver, "updatedAt": now})
            raise ApiError(405, "method not allowed")

        if route == "latest" and method == "GET":
            user = self._require_user(con)
            n = query.get("n", ["8"])[0]
            try:
                n = int(n)
            except ValueError:
                raise ApiError(400, "n 必须是整数")
            return self._json(200, {"items": latest_items(user_dir(user["username"]), n)})

        if route == "recovery":
            user = self._require_user(con)
            if method == "GET":
                row = con.execute(
                    "SELECT blob, updated_at FROM recovery WHERE user_id = ?", (user["id"],)
                ).fetchone()
                if row is None:
                    return self._json(200, {"recovery": None, "updatedAt": None})
                try:
                    blob = json.loads(row["blob"])
                except (TypeError, ValueError):
                    raise ApiError(500, "恢复码记录损坏")
                return self._json(200, {"recovery": blob, "updatedAt": row["updated_at"]})
            if method == "POST":
                data = self._read_json()
                blob = data.get("blob")
                if not isinstance(blob, dict):
                    raise ApiError(400, "blob 必须是对象")
                if set(blob) - {"v", "alg", "nonce", "ct"}:
                    raise ApiError(400, "blob 含未知字段")
                if blob.get("v") != 1 or blob.get("alg") != "AES-256-GCM":
                    raise ApiError(400, "blob.v 必须为 1 且 alg=AES-256-GCM")
                try:
                    nonce = base64.b64decode(str(blob.get("nonce") or ""), validate=True)
                    ct = base64.b64decode(str(blob.get("ct") or ""), validate=True)
                except Exception:
                    raise ApiError(400, "blob.nonce / blob.ct 不是合法 base64")
                if len(nonce) != 12 or len(ct) < 16 or len(ct) > 4096:
                    raise ApiError(400, "blob 长度不合法")
                now = iso(utcnow())
                con.execute(
                    "INSERT INTO recovery(user_id, blob, updated_at) VALUES(?,?,?) "
                    "ON CONFLICT(user_id) DO UPDATE SET blob = excluded.blob, updated_at = excluded.updated_at",
                    (user["id"], json.dumps({"v": 1, "alg": "AES-256-GCM", "nonce": blob["nonce"], "ct": blob["ct"]}), now),
                )
                con.commit()
                return self._json(200, {"ok": True, "updatedAt": now})
            raise ApiError(405, "method not allowed")

        if route == "entries":
            if method != "GET":
                raise ApiError(405, "method not allowed")
            user = self._require_user(con)
            try:
                limit = int(query.get("limit", ["200"])[0])
            except ValueError:
                raise ApiError(400, "limit 必须是整数")
            history_raw = query.get("history")
            after_raw = query.get("after_seq", [None])[0]
            if after_raw is not None and str(after_raw).strip() != "":
                try:
                    after_seq = int(after_raw)
                except ValueError:
                    raise ApiError(400, "after_seq 必须是非负整数")
                if after_seq < 0:
                    raise ApiError(400, "after_seq 必须是非负整数")
                history = True if not history_raw else history_raw[0].lower() in ("1", "true", "yes")
                return self._json(
                    200,
                    encstore.entries(
                        user_dir(user["username"]),
                        limit=limit,
                        history=history,
                        after_seq=after_seq,
                    ),
                )
            try:
                offset = int(query.get("offset", ["0"])[0])
            except ValueError:
                raise ApiError(400, "limit/offset 必须是整数")
            history = (history_raw[0] if history_raw else "0").lower() in ("1", "true", "yes")
            return self._json(
                200, encstore.entries(user_dir(user["username"]), limit=limit, offset=offset, history=history)
            )

        if route == "search":
            if method != "POST":
                raise ApiError(405, "method not allowed")
            self._require_user(con)
            raise ApiError(
                400,
                "端到端加密已启用：服务器只能保存密文，无法搜索。请先用 GET /api/entries 拉取条目，在本地解密后检索。",
            )

        if route == "remember":
            if method != "POST":
                raise ApiError(405, "method not allowed")
            user = self._require_user(con)
            data = self._read_json()
            entry_id = str(data.get("id") or "").strip()
            if not encstore.UUID_RE.fullmatch(entry_id):
                raise ApiError(400, "缺少或非法 id（请由客户端生成 uuid）")
            if any(k in data for k in ("topic", "body", "kind", "assets")):
                raise ApiError(400, "端到端加密模式：请提交加密后的 enc，不要提交明文 topic/body/kind")
            supersedes = data.get("supersedes")
            if supersedes is not None and not isinstance(supersedes, str):
                raise ApiError(400, "supersedes 必须是记录 id")
            try:
                result = encstore.append_envelope(
                    user_dir(user["username"]), entry_id, data.get("enc"), supersedes
                )
            except ValueError as exc:
                raise ApiError(400, str(exc))
            return self._json(200, result)

        if route == "tokens":
            user = self._require_user(con)
            if method == "GET":
                rows = con.execute(
                    "SELECT token_hash, label, created_at, expires_at FROM sessions "
                    "WHERE user_id = ? AND label IS NOT NULL AND expires_at > ? ORDER BY created_at DESC",
                    (user["id"], iso(utcnow())),
                ).fetchall()
                tokens = [
                    {"id": r["token_hash"], "label": r["label"], "createdAt": r["created_at"], "expiresAt": r["expires_at"]}
                    for r in rows
                ]
                return self._json(200, {"tokens": tokens, "tokenDays": API_TOKEN_DAYS, "maxTokens": MAX_API_TOKENS})
            if method == "POST":
                data = self._read_json()
                label = str(data.get("label") or "").strip() or "未命名令牌"
                if len(label) > 60:
                    raise ApiError(400, "令牌名称最长 60 个字符")
                count = con.execute(
                    "SELECT COUNT(*) FROM sessions WHERE user_id = ? AND label IS NOT NULL AND expires_at > ?",
                    (user["id"], iso(utcnow())),
                ).fetchone()[0]
                if count >= MAX_API_TOKENS:
                    raise ApiError(400, "接入令牌数量已达上限（%d），请先吊销不用的令牌" % MAX_API_TOKENS)
                token, expires = create_session(con, user["id"], days=API_TOKEN_DAYS, label=label)
                con.commit()
                return self._json(
                    200,
                    {"id": token_hash(token), "token": token, "label": label, "expiresAt": expires, "tokenDays": API_TOKEN_DAYS},
                )
            raise ApiError(405, "method not allowed")

        if route == "tokens/revoke":
            if method != "POST":
                raise ApiError(405, "method not allowed")
            user = self._require_user(con)
            data = self._read_json()
            token_id = str(data.get("id") or "").strip()
            if not token_id:
                raise ApiError(400, "缺少 id")
            cur = con.execute(
                "DELETE FROM sessions WHERE token_hash = ? AND user_id = ? AND label IS NOT NULL",
                (token_id, user["id"]),
            )
            con.commit()
            return self._json(200, {"ok": True, "revoked": cur.rowcount > 0})

        if route == "password":
            if method != "POST":
                raise ApiError(405, "method not allowed")
            user = self._require_user(con)
            data = self._read_json()
            current = str(data.get("currentPassword") or "")
            legacy_cur = str(data.get("legacyCurrentPassword") or "")
            new = str(data.get("newPassword") or "")
            stored_scheme = user["auth_scheme"] if "auth_scheme" in user.keys() else "legacy"
            cur_ok = verify_password(current, user["password_hash"])
            if not cur_ok and stored_scheme == "legacy" and legacy_cur:
                cur_ok = verify_password(legacy_cur, user["password_hash"])
            if not cur_ok:
                raise ApiError(400, "当前密码不正确")
            validate_credentials(user["username"], new)
            next_scheme = "zk1" if (data.get("authScheme") == "zk1" and is_zk1_secret(new)) else "legacy"
            con.execute(
                "UPDATE users SET password_hash = ?, auth_scheme = ? WHERE id = ?",
                (hash_password(new), next_scheme, user["id"]),
            )
            con.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
            con.execute("DELETE FROM trusted_devices WHERE user_id = ?", (user["id"],))
            token, expires = create_session(con, user["id"])
            con.commit()
            return self._json(200, {"ok": True, "token": token, "expiresAt": expires, "authScheme": next_scheme})

        if route == "admin/users":
            if method == "GET":
                self._require_admin(con)
                rows = con.execute(
                    "SELECT u.*, (SELECT enabled FROM totp t WHERE t.user_id = u.id) AS totp_enabled "
                    "FROM users u ORDER BY u.id"
                ).fetchall()
                now = utcnow()
                cutoff7 = now - timedelta(days=7)
                cutoff30 = now - timedelta(days=30)
                disabled_cnt = 0
                active7 = 0
                active30 = 0
                total_entries = 0
                users = []
                for row in rows:
                    item = user_public(row)
                    disabled = bool(row["disabled"])
                    ent = count_entries(user_dir(row["username"]))
                    item["disabled"] = disabled
                    item["entries"] = ent
                    item["totpEnabled"] = bool(row["totp_enabled"])
                    if disabled:
                        disabled_cnt += 1
                    total_entries += ent
                    seen_iso = row["last_login_at"] or row["created_at"]
                    if not disabled and seen_iso:
                        try:
                            seen_dt = datetime.fromisoformat(seen_iso)
                            if seen_dt >= cutoff7:
                                active7 += 1
                            if seen_dt >= cutoff30:
                                active30 += 1
                        except ValueError:
                            pass
                    users.append(item)
                return self._json(
                    200,
                    {
                        "summary": {
                            "totalUsers": len(users),
                            "activeUsers": len(users) - disabled_cnt,
                            "disabledUsers": disabled_cnt,
                            "active7d": active7,
                            "active30d": active30,
                            "totalEntries": total_entries,
                            "allowRegister": is_register_allowed(con),
                        },
                        "users": users,
                    },
                )
            if method == "POST":
                admin = self._require_admin(con)
                data = self._read_json()
                action = str(data.get("action", ""))
                if action == "set-register":
                    val = data.get("allowRegister")
                    if not isinstance(val, bool):
                        raise ApiError(400, "allowRegister 必须是布尔值")
                    next_val = set_register_allowed(con, val)
                    return self._json(200, {"ok": True, "allowRegister": next_val})
                username = str(data.get("username", "")).strip()
                target = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
                if target is None:
                    raise ApiError(404, "用户不存在")
                if action in ("disable", "enable"):
                    if target["id"] == admin["id"] and action == "disable":
                        raise ApiError(400, "不能停用自己的账号")
                    con.execute("UPDATE users SET disabled = ? WHERE id = ?", (0 if action == "enable" else 1, target["id"]))
                    if action == "disable":
                        con.execute("DELETE FROM sessions WHERE user_id = ?", (target["id"],))
                        con.execute("DELETE FROM trusted_devices WHERE user_id = ?", (target["id"],))
                    con.commit()
                    return self._json(200, {"ok": True, "username": target["username"], "disabled": action == "disable"})
                if action == "reset-password":
                    new = str(data.get("password", ""))
                    validate_credentials(target["username"], new)
                    next_scheme = "zk1" if (data.get("authScheme") == "zk1" and is_zk1_secret(new)) else "legacy"
                    con.execute(
                        "UPDATE users SET password_hash = ?, auth_scheme = ? WHERE id = ?",
                        (hash_password(new), next_scheme, target["id"]),
                    )
                    con.execute("DELETE FROM sessions WHERE user_id = ?", (target["id"],))
                    con.execute("DELETE FROM trusted_devices WHERE user_id = ?", (target["id"],))
                    con.commit()
                    return self._json(200, {"ok": True, "username": target["username"], "authScheme": next_scheme})
                if action == "reset-totp":
                    con.execute("DELETE FROM totp WHERE user_id = ?", (target["id"],))
                    con.execute("DELETE FROM trusted_devices WHERE user_id = ?", (target["id"],))
                    con.commit()
                    return self._json(200, {"ok": True, "username": target["username"], "totpEnabled": False})
                raise ApiError(400, "未知 action")
            raise ApiError(405, "method not allowed")

        raise ApiError(404, "not found")

    # -- auth handlers ------------------------------------------------------
    def _register(self, con: sqlite3.Connection):
        if not is_register_allowed(con):
            raise ApiError(403, "注册已关闭，请联系管理员")
        data = self._read_json()
        username = str(data.get("username", "")).strip()
        password = data.get("password", "")
        validate_credentials(username, password)
        vault_envelope = None
        if data.get("vault") is not None:
            vault_envelope = validate_vault_envelope(data.get("vault"))
        create_access = bool(data.get("createAccessToken", False))
        if con.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise ApiError(409, "用户名已存在")
        first = con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        req_scheme = "zk1" if (data.get("authScheme") == "zk1" and is_zk1_secret(password)) else "legacy"
        now = iso(utcnow())
        with con:
            cur = con.execute(
                "INSERT INTO users(username, password_hash, created_at, is_admin, auth_scheme) VALUES(?,?,?,?,?)",
                (username, hash_password(password), now, 1 if first else 0, req_scheme),
            )
            user_id = cur.lastrowid
            if vault_envelope is not None:
                vault_envelope["updated_at"] = now
                con.execute(
                    "INSERT INTO vaults(user_id, envelope, version, updated_at) VALUES(?,?,1,?)",
                    (user_id, json.dumps(vault_envelope, ensure_ascii=False, separators=(",", ":")), now),
                )
        try:
            init_user_store(username)
        except Exception as exc:
            with con:
                con.execute("DELETE FROM users WHERE id = ?", (user_id,))
            raise ApiError(500, "初始化用户记忆库失败：" + str(exc))
        token, expires = create_session(con, user_id)
        access_token = None
        if create_access:
            access_token, _ = create_session(con, user_id, days=API_TOKEN_DAYS, label="Vault 默认接入令牌")
        con.commit()
        user = con.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        resp = {
            "token": token,
            "expiresAt": expires,
            "user": user_public(user),
            "vaultVersion": 1 if vault_envelope is not None else 0,
        }
        if access_token is not None:
            resp["accessToken"] = access_token
        return self._json(201, resp)

    def _login(self, con: sqlite3.Connection):
        ip = client_ip(self)
        if too_many_failures(ip):
            raise ApiError(429, "尝试次数过多，请 10 分钟后再试")
        data = self._read_json()
        username = str(data.get("username", "")).strip()
        password = data.get("password", "")
        row = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if row is None or not isinstance(password, str):
            record_failure(ip)
            raise ApiError(401, "用户名或密码错误")

        stored_scheme = row["auth_scheme"] if "auth_scheme" in row.keys() else "legacy"
        upgrade_to_zk1_secret = None
        if stored_scheme == "zk1":
            if not is_zk1_secret(password):
                return self._json(
                    401,
                    {
                        "error": "该账号已启用零知识认证（v2.6.0），请刷新网页或运行 vault_broker.py update 更新本地工具",
                        "code": "zk1_required",
                    },
                )
            if not verify_password(password, row["password_hash"]):
                record_failure(ip)
                raise ApiError(401, "用户名或密码错误")
        else:
            if data.get("authScheme") == "zk1" and is_zk1_secret(password):
                legacy_pw = data.get("legacyPassword")
                if not isinstance(legacy_pw, str) or not legacy_pw:
                    return self._json(
                        401,
                        {"error": "账号需完成一次性零知识认证升级", "code": "legacy_upgrade_required"},
                    )
                if not verify_password(legacy_pw, row["password_hash"]):
                    record_failure(ip)
                    raise ApiError(401, "用户名或密码错误")
                upgrade_to_zk1_secret = password
            else:
                if not verify_password(password, row["password_hash"]):
                    record_failure(ip)
                    raise ApiError(401, "用户名或密码错误")

        if row["disabled"]:
            raise ApiError(403, "账号已停用")
        totp_row = con.execute("SELECT * FROM totp WHERE user_id = ? AND enabled = 1", (row["id"],)).fetchone()
        new_device_token = None
        new_device_expires = None
        if totp_row is not None:
            dev_tok = str(data.get("deviceToken") or "").strip()
            trusted_ok = bool(dev_tok) and verify_trusted_device(con, row["id"], dev_tok)
            if not trusted_ok:
                totp_code = str(data.get("totpCode") or "").strip()
                if not totp_code:
                    return self._json(
                        401,
                        {
                            "error": "请输入 6 位两步验证码（或备用恢复码）",
                            "code": "totp_required",
                            "deviceTokenInvalid": bool(dev_tok),
                        },
                    )
                if not verify_user_totp_or_backup(con, row["id"], totp_row, totp_code):
                    record_failure(ip)
                    return self._json(401, {"error": "两步验证码错误或已使用", "code": "totp_invalid"})
                if bool(data.get("rememberDevice")):
                    dev_label = str(data.get("deviceLabel") or "Desktop / Web").strip()[:80]
                    new_device_token, new_device_expires = create_trusted_device(con, row["id"], dev_label)
        clear_failures(ip)
        token, expires = create_session(con, row["id"])
        final_scheme = "zk1" if (stored_scheme == "zk1" or upgrade_to_zk1_secret) else "legacy"
        if upgrade_to_zk1_secret:
            con.execute(
                "UPDATE users SET password_hash = ?, auth_scheme = 'zk1', last_login_at = ? WHERE id = ?",
                (hash_password(upgrade_to_zk1_secret), iso(utcnow()), row["id"]),
            )
        else:
            con.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (iso(utcnow()), row["id"]))
        con.commit()
        resp = {
            "token": token,
            "expiresAt": expires,
            "user": user_public(row),
            "authScheme": final_scheme,
            "upgradedToZk1": bool(upgrade_to_zk1_secret),
        }
        if new_device_token is not None:
            resp["deviceToken"] = new_device_token
            resp["deviceExpiresAt"] = new_device_expires
        return self._json(200, resp)

    def log_message(self, fmt, *args):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        print(f"[{stamp}] {self.address_string()} {fmt % args}", flush=True)


class HubServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# --------------------------------------------------------------------------- CLI
def read_password(args, parser) -> str:
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    elif args.password is not None:
        password = args.password
    else:
        password = None
    if password is None:
        password = secrets.token_urlsafe(12)
        print(json.dumps({"generatedPassword": password}, ensure_ascii=False), flush=True)
    return password


def cli_create_user(args, parser) -> int:
    username = args.username.strip()
    validate_credentials(username, "x" * 8)  # username only; password checked below
    password = read_password(args, parser)
    validate_credentials(username, password)
    init_db()
    with db() as con:
        existing = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if existing is not None:
            raise SystemExit("用户已存在：" + username)
        with con:
            cur = con.execute(
                "INSERT INTO users(username, password_hash, created_at, is_admin) VALUES(?,?,?,?)",
                (username, hash_password(password), iso(utcnow()), 1 if args.admin else 0),
            )
            user_id = cur.lastrowid
    try:
        init_user_store(username)
    except Exception as exc:
        with db() as con:
            con.execute("DELETE FROM users WHERE id = ?", (user_id,))
        raise SystemExit("初始化用户记忆库失败：" + str(exc))
    print(json.dumps({"user": username, "dataDir": str(user_dir(username)), "isAdmin": bool(args.admin)}, ensure_ascii=False))
    return 0


def cli_set_password(args, parser) -> int:
    password = read_password(args, parser)
    validate_credentials(args.username, password)
    init_db()
    with db() as con:
        row = con.execute("SELECT * FROM users WHERE username = ?", (args.username,)).fetchone()
        if row is None:
            raise SystemExit("用户不存在：" + args.username)
        con.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), row["id"]))
        con.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
        con.commit()
    print(json.dumps({"user": args.username, "passwordChanged": True}, ensure_ascii=False))
    return 0


def cli_migrate(args) -> int:
    username = args.username
    src = Path(args.src).resolve()
    if not (src / "memory.sqlite3").exists():
        raise SystemExit("源目录里没有 memory.sqlite3：" + str(src))
    init_db()
    with db() as con:
        row = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            raise SystemExit("用户不存在，请先 create-user：" + username)
    dst = init_user_store(username)
    for name in ("memory.sqlite3", "retention.sqlite3", "staging.sqlite3"):
        source = src / name
        if source.exists():
            source_con = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
            target_con = sqlite3.connect(dst / name)
            try:
                with target_con:
                    source_con.backup(target_con)
            finally:
                source_con.close()
                target_con.close()
    if (src / "retention-policy.json").exists():
        shutil.copyfile(src / "retention-policy.json", dst / "retention-policy.json")
    for folder in ("Assets", "Backups"):
        if (src / folder).is_dir():
            shutil.copytree(src / folder, dst / folder, dirs_exist_ok=True)
    code, report = verify_user_store(dst)
    print(json.dumps({"user": username, "dataDir": str(dst), "verify": report}, ensure_ascii=False, indent=2))
    return 0 if code == 0 else 1


def cli_reset_totp(args) -> int:
    init_db()
    with db() as con:
        row = con.execute("SELECT * FROM users WHERE username = ?", (args.username,)).fetchone()
        if row is None:
            raise SystemExit("用户不存在：" + args.username)
        con.execute("DELETE FROM totp WHERE user_id = ?", (row["id"],))
        con.commit()
    print(json.dumps({"user": args.username, "totpReset": True}, ensure_ascii=False))
    return 0


def cli_list_users(args) -> int:
    init_db()
    with db() as con:
        rows = con.execute("SELECT * FROM users ORDER BY id").fetchall()
    users = []
    for row in rows:
        item = user_public(row)
        item["disabled"] = bool(row["disabled"])
        item["entries"] = count_entries(user_dir(row["username"]))
        users.append(item)
    print(json.dumps({"users": users}, ensure_ascii=False, indent=2))
    return 0


def cli_import_encrypted(args) -> int:
    username = args.username
    src = Path(args.input)
    if not src.exists():
        raise SystemExit("输入文件不存在：" + str(src))
    records = json.loads(src.read_text(encoding="utf-8-sig"))
    if not isinstance(records, list) or not records:
        raise SystemExit("输入必须是非空 JSON 数组")
    init_db()
    with db() as con:
        row = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            raise SystemExit("用户不存在：" + username)
    root = user_dir(username)
    root.mkdir(parents=True, exist_ok=True)
    assets = root / "Assets"
    if assets.is_dir() and any(p.is_file() for p in assets.rglob("*")):
        raise SystemExit("Assets 目录下仍有文件，无法自动迁移（请先备份/移走）")
    tmp_root = root.parent / (username + ".migrating")
    report = encstore.build_encrypted_store(tmp_root, records)
    old_db = root / "memory.sqlite3"
    stamp = time.strftime("%Y%m%d-%H%M%S")
    save_old = root / ("memory.sqlite3.plain-" + stamp)
    if old_db.exists():
        os.replace(old_db, save_old)
    for suffix in ("-wal", "-shm"):
        stale = root / ("memory.sqlite3" + suffix)
        if stale.exists():
            stale.unlink()
    os.replace(tmp_root / "memory.sqlite3", old_db)
    shutil.rmtree(tmp_root, ignore_errors=True)
    final_report = encstore.verify(root)
    if not final_report["ok"]:
        if save_old.exists():
            os.replace(save_old, old_db)
        raise SystemExit("新库校验失败，已还原旧库：" + "; ".join(final_report["issues"][:5]))
    # Remove plaintext leftovers: old DB, snapshots, staging/retention metadata and policy.
    if save_old.exists():
        save_old.unlink()
    for name in (
        "staging.sqlite3", "staging.sqlite3-wal", "staging.sqlite3-shm",
        "retention.sqlite3", "retention.sqlite3-wal", "retention.sqlite3-shm",
        "retention-policy.json",
    ):
        stale = root / name
        if stale.exists():
            stale.unlink()
    backups = root / "Backups"
    if backups.is_dir():
        for entry in backups.iterdir():
            if entry.is_file():
                entry.unlink()
    print(
        json.dumps(
            {
                "user": username,
                "dataDir": str(root),
                "entries": final_report["entries"],
                "head_hash": final_report["head_hash"],
                "verify": final_report,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def main(argv=None) -> int:
    global DATA_DIR
    parser = argparse.ArgumentParser(description="Multi-user memory hub (accounts + per-user memory stores)")
    parser.add_argument("--data", type=Path, default=None, help="data directory (default: env MEMORY_HUB_DATA or /srv/memory-hub)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("serve", help="run the HTTP service")
    sub.add_parser("init", help="create the auth database and users directory")

    create = sub.add_parser("create-user", help="create one account and its memory store")
    create.add_argument("username")
    create.add_argument("--admin", action="store_true")
    create.add_argument("--password")
    create.add_argument("--password-stdin", action="store_true")

    setpw = sub.add_parser("set-password", help="set a password and revoke sessions")
    setpw.add_argument("username")
    setpw.add_argument("--password")
    setpw.add_argument("--password-stdin", action="store_true")

    rst2fa = sub.add_parser("reset-totp", help="disable TOTP 2FA for a user (emergency recovery)")
    rst2fa.add_argument("username")

    migrate = sub.add_parser("migrate-user", help="copy an existing memory root into a user's store")
    migrate.add_argument("username")
    migrate.add_argument("--from", dest="src", required=True)

    imp = sub.add_parser("import-encrypted", help="replace a user's store with client-encrypted envelopes")
    imp.add_argument("username")
    imp.add_argument("--input", required=True, help="JSON array of {id, created_at, supersedes, enc}")

    sub.add_parser("list-users", help="list accounts")

    args = parser.parse_args(argv)
    if args.data is not None:
        DATA_DIR = args.data
    if args.command == "serve":
        init_db()
        server = HubServer((HOST, PORT), Handler)
        print(f"memory-hub {VERSION} listening on http://{HOST}:{PORT} data={DATA_DIR}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    if args.command == "init":
        init_db()
        print(json.dumps({"dataDir": str(DATA_DIR), "initialized": True}, ensure_ascii=False))
        return 0
    if args.command == "create-user":
        return cli_create_user(args, parser)
    if args.command == "set-password":
        return cli_set_password(args, parser)
    if args.command == "reset-totp":
        return cli_reset_totp(args)
    if args.command == "migrate-user":
        return cli_migrate(args)
    if args.command == "import-encrypted":
        return cli_import_encrypted(args)
    if args.command == "list-users":
        return cli_list_users(args)
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
