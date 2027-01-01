#!/usr/bin/env python3
"""Encrypted local Vault storage for ai-memory (future server-sync ready).

Encrypts Vault items locally using scrypt (KDF) + AES-256-GCM (AEAD).
Uses OpenSSL-backed `cryptography` when installed for high performance,
with automatic byte-compatible fallback to pure-Python `ai_crypto.py`.

Never prints, logs, or writes plaintext tokens or encryption keys to disk.
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
import datetime
import hashlib
import json
import os
import socket
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib import error as urlerror
from urllib import request as urlrequest

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import ai_crypto  # noqa: E402

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
except ImportError:
    _AESGCM = None

VAULT_FORMAT = "ai-vault-v1"
VAULT_AAD = b"ai-vault:v1"
DEFAULT_PBKDF2_ITERATIONS = 600_000
ZK_AUTH_ITERATIONS = 200_000
DEFAULT_SCRYPT_N = 32768  # 2^15 (~32 MiB)
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024  # 64 MiB
DEFAULT_BASE = "https://memory.net.ai/memory"


class VaultError(Exception):
    """Base error for Vault operations."""


class VaultNotFoundError(VaultError):
    """Raised when vault.json does not exist."""


class VaultAuthError(VaultError):
    """Raised when the master password is incorrect or ciphertext is tampered."""


class VaultTotpRequiredError(VaultError):
    """Raised when server login requires a 6-digit TOTP or backup code."""

    def __init__(self, message: str, *, device_token_invalid: bool = False) -> None:
        super().__init__(message)
        self.device_token_invalid = device_token_invalid


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def default_config_dir() -> Path:
    return Path(os.environ.get("MEMORY_HUB_CONFIG_DIR") or (Path.home() / "ai-memory"))


def default_vault_path() -> Path:
    env_path = os.environ.get("AI_VAULT_FILE", "").strip()
    if env_path:
        return Path(env_path)
    return default_config_dir() / "vault.json"


def default_device_trust_path() -> Path:
    """Path for storing ONLY the 2FA-skip trusted device token (DPAPI-encrypted on Windows).
    Never stores passwords, access tokens, or encryption keys.
    """
    env_path = os.environ.get("AI_DEVICE_TRUST_FILE", "").strip()
    if env_path:
        return Path(env_path)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home())
        return Path(base) / "ai-memory" / "device_trust.json"
    return Path.home() / ".config" / "ai-memory" / "device_trust.json"


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_protect(raw: bytes) -> bytes:
    if sys.platform != "win32":
        return raw
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = _DATA_BLOB(len(raw), buf)
    blob_out = _DATA_BLOB()
    # CRYPTPROTECT_UI_FORBIDDEN = 0x1 (bound to current Windows user)
    if not crypt32.CryptProtectData(
        ctypes.byref(blob_in), "ai-memory-device-trust", None, None, None, 0x1, ctypes.byref(blob_out)
    ):
        raise OSError("Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(enc: bytes) -> bytes:
    if sys.platform != "win32":
        return enc
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(enc, len(enc))
    blob_in = _DATA_BLOB(len(enc), buf)
    blob_out = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0x1, ctypes.byref(blob_out)
    ):
        raise OSError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _trust_key(base_url: str, username: str) -> str:
    return f"{(base_url or DEFAULT_BASE).rstrip('/').lower()}|{username.strip().lower()}"


def default_device_label() -> str:
    try:
        host = socket.gethostname().strip()
    except Exception:
        host = ""
    return f"Desktop ({host})" if host else "Desktop"


def load_trusted_device_token(base_url: str, username: str, path: Optional[Path] = None) -> str:
    if not username.strip():
        return ""
    target = Path(path or default_device_trust_path())
    if not target.is_file():
        return ""
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        rec = (data.get("devices") or {}).get(_trust_key(base_url, username))
        if not isinstance(rec, dict):
            return ""
        raw_b64 = str(rec.get("blob") or "")
        if not raw_b64:
            return ""
        blob = base64.b64decode(raw_b64)
        plain = _dpapi_unprotect(blob) if rec.get("dpapi") else blob
        return plain.decode("utf-8").strip()
    except Exception:
        return ""


def save_trusted_device_token(
    base_url: str,
    username: str,
    device_token: str,
    expires_at: str = "",
    path: Optional[Path] = None,
) -> None:
    if not username.strip() or not device_token.strip():
        return
    target = Path(path or default_device_trust_path())
    data: Dict[str, Any] = {"version": 1, "devices": {}}
    if target.is_file():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("devices"), dict):
                data = loaded
        except Exception:
            pass
    use_dpapi = sys.platform == "win32"
    raw = device_token.strip().encode("utf-8")
    blob = _dpapi_protect(raw) if use_dpapi else raw
    data.setdefault("devices", {})[_trust_key(base_url, username)] = {
        "dpapi": use_dpapi,
        "blob": base64.b64encode(blob).decode("ascii"),
        "expiresAt": expires_at,
        "updatedAt": utc_now_iso(),
    }
    _atomic_write_json(target, data)


def clear_trusted_device_token(base_url: str, username: str, path: Optional[Path] = None) -> None:
    target = Path(path or default_device_trust_path())
    if not target.is_file():
        return
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        devices = data.get("devices") if isinstance(data, dict) else None
        if isinstance(devices, dict) and _trust_key(base_url, username) in devices:
            devices.pop(_trust_key(base_url, username), None)
            _atomic_write_json(target, data)
    except Exception:
        pass


def fast_aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    if _AESGCM is not None:
        return _AESGCM(key).encrypt(nonce, plaintext, aad)
    return ai_crypto.aes_gcm_encrypt(key, nonce, plaintext, aad)


def fast_aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext_with_tag: bytes, aad: bytes = b"") -> bytes:
    if _AESGCM is not None:
        return _AESGCM(key).decrypt(nonce, ciphertext_with_tag, aad)
    return ai_crypto.aes_gcm_decrypt(key, nonce, ciphertext_with_tag, aad)


def _derive_key(password: str, salt: bytes, kdf: Dict[str, Any]) -> bytes:
    alg = kdf.get("alg")
    if alg == "scrypt":
        n = int(kdf.get("n", DEFAULT_SCRYPT_N))
        r = int(kdf.get("r", DEFAULT_SCRYPT_R))
        p = int(kdf.get("p", DEFAULT_SCRYPT_P))
        needed = max(SCRYPT_MAXMEM, 128 * r * n * 2)
        return hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=needed,
            dklen=32,
        )
    if alg == "pbkdf2-sha256":
        iters = int(kdf.get("iterations", 600000))
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=32)
    raise VaultError(f"Unsupported KDF algorithm: {alg!r}")


def vault_exists(path: Optional[Path] = None) -> bool:
    return Path(path or default_vault_path()).is_file()


def _atomic_write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".vault-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def save_vault(master_password: str, payload: Dict[str, Any], path: Optional[Path] = None) -> Path:
    if not master_password:
        raise VaultError("Master password must not be empty")
    target = Path(path or default_vault_path())
    envelope = encrypt_vault_envelope(master_password, payload)
    _atomic_write_json(target, envelope)
    return target


def encrypt_vault_envelope(master_password: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Encrypt payload into cross-platform ai-vault-v1 envelope (PBKDF2-SHA256 + AES-256-GCM)."""
    if not master_password:
        raise VaultError("Master password must not be empty")
    salt = os.urandom(16)
    kdf = {
        "alg": "pbkdf2-sha256",
        "iterations": DEFAULT_PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
    }
    vault_key = _derive_key(master_password, salt, kdf)
    nonce = os.urandom(12)
    normalized_payload = {
        "version": 1,
        "items": list(payload.get("items") or []),
    }
    plain = json.dumps(normalized_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = fast_aes_gcm_encrypt(vault_key, nonce, plain, VAULT_AAD)
    return {
        "format": VAULT_FORMAT,
        "kdf": kdf,
        "enc": {
            "v": 1,
            "alg": "AES-256-GCM",
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ct": base64.b64encode(ct).decode("ascii"),
        },
        "updated_at": utc_now_iso(),
    }


def save_raw_envelope(envelope: Dict[str, Any], path: Optional[Path] = None) -> Path:
    target = Path(path or default_vault_path())
    _atomic_write_json(target, envelope)
    return target


def _cloud_http(base_url: str, method: str, path: str, body: Optional[Dict[str, Any]] = None, token: str = "") -> Tuple[int, Dict[str, Any]]:
    headers = {"Accept": "application/json", "User-Agent": "ai-vault/2.0"}
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urlrequest.Request(base_url.rstrip("/") + path, data=data, headers=headers, method=method)
    try:
        with urlrequest.urlopen(req, timeout=20.0) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urlerror.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw) if raw.strip() else {}
        except ValueError:
            payload = {"error": raw[:300]}
        return exc.code, payload
    except Exception as exc:
        raise VaultError(f"连接云端失败：{exc}") from exc


def derive_auth_secret(username: str, master_password: str) -> str:
    """Domain-separated client-side pre-hash for zero-knowledge login (zk1).
    Server never receives the user's raw master password or Vault decryption key.
    """
    norm_user = (username or "").strip().lower()
    salt = f"aimemory:zk-auth:v1:{norm_user}".encode("utf-8")
    dk = hashlib.pbkdf2_hmac("sha256", master_password.encode("utf-8"), salt, ZK_AUTH_ITERATIONS, dklen=32)
    return "zk1$" + base64.b64encode(dk).decode("ascii")


def cloud_login_full(
    base_url: str,
    username: str,
    password: str,
    totp_code: str = "",
    device_token: str = "",
    remember_device: bool = False,
    device_label: str = "",
) -> Dict[str, Any]:
    zk_secret = derive_auth_secret(username, password)
    body: Dict[str, Any] = {"username": username, "password": zk_secret, "authScheme": "zk1"}
    if totp_code.strip():
        body["totpCode"] = totp_code.strip()
    if device_token.strip():
        body["deviceToken"] = device_token.strip()
    if remember_device:
        body["rememberDevice"] = True
        body["deviceLabel"] = (device_label or default_device_label()).strip()[:80]
    code, payload = _cloud_http(base_url, "POST", "/api/login", body)
    if code == 401 and payload.get("code") == "legacy_upgrade_required":
        upgrade_body = dict(body, legacyPassword=password)
        code, payload = _cloud_http(base_url, "POST", "/api/login", upgrade_body)
    if code == 401 and payload.get("code") == "totp_required":
        raise VaultTotpRequiredError(
            payload.get("error") or "请输入 6 位两步验证码",
            device_token_invalid=bool(payload.get("deviceTokenInvalid")),
        )
    if code != 200:
        raise VaultError(payload.get("error") or f"登录失败（HTTP {code}）")
    tok = str(payload.get("token") or "")
    if not tok:
        raise VaultError("登录未返回有效令牌")
    return payload


def cloud_login(base_url: str, username: str, password: str, totp_code: str = "", device_token: str = "") -> str:
    return str(cloud_login_full(base_url, username, password, totp_code=totp_code, device_token=device_token)["token"])


def cloud_logout(base_url: str, token: str) -> None:
    if not token:
        return
    try:
        _cloud_http(base_url, "POST", "/api/logout", token=token)
    except Exception:
        pass


def cloud_token_valid(base_url: str, token: str) -> bool:
    if not token.strip():
        return False
    try:
        code, _payload = _cloud_http(base_url, "GET", "/api/me", token=token.strip())
        return code == 200
    except Exception:
        return False


def cloud_create_token(base_url: str, session_token: str, label: str = "Vault 核心自动令牌") -> str:
    code, payload = _cloud_http(base_url, "POST", "/api/tokens", {"label": label}, token=session_token)
    if code != 200:
        raise VaultError(payload.get("error") or f"生成接入令牌失败（HTTP {code}）")
    tok = str(payload.get("token") or "")
    if not tok:
        raise VaultError("服务器未返回接入令牌")
    return tok


def cloud_pull_vault(base_url: str, token: str) -> Tuple[Optional[Dict[str, Any]], int]:
    code, payload = _cloud_http(base_url, "GET", "/api/vault", token=token)
    if code != 200:
        raise VaultError(payload.get("error") or f"拉取云端密码本失败（HTTP {code}）")
    return payload.get("vault"), int(payload.get("version") or 0)


def cloud_push_vault(
    base_url: str,
    token: str,
    envelope: Dict[str, Any],
    expected_version: Optional[int] = None,
) -> Tuple[int, str]:
    body: Dict[str, Any] = {"envelope": envelope}
    if expected_version is not None:
        body["expectedVersion"] = expected_version
    code, payload = _cloud_http(base_url, "PUT", "/api/vault", body=body, token=token)
    if code != 200:
        raise VaultError(payload.get("error") or f"上传云端密码本失败（HTTP {code}）")
    return int(payload.get("version") or 1), str(payload.get("updatedAt") or "")


def create_vault(master_password: str, items: Optional[List[Dict[str, Any]]] = None, path: Optional[Path] = None) -> Path:
    return save_vault(master_password, {"version": 1, "items": list(items or [])}, path=path)


def decrypt_vault_envelope(master_password: str, envelope: Dict[str, Any]) -> Dict[str, Any]:
    """Decrypt a ai-vault-v1 envelope strictly in memory (zero disk I/O)."""
    if not isinstance(envelope, dict) or envelope.get("format") != VAULT_FORMAT:
        raise VaultError("Unrecognized vault format")
    try:
        kdf = envelope["kdf"]
        enc = envelope["enc"]
        salt = base64.b64decode(kdf["salt"])
        nonce = base64.b64decode(enc["nonce"])
        ct = base64.b64decode(enc["ct"])
    except Exception as exc:
        raise VaultError(f"Malformed vault envelope: {exc}") from exc

    vault_key = _derive_key(master_password, salt, kdf)
    try:
        plain = fast_aes_gcm_decrypt(vault_key, nonce, ct, VAULT_AAD)
        payload = json.loads(plain.decode("utf-8"))
    except Exception as exc:
        raise VaultAuthError("主密码错误或密码本数据已损坏") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
        raise VaultError("Invalid vault payload structure")
    return payload


def unlock_vault(master_password: str, path: Optional[Path] = None) -> Dict[str, Any]:
    target = Path(path or default_vault_path())
    if not target.is_file():
        raise VaultNotFoundError(f"Vault file not found: {target}")
    try:
        envelope = json.loads(target.read_text(encoding="utf-8"))
    except Exception as exc:
        raise VaultError(f"Failed to read vault file: {exc}") from exc
    return decrypt_vault_envelope(master_password, envelope)


def validate_encryption_key(key_b64: str) -> str:
    cleaned = key_b64.strip()
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise VaultError("加密密钥不是合法的 Base64") from exc
    if len(raw) != 32:
        raise VaultError("加密密钥必须是 32 字节（Base64 为 44 个字符）")
    return cleaned


def build_memory_item(
    *,
    name: str,
    base_url: str,
    token: str,
    encryption_key: str,
    username: str = "",
    notes: str = "",
    item_id: Optional[str] = None,
    protected: bool = False,
) -> Dict[str, Any]:
    name = name.strip()
    base_url = base_url.strip().rstrip("/") or DEFAULT_BASE
    token = token.strip()
    if not name:
        raise VaultError("条目名称不能为空")
    if not token:
        raise VaultError("访问令牌不能为空")
    key_b64 = validate_encryption_key(encryption_key)
    now = utc_now_iso()
    item: Dict[str, Any] = {
        "id": item_id or str(uuid.uuid4()),
        "name": name,
        "type": "ai-memory",
        "base_url": base_url,
        "token": token,
        "encryption_key": key_b64,
        "username": username.strip(),
        "notes": notes.strip(),
        "created_at": now,
        "updated_at": now,
    }
    if protected:
        item["protected"] = True
    return item


def list_items(payload: Dict[str, Any], item_type: Optional[str] = None) -> List[Dict[str, Any]]:
    items = [it for it in (payload.get("items") or []) if isinstance(it, dict)]
    if item_type:
        items = [it for it in items if it.get("type") == item_type]
    return items


def sanitize_item_summary(item: Dict[str, Any]) -> Dict[str, Any]:
    """Return non-secret display metadata for UI/logging."""
    return {
        "id": item.get("id", ""),
        "name": item.get("name", ""),
        "type": item.get("type", ""),
        "base_url": item.get("base_url", ""),
        "username": item.get("username", ""),
        "notes": item.get("notes", ""),
        "updated_at": item.get("updated_at", ""),
    }


def detect_legacy_ai_memory(config_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Detect existing ~/ai-memory/session.json + key.txt for one-click import."""
    cdir = Path(config_dir or default_config_dir())
    session_file = cdir / "session.json"
    key_file = cdir / "key.txt"
    if not session_file.is_file() or not key_file.is_file():
        return None
    try:
        session_data = json.loads(session_file.read_text(encoding="utf-8"))
        tokens = session_data.get("tokens") if isinstance(session_data, dict) else None
        if not isinstance(tokens, dict) or not tokens:
            return None
        base_url = DEFAULT_BASE if DEFAULT_BASE in tokens else next(iter(tokens.keys()))
        token = str(tokens.get(base_url) or "").strip()
        key_b64 = key_file.read_text(encoding="utf-8").strip()
        if not token or not key_b64:
            return None
        validate_encryption_key(key_b64)
        return build_memory_item(
            name="AI 记忆库 (memory.net.ai)",
            base_url=base_url,
            token=token,
            encryption_key=key_b64,
            notes=f"从本机 {cdir} 导入",
        )
    except Exception:
        return None
