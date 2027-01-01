#!/usr/bin/env python3
"""In-memory Vaultwarden-backed unlock agent for ai-memory MCP.

Security properties:
- Zero plaintext secrets written to disk (no key.txt, no session.json, no BW_SESSION file).
- Fetches ONLY the single Vaultwarden item (`ai-memory`) via Bitwarden CLI (`bw`),
  then immediately locks `bw` (`bw lock`) and discards BW_SESSION.
- Holds ONLY `{token, key}` for `ai-memory` in RAM of a local loopback daemon
  (127.0.0.1:19319) with strict Origin/Host/header checks and automatic TTL expiration.
- Cleared automatically on `fm-lock`, TTL expiration, or OS reboot.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib import error as urlerror
from urllib import request as urlrequest

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from ai_crypto import aes_gcm_decrypt  # noqa: E402
import memory_cli as mc  # noqa: E402

AGENT_HOST = "127.0.0.1"
AGENT_PORT = 19319
CLIENT_HEADER = "X-AI-Memory-Client"
CLIENT_HEADER_VALUE = "mcp-v1"
DEFAULT_VAULT_URL = "https://memory.net.ai/vault"
DEFAULT_ITEM_NAME = "ai-memory"
DEFAULT_TTL_HOURS = 8.0


def _reconfigure_utf8() -> None:
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            try:
                s.reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass


def _find_bw() -> str:
    found = shutil.which("bw")
    if found:
        return found
    candidates = [
        Path.home() / "AppData/Local/Microsoft/WinGet/Links/bw.exe",
        Path.home() / "AppData/Roaming/npm/bw.cmd",
    ]
    for p in candidates:
        if p.exists():
            return str(p)
    raise SystemExit("未找到 Bitwarden CLI (`bw`)。请先安装 Bitwarden CLI。")


def _agent_request(method: str, path: str, timeout: float = 2.0) -> Tuple[int, Dict[str, Any]]:
    url = f"http://{AGENT_HOST}:{AGENT_PORT}{path}"
    req = urlrequest.Request(
        url,
        method=method,
        headers={
            "Host": f"{AGENT_HOST}:{AGENT_PORT}",
            CLIENT_HEADER: CLIENT_HEADER_VALUE,
            "Accept": "application/json",
        },
    )
    try:
        with urlrequest.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urlerror.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw) if raw.strip() else {}
        except ValueError:
            payload = {"error": raw[:200]}
        return exc.code, payload
    except (urlerror.URLError, TimeoutError, OSError):
        return 0, {}


def fetch_agent_credentials(timeout: float = 1.5) -> Optional[Dict[str, str]]:
    """Called by mcp_server.py to read ephemeral in-memory credentials."""
    code, payload = _agent_request("GET", "/credentials", timeout=timeout)
    if code == 200 and payload.get("ok"):
        return {
            "token": str(payload.get("token") or ""),
            "key": str(payload.get("key") or ""),
            "base": str(payload.get("base") or ""),
            "username": str(payload.get("username") or ""),
        }
    return None


def _run_daemon() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        return 1
    try:
        state: Dict[str, Any] = json.loads(raw)
    except ValueError:
        return 1

    # Require non-empty token and valid 32-byte key
    if not state.get("token") or not state.get("key"):
        return 1

    lock = threading.Lock()
    stop_event = threading.Event()
    expected_host = f"{AGENT_HOST}:{AGENT_PORT}"

    def wipe_state() -> None:
        with lock:
            for k in list(state.keys()):
                state[k] = ""
            state.clear()

    def is_expired() -> bool:
        exp = float(state.get("expires_at") or 0)
        return exp > 0 and time.time() >= exp

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return  # Never log requests or tokens

        def _check_headers(self) -> bool:
            # Block browser CORS / CSRF / DNS rebinding
            if self.headers.get("Origin"):
                self._send(403, {"error": "origin_forbidden"})
                return False
            if self.headers.get("Host") != expected_host:
                self._send(403, {"error": "invalid_host"})
                return False
            if self.headers.get(CLIENT_HEADER) != CLIENT_HEADER_VALUE:
                self._send(403, {"error": "missing_client_header"})
                return False
            return True

        def _send(self, code: int, obj: Dict[str, Any]) -> None:
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if not self._check_headers():
                return
            with lock:
                if not state or is_expired():
                    self._send(401, {"ok": False, "locked": True})
                    stop_event.set()
                    return
                remaining = max(0, int(float(state["expires_at"]) - time.time()))
                if self.path == "/status":
                    self._send(
                        200,
                        {
                            "ok": True,
                            "locked": False,
                            "username": state.get("username", ""),
                            "base": state.get("base", ""),
                            "remainingSeconds": remaining,
                        },
                    )
                    return
                if self.path == "/credentials":
                    self._send(
                        200,
                        {
                            "ok": True,
                            "token": state["token"],
                            "key": state["key"],
                            "base": state.get("base", ""),
                            "username": state.get("username", ""),
                        },
                    )
                    return
            self._send(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if not self._check_headers():
                return
            if self.path == "/lock":
                wipe_state()
                self._send(200, {"ok": True, "locked": True})
                stop_event.set()
                return
            self._send(404, {"error": "not_found"})

    class ReusableHTTPServer(HTTPServer):
        allow_reuse_address = True

    server = ReusableHTTPServer((AGENT_HOST, AGENT_PORT), Handler)
    server.timeout = 0.5

    def watcher() -> None:
        while not stop_event.is_set():
            with lock:
                if not state or is_expired():
                    stop_event.set()
                    break
            stop_event.wait(1.0)
        wipe_state()
        try:
            server.shutdown()
        except Exception:
            pass

    t = threading.Thread(target=watcher, daemon=True)
    t.start()
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        wipe_state()
        server.server_close()
    return 0


def _get_field(item: Dict[str, Any], names: Tuple[str, ...]) -> str:
    wanted = {n.lower() for n in names}
    for f in item.get("fields") or []:
        fname = str(f.get("name") or "").strip().lower()
        if fname in wanted:
            val = str(f.get("value") or "").strip()
            if val:
                return val
    return ""


def _resolve_from_bw(bw: str, item_name: str, vault_url: str) -> Dict[str, Any]:
    # Check bw status
    cp = subprocess.run([bw, "status"], capture_output=True, text=True)
    try:
        st = json.loads(cp.stdout.strip())
    except ValueError:
        st = {}

    if (st.get("serverUrl") or "").rstrip("/") != vault_url.rstrip("/"):
        subprocess.check_call([bw, "config", "server", vault_url])

    status = st.get("status", "unauthenticated")
    bw_session = ""

    try:
        if status == "unauthenticated":
            print(f"首次使用 Bitwarden CLI，请登录你的自托管密码库 ({vault_url})：")
            cp_login = subprocess.run([bw, "login", "--raw"], text=True, stdout=subprocess.PIPE)
            if cp_login.returncode != 0 or not cp_login.stdout.strip():
                raise SystemExit("Bitwarden 登录失败或已取消。")
            bw_session = cp_login.stdout.strip()
        else:
            print("请输入 Bitwarden 主密码以临时解锁并读取 ai-memory 条目：")
            cp_unlock = subprocess.run([bw, "unlock", "--raw"], text=True, stdout=subprocess.PIPE)
            if cp_unlock.returncode != 0 or not cp_unlock.stdout.strip():
                raise SystemExit("Bitwarden 解锁失败或已取消。")
            bw_session = cp_unlock.stdout.strip()

        env = dict(os.environ)
        env["BW_SESSION"] = bw_session

        # Sync latest vault state from server
        subprocess.run([bw, "sync"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Fetch ONLY the target item
        cp_item = subprocess.run(
            [bw, "get", "item", item_name],
            env=env,
            capture_output=True,
            text=True,
        )
        if cp_item.returncode != 0:
            # Fallback: search by exact name in case of multiple matches
            cp_list = subprocess.run(
                [bw, "list", "items", "--search", item_name],
                env=env,
                capture_output=True,
                text=True,
            )
            if cp_list.returncode != 0:
                raise SystemExit(
                    f"无法在 Vaultwarden 中找到条目 `{item_name}`。"
                    "请先在 Bitwarden 中创建一个名为 `ai-memory` 的「登录」条目。"
                )
            items = json.loads(cp_list.stdout)
            exact = [it for it in items if str(it.get("name") or "").strip().lower() == item_name.lower()]
            if not exact:
                raise SystemExit(
                    f"未找到精确名为 `{item_name}` 的 Vaultwarden 条目。"
                    "请检查条目名称，或用 --item 指定条目名。"
                )
            return exact[0]
        return json.loads(cp_item.stdout)
    finally:
        # Always lock Bitwarden CLI immediately and discard session
        bw_session = ""
        subprocess.run([bw, "lock"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def cmd_unlock(args: argparse.Namespace) -> int:
    bw = _find_bw()
    base = (args.base or os.environ.get("MEMORY_HUB_BASE") or mc.DEFAULT_BASE).rstrip("/")
    item = _resolve_from_bw(bw, args.item, args.vault_url)

    login_obj = item.get("login") or {}
    username = str(login_obj.get("username") or "").strip()
    password = str(login_obj.get("password") or "").strip()
    token = _get_field(item, ("MEMORY_HUB_TOKEN", "TOKEN", "ACCESS_TOKEN"))
    key_b64 = _get_field(item, ("MEMORY_HUB_KEY", "KEY", "ENCRYPTION_KEY"))
    recovery_b64 = _get_field(item, ("RECOVERY_CODE", "MEMORY_HUB_RECOVERY", "RECOVERY"))

    # Obtain valid session token in RAM (never write session.json)
    me_payload: Dict[str, Any] = {}
    if token:
        code, me_payload = mc.http(base, "GET", "/api/me", token=token)
        if code != 200:
            token = ""
    if not token:
        if not username or not password:
            raise SystemExit(
                f"Vaultwarden 条目 `{args.item}` 缺少用户名/密码（或有效的 MEMORY_HUB_TOKEN 自定义字段）。"
            )
        code, login_payload = mc.http(base, "POST", "/api/login", {"username": username, "password": password})
        if code != 200:
            mc.fail(code, login_payload)
        token = str(login_payload.get("token") or "")
        code, me_payload = mc.http(base, "GET", "/api/me", token=token)
        if code != 200:
            mc.fail(code, me_payload)

    real_username = str((me_payload.get("user") or {}).get("username") or username)
    entries = (me_payload.get("stats") or {}).get("entries")

    # Obtain 32-byte AES-256-GCM key in RAM (either directly from MEMORY_HUB_KEY or via RECOVERY_CODE)
    if not key_b64 and recovery_b64:
        try:
            rec_key = base64.b64decode(recovery_b64, validate=True)
            if len(rec_key) != 32:
                raise ValueError("recovery length")
        except Exception:
            raise SystemExit("Vaultwarden 中的 RECOVERY_CODE 不是合法的 32 字节 base64（44 字符）。")
        code, rec_payload = mc.http(base, "GET", "/api/recovery", token=token)
        if code != 200 or not rec_payload.get("recovery"):
            raise SystemExit("服务器未找到该账号的恢复码密文（请先在有 key 的设备上运行 recovery-new）。")
        blob = rec_payload["recovery"]
        try:
            plain = aes_gcm_decrypt(
                rec_key,
                base64.b64decode(blob["nonce"]),
                base64.b64decode(blob["ct"]),
                ("memory-hub:recovery:v1:" + real_username).encode("utf-8"),
            )
            if len(plain) != 32:
                raise ValueError("decrypted key length")
            key_b64 = base64.b64encode(plain).decode("ascii")
        except Exception:
            raise SystemExit("使用 Vaultwarden 中的 RECOVERY_CODE 解密密钥失败，请核对恢复码是否正确。")

    if not key_b64:
        raise SystemExit(
            f"Vaultwarden 条目 `{args.item}` 缺少隐藏自定义字段 `MEMORY_HUB_KEY` 或 `RECOVERY_CODE`。"
        )
    try:
        raw_key = base64.b64decode(key_b64, validate=True)
        if len(raw_key) != 32:
            raise ValueError("len")
    except Exception:
        raise SystemExit("MEMORY_HUB_KEY 不是合法的 32 字节 base64（44 字符）。")

    # Stop any existing agent before starting fresh
    _agent_request("POST", "/lock", timeout=1.0)
    time.sleep(0.2)

    ttl_seconds = max(60, int(args.hours * 3600))
    payload = {
        "token": token,
        "key": key_b64,
        "base": base,
        "username": real_username,
        "expires_at": time.time() + ttl_seconds,
    }

    py_exe = sys.executable
    pyw = Path(py_exe).with_name("pythonw.exe")
    daemon_exe = str(pyw) if pyw.exists() else py_exe

    creationflags = 0
    if os.name == "nt":
        creationflags = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0)
            | getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )

    proc = subprocess.Popen(
        [daemon_exe, str(Path(__file__).resolve()), "daemon"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
        start_new_session=(os.name != "nt"),
        close_fds=True,
    )
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(payload).encode("utf-8"))
    proc.stdin.close()

    # Wait briefly for daemon to bind
    for _ in range(25):
        code, st = _agent_request("GET", "/status", timeout=0.5)
        if code == 200 and st.get("ok"):
            exp_str = time.strftime("%H:%M:%S", time.localtime(payload["expires_at"]))
            print(f"已从 Vaultwarden 解锁 ai-memory（Bitwarden CLI 已自动重新锁定）")
            print(f"账号：{real_username} | 记忆条数：{entries} | 模式：纯内存驻留（磁盘零明文）")
            print(f"自动锁定时间：{exp_str}（约 {args.hours:g} 小时后，或随时运行 fm-lock 立即锁定）")
            return 0
        time.sleep(0.15)

    raise SystemExit("内存代理启动超时，请重试。")


def cmd_lock(_args: argparse.Namespace) -> int:
    code, _ = _agent_request("POST", "/lock", timeout=1.5)
    if code == 200:
        print("已锁定 ai-memory：内存中的密钥与令牌已清零。")
    else:
        print("ai-memory 当前已是锁定状态。")
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    code, st = _agent_request("GET", "/status", timeout=1.5)
    if code == 200 and st.get("ok"):
        mins = int(st.get("remainingSeconds", 0)) // 60
        print(
            f"状态：已解锁（纯内存） | 账号：{st.get('username')} | "
            f"服务：{st.get('base')} | 剩余自动锁定时间：约 {mins} 分钟"
        )
    else:
        print("状态：已锁定（内存中无密钥；请运行 fm-unlock 从 Vaultwarden 解锁）")
    return 0


def main() -> int:
    _reconfigure_utf8()
    parser = argparse.ArgumentParser(prog="memory_agent")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_unlock = sub.add_parser("unlock", help="Unlock ai-memory into RAM from Vaultwarden")
    p_unlock.add_argument("--item", default=DEFAULT_ITEM_NAME, help="Vaultwarden item name (default: ai-memory)")
    p_unlock.add_argument("--vault-url", default=DEFAULT_VAULT_URL, help="Vaultwarden server URL")
    p_unlock.add_argument("--base", default=None, help="ai-memory base URL")
    p_unlock.add_argument("--hours", type=float, default=DEFAULT_TTL_HOURS, help="Auto-lock TTL in hours (default: 8)")
    p_unlock.set_defaults(func=cmd_unlock)

    p_lock = sub.add_parser("lock", help="Lock and wipe in-memory credentials")
    p_lock.set_defaults(func=cmd_lock)

    p_status = sub.add_parser("status", help="Show lock status")
    p_status.set_defaults(func=cmd_status)

    p_daemon = sub.add_parser("daemon", help="Internal background daemon")
    p_daemon.set_defaults(func=lambda _a: _run_daemon())

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
