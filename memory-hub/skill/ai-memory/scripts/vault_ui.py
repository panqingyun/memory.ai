#!/usr/bin/env python3
"""Native Windows Tkinter GUI for Cloud-Only Zero-Disk AI Vault unlock & item selection.

Zero local credential files:
- Never writes vault.json, key.txt, or session.json to disk.
- Logs into https://memory.net.ai/memory, fetches the encrypted /api/vault envelope
  strictly into memory, decrypts it in memory with the user's single password,
  lets the user pick an item to authorize, and passes {token, encryption_key}
  strictly over an anonymous pipe to the local MCP proxy.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import vault_broker as vb  # noqa: E402
import vault_store as vs  # noqa: E402

FONT_FAMILY = "Microsoft YaHei UI"
SESSION_TTL_OPTIONS = [
    ("15 分钟", 15 * 60),
    ("1 小时", 60 * 60),
    ("4 小时", 4 * 60 * 60),
]
DEFAULT_TTL_LABEL = "1 小时"


def _enable_windows_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _bring_to_front(win: tk.Tk) -> None:
    win.update_idletasks()
    w = win.winfo_reqwidth()
    h = win.winfo_reqheight()
    sw = win.winfo_screenwidth()
    sh = win.winfo_screenheight()
    x = max(0, (sw - w) // 2)
    y = max(0, (sh - h) // 3)
    win.geometry(f"+{x}+{y}")
    win.deiconify()
    win.lift()
    win.attributes("-topmost", True)
    try:
        win.focus_force()
    except Exception:
        pass
    if sys.platform == "win32":
        try:
            hwnd = win.winfo_id()
            ctypes.windll.user32.SetForegroundWindow(hwnd)
        except Exception:
            pass
    win.after(1200, lambda: _safe_topmost(win, False))


_SAVED_HIMC: Dict[int, int] = {}


def _get_ime_target_hwnds(widget: tk.Misc) -> List[int]:
    if sys.platform != "win32":
        return []
    hwnds: List[int] = []
    try:
        top = widget.winfo_toplevel()
        for w in (top, widget):
            h = int(w.winfo_id())
            if h and h not in hwnds:
                hwnds.append(h)
        user32 = ctypes.windll.user32
        user32.GetAncestor.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        user32.GetAncestor.restype = ctypes.c_void_p
        user32.GetFocus.restype = ctypes.c_void_p
        for base_h in list(hwnds):
            root_h = user32.GetAncestor(base_h, 2)  # GA_ROOT
            if root_h and int(root_h) not in hwnds:
                hwnds.append(int(root_h))
        fg = user32.GetFocus()
        if fg and int(fg) not in hwnds:
            hwnds.append(int(fg))
    except Exception:
        pass
    return hwnds


def _set_ime_disabled(widget: tk.Misc, disabled: bool) -> None:
    """Disable or restore Windows IME on a Tk toplevel/widget so passwords & codes stay pure ASCII."""
    if sys.platform != "win32":
        return
    try:
        imm32 = ctypes.windll.imm32
        imm32.ImmAssociateContext.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        imm32.ImmAssociateContext.restype = ctypes.c_void_p
        imm32.ImmGetContext.argtypes = [ctypes.c_void_p]
        imm32.ImmGetContext.restype = ctypes.c_void_p
        imm32.ImmReleaseContext.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        imm32.ImmReleaseContext.restype = ctypes.c_int
        imm32.ImmSetOpenStatus.argtypes = [ctypes.c_void_p, ctypes.c_int]
        imm32.ImmSetOpenStatus.restype = ctypes.c_int

        for hwnd in _get_ime_target_hwnds(widget):
            if disabled:
                himc = imm32.ImmGetContext(hwnd)
                if himc:
                    imm32.ImmSetOpenStatus(himc, 0)
                    imm32.ImmReleaseContext(hwnd, himc)
                old = imm32.ImmAssociateContext(hwnd, None)
                if old and hwnd not in _SAVED_HIMC:
                    _SAVED_HIMC[hwnd] = int(old)
            else:
                saved = _SAVED_HIMC.pop(hwnd, None)
                if saved:
                    imm32.ImmAssociateContext(hwnd, saved)
    except Exception:
        pass


def _bind_disable_ime(entry: tk.Widget) -> None:
    if sys.platform != "win32":
        return
    entry.bind("<FocusIn>", lambda _e: _set_ime_disabled(entry, True), add="+")
    entry.bind("<FocusOut>", lambda _e: _set_ime_disabled(entry, False), add="+")


def _safe_topmost(win: tk.Tk, flag: bool) -> None:
    try:
        if win.winfo_exists():
            win.attributes("-topmost", flag)
    except Exception:
        pass


def _configure_style(root: tk.Tk) -> None:
    style = ttk.Style(root)
    try:
        style.theme_use("vista")
    except Exception:
        pass
    style.configure(".", font=(FONT_FAMILY, 10))
    style.configure("Title.TLabel", font=(FONT_FAMILY, 13, "bold"))
    style.configure("Subtle.TLabel", foreground="#555555", font=(FONT_FAMILY, 9))
    style.configure("Warn.TLabel", foreground="#B42318", font=(FONT_FAMILY, 9, "bold"))
    style.configure("Ok.TLabel", foreground="#067647", font=(FONT_FAMILY, 9, "bold"))
    style.configure("Err.TLabel", foreground="#B42318", font=(FONT_FAMILY, 9))
    style.configure("Primary.TButton", font=(FONT_FAMILY, 10, "bold"))


class AddItemDialog(tk.Toplevel):
    """Modal dialog to add a ai-memory item to the cloud vault."""

    def __init__(self, parent: tk.Misc, default_base: str, default_user: str) -> None:
        super().__init__(parent)
        self.title("添加记忆库条目（保存到云端密码本）")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        self.result: Optional[Dict[str, Any]] = None

        frm = ttk.Frame(self, padding=16)
        frm.grid(sticky="nsew")

        ttk.Label(frm, text="条目名称：").grid(row=0, column=0, sticky="w", pady=4)
        self.name_var = tk.StringVar(value="AI 记忆库核心凭据 (memory.net.ai)")
        ttk.Entry(frm, textvariable=self.name_var, width=42).grid(row=0, column=1, pady=4)

        ttk.Label(frm, text="服务地址：").grid(row=1, column=0, sticky="w", pady=4)
        self.base_var = tk.StringVar(value=default_base or vs.DEFAULT_BASE)
        ttk.Entry(frm, textvariable=self.base_var, width=42).grid(row=1, column=1, pady=4)

        ttk.Label(frm, text="用户名（可选）：").grid(row=2, column=0, sticky="w", pady=4)
        self.user_var = tk.StringVar(value=default_user)
        ttk.Entry(frm, textvariable=self.user_var, width=42).grid(row=2, column=1, pady=4)

        ttk.Label(frm, text="访问令牌 (Token)：").grid(row=3, column=0, sticky="w", pady=4)
        self.token_var = tk.StringVar()
        tok_entry = ttk.Entry(frm, textvariable=self.token_var, width=42, show="•")
        tok_entry.grid(row=3, column=1, pady=4)
        _bind_disable_ime(tok_entry)

        ttk.Label(frm, text="加密密钥 (Base64)：").grid(row=4, column=0, sticky="w", pady=4)
        self.key_var = tk.StringVar()
        key_entry = ttk.Entry(frm, textvariable=self.key_var, width=42, show="•")
        key_entry.grid(row=4, column=1, pady=4)
        _bind_disable_ime(key_entry)

        ttk.Label(frm, text="备注（可选）：").grid(row=5, column=0, sticky="w", pady=4)
        self.notes_var = tk.StringVar(value="核心凭据，请勿删除")
        ttk.Entry(frm, textvariable=self.notes_var, width=42).grid(row=5, column=1, pady=4)

        self.prot_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(frm, text="标记为核心凭据（受保护不可删除）", variable=self.prot_var).grid(
            row=6, column=1, sticky="w", pady=(4, 0)
        )

        self.err_var = tk.StringVar()
        ttk.Label(frm, textvariable=self.err_var, style="Err.TLabel").grid(
            row=7, column=0, columnspan=2, sticky="w", pady=(6, 0)
        )

        btns = ttk.Frame(frm)
        btns.grid(row=8, column=0, columnspan=2, sticky="e", pady=(12, 0))
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btns, text="加密并存入云端", style="Primary.TButton", command=self._on_save).pack(side="right")

        self.bind("<Escape>", lambda _e: self.destroy())
        self.bind("<Return>", lambda _e: self._on_save())
        self.wait_visibility()
        self.focus_force()

    def _on_save(self) -> None:
        try:
            self.result = vs.build_memory_item(
                name=self.name_var.get(),
                base_url=self.base_var.get(),
                token=self.token_var.get(),
                encryption_key=self.key_var.get(),
                username=self.user_var.get(),
                notes=self.notes_var.get(),
                protected=self.prot_var.get(),
            )
            self.destroy()
        except vs.VaultError as exc:
            self.err_var.set(str(exc))


class CloudVaultApp:
    """Cloud-Only Zero-Disk unlock -> select item -> authorize flow."""

    def __init__(self, mode: str, request_ctx: Dict[str, Any]) -> None:
        self.mode = mode  # "authorize" | "manage"
        self.request_ctx = request_ctx
        self.base_url: str = str(
            request_ctx.get("base_url") or os.environ.get("MEMORY_HUB_BASE") or vs.DEFAULT_BASE
        ).rstrip("/")
        self.username: str = str(
            request_ctx.get("username") or os.environ.get("AI_VAULT_USERNAME") or ""
        ).strip()
        self.session_token: str = ""
        self.vault_password: str = ""
        self.vault_version: int = 0
        self.cloud_envelope: Optional[Dict[str, Any]] = None
        self.payload: Optional[Dict[str, Any]] = None
        self.output: Dict[str, Any] = {"approved": False, "reason": "cancelled"}
        self._keep_session_token: bool = False

        self.root = tk.Tk()
        self.root.title("AI Memory — 云端零落盘授权")
        self.root.resizable(False, False)
        self.root.protocol("WM_DELETE_WINDOW", self._on_cancel)
        _configure_style(self.root)
        self._pending_login_password: str = ""
        self._login_password: str = ""
        self._sync_notice_text: str = ""
        self._totp_submitting: bool = False

        self.container = ttk.Frame(self.root, padding=18)
        self.container.grid(sticky="nsew")
        self._update_banner_var = tk.StringVar(value="")
        self._update_banner_lbl: Optional[ttk.Label] = None
        self._pending_update_msg: Optional[str] = None
        self._update_check_done: bool = False

        self._render_cloud_login()
        self._start_async_version_check()

    def _start_async_version_check(self) -> None:
        base = self.base_url

        def _worker() -> None:
            try:
                info = vb.check_remote_version(base, timeout=2.0)
                if info.get("updateAvailable") and info.get("serverVersion"):
                    self._pending_update_msg = (
                        f"发现新工具版本 v{info['serverVersion']}（当前 v{vb.BROKER_VERSION}），"
                        "可运行 vault_broker.py update 更新"
                    )
            finally:
                self._update_check_done = True

        threading.Thread(target=_worker, daemon=True).start()
        self.root.after(120, self._poll_update_check)

    def _poll_update_check(self, attempts: int = 0) -> None:
        if not self.root.winfo_exists():
            return
        if self._update_check_done:
            if self._pending_update_msg:
                self._show_update_notice(self._pending_update_msg)
            return
        if attempts < 30:
            self.root.after(120, lambda: self._poll_update_check(attempts + 1))

    def _show_update_notice(self, msg: str) -> None:
        self._update_banner_var.set(msg)
        if self._update_banner_lbl is not None and self._update_banner_lbl.winfo_exists():
            self._update_banner_lbl.grid()

    def _clear(self) -> None:
        _set_ime_disabled(self.root, False)
        for child in self.container.winfo_children():
            child.destroy()
        self.root.unbind("<Return>")
        self.root.unbind("<Escape>")

    def _cleanup_session(self) -> None:
        if self.session_token and not self._keep_session_token:
            vs.cloud_logout(self.base_url, self.session_token)
            self.session_token = ""

    def _on_cancel(self) -> None:
        self._cleanup_session()
        self.output = {"approved": False, "reason": "cancelled"}
        self.root.destroy()

    def _render_request_banner(self, parent: ttk.Frame, row: int) -> int:
        if self.mode != "authorize":
            return row
        action_label = str(self.request_ctx.get("action_label") or "访问记忆库")
        client_name = str(self.request_ctx.get("client_name") or "").strip()
        detail = str(self.request_ctx.get("detail") or "").strip()
        is_write = bool(self.request_ctx.get("is_write", False))

        banner_title = f"AI 请求摘要 · 来源：{client_name}" if client_name else "AI 请求摘要"
        box = ttk.LabelFrame(parent, text=banner_title + "（凭据仅留本机代理内存，绝不发给模型）", padding=10)
        box.grid(row=row, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        ttk.Label(
            box,
            text=("⚠️ 写入请求：" if is_write else "操作：") + action_label,
            style="Warn.TLabel" if is_write else "TLabel",
        ).pack(anchor="w")
        if detail:
            ttk.Label(box, text=detail, style="Subtle.TLabel", wraplength=460).pack(anchor="w", pady=(3, 0))
        return row + 1

    # ------------------------------------------------------------------ Cloud login & unlock view
    def _render_cloud_login(self) -> None:
        self._clear()
        self._pending_login_password = ""
        self.root.title("AI Memory — 登录解锁")
        r = 0
        ttk.Label(self.container, text="登录 AI Memory", style="Title.TLabel").grid(
            row=r, column=0, columnspan=2, sticky="w"
        )
        r += 1
        ttk.Label(
            self.container,
            text="零本地文件模式：在线拉取云端加密密码本到内存解密，硬盘不保存任何密钥或密文文件。",
            style="Ok.TLabel",
        ).grid(row=r, column=0, columnspan=2, sticky="w", pady=(4, 12))
        r += 1
        self._update_banner_lbl = ttk.Label(
            self.container,
            textvariable=self._update_banner_var,
            style="Warn.TLabel",
            wraplength=460,
        )
        self._update_banner_lbl.grid(row=r, column=0, columnspan=2, sticky="w", pady=(0, 8))
        if not self._update_banner_var.get():
            self._update_banner_lbl.grid_remove()
        r += 1

        r = self._render_request_banner(self.container, r)

        ttk.Label(self.container, text="服务地址：").grid(row=r, column=0, sticky="w", pady=4)
        self.base_var = tk.StringVar(value=self.base_url)
        ttk.Entry(self.container, textvariable=self.base_var, width=38).grid(row=r, column=1, sticky="ew", pady=4, padx=(8, 0))
        r += 1

        ttk.Label(self.container, text="用户名：").grid(row=r, column=0, sticky="w", pady=4)
        self.user_var = tk.StringVar(value=self.username)
        user_entry = ttk.Entry(self.container, textvariable=self.user_var, width=38)
        user_entry.grid(row=r, column=1, sticky="ew", pady=4, padx=(8, 0))
        r += 1

        ttk.Label(self.container, text="密码：").grid(row=r, column=0, sticky="w", pady=4)
        self.pw_var = tk.StringVar()
        pw_entry = ttk.Entry(self.container, textvariable=self.pw_var, show="•", width=38)
        pw_entry.grid(row=r, column=1, sticky="ew", pady=4, padx=(8, 0))
        _bind_disable_ime(pw_entry)
        r += 1

        self.show_pw_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            self.container,
            text="显示密码",
            variable=self.show_pw_var,
            command=lambda: pw_entry.configure(show="" if self.show_pw_var.get() else "•"),
        ).grid(row=r, column=1, sticky="w", pady=(0, 4), padx=(8, 0))
        r += 1

        self.login_err_var = tk.StringVar()
        ttk.Label(self.container, textvariable=self.login_err_var, style="Err.TLabel", wraplength=440).grid(
            row=r, column=0, columnspan=2, sticky="w", pady=(6, 0)
        )
        r += 1

        btns = ttk.Frame(self.container)
        btns.grid(row=r, column=0, columnspan=2, sticky="e", pady=(14, 0))
        ttk.Button(btns, text="拒绝 / 取消", command=self._on_cancel).pack(side="right", padx=(8, 0))
        ttk.Button(btns, text="下一步", style="Primary.TButton", command=self._do_cloud_login).pack(side="right")

        self.root.bind("<Escape>", lambda _e: self._on_cancel())
        self.root.bind("<Return>", lambda _e: self._do_cloud_login())
        (pw_entry if self.username else user_entry).focus_set()
        _bring_to_front(self.root)
        if self.username:
            _set_ime_disabled(pw_entry, True)

    def _finish_cloud_unlock(self, pw: str) -> None:
        self._pending_login_password = ""
        self._login_password = pw
        envelope = self.cloud_envelope
        if envelope is None:
            self.vault_password = pw
            self.payload = {"version": 1, "items": []}
            self._render_select_item(needs_initial_push=True)
            return
        try:
            self.payload = vs.decrypt_vault_envelope(pw, envelope)
            self.vault_password = pw
            self._render_select_item()
        except vs.VaultAuthError:
            self._render_vault_password_fallback()
        except Exception as exc:
            self._render_cloud_login()
            self.login_err_var.set(f"解密云端密码本失败：{exc}")

    def _do_cloud_login(self) -> None:
        base = self.base_var.get().strip().rstrip("/") or vs.DEFAULT_BASE
        username = self.user_var.get().strip()
        pw = self.pw_var.get()
        if not username:
            self.login_err_var.set("请输入用户名")
            return
        if not pw:
            self.login_err_var.set("请输入密码")
            return
        self.base_url = base
        self.username = username
        dev_tok = vs.load_trusted_device_token(base, username)
        try:
            login_resp = vs.cloud_login_full(base, username, pw, device_token=dev_tok)
            self.session_token = str(login_resp["token"])
            envelope, ver = vs.cloud_pull_vault(base, self.session_token)
            self.vault_version = ver
            self.cloud_envelope = envelope
        except vs.VaultTotpRequiredError as exc:
            if exc.device_token_invalid:
                vs.clear_trusted_device_token(base, username)
            self._pending_login_password = pw
            self._render_totp_step()
            return
        except Exception as exc:
            self.login_err_var.set(str(exc))
            return
        self._finish_cloud_unlock(pw)

    # ------------------------------------------------------------------ Dedicated Step 2: TOTP 2FA view
    def _render_totp_step(self) -> None:
        self._clear()
        self._totp_submitting = False
        self.root.title("AI Memory — 两步验证")
        r = 0
        ttk.Label(self.container, text="两步验证", style="Title.TLabel").grid(
            row=r, column=0, columnspan=2, sticky="w"
        )
        r += 1
        ttk.Label(
            self.container,
            text=f"账号 {self.username} 密码已通过，请输入 6 位动态码（输满 6 位自动验证）或备用恢复码。",
            style="Subtle.TLabel",
            wraplength=420,
        ).grid(row=r, column=0, columnspan=2, sticky="w", pady=(6, 16))
        r += 1

        self.totp_var = tk.StringVar()
        self.totp_entry = tk.Entry(
            self.container,
            textvariable=self.totp_var,
            font=("Consolas", 16),
            justify="center",
            width=18,
            relief="solid",
            bd=1,
        )
        self.totp_entry.grid(row=r, column=0, columnspan=2, pady=(2, 8), ipady=6)
        _bind_disable_ime(self.totp_entry)
        self.totp_var.trace_add("write", self._on_totp_var_change)
        r += 1

        self.remember_device_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            self.container,
            text="信任本机 30 天（本机免输验证码；仅限当前 Windows 用户，网页端可随时吊销）",
            variable=self.remember_device_var,
        ).grid(row=r, column=0, columnspan=2, sticky="w", pady=(6, 2))
        r += 1

        self.totp_err_var = tk.StringVar()
        ttk.Label(self.container, textvariable=self.totp_err_var, style="Err.TLabel", wraplength=420).grid(
            row=r, column=0, columnspan=2, sticky="w", pady=(2, 0)
        )
        r += 1

        btns = ttk.Frame(self.container)
        btns.grid(row=r, column=0, columnspan=2, sticky="ew", pady=(14, 0))
        ttk.Button(btns, text="← 返回", command=self._render_cloud_login).pack(side="left")
        ttk.Button(btns, text="取消", command=self._on_cancel).pack(side="right", padx=(8, 0))
        ttk.Button(btns, text="验证并继续", style="Primary.TButton", command=self._do_totp_verify).pack(side="right")

        self.root.bind("<Escape>", lambda _e: self._on_cancel())
        self.root.bind("<Return>", lambda _e: self._do_totp_verify())
        self.totp_entry.focus_set()
        _bring_to_front(self.root)
        _set_ime_disabled(self.totp_entry, True)

    def _on_totp_var_change(self, *_args: Any) -> None:
        if self._totp_submitting:
            return
        raw = self.totp_var.get().strip().replace(" ", "")
        if len(raw) == 6 and raw.isascii() and raw.isdigit():
            self._totp_submitting = True
            self.root.after(80, self._do_totp_verify)

    def _do_totp_verify(self) -> None:
        code = self.totp_var.get().strip()
        if not code:
            self._totp_submitting = False
            self.totp_err_var.set("请输入 6 位验证码或备用恢复码")
            self.totp_entry.focus_set()
            return
        self._totp_submitting = True
        pw = self._pending_login_password
        remember = bool(self.remember_device_var.get())
        try:
            login_resp = vs.cloud_login_full(
                self.base_url,
                self.username,
                pw,
                totp_code=code,
                remember_device=remember,
                device_label=vs.default_device_label(),
            )
            self.session_token = str(login_resp["token"])
            new_dev_tok = str(login_resp.get("deviceToken") or "").strip()
            if remember and new_dev_tok:
                vs.save_trusted_device_token(
                    self.base_url,
                    self.username,
                    new_dev_tok,
                    expires_at=str(login_resp.get("deviceExpiresAt") or ""),
                )
            envelope, ver = vs.cloud_pull_vault(self.base_url, self.session_token)
            self.vault_version = ver
            self.cloud_envelope = envelope
        except Exception as exc:
            self._totp_submitting = False
            self.totp_err_var.set(str(exc))
            self.totp_var.set("")
            self.totp_entry.focus_set()
            return
        self._finish_cloud_unlock(pw)

    # ------------------------------------------------------------------ Secondary Vault password view (only if different)
    def _render_vault_password_fallback(self) -> None:
        self._clear()
        self.root.title("AI Memory — 密码本主密码")
        r = 0
        ttk.Label(self.container, text="输入云端密码本主密码", style="Title.TLabel").grid(
            row=r, column=0, columnspan=2, sticky="w"
        )
        r += 1
        ttk.Label(
            self.container,
            text="账号已登录，但云端密码本使用了与登录密码不同的主密码，请输入原主密码解锁。",
            style="Subtle.TLabel",
            wraplength=440,
        ).grid(row=r, column=0, columnspan=2, sticky="w", pady=(4, 12))
        r += 1

        ttk.Label(self.container, text="Vault 主密码：").grid(row=r, column=0, sticky="w", pady=4)
        self.vpw_var = tk.StringVar()
        vpw_entry = ttk.Entry(self.container, textvariable=self.vpw_var, show="•", width=36)
        vpw_entry.grid(row=r, column=1, sticky="ew", pady=4, padx=(8, 0))
        _bind_disable_ime(vpw_entry)
        r += 1

        self.sync_vault_pw_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            self.container,
            text="解锁后将密码本主密码同步为当前登录密码（以后登录自动解锁，只需输 1 次密码）",
            variable=self.sync_vault_pw_var,
        ).grid(row=r, column=0, columnspan=2, sticky="w", pady=(8, 2))
        r += 1

        self.vpw_err_var = tk.StringVar()
        ttk.Label(self.container, textvariable=self.vpw_err_var, style="Err.TLabel", wraplength=440).grid(
            row=r, column=0, columnspan=2, sticky="w", pady=(6, 0)
        )
        r += 1

        btns = ttk.Frame(self.container)
        btns.grid(row=r, column=0, columnspan=2, sticky="e", pady=(14, 0))
        ttk.Button(btns, text="取消", command=self._on_cancel).pack(side="right", padx=(8, 0))
        ttk.Button(btns, text="解锁", style="Primary.TButton", command=self._do_vault_pw_fallback).pack(side="right")

        self.root.bind("<Escape>", lambda _e: self._on_cancel())
        self.root.bind("<Return>", lambda _e: self._do_vault_pw_fallback())
        vpw_entry.focus_set()
        _bring_to_front(self.root)
        _set_ime_disabled(vpw_entry, True)

    def _do_vault_pw_fallback(self) -> None:
        assert self.cloud_envelope is not None
        vpw = self.vpw_var.get()
        if not vpw:
            self.vpw_err_var.set("请输入主密码")
            return
        try:
            self.payload = vs.decrypt_vault_envelope(vpw, self.cloud_envelope)
            self.vault_password = vpw
            if self.sync_vault_pw_var.get() and self._login_password:
                self.vault_password = self._login_password
                self._save_cloud_vault()
                self._sync_notice_text = f"✓ 已将云端密码本主密码同步为登录密码（v{self.vault_version}），以后只需输 1 次密码。"
            self._render_select_item()
        except vs.VaultAuthError as exc:
            self.vpw_err_var.set(str(exc))
            self.vpw_var.set("")
        except Exception as exc:
            self.vpw_err_var.set(f"解密或同步失败：{exc}")

    # ------------------------------------------------------------------ Select / Manage view
    def _save_cloud_vault(self) -> None:
        assert self.payload is not None
        envelope = vs.encrypt_vault_envelope(self.vault_password, self.payload)
        new_ver, _updated = vs.cloud_push_vault(
            self.base_url,
            self.session_token,
            envelope,
            expected_version=self.vault_version,
        )
        self.vault_version = new_ver
        self.cloud_envelope = envelope

    def _render_select_item(self, needs_initial_push: bool = False) -> None:
        self._clear()
        assert self.payload is not None
        item_type = str(self.request_ctx.get("item_type") or "ai-memory") if self.mode == "authorize" else None
        is_write = bool(self.request_ctx.get("is_write", False))

        r = 0
        title = "选择要授权的云端密码本条目" if self.mode == "authorize" else "管理云端 AI Vault（零落盘）"
        ttk.Label(self.container, text=title, style="Title.TLabel").grid(row=r, column=0, columnspan=2, sticky="w")
        r += 1
        status_msg = self._sync_notice_text or (
            f"云端密码本已在内存解锁（v{self.vault_version} · 本机未写入任何密钥文件）。核心记忆库凭据受保护不可删除。"
        )
        ttk.Label(
            self.container,
            text=status_msg,
            style="Ok.TLabel",
            wraplength=500,
        ).grid(row=r, column=0, columnspan=2, sticky="w", pady=(4, 10))
        r += 1
        self._update_banner_lbl = ttk.Label(
            self.container,
            textvariable=self._update_banner_var,
            style="Warn.TLabel",
            wraplength=460,
        )
        self._update_banner_lbl.grid(row=r, column=0, columnspan=2, sticky="w", pady=(0, 8))
        if not self._update_banner_var.get():
            self._update_banner_lbl.grid_remove()
        r += 1

        r = self._render_request_banner(self.container, r)

        columns = ("name", "base_url", "username", "tag")
        self.tree = ttk.Treeview(self.container, columns=columns, show="headings", height=5, selectmode="browse")
        self.tree.heading("name", text="条目名称")
        self.tree.heading("base_url", text="服务地址")
        self.tree.heading("username", text="账号")
        self.tree.heading("tag", text="保护")
        self.tree.column("name", width=210)
        self.tree.column("base_url", width=190)
        self.tree.column("username", width=85)
        self.tree.column("tag", width=85)
        self.tree.grid(row=r, column=0, columnspan=2, sticky="ew")
        r += 1

        self._visible_items: List[Dict[str, Any]] = vs.list_items(self.payload, item_type=item_type)
        self._populate_tree()

        # One-time migration button ONLY if cloud vault has no ai-memory item yet and legacy local files exist
        legacy_item = vs.detect_legacy_ai_memory() if not any(
            it.get("type") == "ai-memory" and it.get("encryption_key") for it in (self.payload.get("items") or [])
        ) else None
        self._legacy_item = legacy_item

        item_actions = ttk.Frame(self.container)
        item_actions.grid(row=r, column=0, columnspan=2, sticky="ew", pady=(6, 10))
        if legacy_item is not None:
            ttk.Button(
                item_actions,
                text="⬆ 一键导入本机旧 key.txt 到云端核心凭据（不可删）",
                style="Primary.TButton",
                command=self._on_import_legacy_to_cloud,
            ).pack(side="left", padx=(0, 8))
        ttk.Button(item_actions, text="+ 添加记忆库条目", command=self._on_add_item).pack(side="left")
        if self.mode == "manage":
            ttk.Button(item_actions, text="删除选中", command=self._on_delete_item).pack(side="left", padx=(8, 0))
        r += 1

        if needs_initial_push and legacy_item is None:
            ttk.Label(
                self.container,
                text="云端密码本尚未写入任何条目，请点击「+ 添加记忆库条目」保存。",
                style="Subtle.TLabel",
            ).grid(row=r, column=0, columnspan=2, sticky="w", pady=(0, 6))
            r += 1

        if self.mode == "authorize":
            scope_box = ttk.LabelFrame(self.container, text="授权方式（零落盘，可由本机所有已接入 AI 共享本次解锁）", padding=8)
            scope_box.grid(row=r, column=0, columnspan=2, sticky="ew", pady=(0, 8))
            default_scope = "session_rw" if is_write else "session_ro"
            self.scope_var = tk.StringVar(value=default_scope)
            self.ttl_label_var = tk.StringVar(value=DEFAULT_TTL_LABEL)

            ttl_row = ttk.Frame(scope_box)
            ttl_row.pack(fill="x", pady=(0, 4))
            ttk.Label(ttl_row, text="共享内存缓存时长：").pack(side="left")
            ttl_combo = ttk.Combobox(
                ttl_row,
                textvariable=self.ttl_label_var,
                values=[label for label, _sec in SESSION_TTL_OPTIONS],
                state="readonly",
                width=10,
            )
            ttl_combo.pack(side="left", padx=(4, 8))
            ttk.Label(ttl_row, text="（随时可用 ai_memory_lock 立即锁定全部 AI）", style="Subtle.TLabel").pack(side="left")

            ttk.Radiobutton(
                scope_box,
                text="仅本次调用（用完立即清零，不缓存不共享）",
                variable=self.scope_var,
                value="one_shot",
            ).pack(anchor="w", pady=2)
            if not is_write:
                ttk.Radiobutton(
                    scope_box,
                    text="本机共享缓存（仅只读；写入仍需弹窗确认）",
                    variable=self.scope_var,
                    value="session_ro",
                ).pack(anchor="w", pady=2)
            ttk.Radiobutton(
                scope_box,
                text="本机共享缓存（允许读写，期间所有已接入 AI 均免重输）",
                variable=self.scope_var,
                value="session_rw",
            ).pack(anchor="w", pady=2)
            r += 1

        self.sel_err_var = tk.StringVar()
        ttk.Label(self.container, textvariable=self.sel_err_var, style="Err.TLabel", wraplength=500).grid(
            row=r, column=0, columnspan=2, sticky="w"
        )
        r += 1

        btns = ttk.Frame(self.container)
        btns.grid(row=r, column=0, columnspan=2, sticky="e", pady=(10, 0))
        if self.mode == "authorize":
            ttk.Button(btns, text="拒绝", command=self._on_cancel).pack(side="right", padx=(8, 0))
            ttk.Button(btns, text="确认授权", style="Primary.TButton", command=self._on_approve).pack(side="right")
            self.root.bind("<Return>", lambda _e: self._on_approve())
        else:
            ttk.Button(btns, text="完成关闭", style="Primary.TButton", command=self._on_close_manage).pack(side="right")

        self.root.bind("<Escape>", lambda _e: self._on_cancel())
        self.tree.focus_set()
        _bring_to_front(self.root)

    def _on_close_manage(self) -> None:
        self._cleanup_session()
        self.root.destroy()

    def _populate_tree(self) -> None:
        for row_id in self.tree.get_children():
            self.tree.delete(row_id)
        for idx, item in enumerate(self._visible_items):
            tag = "🔒 不可删" if item.get("protected") else ""
            self.tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(item.get("name", ""), item.get("base_url", ""), item.get("username", ""), tag),
            )
        if self._visible_items:
            self.tree.selection_set("0")
            self.tree.focus("0")

    def _on_import_legacy_to_cloud(self) -> None:
        assert self.payload is not None and self._legacy_item is not None
        try:
            # Prefer a fresh long-lived API token if possible; fall back to legacy token
            tok = self._legacy_item["token"]
            try:
                tok = vs.cloud_create_token(self.base_url, self.session_token, "Vault 核心自动令牌")
            except Exception:
                pass
            core_item = vs.build_memory_item(
                name="AI 记忆库核心凭据 (memory.net.ai)",
                base_url=self.base_url,
                token=tok,
                encryption_key=self._legacy_item["encryption_key"],
                username=self.username,
                notes="系统核心凭据，保存记忆库解密密钥与接入令牌，受保护不可删除。",
                protected=True,
            )
            self.payload.setdefault("items", []).insert(0, core_item)
            self._save_cloud_vault()
            self._legacy_item = None
            messagebox.showinfo(
                "已同步到云端核心凭据",
                f"记忆库密钥与接入令牌已加密写入云端密码本（v{self.vault_version}，受保护不可删除）。\n"
                "现在本机已不再需要 key.txt / session.json / vault.json，确认无误后可全部删除。",
                parent=self.root,
            )
            self._render_select_item()
        except Exception as exc:
            self.sel_err_var.set(f"导入到云端失败：{exc}")

    def _on_add_item(self) -> None:
        assert self.payload is not None
        dlg = AddItemDialog(self.root, self.base_url, self.username)
        self.root.wait_window(dlg)
        if dlg.result is None:
            return
        try:
            self.payload.setdefault("items", []).insert(0, dlg.result)
            self._save_cloud_vault()
            item_type = str(self.request_ctx.get("item_type") or "ai-memory") if self.mode == "authorize" else None
            self._visible_items = vs.list_items(self.payload, item_type=item_type)
            self._populate_tree()
            self.sel_err_var.set("")
        except Exception as exc:
            self.sel_err_var.set(f"保存到云端失败：{exc}")

    def _on_delete_item(self) -> None:
        assert self.payload is not None
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        target = self._visible_items[idx]
        if target.get("protected"):
            messagebox.showwarning(
                "不可删除",
                "该条目是受保护的【AI 记忆库核心凭据】，不可删除。\n删除后其他设备和 AI 弹窗将无法解密历史记忆。",
                parent=self.root,
            )
            return
        if not messagebox.askyesno("确认删除", f"确定从云端密码本删除条目「{target.get('name')}」吗？", parent=self.root):
            return
        try:
            self.payload["items"] = [it for it in self.payload.get("items", []) if it.get("id") != target.get("id")]
            self._save_cloud_vault()
            self._visible_items = vs.list_items(self.payload)
            self._populate_tree()
        except Exception as exc:
            self.sel_err_var.set(f"同步删除到云端失败：{exc}")

    def _on_approve(self) -> None:
        sel = self.tree.selection()
        if not sel:
            self.sel_err_var.set("请先选择一个云端密码本条目（若为空，请导入本机旧凭据或添加条目）")
            return
        item = self._visible_items[int(sel[0])]
        item_base = (str(item.get("base_url") or self.base_url)).rstrip("/")
        token = str(item.get("token") or "").strip()
        # Auto-heal stale/revoked core token (e.g. after password change) using fresh session_token
        if (
            item.get("type") == "ai-memory"
            and self.session_token
            and item_base == self.base_url.rstrip("/")
            and (not token or not vs.cloud_token_valid(item_base, token))
        ):
            try:
                fresh_tok = vs.cloud_create_token(self.base_url, self.session_token, "Vault 核心自动令牌")
                item["token"] = fresh_tok
                item["updated_at"] = vs.utc_now_iso()
                self._save_cloud_vault()
                token = fresh_tok
            except Exception:
                pass
        if not token:
            token = self.session_token
            self._keep_session_token = True
        ttl_map = dict(SESSION_TTL_OPTIONS)
        selected_ttl = ttl_map.get(self.ttl_label_var.get(), 60 * 60)
        scope = self.scope_var.get()
        if scope == "one_shot":
            ttl = 0
            allow_write = bool(self.request_ctx.get("is_write", False))
        elif scope == "session_ro":
            ttl = selected_ttl
            allow_write = False
        else:
            ttl = selected_ttl
            allow_write = True

        self._cleanup_session()
        self.output = {
            "approved": True,
            "item": {
                "id": item.get("id"),
                "name": item.get("name"),
                "type": item.get("type"),
                "base_url": item.get("base_url") or self.base_url,
                "token": token,
                "encryption_key": item.get("encryption_key"),
            },
            "ttl_seconds": ttl,
            "allow_write": allow_write,
        }
        self.root.destroy()

    def run(self) -> Dict[str, Any]:
        self.root.mainloop()
        return self.output


def main(argv: Optional[List[str]] = None) -> int:
    _enable_windows_dpi_awareness()
    parser = argparse.ArgumentParser(description="Cloud-only zero-disk AI Vault unlock & item selection GUI")
    parser.add_argument("mode", choices=("authorize", "manage"), default="manage", nargs="?")
    args = parser.parse_args(argv)

    request_ctx: Dict[str, Any] = {}
    if args.mode == "authorize":
        raw = sys.stdin.read().strip()
        if raw:
            request_ctx = json.loads(raw)

    app = CloudVaultApp(args.mode, request_ctx)
    result = app.run()
    if args.mode == "authorize":
        sys.stdout.write(json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
