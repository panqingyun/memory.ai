#!/usr/bin/env python3
"""Automated unit & integration tests for AI Memory v2.7.0:
1. encstore.py after_seq incremental sync & append seq
2. memory_cli.py similarity duplicate detection
3. vault_broker.py hardened random token auth, Origin guard, incremental in-memory cache,
   write-time dedup (block duplicate / allow force / allow supersedes), and cache wipe on lock
4. mcp_server.py v2.7.0 schema & initialize metadata
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib import error as urlerr
from urllib import request as urlreq
from urllib.parse import parse_qs, urlparse

HUB_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = HUB_DIR / "skill" / "ai-memory" / "scripts"
sys.path.insert(0, str(HUB_DIR))
sys.path.insert(0, str(SCRIPTS_DIR))

import encstore  # noqa: E402
import mcp_server  # noqa: E402
import memory_cli as mc  # noqa: E402
import vault_broker as vb  # noqa: E402


def _make_enc(key: bytes, entry_id: str, content: dict) -> dict:
    return mc.encrypt_content(key, entry_id, content)


def test_encstore_after_seq() -> None:
    key = os.urandom(32)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        encstore.memory.initialize(root)
        id1 = str(uuid.uuid4())
        r1 = encstore.append_envelope(
            root,
            id1,
            _make_enc(key, id1, {"topic": "T1", "kind": "fact", "body": "v1"}),
            snapshot=False,
        )
        assert r1["seq"] == 1

        id2 = str(uuid.uuid4())
        r2 = encstore.append_envelope(
            root,
            id2,
            _make_enc(key, id2, {"topic": "T1", "kind": "correction", "body": "v2"}),
            supersedes=id1,
            snapshot=False,
        )
        assert r2["seq"] == 2

        p1 = encstore.entries(root, limit=1, history=True, after_seq=0)
        assert p1["afterSeq"] == 0
        assert p1["nextSeq"] == 1
        assert p1["latestSeq"] == 2
        assert p1["hasMore"] is True
        assert len(p1["items"]) == 1 and p1["items"][0]["id"] == id1
        assert p1["items"][0]["superseded_by"] == id2

        p2 = encstore.entries(root, limit=10, history=True, after_seq=p1["nextSeq"])
        assert p2["hasMore"] is False
        assert p2["nextSeq"] == 2
        assert len(p2["items"]) == 1 and p2["items"][0]["id"] == id2

        p3 = encstore.entries(root, limit=10, history=True, after_seq=2)
        assert p3["items"] == []
        assert p3["hasMore"] is False

        active = encstore.entries(root, limit=10, history=False, after_seq=0)
        assert len(active["items"]) == 1 and active["items"][0]["id"] == id2

        lat = encstore.latest(root, n=5)
        assert len(lat) == 1 and lat[0]["id"] == id2
    print("[PASS] encstore after_seq incremental sync")


def test_similarity_dedup() -> None:
    existing = [
        {
            "id": "e1",
            "kind": "fact",
            "topic": "LisaHost 香港 VPS 登录配置",
            "summary": "HK CN2 ISP VPS 端口 40131，使用 lisahost_ed25519 登录",
            "entities": ["38.22.93.174", "lisahost_ed25519", "Xray"],
            "projects": ["vps"],
            "superseded_by": None,
        },
        {
            "id": "e2",
            "kind": "fact",
            "topic": "部署流程",
            "summary": "Cloudflare Workers 自动部署",
            "projects": ["memory-ai"],
            "superseded_by": None,
        },
        {
            "id": "e3",
            "kind": "fact",
            "topic": "旧记录主题",
            "summary": "已被取代的记录",
            "superseded_by": "e4",
        },
    ]

    # Exact topic duplicate
    d1 = mc.find_similar_entries(
        {"topic": "LisaHost 香港 VPS 登录配置", "kind": "fact", "summary": "更新说明", "projects": ["vps"]},
        existing,
    )
    assert len(d1) == 1 and d1[0]["id"] == "e1" and d1[0]["similarity"] >= 0.95

    # Near duplicate (different wording, shared entities & facts)
    d2 = mc.find_similar_entries(
        {
            "topic": "LisaHost 香港 VPS SSH 配置",
            "kind": "fact",
            "summary": "HK CN2 ISP VPS 端口 40131，使用 lisahost_ed25519",
            "entities": ["38.22.93.174", "lisahost_ed25519", "Xray"],
            "projects": ["vps"],
        },
        existing,
    )
    assert len(d2) == 1 and d2[0]["id"] == "e1" and d2[0]["similarity"] >= 0.72

    # Disjoint project with same generic topic must NOT trigger false positive
    d3 = mc.find_similar_entries(
        {"topic": "部署流程", "kind": "fact", "summary": "另一个项目的部署", "projects": ["other-app"]},
        existing,
    )
    assert d3 == [], f"Unexpected false positive across disjoint projects: {d3}"

    # Distinct topic in same project must NOT trigger false positive
    d4 = mc.find_similar_entries(
        {"topic": "DMIT 线路故障复盘", "kind": "decision", "summary": "晚高峰丢包严重，决定弃用", "projects": ["vps"]},
        existing,
    )
    assert d4 == [], f"Unexpected false positive: {d4}"

    # Superseded entry must be ignored
    d5 = mc.find_similar_entries(
        {"topic": "旧记录主题", "kind": "fact", "summary": "已被取代的记录"},
        existing,
    )
    assert d5 == []
    print("[PASS] memory_cli write-time similarity dedup")


def test_broker_auth_cache_and_dedup() -> None:
    key = os.urandom(32)
    key_b64 = base64.b64encode(key).decode("ascii")
    api_token = "test-bearer-" + secrets.token_hex(8)
    stats = {"entries_calls": [], "remember_calls": 0}

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "store"
        encstore.memory.initialize(root)
        token_file = Path(td) / ".broker-token-test"
        os.environ["AI_VAULT_TOKEN_FILE"] = str(token_file)

        # Seed one initial encrypted entry in mock backend
        seed_id = str(uuid.uuid4())
        encstore.append_envelope(
            root,
            seed_id,
            _make_enc(
                key,
                seed_id,
                {
                    "schema": 2,
                    "topic": "Cloudflare Workers 部署架构",
                    "kind": "fact",
                    "summary": "memory.net.ai 使用 Workers + D1 自动构建部署",
                    "entities": ["memory.net.ai", "ai-memory-db", "wrangler.jsonc"],
                    "projects": ["memory-ai"],
                    "tags": ["snapshot"],
                },
            ),
            snapshot=False,
        )

        class MockHubHandler(BaseHTTPRequestHandler):
            def _json(self, code: int, payload: dict) -> None:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                if parsed.path == "/memory/api/health":
                    return self._json(200, {"ok": True, "service": "memory-hub", "version": "2.7.0"})
                if self.headers.get("Authorization") != f"Bearer {api_token}":
                    return self._json(401, {"error": "unauthorized"})
                if parsed.path == "/memory/api/me":
                    all_e = encstore.entries(root, limit=500, history=True)
                    return self._json(
                        200,
                        {
                            "user": {"username": "tester", "isAdmin": True},
                            "stats": {"entries": all_e["total"], "hasVault": True, "vaultVersion": 1},
                        },
                    )
                if parsed.path == "/memory/api/entries":
                    after_raw = qs.get("after_seq", [None])[0]
                    after_seq = int(after_raw) if after_raw is not None else None
                    stats["entries_calls"].append(after_seq)
                    limit = int(qs.get("limit", ["200"])[0])
                    history = qs.get("history", ["1"])[0] in ("1", "true")
                    return self._json(200, encstore.entries(root, limit=limit, history=history, after_seq=after_seq))
                return self._json(404, {"error": "not found"})

            def do_POST(self) -> None:
                if self.headers.get("Authorization") != f"Bearer {api_token}":
                    return self._json(401, {"error": "unauthorized"})
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if self.path == "/memory/api/remember":
                    stats["remember_calls"] += 1
                    res = encstore.append_envelope(
                        root,
                        body["id"],
                        body["enc"],
                        supersedes=body.get("supersedes"),
                        snapshot=False,
                    )
                    return self._json(200, res)
                return self._json(404, {"error": "not found"})

            def log_message(self, fmt, *args):
                return

        hub = ThreadingHTTPServer(("127.0.0.1", 0), MockHubHandler)
        hub_port = hub.server_port
        hub_thread = threading.Thread(target=hub.serve_forever, daemon=True)
        hub_thread.start()

        # Start real BrokerServer on ephemeral port with generated auth token
        broker = vb.BrokerServer(("127.0.0.1", 0), vb.BrokerHandler)
        broker_port = broker.server_port
        broker_token = secrets.token_hex(32)
        broker.auth_token = broker_token
        vb.write_broker_token(broker_port, broker_token)
        broker_thread = threading.Thread(target=broker.serve_forever, daemon=True)
        broker_thread.start()

        def broker_req(method: str, path: str, body=None, headers=None):
            h = dict(headers or {})
            data = json.dumps(body).encode("utf-8") if body is not None else None
            if data is not None:
                h.setdefault("Content-Type", "application/json")
            req = urlreq.Request(f"http://127.0.0.1:{broker_port}{path}", data=data, headers=h, method=method)
            try:
                with urlreq.urlopen(req, timeout=5) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urlerr.HTTPError as exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

        try:
            # Inject unlocked session cache directly (bypassing tkinter popup for headless test)
            creds = vb.AuthorizedCreds(
                item_id="core-1",
                item_name="AI 记忆库核心凭据",
                base_url=f"http://127.0.0.1:{hub_port}/memory",
                token=api_token,
                key_bytes=key,
                key_b64=key_b64,
            )
            with vb._STATE_LOCK:
                vb._SESSION_CACHE = vb.CachedSession(
                    creds=creds,
                    expires_at=time.monotonic() + 600,
                    allow_write=True,
                    unlocked_by="TestSuite",
                )
                vb._ENTRY_CACHE = None

            # 1. Unauthenticated /health hides vaultItem and declares authRequired=True
            st, h_unauth = broker_req("GET", "/health")
            assert st == 200 and h_unauth["authRequired"] is True and h_unauth["unlocked"] is True
            assert "vaultItem" not in h_unauth

            # 2. Missing token -> 403
            st, _ = broker_req(
                "POST",
                "/rpc/status",
                {"client": "Evil"},
                headers={vb.CLIENT_HEADER: vb.CLIENT_HEADER_VALUE},
            )
            assert st == 403

            # 3. Wrong token -> 403
            st, _ = broker_req(
                "POST",
                "/rpc/status",
                {"client": "Evil"},
                headers={vb.CLIENT_HEADER: vb.CLIENT_HEADER_VALUE, vb.TOKEN_HEADER: "wrong"},
            )
            assert st == 403

            # 4. Origin header (browser CSRF) -> 403 even with valid token
            authed_headers = vb.build_broker_headers(broker_port, include_json=True)
            st, _ = broker_req(
                "POST",
                "/rpc/status",
                {"client": "Browser"},
                headers={**authed_headers, "Origin": "https://evil.example"},
            )
            assert st == 403

            # 5. Authenticated search triggers incremental sync (after_seq=0) then (after_seq=1)
            st, s1 = broker_req("POST", "/rpc/search", {"client": "Test", "query": "Cloudflare"}, headers=authed_headers)
            assert st == 200 and s1["count"] == 1
            assert s1["sync"]["incremental"] is True and s1["sync"]["syncedNew"] == 1
            assert stats["entries_calls"] == [0]

            st, s2 = broker_req("POST", "/rpc/search", {"client": "Test", "query": "Workers"}, headers=authed_headers)
            assert st == 200 and s2["count"] == 1
            assert s2["sync"]["syncedNew"] == 0 and s2["sync"]["cachedEntries"] == 1
            assert stats["entries_calls"] == [0, 1]

            # 6. Duplicate remember is blocked BEFORE writing to backend
            st, dup = broker_req(
                "POST",
                "/rpc/remember",
                {
                    "client": "Test",
                    "topic": "Cloudflare Workers 部署架构",
                    "kind": "fact",
                    "summary": "memory.net.ai 使用 Workers + D1 自动构建",
                    "projects": ["memory-ai"],
                },
                headers=authed_headers,
            )
            assert st == 200
            assert dup["ok"] is False and dup["written"] is False and dup["duplicateDetected"] is True
            assert len(dup["candidates"]) == 1 and dup["candidates"][0]["id"] == seed_id
            assert stats["remember_calls"] == 0

            # 7. Remember with supersedes succeeds & updates cached superseded_by link
            st, upd = broker_req(
                "POST",
                "/rpc/remember",
                {
                    "client": "Test",
                    "topic": "Cloudflare Workers 部署架构",
                    "kind": "fact",
                    "summary": "升级到 v2.7.0，支持 after_seq 增量同步",
                    "projects": ["memory-ai"],
                    "tags": ["snapshot"],
                    "supersedes": seed_id,
                },
                headers=authed_headers,
            )
            assert st == 200 and upd["ok"] is True and upd["written"] is True and upd["seq"] == 2
            assert stats["remember_calls"] == 1

            st, lat = broker_req("POST", "/rpc/latest", {"client": "Test", "limit": 5}, headers=authed_headers)
            assert st == 200 and lat["count"] == 1 and lat["items"][0]["id"] == upd["id"]

            # 8. Remember with force=True bypasses dedup intentionally
            st, forced = broker_req(
                "POST",
                "/rpc/remember",
                {
                    "client": "Test",
                    "topic": "Cloudflare Workers 部署架构",
                    "kind": "fact",
                    "summary": "额外补充卡",
                    "projects": ["memory-ai"],
                    "force": True,
                },
                headers=authed_headers,
            )
            assert st == 200 and forced["ok"] is True and forced["written"] is True and forced["seq"] == 3
            assert stats["remember_calls"] == 2

            # 9. Lock wipes BOTH session cache and decrypted entry cache
            st, locked = broker_req("POST", "/rpc/lock", {}, headers=authed_headers)
            assert st == 200 and locked["locked"] is True and locked["wasUnlocked"] is True
            with vb._STATE_LOCK:
                assert vb._SESSION_CACHE is None
                assert vb._ENTRY_CACHE is None

            # 10. Shutdown succeeds and token cleanup works
            assert vb._request_broker_shutdown(broker_port) is True
            broker_thread.join(timeout=3)
            vb.remove_broker_token(broker_port, broker_token)
            assert not token_file.exists()
        finally:
            vb.clear_session_cache()
            broker.shutdown()
            broker.server_close()
            hub.shutdown()
            hub.server_close()
            os.environ.pop("AI_VAULT_TOKEN_FILE", None)
    print("[PASS] vault_broker auth hardening, incremental cache, dedup & lock wipe")


def test_mcp_server_schema() -> None:
    init_resp = mcp_server._handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp["result"]["serverInfo"]["version"] == "2.7.0"
    tools_resp = mcp_server._handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    rem_tool = next(t for t in tools_resp["result"]["tools"] if t["name"] == "ai_memory_remember")
    assert "force" in rem_tool["inputSchema"]["properties"]
    print("[PASS] mcp_server v2.7.0 protocol & schema")


if __name__ == "__main__":
    test_encstore_after_seq()
    test_similarity_dedup()
    test_broker_auth_cache_and_dedup()
    test_mcp_server_schema()
    print("ALL PYTHON v2.7 TESTS PASSED (0 failures)")
