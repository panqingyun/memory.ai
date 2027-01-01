#!/usr/bin/env python3
"""Personal memory-hub CLI (ai-memory skill), end-to-end encrypted.

The memory service only ever sees ciphertext: entries are encrypted locally
with AES-256-GCM using a 32-byte key stored on this machine (never uploaded).
Search also runs locally after decrypting.

Stdlib only (Python 3.8+); credentials come from environment variables or
interactive prompts; only the session token is cached, at
~/.config/ai-memory/session.json.
"""
from __future__ import annotations

import argparse
import base64
import difflib
import getpass
import hashlib
import json
import os
import re
import sys
import unicodedata
import uuid
from pathlib import Path
from urllib import error, request

from ai_crypto import aes_gcm_decrypt, aes_gcm_encrypt

DEFAULT_BASE = "https://memory.net.ai/memory"
KINDS = ("fact", "decision", "preference", "progress", "hypothesis", "correction")
CONFIG_DIR = Path(os.environ.get("MEMORY_HUB_CONFIG_DIR") or (Path.home() / ".config" / "ai-memory"))
SESSION_FILE = CONFIG_DIR / "session.json"
AAD_PREFIX = "memory-hub:entry:v1:"


def reconfigure_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass


def base_url(args) -> str:
    return (args.base or os.environ.get("MEMORY_HUB_BASE") or DEFAULT_BASE).rstrip("/")


# --------------------------------------------------------------------------- token/session
def load_session(base: str) -> str:
    try:
        data = json.loads(SESSION_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    tokens = data.get("tokens") if isinstance(data, dict) else None
    if not isinstance(tokens, dict):
        return ""
    return str(tokens.get(base) or "")


def save_session(base: str, token: str) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        data = json.loads(SESSION_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    tokens = data.get("tokens")
    if not isinstance(tokens, dict):
        tokens = {}
        data["tokens"] = tokens
    if token:
        tokens[base] = token
    else:
        tokens.pop(base, None)
    SESSION_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(SESSION_FILE, 0o600)
    except OSError:
        pass


def http(base: str, method: str, path: str, body=None, token: str = "", timeout: float = 30.0):
    headers = {"Accept": "application/json", "User-Agent": "ai-memory-cli/2.0"}
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw) if raw.strip() else {}
        except ValueError:
            payload = {"error": raw[:300]}
        return exc.code, payload
    except (error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        print("连接记忆库失败：%s" % (reason,), file=sys.stderr)
        raise SystemExit(2)


def fail(code: int, payload) -> None:
    message = payload.get("error") if isinstance(payload, dict) else None
    print("错误（HTTP %s）：%s" % (code, message or "请求失败"), file=sys.stderr)
    raise SystemExit(1)


def prompt_credentials(args):
    username = getattr(args, "username", None) or os.environ.get("MEMORY_HUB_USERNAME", "")
    password = os.environ.get("MEMORY_HUB_PASSWORD", "")
    if not username:
        username = input("用户名：").strip()
    if not password:
        password = getpass.getpass("密码：")
    return username, password


def derive_auth_secret(username: str, master_password: str) -> str:
    norm_user = (username or "").strip().lower()
    salt = ("aimemory:zk-auth:v1:" + norm_user).encode("utf-8")
    dk = hashlib.pbkdf2_hmac("sha256", master_password.encode("utf-8"), salt, 200_000, dklen=32)
    return "zk1$" + base64.b64encode(dk).decode("ascii")


def do_login(base: str, username: str, password: str):
    zk_secret = derive_auth_secret(username, password)
    body = {"username": username, "password": zk_secret, "authScheme": "zk1"}
    code, payload = http(base, "POST", "/api/login", body)
    if code == 401 and isinstance(payload, dict) and payload.get("code") == "legacy_upgrade_required":
        code, payload = http(base, "POST", "/api/login", dict(body, legacyPassword=password))
    if code != 200:
        fail(code, payload)
    save_session(base, str(payload.get("token") or ""))
    return payload


def _try_memory_agent() -> dict:
    try:
        import memory_agent as ma
        return ma.fetch_agent_credentials() or {}
    except Exception:
        return {}


def resolve_token(args, base: str) -> str:
    agent = _try_memory_agent()
    token = os.environ.get("MEMORY_HUB_TOKEN", "") or str(agent.get("token") or "") or load_session(base)
    if token:
        code, payload = http(base, "GET", "/api/me", token=token)
        if code == 200:
            return token
        if code != 401:
            fail(code, payload)
    username = os.environ.get("MEMORY_HUB_USERNAME", "")
    password = os.environ.get("MEMORY_HUB_PASSWORD", "")
    if username and password:
        payload = do_login(base, username, password)
        return str(payload.get("token") or "")
    print(
        "尚未登录：请先运行 `memory_cli.py login`，或设置 MEMORY_HUB_USERNAME / MEMORY_HUB_PASSWORD（或 MEMORY_HUB_TOKEN）。",
        file=sys.stderr,
    )
    raise SystemExit(1)


# --------------------------------------------------------------------------- local encryption
def key_file_path(args=None) -> Path:
    path = getattr(args, "key_file", None) if args is not None else None
    return Path(path or os.environ.get("MEMORY_HUB_KEY_FILE") or (CONFIG_DIR / "key.txt"))


def load_key(args, required=True) -> bytes:
    raw = os.environ.get("MEMORY_HUB_KEY", "").strip()
    if not raw:
        raw = str(_try_memory_agent().get("key") or "").strip()
    if not raw:
        try:
            raw = key_file_path(args).read_text(encoding="utf-8").strip()
        except OSError:
            raw = ""
    if not raw:
        if not required:
            return b""
        raise SystemExit(
            "缺少本地加密密钥：请先运行 `memory_cli.py keygen` 生成（或设置 MEMORY_HUB_KEY / MEMORY_HUB_KEY_FILE）。\n"
            "密钥只保存在本机，不会发送到服务器；丢失后无法解密已有记忆。"
        )
    try:
        key = base64.b64decode(raw, validate=True)
    except Exception:
        raise SystemExit("密钥不是合法的 base64")
    if len(key) != 32:
        raise SystemExit("密钥必须是 32 字节（base64 后 44 个字符）")
    return key


def _aad(entry_id: str) -> bytes:
    return (AAD_PREFIX + entry_id).encode("utf-8")


def encrypt_content(key: bytes, entry_id: str, content: dict) -> dict:
    nonce = os.urandom(12)
    plain = json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = aes_gcm_encrypt(key, nonce, plain, _aad(entry_id))
    return {
        "v": 1,
        "alg": "AES-256-GCM",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
    }


class DecryptError(Exception):
    pass


def decrypt_item(key: bytes, item: dict) -> dict:
    """Return a decrypted item; legacy plaintext items pass through unchanged."""
    if not isinstance(item, dict):
        raise DecryptError("服务端返回了无法识别的记录")
    if "enc" not in item:
        return item
    if not key:
        raise DecryptError("记忆是加密存储的，需要本地密钥（`memory_cli.py keygen` 或复制 key.txt）")
    try:
        enc = item["enc"]
        nonce = base64.b64decode(enc["nonce"])
        ct = base64.b64decode(enc["ct"])
        plain = aes_gcm_decrypt(key, nonce, ct, _aad(str(item["id"])))
        content = json.loads(plain.decode("utf-8"))
    except Exception as exc:
        raise DecryptError("解密失败（密钥不匹配或数据损坏）：%s" % exc)
    out = dict(item)
    out.pop("enc", None)
    out.pop("encrypted", None)
    out.update(content)
    return out


# --------------------------------------------------------------------------- local search
def normalized(text) -> str:
    return unicodedata.normalize("NFKC", str(text)).casefold()


def _flatten_facts(facts) -> str:
    if not isinstance(facts, dict):
        return ""
    parts = []
    for k, v in facts.items():
        ks = str(k or "").strip()
        if isinstance(v, list):
            vs = " ".join(str(x).strip() for x in v if str(x).strip())
        else:
            vs = str(v or "").strip()
        if ks or vs:
            parts.append(f"{ks} {vs}".strip())
    return " ".join(parts)


def normalize_facts(raw) -> dict:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("facts must be an object of key: value pairs")
    out = {}
    for k, v in raw.items():
        ks = str(k or "").strip()[:64]
        if not ks:
            continue
        if isinstance(v, list):
            vs = ", ".join(str(x).strip() for x in v if str(x).strip())
        elif isinstance(v, bool):
            vs = "true" if v else "false"
        elif v is None:
            vs = ""
        else:
            vs = str(v).strip()
        if vs:
            out[ks] = vs[:600]
        if len(out) >= 30:
            break
    return out


def build_memory_content(
    *,
    topic: str,
    kind: str,
    body: str = "",
    summary: str = "",
    facts=None,
    rules=None,
    entities=None,
    tags=None,
    projects=None,
    sources=None,
) -> dict:
    topic_s = str(topic or "").strip()
    kind_s = str(kind or "").strip()
    body_s = str(body or "").strip()
    summary_s = str(summary or "").strip()
    facts_d = normalize_facts(facts)
    rules_l = [str(x).strip() for x in (rules or []) if str(x).strip()][:20]
    entities_l = [str(x).strip() for x in (entities or []) if str(x).strip()][:30]
    tags_l = [str(x).strip() for x in (tags or []) if str(x).strip()][:20]
    projects_l = [str(x).strip() for x in (projects or []) if str(x).strip()][:20]
    sources_l = [str(x).strip() for x in (sources or []) if str(x).strip()][:20]

    if not topic_s:
        raise ValueError("topic must not be empty")
    if kind_s not in KINDS:
        raise ValueError("kind must be one of: " + ", ".join(KINDS))
    if not (summary_s or facts_d or rules_l or body_s):
        raise ValueError("At least one of summary, facts, rules, or body must be provided")

    is_v2 = bool(summary_s or facts_d or rules_l or entities_l)
    content = {
        "topic": topic_s,
        "kind": kind_s,
        "tags": tags_l,
        "projects": projects_l,
        "sources": sources_l,
    }
    if is_v2:
        content["schema"] = 2
        if summary_s:
            content["summary"] = summary_s
        if facts_d:
            content["facts"] = facts_d
        if rules_l:
            content["rules"] = rules_l
        if entities_l:
            content["entities"] = entities_l
        if body_s:
            content["body"] = body_s
    else:
        content["body"] = body_s
    return content


def compact_item(item: dict) -> dict:
    """Return a high-density, token-efficient projection of a decrypted entry."""
    out = {
        "id": item.get("id"),
        "kind": item.get("kind"),
        "topic": item.get("topic"),
    }
    if item.get("score") is not None:
        out["score"] = item["score"]
    if item.get("summary"):
        out["summary"] = item["summary"]
    if item.get("facts"):
        out["facts"] = item["facts"]
    if item.get("rules"):
        out["rules"] = item["rules"]
    if item.get("entities"):
        out["entities"] = item["entities"]
    has_struct = bool(item.get("summary") or item.get("facts") or item.get("rules"))
    if not has_struct and item.get("body"):
        b = str(item["body"]).strip()
        out["body"] = b if len(b) <= 240 else b[:237] + "..."
    if item.get("projects"):
        out["projects"] = item["projects"]
    if item.get("tags"):
        out["tags"] = item["tags"]
    if item.get("created_at"):
        out["created_at"] = item["created_at"]
    if item.get("supersedes"):
        out["supersedes"] = item["supersedes"]
    if item.get("superseded_by"):
        out["superseded_by"] = item["superseded_by"]
    return out


def relevance(query: str, item: dict) -> float:
    """Local plaintext relevance scoring supporting both v1 and v2 structured entries."""
    query = normalized(query).strip()
    title_zone = normalized(
        " ".join(
            [
                str(item.get("topic") or ""),
                str(item.get("summary") or ""),
                " ".join(str(e) for e in (item.get("entities") or [])),
                " ".join(str(t) for t in (item.get("tags") or [])),
            ]
        )
    )
    text = normalized(
        " ".join(
            [
                title_zone,
                _flatten_facts(item.get("facts")),
                " ".join(str(r) for r in (item.get("rules") or [])),
                str(item.get("body") or ""),
                " ".join(str(p) for p in (item.get("projects") or [])),
            ]
        )
    )
    parts = re.findall(r"[a-z0-9_]+|[\u3400-\u9fff]+", query)
    if not parts:
        return 0.0
    scores = []
    words = re.findall(r"[a-z0-9_]+", text)
    for part in parts:
        if part in text:
            scores.append(1.0)
        elif part.isascii():
            scores.append(max((difflib.SequenceMatcher(None, part, w).ratio() for w in words), default=0))
        else:
            pairs = {part[i:i + 2] for i in range(max(1, len(part) - 1))}
            pair_score = sum(p in text for p in pairs) / max(1, len(pairs))
            fuzzy = 0.0
            for run in re.findall(r"[\u3400-\u9fff]+", text):
                for start in range(max(1, len(run) - len(part) + 1)):
                    window = run[start:start + len(part)]
                    if set(part) & set(window):
                        fuzzy = max(fuzzy, difflib.SequenceMatcher(None, part, window).ratio())
            scores.append(max(pair_score, fuzzy * 0.85))
    score = sum(scores) / len(scores)
    if query in title_zone:
        score += 0.22
    elif query in text:
        score += 0.1
    tags_lower = {normalized(t) for t in (item.get("tags") or [])}
    if "snapshot" in tags_lower and score >= 0.45:
        score += 0.08
    return round(score, 4)


def _extract_ngrams(text: str) -> set:
    norm = normalized(text)
    tokens = set()
    for word in re.findall(r"[a-z0-9_.-]{2,}", norm):
        tokens.add(word)
    for run in re.findall(r"[\u3400-\u9fff]+", norm):
        if len(run) == 1:
            tokens.add(run)
        else:
            for i in range(len(run) - 1):
                tokens.add(run[i:i + 2])
    return tokens


def _dice_similarity(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return (2.0 * len(a & b)) / (len(a) + len(b))


def _entry_body_blob(item: dict) -> str:
    return " ".join(
        [
            str(item.get("summary") or ""),
            _flatten_facts(item.get("facts")),
            " ".join(str(r) for r in (item.get("rules") or [])),
            str(item.get("body") or ""),
        ]
    ).strip()


def entry_similarity(candidate: dict, existing: dict) -> float:
    """Compute [0..1] similarity between a candidate entry and an existing active entry."""
    cand_topic = normalized(candidate.get("topic") or "").strip()
    ex_topic = normalized(existing.get("topic") or "").strip()
    if not cand_topic or not ex_topic:
        return 0.0

    cand_projs = {normalized(p) for p in (candidate.get("projects") or []) if str(p).strip()}
    ex_projs = {normalized(p) for p in (existing.get("projects") or []) if str(p).strip()}
    projects_disjoint = bool(cand_projs and ex_projs and not (cand_projs & ex_projs))
    projects_overlap = bool(cand_projs and ex_projs and (cand_projs & ex_projs))

    if cand_topic == ex_topic:
        return 0.62 if projects_disjoint else 0.98

    cand_topic_ng = _extract_ngrams(cand_topic)
    ex_topic_ng = _extract_ngrams(ex_topic)
    topic_sim = max(
        _dice_similarity(cand_topic_ng, ex_topic_ng),
        difflib.SequenceMatcher(None, cand_topic, ex_topic).ratio(),
    )

    cand_body = _entry_body_blob(candidate)
    ex_body = _entry_body_blob(existing)
    body_sim = _dice_similarity(_extract_ngrams(cand_body), _extract_ngrams(ex_body)) if (cand_body and ex_body) else 0.0

    cand_ents = {normalized(e) for e in (candidate.get("entities") or []) if str(e).strip()}
    ex_ents = {normalized(e) for e in (existing.get("entities") or []) if str(e).strip()}
    ent_sim = _dice_similarity(cand_ents, ex_ents) if (cand_ents and ex_ents) else 0.0

    if cand_ents and ex_ents:
        score = 0.50 * topic_sim + 0.30 * body_sim + 0.20 * ent_sim
    elif cand_body and ex_body:
        score = 0.62 * topic_sim + 0.38 * body_sim
    else:
        score = topic_sim

    if projects_overlap:
        score += 0.06
    elif projects_disjoint:
        score -= 0.12

    return round(max(0.0, min(1.0, score)), 4)


def find_similar_entries(
    candidate: dict,
    existing_items: list,
    *,
    threshold: float = 0.72,
    limit: int = 3,
) -> list:
    """Return top similar active entries that may duplicate or be updated by candidate."""
    matches = []
    for item in existing_items:
        if item.get("superseded_by"):
            continue
        sim = entry_similarity(candidate, item)
        if sim >= threshold:
            entry = {
                "id": item.get("id"),
                "kind": item.get("kind"),
                "topic": item.get("topic"),
                "similarity": sim,
            }
            if item.get("summary"):
                entry["summary"] = item["summary"]
            elif item.get("body"):
                b = str(item["body"]).strip()
                entry["summary"] = b if len(b) <= 140 else b[:137] + "..."
            if item.get("projects"):
                entry["projects"] = item["projects"]
            if item.get("tags"):
                entry["tags"] = item["tags"]
            if item.get("created_at"):
                entry["created_at"] = item["created_at"]
            matches.append(entry)
    matches.sort(key=lambda it: (it["similarity"], str(it.get("created_at") or "")), reverse=True)
    return matches[:max(1, limit)]


def fetch_entries(token: str, base: str, history: bool):
    items = []
    offset = 0
    while True:
        code, payload = http(
            base,
            "GET",
            "/api/entries?limit=500&offset=%d&history=%d" % (offset, 1 if history else 0),
            token=token,
        )
        if code != 200:
            fail(code, payload)
        batch = payload.get("items") or []
        items.extend(batch)
        total = int(payload.get("total") or 0)
        offset += len(batch)
        if not batch or offset >= total:
            break
    return items


def fetch_entries_incremental(token: str, base: str, after_seq: int = 0, history: bool = True) -> dict:
    """Incrementally fetch entries with seq > after_seq; falls back cleanly on older servers."""
    cursor = max(0, int(after_seq))
    collected = []
    latest_seq = cursor
    while True:
        code, payload = http(
            base,
            "GET",
            "/api/entries?after_seq=%d&limit=500&history=%d" % (cursor, 1 if history else 0),
            token=token,
        )
        if code != 200:
            fail(code, payload)
        if "afterSeq" not in payload:
            # Older server (<= v2.6.0) ignored after_seq: fall back to full fetch
            full = fetch_entries(token, base, history=history)
            max_s = max((int(it.get("seq") or 0) for it in full), default=0)
            return {"items": full, "latestSeq": max_s, "incremental": False}
        batch = payload.get("items") or []
        collected.extend(batch)
        latest_seq = max(latest_seq, int(payload.get("latestSeq") or 0))
        next_seq = int(payload.get("nextSeq") or cursor)
        has_more = bool(payload.get("hasMore"))
        if not batch or next_seq <= cursor or not has_more:
            break
        cursor = next_seq
    return {"items": collected, "latestSeq": latest_seq, "incremental": True}


def print_items(items) -> None:
    if not items:
        print("没有找到相关记忆。")
        return
    for item in items:
        score = item.get("score")
        extra = "  匹配=%.2f" % score if isinstance(score, (int, float)) else ""
        tags_lower = {normalized(t) for t in (item.get("tags") or [])}
        snap = " [快照]" if "snapshot" in tags_lower else ""
        print("")
        print("[%s]%s %s%s" % (item.get("kind", "?"), snap, item.get("topic", ""), extra))
        if item.get("projects"):
            print("项目：" + ", ".join(str(p) for p in item["projects"]))
        if item.get("created_at"):
            print("时间：" + str(item["created_at"]))
        if item.get("summary"):
            print("结论：" + str(item["summary"]))
        if isinstance(item.get("facts"), dict) and item["facts"]:
            for k, v in item["facts"].items():
                print("  • %s: %s" % (k, v))
        if item.get("rules"):
            print("约束：" + "；".join(str(r) for r in item["rules"]))
        if item.get("entities"):
            print("实体：" + ", ".join(str(e) for e in item["entities"]))
        if item.get("body"):
            print(item.get("body", ""))
        if item.get("sources"):
            print("来源：" + "; ".join(str(s) for s in item["sources"]))
        if item.get("superseded_by"):
            print("已被替代：" + str(item["superseded_by"]))
    print("")


def emit_json(payload) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def split_list(value):
    return [part.strip() for part in (value or "").split(",") if part.strip()]


# --------------------------------------------------------------------------- commands
def cmd_keygen(args) -> int:
    path = key_file_path(args)
    if path.exists() and not args.force:
        print("密钥文件已存在：%s" % path, file=sys.stderr)
        print("如确实要替换请加 --force（换密钥后旧记忆将无法解密）。", file=sys.stderr)
        return 2
    key = os.urandom(32)
    encoded = base64.b64encode(key).decode("ascii")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(encoded + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    print("已生成加密密钥文件：%s" % path)
    print("密钥（base64，请备份；丢失后无法解密记忆）：")
    print(encoded)
    print("它只保存在本机，永远不会发送到服务器；其它设备复制这个文件即可，网页解密时粘贴同一串密钥。")
    return 0


def recovery_file_path(args=None) -> Path:
    return key_file_path(args).parent / "recovery.txt"


def cmd_recovery_new(args) -> int:
    base = base_url(args)
    token = resolve_token(args, base)
    key = load_key(args)
    code, me = http(base, "GET", "/api/me", token=token)
    if code != 200:
        fail(code, me)
    username = me["user"]["username"]
    recovery_key = os.urandom(32)
    recovery_b64 = base64.b64encode(recovery_key).decode("ascii")
    aad = ("memory-hub:recovery:v1:" + username).encode("utf-8")
    nonce = os.urandom(12)
    ct = aes_gcm_encrypt(recovery_key, nonce, key, aad)
    blob = {
        "v": 1,
        "alg": "AES-256-GCM",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
    }
    code, payload = http(base, "POST", "/api/recovery", {"blob": blob}, token=token)
    if code != 200:
        fail(code, payload)
    path = recovery_file_path(args)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(recovery_b64 + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    print("已设置恢复码：服务器只保存「用恢复码加密的密钥」，没有恢复码无法解开。")
    print("恢复码（请抄到密码管理器 / 纸上 / 另一台设备；不要只放在这台电脑）：")
    print(recovery_b64)
    print("同时写入本机：%s" % path)
    print("以后 key.txt 丢了：在新电脑登录后运行 `memory_cli.py recover`（或网页「用恢复码解锁」）。")
    return 0


def cmd_recover(args) -> int:
    base = base_url(args)
    token = resolve_token(args, base)
    code_text = args.code or os.environ.get("MEMORY_HUB_RECOVERY", "")
    if not code_text and args.recovery_file:
        try:
            code_text = Path(args.recovery_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise SystemExit("读不了恢复码文件：%s" % exc)
    if not code_text:
        fallback = recovery_file_path(args)
        try:
            code_text = fallback.read_text(encoding="utf-8")
        except OSError:
            code_text = ""
    if not code_text:
        raise SystemExit(
            "缺少恢复码：用 --code <恢复码> 或 --recovery-file <文件>，或设置 MEMORY_HUB_RECOVERY；"
            "也可把恢复码放在 %s" % recovery_file_path(args)
        )
    try:
        recovery_key = base64.b64decode(code_text.strip(), validate=True)
    except Exception:
        raise SystemExit("恢复码不是合法 base64")
    if len(recovery_key) != 32:
        raise SystemExit("恢复码必须是 32 字节 base64（44 个字符）")
    code, me = http(base, "GET", "/api/me", token=token)
    if code != 200:
        fail(code, me)
    username = me["user"]["username"]
    code, payload = http(base, "GET", "/api/recovery", token=token)
    if code != 200:
        fail(code, payload)
    blob = payload.get("recovery")
    if not blob:
        raise SystemExit("该账号还没设置恢复码；请在有 key 文件的设备上先运行 `memory_cli.py recovery-new`")
    try:
        nonce = base64.b64decode(blob["nonce"])
        ct = base64.b64decode(blob["ct"])
        plain = aes_gcm_decrypt(recovery_key, nonce, ct, ("memory-hub:recovery:v1:" + username).encode("utf-8"))
    except Exception:
        raise SystemExit("恢复码不对（或恢复码记录损坏），解密失败")
    if len(plain) != 32:
        raise SystemExit("恢复出的密钥长度不对")
    key_b64 = base64.b64encode(plain).decode("ascii")
    path = key_file_path(args)
    if path.exists() and not args.force:
        try:
            existing = path.read_text(encoding="utf-8").strip()
        except OSError:
            existing = ""
        if existing and existing != key_b64:
            raise SystemExit("已有不同的 key 文件（%s）；确认覆盖请加 --force" % path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(key_b64 + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    print("已用恢复码恢复加密密钥并写入：%s" % path)
    print("现在可以正常 latest / search / remember；DSH 插件也会自动读到这把 key。")
    return 0


def cmd_login(args) -> int:
    base = base_url(args)
    username, password = prompt_credentials(args)
    payload = do_login(base, username, password)
    if args.as_json:
        emit_json(payload)
    else:
        user = payload.get("user", {})
        print("已登录：%s%s" % (user.get("username"), "（管理员）" if user.get("isAdmin") else ""))
        print("令牌已保存到：%s" % SESSION_FILE)
        print("过期时间：%s" % payload.get("expiresAt"))
    return 0


def cmd_logout(args) -> int:
    base = base_url(args)
    token = os.environ.get("MEMORY_HUB_TOKEN", "") or load_session(base)
    if token:
        code, payload = http(base, "POST", "/api/logout", token=token)
        if code not in (200, 401):
            fail(code, payload)
    save_session(base, "")
    print("已退出登录。")
    return 0


def cmd_me(args) -> int:
    base = base_url(args)
    token = resolve_token(args, base)
    code, payload = http(base, "GET", "/api/me", token=token)
    if code != 200:
        fail(code, payload)
    if args.as_json:
        emit_json(payload)
        return 0
    user = payload.get("user", {})
    stats = payload.get("stats", {})
    print("用户：%s%s" % (user.get("username"), "（管理员）" if user.get("isAdmin") else ""))
    print("记忆条数：%s" % stats.get("entries"))
    print("服务：%s" % base)
    print("密钥文件：%s（%s）" % (key_file_path(args), "存在" if key_file_path(args).exists() else "不存在"))
    print("恢复码：%s" % ("已设置" if stats.get("hasRecovery") else "未设置（建议运行 `memory_cli.py recovery-new`）"))
    return 0


def cmd_latest(args) -> int:
    base = base_url(args)
    token = resolve_token(args, base)
    key = load_key(args, required=False)
    code, payload = http(base, "GET", "/api/latest?n=%d" % args.limit, token=token)
    if code != 200:
        fail(code, payload)
    try:
        items = [decrypt_item(key, item) for item in (payload.get("items") or [])]
    except DecryptError as exc:
        print("错误：%s" % exc, file=sys.stderr)
        return 1
    if args.as_json:
        emit_json({"items": items})
    else:
        print_items(items)
    return 0


def cmd_search(args) -> int:
    if not args.query.strip():
        print("错误：查询词不能为空", file=sys.stderr)
        return 2
    base = base_url(args)
    token = resolve_token(args, base)
    key = load_key(args, required=False)
    raw_items = fetch_entries(token, base, history=args.history)
    try:
        items = [decrypt_item(key, item) for item in raw_items]
    except DecryptError as exc:
        print("错误：%s" % exc, file=sys.stderr)
        return 1
    if args.project:
        wanted = normalized(args.project)
        items = [
            it for it in items
            if any(normalized(p) == wanted for p in (it.get("projects") or []))
        ]
    scored = []
    for it in items:
        score = relevance(args.query, it)
        if score >= 0.45:
            it = dict(it)
            it["score"] = score
            scored.append(it)
    scored.sort(key=lambda it: (it.get("score", 0), it.get("seq", 0)), reverse=True)
    result = scored[:max(1, min(args.limit, 100))]
    if args.as_json:
        emit_json({"items": result})
    else:
        print_items(result)
    return 0


def cmd_remember(args) -> int:
    if args.kind == "correction" and not args.supersedes:
        print("错误：kind=correction 需要 --supersedes <被纠正记录的 id>", file=sys.stderr)
        return 2
    base = base_url(args)
    token = resolve_token(args, base)
    key = load_key(args)
    sources = split_list(args.sources)
    for value in args.source or []:
        if value and value.strip():
            sources.append(value.strip())
    if not sources:
        sources = ["cli://ai-memory"]
    facts = {}
    for pair in (args.fact or []):
        if "=" in pair:
            k, v = pair.split("=", 1)
            if k.strip() and v.strip():
                facts[k.strip()] = v.strip()
        elif ":" in pair:
            k, v = pair.split(":", 1)
            if k.strip() and v.strip():
                facts[k.strip()] = v.strip()
    try:
        content = build_memory_content(
            topic=args.topic,
            kind=args.kind,
            body=args.body or "",
            summary=args.summary or "",
            facts=facts,
            rules=args.rule or [],
            entities=split_list(args.entities),
            tags=split_list(args.tags),
            projects=split_list(args.projects),
            sources=sources,
        )
    except ValueError as exc:
        print("错误：%s" % exc, file=sys.stderr)
        return 2
    if not args.supersedes and not getattr(args, "force", False):
        raw_items = fetch_entries(token, base, history=False)
        try:
            active_items = [decrypt_item(key, item) for item in raw_items]
        except DecryptError:
            active_items = []
        dups = find_similar_entries(content, active_items)
        if dups:
            res = {
                "ok": False,
                "written": False,
                "duplicateDetected": True,
                "message": "检测到 %d 条高度相似的已有记忆，已暂停重复写入。" % len(dups),
                "candidates": dups,
                "hint": "若要更新旧记忆，请传 --supersedes <id>；若确需保留两条独立记忆，请传 --force。",
            }
            if args.as_json:
                emit_json(res)
            else:
                print(res["message"], file=sys.stderr)
                for c in dups:
                    print("  - [%s] %s (id=%s, 相似度=%.2f)" % (c.get("kind"), c.get("topic"), c.get("id"), c.get("similarity", 0)), file=sys.stderr)
                print(res["hint"], file=sys.stderr)
            return 3
    entry_id = str(uuid.uuid4())
    body = {"id": entry_id, "enc": encrypt_content(key, entry_id, content)}
    if args.supersedes:
        body["supersedes"] = args.supersedes
    code, payload = http(base, "POST", "/api/remember", body, token=token)
    if code != 200:
        fail(code, payload)
    if args.as_json:
        emit_json(payload)
    else:
        print("已写入记忆 id=%s" % payload.get("id"))
        print("hash=%s" % payload.get("hash"))
        if payload.get("warning"):
            print("警告：%s" % payload["warning"])
    return 0


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--base", help="服务地址，默认 https://memory.net.ai/memory")
    common.add_argument("--json", action="store_true", dest="as_json", help="输出原始 JSON")
    common.add_argument("--key-file", dest="key_file", help="本地加密密钥文件，默认 ~/.config/ai-memory/key.txt")

    parser = argparse.ArgumentParser(
        prog="memory_cli.py",
        description="个人记忆库（memory-hub）命令行：本地加密、查询、追加、登录",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", parents=[common], help="生成 32 字节本地加密密钥（不上传）")
    keygen.add_argument("--force", action="store_true", help="覆盖已有密钥文件（旧记忆将无法解密）")
    keygen.set_defaults(func=cmd_keygen)

    rec_new = sub.add_parser(
        "recovery-new", parents=[common],
        help="生成恢复码（用恢复码包裹当前密钥并上传；key.txt 丢了靠它找回）",
    )
    rec_new.set_defaults(func=cmd_recovery_new)

    recover = sub.add_parser("recover", parents=[common], help="用恢复码找回 key.txt（需先 login）")
    recover.add_argument("--code", help="恢复码（base64）")
    recover.add_argument("--recovery-file", dest="recovery_file", help="恢复码文件路径")
    recover.add_argument("--force", action="store_true", help="覆盖已有 key 文件")
    recover.set_defaults(func=cmd_recover)

    login = sub.add_parser("login", parents=[common], help="登录并保存会话令牌（不是加密密钥）")
    login.add_argument("--username")
    login.set_defaults(func=cmd_login)

    logout = sub.add_parser("logout", parents=[common], help="退出登录并删除本地令牌")
    logout.set_defaults(func=cmd_logout)

    me = sub.add_parser("me", parents=[common], help="当前账号信息")
    me.set_defaults(func=cmd_me)

    latest = sub.add_parser("latest", parents=[common], help="最近记忆（本地解密）")
    latest.add_argument("--limit", type=int, default=8)
    latest.set_defaults(func=cmd_latest)

    search = sub.add_parser("search", parents=[common], help="检索记忆（拉取密文后本地解密检索）")
    search.add_argument("query")
    search.add_argument("--limit", type=int, default=8)
    search.add_argument("--project")
    search.add_argument("--history", action="store_true")
    search.set_defaults(func=cmd_search)

    remember = sub.add_parser("remember", parents=[common], help="加密后追加一条高密度记忆")
    remember.add_argument("--topic", required=True)
    remember.add_argument("--kind", required=True, choices=KINDS)
    remember.add_argument("--summary", help="一句话核心结论（推荐，v2 高密度格式）")
    remember.add_argument("--fact", action="append", help="可重复，键值事实 key=value 或 key:value")
    remember.add_argument("--rule", action="append", help="可重复，硬约束或避坑点")
    remember.add_argument("--entities", help="关键实体（逗号分隔）")
    remember.add_argument("--body", default="", help="可选补充正文（未提供 summary/fact/rule 时必填）")
    remember.add_argument("--tags", help="逗号分隔（项目现状快照可加 snapshot）")
    remember.add_argument("--projects", help="逗号分隔")
    remember.add_argument("--sources", help="逗号分隔")
    remember.add_argument("--source", action="append", help="可重复，追加来源")
    remember.add_argument("--supersedes", help="被纠正/迭代记录的 id（correction 必填，snapshot 更新推荐填写）")
    remember.add_argument("--force", action="store_true", help="跳过重复相似度检查并强制写入")
    remember.set_defaults(func=cmd_remember)

    return parser


def main(argv=None) -> int:
    reconfigure_streams()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("已取消。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
