"""Deterministic checkpoint/no-op guards after an agent reviews chat content."""
import copy
import datetime as dt
import hashlib
import json
import re
import unicodedata

import memory
from store_lock import writer

CHECKPOINT = "定时记忆整理检查点"
OWNER = "01a1e742-3542-74b3-b0df-ecaedc0e6451"


def normalize(text):
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text)).strip()


def user_texts(turn):
    return ["\n".join(c.get("text", "") for c in i.get("content", [])
                       if c.get("type") == "text")
            for i in turn.get("items", []) if i.get("type") == "userMessage"]


def prompt_hash(text):
    return hashlib.sha256(normalize(text).encode("utf-8")).hexdigest()


def operational(turn, thread_id, known_prompts, known_hashes=()):
    """Exact trusted run prompts only; never filter a whole thread by topic."""
    texts = [normalize(s) for s in user_texts(turn) if normalize(s)]
    prompts = {normalize(p) for p in known_prompts}
    return not texts or (thread_id == OWNER and all(
        s in prompts or prompt_hash(s) in known_hashes for s in texts))


def key(item):
    return item["source"], item.get("host"), item.get("id", item.get("threadId"))


def latest_checkpoint(root):
    with memory.connect(root) as con:
        row = con.execute("SELECT e.id,e.payload FROM entries e "
                          "WHERE json_extract(e.payload,'$.topic')=? AND NOT EXISTS "
                          "(SELECT 1 FROM entries n WHERE n.supersedes=e.id) "
                          "ORDER BY e.seq DESC LIMIT 1", (CHECKPOINT,)).fetchone()
    if row is None:
        raise ValueError("An initial checkpoint is required")
    return row["id"], json.loads(json.loads(row["payload"])["body"])


def plan(state, windows, known_prompts=()):
    """Each window is a fully fetched delta through a known completed-turn boundary.

    Callers must review returned candidates before committing. Tool errors and
    incomplete pagination must never be supplied as successful windows.
    """
    result = copy.deepcopy(state)
    candidates, ignored, deferred, consumed = [], [], [], []
    for window in windows:
        identity = key(window)
        old = next((t for t in result["threads"] if key(t) == identity), None)
        if old is None:
            old = {"source": identity[0], "host": identity[1], "id": identity[2],
                   "updatedAt": None, "latestCompletedTurnIds": []}
        known = set(old["latestCompletedTurnIds"])
        turns = window["turns"]
        if not window.get("complete"):
            raise ValueError("Incomplete delta window; retain cursor and retry")
        if known and not any(t["id"] in known for t in turns) and not window.get("atEnd"):
            raise ValueError("Known boundary not reached")
        new_completed = []
        pending = []
        previous_pending = result.get("pendingCursors", [])
        pending_ids = {p.get('turnId') for p in previous_pending if key(p)==identity}
        resolved = set()
        crossed_boundary = False
        for turn in turns:
            if turn["id"] in known:
                crossed_boundary = True
            revision = turn.get('stagingRevision')
            revision_key = [*identity, turn['id'], revision]
            late = bool(revision and crossed_boundary and revision_key not in result.get('stagingRevisionHashes', []))
            if turn['id'] in known and not late:
                if turn.get('status')=='completed':resolved.add(turn['id'])
                continue
            if crossed_boundary and turn['id'] not in pending_ids and not late:
                continue
            if operational(turn, identity[2], known_prompts, state.get("operationalPromptHashes", [])):
                ignored.append(turn["id"])
                resolved.add(turn['id'])
                continue
            if turn["status"] != "completed":
                deferred.append(turn["id"])
                pending.append({"source": identity[0], "host": identity[1],
                                "threadId": identity[2], "turnId": turn["id"],
                                "cursor": None, "reason": "等待turn完成后核实"})
                continue
            candidates.append({"source": identity[0], "host": identity[1],
                               "threadId": identity[2], "turnId": turn["id"]})
            resolved.add(turn['id'])
            if revision and revision_key not in result.get('stagingRevisionHashes',[]):
                result['stagingRevisionHashes']=(result.get('stagingRevisionHashes',[])+[revision_key])[-128:]
            if not late:
                new_completed.append(turn["id"])
        # A fetch error is raised before this point, so other sources stay intact.
        observed_pending = {p['turnId'] for p in pending}
        updated_pending = [p for p in previous_pending if key(p) != identity or
                           (p.get('turnId') not in resolved and p.get('turnId') not in observed_pending)] + pending
        result["pendingCursors"] = updated_pending
        if new_completed:
            newer = dict(old)
            newer["latestCompletedTurnIds"] = list(dict.fromkeys(
                new_completed + old["latestCompletedTurnIds"]))[:64]
            newer["updatedAt"] = window.get("updatedAt")
            result["threads"] = [t for t in result["threads"] if key(t) != identity] + [newer]
            consumed.extend(new_completed)
    # Time, ordering and a scheduler's own updatedAt must not manufacture progress.
    def comparable(value):
        value = copy.deepcopy(value)
        value.pop("checkedAt", None)
        value["threads"] = sorted(value["threads"], key=lambda t: str(key(t)))
        value["pendingCursors"] = sorted(value.get("pendingCursors", []),
                                         key=lambda p: (str(key(p)), p.get("turnId", "")))
        return value
    changed = comparable(result) != comparable(state)
    return {"state": result, "changed": changed, "candidates": candidates,
            "ignored": ignored, "deferred": deferred, "consumed": consumed}


@writer
def commit(root, checkpoint_id, reviewed_plan, additions, sources):
    """Only call after semantic review; exact duplicates are additionally guarded."""
    if not memory.verify(root)["ok"]:
        raise ValueError("Store verification failed before commit")
    current_id, _ = latest_checkpoint(root)
    if current_id != checkpoint_id:
        raise ValueError("Checkpoint changed; re-plan instead of advancing stale state")
    with memory.connect(root) as con:
        existing = [json.loads(r[0]) for r in con.execute("SELECT payload FROM entries")]
    def signature(item):
        return (normalize(item["topic"]), normalize(item["body"]), item["kind"], item.get("supersedes"))
    signatures = {signature(e) for e in existing}
    saved, duplicates = [], 0
    for item in additions:
        if item["topic"] == CHECKPOINT:
            raise ValueError("Checkpoint must be produced by the checkpoint guard")
        fingerprint = signature(item)
        if fingerprint in signatures:
            duplicates += 1
            continue
        if not reviewed_plan["candidates"]:
            raise ValueError("No reviewed user turn permits new knowledge; operational-only run")
        result = memory.append(root, item)
        if result["warning"]:
            raise RuntimeError(result)
        saved.append(result["id"])
        signatures.add(fingerprint)
    if not memory.verify(root)["ok"]:
        raise ValueError("Do not advance checkpoint after failed verification")
    new_id = checkpoint_id
    if reviewed_plan["changed"]:
        state = copy.deepcopy(reviewed_plan["state"])
        state["checkedAt"] = dt.datetime.now(dt.timezone.utc).isoformat()
        record = dict(topic=CHECKPOINT, body=memory.canonical(state), kind="progress",
                      tags=["scheduler-checkpoint"], projects=[], sources=sources,
                      supersedes=checkpoint_id, assets=[])
        result = memory.append(root, record)
        if result["warning"]:
            raise RuntimeError(result)
        new_id = result["id"]
    if not memory.verify(root)["ok"]:
        raise ValueError("Final store verification failed")
    return {"knowledgeAdded": len(saved), "duplicateSkipped": duplicates,
            "checkpointAdded": int(new_id != checkpoint_id), "checkpointId": new_id,"memoryIds":saved}
