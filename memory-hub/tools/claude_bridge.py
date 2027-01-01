"""Claude <-> shared memory bridge.

Lets a Claude (desktop-agent) session read from and write to the SAME shared
memory library that Codex uses, via the project's own official tools
(memory.py / staging.py). No separate Claude-only store is created.

Design notes
------------
* Paths are resolved from THIS file's location, so the bridge works no matter
  what mount prefix the current session uses (the Linux sandbox mounts D: under
  a per-session path). ROOT = the Memory dir (this file's parent.parent),
  TOOLS = the tools dir (this file's parent). Both can be overridden with
  --root / env if ever needed.
* All real writes go through the official CLIs so the hash chain, append-only
  triggers, backups, search index and store_lock all behave exactly as when
  Codex writes. Concurrency between Codex and Claude is the human's
  responsibility (they serialize who writes when); this bridge does not try to
  cross-lock the two OS lock domains.
* Durable (long-term) conclusions are normally produced by the existing 13/21
  automation that distills the staging layer. `consolidate` is only for when
  the user explicitly asks to write a durable conclusion right now.

Commands
--------
  recall   <topic> [<topic> ...] [--session S] [--limit N] [--project P]
           Search the long-term library for each topic and recover the latest
           task narrative for the Claude session. Prints a compact context
           block (JSON).

  checkpoint  [--file F | stdin] [--session S] [--turn T]
           Write a staging `state` checkpoint capturing the task narrative.
           Required JSON keys: goal, agreements, completed, pending,
           verification. Optional: taskId (groups updates of one task).

  consolidate [--file F | stdin] [--session S]
           Append a distilled durable conclusion to the long-term library via
           the official memory.py append. JSON keys: topic, body, kind
           (fact|decision|preference|progress|hypothesis|correction) and
           optional tags/projects/sources/supersedes/assets. A provenance tag
           `src:claude` is added automatically if absent.

  verify   Run memory.py verify + staging.py verify and report.
"""
import argparse
import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
TOOLS = HERE.parent
DEFAULT_ROOT = TOOLS.parent          # the Memory/ directory
DEFAULT_SESSION = "claude-shared"    # override with --session "claude:<project>"


def run_tool(tool, root, args, stdin_text=None):
    """Invoke an official memory tool CLI and return (returncode, stdout, stderr)."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(TOOLS) + os.pathsep + env.get("PYTHONPATH", "")
    cmd = [sys.executable, str(TOOLS / tool), "--root", str(root)] + args
    proc = subprocess.run(
        cmd, input=stdin_text, capture_output=True, text=True, env=env, cwd=str(TOOLS)
    )
    return proc.returncode, proc.stdout, proc.stderr


def now_turn():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def load_input(path):
    raw = sys.stdin.read() if (path in (None, "-")) else Path(path).read_text(encoding="utf-8-sig")
    return json.loads(raw)


def cmd_recall(args):
    root = args.root
    out = {"session": args.session, "longterm": [], "recovered": None}
    seen = set()
    for topic in args.topic:
        extra = ["--project", args.project] if args.project else []
        rc, so, se = run_tool("memory.py", root,
                              ["search", topic, "--json", "--limit", str(args.limit)] + extra)
        if rc != 0:
            out.setdefault("errors", []).append({"topic": topic, "stderr": se.strip()})
            continue
        try:
            hits = json.loads(so) if so.strip() else []
        except json.JSONDecodeError:
            hits = []
        for h in hits:
            if h.get("id") in seen:
                continue
            seen.add(h.get("id"))
            out["longterm"].append({
                "id": h.get("id"), "kind": h.get("kind"), "topic": h.get("topic"),
                "body": h.get("body"), "projects": h.get("projects", []),
                "tags": h.get("tags", []), "created_at": h.get("created_at"),
                "matched": topic, "score": h.get("score"),
            })
    rc, so, se = run_tool("staging.py", root, ["recover", "--session", args.session])
    if rc == 0 and so.strip():
        try:
            out["recovered"] = json.loads(so)
        except json.JSONDecodeError:
            out["recovered"] = {"raw": so.strip()}
    else:
        out["recovered"] = {"error": se.strip()}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_checkpoint(args):
    data = load_input(args.file)
    required = {"goal", "agreements", "completed", "pending", "verification"}
    missing = required - data.keys()
    if missing:
        print("错误：checkpoint 缺少字段 " + ",".join(sorted(missing)), file=sys.stderr)
        return 1
    turn = args.turn or now_turn()
    rc, so, se = run_tool("staging.py", args.root,
                          ["state", "--session", args.session, "--turn", turn],
                          stdin_text=json.dumps(data, ensure_ascii=False))
    if rc != 0:
        print(se.strip() or "staging state 写入失败", file=sys.stderr)
        return rc
    res = json.loads(so) if so.strip() else {}
    res.update({"session": args.session, "turn": turn, "taskId": data.get("taskId")})
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_consolidate(args):
    data = load_input(args.file)
    tags = list(data.get("tags", []))
    if "src:claude" not in tags:
        tags.append("src:claude")
    data["tags"] = tags
    rc, so, se = run_tool("memory.py", args.root, ["append", "--input", "-"],
                          stdin_text=json.dumps(data, ensure_ascii=False))
    if rc != 0:
        print(se.strip() or "memory append 失败", file=sys.stderr)
        return rc
    print(so.strip())
    return 0


def cmd_verify(args):
    report = {}
    rc1, so1, se1 = run_tool("memory.py", args.root, ["verify"])
    report["longterm"] = (so1.strip() or se1.strip())
    rc2, so2, se2 = run_tool("staging.py", args.root, ["verify"])
    report["staging"] = (so2.strip() or se2.strip())
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if (rc1 == 0 and rc2 == 0) else 1


def build_parser():
    p = argparse.ArgumentParser(description="Claude <-> shared memory bridge")
    p.add_argument("--root", type=Path, default=DEFAULT_ROOT,
                   help="Memory root dir (default: auto-resolved from this file)")
    p.add_argument("--session", default=DEFAULT_SESSION,
                   help='staging session id, e.g. "claude:<project>"')
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("recall")
    r.add_argument("topic", nargs="+")
    r.add_argument("--limit", type=int, default=5)
    r.add_argument("--project", default=None)
    r.set_defaults(func=cmd_recall)

    c = sub.add_parser("checkpoint")
    c.add_argument("--file", default="-")
    c.add_argument("--turn", default=None)
    c.set_defaults(func=cmd_checkpoint)

    co = sub.add_parser("consolidate")
    co.add_argument("--file", default="-")
    co.set_defaults(func=cmd_consolidate)

    v = sub.add_parser("verify")
    v.set_defaults(func=cmd_verify)
    return p


def main():
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
