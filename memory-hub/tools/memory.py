"""Local append-only memory store and read-only fuzzy search UI (stdlib only)."""
import argparse
import datetime as dt
import difflib
import hashlib
import json
import mimetypes
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import unicodedata
import uuid
from store_lock import writer

ROOT = Path(r"D:\Workspace\Memory")
KINDS = {"fact", "decision", "preference", "progress", "hypothesis", "correction"}


class ClosingConnection(sqlite3.Connection):
    def __exit__(self, *args):
        try:
            return super().__exit__(*args)
        finally:
            self.close()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def file_hash(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def normalized(text):
    return unicodedata.normalize("NFKC", text).casefold()


def tokens(text):
    """Index CJK unigrams/bigrams and Latin words/trigrams for typo candidates."""
    out = set()
    for word in re.findall(r"[a-z0-9_]+|[\u3400-\u9fff]+", normalized(text)):
        if re.fullmatch(r"[\u3400-\u9fff]+", word):
            out.update(word)
            out.update(word[i:i + 2] for i in range(len(word) - 1))
        else:
            out.add(word)
            if len(word) >= 3:
                out.update("z" + word[i:i + 3] for i in range(len(word) - 2))
    return sorted(out)


def connect(root, write=False):
    root = Path(root).resolve()
    if write:
        root.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(root / "memory.sqlite3", timeout=20, factory=ClosingConnection)
    else:
        con = sqlite3.connect((root / "memory.sqlite3").as_uri() + "?mode=ro", uri=True, factory=ClosingConnection)
        con.execute("PRAGMA query_only=ON")
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


def initialize(root):
    with connect(root, True) as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS entries (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT NOT NULL UNIQUE,
            payload TEXT NOT NULL,
            supersedes TEXT,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL UNIQUE
        );
        CREATE UNIQUE INDEX IF NOT EXISTS one_successor ON entries(supersedes)
            WHERE supersedes IS NOT NULL;
        CREATE TRIGGER IF NOT EXISTS entries_no_update BEFORE UPDATE ON entries
            BEGIN SELECT RAISE(ABORT, 'memory records are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS entries_no_delete BEFORE DELETE ON entries
            BEGIN SELECT RAISE(ABORT, 'memory records are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS entries_no_replace BEFORE INSERT ON entries
            WHEN EXISTS(SELECT 1 FROM entries WHERE id=NEW.id OR seq=NEW.seq OR hash=NEW.hash)
            BEGIN SELECT RAISE(ABORT, 'existing memory records cannot be replaced'); END;
        CREATE VIRTUAL TABLE IF NOT EXISTS search_index USING fts5(terms);
        CREATE TABLE IF NOT EXISTS retired_links(id TEXT PRIMARY KEY, hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS generation(info TEXT NOT NULL);
        PRAGMA user_version=1;
        """)
    for folder in ("Assets", "Backups"):
        (Path(root) / folder).mkdir(exist_ok=True)


@writer
def snapshot(root, label):
    folder = Path(root) / "Backups"
    folder.mkdir(exist_ok=True)
    target = folder / (label + ".sqlite3")
    if target.exists():
        raise ValueError("Backup already exists")
    with connect(root) as source, sqlite3.connect(target, factory=ClosingConnection) as dest:
        source.backup(dest)
    return str(target)


def validate_input(data):
    if not isinstance(data, dict):
        raise ValueError("Input must be an object")
    allowed = {"topic", "body", "kind", "tags", "projects", "sources", "supersedes", "assets"}
    if set(data) - allowed:
        raise ValueError("Unknown input fields: " + ", ".join(sorted(set(data) - allowed)))
    for field in ("topic", "body", "kind"):
        if not isinstance(data.get(field), str) or not data[field].strip():
            raise ValueError(field + " must be a nonempty string")
    if data["kind"] not in KINDS:
        raise ValueError("Unknown kind")
    for field in ("tags", "projects", "sources", "assets"):
        values = data.get(field, [])
        if not isinstance(values, list) or any(not isinstance(v, str) or not v.strip() for v in values):
            raise ValueError(field + " must be a list of nonempty strings")
    if not data.get("sources"):
        raise ValueError("At least one source is required")
    if data.get("supersedes") is not None and not isinstance(data["supersedes"], str):
        raise ValueError("supersedes must be an entry ID")
    if data["kind"] == "correction" and not data.get("supersedes"):
        raise ValueError("A correction must identify the record it supersedes")


def import_asset(root, source):
    source = Path(source).resolve(strict=True)
    if not source.is_file():
        raise ValueError("Asset must be a file")
    sha = file_hash(source)
    suffix = source.suffix.lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,12}", suffix):
        suffix = ".bin"
    relative = Path("Assets") / sha[:2] / (sha + suffix)
    target = Path(root) / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        try:
            with source.open("rb") as src, target.open("xb") as dest:
                shutil.copyfileobj(src, dest)
        except FileExistsError:
            pass
    if file_hash(target) != sha:
        raise ValueError("Asset hash mismatch")
    return {"path": relative.as_posix(), "sha256": sha, "name": source.name,
            "bytes": source.stat().st_size, "media_type": mimetypes.guess_type(source.name)[0]}


@writer
def append(root, data):
    validate_input(data)
    import retention
    retention.check_capacity(root, assets=data.get('assets', []))
    with connect(root, True) as con:
        con.execute("BEGIN IMMEDIATE")
        parent = data.get("supersedes")
        if parent:
            if not con.execute("SELECT 1 FROM entries WHERE id=?", (parent,)).fetchone():
                raise ValueError("Superseded record does not exist")
            if con.execute("SELECT 1 FROM entries WHERE supersedes=?", (parent,)).fetchone():
                raise ValueError("Record already superseded; correct its latest successor")
        last = con.execute("SELECT hash FROM entries ORDER BY seq DESC LIMIT 1").fetchone()
        payload = {"id": str(uuid.uuid4()), "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                   "kind": data["kind"], "topic": data["topic"].strip(), "body": data["body"].strip(),
                   "tags": data.get("tags", []), "projects": data.get("projects", []),
                   "sources": data["sources"], "supersedes": parent,
                   "assets": [import_asset(root, p) for p in data.get("assets", [])]}
        prev = last["hash"] if last else "0" * 64
        sha = digest({"prev_hash": prev, "payload": payload})
        result = con.execute("INSERT INTO entries(id,payload,supersedes,prev_hash,hash) VALUES(?,?,?,?,?)",
                             (payload["id"], canonical(payload), parent, prev, sha))
        searchable = " ".join([payload["topic"], payload["body"], *payload["tags"], *payload["projects"]])
        con.execute("INSERT INTO search_index(rowid,terms) VALUES(?,?)",
                    (result.lastrowid, " ".join(tokens(searchable))))
    try:
        backup = snapshot(root, f"after-{sha}")
        warning = None
    except (OSError, sqlite3.Error, ValueError) as exc:
        backup, warning = None, "Record committed, but backup failed: " + str(exc)
    return {"id": payload["id"], "hash": sha, "backup": backup, "warning": warning}


def unpack(row):
    item = json.loads(row["payload"])
    item["seq"] = row["seq"]
    item["hash"] = row["hash"]
    return item


def get_record(root, entry_id):
    with connect(root) as con:
        row = con.execute("SELECT * FROM entries WHERE id=?", (entry_id,)).fetchone()
        if row is None:
            raise ValueError("Record not found")
        item = unpack(row)
        successor = con.execute("SELECT id FROM entries WHERE supersedes=?", (entry_id,)).fetchone()
        item["superseded_by"] = successor["id"] if successor else None
        return item


def relevance(query, item):
    query = normalized(query).strip()
    title = normalized(item["topic"] + " " + " ".join(item["tags"]))
    text = normalized(" ".join([title, item["body"], *item["projects"]]))
    parts = re.findall(r"[a-z0-9_]+|[\u3400-\u9fff]+", query)
    if not parts:
        return 0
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
            # Local windows avoid comparing a short query with an entire document.
            fuzzy = 0.0
            for run in re.findall(r"[\u3400-\u9fff]+", text):
                for start in range(max(1, len(run) - len(part) + 1)):
                    window = run[start:start + len(part)]
                    if set(part) & set(window):
                        fuzzy = max(fuzzy, difflib.SequenceMatcher(None, part, window).ratio())
            scores.append(max(pair_score, fuzzy * 0.85))
    score = sum(scores) / len(scores)
    if query in title:
        score += 0.2
    elif query in text:
        score += 0.1
    return round(score, 4)


def search(root, query, limit=10, history=False, project=None):
    query = query.strip()
    if not query:
        raise ValueError("Search query cannot be empty")
    limit = min(max(limit, 1), 100)
    terms = tokens(query)
    import retention
    lifecycle = retention.visibility_filter(root) if not history else lambda item: True
    with connect(root) as con:
        active = "" if history else " AND NOT EXISTS(SELECT 1 FROM entries n WHERE n.supersedes=e.id)"
        if not history:
            con.create_function('memory_visible',1,lambda payload:int(bool(lifecycle(json.loads(payload)))))
            active += ' AND memory_visible(e.payload)=1'
        if project:
            con.create_function('memory_project',1,lambda payload:int(normalized(project) in [normalized(p) for p in json.loads(payload)['projects']]))
            active += ' AND memory_project(e.payload)=1'
        # First use the index. A bounded recent fallback covers short spelling errors.
        rows = []
        if terms:
            match = " OR ".join('"' + t.replace('"', '""') + '"' for t in terms[:128])
            rows = con.execute("SELECT e.* FROM search_index JOIN entries e ON e.seq=search_index.rowid "
                               "WHERE search_index MATCH ?" + active +
                               " ORDER BY bm25(search_index) LIMIT 400", (match,)).fetchall()
        if len(rows) < 50:
            extra = con.execute("SELECT e.* FROM entries e WHERE 1=1" + active +
                                " ORDER BY seq DESC LIMIT 1000").fetchall()
            rows = list({r["id"]: r for r in rows + extra}.values())
        results = []
        for row in rows:
            item = unpack(row)
            if project and normalized(project) not in [normalized(p) for p in item["projects"]]:
                continue
            score = relevance(query, item)
            if score >= 0.45:
                item["score"] = score
                successor = con.execute("SELECT id FROM entries WHERE supersedes=?", (item["id"],)).fetchone()
                item["superseded_by"] = successor["id"] if successor else None
                results.append(item)
        return sorted(results, key=lambda x: (x["score"], x["seq"]), reverse=True)[:limit]


def verify(root):
    issues = []
    with connect(root) as con:
        integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            issues.append(integrity)
        for row in con.execute("PRAGMA foreign_key_check"):
            issues.append("Foreign key violation: " + str(tuple(row)))
        previous = "0" * 64
        count = 0
        for row in con.execute("SELECT * FROM entries ORDER BY seq"):
            count += 1
            payload = json.loads(row["payload"])
            if payload["id"] != row["id"] or payload["supersedes"] != row["supersedes"]:
                issues.append("Identity mismatch: " + row["id"])
            if row["prev_hash"] != previous or digest({"prev_hash": previous, "payload": payload}) != row["hash"]:
                issues.append("Hash chain mismatch: " + row["id"])
            previous = row["hash"]
            text = " ".join([payload["topic"], payload["body"], *payload["tags"], *payload["projects"]])
            index = con.execute("SELECT terms FROM search_index WHERE rowid=?", (row["seq"],)).fetchone()
            if index is None or index[0] != " ".join(tokens(text)):
                issues.append("Search index mismatch: " + row["id"])
            for asset in payload["assets"]:
                target = (Path(root) / asset["path"]).resolve()
                if not target.is_relative_to(Path(root).resolve()) or not target.is_file() or file_hash(target) != asset["sha256"]:
                    issues.append("Missing or changed asset: " + asset["path"])
        if con.execute("SELECT count(*) FROM search_index").fetchone()[0] != count:
            issues.append("Search index row count mismatch")
        expected = {"entries_no_update", "entries_no_delete", "entries_no_replace"}
        present = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        if not expected <= present:
            issues.append("Append-only guard missing")
        if con.execute("SELECT 1 FROM sqlite_master WHERE name='retired_links'").fetchone():
            for row in con.execute('SELECT id,supersedes FROM entries WHERE supersedes IS NOT NULL'):
                if not con.execute('SELECT 1 FROM entries WHERE id=? UNION ALL SELECT 1 FROM retired_links WHERE id=?',
                                   (row['supersedes'], row['supersedes'])).fetchone():
                    issues.append('Unresolved supersedes: ' + row['id'])
    return {"ok": not issues, "entries": count, "head_hash": previous, "issues": issues,
            "scope": "Current database, index and assets; full history rewrite/truncation requires comparison with an independent backup."}


def print_results(items):
    if not items:
        print("未找到相关记忆。可尝试同义词、主题或项目标签。")
    for item in items:
        print(f"\n[{item['id']}] {item['topic']}  匹配={item['score']:.2f}")
        print(f"类型={item['kind']}  项目={', '.join(item['projects']) or '通用'}  时间={item['created_at']}")
        print(item["body"])
        print("来源：" + "; ".join(item["sources"]))
        if item.get("superseded_by"):
            print("已被替代：" + item["superseded_by"])


def gui(root):
    import tkinter as tk
    from tkinter import ttk, messagebox
    window = tk.Tk()
    window.title("记忆查询 · 只读")
    window.geometry("1080x720")
    window.minsize(760, 500)
    top = ttk.Frame(window, padding=12)
    top.pack(fill="x")
    ttk.Label(top, text="关键词 / 近似拼写：").pack(side="left")
    query = ttk.Entry(top, width=44)
    query.pack(side="left", fill="x", expand=True, padx=6)
    history = tk.BooleanVar(value=False)
    ttk.Checkbutton(top, text="包含历史版本", variable=history).pack(side="left", padx=8)
    status = tk.StringVar(value="跨项目搜索；选择结果查看来源、附件及替代关系。")
    results = []
    pane = ttk.Panedwindow(window, orient="vertical")
    pane.pack(fill="both", expand=True, padx=12)
    listing = ttk.Frame(pane)
    tree = ttk.Treeview(listing, columns=("topic", "kind", "projects", "score"), show="headings", height=9)
    for key, label, width in (("topic", "主题", 520), ("kind", "类型", 90), ("projects", "项目", 240), ("score", "匹配", 70)):
        tree.heading(key, text=label)
        tree.column(key, width=width)
    scrollbar = ttk.Scrollbar(listing, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=scrollbar.set)
    tree.pack(side="left", fill="both", expand=True)
    scrollbar.pack(side="right", fill="y")
    pane.add(listing, weight=1)
    from tkinter.scrolledtext import ScrolledText
    detail = ScrolledText(pane, wrap="word", font=("Microsoft YaHei UI", 11))
    detail.configure(state="disabled")
    pane.add(detail, weight=2)

    def show_selected(event=None):
        selected = tree.selection()
        if not selected:
            return
        item = results[int(selected[0])]
        content = (f"{item['topic']}\nID：{item['id']}\n时间：{item['created_at']}\n"
                   f"标签：{', '.join(item['tags'])}\n项目：{', '.join(item['projects']) or '通用'}\n\n"
                   + item['body'] + "\n\n来源：\n" + "\n".join(item['sources']) +
                   f"\n\n替代记录：{item['supersedes'] or '无'}\n被替代为：{item.get('superseded_by') or '无'}")
        for asset in item["assets"]:
            content += "\n附件：" + str(Path(root) / asset["path"])
        detail.configure(state="normal")
        detail.delete("1.0", "end")
        detail.insert("1.0", content)
        detail.configure(state="disabled")

    def run_search(event=None):
        try:
            found = search(root, query.get(), limit=50, history=history.get())
        except (ValueError, sqlite3.Error, OSError) as exc:
            messagebox.showerror("查询失败", str(exc))
            return
        results[:] = found
        tree.delete(*tree.get_children())
        detail.configure(state="normal")
        detail.delete("1.0", "end")
        detail.configure(state="disabled")
        for i, item in enumerate(found):
            tree.insert("", "end", iid=str(i), values=(item['topic'], item['kind'], ', '.join(item['projects']) or '通用', item['score']))
        status.set(f"找到 {len(found)} 条结果（最多 50 条）；相似度排序不代表事实可信度。")
        if found:
            tree.selection_set("0")
            show_selected()

    ttk.Button(top, text="查询", command=run_search).pack(side="left")
    ttk.Label(window, textvariable=status, padding=12).pack(fill="x")
    tree.bind("<<TreeviewSelect>>", show_selected)
    query.bind("<Return>", run_search)
    query.focus_set()
    window.mainloop()


def main():
    parser = argparse.ArgumentParser(description="只追加记忆库：查询、追加、校验；不提供修改或删除。")
    parser.add_argument("--root", type=Path, default=ROOT)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    adding = commands.add_parser("append")
    adding.add_argument("--input", required=True, help="JSON file, or - for stdin")
    querying = commands.add_parser("search")
    querying.add_argument("query")
    querying.add_argument("--limit", type=int, default=10)
    querying.add_argument("--history", action="store_true")
    querying.add_argument("--project")
    querying.add_argument("--json", action="store_true")
    showing = commands.add_parser("show")
    showing.add_argument("id")
    commands.add_parser("verify")
    commands.add_parser("backup")
    commands.add_parser("gui")
    args = parser.parse_args()
    try:
        if args.command == "init":
            initialize(args.root)
            result = {"database": str(args.root / "memory.sqlite3"), "initialized": True}
        elif args.command == "append":
            raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8-sig")
            result = append(args.root, json.loads(raw))
        elif args.command == "search":
            result = search(args.root, args.query, args.limit, args.history, args.project)
            if not args.json:
                print_results(result)
                return 0
        elif args.command == "show":
            result = get_record(args.root, args.id)
        elif args.command == "verify":
            result = verify(args.root)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["ok"] else 1
        elif args.command == "backup":
            result = {"backup": snapshot(args.root, "manual-" + uuid.uuid4().hex)}
        elif args.command == "gui":
            gui(args.root)
            return 0
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (ValueError, OSError, sqlite3.Error, KeyError) as exc:
        print("错误：" + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
