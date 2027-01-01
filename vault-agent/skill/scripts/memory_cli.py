"""Vault Agent adapter. No login, credential files or fallback."""
import argparse
import json
from pathlib import Path
import subprocess
import sys


def request(argv):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    ops = parser.add_subparsers(dest="action", required=True)
    for action in ("verify", "latest", "search", "remember"):
        op = ops.add_parser(action, allow_abbrev=False)
        op.add_argument("--json", action="store_true")
        if action in ("latest", "search"):
            op.add_argument("--limit", type=int, default=8)
        if action == "search":
            op.add_argument("query")
            op.add_argument("--project")
            op.add_argument("--history", action="store_true")
        if action == "remember":
            for name in ("topic", "body", "kind"):
                op.add_argument("--" + name, required=True)
            for name in ("tags", "projects", "sources"):
                op.add_argument("--" + name, default="")
            op.add_argument("--source", action="append", default=[])
            op.add_argument("--supersedes")
    data = vars(parser.parse_args(argv))
    data.pop("json")
    if data["action"] == "remember":
        content = {k: data.pop(k) for k in ("topic", "body", "kind")}
        for name in ("tags", "projects", "sources"):
            content[name] = [x.strip() for x in data.pop(name).split(",") if x.strip()]
        content["sources"].extend(data.pop("source"))
        data["content"] = content
    return data


def main():
    data = request(sys.argv[1:])
    exe = Path(__file__).resolve().parents[1] / "agent" / "VaultAgent.exe"
    if not exe.is_file():
        sys.exit("Vault Agent 未安装，已停止。")
    proc = subprocess.run([str(exe), "request"], input=json.dumps(data).encode(),
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=exe.parent)
    if proc.returncode:
        sys.exit({1: "用户取消。", 3: "请先完成只读验证。", 4: "操作未确认，请检查本机提示。", 5: "另有授权请求正在处理。"}
                 .get(proc.returncode, "请求无效或代理不可用。"))
    result = json.loads(proc.stdout)
    if data["action"] in ("search", "latest"):
        result = {"items": [dict(x["content"], id=x["id"], created_at=x["created_at"])
                            for x in result["items"]]}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()

