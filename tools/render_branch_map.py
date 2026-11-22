"""从分支清单生成可在本机离线打开的两端对照图。"""
import argparse
import json
from pathlib import Path


def render(inventory, output):
    data = json.loads(inventory.read_text(encoding="utf-8-sig"))
    if not data["matrix"] or not data["files"]:
        raise ValueError("输入缺少分支或跨端对照")
    slim = {"matrix": [{k: v for k, v in row.items() if k != "archive"} for row in data["matrix"]],
            "files": [], "revision": data["app_revision"], "outcomes": data["kind_outcomes"]}
    for file in data["files"]:
        sites = [[row["line"], row["column"], row["kind"], row["owner"], row.get("jvm_line"), row["snippet"],
                  row.get("scope", file["scope"])]
                 for row in file["branches"]]
        if sites:
            slim["files"].append([file["side"], file["path"], sites])
    payload = json.dumps(slim, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    template = Path(__file__).with_name("branch_map.html").read_text(encoding="utf8")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(template.replace("__INVENTORY_JSON__", payload), encoding="utf8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    render(args.inventory, args.output)
