"""从已通过的本轮报告摘录复核数据，不收录包体、设备地址、签名或本机路径。"""
import hashlib
import json
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]


def main():
    acceptance_path = PROJECT / "out/acceptance.json"
    media_path = PROJECT / "out/media.json"
    checked = json.loads(acceptance_path.read_bytes())
    media = json.loads(media_path.read_bytes())
    if not checked["verification"]["passed"] or media["missing_callback_gate"] != "NO_INVITATION":
        raise ValueError("不能归档未通过的实验")
    versions = {}
    for version, runs in checked["runs"].items():
        versions[version] = []
        for name, row in runs.items():
            dm = row["device_manager"] or {}
            versions[version].append({
                "case": name, "role": dm.get("role_selected"),
                "outcome": dm.get("outcome") or row["auto_candidate"]["decision"],
                "cafe": row["bluetooth"]["cafe_queries"], "channel": row["bluetooth"]["channel"],
                "http": row["control"]["http_status"], "receipts": row["phone"]["mailbox_receipts"],
            })
    sources = {name: source["sha256"] for name, source in checked["observations"]["sources"].items()}
    report = {
        "started_utc": checked["started_utc"],
        "raw_report_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                              for path in (acceptance_path, media_path)},
        "verification": checked["verification"], "cases": versions, "sample_sha256": sources,
        "phone": checked["phone_component"], "v17_comparison": checked["holdout"],
        "media_revision": media["revision"], "media_cases": media["cases"],
    }
    (PROJECT / "docs/219-验收数据.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
