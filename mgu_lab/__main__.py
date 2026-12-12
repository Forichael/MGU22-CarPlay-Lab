import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from .captures import read_observations
from .acceptance import sdp_reference, verify
from .phone import production_phone
from .scenarios import VERSIONS, Visit, compare_holdout, consecutive, matrix, run_visit
from .search import exit_search


def main():
    workspace = Path(__file__).resolve().parents[2]
    p = argparse.ArgumentParser(description="MGU22 双固件独立返车台架")
    p.add_argument("action", choices=("acceptance", "visit", "captures"))
    p.add_argument("--firmware-root", type=Path, default=Path(os.getenv("MGU_FIRMWARE_ROOT",
                   workspace / "carplay-research/firmware-analysis/20261120-psdz-ivi")))
    p.add_argument("--app", type=Path, help="默认使用相邻的 AnyCar，145a 使用独立的历史工作树")
    p.add_argument("--app-profile", choices=("auto", "145a", "mainline"), default="auto")
    p.add_argument("--docs", type=Path, default=Path(os.getenv("MGU_DOCS", workspace / "docs")))
    p.add_argument("--tshark", type=Path, default=Path(os.getenv("MGU_TSHARK", r"D:\Program Files\Wireshark\tshark.exe")))
    p.add_argument("--out", type=Path)
    p.add_argument("--version", choices=VERSIONS, default=VERSIONS[0])
    p.add_argument("--end", choices=("manual", "lock"), default="lock")
    p.add_argument("--trigger", choices=("auto", "list"), default="list")
    p.add_argument("--callback", choices=("idle", "early", "missing"), default="missing")
    p.add_argument("--reload-record", action="store_true")
    args = p.parse_args()
    report = {"format": 1, "started_utc": datetime.now(timezone.utc).isoformat()}
    if args.action != "captures":
        app = args.app or workspace / ("HyperCarBridge-145A" if args.app_profile == "145a" else "AnyCar")
        with production_phone(app, check_samples=args.action == "acceptance",
                              profile=args.app_profile, tshark=args.tshark) as (phone, manifest):
            report["phone_component"] = manifest
            if args.action == "visit":
                case = Visit(args.end, args.trigger, callback=args.callback, reload_record=args.reload_record)
                report["visit"] = run_visit(args.firmware_root, args.version, case, phone)
            else:
                report["runs"] = matrix(args.firmware_root, phone)
                report["automatic_then_first_click"] = {
                    v: {key: consecutive(args.firmware_root, v, case, phone)
                        for key, case in (("manual", Visit("manual", "auto")),
                                          ("lock", Visit("lock", "auto")),
                                          ("lock_idle", Visit("lock", "auto", callback="idle")),
                                          ("no_proxy", Visit("manual", "auto", proxy=False)))}
                    for v in VERSIONS}
                report["search_exit"] = {v: {key: exit_search(args.firmware_root, v, queue)
                                         for key, queue in (("empty", None), ("pending_carplay", (42, 2)),
                                                            ("pending_phone", (42, 9)), ("other_device", (43, 2)))}
                                         for v in VERSIONS}
    if args.action in ("captures", "acceptance"):
        report["observations"] = read_observations(args.docs, args.tshark)
    if args.action == "acceptance":
        report["wire_reference"] = sdp_reference(args.docs, args.tshark)
        report["holdout"] = compare_holdout(report["runs"], report["observations"])
        try:
            report["verification"] = verify(report)
        except ValueError as exc:
            report["verification"] = {"passed": False, "error": str(exc)}
    data = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.out is None:
        sys.stdout.buffer.write(data.encode("utf-8"))
    else:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(data, encoding="utf-8")
        print(args.out.resolve())
    if not report.get("verification", {"passed": True})["passed"]:
        raise SystemExit("验收未通过，详见本轮报告")


if __name__ == "__main__":
    main()
