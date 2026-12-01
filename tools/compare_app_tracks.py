"""用相同固件场景分别运行两套 APP，并记录逐字段差异。"""
import argparse
import json
import os
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))

from mgu_lab.phone import REPLAY_CLASSES, production_phone  # noqa: E402
from mgu_lab.scenarios import VERSIONS, run_visit, scenarios  # noqa: E402


SCENARIOS = ("manual_auto", "manual_list", "lock_auto", "lock_auto_idle", "stale_network_ticket",
             "no_advertisement", "wrong_bt_key", "no_iap_ready")
MISSING = object()


def _differences(baseline, mainline, path=""):
    if baseline == mainline:
        return
    if isinstance(baseline, dict) and isinstance(mainline, dict):
        for key in sorted(baseline.keys() | mainline.keys()):
            child = f"{path}.{key}" if path else key
            yield from _differences(baseline.get(key, MISSING), mainline.get(key, MISSING), child)
    elif isinstance(baseline, list) and isinstance(mainline, list) and len(baseline) == len(mainline):
        for index, (left, right) in enumerate(zip(baseline, mainline)):
            yield from _differences(left, right, f"{path}[{index}]")
    else:
        values = {track: value for track, value in (("baseline", baseline), ("mainline", mainline))
                  if value is not MISSING}
        yield path, values


def _comparison_view(visit):
    control = visit["control"]
    phases = {record["port"]: record["phase"] for record in control["dns"] if record["port"] is not None}

    def normalize(value):
        if isinstance(value, dict):
            return {key: phases.get(item, item) if key == "port" else normalize(item) for key, item in value.items()}
        if isinstance(value, list):
            return [normalize(item) for item in value]
        return value

    return {**visit, "control": normalize(control)}


def compare_tracks(firmware_root, baseline, mainline):
    cases = dict(scenarios())
    manifests = {}
    results = {}
    ident = baseline.resolve() / REPLAY_CLASSES / "bluetooth-ident.tsv"
    for track, repo, profile in (("baseline", baseline, "145a"), ("mainline", mainline, "mainline")):
        with production_phone(repo, profile=profile, identification_path=ident) as (phone, manifest):
            manifests[track] = manifest
            results[track] = {version: {name: run_visit(firmware_root, version, cases[name], phone)
                                        for name in SCENARIOS} for version in VERSIONS}

    comparisons = {}
    for version in VERSIONS:
        comparisons[version] = {}
        for name in SCENARIOS:
            left = results["baseline"][version][name]
            right = results["mainline"][version][name]
            comparisons[version][name] = {
                "baseline": left,
                "mainline": right,
                "differences": dict(_differences(_comparison_view(left), _comparison_view(right))),
            }
    return {
        "format": 1,
        "firmware_root": str(firmware_root),
        "manifests": manifests,
        "manifest_differences": dict(_differences(manifests["baseline"], manifests["mainline"])),
        "port_comparison": "逐字段差异将回环临时端口替换为对应的 DNS-SD 阶段，原始轨迹保留端口号。",
        "scenarios": comparisons,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, default=LAB.parent / "HyperCarBridge-145A")
    parser.add_argument("--mainline", type=Path, default=LAB.parent / "HyperCarBridge")
    parser.add_argument("--firmware-root", type=Path, default=Path(os.getenv("MGU_FIRMWARE_ROOT",
                        LAB.parent / "carplay-research/firmware-analysis/20261120-psdz-ivi")))
    parser.add_argument("--out", type=Path, default=Path("out/track-diff.json"))
    args = parser.parse_args()
    report = compare_tracks(args.firmware_root.resolve(), args.baseline, args.mainline)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    changed = sum(bool(row["differences"]) for cases in report["scenarios"].values() for row in cases.values())
    print(f"已比较 {len(VERSIONS)} 版固件，每版 {len(SCENARIOS)} 个场景，{changed} 个版本/场景有差异")
    print(args.out.resolve())


if __name__ == "__main__":
    main()
