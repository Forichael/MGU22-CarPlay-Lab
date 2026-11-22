"""把生命周期产生的拨号结果接入真实回环，并与现场可见的无线事件比较。"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from mgu_lab.firmware import DEFAULT_ROOT
from mgu_lab.phone import production_phone
from mgu_lab.scenarios import Visit, _exchange

WINDOWS = {
    "v15_manual_return": "点击列表", "v15_lock": "点击列表",
    "v204_return": "等待再点列表", "iphone14_return": "只等自动", "iphone_auto": "只等自动",
}
METRICS = ("cafe", "get", "ok_200", "app_receipt")


def transfer(version, dm, phone):
    visit = _exchange(DEFAULT_ROOT, version, Visit("lock", "auto"), dm, None, phone)
    bt, ctrl, app = visit["bluetooth"], visit["control"], visit["phone"]
    if bool(bt["cafe_queries"]) != bool(dm["dial_requested"]):
        raise ValueError("有效代理与已有 ACL 对照中，拨号到 SDP 的衔接偏离预期")
    if bool(ctrl["invitation_accepted"]) != bool(app["mailbox_receipts"]):
        raise ValueError("HTTP 与本轮 APP 收据不一致")
    # In this healthy downstream fixture a sent GET must yield a real 200 and one receipt.
    # Fail if a future scenario needs a separate no-response or stale-ticket outcome.
    if any(attempt["http_status"] != 200 for attempt in ctrl["attempts"]):
        raise ValueError("当前夹具仅适用于健康监听；其他 HTTP 结果需独立计量 GET")
    return dict(cafe=bt["cafe_queries"], get=len(ctrl["attempts"]),
                ok_200=int(ctrl["http_status"] == 200), app_receipt=app["mailbox_receipts"],
                channel=bt["channel"], iap=visit["iap2"])


def compare(field, window_id, runs, cache):
    window = field["windows"][window_id]
    ending = window["previous_or_current_ending"]
    measured = {k: bool(window["counts"][k]) for k in METRICS if window["counts"][k] is not None}
    if not measured:
        raise ValueError(f"窗口 {window_id} 没有可比证据")
    compatible, early, mismatched = [], [], []
    # These two archives show Bluetooth release while projection was still active.
    # A trace without explicit media events cannot check that ordering.
    check_release_order = window_id in ("v204_return", "iphone14_return")
    with_release_order = []
    for row in runs:
        manual = row["scenario"].startswith("manual")
        if (ending == "manual" and not manual) or (ending == "direct_lock" and manual):
            continue
        attempts = [("automatic", row["automatic"])]
        if WINDOWS[window_id] != "只等自动":
            attempts.append(("first_click", row["first_click"]))
        projected = {k: False for k in measured}
        used = []
        for phase, action in attempts:
            if not action or action["outcome"] == "not-scheduled":
                continue
            used.append(phase)
            probe = cache[condition(action)]
            projected = {k: old or bool(probe[k]) for k,old in projected.items()}
        if not used:
            continue
        if projected != measured:
            mismatched.append(row["scenario"])
        elif WINDOWS[window_id] in ("点击列表", "等待再点列表") and "first_click" not in used:
            early.append(row["scenario"])
        else:
            compatible.append(row["scenario"])
            if check_release_order:
                events = [event["input"] for event in row["events"]]
                if all(step in events for step in ("hci", "media-live", "media-close")):
                    if events.index("hci") < events.index("media-live") < events.index("media-close"):
                        with_release_order.append(row["scenario"])
    return {"operation": WINDOWS[window_id], "ending": ending, "observed_presence": measured,
            "compatible": compatible, "same_wire_outcome_but_before_click": early,
            "compatible_with_recorded_release_order": with_release_order if check_release_order else None,
            "mismatched": mismatched}


def condition(action):
    if action["dial_requested"]:
        return "new_dial"
    return "reuse_cap5" if action["outcome"] == "cap5-connected" else "no_dial"


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def write_matrix(path, runs, results):
    names = {"auto": "自动等待", "list": "首次点击", "ack": "蓝牙命令回执",
             "idle": "车端进入 Idle", "finalize": "投屏结束", "property": "能力5属性已断",
             "media-live": "投屏持续", "media-close": "主控关闭", "hci": "物理蓝牙退场",
             "hotspot": "热点断开", "manual": "车机手动断开", "history43": "已有另一台历史设备",
             "establish-normal-projection": "本机进入正常投屏"}
    labels = {"dial-requested": "提交拨号", "auto-filtered": "角色未入选",
              "already-confirmed": "角色仍确认", "last-id-filtered": "上次号筛除"}
    lines = ["# 221 · 逐场景回放", "",
             "每行从同一台已配对手机正常投屏开始。自动已提交拨号时跳过点击。状态列为各次返车选择前实际读回的（角色 2 等级，上次设备号）；0 是未保存上次号。", ""]
    for version, rows in runs["versions"].items():
        lines += ["## " + version.replace("_", "."), "",
                  "| 场景 | 结束和返车事件的投递顺序 | 自动等待 | 首次点击 |", "|---|---|---|---|"]
        for row in rows:
            phases = []
            for key in ("automatic", "first_click"):
                act = row[key]
                if not act:
                    phases.append("跳过")
                    continue
                rec = act["record"]
                phases.append(f"{labels.get(act['outcome'], act['outcome'])}（{rec['role2_grade']}，{rec['last_id']}）")
            route = [names.get(e["input"], e["input"]) for e in row["events"][1:]
                     if e["branch"] != "omitted-auto-dial-submitted"]
            lines.append(f"| `{row['scenario']}` | {' → '.join(route)} | {' | '.join(phases)} |")
        lines.append("")
    lines += ["## 与实车窗口的相容性", "",
              "比较两端可见的定向 cafe、GET、200、APP 收据是否出现。仅计有相应采集的指标；不能据此给车内条件分配概率。下表列出实际操作入口相符且无线观测相容的场景。自动先拨而省略了现场点击的情况另存 JSON。", ""]
    for v, data in results["versions"].items():
        lines += ["### " + v.replace("_", "."), ""]
        for name, window in data["windows"].items():
            matches = "、".join(f"`{s}`" for s in window["compatible"]) or "无"
            lines.append(f"- {name}，{window['operation']}。{matches}。")
            ordered = window["compatible_with_recorded_release_order"]
            if ordered is not None:
                lines.append("  - 同时复现上次蓝牙先退、媒体继续、主控随后关闭的场景：" +
                             ("、".join(f"`{s}`" for s in ordered) or "无") + "。")
        lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=LAB / "out/221/lifecycle.json")
    parser.add_argument("--field", type=Path, default=LAB / "docs/221-实车观测.json")
    parser.add_argument("--out", type=Path, default=LAB / "out/221/lifecycle-wire.json")
    parser.add_argument("--matrix-md", type=Path)
    args = parser.parse_args()
    field, inputs = read(args.field), read(args.runs)
    results = {"inputs_sha256": {x.name: hashlib.sha256(x.read_bytes()).hexdigest()
                                 for x in (args.field, args.runs)}, "versions": {},
               "scope": "以拨号、已有能力5或零拨号衔接健康服务与手机；每个不同的下游条件每版实际运行一次。"
                        "比较窗口内事件是否出现，未覆盖项除外；不比较重试次数或具体时间。"
                        "模型起点为正常投屏，204 的本轮首次失败早于该轮投屏，仅用作独立现场对照。"
                        "车内消息顺序未用于给实车打分。"}
    with production_phone(LAB.parent / "HyperCarBridge-145A", check_samples=False) as (phone, manifest):
        results["phone_classes"] = manifest["class_sha256"]
        for version, rows in inputs["versions"].items():
            probes = {}
            for row in rows:
                for action in (row["automatic"], row["first_click"]):
                    if action and action["outcome"] != "not-scheduled" and condition(action) not in probes:
                        probes[condition(action)] = transfer(version, action, phone)
            results["versions"][version] = {"probes": probes, "windows": {
                k: compare(field, k, rows, probes) for k in WINDOWS}}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    if args.matrix_md:
        write_matrix(args.matrix_md, inputs, results)
    print(args.out)


if __name__ == "__main__":
    main()
