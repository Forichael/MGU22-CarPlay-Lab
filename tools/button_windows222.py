"""移动未知按键的分界点，检查哪些现场结论与分界点无关。"""
import json
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
METRICS = ("ctrl_ptr", "ctrl_reply", "app_sdp_submitted", "phone_acl_create", "cafe", "get")


def main():
    data = json.loads((LAB / "docs/222-返车输入.json").read_text(encoding="utf8"))
    audits = data["return_packet_audits"]
    for view in ("entry", "return"):
        assert audits[view]["inbound_initial_syn"] == {"43593": [], "33697": []}
    assert audits["return"]["get_frames"] == []
    events = [e for e in data["events"] if e["phase"] == "return_combined" and e["kind"] in METRICS]
    counts = {key: sum(e["kind"] == key for e in events) for key in METRICS}
    if list(counts.values()) != [5, 1, 1, 1, 0, 0]:
        raise ValueError(f"观察值变化 {counts}")
    # The time of a physical press has no signal in the APP. A cut before / after
    # adjacent observations spans every assignment that changes these counts.
    cuts = []
    for n in range(len(events) + 1):
        auto = {key: sum(e["kind"] == key for e in events[:n]) for key in counts}
        cuts.append(dict(after_ms=events[n-1]["rel_ms"] if n else None,
                         before_ms=events[n]["rel_ms"] if n < len(events) else None,
                         automatic=auto, after_first_press={k: counts[k] - v for k, v in auto.items()}))
    report = dict(observed=counts, possible_partitions=cuts, button_time_measured=False,
                  scope="仅给出采集窗内的可能归属。NULL 端点包括按键先于/晚于这些观测。"
                        "在按钮没有对应无线流量时，不向手机代码注入新事件。")
    dest = LAB / "out/222/button-windows.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(f"{len(cuts)} cuts, {counts}")


if __name__ == "__main__":
    main()
