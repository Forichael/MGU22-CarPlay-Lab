"""批量验证 A 路径；按实际邀请收据判分，显式标出所有车内投递假设。"""
import json
from pathlib import Path
import subprocess
import sys

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from mgu_lab import lifecycle, teardown225
from mgu_lab.firmware import DIGESTS
from mgu_lab.phone import production_phone
from tools.run_connections224 import deliver

OUT = LAB / "out/225"
# 四条固定车内投递顺序。phone 为同一主动操作时点，peer 为车端关闭旧主控时点。
# 当且仅当假设主动全会话释放最后引用且报告立即送达，才把一次 finalize 前移到 phone。
CLOCKS = {
    "property_already_delivered": ("hci", "property", "media-live", "phone", "peer", "hotspot", "auto", "list"),
    "property_between_phone_and_peer": ("hci", "media-live", "phone", "property", "peer", "hotspot", "auto", "list"),
    "idle_overtakes_ack": ("hci", "media-live", "phone", "peer", "hotspot", "property", "idle", "ack", "auto", "list"),
    "ack_between_auto_and_click": ("hci", "media-live", "phone", "peer", "hotspot", "property", "auto", "ack", "list"),
    "peer_report_missing": ("hci", "property", "media-live", "phone", "peer_silent", "hotspot", "auto", "list"),
    "peer_report_after_click": ("hci", "property", "media-live", "phone", "peer_silent", "hotspot",
                                "idle", "auto", "list", "late_finalize"),
}


def schedule(clock, early, callback_between_visits=False):
    result = []
    for event in clock:
        if event == "phone":
            if early:
                result.extend(("media-close", "finalize"))
        elif event == "peer":
            if not early:
                result.extend(("media-close", "finalize"))
        elif event == "peer_silent":
            if not early:
                result.append("media-close")
        elif event == "late_finalize":
            if not early and not callback_between_visits:
                result.append("finalize")
        else:
            result.append(event)
            if event == "auto" and callback_between_visits:
                result.append("finalize")
    return tuple(result)


def run_decisions(version, events, phone):
    name = "a225-direct"
    lifecycle.SCENARIOS[name] = events
    try:
        state = lifecycle.run_case(version, name)
    finally:
        del lifecycle.SCENARIOS[name]
    auto = deliver(version, state["automatic"], "ready", phone)
    click = deliver(version, state["first_click"], "ready", phone)
    return {"ordered_events": events,
            "observations": [{"event": e["input"], "result": e["branch"], "role2": e["after"]["role2_grade"],
                              "cap5": e["after"]["cap5_connected"], "cap6": e["after"]["cap6_connected"]}
                             for e in state["events"]],
            "auto": auto, "click": click,
            "outcome": "auto" if auto and auto["ok"] else "click" if click and click["ok"] else "none"}


def compare(version, phone):
    native = teardown225.cases(version)
    actions = {"peer_closes": False, "215_screen": False, "215_screen_audio": False,
               "whole_while_live_prompt_callback": True, "whole_while_live_no_early_callback": False,
               "attempt_after_peer_close": False}
    if native["screen"]["cleared_receiver_session_ref"] or native["screen_audio"]["cleared_receiver_session_ref"]:
        raise AssertionError("215 正常资源列表意外清除接收端会话")
    if not native["empty_streams"]["cleared_receiver_session_ref"]:
        raise AssertionError("完整收尾没有清除接收端会话")
    cache, rows = {}, {}
    for clock, order in CLOCKS.items():
        rows[clock] = {}
        for action, early in actions.items():
            events = schedule(order, early)
            if events not in cache:
                cache[events] = run_decisions(version, events, phone)
            rows[clock][action] = cache[events]["outcome"]
        if "peer_silent" in order:
            events = schedule(order, False, callback_between_visits=True)
            if events not in cache:
                cache[events] = run_decisions(version, events, phone)
            rows[clock]["whole_while_live_callback_after_auto"] = cache[events]["outcome"]
    for clock, expected in {"property_already_delivered": "auto", "property_between_phone_and_peer": "auto",
                            "idle_overtakes_ack": "none", "ack_between_auto_and_click": "click",
                            "peer_report_missing": "none", "peer_report_after_click": "none"}.items():
        if rows[clock]["peer_closes"] != expected:
            raise AssertionError((clock, rows[clock]))
        for action, outcome in rows[clock].items():
            expect_action = expected
            if action == "whole_while_live_prompt_callback":
                if clock == "property_between_phone_and_peer":
                    expect_action = "none"
                if clock in ("peer_report_missing", "peer_report_after_click"):
                    expect_action = "auto"
            if action == "whole_while_live_callback_after_auto":
                expect_action = "click"
            if outcome != expect_action:
                raise AssertionError((clock, action, outcome))
    manual = run_decisions(version, lifecycle.SCENARIOS["manual-complete"], phone)
    if manual["outcome"] != "auto":
        raise AssertionError(manual)
    return {"native_teardown": native, "disable_command": {k: teardown225.disable_command(version, v)
            for k, v in (("with_device_id", True), ("missing_device_id", False))},
            "results": rows, "decisions": list(cache.values()),
            "car_manual_positive": manual}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    with production_phone(LAB.parent / "HyperCarBridge-145A", check_samples=False) as (phone, manifest):
        versions = {v: compare(v, phone) for v in DIGESTS}
    a, b = versions.values()
    if a["results"] != b["results"]:
        raise ValueError("两版结果不一致，请分别检查")
    result = {"app": manifest, "versions": versions}
    (OUT / "actions.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(a["results"], ensure_ascii=True))
    for command in (["-m", "mgu_lab.release225"], ["-m", "mgu_lab.route225"], ["tools/field225.py"]):
        subprocess.run([sys.executable, *command], check=True, cwd=LAB)
    release, route, field = [json.loads((OUT / fname).read_text(encoding="utf-8"))
                             for fname in ("release.json", "route.json", "field.json")]
    summary = {"versions": {}, "phone_classes": manifest["class_sha256"],
               "field_windows": len(field["windows"]), "disc_ua_pairs": sum(map(len, field["rfcomm"].values())),
               "iphone14_tcp_streams": len(field["iphone14_tcp"]["old_media"])}
    for version, tests in versions.items():
        routing = route["versions"][version]
        summary["versions"][version] = {
            "release_cases": len(release["versions"][version]["cases"]),
            "device_routes": len(routing["device_routes"]), "service_routes": len(routing["service_routes"]),
            "conditional_instance_lookups": len(routing["conditional_dm_delivery"]),
            "teardown": tests["native_teardown"], "disable_command": tests["disable_command"],
            "action_rows": sum(map(len, tests["results"].values())),
            "distinct_direct_schedules": len(tests["decisions"]), "outcomes": tests["results"],
            "hmi_manual_control": tests["car_manual_positive"]["outcome"],
        }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
