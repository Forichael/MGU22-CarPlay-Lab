"""双固件搜索恢复路径，分别记录搜索退出期间和随后第一次新点击的手机邀请。"""
# ruff: noqa: E402 -- 同时支持从台架根目录以脚本路径启动。
import argparse
import itertools
import json
from pathlib import Path
import subprocess
import sys

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from mgu_lab import idle226, presence226
from mgu_lab.choice223 import teardown
from mgu_lab.firmware import DEFAULT_ROOT, DEVICE_ID, DIGESTS, SEQUENCER, SP, _Machine, _attempt
from mgu_lab.phone import production_phone
from tools.run_connections224 import deliver

OUT = LAB / "out/226"


def read(name):
    return json.loads((OUT / name).read_text(encoding="utf-8"))


class Visit:
    def __init__(self, version, receiver, state):
        self.version = version
        self.receiver = receiver
        self.dm = _Machine(DEFAULT_ROOT, version)
        self.conditions = {"initial_record": teardown(self.dm, DEFAULT_ROOT, version, state)["initial"],
                           "proxy": state != "missing_proxy"}

    def request(self, origin, trigger="list"):
        observation = _attempt(self.dm, self.conditions, trigger, len(self.dm.steps))
        receipt = deliver(self.version, {**observation, "target_id": DEVICE_ID}, "ready", self.receiver)
        return {"source": origin, **receipt, "active_id_after": self.dm.read(SEQUENCER + 0xca, 2)}


def automatic(version, receiver, idle_rows):
    rows = {}
    for case, row in idle_rows.items():
        state = "role3" if case == "grade3" else "clean"
        visit = Visit(version, receiver, state)
        selected = (row.get("lookup") or {}).get("selected_id")
        before = None
        if selected == DEVICE_ID:
            if not any(item.get("role_at_insert") == 2 and item.get("next_id") == DEVICE_ID
                       for item in row["phase_results"]):
                raise ValueError("缺少本轮目标的角色2候选")
            before = visit.request("Idle重新生成的候选", "auto")
            if not before["ok"]:
                raise ValueError((case, before))
        # 有尚未完成的任务、额外在场查询或角色配置不一致时，此处不假设新点击能立即获准。
        after = None
        if before is None and case in ("no_poll", "phase1_wrong_last", "absent_phase0_wrong_last", "grade3"):
            after = visit.request("退出后首次列表请求")
            if after["ok"] != (case != "grade3"):
                raise ValueError((case, after))
        rows[case] = {"idle_outcome": row["outcome"], "selected": selected,
                      "exit_invite": before, "first_click": after}
    return rows


def queued(version, receiver, queue_cases):
    rows = []
    for key in ("target_starts", "role9_then_target", "other_then_target", "role9_starts_then_target",
                "other_starts_then_target", "expired_then_target", "expired_only", "target_busy", "target_nonidle"):
        queue = queue_cases[key]
        for state in ("clean", "role3", "missing_proxy"):
            visit = Visit(version, receiver, state)
            before = after = None
            if [DEVICE_ID, 2] in queue["dispatched"]:
                before = visit.request("已排队的本机角色2")
                if before["ok"] != (state == "clean"):
                    raise ValueError((key, state, before))
            # 此组固定不给另一个自动重算结果；若别的任务占用车端，显式记录首点未评估。
            if not (before and before["ok"]) and not queue["remaining"] and queue["stop"] == "idle":
                after = visit.request("退出后新点击")
                if after["ok"] != (state == "clean" and before is None):
                    raise ValueError((key, state, after))
            rows.append({"plan": key, "record": state, "dispatch": queue["dispatched"],
                         "pending": queue["remaining"], "exit_invite": before, "first_click": after})
    return rows


def retry_cross(version, receiver):
    rows = []
    for reset, restored in itertools.product((False, True), repeat=2):
        visit = Visit(version, receiver, "missing_proxy")
        m = visit.dm
        first = visit.request("此前一次列表请求")
        if first["outcome"] != "missing-proxy" or first["active_id_after"] != DEVICE_ID:
            raise ValueError(first)
        if reset:
            # 只在测试条件明确给出旧任务结束时执行；搜索退出没有被当成这个函数的调用者。
            m.put(SP + 8, SEQUENCER)
            caller = m.address(0x11aff48, 0x1184a28)
            m.run("exitConnection.resetSequence", caller, m.address(0x11b1d5c, 0x118683c))
            start = m.address(0x11b1dec, 0x11868cc)
            m.run("resetSequence.activeId", start, start + 8)
            if m.read(SEQUENCER + 0xca, 2):
                raise AssertionError("旧设备号没有清理")
        visit.conditions["proxy"] = restored
        retry = visit.request("退出后的首次列表请求")
        expected = "sequence-active" if not reset else "dial-requested" if restored else "missing-proxy"
        if retry["outcome"] != expected or retry["ok"] != (reset and restored):
            raise ValueError((reset, restored, retry))
        rows.append({"old_sequence_completed": reset, "matching_proxy_delivered": restored,
                     "first": first, "retry": retry})
    return rows


def joined_search(version, receiver, producers):
    rows = []
    for name in ("explicit_carplay", "duplicate_carplay", "explicit_other_device", "explicit_telephone",
                 "found_other_request_target", "found_target_request_other"):
        source = producers[name]
        target = source["dispatch"]["request"]
        if not target:
            raise AssertionError("预期实际重派一个已有请求")
        receipt = None
        if target == {"device_id": DEVICE_ID, "role": 2}:
            receipt = Visit(version, receiver, "clean").request("HMI入队后由原队首重派")
            if not receipt["ok"]:
                raise AssertionError(receipt)
        rows.append({"producer": name, "queued": target, "queue_size": source["size_before_cancel"],
                     "exit_invite": receipt})
    for state, historical, polled, delivered in itertools.product(
            ("BtDiscovery","BtDiscoveryPairableVisible"), (42,43), (False,True), (False,True)):
        name = f"found_{state}_original0"
        producer = producers[name]
        found = producer["found"]
        if found["submitted_record_id"] != DEVICE_ID or producer["dispatch"]["request"] is not None:
            raise AssertionError("在场记录和定向派发不一致")
        # 是否及时写回同一记录只作跨服务交付开关。车内真实发生时刻未知。
        present = found["present_submitted"] if delivered else found["present_before"]
        notice = producer["dispatch"]["idle_notification"]
        recompute = idle226.run_case(version, notice, present=bool(present), last_id=historical, polled=polled)
        target = (recompute.get("lookup") or {}).get("selected_id")
        visit = Visit(version, receiver, "clean")
        before = visit.request("在场写回与Idle重算", "auto") if target == DEVICE_ID else None
        after = None if before else visit.request("独立的新列表请求")
        if bool(before and before["ok"]) != (polled and (historical == DEVICE_ID or present)):
            raise ValueError((name, historical, polled, delivered))
        if after and not after["ok"]:
            raise ValueError(after)
        rows.append({"producer": name, "last_id": historical, "qualification_checked_in_search": polled,
                     "update_delivered_before_selection": delivered, "present_used": present,
                     "idle_outcome": recompute["outcome"], "phase": recompute["final_phase"],
                     "exit_invite": before, "first_click": after})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reuse-inputs", action="store_true", help="使用本机同版已生成的分支轨迹")
    options = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if not options.reuse_inputs:
        for command in (["-m","mgu_lab.producer226"], ["-m","mgu_lab.queue226"],
                        ["-m","mgu_lab.idle226"], ["tools/field226.py"]):
            subprocess.run([sys.executable, "-X", "utf8", *command], cwd=LAB, check=True)
    idle = read("idle.json")["versions"]
    queue = read("queue.json")
    producers = read("producer.json")["versions"]
    with production_phone(LAB.parent / "HyperCarBridge-145A", check_samples=False) as (receiver, manifest):
        versions = {v: {"empty_queue": automatic(v, receiver, idle[v]["cases"]),
                        "existing_queue": queued(v, receiver, queue[v]),
                        "retry": retry_cross(v, receiver),
                        "joined": joined_search(v, receiver, producers[v]["cases"])} for v in DIGESTS}
    left, right = versions.values()
    if left != right:
        raise ValueError("两版的连接结果不同，请分开检查")
    writes = {v: presence226.cases(v) for v in DIGESTS}
    if len({json.dumps(result, sort_keys=True) for result in writes.values()}) != 1:
        raise ValueError("两版对同一设备在场字段的写回结果不同")
    report = {"elf_sha256": DIGESTS, "phone_classes": manifest["class_sha256"], "versions": versions,
              "presence_writes": writes}
    (OUT / "invitations.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    short = {"elf_sha256": DIGESTS, "checked_both_versions_equal": True, "groups": {},
             "presence_writes": next(iter(writes.values()))}
    for key, group in left.items():
        items = group.items() if isinstance(group, dict) else enumerate(group)
        short["groups"][key] = {}
        for index, row in items:
            short["groups"][key][index] = {
                k: ({"outcome": v["outcome"], "receipt": v["receipt"]} if isinstance(v, dict)
                    and "receipt" in v else v) for k,v in row.items()}
    (OUT / "summary.json").write_text(json.dumps(short, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("逐版完成", {key:len(value) for key,value in left.items()})


if __name__ == "__main__":
    main()
