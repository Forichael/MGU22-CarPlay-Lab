"""一次运行已接入的返车路径，并按手机控制邀请收据归类。"""

import itertools
import json
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))

from mgu_lab import lifecycle
from mgu_lab.carrier223 import carrier
from mgu_lab.choice223 import attempt, teardown
from mgu_lab.control import PHONE_BT_KEY, RECEIVER_ID, exercise_control
from mgu_lab.firmware import DEFAULT_ROOT, DIGESTS, _Machine
from mgu_lab.phone import production_phone
from mgu_lab.search import exit_search

OUT = LAB / "out/224"


def write(name, value):
    (OUT / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def read(name):
    return (OUT / name).read_text(encoding="utf-8")


def baselines():
    if not (LAB / "out/223/204-return-sdp.json").is_file():
        subprocess.run([sys.executable, "tools/field223.py"], check=True, cwd=LAB)
    commands = [
        ["-m", "mgu_lab", "acceptance", "--out", str(OUT / "acceptance.json")],
        ["tools/replay_teardown_delivery.py"],
        ["-m", "mgu_lab.inbound223"],
        ["-m", "mgu_lab.choice223", "--out", str(OUT / "choice.json")],
        ["tools/carrier223.py", "--out", str(OUT / "carrier.json")],
        ["tools/recovery222.py", "--out", str(OUT / "recovery")],
        ["tools/repo222.py", "--out-dir", str(OUT / "repo")],
    ]
    for command in commands:
        subprocess.run([sys.executable, *command], cwd=LAB, check=True)
    for source in ("220/delivery-order.json", "223/ingress.json"):
        shutil.copyfile(LAB / "out" / source, OUT / Path(source).name)


def deliver(version, decision, link, phone):
    if decision is None:
        return None
    mode = link if decision["dial_requested"] else "no_request"
    bt = carrier(DEFAULT_ROOT, version, mode)
    iap = phone.bluetooth(True) if bt["rfcomm_channel"] else None
    port = phone.open()
    try:
        control = exercise_control(DEFAULT_ROOT, version,
                                   dial_requested=bool(iap and iap["wifi_credentials_received"]),
                                   target_bt_key=PHONE_BT_KEY, phone_port=port)
    finally:
        receipt = phone.finish()
    ok = (control["http_status"] == 200 and receipt["mailbox_receipts"] == 1
          and receipt["invitation_callbacks"] == 1 and receipt["claimed_receiver"] == RECEIVER_ID)
    if ok != bool(iap) or (not ok and receipt["tcp_accepted"]):
        raise ValueError((version, decision, control, receipt))
    return {"target_id": decision["target_id"], "outcome": decision["outcome"], "applied_link": mode,
            "cafe": bool(bt["cafe_request_hex"]), "http": control["http_status"],
            "receipt": receipt["mailbox_receipts"], "ok": ok}


def visits(version, groups, phone):
    results = {}
    for group, schedules in groups.items():
        rows = results[group] = {}
        for key, order in schedules.items():
            # run_case 按名字加载事件表；不修改主工程或已有用例。
            lifecycle.SCENARIOS["batch224"] = order
            try:
                case = lifecycle.run_case(version, "batch224")
            finally:
                del lifecycle.SCENARIOS["batch224"]
            auto = deliver(version, case["automatic"], "ready", phone)
            click = deliver(version, case["first_click"], "ready", phone)
            if auto and auto["ok"]:
                status = "auto"
            elif click and click["ok"]:
                status = "click"
            else:
                status = "none"
            rows[key] = {"events": order, "automatic": auto, "first_click": click, "status": status,
                         "outstanding": case["outstanding_commands"]}
    return results


def selection(version, phone):
    queues = {"empty": None, "phone": (42, 9), "other": (43, 2), "target": (42, 2)}
    requests = {k: exit_search(DEFAULT_ROOT, version, q)["request"] for k, q in queues.items()}
    search = []
    for record, queue in itertools.product(("clean", "role3"), queues):
        machine = _Machine(DEFAULT_ROOT, version)
        initial = teardown(machine, DEFAULT_ROOT, version, record)["initial"]
        dispatch = requests[queue]
        queued = None
        if dispatch == {"device_id": 42, "role": 2}:
            queued = deliver(version, attempt(machine, "list", initial), "ready", phone)
        click = None
        if not queued or not queued["ok"]:
            click = deliver(version, attempt(machine, "list", initial), "ready", phone)
        search.append({"record": record, "queue": queue, "dispatch": dispatch,
                       "from_queue": queued, "first_click": click})
    links = []
    for record, mode in itertools.product(("clean", "role3", "empty-list", "history43"),
                                           ("ready", "pending", "failed")):
        machine = _Machine(DEFAULT_ROOT, version)
        initial = teardown(machine, DEFAULT_ROOT, version, record)["initial"]
        auto = deliver(version, attempt(machine, "auto", initial, record != "empty-list"), mode, phone)
        click = None
        if not auto["ok"]:
            # 无额外设备管理器清理回调。首次点击保留自动尝试后的同一份内存。
            click = deliver(version, attempt(machine, "list", initial), mode, phone)
        links.append({"record": record, "link": mode, "auto": auto, "first_click": click})
    return {"search": search, "links": links}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    baselines()
    prefix = ("hci", "media-live", "media-close", "finalize", "hotspot")
    phases = ("property", "idle", "ack", "auto", "list")
    schedules = {",".join(s): prefix + s for s in itertools.permutations(phases)
                 if s.index("auto") < s.index("list")}
    groups = {"archived": dict(lifecycle.SCENARIOS), "ordered": schedules}
    visits_by_version, cross_by_version = {}, {}
    with production_phone(LAB.parent / "HyperCarBridge-145A", check_samples=False) as (phone, manifest):
        for version in DIGESTS:
            visits_by_version[version] = visits(version, groups, phone)
            cross_by_version[version] = selection(version, phone)
    first, second = visits_by_version.values()
    differences = [(group, key) for group in first for key in first[group]
                   if first[group][key] != second[group][key]]
    write("orders.json", {"firmware": DIGESTS, "app": manifest, "versions": visits_by_version,
                          "differences": differences})
    a, b = cross_by_version.values()
    write("cross.json", {"versions": cross_by_version, "equal": a == b})
    counts = {v: {g: dict(Counter(row["status"] for row in rows.values()))
                  for g, rows in sample.items()} for v, sample in visits_by_version.items()}
    delivery = json.loads(read("delivery-order.json"))
    control = json.loads(read("repo/repo222.json"))["observations"]
    criteria = json.loads(read("acceptance.json"))["verification"]
    ingress = json.loads(read("ingress.json"))["versions"]
    summary = {"order_results": counts, "order_differences": differences,
               "search_link_same_on_both": a == b, "baseline": criteria, "phone": control,
               "delivery_cases_per_version": {v: len(d["cases"]) for v, d in delivery.items()},
               "sdp_responses_per_version": {v: d["metrics"]["captured_catalogue_exact_sdp_responses"]
                                             for v, d in ingress.items()}}
    write("summary.json", summary)
    print(json.dumps(summary, ensure_ascii=True))


if __name__ == "__main__":
    main()
