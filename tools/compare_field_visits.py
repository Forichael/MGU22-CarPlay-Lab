"""按现场操作窗口复核车外证据。输入仅为取证文件、现场操作标签与时间范围。"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from mgu_lab.captures import CAFE, SHANGHAI, read_observations

EXTRA = {
    "bt14": ("iphone-auto-20261114/nov14/selected/logs/Bluetooth/bluetoothd-hci-latest.pklg",
             "391037099ece88e3081146f1465c50177a36e58b913055c26580c1475e524b93"),
    "app15": ("bmw-v15-search-only-20261116/hypercar-session.log",
              "ba6adabef56bd09cbb34b1ce7bddc61119029d29f45bc4801ec195b00ea380aa"),
    "app204": ("bmw-204-vehicle-20261122-201251/raw/app/hypercar-session.log",
               "974ee1d9448d5c2e2d2c747a1b9fb4923aefe75b04e174a0b6b2bfb4dd57f61e"),
    "ios14": ("iphone-auto-20261114/nov14-unified/selected.jsonl",
              "818dc85c48bbeeed1c65188a8ab1f1068cae013d6e0d437bbd395f4a39fec810"),
    "ios15": ("iphone-20261115-vehicle/auto-logs/unified/selected.jsonl",
              "35b6a891f1ce796de70a3a2bfaac8797d8a3a729860b77c017e93e5dd8721150"),
}

# ending 是本轮返车之前的结束动作或本次收尾动作。首次/搜索轮不借用后来的锁车。
# 局部交接窗没有单独的“返车结果”。后续有用户反馈时另立返车窗。
CONTEXT = {
    "v15_first": ("unknown", "first_list", "failure"),
    "v15_search": ("unknown", "search_then_list", "success"),
    "v15_manual_first": ("manual", "teardown", None),
    "v15_near_return": ("manual", "list_near_car", "success"),
    "v15_manual": ("manual", "teardown", None),
    "v15_manual_return": ("manual", "walk_away_then_list", "success"),
    "v15_lock": ("direct_lock", "teardown_and_return_list", "failure"),
    "v204_first": ("unknown", "auto_and_first_list_before_first_projection", "failure"),
    "v204_add": ("unknown", "add_device", "success"),
    "v204_handoff": (None, "bluetooth_handoff_while_projecting", None),
    "v204_teardown": ("direct_lock", "teardown", None),
    "v204_return": ("direct_lock", "return_auto_and_list", "failure"),
    "iphone14_teardown": ("direct_lock", "preceding_handoff_through_teardown", None),
    "iphone14_return": ("direct_lock", "return_auto", "success"),
    "iphone_previous": ("unknown", "previous_connect", "success"),
    "iphone15_teardown": ("unknown", "preceding_handoff_through_teardown", None),
    "iphone_auto": ("unknown", "return_auto", "success"),
    "v17_manual_return": ("manual", "return_list", "success"),
    "v17_lock_return": ("direct_lock", "return_list", "failure"),
}

# 每一项是时区 +08:00 墙钟的左闭右开区间。
ADDED = {
    "v15_near_return": (16, "01:08:29", "01:08:35", "b15"),
    "v204_handoff": (22, "20:10:34.5", "20:10:36", "bt204"),
    "v204_teardown": (22, "20:11:03", "20:11:05", "bt204"),
    "iphone14_teardown": (14, "21:53:56", "21:56:22", "bt14"),
    "iphone14_return": (14, "21:56:22", "21:58:28", "bt14"),
    "iphone15_teardown": (15, "13:43:05", "13:45:17", "ibt"),
}
HCI_KINDS = ("phone_acl_create", "car_acl_request", "acl_connected", "cafe", "rfcomm_open", "rfcomm_disc",
             "phone_disconnect_command", "acl_disconnect")
WIFI_KINDS = ("ctrl_ptr", "srv", "syn", "reset", "get", "ok_200")


def timestamp(day, clock):
    return datetime.fromisoformat(f"2026-11-{day}T{clock}").replace(tzinfo=SHANGHAI).timestamp()


def read_fields(tshark, path, selector, fields):
    cmd = [str(tshark), "-n", "-r", str(path), "-Y", selector, "-T", "fields"]
    for field in fields:
        cmd.extend(("-e", field))
    data = subprocess.check_output(cmd).decode("utf-8").splitlines()
    return [dict(zip(fields, line.split("\t"), strict=True)) for line in data]


def hci(root, tshark, key, path, peer):
    fields = ("frame.number frame.time_epoch bthci_cmd.opcode bthci_cmd.bd_addr "
              "bthci_cmd.connection_handle bthci_cmd.reason bthci_evt.code bthci_evt.status "
              "bthci_evt.link_type bthci_evt.bd_addr bthci_evt.connection_handle bthci_evt.reason "
              "bthci_acl.chandle btrfcomm.frame_type btrfcomm.channel btsdp.pdu "
              "btsdp.data_element.value.custom_uuid hci_h4.direction packetlogger.type").split()
    rows = read_fields(tshark, root / path, "bthci_evt.code in {3,4,5} || bthci_cmd.opcode in "
                       "{0x0405,0x0406} || btrfcomm.frame_type in {0x2f,0x43} || btsdp.pdu == 6", fields)
    addresses, events = {}, []
    for row in rows:
        def emit(kind, direction, **values):
            events.append(dict(kind=kind, source=key, frame=int(row["frame.number"]),
                               time_epoch=round(float(row["frame.time_epoch"]) - 28800, 6),
                               direction=direction, **values))
        event, handle = row["bthci_evt.code"], row["bthci_evt.connection_handle"]
        if event == "0x03" and row["bthci_evt.status"] == "0x00":
            addresses[handle] = row["bthci_evt.bd_addr"] if row["bthci_evt.link_type"] == "0x01" else None
            if addresses[handle] == peer:
                emit("acl_connected", "phone_controller_to_host")
        if event == "0x04" and row["bthci_evt.bd_addr"] == peer and row["bthci_evt.link_type"] == "0x01":
            emit("car_acl_request", "car_to_phone")
        if row["bthci_cmd.opcode"] == "0x0405" and row["bthci_cmd.bd_addr"] == peer:
            emit("phone_acl_create", "phone_to_car")
        if row["bthci_cmd.opcode"] == "0x0406" and addresses.get(row["bthci_cmd.connection_handle"]) == peer:
            emit("phone_disconnect_command", "phone_host_to_controller", reason=row["bthci_cmd.reason"])
        if event == "0x05" and addresses.pop(handle, None) == peer:
            emit("acl_disconnect", "phone_controller_to_host", reason=row["bthci_evt.reason"])
        if addresses.get(row["bthci_acl.chandle"]) != peer:
            continue
        direction = ("car_to_phone" if row["hci_h4.direction"] == "0x01" or
                     row["packetlogger.type"] == "0x03" else "phone_to_car")
        if direction == "car_to_phone" and row["btsdp.pdu"] == "0x06" and CAFE in row[
                "btsdp.data_element.value.custom_uuid"].split(","):
            emit("cafe", direction)
        channel = int(row["btrfcomm.channel"] or 0)
        if channel and row["btrfcomm.frame_type"] == "0x43":
            emit("rfcomm_disc", direction, channel=channel)
        if channel and row["btrfcomm.frame_type"] == "0x2f" and direction == "car_to_phone":
            emit("rfcomm_open", direction, channel=channel)
    return events


def phone_log(root, key, path, day):
    rules = [(re.compile(pattern), kind) for pattern, kind in (
        (r"CTRL-TRACE-v10: header id=\d+ bytes=\d+ end=complete .*\[GET /ctrl-int/1/connect HTTP/", "app_get"),
        (r"CTRL-LEASE-v15: receive receipt=", "app_receipt"),
        (r"RTSP#\d+: 对端 EOF", "app_eof"), (r"CORE: \[ended\] 事件通道关闭", "event_channel_closed"),
        (r"SESSION-CLOSE: 跳过 TEARDOWN", "app_skip_teardown"),
        (r"CTRL-TRACE-v10: advertise .* acceptAlive=true ", "app_listener"),
        (r"ATTEMPT#\d+ .*invite=false last=CTRL_REGISTERED", "app_no_invite"))]
    # V15 和 204 文件跨时间段/日期。只消费本轮所在的最后一段日期。
    segment = []
    previous = ""
    with (root / path).open(encoding="utf-8-sig") as lines:
        for number, line in enumerate(lines, 1):
            match = re.match(r"^(\d\d:\d\d:\d\d\.\d{3})  (.*)", line)
            if not match:
                continue
            clock, body = match.groups()
            if previous[:2] > "18" and clock[:2] < "06":
                segment.clear()
            previous = clock
            for pattern, kind in rules:
                if pattern.search(body):
                    segment.append(dict(kind=kind, source=key, line=number, time_epoch=timestamp(day, clock),
                                        direction="phone_log"))
                    break
    return segment


def ios_log(root, key, path):
    # 文件为既有统一日志导出。只输出事件及行号，不导出正文。
    matches = ((b"Disconnecting from 'CarPlay-CP'", "media_disconnected", "airplayd"),
               (b"Final teardown - removing all streams", "session_final_teardown", "airplayd"),
               (b"CarPlay session started, disabling Driving", "ios_session_started", "carkitd"),
               (b"Disable bluetooth for endpoint", "bt_disable_requested", "airplayd"),
               (b"WiFi Network changed to: N/A", "wifi_lost", "airplayd"),
               (b"WiFi Network changed to:", "car_wifi_report", "airplayd"))
    events = []
    with (root / path).open("rb") as lines:
        for number, raw in enumerate(lines, 1):
            for token, kind, process in matches:
                if token not in raw:
                    continue
                row = json.loads(raw)
                if not row.get("process", "").endswith("/" + process) or token.decode() not in row["message"]:
                    continue
                if kind == "car_wifi_report" and "IsCarPlay: Y" not in row["message"]:
                    continue
                when = datetime.fromisoformat(row["timestamp"]).timestamp() if "timestamp" in row else row["time"]/1e9
                events.append(dict(kind=kind, source=key, line=number, time_epoch=round(when, 6),
                                   direction="phone_log"))
                break
    return events


def media_closes(root, tshark, key, path, app_path, car):
    # 以本次成功轮日志中的远端角色端口匹配连续 wlan0 原包中的独立 tcp.stream。
    found = {}
    patterns = {"main": r"SESSION: 端点就绪 .* port=(\d+)", "events": r"会话 SETUP eventPort=(\d+)",
                "video": r"主屏 TCP 就绪 dataPort=(\d+)"}
    for line_number, line in enumerate((root / app_path).read_text(encoding="utf-8-sig").splitlines(), 1):
        if not "20:10:31" <= line[:8] < "20:10:36":
            continue
        for role, pattern in patterns.items():
            match = re.search(pattern, line)
            if match:
                found[int(match[1])] = (role, line_number)
    if {role for role, _ in found.values()} != set(patterns):
        raise ValueError("204 成功轮媒体端点的 APP 证据不足")
    fields = "frame.number frame.time_epoch tcp.stream tcp.srcport tcp.dstport tcp.flags ip.src ip.dst".split()
    start, end = timestamp(22, "20:11:03"), timestamp(22, "20:11:05")
    rows = read_fields(tshark, root / path, f"sll.ifindex == 24 && ip.addr == {car} && "
                       "(tcp.flags.fin == 1 || tcp.flags.reset == 1)", fields)
    events, visited = [], set()
    for row in rows:
        stream = int(row["tcp.stream"])
        if stream in visited:
            continue
        visited.add(stream)
        at = float(row["frame.time_epoch"])
        inbound = row["ip.src"] == car
        port = int(row["tcp.srcport" if inbound else "tcp.dstport"])
        if start <= at < end and port in found:
            role, line = found[port]
            events.append(dict(kind="first_observed_tcp_close", source=key, frame=int(row["frame.number"]),
                               time_epoch=round(at, 6), direction="car_to_phone" if inbound else "phone_to_car",
                               role=role, port=port, endpoint_app_line=line, stream=stream, flags=row["tcp.flags"]))
    return events


def field_report(root, tshark):
    original = read_observations(root, tshark)
    sources = original["sources"]
    for key, (file, digest) in EXTRA.items():
        with (root / file).open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                raise ValueError(f"输入摘要不同：{file}")
        sources[key] = dict(file=file, sha256=digest)
    edges = read_fields(tshark, root / sources["bt14"]["file"], "frame.number in {1,4146}",
                        ["frame.number", "frame.time_epoch"])
    if [r["frame.number"] for r in edges] != ["1", "4146"]:
        raise ValueError("11月14日 PKLG 缺少登记的首末帧")
    sources["bt14"].update(frames=4146, raw_epoch_minus_seconds=28800,
                           first_epoch=float(edges[0]["frame.time_epoch"]) - 28800,
                           last_epoch=float(edges[-1]["frame.time_epoch"]) - 28800)
    refs = {value["file"]: key for key, value in sources.items()}
    def file(key):
        return sources[key]["file"]
    def anchor(key, frame, field):
        rows = read_fields(tshark, root / file(key), f"frame.number == {frame}", [field])
        if len(rows) != 1 or not rows[0][field]:
            raise ValueError(f"设备角色参照失效 {key}/{frame}")
        return rows[0][field]
    car = anchor("bt204", 6875, "bthci_evt.bd_addr")
    bt = {key: hci(root, tshark, key, file(key), car) for key in ("a15", "b15", "bt204", "ibt", "bt14")}
    app = {"app15": phone_log(root, "app15", file("app15"), 16),
           "app204": phone_log(root, "app204", file("app204"), 22)}
    app.update({key: ios_log(root, key, file(key)) for key in ("ios14", "ios15")})
    closes = media_closes(root, tshark, "return", file("return"), file("app204"), anchor("baseline", 101, "ip.src"))
    windows = {}
    for name, (ending, operation, result) in CONTEXT.items():
        base = original["windows"].get(name, {})
        count = {}
        events = []
        if base:
            lo, hi = base["start_epoch"], base["end_epoch"]
            inputs = {layer: refs.get(path) for layer, path in base["coverage"].items()}
            bt_key = inputs["hci"]
            for ev in base["events"]:
                if bt_key in bt and ev["kind"] in HCI_KINDS:
                    continue
                item = {k: v for k, v in ev.items() if k != "file"}
                events.append(dict(item, source=refs[ev["file"]]))
            if name.startswith("v17_"):
                for ev in base["app_events"]:
                    events.append(dict(kind=ev["kind"], line=ev["line"], time_epoch=ev["time_epoch"],
                                       direction="phone_log", source="app17"))
            for kind in WIFI_KINDS:
                medium = "control_http" if kind in ("get", "ok_200") else "discovery_tcp"
                count[kind] = sum(ev["kind"] == kind for ev in events) if inputs[medium] else None
        else:
            day, start, end, bt_key = ADDED[name]
            lo, hi = timestamp(day, start), timestamp(day, end)
            inputs = {"hci": bt_key, "discovery_tcp": None, "control_http": None}
            count.update(dict.fromkeys(WIFI_KINDS))
        if bt_key is None and name == "iphone_previous":
            bt_key = inputs["hci"] = "ibt"
        if bt_key in bt:
            meta = sources[bt_key]
            if meta["first_epoch"] > lo or meta["last_epoch"] < hi:
                raise ValueError(f"{name} 的蓝牙原包不覆盖整个窗口")
            events.extend(ev for ev in bt[bt_key] if lo <= ev["time_epoch"] < hi)
        count.update({kind: sum(ev["kind"] == kind for ev in events) if bt_key else None
                      for kind in HCI_KINDS if kind != "phone_disconnect_command" or bt_key in bt})
        if name.startswith("v17"):
            count["phone_disconnect_command"] = None
        log_key = ("ios14" if name.startswith("iphone14") else "ios15" if name.startswith("iphone")
                   else "app15" if name.startswith("v15") else "app204" if name.startswith("v204") else "app17")
        inputs["phone_log"] = log_key
        if log_key != "app17":
            events.extend(ev for ev in app[log_key] if lo <= ev["time_epoch"] < hi)
        totals = Counter(ev["kind"] for ev in events)
        if log_key in ("app15", "app204", "app17"):
            count.update({kind: totals[kind] for kind in ("app_get", "app_receipt")})
        else:
            count.update(dict.fromkeys(("app_get", "app_receipt")))
        if name == "v204_teardown":
            inputs["media_tcp"] = "return"
            events.extend(closes)
        events.sort(key=lambda ev: (ev["time_epoch"], ev["source"], ev.get("frame", ev.get("line"))))
        # 每层最后的“对端”只涵盖所列解析器识别的应用/控制事件；不把本地 EOF 冒充车端发送 FIN。
        last = {}
        for ev in events:
            if ev.get("direction") in ("car_to_phone", "car_to_network"):
                last[ev["source"]] = {"kind": ev["kind"], "frame": ev["frame"]}
        windows[name] = {
            "previous_or_current_ending": ending, "operation": operation, "reported_outcome": result,
            "local_window": [datetime.fromtimestamp(t, SHANGHAI).isoformat(timespec="milliseconds") for t in (lo, hi)],
            "coverage": inputs, "counts": count, "last_selected_car_frame_by_source": last,
            "control_syn_ports_checked": base.get("syn_ports_checked"), "events": events,
            "car_internal": None,
        }
    return {"schema": 1, "time_zone": "Asia/Shanghai", "window_bounds": "[start,end)",
            "sources": sources, "windows": windows,
            "operation_references": {"v15": "111-搜索页恢复与蓝牙收尾重连再复核.md",
                                     "v204": "205-204版宝马真车控制监听已恢复但未收到回连邀请.md",
                                     "iphone14": "111-搜索页恢复与蓝牙收尾重连再复核.md",
                                     "iphone15": "111-搜索页恢复与蓝牙收尾重连再复核.md",
                                     "v17": "112-V17真车交接与蓝牙广播返回对照分析.md"},
            "limits": original["limits"] + [
                "reported_outcome 仅记录现场结果；null 表示不单独评定。unknown 表示没有可靠的离车动作标签。",
                "counts 仅计本窗本采集点所解析的事件，app_get 单列手机日志中的完整 GET 头。蓝牙 DISC 是 RFCOMM 帧；HCI Disconnect Command 是手机主机命令；Disconnect Complete 是本机控制器报告。",
                "每个来源的 last_selected_car_frame_by_source 仅在本报告选择的协议事件之中排序。CTRL PTR 指车机查询，SRV 指手机发送；均不能等同车内状态。",
                "手机 HCI / wlan0 / 局域网 PCAP / iOS unified 导出没有车内 Device Management 的 IPC、队列、16位设备号、角色、结果码或接收时间；线上 FIN 和日志 Final teardown 也无法观察车端回调。",
                "11月14日与15日 iOS selected.jsonl 均为从系统统一日志导出的筛选行。媒体关闭方向只在204同一侧接口的三条 TCP 流中实测。",
                "日志窗口和 HCI 使用共同的本地时间标签。跨来源只按相同协议活动/端口归轮，不以相邻毫秒确定先后或因果；单包内间隔不受跨来源时钟影响。"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docs", type=Path, default=LAB.parent / "docs")
    parser.add_argument("--tshark", type=Path, default=Path(os.environ.get(
        "MGU_TSHARK", r"D:\Program Files\Wireshark\tshark.exe")))
    parser.add_argument("--out", type=Path, default=LAB / "docs/221-实车观测.json")
    args = parser.parse_args()
    report = field_report(args.docs, args.tshark)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{len(report['windows'])} windows, {len(report['sources'])} sources -> {args.out}")


if __name__ == "__main__":
    main()
