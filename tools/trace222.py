"""从 204 归档重新提取可回放的外部观测。只写脱敏事件，不读取 221/222 派生报告。"""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from mgu_lab.captures import CAFE, CTRL, SHANGHAI, SOURCES, V204, _network_events
from compare_field_visits import EXTRA, hci, media_closes, read_fields

PACKETS = ("baseline", "return", "entry", "bt204")
DATE = "2026-11-22T"


def epoch(clock):
    return datetime.fromisoformat(DATE + clock).replace(tzinfo=SHANGHAI).timestamp()


def local(at):
    return datetime.fromtimestamp(at, SHANGHAI).isoformat(timespec="microseconds")


def phase(at):
    if at < epoch("20:10:31"):
        return "first_combined"
    if at < epoch("20:11:04.038"):
        return "add_and_projection"
    if at < epoch("20:12:16"):
        return "teardown_and_away"
    return "return_combined"


def make_event(kind, source, at, direction, ref, **details):
    return dict(kind=kind, source=source, time_epoch=at, local_time=local(at), phase=phase(at),
                direction=direction, **ref, details=details)


APP_RULES = [
    ("capture_ready", r"ROOT-CAPTURE-183: ready run="),
    ("app_listener", r"CTRL-TRACE-v10: advertise .*?network=(?P<network>\d+).*?server=\S+:(?P<port>\d+) acceptAlive=true"),
    ("app_ready", r"CTRL-HOST-v147: ready token=\d+ network=(?P<network>\d+) port=(?P<port>\d+)"),
    ("app_reuse", r"CTRL-PRESENCE-v15: reuse attempt=(?P<attempt>\d+) port=(?P<port>\d+)"),
    ("app_retained", r"CTRL-PRESENCE-v15: media released; retain port=(?P<port>\d+) network=(?P<network>\d+)"),
    ("app_retired", r"standby retired network=(?P<network>\d+) port=(?P<port>\d+)"),
    ("wifi_lost", r"trusted Wi-Fi lost acl=false"),
    ("scan_match_bssid", r"visit=1 .*scan match=BSSID "),
    ("app_sdp_submitted", r"visit=(?P<visit>\d+) .*sdpSubmitted=true"),
    ("app_acl_up", r"visit=(?P<visit>\d+) classic ACL connected=true"),
    ("app_acl_down", r"visit=(?P<visit>\d+) classic ACL connected=false"),
    ("app_no_iap_this_attempt", r"ACL-TRACE-v8: disconnected .*?attempt=(?P<attempt>\d+) .*?iap2Total=(?P<iap_total>\d+) iap2ThisAttempt=false"),
    ("app_bt_listener_health", r"BT-HEALTH: attempt=(?P<attempt>2) .*?registered=true .*?alive=true .*?accepted=(?P<accepted_total>\d+) rejected=(?P<rejected_total>\d+)"),
    ("app_await_invite", r"SESSION: 等待本轮车机邀请/0x4301，已等 (?P<wait_s>\d+)s；蓝牙会话次数=(?P<iap_total>\d+) 已收Wi-Fi凭据=false，保持广播与监听"),
    ("app_attempt_wait", r"ATTEMPT#(?P<attempt>\d+) .*?outcome=WAITING elapsed=(?P<elapsed_ms>\d+)ms record=false invite=false last=(?P<milestone>\w+)"),
    ("app_iap_accept", r"BT-ACCEPT: entry=BT-S listenerGeneration=(?P<generation>\d+)"),
    ("app_rfcomm_end", r"BT-S 会话结束（RFCOMM 已关闭"),
    ("app_get", r"end=complete .*?\[GET /ctrl-int/1/connect HTTP/"),
    ("app_receipt", r"CTRL-LEASE-v15: receive receipt=(?P<receipt>\d+) attempt=(?P<attempt>\d+)"),
    ("app_consumed", r"CTRL-LEASE-v15: consume receipt=(?P<receipt>\d+) attempt=(?P<attempt>\d+)"),
    ("app_record", r"AIRPLAY: ✓ RECORD 完成"),
    ("app_video_written", r"VIDEO: IDR TCP written .*? frame=1 "),
    ("app_eof", r"RTSP#(?P<session>\d+): 对端 EOF"),
    ("app_mark", r"ROOT-CAPTURE-183: mark run="),
    ("app_reply", r"CTRL-HOST-v147: reply network=(?P<network>\d+) .*unicast=true"),
]


def read_app(path):
    events = []
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    # 导出标记的 run 与起点相同，排除滚动日志中更早的其他轮次。
    run, = [m[1] for line in lines if (m := re.match(r"20:12:49\.820  ROOT-CAPTURE-183: mark run=(\w+)", line))]
    first, = [i for i, line in enumerate(lines) if f"ROOT-CAPTURE-183: ready run={run} " in line]
    for number, line in enumerate(lines[first:], first + 1):
        if not re.match(r"^\d\d:\d\d:\d\d\.\d{3}  ", line):
            continue
        for kind, pattern in APP_RULES:
            match = re.search(pattern, line)
            if match:
                details = {k: int(v) if v.isdecimal() else v for k, v in match.groupdict().items()}
                events.append(make_event(kind, "app204", epoch(line[:12]), "phone_log", {"line": number}, **details))
                break
    return events


NET_FIELDS = ("sll.ifindex sll.pkttype ip.src ip.dst ipv6.src ipv6.dst udp.payload "
              "tcp.stream tcp.flags tcp.srcport tcp.dstport tcp.seq_raw tcp.ack_raw "
              "http.request.method http.request.uri http.response.code http.request_in "
              "dns.flags.response dns.qry.name dns.qry.type dns.qry.qu dns.count.answers "
              "dns.ptr.domain_name dns.srv.port dns.resp.type dns.resp.ttl dhcp.option.dhcp").split()


def load_net(tool, path, last):
    selector = (f"frame.number in {{1,{last}}} || (sll.ifindex == 24 && (mdns || dhcp || "
                "tcp.flags.syn == 1 || tcp.flags.reset == 1 || http.request || http.response))")
    rows = read_fields(tool, path, selector, ["frame.number", "frame.time_epoch", *NET_FIELDS])
    for row in rows:
        row["frame"] = int(row["frame.number"])
        row["time"] = float(row["frame.time_epoch"])
    if [rows[0]["frame"], rows[-1]["frame"]] != [1, last]:
        raise ValueError(f"未读到首尾帧 {path.name}")
    return rows


def net_events(key, rows, car, ports):
    # 复用已有的 TCP 方向、流和 HTTP 请求/应答配对；DNS 用全载荷 DNS 字段细化。
    events = []
    for row in _network_events(key, rows, car, ports):
        if row["kind"] in {"syn", "get", "ok_200", "reset"}:
            details = {k: row[k] for k in ("port", "stream", "request_frame", "syn_frame") if k in row}
            events.append(make_event(row["kind"], key, row["time_epoch"], row["direction"], {"frame": row["frame"]}, **details))
    for row in rows:
        if row["sll.ifindex"] != "24":
            continue
        def emit(kind, direction, **details):
            events.append(make_event(kind, key, row["time"], direction, {"frame": row["frame"]}, **details))
        if row["dhcp.option.dhcp"] == "5" and row["ip.src"] == car:
            emit("dhcp_ack", "car_to_network")
        if row["dns.flags.response"] == "False" and row["dns.qry.name"] == CTRL and row["dns.qry.type"] == "12" and row["ip.src"] == car:
            emit("ctrl_ptr", "car_to_network", family="IPv4", qu=row["dns.qry.qu"] == "True",
                 known_sender=("sender." + CTRL in row["dns.ptr.domain_name"].split(",")),
                 known_answers=int(row["dns.count.answers"]), known_ttl_s=[int(v) for v in row["dns.resp.ttl"].split(",") if v])
        if row["dns.flags.response"] != "True":
            continue
        if row["dns.srv.port"] == "7000" and row["ip.src"] == car:
            emit("receiver_airplay_srv", "car_to_network" if row["sll.pkttype"] == "2" else "car_to_phone", port=7000)
        if row["sll.pkttype"] != "4" or "sender." + CTRL not in row["dns.ptr.domain_name"].split(",") or not row["dns.srv.port"]:
            continue
        unicast = row["ip.dst"] == car
        ttls = [int(v) for v in row["dns.resp.ttl"].split(",")]
        types = {"12": "PTR", "33": "SRV", "16": "TXT", "28": "AAAA", "1": "A"}
        emit("ctrl_goodbye" if not any(ttls) else "ctrl_reply" if unicast else "ctrl_announcement",
             "phone_to_car" if unicast else "phone_to_network", family="IPv4" if row["ip.src"] else "IPv6",
             port=int(row["dns.srv.port"]), rr_types=[types.get(v, v) for v in row["dns.resp.type"].split(",")], ttls_s=ttls)
    return events


def bt_events(root, tool, path, peer):
    events = []
    for row in hci(root, tool, "bt204", path, peer):
        if row["time_epoch"] < epoch("20:09:52"):
            continue
        extra = {k: row[k] for k in ("reason", "channel") if k in row}
        direction = row["direction"]
        if row["kind"] == "phone_acl_create":
            direction = "phone_host_to_controller"
        events.append(make_event(row["kind"], "bt204", row["time_epoch"], direction, {"frame": row["frame"]}, **extra))
    fields = ("frame.number frame.time_epoch bthci_evt.code bthci_evt.bd_addr bthci_evt.link_type "
              "bthci_evt.status bthci_evt.connection_handle bthci_acl.chandle hci_h4.direction "
              "btsdp.pdu btsdp.tid btsdp.data_element.value.uuid_16 btsdp.data_element.value.custom_uuid").split()
    handles = set()
    for row in read_fields(tool, root / path, "bthci_evt.code in {3,5} || btsdp.pdu in {6,7}", fields):
        handle = row["bthci_evt.connection_handle"]
        if row["bthci_evt.code"] == "0x03" and row["bthci_evt.status"] == "0x00":
            handles.discard(handle)
            if row["bthci_evt.link_type"] == "0x01" and row["bthci_evt.bd_addr"] == peer:
                handles.add(handle)
        if row["bthci_evt.code"] == "0x05":
            handles.discard(handle)
        at = float(row["frame.time_epoch"]) - 28800
        if at < epoch("20:09:52") or row["bthci_acl.chandle"] not in handles:
            continue
        request = row["btsdp.pdu"] == "0x06"
        custom = row["btsdp.data_element.value.custom_uuid"].split(",")
        details = dict(handle=row["bthci_acl.chandle"], tid=row["btsdp.tid"], cafe=CAFE in custom,
                       caff=CAFE[:-1]+"f" in custom)
        if request:
            details["uuid16"] = row["btsdp.data_element.value.uuid_16"].split(",")
        direction = "car_to_phone" if row["hci_h4.direction"] == "0x01" else "phone_to_car"
        events.append(make_event("sdp_request" if request else "sdp_response", "bt204", at, direction,
                                 {"frame": int(row["frame.number"])}, **details))
    return events


def generate(raw, tool):
    sources = {}
    for key in (*PACKETS, "app204"):
        path, digest = (EXTRA[key] if key == "app204" else (SOURCES[key][0], SOURCES[key][2]))
        relative = Path(path.removeprefix(V204))
        with (raw / relative).open("rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() != digest:
                raise ValueError(f"证据摘要不符 {relative}")
        sources[key] = dict(file=relative.as_posix(), sha256=digest)
    app = raw / sources["app204"]["file"]
    events = read_app(app)
    nets = {}
    for key in PACKETS[:-1]:
        nets[key] = load_net(tool, raw / sources[key]["file"], SOURCES[key][1])
        sources[key].update(first_frame=1, last_frame=nets[key][-1]["frame"], first_time=local(nets[key][0]["time"]),
                            last_time=local(nets[key][-1]["time"]), wlan_ifindex=24)
    # 分别以同轮已解码的邀请 GET、已接入手机的车端 ACL 请求作角色参照。
    car = next(r["ip.src"] for r in nets["baseline"] if r["http.request.uri"] == "/ctrl-int/1/connect" and r["http.request.method"] == "GET")
    bt_path = Path(sources["bt204"]["file"])
    bt_ref = read_fields(tool, raw / bt_path, "frame.number in {1,6875,10176}", ["frame.number", "frame.time_epoch", "bthci_evt.bd_addr", "bthci_evt.code"])
    if bt_ref[1]["bthci_evt.code"] != "0x04":
        raise ValueError("蓝牙角色参照原帧错误")
    sources["bt204"].update(first_frame=1, last_frame=10176, raw_epoch_minus_s=28800,
                            first_time=local(float(bt_ref[0]["frame.time_epoch"]) - 28800),
                            last_time=local(float(bt_ref[-1]["frame.time_epoch"]) - 28800))
    events.extend(bt_events(raw, tool, bt_path, bt_ref[1]["bthci_evt.bd_addr"]))
    ports = [e["details"]["port"] for e in events if e["kind"] == "app_listener"]
    if ports != [43593, 33697]:
        raise ValueError(f"手机本轮监听不匹配 {ports}")
    copies = {key: net_events(key, rows, car, ports) for key, rows in nets.items()}
    events.extend(copies["baseline"])
    events.extend(copies["return"])
    for row in media_closes(raw, tool, "return", sources["return"]["file"], sources["app204"]["file"], car):
        events.append(make_event(row["kind"], "return", row["time_epoch"], row["direction"], {"frame": row["frame"]},
                                 **{k: row[k] for k in ("role", "port", "flags", "endpoint_app_line")}))
    origin = next(e for e in events if e["source"] == "return" and e["frame"] == 5628 and e["kind"] == "dhcp_ack")
    def stamp(event):
        event["rel_ms"] = round((round(event["time_epoch"] * 1e6) - round(origin["time_epoch"] * 1e6)) / 1000, 3)
        return event
    events = sorted(map(stamp, events), key=lambda e: (e["time_epoch"], e["source"], e.get("frame", e.get("line"))))
    # 221 的统一界限用于入口和全载荷独立计数，时间段为半开区间。
    lower, upper = epoch("20:12:17"), epoch("20:12:49.650")
    audits = {}
    for key in ("entry", "return"):
        window = [e for e in copies[key] if lower <= e["time_epoch"] < upper]
        audits[key] = dict(start=local(lower), end_exclusive=local(upper), ipv4_and_ipv6=True,
                           ptr_frames=[e["frame"] for e in window if e["kind"] == "ctrl_ptr"],
                           qu_reply_frames=[e["frame"] for e in window if e["kind"] == "ctrl_reply"],
                           inbound_initial_syn={str(p): [e["frame"] for e in window if e["kind"] == "syn" and e["details"]["port"] == p] for p in ports},
                           get_frames=[e["frame"] for e in window if e["kind"] == "get"] if key == "return" else None)
    queries = [e for e in events if e["kind"] == "ctrl_ptr" and lower <= e["time_epoch"] < upper]
    reply, = [e for e in events if e["kind"] == "ctrl_reply" and lower <= e["time_epoch"] < upper]
    unicast_query, = [e for e in queries if e["details"]["qu"]]
    reply["details"].update(query_frame=unicast_query["frame"], after_query_ms=round(reply["rel_ms"] - unicast_query["rel_ms"], 3))
    for i, q in enumerate(queries):
        q["details"].update(ordinal=i+1, since_previous_ms=round(q["rel_ms"] - queries[i-1]["rel_ms"], 3) if i else None)
    bt = [e for e in events if e["source"] == "bt204" and lower <= e["time_epoch"] < upper]
    counts = Counter(e["kind"] for e in bt)
    anchors = []
    for key, frame, line in (("bt204", 6983, 1142), ("bt204", 7539, 1690), ("baseline", 101, 1316), ("return", 5065, 1842)):
        packet = next(e for e in events if e["source"] == key and e["frame"] == frame)
        log = next(e for e in events if e.get("line") == line)
        anchors.append(dict(packet_source=key, packet_frame=frame, app_source="app204", app_line=line,
                            paired_events=[packet["kind"], log["kind"]], app_minus_wire_ms=round(log["rel_ms"] - packet["rel_ms"], 3)))
    if [q["frame"] for q in queries] != [5679, 5684, 5692, 5697, 5702] or audits["entry"]["ptr_frames"] != [3731, 3778, 3844, 3965, 4188]:
        raise ValueError("五条返车查询在两个采集文件中未分别复现")
    if any(frames for audit in audits.values() for frames in audit["inbound_initial_syn"].values()):
        raise ValueError("返车观察已出现入站起始 SYN，应重审窗口")
    if not any(e["kind"] == "get" and e["frame"] == 101 for e in copies["baseline"]) or not any(e["kind"] == "syn" and e["frame"] == 1824 for e in copies["entry"]):
        raise ValueError("成功轮用作阳性对照的入口 SYN 或全长 GET 未复现")
    return dict(schema_version=1, sample="204", origin=dict(kind=origin["kind"], source="return", frame=5628, local_time=origin["local_time"]),
                clock=dict(zone="Asia/Shanghai", rel_ms="相对原点的毫秒，同一来源保留微秒；APP 时间仅精确到毫秒。",
                           bt204="CFA 解码 epoch 减 28800 秒。不同来源数毫秒内次序可能包含主机栈或调度延迟。", anchors=anchors),
                sources=sources, return_packet_audits=audits, positive_control=dict(syn=dict(source="entry", frame=1824),
                get=dict(source="baseline", frame=101), ok_200=dict(source="baseline", frame=105)),
                return_counts=dict(ptr=len(queries), phone_acl_create=counts["phone_acl_create"], car_acl_request=counts["car_acl_request"],
                                   acl_connected=counts["acl_connected"], phone_disconnect_command=counts["phone_disconnect_command"],
                                   completed_disconnect=counts["acl_disconnect"], phone_sdp_request_pdus=sum(e["kind"]=="sdp_request" and e["direction"]=="phone_to_car" for e in bt),
                                   car_targeted_cafe=counts["cafe"], car_rfcomm_open=counts["rfcomm_open"],
                                   internal_car_business_attempts=None, hmi_click_timestamp=None),
                phases=dict(first_combined="初次上车自动等待和首次点列表共窗", add_and_projection="添加设备和后续正常投屏", teardown_and_away="上次会话收尾及离车", return_combined="返车自动等待和首次点列表共窗；外部观测不能逐条归属操作"),
                boundaries=["手机的 HCI Create Connection 表示本机主机命令，未记录空口每次寻呼；一个 ACL 可以携带多个普通 SDP PDU。",
                            "定向 cafe 查询、RFCOMM 业务通道、控制 SYN 和 GET 分别计量。车机内部的业务重试次数、投递顺序和 HMI 首次点击时刻未知。",
                            "已知答案 PTR 可携带实例名，不能证明车机控制进程采用该 SRV。核对新旧 SYN 的视角为手机 wlan0；无到包不能证明车内没有发送意图。",
                            "APP 导出标记是手机观测结束附近的标记。自动等待和首次点列表的操作顺序来自现场反馈，原件没有可用的车机同钟按键标记。"],
                events=events)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", type=Path, default=LAB.parent / "docs" / V204)
    parser.add_argument("--tshark", default=os.environ.get("MGU_TSHARK") or shutil.which("tshark") or r"D:\Program Files\Wireshark\tshark.exe")
    parser.add_argument("--output", type=Path, default=LAB / "docs/222-返车输入.json")
    args = parser.parse_args()
    result = generate(args.raw, args.tshark)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"从已核验原件提取 {len(result['events'])} 条事件；返车 PTR {result['return_counts']['ptr']} 条。")


if __name__ == "__main__":
    main()
