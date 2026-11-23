"""按用户确认的 HMI 操作顺序重读三次实车采集。运行 tools/field226.py。"""

import hashlib
import json
import re
from datetime import datetime, timezone

from field223 import DOCS, FIELDS, LAB, SELECT, TSHARK, raw_layers, read_fields, read_link, source
from mgu_lab.captures import CAFE, SHANGHAI


PHONE_MARKER = "2d8d2466e14d451c88bc7301abea291a"

# 失败窗与成功窗各只计一次。窗口边界用来隔开两条链，不表示按键时刻。
VISITS = {
    "v15": {
        "cases": ["v15_first", "v15_search"],
        "bounds": ["01:05:27", "01:06:35", "01:06:45"],
        "user_report": ["直接上车，点列表连接", "再点击一次", "搜索但不连接，然后点击车机列表连接",
                        "返回配对列表并点击CarPlay才连接"],
        "user_message_ids": ["msg_01a1e039-4368-70e0-94ab-a91cce2df1b6", "msg_01a1e03a-63e1-7900-981b-49381b3a17ba"],
        "operations": ["两次失败点击合窗", "搜索见手机，未选择，返回列表再点 CarPlay，成功"],
        "report": "100-V15*.md",
    },
    "200": {
        "cases": ["200_first", "200_search"],
        "bounds": ["18:50:08", "18:50:54", "18:50:59.480"],
        "user_report": ["上车等待大约10秒，未发现自动连接，点击列表也无法连接",
                        "车机能够发现我的设备后，我直接返回，车机自动连接上了我手机"],
        "user_message_ids": ["msg_01a202eb-150b-77c1-ba6f-15934657692d"],
        "operations": ["等待和首次列表失败合窗", "搜索见手机，直接返回，自行连接"],
        "report": "201-200*.md",
    },
    "204": {
        "cases": ["204_first", "204_add"],
        "bounds": ["20:09:52", "20:10:31", "20:10:34.500"],
        "user_report": ["首次列表无法连接，点击添加新设备后可以连接"],
        "user_message_ids": ["msg_01a2032f-ec2a-7301-a5fa-831a3a5072c9"],
        "operations": ["等待和首次列表失败合窗", "点击添加新设备，成功；搜索页内具体操作时刻未知"],
        "report": "205-204*.md",
    },
}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def app_control(path, start, end):
    result = {"get": [], "receipt_received": [], "receipt_consumed": []}
    for line, item in enumerate(path.read_text(encoding="utf8").splitlines(), 1):
        clock = item[:12]
        if not start <= clock < end:
            continue
        if "CTRL-TRACE-v10: header" in item and "[GET /ctrl-int/1/connect HTTP/1.1]" in item:
            result["get"].append({"line": line, "time": clock})
        match = re.search(r"CTRL-LEASE-v15: (receive|consume) receipt=(\d+) attempt=(\d+)", item)
        if match:
            kind = "receipt_received" if match[1] == "receive" else "receipt_consumed"
            result[kind].append({"line": line, "time": clock, "receipt": int(match[2]), "attempt": int(match[3])})
    return result


def wifi_control(key, ports, start, end):
    fields = "frame.number frame.time_epoch tcp.stream tcp.srcport tcp.dstport tcp.flags http.request.method http.request.uri http.response.code".split()
    selector = f"tcp.port in {{{','.join(map(str, ports))}}} && (tcp.flags.syn == 1 || tcp.flags.reset == 1 || http)"
    events = []
    for row in read_fields(TSHARK, source(key), selector, fields):
        clock = datetime.fromtimestamp(float(row["frame.time_epoch"]), SHANGHAI).strftime("%H:%M:%S.%f")
        if not start <= clock < end:
            continue
        flags = int(row["tcp.flags"], 16)
        if row["http.request.method"] == "GET" and row["http.request.uri"] == "/ctrl-int/1/connect":
            kind = "get"
        elif row["http.response.code"] == "200" and int(row["tcp.srcport"]) in ports:
            kind = "200"
        elif flags & 2 and not flags & 16 and int(row["tcp.dstport"]) in ports:
            kind = "syn"
        elif flags & 4 and int(row["tcp.srcport"]) in ports:
            kind = "reset"
        else:
            continue
        events.append({"frame": int(row["frame.number"]), "time": clock, "kind": kind,
                       "stream": int(row["tcp.stream"]), "src_port": int(row["tcp.srcport"]),
                       "dst_port": int(row["tcp.dstport"])})
    return events


def controller_history(key, failed, success):
    """记录成功命令及完成帧；每次成功 Reset 均使先前配置失效。"""
    ops = "{0x0c03,0x0c1a,0x0c52}"
    fields = ("frame.number frame.time_epoch bthci_cmd.opcode bthci_cmd.scan_enable "
              "btcommon.eir_ad.entry.custom_uuid_128 bthci_evt.code bthci_evt.opcode bthci_evt.status").split()
    filt = f"frame.number <= {success} && (bthci_cmd.opcode in {ops} || bthci_evt.opcode in {ops} || bthci_evt.code == 0x10)"
    records = read_fields(TSHARK, source(key), filt, fields)
    pending, writes, invalidations = {}, [], []
    for row in records:
        frame = int(row["frame.number"])
        if row["bthci_evt.code"] == "0x10":
            invalidations.append(frame)
            continue
        op = row["bthci_cmd.opcode"]
        if op:
            assert op not in pending, (key, frame)
            event = {"op": op, "frame": frame, "local": datetime.fromtimestamp(
                float(row["frame.time_epoch"]), timezone.utc).strftime("%H:%M:%S.%f")}
            if op == "0x0c1a":
                event["mask"] = int(row["bthci_cmd.scan_enable"], 16)
            elif op == "0x0c52":
                uuids = row["btcommon.eir_ad.entry.custom_uuid_128"].split(",")
                event.update(cafe=CAFE in uuids, phone_marker=PHONE_MARKER in uuids)
            pending[op] = event
        elif row["bthci_evt.code"] == "0x0e":
            op = row["bthci_evt.opcode"]
            event = pending.pop(op, None)
            if event is None:  # 文件首部可能从较早命令的完成事件开始。
                continue
            event.update(complete=frame, status=row["bthci_evt.status"])
            writes.append(event)
            if op == "0x0c03" and event["status"] == "0x00":
                invalidations.append(frame)
    assert not pending
    def state(frame, op):
        after = max((n for n in invalidations if n < frame), default=0)
        return next((e for e in reversed(writes) if e["op"] == op and e["status"] == "0x00"
                     and after < e["complete"] < frame), None)
    scan = [state(frame, "0x0c1a") for frame in (failed, success)]
    eir = [state(frame, "0x0c52") for frame in (failed, success)]
    assert all(event and event["mask"] == 3 for event in scan)
    between = [e for e in writes if failed < e["frame"] < success]
    assert not any(failed < f < success for f in invalidations)
    assert not any(e["op"] == "0x0c52" for e in between)
    return dict(scan_at_dial=scan, eir_at_dial=eir, writes_between_dials=between,
                resets_or_hardware_errors_between=[], scope="手机控制器最后接受的写入；车机是否接收到 EIR 无空口证据。")


def broad_sdp(visit, key):
    pairs = {"v15": [(53541, 53542), (56458, 56459)], "200": [(34933, 34938), (36459, 36460)],
             "204": [(7006, 7007)]}[visit]
    frames = [frame for pair in pairs for frame in pair]
    pdus = [bytes.fromhex(p["btsdp_raw"][0]) for p in raw_layers(key, frames)]
    samples = []
    for (req, resp), q, r in zip(pairs, pdus[::2], pdus[1::2], strict=True):
        assert q[0] == 6 and q[3:].hex() == "001035031901000290350609000109000900"
        length = int.from_bytes(r[5:7], "big")
        assert r[0] == 7 and q[1:3] == r[1:3] and len(r) == 8 + length and r[-1] == 0
        attrs = r[7:-1]
        assert bytes.fromhex(CAFE) in attrs
        samples.append(dict(request=req, response=resp, attribute_bytes=length,
                            sha256=hashlib.sha256(attrs).hexdigest(), cafe=True,
                            phone_marker=bytes.fromhex(PHONE_MARKER) in attrs))
    if len(samples) == 2:
        assert pdus[1][7:-1] == pdus[3][7:-1]
    return samples


def listener_snapshots(app, start, end):
    evidence = []
    pattern = r"cafe=\{generation=(\d+) localRegistered=(\w+) channel=(\d+).*?marker=\{generation=(\d+).*?localRegistered=(\w+) channel=(\d+)"
    for line, row in enumerate(app.read_text(encoding="utf8").splitlines(), 1):
        if start <= row[:12] < end and (m := re.search(pattern, row)):
            evidence.append({"line": line, "local": row[:12], "cafe_generation": int(m[1]), "cafe_registered": m[2],
                             "cafe_channel": int(m[3]), "marker_generation": int(m[4]), "marker_registered": m[5],
                             "marker_channel": int(m[6])})
    return evidence


def check_visit(visit, config, prior):
    cases = config["cases"]
    key = prior["links"][cases[0]]["source"]
    path = source(key)
    assert digest(path) == prior["sources"][key]["sha256"]
    hci = read_fields(TSHARK, path, SELECT, FIELDS)
    times = {int(r["frame.number"]): datetime.fromtimestamp(float(r["frame.time_epoch"]), timezone.utc)
             .strftime("%H:%M:%S.%f") for r in hci}
    archive = path.parent.parent
    app = source("app15") if visit == "v15" else archive / "app/hypercar-session.log"
    sources = {"hci": path, "app": app, "operation_summary": next(DOCS.glob(config["report"]))}
    rows = []
    for index, case in enumerate(cases):
        start, end = config["bounds"][index:index + 2]
        ref = prior["links"][case]
        link = read_link(hci, key, ref["dial_frame"])
        for attr in ("initiator", "handle", "connected", "disconnected", "sdp", "directed_cafe", "car_rfcomm_open"):
            assert link[attr] == ref[attr], (case, attr)
        req = [s for s in link["sdp"] if s["pdu"] == "request"]
        assert req
        first = req[0]
        app_events = app_control(app, start, end)
        assert all(len(items) == index for items in app_events.values()), case
        if index:
            rx, consumed = app_events["receipt_received"][0], app_events["receipt_consumed"][0]
            assert (rx["receipt"], rx["attempt"]) == (consumed["receipt"], consumed["attempt"])
        network = prior["networks"][case]
        wifi = None
        if visit != "v15":
            net_key = network["source"]
            sources["wifi"] = source(net_key)
            assert digest(sources["wifi"]) == prior["sources"][net_key]["sha256"]
            wifi = wifi_control(net_key, network["phone_ports"], start, end)
            assert [e["frame"] for e in wifi if e["kind"] == "get"] == network["get"]
            assert [e["frame"] for e in wifi if e["kind"] == "syn"] == [s["frame"] for s in network["syn"]]
            if index:
                get, ok = [e for e in wifi if e["kind"] in ("get", "200")]
                assert get["kind"] == "get" and ok["kind"] == "200" and get["stream"] == ok["stream"]
        else:
            assert [e["line"] for e in app_events["get"]] == network["app_get_lines"]
        rows.append({
            "case": case, "operation": config["operations"][index], "app_wifi_window_local": [start, end],
            "hci_initiator": link["initiator"], "handle": link["handle"], "dial_frame": link["dial_frame"],
            "dial_local": times[link["dial_frame"]], "acl_up_frame": link["connected"],
            "acl_down_frame": link["disconnected"], "acl_down_local": times[link["disconnected"]],
            "first_sdp": first, "car_sdp_requests": [s["frame"] for s in req if s["direction"] == "car_to_phone"],
            "phone_sdp_requests": [s["frame"] for s in req if s["direction"] == "phone_to_car"],
            "directed_cafe": link["directed_cafe"], "car_sabm_nonzero": link["car_rfcomm_open"],
            "wifi": wifi, "app": app_events,
        })
    gap = (datetime.strptime(rows[1]["dial_local"], "%H:%M:%S.%f") -
           datetime.strptime(rows[0]["acl_down_local"], "%H:%M:%S.%f")).total_seconds()
    generic = broad_sdp(visit, key)
    assert link["directed_cafe"][0] < link["car_rfcomm_open"][0]["frame"] < generic[-1]["response"]
    detail = {"generic_sdp": generic, "generic_reply_frames": [s["response"] for s in generic],
              "equal_attribute_bytes": generic[0]["attribute_bytes"] if len(generic) == 2 else None,
              "attribute_sha256": generic[0]["sha256"],
              "success_order": ["directed_cafe", "sabm25", "generic_reply"],
              "phone_controller": controller_history(key, rows[0]["dial_frame"], rows[1]["dial_frame"])}
    if visit != "v15":
        bounds = config["bounds"]
        snapshots = [listener_snapshots(app, a, b) for a, b in zip(bounds[:-1], bounds[1:], strict=True)]
        assert all(snapshots) and all((s["cafe_generation"], s["cafe_registered"], s["cafe_channel"],
               s["marker_generation"], s["marker_registered"], s["marker_channel"]) == (1, "true", 25, 1, "true", 26)
               for window in snapshots for s in window)
        detail["local_listener_snapshots"] = snapshots
    return dict(user_report=config["user_report"], user_message_ids=config["user_message_ids"],
                sources={k: {"path": str(v.relative_to(DOCS)).replace("\\", "/"), "sha256": digest(v)}
                         for k, v in sources.items()},
                windows=rows, gap_acl_down_to_next_dial_seconds=round(gap, 6),
                hmi_timestamp_available=False, **detail)


def main():
    prior_path = LAB / "docs/223-空口观测.json"
    prior = json.loads(prior_path.read_bytes())
    visits = {v: check_visit(v, config, prior) for v, config in VISITS.items()}
    result = dict(visits=visits, prior_frame_index_sha256=digest(prior_path),
                  time_basis="各轮归档已校准的当地钟面。CFA epoch 按 UTC 显示为当地钟面；Wi-Fi 按 Asia/Shanghai 显示。",
                  limits=["每个 GET、receive、consume 是同一邀请的不同观测，同一轮只计一次。",
                          "失败的自动等待/列表点击或连续两次列表点击，共用无按键标记的观测窗。",
                          "搜索开始、发现、退出、列表按键都无同源时间戳，无法为某个 HCI 包标注搜索中或退出后。",
                          "V15 无同轮 Wi-Fi PCAP；GET 仅由 APP 读取。200 首次入网早于 Wi-Fi 抓包起点。",
                          "HCI 没有直接记录车端队列、角色 2、能力 5 或搜索进入/退出时的内部值。"])
    path = LAB / "out/226/field.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(f"{len(visits)} 次采集，6 个合并或成功窗口，3 个独立邀请；{path}")


if __name__ == "__main__":
    main()
