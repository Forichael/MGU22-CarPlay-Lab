"""离线抓包窗口和来源。只向报告输出协议事件及相对文件名。"""

import hashlib
import os
import re
import struct
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path


CTRL = "_carplay-ctrl._tcp.local"
CAFE = "00000000decafadedecadeafdecacafe"
SHANGHAI = timezone(timedelta(hours=8))
V15 = "bmw-v15-search-only-20261116/bluetooth/"
V17 = "bmw-v17-vehicle-20261117/bluetooth/"
V204 = "bmw-204-vehicle-20261122-201251/raw/"
IPHONE = "iPhone抓包数据/captures/"
V17_APP = "bmw-v17-vehicle-20261117/hypercar-session.log"
V17_APP_SHA256 = "8677df9de15867575978f75d7c3f13601bc35153bad9263b32ee4ea1835728ff"

# 文件指纹锁定证据版本。帧上界只用于验证文件末尾和报告覆盖。
SOURCES = {
    "a15": (V15 + "bt_hci_20261116_004701_d.complete.btsnoop", 65536, "d73753111a65b4487c3d31c8a0d192f5d48e921e9d2bb328cd08aeccc29d86d8"),
    "b15": (V15 + "bt_hci_20261116_010742_d.complete.btsnoop", 44475, "fcf8257d28bea9d174a8bf6eb9645c1406b8f3de4f7e4ef8d4257f24c95f5d07"),
    "b17": (V17 + "bt_hci_20261117_005905_d.complete.btsnoop", 20786, "6dd2e41df8ad551a496ddce598a8a711e0d54af07d086d668f589763fac7fa15"),
    "bt204": (V204 + "bluetooth/hci-279268.cfa", 10176, "5a8129b0521c9077aca0785d28f8301cd74b5492d0bf0f2e9070e50d52aa88a9"),
    "entry": (V204 + "wifi/entry.pcap0", 4303, "1bfe55516c9192934fedb7ee08b47e7e9118f6ec168cd904d6600667eb3f56d4"),
    "baseline": (V204 + "wifi/baseline-pcap0", 313, "9e6265f5bf18724bd7bb5e4172e3cb762a98943a573dbcbd66c6f23036e6a911"),
    "return": (V204 + "wifi/wifi.pcap0", 5706, "69d50ffae4220a0e846a7bedee7377bc6c425f4b86ee3789cc72c8a014b623f8"),
    "ibt": ("iphone-20261115-vehicle/manual-logs/selected/logs/Bluetooth/bluetoothd-hci-latest.pklg", 34782, "4c5c37f31ecd1a326a6c5be1c82e03f1def0ed0af35aa97aedd4e587584d34f0"),
    "iprev": (IPHONE + "bmw-manual-20261115-134254.pcapng", 4001, "4b23467f7d31276e5d214bbb89ccfe2a184a7a13a67ee2ffda3e196985d47046"),
    "iauto": (IPHONE + "自动连接/bmw-auto-20261115-134621.pcapng", 4109, "ed07be4e9da48edc8572dcb2029e854a23e81b60c02bb9053bc8418dcd4bafec"),
}

# 上海当地时间的半开区间；V17 两段来自独立一次车测。操作标签来源为现场反馈。
# 列分别为 HCI、发现与 TCP 标志、HTTP 全载荷。相同接口的不同副本分工以免重复计数。
WINDOWS = {
    "v15_first": ("首次列表失败（两次点击共享窗口）", 16, "01:05:27", "01:06:35", "a15", None, None),
    "v15_search": ("只搜索不选，返回点击成功", 16, "01:06:35", "01:06:45", "a15", None, None),
    "v15_manual_first": ("第一次手动断开后", 16, "01:07:39.25", "01:07:41.9", "a15", None, None),
    "v15_manual": ("第二次手动断开后", 16, "01:09:33.4", "01:09:42", "b15", None, None),
    "v15_manual_return": ("手动断开再走远，返回点击成功", 16, "01:10:30", "01:10:49", "b15", None, None),
    "v15_lock": ("保持投屏锁车到返回点击失败", 16, "01:11:55.65", "01:15:00", "b15", None, None),
    "v204_first": ("首次自动等待和列表失败", 22, "20:09:52", "20:10:31", "bt204", "entry", "baseline"),
    "v204_add": ("添加设备后，已开放的端口收到邀请", 22, "20:10:31", "20:10:34.5", "bt204", "entry", "baseline"),
    "v204_return": ("直接锁车，返车自动等待和列表失败", 22, "20:12:17", "20:12:49.650", "bt204", "entry", "return"),
    "iphone_previous": ("iPhone 上一轮使用旧端口", 15, "13:43:04", "13:43:10", None, "iprev", "iprev"),
    "iphone_auto": ("iPhone 冷返回，先旧后新", 15, "13:46:40", "13:46:50", "ibt", "iauto", "iauto"),
    "v17_manual_return": ("留出，手动断开返车后列表成功的无线链路", 17, "00:59:21", "00:59:30", "b17", None, None),
    "v17_lock_return": ("留出，直接锁车返车失败", 17, "01:01:37.885", "01:03:20.755", "b17", None, None),
}

HCI_FIELDS = ("hci_h4.direction packetlogger.type bthci_cmd.opcode bthci_cmd.bd_addr "
              "bthci_evt.code bthci_evt.link_type bthci_evt.status bthci_evt.bd_addr "
              "bthci_evt.connection_handle bthci_acl.chandle btsdp.pdu "
              "btsdp.tid btsdp.data_element.value.uuid_16 btsdp.data_element.value.custom_uuid "
              "btrfcomm.frame_type btrfcomm.channel").split()
HCI_SELECT = ("bthci_evt.code in {3,4,5} || bthci_cmd.opcode == 0x0405 || "
              "btsdp.pdu in {6,7} || btrfcomm.frame_type in {0x2f,0x43}")
NET_FIELDS = ("sll.ifindex sll.pkttype ip.src ip.dst ipv6.src ipv6.dst udp.payload "
              "tcp.stream tcp.flags tcp.srcport tcp.dstport tcp.seq_raw tcp.ack_raw "
              "http.request.method http.request.uri http.response.code http.request_in").split()
NET_SELECT = "mdns || tcp.flags.syn == 1 || tcp.flags.reset == 1 || http.request || http.response"


def rfcomm_frames(path, frame_numbers, tshark=None):
    fields = ["-T", "fields", "-e", "frame.number", "-e", "data.data"]
    display = " || ".join(f"frame.number == {frame}" for frame in frame_numbers)
    tshark = tshark or os.getenv("MGU_TSHARK", r"D:\Program Files\Wireshark\tshark.exe")
    output = subprocess.check_output([tshark, "-n", "-r", path, "-Y", display, *fields], text=True, timeout=45)
    frames = {int(number): bytes.fromhex(payload) for number, payload in
              (line.split("\t") for line in output.splitlines())}
    if frames.keys() != set(frame_numbers):
        raise ValueError(f"{path.name} 缺少指定的 RFCOMM 帧，请核对抓包版本")
    return frames


def identification_body(data):
    """校验完整 iAP2 链路帧和 CSM 头，只返回 0x1D01 的 TLV 正文。"""
    if (len(data) <= 16 or data[:2] != b"\xff\x5a" or int.from_bytes(data[2:4], "big") != len(data)
            or sum(data[:9]) % 256 or sum(data[9:]) % 256 or data[9:11] != b"\x40\x40"
            or int.from_bytes(data[11:13], "big") != len(data) - 10 or data[13:15] != b"\x1d\x01"):
        raise ValueError("需要完整且校验正确的 iAP2 0x1D01 识别帧")
    return data[15:-1]


def _load(root, tshark, key, hci):
    relative, last, digest = SOURCES[key]
    path = root / relative
    with path.open("rb") as source:
        actual_digest = hashlib.file_digest(source, "sha256").hexdigest()
    if actual_digest != digest:
        raise ValueError(f"抓包摘要与已登记原件不同：{relative}")
    fields = ["frame.number", "frame.time_epoch", *(HCI_FIELDS if hci else NET_FIELDS)]
    selector = HCI_SELECT if hci else NET_SELECT
    command = [str(tshark), "-n", "-r", str(path), "-Y",
               f"frame.number in {{1,{last}}} || ({selector})", "-T", "fields"]
    for field in fields:
        command.extend(["-e", field])
    proc = subprocess.run(command, capture_output=True, check=True)
    rows = []
    for line in proc.stdout.decode("utf-8").splitlines():
        row = dict(zip(fields, line.split("\t"), strict=True))
        row["frame"] = int(row["frame.number"])
        # 这批手机 HCI 原始 epoch 的 UTC 表示为上海墙钟，归一到与 PCAP 相同的 epoch。
        row["time"] = round(float(row["frame.time_epoch"]) - (28800 if hci else 0), 6)
        rows.append(row)
    if not rows or rows[0]["frame"] != 1 or rows[-1]["frame"] != last:
        raise ValueError(f"原件未读到登记的末帧：{relative}")
    meta = {"file": relative, "sha256": digest, "frames": last,
            "first_epoch": rows[0]["time"], "last_epoch": rows[-1]["time"],
            "raw_epoch_minus_seconds": 28800 if hci else 0}
    return rows, meta


def _event(source, row, kind, direction, **measurements):
    return dict(kind=kind, file=SOURCES[source][0], frame=row["frame"],
                time_epoch=row["time"], direction=direction, **measurements)


def _hci_events(source, rows, peer):
    events = []
    peer_handles = set()
    directory_requests = {}
    for r in rows:
        code, handle = r["bthci_evt.code"], r["bthci_evt.connection_handle"]
        if r["bthci_cmd.opcode"] == "0x0405" and r["bthci_cmd.bd_addr"] == peer:
            events.append(_event(source, r, "phone_acl_create", "phone_to_car"))
        if code == "0x04" and r["bthci_evt.bd_addr"] == peer and r["bthci_evt.link_type"] == "0x01":
            events.append(_event(source, r, "car_acl_request", "car_to_phone"))
        if code == "0x03" and r["bthci_evt.status"] == "0x00":
            peer_handles.discard(handle)
            if r["bthci_evt.bd_addr"] == peer and r["bthci_evt.link_type"] == "0x01":
                peer_handles.add(handle)
                events.append(_event(source, r, "acl_connected", "controller_to_host"))
        if code == "0x05" and handle in peer_handles:
            peer_handles.remove(handle)
            directory_requests = {k: v for k, v in directory_requests.items() if k[0] != handle}
            events.append(_event(source, r, "acl_disconnect", "controller_to_host"))
        if r["bthci_acl.chandle"] not in peer_handles:
            continue
        inbound = r["hci_h4.direction"] == "0x01" or r["packetlogger.type"] == "0x03"
        direction = "car_to_phone" if inbound else "phone_to_car"
        transaction = (r["bthci_acl.chandle"], r["btsdp.tid"])
        custom = r["btsdp.data_element.value.custom_uuid"].split(",")
        if r["btsdp.pdu"] == "0x06" and inbound:
            directory_requests.pop(transaction, None)
            if CAFE in custom:
                events.append(_event(source, r, "cafe", direction))
            elif custom == [""] and r["btsdp.data_element.value.uuid_16"] == "0x0100":
                directory_requests[transaction] = r["frame"]
        elif r["btsdp.pdu"] == "0x07" and not inbound:
            request = directory_requests.pop(transaction, None)
            if request is not None and CAFE in custom:
                events.append(_event(source, r, "directory_cafe", direction, request_frame=request))
        channel = int(r["btrfcomm.channel"] or 0)
        if channel and r["btrfcomm.frame_type"] == "0x2f" and inbound:
            events.append(_event(source, r, "rfcomm_open", direction, channel=channel))
        if channel and r["btrfcomm.frame_type"] == "0x43":
            events.append(_event(source, r, "rfcomm_disc", direction, channel=channel))
    return events


def _name(data, pos):
    # DNS 压缩指针只跳到当前名称之前，避免畸形指针循环。
    labels = []
    visited = set()
    end = None
    while data[pos]:
        if pos in visited:
            raise ValueError("循环的 DNS 标签")
        visited.add(pos)
        n = data[pos]
        if n & 0xc0 == 0xc0:
            target = struct.unpack_from(">H", data, pos)[0] & 0x3fff
            if target >= pos:
                raise ValueError("无效 DNS 指针")
            end = end if end is not None else pos + 2
            pos = target
            continue
        if n > 63 or pos + n >= len(data):
            raise ValueError("不完整的 DNS 标签")
        labels.append(data[pos+1:pos+1+n].lower())
        pos += n + 1
    return b".".join(labels), end if end is not None else pos + 1


def _dns_records(raw):
    """按同一个 RR 取 owner、TTL 和端口。256 字节入口包允许读到完整的前置 RR。"""
    data = bytes.fromhex(raw)
    try:
        _, flags, qd, an, ns, ar = struct.unpack_from(">6H", data)
        pos = 12
        for _ in range(qd):
            name, pos = _name(data, pos)
            kind, _ = struct.unpack_from(">HH", data, pos)
            pos += 4
            if not flags & 0x8000 and name == CTRL.encode() and kind == 12:
                yield "ptr", None
        for _ in range(an + ns + ar):
            name, pos = _name(data, pos)
            kind, _, ttl, length = struct.unpack_from(">HHIH", data, pos)
            pos += 10
            if pos + length > len(data):
                return
            if flags & 0x8000 and name.endswith(b"." + CTRL.encode()) and kind == 33 and ttl and length >= 7:
                yield "srv", struct.unpack_from(">H", data, pos + 4)[0]
            pos += length
    except (IndexError, ValueError, struct.error):
        return


def _ip(r, end):
    return r[f"ip.{end}"] or r[f"ipv6.{end}"]


def _network_events(source, rows, car, historic_ports):
    """同一四元组归属同一个 tshark tcp.stream；200 还须指回实际 GET 帧。"""
    events = []
    android = source in {"entry", "baseline", "return"}
    phones, ports = set(), set(historic_ports)
    decoded = {}
    for r in rows:
        if not r["udp.payload"] or (android and r["sll.ifindex"] != "24"):
            continue
        records = list(_dns_records(r["udp.payload"]))
        decoded[r["frame"]] = records
        src = _ip(r, "src")
        if src != car and (not android or r["sll.pkttype"] == "4"):
            for kind, port in records:
                if kind == "srv":
                    # 回看全窗的已知端点，避免漏掉本次公告之前的旧缓存拨号；
                    # 公告事件仍保留原始帧和时间，不推定车机已得知端口。
                    phones.add(src)
                    ports.add(port)
    syns, gets = {}, {}
    for r in rows:
        if android and r["sll.ifindex"] != "24":
            continue
        src, dst = _ip(r, "src"), _ip(r, "dst")
        for record, port in decoded.get(r["frame"], ()):
            if record == "ptr" and src == car and r["ip.src"]:
                events.append(_event(source, r, "ctrl_ptr", "car_to_network"))
            elif record == "srv" and src != car and (not android or r["sll.pkttype"] == "4"):
                events.append(_event(source, r, "srv", "phone_to_network", port=port))
        if not r["tcp.stream"]:
            continue
        stream = int(r["tcp.stream"])
        flags = int(r["tcp.flags"], 16)
        remote_port = int(r["tcp.dstport"])
        # Android 侧还覆盖车网 IPv6：对本机接口的该端口计所有入站 SYN，未知来源不冒称车机。
        ingress = (android and r["sll.pkttype"] == "0") or (src == car and dst in phones)
        if ingress and remote_port in ports and flags & 0x12 == 0x02:
            direction = "car_to_phone" if src == car else "peer_to_phone"
            syns[stream] = (r["frame"], int(r["tcp.seq_raw"]), src, dst)
            events.append(_event(source, r, "syn", direction, port=remote_port, stream=stream))
        if stream in syns:
            frame, seq, request_src, request_dst = syns[stream]
            if (flags & 0x14 == 0x14 and src == request_dst and dst == request_src
                    and int(r["tcp.ack_raw"]) == (seq + 1) % 2**32):
                events.append(_event(source, r, "reset", "phone_to_car", port=int(r["tcp.srcport"]),
                                     syn_frame=frame, stream=stream))
        if (ingress and src == car and remote_port in ports and r["http.request.method"] == "GET"
                and r["http.request.uri"].split("?", 1)[0] == "/ctrl-int/1/connect"):
            gets[r["frame"]] = (stream, remote_port, src, dst)
            events.append(_event(source, r, "get", "car_to_phone", port=remote_port, stream=stream))
        if r["http.response.code"] == "200" and r["http.request_in"]:
            request = int(r["http.request_in"])
            if gets.get(request) == (stream, int(r["tcp.srcport"]), dst, src):
                events.append(_event(source, r, "ok_200", "phone_to_car", port=int(r["tcp.srcport"]),
                                     stream=stream, request_frame=request))
    return events


def _anchor(rows, frame, field):
    value = next((r[field] for r in rows if r["frame"] == frame), "")
    if not value:
        raise ValueError(f"原件中未解码出角色参照帧 {frame} 的 {field}")
    return value


def _v17_app(docs_root, windows):
    raw = (docs_root / V17_APP).read_bytes()
    if hashlib.sha256(raw).hexdigest() != V17_APP_SHA256:
        raise ValueError("V17 APP 日志摘要与登记值不同")
    lines = []
    for number, line in enumerate(raw.decode("utf-8-sig").splitlines(), 1):
        time = re.match(r"^(\d\d:\d\d:\d\d\.\d{3})  (.*)", line)
        if time:
            stamp = datetime.fromisoformat("2026-11-17T" + time[1]).replace(tzinfo=SHANGHAI)
            lines.append((number, stamp.timestamp(), time[2]))
    for name, attempt, network in (("v17_manual_return", 3, 253), ("v17_lock_return", 5, 254)):
        window = windows[name]
        lo, hi = window["start_epoch"], window["end_epoch"]
        if not lines or lines[0][1] > lo or lines[-1][1] < hi:
            raise ValueError(f"{name} 的 APP 日志没有覆盖观察时段")
        anchors, sockets, receipts = [], set(), set()
        complete_headers = 0
        callback = None
        closed_without_invite = False
        listener_seen = False
        for line, stamp, body in lines:
            if not lo <= stamp < hi:
                continue
            kind = None
            accept = re.match(r"CTRL-TRACE-v10: tcpAccepted id=(\d+) .* network=(\d+) .* attempt=(\d+) ", body)
            header = re.match(r"CTRL-TRACE-v10: header id=(\d+) bytes=\d+ end=complete "
                              r"elapsed=\d+ms \[GET /ctrl-int/1/connect HTTP/1\.1\]", body)
            lease = re.match(r"CTRL-LEASE-v15: (receive|consume) receipt=(\d+) attempt=(\d+)\b", body)
            if accept and (int(accept[3]), int(accept[2])) == (attempt, network):
                sockets.add(accept[1])
                kind = "app_tcp_accepted"
            elif header and header[1] in sockets:
                complete_headers += 1
                kind = "app_get"
            elif lease and int(lease[3]) == attempt:
                if lease[1] == "receive":
                    receipts.add(lease[2])
                    kind = "app_receipt"
                elif lease[2] in receipts:
                    kind = "app_consumed"
            elif (body.startswith("CTRL-TRACE-v10: advertise ") and f" network={network} " in body
                  and " acceptAlive=true " in body):
                listener_seen = True
                kind = "app_listener"
            elif body.startswith(f"ATTEMPT#{attempt} "):
                if " invite=true " in body and "CTRL_INVITED@" in body and callback != 1:
                    # 此版本只有 onDiagnostic(Event.INVITED) 写入此里程碑。
                    callback, kind = 1, "app_diagnostic_invited"
                elif (" outcome=STOPPED " in body and " invite=false " in body
                      and " last=CTRL_REGISTERED " in body):
                    closed_without_invite, kind = True, "app_closed_no_invite"
            if kind:
                anchors.append(dict(kind=kind, line=line, time_epoch=stamp, file=V17_APP,
                                    attempt=attempt, network=network))
        bounded_negative = listener_seen and closed_without_invite
        window.update(app_get=complete_headers if complete_headers or bounded_negative else None,
                      app_receipt=len(receipts) if receipts or bounded_negative else None,
                      app_callback=callback if callback is not None else (0 if bounded_negative else None),
                      app_business_callback_count=None, app_events=anchors)
        window["coverage"]["app_log"] = V17_APP
        window["gaps"].append("onInvitation 业务回调无独立计数；app_callback 为本 attempt 的 "
                              "onDiagnostic(INVITED) 里程碑有无。app_get 为 APP 读全的邀请请求头。")
    return {"file": V17_APP, "sha256": V17_APP_SHA256, "first_epoch": lines[0][1],
            "last_epoch": lines[-1][1], "first_timestamp_line": lines[0][0],
            "last_timestamp_line": lines[-1][0]}


def read_observations(docs_root: Path, tshark: Path) -> dict:
    """重新读取实包。None 表示缺少相应介质；0 表示在指定时窗和接口没有观测到。"""
    bt_keys = {"a15", "b15", "b17", "bt204", "ibt"}
    captures = {k: _load(docs_root, tshark, k, k in bt_keys) for k in SOURCES}
    # 已知对端从非留出成功样本取地址。仅用于过滤，不写入报告。
    car_bt = _anchor(captures["bt204"][0], 6875, "bthci_evt.bd_addr")
    car_ip = _anchor(captures["baseline"][0], 101, "ip.src")
    iphone_car = _anchor(captures["iprev"][0], 515, "ip.src")
    events = {k: _hci_events(k, captures[k][0], car_bt) for k in bt_keys}
    events["iprev"] = _network_events("iprev", captures["iprev"][0], iphone_car, ())
    old = {e["port"] for e in events["iprev"] if e["kind"] == "ok_200"}
    events["iauto"] = _network_events("iauto", captures["iauto"][0], iphone_car, old)
    for key in ("baseline", "return", "entry"):
        # 入口包跨代连续：返车同时检查走远前用过、新代又公告的端口。
        prior = {e["port"] for e in events.get("baseline", []) if e["kind"] == "ok_200"}
        events[key] = _network_events(key, captures[key][0], car_ip, prior)

    windows = {}
    for name, (title, day, start, end, bt, transport, payload) in WINDOWS.items():
        def epoch(clock):
            return datetime.fromisoformat(f"2026-11-{day}T{clock}").replace(tzinfo=SHANGHAI).timestamp()

        lo, hi = epoch(start), epoch(end)
        selected, gaps, coverage = [], [], {}
        for layer, key, kinds in (("hci", bt, None),
                                  ("discovery_tcp", transport, {"ctrl_ptr", "srv", "syn", "reset"}),
                                  ("control_http", payload, {"get", "ok_200"})):
            coverage[layer] = SOURCES[key][0] if key else None
            if key is None:
                gaps.append(f"{layer} 无本轮原包，不能判定该层的网络动作")
                continue
            meta = captures[key][1]
            if meta["first_epoch"] > lo or meta["last_epoch"] < hi:
                raise ValueError(f"{name} 的 {layer} 文件未覆盖指定时窗")
            selected.extend(e for e in events[key] if lo <= e["time_epoch"] < hi
                            and (kinds is None or e["kind"] in kinds))
        selected.sort(key=lambda e: e["time_epoch"])
        result = dict(label=title, holdout=name.startswith("v17_"), start_epoch=lo, end_epoch=hi,
                      local_window=f"2026-11-{day} [{start}, {end}) +08:00", events=selected,
                      coverage=coverage, gaps=gaps)
        if transport is not None:
            known = {e["port"] for e in events[transport] if e["kind"] == "srv"}
            if transport == "iauto":
                known.update(old)
            if transport == "entry":
                known.update(e["port"] for e in events["baseline"] if e["kind"] == "ok_200")
            result["syn_ports_checked"] = sorted(known)
        if name == "iphone_auto":
            attempts = [e for e in selected if e["kind"] == "syn"]
            if len(attempts) == 2:
                result["syn_interval_s"] = round(attempts[1]["time_epoch"] - attempts[0]["time_epoch"], 6)
        for kind, key in (("cafe", bt), ("syn", transport), ("get", payload), ("ok_200", payload)):
            result[kind] = sum(e["kind"] == kind for e in selected) if key else None
        last_disconnect = next((e for e in selected if e["kind"] == "acl_disconnect"), None)
        if last_disconnect and name in {"v15_manual_first", "v15_manual", "v15_lock"}:
            reconnect = next((e for e in selected if e["kind"] == "car_acl_request"
                              and e["time_epoch"] > last_disconnect["time_epoch"]), None)
            if reconnect:
                result["reconnect_delay_s"] = round(reconnect["time_epoch"] - last_disconnect["time_epoch"], 3)
        windows[name] = result
    sources = {k: pair[1] for k, pair in captures.items()}
    sources["app17"] = _v17_app(docs_root, windows)
    return {"windows": windows, "sources": sources,
            "limits": ["操作名称取自现场反馈，点击无同源时间戳。仅报告观察窗内的协议事件。",
                       "手机 HCI、手机接口和 iPhone 局域网抓包均无法读取车内角色、队列、回调或判定其因果。",
                       "V15 与 V17 无同轮 Wi-Fi PCAP。204 返车以入口包与全载荷共同覆盖为界。",
                       "IPv4 控制 PTR 按已识别车端地址计，SRV 只计正 TTL 的服务应答；HTTP 200 与请求逐流配对。"]}
