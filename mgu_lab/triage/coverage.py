"""Operation windows and evidence sufficiency for negative network observations."""

import ipaddress
import re
from collections import defaultdict
from pathlib import PurePosixPath

from .align import ref


def effective_time(event):
    return event.get("aligned_epoch", event.get("epoch"))


def within(event, start, end):
    time = effective_time(event)
    return time is not None and (start is None or time >= start) and (end is None or time < end)


def _contained(start, end, spans):
    if start is None or end is None:
        return None
    cursor = start
    missing = []
    for left, right in sorted(spans):
        if right <= cursor:
            continue
        if left > cursor:
            missing.append({"start_epoch": cursor, "end_epoch": min(left, end)})
        cursor = max(cursor, right)
        if cursor >= end:
            break
    if cursor < end:
        missing.append({"start_epoch": cursor, "end_epoch": end})
    return missing


def capture_spans(files):
    groups = defaultdict(list)
    for file in files:
        if not (file.get("first") and file.get("last")):
            continue
        path = PurePosixPath(file["file"])
        stem = re.sub(r"(?<=pcap)(?:[._-]?\d+)(?=(?:\.gz)?$)", "", path.name.lower())
        stem = stem.replace("baseline-pcap", "wifi.pcap")
        stem = re.sub(r"(\.(?:cfa|btsnoop|pklg|snoop))[._-]\d+$", r"\1", stem)
        groups[path.parent / stem].append(file)
    gaps = []
    for files in groups.values():
        files.sort(key=lambda f: f["first"]["epoch"])
        boundary = files[0]
        for file in files[1:]:
            seconds = file["first"]["epoch"] - boundary["last"]["epoch"]
            if seconds > 0:
                gaps.append({"before": boundary["last"], "after": file["first"],
                             "seconds": round(seconds, 6),
                             "status": "unknown",
                             "reason": "相邻分卷末帧与首帧之间未观测到帧，可能是静默或采集空窗"})
            if file["last"]["epoch"] > boundary["last"]["epoch"]:
                boundary = file
    return gaps


def _window(id, left, right, reason=None):
    return {"id": id, "start_epoch": effective_time(left) if left else None,
            "end_epoch": effective_time(right) if right else None,
            "start_evidence": ref(left) if left else None, "end_evidence": ref(right) if right else None,
            "boundary_status": "observed" if left and right and not reason else "unknown",
            "boundary_reason": reason}


def _wifi_ip(mark):
    match = re.search(r"\bUP\s+([\d.]+)/\d+", mark.get("excerpt", ""))
    return match[1] if mark["label"] == "wifi_address" and match else None


def _semantic_label(label):
    val = label.removeprefix("mark:").lower().replace("-", "_")
    if "等待" in val or re.search(r"(?:auto.*wait|wait.*auto)", val):
        return "auto_wait"
    if "列表" in val or re.search(r"(?:list.*(?:click|tap)|(?:click|tap).*list|paired_list)", val):
        return "first_list_click"
    if "添加" in val or re.search(r"add_(?:device|pair)|pairing", val):
        return "add_device"
    if "按键" in val or re.search(r"steering_key|hid_key", val):
        return "steering_key"
    if "失败" in val or re.search(r"fail_hold|failure_hold", val):
        return "fail_hold"
    if "返车" in val or re.search(r"return|unlock", val):
        return "return"
    if "锁车" in val or re.search(r"(?:^|_)lock(?:_|$)", val):
        return "lock"
    return None


def operation_windows(timeline, pcap_files):
    marks = sorted((e for e in timeline if e["kind"] == "capture_mark"), key=lambda e: e["epoch"])
    if len({mark["file"] for mark in marks}) > 1:
        return [_window("capture", None, None, "存在多份独立操作时间线，无法选择本轮窗口")]
    if not marks:
        attempts = [e for e in timeline if e["kind"] == "app_attempt" and e["epoch"] is not None
                    and e["outcome"] in {"STOPPED", "FAILED"} and e["trigger"] == "known-wifi"
                    and e["elapsed_ms"] and "CTRL_REGISTERED" in e["milestones"]
                    and "CTRL_INVITED" not in e["milestones"]]
        if attempts:
            recent = attempts[-1]
            start = recent["epoch"] - recent["elapsed_ms"] / 1000
            window = _window("app_return_attempt", None, recent,
                             "按 App 最近一次已结束的已知车网尝试推定，缺独立操作标记")
            window["start_epoch"] = start
            window["start_evidence"] = ref(recent)
            window["end_epoch"] += 0.000001
            return [window]
        if len(pcap_files) == 1 and pcap_files[0].get("first"):
            first, last = pcap_files[0]["first"], pcap_files[0]["last"]
            window = _window("capture", first, last, "操作标记缺失，仅有抓包起止时间")
            window["end_epoch"] += 0.000001
            return [window]
        return [_window("capture", None, None, "缺少可定位本轮操作的时间线")]
    windows = []
    checkpoint = next((mark for mark in marks if mark["label"] == "first_carplay_session"), None)
    sealed = next((mark for mark in reversed(marks) if mark["label"] == "sealed"), None)
    stop = sealed or next((mark for mark in reversed(marks) if mark["label"] == "user_mark"), None)
    semantic = [(mark, _semantic_label(mark["label"])) for mark in marks if mark["label"].startswith("mark:")]
    boundaries = [(mark, label) for mark, label in semantic if label]
    # Treat a marker named *_end as an end, rather than starting a second round.
    used = defaultdict(int)
    for index, (mark, label) in enumerate(boundaries):
        if re.search(r"(?:end|finish|stop|结束)$", mark["label"], re.I):
            continue
        end = boundaries[index + 1][0] if index + 1 < len(boundaries) else stop
        used[label] += 1
        id = label if used[label] == 1 else f"{label}_{used[label]}"
        if end and end["epoch"] > mark["epoch"]:
            windows.append(_window(id, mark, end))
    if checkpoint:
        old_up = next((mark for mark in reversed(marks) if mark["epoch"] <= checkpoint["epoch"]
                       and _wifi_ip(mark)), None)
        if not any(w["id"] == "add_device" for w in windows):
            initial = _window("initial_session", old_up, checkpoint,
                              "缺少本轮连接开始标记" if old_up is None else None)
            # Second-resolution markers delimit a second, not an exact packet instant.
            if str(checkpoint["raw_time"]).isdigit():
                initial["end_epoch"] += 1
            windows.insert(0, initial)
        downs = [mark for mark in marks if mark["epoch"] > checkpoint["epoch"]
                 and mark["label"] == "wifi_address" and re.search(r"\bDOWN\b", mark["excerpt"])]
        if old_up and downs and not any(w["id"] == "return" for w in windows):
            # Do not interpret a later home SSID address as a return to this vehicle.
            resumed = next((mark for mark in marks if mark["epoch"] > downs[-1]["epoch"]
                            and _wifi_ip(mark) == _wifi_ip(old_up)), None)
            if resumed and stop and stop["epoch"] > resumed["epoch"]:
                windows.append(_window("return", resumed, stop,
                                       "根据同一 IPv4 地址恢复推定，缺少返车开始操作标记"))
        disconnect = downs[0] if downs else stop
        if disconnect and disconnect["epoch"] > checkpoint["epoch"] + 1:
            after = _window("post_checkpoint", checkpoint, disconnect,
                            "有采集检查点，缺少后续操作标记")
            after["start_epoch"] = max(after["start_epoch"], windows[0]["end_epoch"] or after["start_epoch"])
            windows.insert(1, after)
    if not windows:
        windows.append(_window("capture", marks[0], stop or marks[-1],
                               "缺少区分连接尝试的独立操作标记"))
    return windows


def _role_pairs(packets, ads, pairs):
    # Accept only pairs corroborated by an actual control GET or a directed
    # response carrying the phone's service record. Multicast alone adds no pair.
    interfaces = {(ad["file"], ad["interface_id"], ad["ifindex"]) for ad in ads}
    locations = []
    directions = {"car_to_phone": None, "phone_to_car": None}
    for packet in packets:
        if packet.get("protocol") not in {"tcp", "udp"}:
            continue
        src, dst = packet["src"], packet["dst"]
        if (src, dst) in pairs:
            direction = "car_to_phone"
        elif (dst, src) in pairs:
            direction = "phone_to_car"
        else:
            continue
        # On Linux cooked captures the control interface is known from mDNS;
        # a file without mDNS can still corroborate the same kernel ifindex.
        if interfaces and not any(
            (packet["file"] == file and packet["interface_id"] == interface
             and packet["ifindex"] == index) or (index is not None and index == packet["ifindex"])
            for file, interface, index in interfaces
        ):
            continue
        locations.append(packet)
        if directions[direction] is None:
            directions[direction] = ref(packet)
    return directions, locations


def audit_window(window, packets, events, sessions, pairs, pcap_files, coverage_issues):
    start, end = window["start_epoch"], window["end_epoch"]
    local = [p for p in packets if within(p, start, end)]
    ads = [e for e in events if e.get("role") == "phone_advertisement" and e.get("rrtype") == "SRV"]
    local_ads = [ad for ad in ads if within(ad, start, end)]
    local_pairs = {pair for pair in pairs if any(a["src"] == pair[1] for a in local_ads)}
    local_pairs.update((s["source"], s["destination"]) for s in sessions if s["control"] and
                       any(within(h["request"], start, end) for h in s["http"]))
    directions, visible = _role_pairs(local, local_ads, local_pairs)
    past = [a for a in ads if start is not None and a["epoch"] is not None and a["epoch"] < start
            and any((ad["src"] == a["src"] and ad["name"] == a["name"]) for ad in local_ads)]
    old_ads = {}
    for ad in past:
        if ad["src"] not in old_ads or old_ads[ad["src"]]["epoch"] < ad["epoch"]:
            old_ads[ad["src"]] = ad
    new_ports = {(a["src"], a["port"]) for a in local_ads}
    old_ports = {(a["src"], a["port"]) for a in old_ads.values()} - new_ports
    reset_sessions = [s for s in sessions if s["matching_rst_ack"] and s["syns"]
                      and within(s["syns"][0], start, end) and within(s["matching_rst_ack"], start, end)
                      and (s["source"], s["destination"]) in local_pairs
                      and any(a["src"] == s["destination"] and a["port"] != s["destination_port"]
                              and s["matching_rst_ack"]["epoch"] <= a["epoch"] for a in local_ads)]
    old_ports.update((s["destination"], s["destination_port"]) for s in reset_sessions)
    addresses = {a["src"] for a in local_ads}
    visible_ports = new_ports | old_ports
    syns = defaultdict(list)
    for session in sessions:
        endpoint = session["destination"], session["destination_port"]
        if session["control"] or endpoint in visible_ports:
            for syn in session["syns"]:
                if within(syn, start, end):
                    syns[endpoint].append(syn)
    visible_files = {p["file"] for packet in visible for p in (packet, *packet.get("copies", ()))}
    spans = [(f["first"]["epoch"], f["last"]["epoch"] + 0.000001) for f in pcap_files
             if f["status"] == "observed" and f.get("first") and f["file"] in
             visible_files]
    gaps = _contained(start, end, spans)
    reasons = []
    if not pcap_files:
        reasons.append("缺少同轮 Wi-Fi PCAP（含车机与手机双向单播）")
    elif not local:
        reasons.append("关键窗口无可用 Wi-Fi PCAP 帧")
    else:
        if not directions["car_to_phone"]:
            reasons.append("关键窗口缺可确认车机→手机方向的单播")
        if not directions["phone_to_car"]:
            reasons.append("关键窗口缺可确认手机→车机方向的单播")
        if gaps:
            reasons.append("窗口存在捕获首尾截断或未覆盖区间")
    if start is None or end is None:
        reasons.append("关键窗口起止不可定位")
    if pcap_files and not addresses and not local_pairs:
        reasons.append("本窗口手机控制地址或车机对端无法唯一关联")
    if local and window["boundary_status"] == "unknown" and window["boundary_reason"]:
        reasons.append(window["boundary_reason"])
    if window["id"] in {"return", "app_return_attempt"} and not any(
        _semantic_label(e["label"]) == "first_list_click" for e in events
        if e["kind"] == "capture_mark" and e["label"].startswith("mark:") and within(e, start, end)
    ):
        reasons.append("缺独立操作标记，无法拆分自动等待与首次点列表")
    pcap_reasons = reasons.copy()
    reasons.extend(coverage_issues)
    directions_by_address = defaultdict(set)
    for packet in visible:
        if (packet["src"], packet["dst"]) in local_pairs:
            directions_by_address[packet["dst"]].add("car_to_phone")
        if (packet["dst"], packet["src"]) in local_pairs:
            directions_by_address[packet["src"]].add("phone_to_car")
    packet_count = sum(len(value) for value in syns.values())
    return {**window, "status": "unknown" if reasons else "observed", "reasons": reasons,
            "pcap_packets_in_window": len(local) if pcap_files else None,
            "unicast_directions": directions, "uncovered_intervals": gaps,
            "advertisements": sorted({(ad["src"], ad["port"]): ad for ad in reversed(local_ads)}.values(),
                                     key=lambda ad: ad["epoch"] or 0),
            "control_syn_count": packet_count if packet_count or not reasons else None,
            "observed_syn_count": packet_count if pcap_files and local else None,
            "port_observations": [
                {"address": address, "port": port,
                 "role": "new" if (address, port) in new_ports else "previous",
                 "observed_syn_count": len(syns[address, port]),
                 "status": ("observed" if syns[address, port] else "unknown" if
                            pcap_reasons or coverage_issues or len(directions_by_address[address]) < 2
                            else "not_observed"),
                 "evidence": [ref(e) for e in syns[address, port]] or [
                     ref(next(a for a in reversed(local_ads + list(old_ads.values()))
                              if (a["src"], a["port"]) == (address, port)))
                 ]}
                for address, port in sorted(visible_ports)
            ]}
