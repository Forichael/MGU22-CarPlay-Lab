"""Analyze captures and compare like protocol stages with explicit evidence gates."""

import re
from collections import Counter, defaultdict
from pathlib import Path
from xml.etree.ElementTree import ParseError

from .align import align, ref, unknown_alignment
from .app_log_reader import metadata_clock, read_app, read_text
from .coverage import audit_window, capture_spans, effective_time, operation_windows, within
from .hci_reader import read_hci
from .inventory import inventory
from .network import network_events, old_port_recovery
from .pcap_reader import deduplicate, read_pcap, tshark_path


SCHEMA_VERSION = 1
STAGES = {
    "acl": "蓝牙 ACL", "sdp": "SDP", "rfcomm": "RFCOMM", "bt_iap2": "蓝牙 iAP2",
    "wifi_bound": "车机 Wi-Fi", "mdns": "mDNS 控制口公告", "control_tcp": "控制 TCP",
    "control_http": "控制 HTTP", "invite": "邀请收据", "rtsp": "AirPlay / RTSP",
    "wifi_iap2": "Wi-Fi iAP2", "media": "媒体首帧",
}
SOURCE_NAMES = {
    "pcap": "Wi-Fi PCAP", "hci": "蓝牙 HCI", "app": "App 日志", "timeline": "操作时间线",
    "metadata": "元数据", "capture_log": "采集状态日志", "wire": "wire 事件流", "system": "系统快照",
}


def _coverage(files):
    result = {}
    for kind, label in SOURCE_NAMES.items():
        entries = files[kind]
        warnings = [f"{entry['file']} · {warning}" for entry in entries for warning in entry["warnings"]]
        if not entries:
            warnings.append(f"缺少{label}" if not label.isascii() else f"缺少 {label}")
        result[kind] = {"status": "observed" if entries and all(e["status"] == "observed" for e in entries)
                        else "unknown", "files": entries, "warnings": warnings}
    return result


def _capture_error(source, error):
    return {"file": source.name, "bytes": source.size, "status": "unknown", "frames": None,
            "first": None, "last": None, "duplicate_frames": 0, "interfaces": [],
            "warnings": [str(error)]}


def _clock_alignment(hci_events, app_events, network, captures, app_clock, app_ref):
    hci = {}
    for capture in captures:
        source = capture["file"]
        events = [event for event in hci_events if event["file"] == source]
        fit = align(events, app_events)
        hci[source] = fit
        for event in events:
            event["clock_confidence"] = fit["confidence"]
            if fit["status"] == "aligned" and event["epoch"] is not None:
                event["aligned_epoch"] = round(event["epoch"] + fit["offset_seconds"], 6)
    pcap_anchors = []
    for event in app_events:
        if event["kind"] != "control_accept" or event["epoch"] is None or "peer" not in event:
            continue
        peer = event["peer"].lstrip("/").replace("[", "").replace("]", "")
        local = event["local"].lstrip("/").replace("[", "").replace("]", "")
        key = (peer, local)
        event["anchor_key"] = key
        pcap_anchors.append(event)
    pcap_events = [dict(e, kind="control_accept", anchor_key=(f"{e['src']}:{e['sport']}",
                   f"{e['dst']}:{e['dport']}")) for e in network if e["kind"] == "http_request" and e["control"]]
    # GET is a proxy anchor for socket accept, with scheduling and client-write latency.
    pcap = align(pcap_events, pcap_anchors)
    if pcap["status"] == "aligned":
        pcap["anchor_semantics"] = "同一四元组的 App accept 与 PCAP HTTP GET，残差含应用/网络延迟"
    return {"reference": "app_wall_time", "app_datetime_source": app_clock,
            "app_datetime_evidence": app_ref, "hci_to_app": hci, "pcap_to_app": pcap}


def _hci_duplicates(fingerprints):
    grouped = defaultdict(list)
    for location, digest in fingerprints:
        if location["raw_time"] and digest:
            grouped[location["raw_time"], digest].append(location)
    duplicates = []
    for members in grouped.values():
        by_file = defaultdict(list)
        for location in members:
            by_file[location["file"]].append(location)
        if len(by_file) > 1:
            for index in range(max(map(len, by_file.values()))):
                copies = [locations[index] for locations in by_file.values() if index < len(locations)]
                duplicates.extend((copies[0], copy) for copy in copies[1:])
    return duplicates


def _deduplicate_hci_events(events, duplicates):
    same = {(copy["file"], copy["frame"]): original for original, copy in duplicates}
    by_event = defaultdict(list)
    for event in events:
        original = same.get((event["file"], event["frame"]), event)
        key = (original["file"], original["frame"], event["kind"], event.get("seq"), event.get("message_id"))
        by_event[key].append(event)
    unique = []
    for group in by_event.values():
        event = max(group, key=lambda e: ("aligned_epoch" in e, e.get("acl_lifecycle") is not None))
        if len(group) > 1:
            event["copies"] = [ref(copy) for copy in group if copy is not event]
        unique.append(event)
    return unique


def _duplicates_report(files, duplicates):
    count = Counter(copy["file"] for _, copy in duplicates)
    for file in files:
        file["duplicate_frames"] = count[file["file"]]
        file["unique_frames"] = file["frames"] - file["duplicate_frames"] if file["frames"] is not None else None
    return [{"retained": ref(original), "duplicate": ref(copy)} for original, copy in duplicates]


def _capture_issues(files, timeline):
    reasons = []
    if any(f["status"] == "unknown" for f in files):
        reasons.append("至少一份 Wi-Fi 分卷为空或读取不完整")
    for event in timeline:
        if event["kind"] != "capture_status":
            continue
        if event["metric"] == "kernel_drops" and event["value"] > 0:
            reasons.append(f"{event['file']} L{event['line']} 有内核丢包")
        elif event["metric"] == "discarded_tail" and event["value"] > 0 and re.search(
            r"(?:wifi|entry|baseline|previous)[^\s]*pcap", event["excerpt"], re.I
        ):
            reasons.append(f"{event['file']} L{event['line']} 有未保留的分卷尾部")
        elif event["metric"] == "capture_state" and event["value"] == "INTERRUPTED":
            reasons.append(f"{event['file']} L{event['line']} 采集标为中断")
    return reasons


def _in_scope(event, window):
    start, end = window["start_epoch"], window["end_epoch"]
    return (start is None and end is None) or within(event, start, end)


def _window_stages(window, timeline, sessions):
    evidence = defaultdict(list)
    mapping = {"acl_connected": "acl", "sdp_response": "sdp", "rfcomm_open": "rfcomm",
               "bt_iap2_message": "bt_iap2", "invite_receipt": "invite",
               "rtsp": "rtsp", "rtsp_wire": "rtsp", "media_frame": "media", "control_accept": "control_tcp",
               "wifi_iap2": "wifi_iap2", "wifi_iap2_aa03_ack": "wifi_iap2"}

    def add(stage, event):
        location = ref(event)
        if stage and location not in evidence[stage]:
            evidence[stage].append(location)

    for event in timeline:
        if event.get("status") == "unknown" or not _in_scope(event, window):
            continue
        if window["start_epoch"] is not None and event.get("clock_confidence") in ("none", "low"):
            continue
        kind = event["kind"]
        if kind == "sdp_response" and not (
            event.get("query_uuids") or any(r["service_uuids"] for r in event["records"])
        ):
            continue
        if kind == "rfcomm_open" and "frame" in event and not event.get("channel"):
            continue
        stage = mapping.get(kind)
        if kind == "rtsp" and event.get("action") not in {"rx", "eof"}:
            stage = None
        if kind == "rtsp_wire" and event.get("status_code") is None:
            stage = None
        if kind == "wifi_iap2" and event.get("direction") != "RX" and event.get("action") not in {
            "start_hid", "now_playing", "barrier", "ack",
        }:
            stage = None
        add(stage, event)
        if kind == "capture_mark" and event["label"] == "wifi_address" and re.search(r"\bUP\b", event["excerpt"]):
            add("wifi_bound", event)
        if kind == "wire_event":
            detail = event["detail"]
            signal = str(detail.get("event", detail.get("kind", ""))).lower()
            if signal in {"starthid", "start_hid", "nowplaying", "now_playing"} or (
                detail.get("stage") == "wifi_iap2" and detail.get("message_id") is not None
            ):
                add("wifi_iap2", event)
        if kind == "app_attempt":
            milestones = {"WIFI_BOUND": "wifi_bound", "CTRL_INVITED": "invite",
                          "RECORD": "rtsp", "FIRST_VIDEO_FRAME": "media"}
            for name in event["milestones"]:
                if name not in milestones:
                    continue
                point = event
                if event["epoch"] is not None and event["elapsed_ms"] is not None:
                    estimated = event["epoch"] + (event["milestone_ms"][name] - event["elapsed_ms"]) / 1000
                    point = dict(event, aligned_epoch=estimated)
                if _in_scope(point, window):
                    add(milestones[name], event)
    for event in window["advertisements"]:
        add("mdns", event)
    for session in sessions:
        if not session["control"]:
            continue
        for point in (session["handshake_ack"], *(exchange["request"] for exchange in session["http"])):
            if point and _in_scope(point, window):
                add("control_tcp", point)
        for exchange in session["http"]:
            if exchange["status_code"] == 200 and _in_scope(exchange["request"], window) and _in_scope(
                exchange["response"], window
            ):
                add("control_http", exchange["response"])
    stages = {}
    for stage, label in STAGES.items():
        stages[stage] = ({"status": "observed", "evidence": evidence[stage]} if stage in evidence else
                         {"status": "unknown", "evidence": [], "reason": f"本窗口缺少可关联的{label}证据"})
    last = next((stage for stage in reversed(STAGES) if stages[stage]["status"] == "observed"), None)
    return stages, last


def _focus(windows):
    for prefix in ("first_list_click", "auto_wait", "return", "app_return_attempt"):
        if match := next((w for w in reversed(windows) if w["id"].startswith(prefix)), None):
            return match
    return max(windows, key=lambda w: tuple(STAGES).index(w["last_passed_stage"])
               if w.get("last_passed_stage") else -1)


def _airplay_sessions(sessions, app):
    starts = [event for event in app if event["kind"] == "airplay_start" and event["epoch"] is not None]
    eof = [event for event in app if event["kind"] == "rtsp" and event.get("action") == "eof"
           and event["epoch"] is not None]
    associations = []
    for event in starts:
        matches = []
        for session in sessions:
            if (not session["phone_initiated"] or not session["syns"] or not session["handshake_ack"]
                    or (session["destination"], session["destination_port"]) != (event["remote"], event["port"])):
                continue
            syn = session["syns"][0]
            if syn["epoch"] is not None and -0.1 <= event["epoch"] - syn["epoch"] <= 2:
                matches.append(session)
        if len(matches) != 1:
            associations.append({"status": "unknown", "app_start": ref(event),
                                 "reason": "未找到唯一同端点且已握手的 AirPlay TCP 流"})
            continue
        flow = matches[0]
        close = flow["first_observed_close"]
        nearby_eofs = [e for e in eof if e["file"] == event["file"] and close and
                       close["epoch"] is not None and abs(e["epoch"] - close["epoch"]) <= 0.1]
        associations.append({"status": "observed", "app_start": ref(event), "flow": flow,
                             "nearby_app_eofs": [ref(e) for e in nearby_eofs],
                             "association": "同车机端点、唯一已握手 TCP 流与 App nativeStart"})
    return associations


def _first_divergence(window, recoveries, sessions, airplay):
    ads = window["advertisements"]
    if ads and window["observed_syn_count"] == 0 and window["stages"]["control_tcp"]["status"] == "unknown":
        return {"status": "unknown", "stage": "control_tcp",
                "observation": "本窗口已有有效 SRV 公告，现有 PCAP 对所列旧/新端口记录到 0 个控制 SYN",
                "reason": "现有观测无法确定车机是否实际发起拨号",
                "evidence": [ref(ad) for ad in ads]}
    recovery = next((r for r in recoveries if r["status"] == "observed"
                     and _in_scope(r["old_syn"], window) and _in_scope(r["http_200"], window)), None)
    if recovery:
        return {"status": "observed", "stage": "control_tcp",
                "observation": "旧口 SYN → 手机 RST/ACK → 新口公告与 SYN → HTTP 200",
                "evidence": [recovery[key] for key in ("old_syn", "rst_ack", "advertisement", "new_syn", "http_200")]}
    closed_airplay = [s for s in airplay if s["status"] == "observed" and s["nearby_app_eofs"]
                      and s["flow"]["close_initiator"] == "car_to_phone"
                      and s["flow"]["first_observed_close"]["kind"] == "tcp_fin"
                      and _in_scope(s["app_start"], window)]
    if closed_airplay:
        evidence = [point for s in closed_airplay for point in (
            ref(s["flow"]["first_observed_close"]), *s["nearby_app_eofs"]
        )]
        return {"status": "observed", "stage": "rtsp",
                "observation": "控制邀请之后的 AirPlay TCP 流首个可见 FIN 来自车机，App 同期记录 RTSP EOF",
                "evidence": evidence, "reason": "关闭方向可复核，触发关闭的业务原因仍未知"}
    closed = [s for s in sessions if s["control"] and s["close_initiator"] == "car_to_phone"
              and s["first_observed_close"]["kind"] == "tcp_fin"
              and _in_scope(s["first_observed_close"], window)]
    if closed:
        return {"status": "observed", "stage": "control_tcp",
                "observation": "已建立的控制连接中，首个可见 FIN 来自车机",
                "evidence": [ref(s["first_observed_close"]) for s in closed],
                "reason": "控制邀请 HTTP 连接的收尾与后续 AirPlay / RTSP 会话需要分别关联"}
    return {"status": "unknown", "stage": "control_tcp" if window["id"] == "app_return_attempt" else None,
            "observation": "当前证据未确定可复核的第一分叉",
            "reason": "缺少可比较的失败边界、同轮完整覆盖或对应基准",
            "evidence": [window["end_evidence"]] if window["id"] == "app_return_attempt" else []}


def compare(report, baseline):
    if (not isinstance(baseline, dict) or baseline.get("schema_version") != SCHEMA_VERSION
            or not isinstance(baseline.get("windows"), list) or not baseline["windows"]
            or not isinstance(baseline.get("first_divergence"), dict) or
            any(not isinstance(window, dict) or not isinstance(window.get("id"), str)
                or not isinstance(window.get("stages"), dict)
                or window.get("last_passed_stage") not in (*STAGES, None) for window in baseline["windows"])):
        raise ValueError("基准 JSON 缺少本版本 triage 报告字段")
    current, reference = _focus(report["windows"]), _focus(baseline["windows"])
    differences = []
    for stage in STAGES:
        target, prior = current["stages"].get(stage, {}), reference["stages"].get(stage, {})
        if target.get("status") != prior.get("status"):
            differences.append({"stage": stage, "status": "unknown",
                                "target": target, "baseline": prior,
                                "reason": "一侧缺该阶段的正向证据，需核对同轮覆盖"})
    diff = report["first_divergence"]
    before = baseline["first_divergence"]
    comparison = {"source": baseline.get("target"), "target_window": current["id"],
                  "baseline_window": reference["id"], "stage_differences": differences,
                  "baseline_last_passed_stage": reference.get("last_passed_stage"),
                  "baseline_observation": before.get("observation"), "baseline_evidence": before.get("evidence", [])}
    report["baseline"] = comparison
    if diff["stage"] == "control_tcp":
        observed = current.get("observed_syn_count")
        baseline_count = reference.get("observed_syn_count")
        control = reference["stages"].get("control_tcp", {})
        diff["baseline_difference"] = {
            "status": "observed" if observed is not None and baseline_count is not None else "unknown",
            "stage": "control_tcp", "target_observed_syn_count": observed,
            "baseline_observed_syn_count": baseline_count,
            "observation": before.get("observation") if before.get("stage") == "control_tcp"
            else "基准窗口在控制 TCP 阶段的正向证据",
            "evidence": before.get("evidence", []) if before.get("stage") == "control_tcp"
            else control.get("evidence", []),
            "reason": "比较各自捕获点可见的控制口轨迹，因果仍取决于同轮双向覆盖",
        }
    elif differences:
        diff["baseline_difference"] = next((item for item in differences if item["stage"] == diff["stage"]),
                                           differences[0])
        if diff["stage"] is None:
            diff["stage"] = differences[0]["stage"]
    return report


def analyze(target, mode="auto", tshark=None):
    target = Path(target)
    files = defaultdict(list)
    timeline, hci_events, fingerprints, packets = [], [], [], []
    tshark = tshark or tshark_path()
    with inventory(target) as sources:
        app_date, app_ref, app_clock = metadata_clock(sources)
        app_files, app_events = read_app([s for s in sources if s.kind == "app"], app_date)
        files["app"].extend(app_files)
        indexes = [{"file": s.name, "kind": s.kind, "bytes": s.size} for s in sources]
        for source in sources:
            if source.kind == "app":
                continue
            if source.kind in {"hci", "pcap"}:
                try:
                    with source.binary_path() as path:
                        if source.kind == "pcap":
                            facts, rows = read_pcap(source, path, tshark)
                            packets.extend(rows)
                        else:
                            facts, events, hashes = read_hci(source, path, tshark)
                            hci_events.extend(events)
                            fingerprints.extend(hashes)
                except (OSError, ValueError, ParseError) as error:
                    facts = _capture_error(source, error)
            else:
                facts, events = read_text(source)
                timeline.extend(events)
            files[source.kind].append(facts)
    if mode == "auto":
        iphone = ("sysdiagnose" in target.name.lower() or
                  (not files["app"] and any("pcapng" in f["file"].lower() for f in files["pcap"])))
        mode = "iphone" if iphone else "hypercar"
    packets, duplicates = deduplicate(packets)
    wifi_duplicates = _duplicates_report(files["pcap"], duplicates)
    hci_duplicate_pairs = _hci_duplicates(fingerprints)
    bt_duplicates = _duplicates_report(files["hci"], hci_duplicate_pairs)
    network, sessions, pairs, conflicts = network_events(packets)
    airplay = _airplay_sessions(sessions, app_events)
    clock = _clock_alignment(hci_events, app_events, network, files["hci"], app_clock, app_ref)
    timeline.extend(app_events)
    timeline.extend(_deduplicate_hci_events(hci_events, hci_duplicate_pairs))
    timeline.extend(network)
    timeline.sort(key=lambda e: (effective_time(e) is None, effective_time(e) or 0, e["file"],
                                 e.get("frame", e.get("line", 0))))
    coverage = _coverage(files)
    issues = _capture_issues(files["pcap"], timeline)
    if conflicts:
        issues.append("跨分卷关联冲突，保留各原始 TCP 流")
    coverage["pcap"].update(duplicate_count=len(wifi_duplicates), duplicates=wifi_duplicates,
                            gaps=capture_spans(files["pcap"]), stream_conflicts=conflicts)
    coverage["hci"].update(duplicate_count=len(bt_duplicates), duplicates=bt_duplicates,
                           gaps=capture_spans(files["hci"]))
    coverage["pcap"]["warnings"].extend(issues)
    if issues:
        coverage["pcap"]["status"] = "unknown"
    windows = []
    for window in operation_windows(timeline, files["pcap"]):
        audited = audit_window(window, packets, timeline, sessions, pairs, files["pcap"], issues)
        stages, stage = _window_stages(audited, timeline, sessions)
        audited.update(stages=stages, last_passed_stage=stage)
        windows.append(audited)
    selected = _focus(windows)
    ads = [e for e in network if e.get("role") == "phone_advertisement" and e.get("rrtype") == "SRV"
           and e["epoch"] is not None]
    recoveries = old_port_recovery(sessions, ads)
    for window in windows:
        window["first_divergence"] = _first_divergence(window, recoveries, sessions, airplay)
    missing = [*selected["reasons"]]
    for key in ("hci", "app"):
        if coverage[key]["status"] == "unknown":
            missing.extend(coverage[key]["warnings"])
    if any(fit["status"] == "unknown" for fit in clock["hci_to_app"].values()):
        missing.append("部分 HCI 缺唯一同义锚点，跨源顺序无法确认")
    plaintext = any(e["kind"] in {"wifi_iap2", "wifi_iap2_aa03_ack"} and
                    e.get("status") != "unknown" and _in_scope(e, selected) for e in timeline)
    if not plaintext and selected["stages"]["wifi_iap2"]["status"] == "unknown":
        missing.append("缺可关联到本轮的 Wi-Fi iAP2 明文事件，无法判定加密载荷中的业务事务")
    if selected["stages"]["wifi_iap2"]["status"] == "observed" and any(
        e.get("message_id") == "0xaa03" and e["kind"] == "wifi_iap2" and _in_scope(e, selected)
        for e in timeline
    ) and not any(e["kind"] == "wifi_iap2_aa03_ack" and _in_scope(e, selected) for e in timeline):
        missing.append("0xAA03 已有应用侧接收记录，缺少同一 Wi-Fi iAP2 会话可关联的链路 ACK")
    missing = list(dict.fromkeys(missing))
    return {
        "schema_version": SCHEMA_VERSION, "target": target.name, "mode": mode, "inventory": indexes,
        "focus_window": selected["id"], "last_passed_stage": selected["last_passed_stage"],
        "first_divergence": selected["first_divergence"].copy(),
        "missing_evidence": missing, "unknowns": [{"status": "unknown", "reason": r} for r in missing],
        "clock_alignment": clock, "coverage": coverage, "windows": windows, "timeline": timeline,
        "control_sessions": [s for s in sessions if not s["phone_initiated"] or s["control"]],
        "airplay_sessions": airplay, "old_port_recoveries": recoveries,
    }
