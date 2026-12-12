"""Application rotations, wall clocks, diagnostic markers and optional event streams."""

import json
import math
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from .align import ref


WALL = re.compile(r"^(\d\d:\d\d:\d\d(?:\.\d+)?)(?:\s+)(.*)")
ISO = re.compile(r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)")
APP_PATTERNS = [
    ("test_context", r"\bTEST-CONTEXT-v1:"),
    ("diag_board", r"\bDIAG-BOARD-v1:"),
    ("bt_poke", r"\bBT-POKE-v2:"),
    ("bmw_fix", r"\bBMW-FIX-[\w.-]+"),
    ("control_accept", r"\btcpAccepted\b"),
    ("control_listener", r"\b(?:CTRL-HOST-.*\b(?:ready|probing)|CTRL-TRACE-.*\badvertise)\b"),
    ("invite_receipt", r"\binvite receipt=\d+|CTRL:.*✓.*邀请"),
    ("bt_rfcomm_first_read", r"\bRFCOMM-IO: first-read\b"),
    ("rfcomm_open", r"\bBT-ACCEPT:.*\bpeer=(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b"),
    ("bt_rfcomm_eof", r"bt socket closed, read return: -1"),
    ("disable_bluetooth", r"(?:disableBluetooth (?:request|response)|/disableBluetooth\b)"),
    ("wifi_iap2", r"WIFI-IAP#\d+:.*(?:LINK (?:peer|[RT]X)|StartHID|NowPlaying|barrier|屏障|(?:0x)?aa03|ACK|CarPlayStartSession)"),
    ("hid_siri", r"(?:IAP2-MEDIA|HID|SIRI|STEERING)[^:\r\n]{0,45}:.*(?:key|button|Siri|press|release|方向盘|按键|DeviceHIDReport)"),
    ("carlife_watchdog", r"(?:CarLife|宽屏|CL[-_])[^;\r\n]*?(?:watchdog|看门狗)|(?:watchdog|看门狗).*?(?:CarLife|宽屏)"),
    ("rtsp", r"\bRTSP#\d+.*(?:\b(?:TXQ|RXQ|CSeq=|IN request)\b|EOF|已连|connected)"),
    ("airplay", r"(?:\bAIRPLAY:|\bAIRPLAY-\w+:).*?(?:已连|连接成功|connected|RECORD)"),
    ("airplay_start", r"\bnativeStart[（(][^,， ]+:\d+\s+fd=\d+"),
    ("media_frame", r"(?:first (?:video frame|IDR)|首帧).*(?:received|rendered|已收到|已渲染|first frame|bytes=)"),
    ("wifi_binding", r"(?:BMW-RETURN-.*(?:network|Wi-Fi)|\bWIFI-NET-.*(?:onAvailable|onLost))"),
]
APP_PATTERNS = [(kind, re.compile(pattern, re.I)) for kind, pattern in APP_PATTERNS]
ATTEMPT = re.compile(r"\bATTEMPT#(\d+).*?\bsource=([\w-]+).*?\boutcome=(\w+).*?"
                     r"\bmilestones=\[([^\]]*)\]")
TCP_ACCEPT = re.compile(r"tcpAccepted id=(\d+) local=(\S+) peer=(\S+)")
BT_SYN = re.compile(r"\bLINK (rx|tx): ctl=0x([0-9a-f]{2}) seq=(\d+)", re.I)
ACL = re.compile(r"\bACL-TRACE-v\d+: (connected|disconnected)\b.*?\bpeer=(.*?) "
                 r"(?:profileDrop|attempt)=(\S+).*?\bobservedConnect=true")
CAPTURE_LOG = re.compile(r"(\d+)\s+packets dropped by kernel|discarded_tail=(\d+)|"
                         r"snapshot length (\d+) bytes|capture_state=([A-Z_]+)")
WIFI_LINK = re.compile(r"\bLINK (RX|TX) ctl=(0x[0-9a-f]+) seq=(\d+) ack=(\d+) session=(\d+)", re.I)


def _wifi_fields(body):
    channel = int(re.search(r"WIFI-IAP#(\d+)", body, re.I)[1])
    detail = {"wifi_iap2_id": channel}
    if match := WIFI_LINK.search(body):
        detail.update(action="link", direction=match[1].upper(), flags=int(match[2], 16),
                      seq=int(match[3]), ack=int(match[4]), session_id=int(match[5]))
    elif match := re.search(r"\b(RX|TX|QUEUED) phase=(\w+) id=(0x[0-9a-f]+)", body, re.I):
        detail.update(action="message", direction=match[1].upper(), phase=match[2], message_id=match[3].lower())
    else:
        signals = (("start_hid", r"StartHID"), ("now_playing", r"NowPlaying"),
                   ("barrier", r"barrier|屏障"), ("ack", r"\bACK\b"), ("link", r"LINK peer"))
        detail["action"] = next((action for action, pattern in signals if re.search(pattern, body, re.I)),
                                "event")
    return detail


def _auth_acks(events):
    last_rx, pending = {}, {}
    acks = []
    for event in events:
        if event["kind"] != "wifi_iap2":
            continue
        key = (event["file"], event["wifi_iap2_id"])
        if event["action"] == "link" and event.get("direction") == "RX":
            pending.pop(key, None)
            last_rx[key] = event
        elif event.get("message_id") == "0xaa03" and event.get("direction") == "RX":
            previous = last_rx.get(key)
            if previous and 0 < event["line"] - previous["line"] <= 3:
                pending[key] = (event, previous)
        elif event["action"] == "link" and event.get("direction") == "TX" and key in pending:
            message, received = pending.pop(key)
            if (event["flags"] & 0x40 and event["session_id"] == received["session_id"]
                    and event["ack"] == received["seq"] and event["line"] - message["line"] <= 5):
                acks.append(dict(event, kind="wifi_iap2_aa03_ack", message=ref(message), received_link=ref(received)))
    return acks


def source_lines(source):
    with source.open() as stream:
        for index, line in enumerate(stream, 1):
            yield index, line.decode("utf-8-sig" if index == 1 else "utf-8", errors="replace").rstrip()


def bounds(source, count, events, warnings=()):
    times = [event for event in events if event.get("epoch") is not None]
    times.sort(key=lambda e: e["epoch"])
    keys = ("file", "line", "raw_time", "epoch")
    locations = times or [event for event in events if event.get("raw_time") is not None]
    first, last = ({k: event[k] for k in keys} for event in (
        locations[0], locations[-1]
    )) if locations else (None, None)
    return {"file": source.name, "bytes": source.size, "lines": count, "first": first,
            "last": last, "status": "observed" if count else "unknown", "warnings": list(warnings)}


def _parse_iso(raw, zone=None):
    try:
        date = datetime.fromisoformat(raw)
        return date if date.tzinfo is not None else date.replace(tzinfo=zone)
    except ValueError:
        return None


def metadata_clock(sources):
    for source in sources:
        if source.kind != "metadata":
            continue
        for line, body in source_lines(source):
            if match := ISO.search(body):
                if date := _parse_iso(match[1]):
                    if date.tzinfo:
                        return date, dict(file=source.name, line=line, raw_time=match[1]), "metadata"
            if match := re.search(r"\b\w{3} (\w{3} +\d{1,2} \d\d:\d\d:\d\d) GMT([+-]\d\d:\d\d) (\d{4})", body):
                try:
                    date = datetime.strptime(" ".join(match.groups()), "%b %d %H:%M:%S %z %Y")
                except ValueError:
                    continue
                return date, dict(file=source.name, line=line, raw_time=match[0]), "metadata"
    return None, None, "unknown"


def _log_event(source, line, raw, epoch, kind, body, **extra):
    return {"file": source.name, "line": line, "raw_time": raw, "epoch": epoch,
            "kind": kind, "excerpt": body[:260], **extra}


def read_app(sources, anchor_date):
    groups = defaultdict(list)
    for source in sources:
        # 备用日志和不同应用的日志各自轮转，不能共用跨午夜的日期。
        groups[re.sub(r"\.\d+$", "", source.name)].append(source)
    metadata, events = [], []
    for group in groups.values():
        # Work backward from the newest rotation through each midnight crossing.
        date = anchor_date
        previous = None
        for source in sorted(group, key=lambda s: int(re.search(r"\.(\d+)$", s.name)[1])
                             if re.search(r"\.(\d+)$", s.name) else 0):
            lines = list(source_lines(source))
            timed = []
            file_events = []
            for line, text in reversed(lines):
                raw, body, epoch = None, text, None
                if match := WALL.match(text):
                    raw, body = match.groups()
                    if date:
                        try:
                            wall = datetime.fromisoformat(f"{date.date()}T{raw}").time()
                        except ValueError:
                            continue
                        moment = datetime.combine(date.date(), wall, date.tzinfo)
                        # Ordinary clock regressions within a day remain visible.
                        upper_bound = previous if previous is not None else anchor_date
                        if moment - upper_bound > timedelta(hours=12):
                            date -= timedelta(days=1)
                            moment -= timedelta(days=1)
                        epoch = moment.timestamp()
                        previous = moment
                elif (match := ISO.match(text)) and (moment := _parse_iso(
                    match[1], anchor_date.tzinfo if anchor_date else None
                )):
                    raw, body = match[1], text[match.end():].lstrip()
                    if moment.tzinfo:
                        epoch = moment.timestamp()
                        date = previous = moment
                location = _log_event(source, line, raw, epoch, "", body)
                if raw:
                    timed.append(location)
                for kind, pattern in APP_PATTERNS:
                    if pattern.search(body):
                        event = dict(location, kind=kind)
                        if kind in {"test_context", "diag_board", "bt_poke", "bmw_fix"}:
                            event["fields"] = dict(re.findall(r"\b(\w+)=([^ \t,;]+)", body))
                        if kind == "control_listener" and (port := re.search(r"\bport=(\d+)", body)):
                            event["port"] = int(port[1])
                        if kind == "control_accept" and (accept := TCP_ACCEPT.search(body)):
                            event.update(connection_id=int(accept[1]), local=accept[2], peer=accept[3])
                        if kind == "rfcomm_open":
                            event["peer"] = re.search(r"\bpeer=((?:[0-9a-f]{2}:){5}[0-9a-f]{2})", body, re.I)[1].lower()
                            event["anchor_key"] = event["peer"]
                        if kind == "rtsp":
                            event["rtsp_id"] = int(re.search(r"RTSP#(\d+)", body)[1])
                            event["encrypted_transport"] = "encrypted=true" in body
                            event["action"] = (
                                "eof" if "EOF" in body else "queued" if " TXQ " in body else
                                "rx" if re.search(r"\b(?:RXQ|IN request|RX_PLIST)\b", body) else
                                "report"
                            )
                            if cseq := re.search(r"\bCSeq=(\d+)", body):
                                event["cseq"] = int(cseq[1])
                        if kind == "wifi_iap2":
                            event.update(_wifi_fields(body))
                        if kind == "airplay_start":
                            endpoint = re.search(r"\bnativeStart[（(]([^,， ]+):(\d+)\s+fd=(\d+)", body)
                            event.update(remote=endpoint[1].strip("[]"), port=int(endpoint[2]), fd=int(endpoint[3]))
                        file_events.append(event)
                if match := ACL.search(body):
                    file_events.append(dict(location, kind="acl_" + match[1], peer_label=match[2],
                                            anchor_key=None))
                if "WIFI-IAP" not in body and (match := BT_SYN.search(body)) and int(match[2], 16) & 0x80:
                    direction = "peer_to_phone" if match[1] == "rx" else "phone_to_peer"
                    file_events.append(dict(location, kind="bt_link_syn", direction=direction,
                                            seq=int(match[3]), anchor_key=(direction, int(match[3]))))
                if match := re.search(r"\b(?:TX|RX) phase=\w+ id=(0x[0-9a-f]+)", body, re.I):
                    if "WIFI-IAP" not in body:
                        file_events.append(dict(location, kind="bt_iap2_message", message_id=match[1].lower()))
                if match := ATTEMPT.search(body):
                    file_events.append(dict(location, kind="app_attempt", attempt=int(match[1]),
                                            trigger=match[2], outcome=match[3],
                                            milestones=re.findall(r"(\w+)@\d+ms", match[4]),
                                            milestone_ms={k: int(v) for k, v in
                                                          re.findall(r"(\w+)@(\d+)ms", match[4])},
                                            elapsed_ms=int(re.search(r"\belapsed=(\d+)ms", body)[1])
                                            if re.search(r"\belapsed=(\d+)ms", body) else None))
            warnings = ["缺少日志日期或时区，保留原始墙钟"] if timed and not any(
                event["epoch"] is not None for event in timed
            ) else []
            metadata.append(bounds(source, len(lines), list(reversed(timed)), warnings))
            chronological = list(reversed(file_events))
            events.extend(chronological)
            events.extend(_auth_acks(chronological))
    return metadata, events


def _epoch(raw):
    if raw is None:
        return None
    try:
        value = float(raw)
        return value if math.isfinite(value) and -62135596800 <= value < 253402300800 else None
    except (ValueError, TypeError, OverflowError):
        if isinstance(raw, str) and (date := _parse_iso(raw)) and date.tzinfo:
            return date.timestamp()
        return None


def read_text(source):
    events, warnings = [], []
    count = 0
    for count, body in source_lines(source):
        if source.kind == "timeline":
            match = re.match(r"^(\S+)\s+(\d+(?:\.\d+)?)\s+(\S+)(?:\s+(.*))?$", body)
            if match and (epoch := _epoch(match[1])) is not None:
                label = match[3]
                if label == "user_mark" and match[4] and (tag := re.search(r"\blabel=(\S+)", match[4])):
                    label = "mark:" + tag[1]
                detail = match[4] or ""
                events.append(_log_event(source, count, match[1], epoch, "capture_mark", detail,
                                         label=label, monotonic=match[2]))
            elif (match := re.match(rf"^{ISO.pattern}\s+(mark:[^\s]+)(?:\s+(.*))?$", body)) and (
                epoch := _epoch(match[1])
            ) is not None:
                events.append(_log_event(source, count, match[1], epoch, "capture_mark", match[3] or "",
                                         label=match[2]))
            elif (match := re.match(r"^(\d+(?:\.\d+)?)\s+(mark:\S+|user_mark|sealed)(?:\s+(.*))?$", body)) and (
                epoch := _epoch(match[1])
            ) is not None:
                events.append(_log_event(source, count, match[1], epoch, "capture_mark", match[3] or "",
                                         label=match[2]))
            elif body.strip():
                warnings.append(f"L{count} 无法解析时间线行")
        elif source.kind == "wire":
            try:
                record = json.loads(body)
                if not isinstance(record, dict):
                    raise ValueError("记录须为对象")
                json.dumps(record, allow_nan=False)
            except ValueError:
                warnings.append(f"L{count} 无法解析 wire JSON 对象")
                continue
            raw = next((record[key] for key in ("time_epoch", "timestamp", "ts", "epoch", "wall_time")
                        if key in record), None)
            value = _epoch(raw)
            # Explicit epoch-time field units and supplied protocol metadata are retained.
            if value is None and isinstance(record.get("epoch_ms"), (int, float)):
                raw = record["epoch_ms"]
                value = _epoch(raw / 1000)
            detail = {key: record[key] for key in (
                "kind", "event", "stage", "source", "direction", "session", "connection_id",
                "attempt", "network_epoch", "rtsp_trace_id", "barrier_token", "hid_op_id",
                "message_id", "seq", "ack", "cseq", "status", "port", "channel",
                "top_keys", "dropped", "detail",
            ) if key in record}
            event = _log_event(source, count, raw, value, "wire_event", "", detail=detail)
            if value is None:
                event.update(status="unknown", reason="wire 记录缺可定位的 epoch 或带时区时间")
            events.append(event)
        elif source.kind in {"capture_log", "metadata"}:
            for match in CAPTURE_LOG.finditer(body):
                key = next(index for index, value in enumerate(match.groups()) if value is not None)
                value = match.groups()[key]
                events.append(_log_event(source, count, None, None, "capture_status", body,
                                         metric=("kernel_drops", "discarded_tail", "snaplen", "capture_state")[key],
                                         value=int(value) if key < 3 else value))
        elif source.kind == "system" and (re.search(
            r"ApplicationExitInfo|media.?session|reason=|state=|playback", body, re.I
        ) or count == 1):
            raw = ISO.search(body)
            events.append(_log_event(source, count, raw[1] if raw else None,
                                     _epoch(raw[1]) if raw else None, "system_snapshot", body))
    return bounds(source, count, events, warnings), events
