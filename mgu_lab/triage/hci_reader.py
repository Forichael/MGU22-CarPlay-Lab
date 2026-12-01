"""HCI handle lifetimes, SDP records and RFCOMM/iAP2 evidence."""

import re
from xml.etree import ElementTree

from .align import ref
from .pcap_reader import COMMON, CaptureStats, field_rows, num, packet_ref, run_tshark


CAFE = "00000000decafadedecadeafdecacafe"
CAFF = "00000000decafadedecadeafdecacaff"
HCI = ("bthci_evt.code bthci_evt.status bthci_evt.link_type bthci_evt.bd_addr "
       "bthci_evt.connection_handle bthci_evt.reason bthci_acl.chandle "
       "hci_h4.direction packetlogger.type hci_h4.type btrfcomm.frame_type btrfcomm.channel "
       "btrfcomm.dlci btl2cap.cid btsdp.pdu data.data").split()
UUID_FIELDS = {"btsdp.data_element.value.custom_uuid", "btsdp.data_element.value.uuid_128",
               "btsdp.data_element.value.uuid_32", "btsdp.data_element.value.uuid_16"}


def _fields(element, name):
    return [field for field in element.iter("field") if field.get("name") == name]


def _value(element, name, attr="show"):
    return next((field.get(attr) for field in _fields(element, name)), None)


def _uuids(element):
    return sorted({field.get("value").lower() for field in element.iter("field")
                   if field.get("name") in UUID_FIELDS and field.get("value")})


def _sdp_records(tree):
    records = []
    for record in _fields(tree, "btsdp.attribute_list"):
        attrs = {_value(attr, "btsdp.service.attribute"): attr
                 for attr in _fields(record, "btsdp.service_attribute")}
        uuids = _uuids(attrs["0x0001"]) if "0x0001" in attrs else []
        channels = sorted({int(f.get("value"), 16) for f in _fields(record, "btsdp.protocol.channel")})
        records.append({
            "service_uuids": uuids, "rfcomm_channels": channels,
            "rfcomm_status": ("observed" if channels else
                              "absent_in_record" if "0x0004" in attrs else "unknown"),
            "record_handle": _value(record, "btsdp.service_record_handle"),
            "attribute_ids": sorted(key for key in attrs if key is not None),
        })
    return records


def _sdp(tshark, path):
    output, warning = run_tshark(tshark, path, ["-Y", "btsdp", "-T", "pdml"])
    results = {}
    for packet in ElementTree.fromstring(output).iter("packet"):
        frame = num(_value(packet, "frame.number"))
        tree = packet.find("proto[@name='btsdp']")
        if tree is None or frame is None:
            continue
        pdu = num(_value(tree, "btsdp.pdu"))
        fragment = _value(tree, "btsdp.continuation_state.length")
        records = _sdp_records(tree)
        ranges = [(num(_value(field, "btsdp.attribute_range.from")),
                   num(_value(field, "btsdp.attribute_range.to")))
                  for field in _fields(tree, "btsdp.attribute_range")]
        results[frame] = {
            "pdu": pdu, "transaction_id": _value(tree, "btsdp.tid"),
            "uuids": _uuids(tree), "records": records,
            "requests_protocol_descriptor": any(left is not None and right is not None and left <= 4 <= right
                                                for left, right in ranges) or "0x0004" in {
                field.get("show") for field in _fields(tree, "btsdp.service.attribute")
            },
            "complete": fragment in (None, "0") and (bool(records) or pdu not in {5, 7}),
        }
    return results, warning


def _direction(row):
    value = num(row["hci_h4.direction"])
    if value is not None:
        return {0: "phone_to_peer", 1: "peer_to_phone"}.get(value, "unknown")
    return {2: "phone_to_peer", 3: "peer_to_phone"}.get(num(row["packetlogger.type"]), "unknown")


def _iap2(location, payload):
    # RFCOMM can carry a link probe, or one or more complete iAP2 frames.
    if payload.startswith(b"\xff\x55\x02\x00\xee\x10"):
        yield dict(location, kind="bt_link_probe")
        payload = payload[6:]
    while payload.startswith(b"\xff\x5a") and len(payload) >= 9:
        length = int.from_bytes(payload[2:4], "big")
        if length < 9 or sum(payload[:9]) % 256:
            return
        flags, seq, ack, session = payload[4:8]
        fields = dict(location, flags=flags, seq=seq, ack=ack, session=session,
                      declared_bytes=length)
        if length > len(payload):
            yield dict(fields, kind="bt_iap2_partial", status="unknown",
                       reason="RFCOMM 记录未包含完整 iAP2 帧")
            return
        if flags & 0x80:
            event = dict(fields, kind="bt_link_syn")
            if location["direction"] != "unknown":
                event["anchor_key"] = (location["direction"], seq)
            yield event
        elif length >= 16 and payload[9:11] == b"\x40\x40":
            message_size = int.from_bytes(payload[11:13], "big")
            if 6 <= message_size <= length - 10:
                yield dict(fields, kind="bt_iap2_message", message_id="0x" + payload[13:15].hex())
        payload = payload[length:]


def read_hci(source, path, tshark):
    rows, warning = field_rows(tshark, path, COMMON + HCI)
    stats = CaptureStats(source, warning)
    events, fingerprints = [], []
    active, requests, channel_opens = {}, {}, {}
    sdp = None
    for row in rows:
        location = packet_ref(source, row)
        stats.add(row, location)
        fingerprints.append((location, row["frame.md5_hash"]))
        controller = row["frame.interface_id"]
        event_code = num(row["bthci_evt.code"])
        hci_handle = row["bthci_evt.connection_handle"]
        status = num(row["bthci_evt.status"])
        if event_code == 3 and hci_handle:
            peer = row["bthci_evt.bd_addr"]
            classic = num(row["bthci_evt.link_type"]) == 1
            kind = "acl_connected" if classic and status == 0 else "hci_connect_complete"
            event = dict(location, kind=kind, handle=hci_handle, peer=peer, hci_status=status,
                         link_type=num(row["bthci_evt.link_type"]))
            if status == 0:
                event["acl_lifecycle"] = f"{controller}:{hci_handle}:{location['frame']}"
                active[controller, hci_handle] = event
            if kind == "acl_connected":
                event["anchor_key"] = None
            events.append(event)
        if event_code == 5 and hci_handle:
            connected = active.get((controller, hci_handle))
            if status == 0:
                active.pop((controller, hci_handle), None)
            classic = connected and connected["kind"] == "acl_connected" and status == 0
            event = dict(location, kind="acl_disconnected" if classic else "hci_disconnect_complete",
                         handle=hci_handle, hci_status=status, hci_reason=row["bthci_evt.reason"])
            if connected:
                event.update(acl_lifecycle=connected["acl_lifecycle"], peer=connected["peer"],
                             connect=ref(connected))
                if status == 0:
                    lifecycle = connected["acl_lifecycle"]
                    requests = {key: value for key, value in requests.items() if key[0] != lifecycle}
                    channel_opens = {key: value for key, value in channel_opens.items() if key[0] != lifecycle}
            else:
                event.update(status="unknown", reason="本分卷无此 handle 的成功建链记录")
            if classic:
                event["anchor_key"] = None
            events.append(event)
        acl_handle = row["bthci_acl.chandle"]
        connected = active.get((controller, acl_handle))
        direction = _direction(row)
        carrier = dict(location, direction=direction, handle=acl_handle or None,
                       acl_lifecycle=connected["acl_lifecycle"] if connected else None,
                       peer=connected["peer"] if connected else None)
        if row["btsdp.pdu"]:
            if sdp is None:
                try:
                    sdp, sdp_warning = _sdp(tshark, path)
                except (OSError, ValueError, ElementTree.ParseError) as error:
                    sdp, sdp_warning = {}, f"SDP 解码失败：{error}"
                if sdp_warning and sdp_warning not in stats.data["warnings"]:
                    stats.data["warnings"].append(sdp_warning)
            detail = sdp.get(location["frame"])
            if detail:
                pdu = detail["pdu"]
                is_request = pdu in {2, 4, 6}
                event = dict(carrier, **detail, kind="sdp_query" if is_request else "sdp_response",
                             l2cap_cid=row["btl2cap.cid"] or None)
                inverse = {"phone_to_peer": "peer_to_phone", "peer_to_phone": "phone_to_peer"}
                if connected and direction in inverse and pdu in {2, 3, 4, 5, 6, 7}:
                    key = (connected["acl_lifecycle"], detail["transaction_id"])
                    if is_request:
                        requests.setdefault((*key, direction, pdu), []).append(event)
                    else:
                        matches = requests.pop((*key, inverse[direction], pdu - 1), [])
                        if len(matches) == 1:
                            event["query"] = ref(matches[0])
                            event["query_uuids"] = matches[0]["uuids"]
                            if event["complete"] and matches[0]["requests_protocol_descriptor"]:
                                for record in event["records"]:
                                    if record["rfcomm_status"] == "unknown":
                                        record["rfcomm_status"] = "absent_in_record"
                            if len(matches[0]["uuids"]) == 1 and len(event["records"]) == 1:
                                record = event["records"][0]
                                if not record["service_uuids"]:
                                    record["matched_query_uuid"] = matches[0]["uuids"][0]
                        elif matches:
                            event["query_status"] = "unknown"
                if not detail["complete"]:
                    event.update(status="unknown", reason="SDP 响应分片或无可解析记录")
                for record in event["records"]:
                    if record["rfcomm_status"] == "unknown":
                        record["reason"] = "记录未包含协议描述符，缺少可确认查询请求范围的证据"
                events.append(event)
        rfcomm_type = num(row["btrfcomm.frame_type"])
        channel = num(row["btrfcomm.channel"])
        if rfcomm_type in {0x2f, 0x63, 0x43, 0x0f}:
            action = {0x2f: "sabm", 0x63: "ua", 0x43: "disc", 0x0f: "dm"}[rfcomm_type]
            event = dict(carrier, kind=f"rfcomm_{action}", channel=channel, dlci=num(row["btrfcomm.dlci"]))
            if channel and action == "sabm":
                event["anchor_key"] = channel
            events.append(event)
            if connected and direction != "unknown":
                key = connected["acl_lifecycle"], event["dlci"]
                if action == "sabm":
                    channel_opens[key] = event
                elif action in {"disc", "dm"}:
                    channel_opens.pop(key, None)
                elif action == "ua" and key in channel_opens:
                    sabm = channel_opens.pop(key)
                    if sabm["direction"] != direction:
                        opened = dict(event, kind="rfcomm_open", sabm=ref(sabm))
                        if channel and connected.get("peer") and sabm["direction"] == "peer_to_phone":
                            opened["anchor_key"] = connected["peer"].lower()
                        events.append(opened)
        if channel and row["data.data"] and re.match(r"ff(?:5a|55)", row["data.data"]):
            events.extend(_iap2(dict(carrier, channel=channel), bytes.fromhex(row["data.data"])))
    return stats.finish(), events, fingerprints
