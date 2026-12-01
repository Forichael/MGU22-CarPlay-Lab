"""Discovery roles and TCP flow association within and across capture slices."""

import ipaddress
from collections import defaultdict

from .align import ref
from .pcap_reader import CTRL, LOOPBACK_PORTS


CONTROL_URI = "/ctrl-int/1/connect"


def _is_control(name):
    return name == CTRL or name.endswith("." + CTRL)


def _unicast(address):
    if not address:
        return False
    ip = ipaddress.ip_address(address)
    return not (ip.is_multicast or ip.is_unspecified or ip.is_loopback or address == "255.255.255.255")


def _event(packet, kind, **fields):
    event = {**ref(packet), "kind": kind, "src": packet["src"], "dst": packet["dst"],
             "ifindex": packet["ifindex"], "interface_id": packet["interface_id"], **fields}
    if packet.get("copies"):
        event["copies"] = [ref(copy) for copy in packet["copies"]]
    return event


def discovery(packets):
    events = []
    for packet in packets:
        if "dns" not in packet:
            continue
        message = packet["dns"]
        queries = [q for q in message["questions"] if _is_control(q["name"])]
        services = [r for r in message["records"] if _is_control(r["name"])]
        for question in message["questions"]:
            if not message.get("response"):
                events.append(_event(packet, "mdns_query", **question, txid=message.get("txid"),
                                     carplay_control=_is_control(question["name"]),
                                     role="unknown"))
        for record in message["records"]:
            control = _is_control(record["name"]) or any(
                s.get("target") == record["name"] for s in services if s["rrtype"] == "SRV")
            annon = message.get("response") and record["section"] != "authority" and record["ttl"] > 0
            events.append(_event(packet, "mdns_record", **record, txid=message.get("txid"),
                                 response=message.get("response"), complete=message["complete"],
                                 carplay_control=control,
                                 role=("phone_advertisement" if control and annon else
                                       "probe" if queries and not message.get("response") else "unknown")))
    phones = {e["src"] for e in events if e.get("role") == "phone_advertisement"
              and e.get("rrtype") == "SRV" and _unicast(e["src"])}
    for event in events:
        if event["kind"] == "mdns_query" and event["carplay_control"]:
            if event["src"] in phones:
                event["role"] = "phone_probe" if event["qtype"] == 255 else "phone_query"
            elif event["qtype"] != 255 and _unicast(event["src"]):
                event["role"] = "control_query_peer"
    return events


def _tuple(packet):
    return tuple(sorted(((packet["src"], packet["sport"]), (packet["dst"], packet["dport"]))))


def _stream(packet):
    return packet["file"], packet["stream"], _tuple(packet)


def _tcp_groups(packets):
    parent, files = {}, {}

    def root(key):
        if key not in parent:
            parent[key] = key
            files[key] = {key[0]: key[1]}
        while parent[key] != key:
            key = parent[key]
        return key

    tcp = [p for p in packets if p.get("protocol") == "tcp" and p["src"] and p["dst"]
           and p["sport"] is not None and p["dport"] is not None and p["flags"] is not None]
    conflicts = []
    for packet in tcp:
        group = root(_stream(packet))
        for copy in packet.get("copies", ()):
            other = root(_stream(copy))
            if other == group:
                continue
            if any(files[other][path] != files[group][path] for path in files[group].keys() & files[other].keys()):
                conflicts.append([ref(packet), ref(copy)])
                continue
            parent[other] = group
            files[group].update(files[other])
    groups = defaultdict(list)
    for packet in tcp:
        groups[root(_stream(packet))].append(packet)
    return groups.values(), conflicts


def _tcp_event(packet, kind, **extra):
    return _event(packet, kind, sport=packet["sport"], dport=packet["dport"], stream=packet["stream"],
                  flags=packet["flags"], seq=packet["seq"], ack=packet["ack"], **extra)


def _syn(packet):
    return packet["flags"] & 0x12 == 2


def _syn_ack(syn, packet, flag):
    return (packet["flags"] & flag == flag and
            (syn["src"], syn["sport"], syn["dst"], syn["dport"]) ==
            (packet["dst"], packet["dport"], packet["src"], packet["sport"]) and
            syn["seq"] is not None and packet["ack"] == (syn["seq"] + 1) % 2**32)


def _request_in(request, response):
    if response["request_frame"] is None:
        return False
    return any(p["file"] == response["file"] and p["frame"] == response["request_frame"]
               for p in (request, *request.get("copies", ())))


def _http_transaction(packets, request):
    responses = [p for p in packets if p["http_status"] and p["src"] == request["dst"]
                 and p["sport"] == request["dport"] and p["dst"] == request["src"]
                 and p["dport"] == request["sport"] and p["epoch"] is not None
                 and request["epoch"] is not None and p["epoch"] >= request["epoch"]]
    linked = [p for p in responses if _request_in(request, p)]
    completed = [p for p in linked if p["http_status"] >= 200]
    if len(completed) == 1:
        return completed[0], "dissector_request_frame"
    requests = [p for p in packets if p["http_method"] and p["src"] == request["src"]
                and p["sport"] == request["sport"]]
    if (not linked and len(requests) == len(responses) == 1 and responses[0]["http_status"] >= 200
            and responses[0]["request_frame"] is None):
        return responses[0], "unique_request_response_on_stream"
    return None, "unknown"


def _control_get(packet):
    return packet["http_method"] == "GET" and (packet["http_uri"] or "").split("?", 1)[0] == CONTROL_URI


def network_events(packets):
    events = discovery(packets)
    ads = [e for e in events if e.get("role") == "phone_advertisement" and e["rrtype"] == "SRV"]
    ports = {(a["src"], a["port"]) for a in ads}
    ports.update((e["address"], a["port"]) for e in events
                 if e.get("rrtype") in {"A", "AAAA"} and e.get("response") and e["ttl"] > 0
                 for a in ads if e["name"] == a["target"] and e["src"] == a["src"])
    tcp_groups, conflicts = _tcp_groups(packets)
    pairs = {(packet["src"], packet["dst"]) for group in tcp_groups for packet in group if _control_get(packet)}
    pairs.update((e["dst"], e["src"]) for e in ads if _unicast(e["dst"]))
    for event in events:
        if event["kind"] == "mdns_query" and any(event["src"] == car for car, _ in pairs):
            event["role"] = "car_query"
    sessions = []
    for group in tcp_groups:
        control_gets = [p for p in group if _control_get(p)]
        starts = [p for p in group if _syn(p)]
        first_syn = starts[0] if starts else None
        first = control_gets[0] if control_gets else first_syn
        targeted = bool(first and (first["dst"], first["dport"]) in ports and (first["src"], first["dst"]) in pairs)
        car_initiated = bool(first and (first["src"], first["dst"]) in pairs)
        old_candidate = bool(first_syn and car_initiated)
        phone_initiated = bool(first_syn and (first_syn["dst"], first_syn["src"]) in pairs)
        loopback = any(p["src"] == p["dst"] == "127.0.0.1" and
                       LOOPBACK_PORTS.intersection((p["sport"], p["dport"])) for p in group)
        opened = [_tcp_event(p, "tcp_syn") for p in starts]
        control = bool(control_gets or targeted)
        first_close = None
        stream_events = []
        for packet in group:
            flags = packet["flags"]
            event = None
            if _syn(packet):
                event = _tcp_event(packet, "tcp_syn")
            elif flags & 0x12 == 0x12:
                event = _tcp_event(packet, "tcp_syn_ack")
            elif flags & 4:
                event = _tcp_event(packet, "tcp_rst", ack_flag=bool(flags & 0x10))
            elif flags & 1:
                event = _tcp_event(packet, "tcp_fin")
            if event:
                event["control"] = control
                if event["kind"] in {"tcp_rst", "tcp_fin"} and first_close is None:
                    first_close = event
                stream_events.append(event)
                if loopback and event["kind"] in {"tcp_rst", "tcp_fin"}:
                    events.append(dict(event, kind="carlife_loopback", tcp_event=event["kind"],
                                       port=next(p for p in (packet["sport"], packet["dport"])
                                                 if p in LOOPBACK_PORTS)))
            if packet["http_method"] in {"GET", "POST"}:
                stream_events.append(_tcp_event(packet, "http_request", method=packet["http_method"],
                                                uri=packet["http_uri"], control=_control_get(packet)))
            if packet["http_status"]:
                stream_events.append(_tcp_event(packet, "http_response", status_code=packet["http_status"],
                                                control=control, request_frame=packet["request_frame"]))
            if packet["rtsp_method"] or packet["rtsp_status"]:
                stream_events.append(_tcp_event(packet, "rtsp_wire", method=packet["rtsp_method"],
                                                status_code=packet["rtsp_status"]))
        events.extend(stream_events)
        if not (control or old_candidate or phone_initiated):
            continue
        timed_group = [p for p in group if p["epoch"] is not None]
        syn_ack = next((p for p in timed_group if first_syn and first_syn["epoch"] is not None
                        and p["epoch"] >= first_syn["epoch"]
                        and _syn_ack(first_syn, p, 0x12)), None)
        established = next((p for p in timed_group if syn_ack and p["epoch"] >= syn_ack["epoch"]
                            and p["flags"] & 0x16 == 0x10 and _syn_ack(syn_ack, p, 0x10)), None)
        reset = next((p for p in timed_group if first_syn and first_syn["epoch"] is not None
                      and p["epoch"] >= first_syn["epoch"]
                      and _syn_ack(first_syn, p, 0x14)), None)
        http = []
        for request in control_gets:
            response, method = _http_transaction(group, request)
            http.append({
                "request": ref(request), "response": ref(response) if response else None,
                "status_code": response["http_status"] if response else None, "status": "observed" if response else "unknown",
                "association": method, **({"reason": "缺少唯一同流、反方向匹配的 HTTP 响应"} if response is None else {}),
            })
        initiator = "unknown"
        if established and first_close and first_close["epoch"] is not None and (
            first_close["epoch"] >= established["epoch"]
        ) and (car_initiated or phone_initiated):
            car = first["src"] if car_initiated else first["dst"]
            initiator = "car_to_phone" if first_close["src"] == car else "phone_to_car"
        sessions.append({
            "source": first["src"], "source_port": first["sport"], "destination": first["dst"],
            "destination_port": first["dport"], "control": control, "phone_initiated": phone_initiated,
            "streams": [{"file": file, "tcp_stream": stream} for file, stream, _ in
                        sorted({_stream(p) for packet in group for p in (packet, *packet.get("copies", ()))})],
            "syns": opened, "syn_ack": ref(syn_ack) if syn_ack else None,
            "handshake_ack": ref(established) if established else None,
            "matching_rst_ack": ref(reset) if reset else None, "http": http,
            "encrypted_payload": any(p["encrypted"] for p in group),
            "first_observed_close": first_close,
            "close_initiator": initiator,
        })
    return events, sessions, pairs, conflicts


def old_port_recovery(sessions, ads):
    recoveries = []
    for current in sessions:
        if not (current["control"] and current["syns"] and current["syn_ack"]):
            continue
        response = next((h for h in current["http"] if h["status_code"] == 200), None)
        if not response:
            continue
        new = current["syns"][0]
        candidates = []
        for prior in sessions:
            if (not prior["syns"] or not prior["matching_rst_ack"] or
                    (prior["source"], prior["destination"]) != (current["source"], current["destination"]) or
                    prior["destination_port"] == current["destination_port"]):
                continue
            old, reset = prior["syns"][0], prior["matching_rst_ack"]
            if new["epoch"] is None or old["epoch"] is None or not 0 < new["epoch"] - old["epoch"] <= 30:
                continue
            announcement = next((a for a in ads if a["src"] == current["destination"]
                                 and a["port"] == current["destination_port"] and
                                 reset["epoch"] <= a["epoch"] <= new["epoch"]), None)
            if announcement and old["epoch"] <= reset["epoch"]:
                candidates.append((prior, announcement))
        if len(candidates) == 1:
            prior, ad = candidates[0]
            recoveries.append({
                "status": "observed", "old_port": prior["destination_port"],
                "old_syn": ref(prior["syns"][0]), "rst_ack": prior["matching_rst_ack"],
                "new_port": current["destination_port"], "advertisement": ref(ad), "new_syn": ref(new),
                "http_request": response["request"], "http_200": response["response"],
            })
        elif candidates:
            recoveries.append({"status": "unknown", "reason": "多条旧口 RST/ACK 可关联到同一条新口连接",
                               "candidates": [ref(prior["syns"][0]) for prior, _ in candidates]})
    return recoveries
