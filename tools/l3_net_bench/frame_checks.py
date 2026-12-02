"""Reproducible tshark assertions against the saved br67 captures."""

from collections import Counter
from decimal import Decimal
import subprocess

from tools.l3_net_bench import dhcp_client as dhcp, mdns
from tools.l3_net_bench.common import CONTROL_URI, OK, RECEIVER_ID
from tools.l3_net_bench.hu_mdns_ctrl import HU_IPV4


FIELDS = (
    "frame.number frame.time_epoch frame.len frame.cap_len "
    "ip.src ip.dst ipv6.src ipv6.dst udp.srcport udp.dstport udp.payload "
    "dhcp.id dhcp.option.dhcp dhcp.hw.mac_addr dhcp.ip.your dhcp.option.subnet_mask "
    "dhcp.option.requested_ip_address dhcp.option.dhcp_server_id "
    "tcp.stream tcp.srcport tcp.dstport tcp.flags tcp.seq_raw tcp.ack_raw tcp.payload "
    "http.request.method http.request.uri http.response.code"
).split()

SCENARIOS = ("cold_invite", "iphone_stale_port_rst", "lock_drop_reassoc", "bt_to_wifi_handoff")


def _number(value):
    return int(value, 16 if value.startswith("0x") else 10) if value else None


def _flow(row):
    return {"src": row["ip.src"] or row["ipv6.src"], "sport": _number(row["tcp.srcport"]),
            "dst": row["ip.dst"] or row["ipv6.dst"], "dport": _number(row["tcp.dstport"])}


def _reverse(flow):
    return {"src": flow["dst"], "dst": flow["src"], "sport": flow["dport"], "dport": flow["sport"]}


def _payload(row, key):
    return bytes.fromhex(row[key].replace(":", ""))


def _rows(path, tshark, ports):
    argv = [tshark, "-n", "-r", str(path)]
    for port in sorted(ports):
        argv.extend(("-d", f"tcp.port=={port},http"))
    argv += ["-T", "fields", "-E", "occurrence=f"]
    for field in FIELDS:
        argv.extend(("-e", field))
    result = subprocess.run(argv, check=True, timeout=45, capture_output=True, encoding="utf-8")
    rows = []
    for line in result.stdout.splitlines():
        row = dict(zip(FIELDS, line.split("\t"), strict=True))
        row.update(n=int(row["frame.number"]), when=Decimal(row["frame.time_epoch"]),
                   flow=_flow(row), flags=_number(row["tcp.flags"]) or 0, message=None)
        if row["udp.srcport"] == row["udp.dstport"] == "5353" and row["udp.payload"]:
            try:
                row["message"] = mdns.decode(_payload(row, "udp.payload"))
            except ValueError:
                pass
        rows.append(row)
    return rows


def _dhcp_frames(rows, lease):
    xid, address, mac = lease["xid"], lease["address"], lease["mac"].lower()
    if lease["prefixlen"] != 20 or lease["server"] != dhcp.SERVER or not dhcp.in_pool(address):
        return []
    candidates = [r for r in rows if _number(r["dhcp.id"]) == xid and r["dhcp.hw.mac_addr"].lower() == mac]
    frames = []
    for kind in (dhcp.DISCOVER, dhcp.OFFER, dhcp.REQUEST, dhcp.ACK):
        for row in candidates:
            if _number(row["dhcp.option.dhcp"]) != kind or (frames and row["n"] <= frames[-1]):
                continue
            client = kind in (dhcp.DISCOVER, dhcp.REQUEST)
            source, ports = ("0.0.0.0", ("68", "67")) if client else (dhcp.SERVER, ("67", "68"))
            if (row["ip.src"], row["ip.dst"], row["udp.srcport"], row["udp.dstport"]) != (
                source, "255.255.255.255", *ports
            ):
                continue
            if not client and row["dhcp.ip.your"] != address:
                continue
            if kind != dhcp.DISCOVER and row["dhcp.option.dhcp_server_id"] != dhcp.SERVER:
                continue
            if kind == dhcp.REQUEST and row["dhcp.option.requested_ip_address"] != address:
                continue
            if kind == dhcp.ACK and row["dhcp.option.subnet_mask"] != dhcp.MASK:
                continue
            frames.append(row["n"])
            break
        else:
            return []
    return frames


def _multicast(row, group):
    return row["message"] is not None and row["flow"]["dst"] == group


def _queries(rows, source, group):
    return [r for r in rows if _multicast(r, group) and not r["message"].response
            and r["flow"]["src"] == source and (mdns.SERVICE, mdns.PTR) in r["message"].questions]


def _record_set(row, port, plan, *, goodbye=False):
    message = row["message"]
    if message is None or not message.response:
        return False
    records = {(r.name, r.kind): r for r in message.records}
    expected = {
        (mdns.SERVICE, mdns.PTR): mdns.INSTANCE,
        (mdns.INSTANCE, mdns.SRV): (0, 0, port, mdns.HOSTNAME),
        (mdns.INSTANCE, mdns.TXT): (f"id={mdns.BT_MAC}".encode(), f"srcvers={mdns.SRCVERS}".encode()),
        (mdns.HOSTNAME, mdns.A): plan["ipv4"],
        (mdns.HOSTNAME, mdns.AAAA): plan["ipv6"],
    }
    return all((rr := records.get(key)) is not None and rr.data == value
               and (rr.ttl == 0 if goodbye else rr.ttl > 0)
               and rr.cache_flush == (key[1] != mdns.PTR) for key, value in expected.items())


def _families(plan):
    return ((mdns.GROUP4, HU_IPV4, plan["ipv4"]), (mdns.GROUP6, plan["hu_ipv6"], plan["ipv6"]))


def _dns_exchange(rows, plan, port):
    evidence = {}
    for group, hu, phone in _families(plan):
        detail = [r for r in _queries(rows, hu, group)
                  if {(mdns.INSTANCE, mdns.SRV), (mdns.INSTANCE, mdns.TXT)}
                  <= set(r["message"].questions)]
        for query in detail:
            answer = next((r for r in rows if r["n"] > query["n"] and _multicast(r, group)
                           and r["flow"]["src"] == phone and _record_set(r, port, plan)), None)
            if answer:
                evidence[group] = {"query": query["n"], "answer": answer["n"],
                                   "query_time": str(query["when"])}
                break
    return evidence


def _syn(row):
    return row["flags"] & 0x12 == 2


def _rst_ack(row, syn):
    return (syn is not None and row["flags"] & 0x14 == 0x14 and row["n"] > syn["n"]
            and row["tcp.stream"] == syn["tcp.stream"]
            and row["flow"] == _reverse(syn["flow"])
            and _number(row["tcp.ack_raw"]) == (_number(syn["tcp.seq_raw"]) + 1) % 2**32)


def _matching_http(rows, syn, plan):
    if not syn:
        return None, None, False
    flow = syn["flow"]
    related = [r for r in rows if r["n"] > syn["n"] and r["tcp.stream"] == syn["tcp.stream"]]
    reqs = [r for r in related if r["flow"] == flow and r["http.request.method"] == "GET"
            and r["http.request.uri"] == CONTROL_URI]
    if len(reqs) != 1:
        return None, None, False
    req, = reqs
    expected_status = plan["status"]
    responses = [r for r in related if r["n"] > req["n"] and r["flow"] == _reverse(flow)
                 and _number(r["http.response.code"]) == expected_status]
    if len(responses) != 1:
        return req["n"], None, False
    response, = responses
    request_line, *lines = _payload(req, "tcp.payload").split(b"\r\n")
    headers = {key.lower(): value.strip() for key, _, value in (line.partition(b":") for line in lines)}
    host = f"[{flow['dst']}]" if ":" in flow["dst"] else flow["dst"]
    epoch = plan.get("request_epoch")
    epoch_header = str(epoch).encode() if epoch is not None else None
    valid = (request_line == f"GET {CONTROL_URI} HTTP/1.1".encode()
             and headers.get(b"host") == f"{host}:{flow['dport']}".encode()
             and bool(headers.get(b"user-agent"))
             and headers.get(b"airplay-receiver-device-id") == RECEIVER_ID.encode()
             and headers.get(b"x-lab-network-epoch") == epoch_header
             and (expected_status != 200 or _payload(response, "tcp.payload") == OK))
    return req["n"], response["n"], valid


def _exchange(rows, plan):
    rows = [r for r in rows if Decimal(plan["start"]) <= r["when"] <= Decimal(plan["end"])]
    syns = [r for r in rows if _syn(r)]
    first = next((r for r in syns if r["flow"] == plan["first_tcp"]), None)
    pre = [r for r in rows if first and r["n"] < first["n"]]
    initial_port = plan.get("old_port", plan["port"])
    initial = _dns_exchange(pre, plan, initial_port)
    facts = {"initial_mdns": initial, "first_syn": first["n"] if first else None}
    checks = {"initial_dual_stack_mdns": len(initial) == 2,
              "first_syn": bool(first and first["flow"]["dport"] == initial_port)}
    if "old_port" in plan:
        rst = next((r for r in rows if _rst_ack(r, first)), None)
        facts["rst_ack"] = rst["n"] if rst else None
        checks["old_port_rst_ack"] = rst is not None
        post = [r for r in rows if rst and r["n"] > rst["n"]]
        if plan["status"] is None:
            checks["negative_observation_200ms"] = bool(
                rst and Decimal(plan["end"]) - rst["when"] >= Decimal("0.2"))
            checks["no_dns_refresh"] = not any(_queries(post, hu, group)
                                                for group, hu, _ in _families(plan))
            checks["no_new_srv"] = not any(
                r["message"] and r["message"].response and any(
                    rr.kind == mdns.SRV and rr.ttl and rr.data[2] == plan["port"]
                    for rr in r["message"].records
                ) for r in rows
            )
            checks["no_new_dial_or_http"] = not any(
                r["flow"]["dport"] == plan["port"] or r["http.request.method"] or r["http.response.code"]
                for r in rows
            )
            return checks, facts
        final = next((r for r in post if _syn(r) and r["flow"] == plan["tcp"]), None)
        fresh = _dns_exchange([r for r in post if final and r["n"] < final["n"]], plan, plan["port"])
        refresh_queries = [r for group, hu, _ in _families(plan) for r in _queries(post, hu, group)]
        delay = min((r["when"] - rst["when"] for r in refresh_queries), default=None)
        facts.update(new_syn=final["n"] if final else None, refresh_mdns=fresh,
                     rst_to_query_ms=float(delay * 1000) if delay is not None else None)
        checks["refresh_after_200ms"] = delay is not None and delay >= Decimal("0.2")
        checks["new_srv_before_new_syn"] = bool(final and len(fresh) == 2
                                               and final["flow"]["dport"] == plan["port"]
                                               and plan["port"] != plan["old_port"])
    else:
        final = first if first and first["flow"] == plan["tcp"] else None
    req, response, valid = _matching_http(rows, final, plan)
    facts.update(get=req, http_response=response, http_status=plan["status"] if response else None)
    checks["same_stream_get_http_response"] = valid
    return checks, facts


def inspect_capture(path, tshark, plan):
    ports = {x[key] for x in plan["exchanges"] for key in ("port", "old_port") if key in x}
    rows = _rows(path, tshark, ports)
    dora = {str(lease["xid"]): _dhcp_frames(rows, lease) for lease in plan["leases"]}
    epoch_dora = {lease["network_epoch"]: dora[str(lease["xid"])] for lease in plan["leases"]}
    counters = Counter(
        dhcp_discover=sum(r["dhcp.option.dhcp"] == "1" for r in rows),
        dhcp_offer=sum(r["dhcp.option.dhcp"] == "2" for r in rows),
        dhcp_request=sum(r["dhcp.option.dhcp"] == "3" for r in rows),
        dhcp_ack=sum(r["dhcp.option.dhcp"] == "5" for r in rows),
        udp_5353=sum(r["udp.dstport"] == "5353" for r in rows),
        mdns_ipv4=sum(_multicast(r, mdns.GROUP4) for r in rows),
        mdns_ipv6=sum(_multicast(r, mdns.GROUP6) for r in rows),
        tcp_syn=sum(_syn(r) for r in rows),
        tcp_rst_ack=sum(r["flags"] & 0x14 == 0x14 for r in rows),
        http_get=sum(r["http.request.method"] == "GET" and r["http.request.uri"] == CONTROL_URI for r in rows),
        http_200=sum(r["http.response.code"] == "200" for r in rows),
        http_409=sum(r["http.response.code"] == "409" for r in rows),
    )
    checks = {"full_length_capture": bool(rows and all(r["frame.len"] == r["frame.cap_len"] for r in rows)),
              "dhcp_dora": bool(dora and len(dora) == len(plan["leases"]) and all(dora.values())),
              "control_get_count": counters["http_get"] == sum(x["status"] is not None for x in plan["exchanges"]),
              "http_200_count": counters["http_200"] == sum(x["status"] == 200 for x in plan["exchanges"]),
              "http_409_count": counters["http_409"] == sum(x["status"] == 409 for x in plan["exchanges"])}
    details = {}
    for exchange in plan["exchanges"]:
        checked, facts = _exchange(rows, exchange)
        dora_frames = epoch_dora.get(exchange["network_epoch"])
        checked["dhcp_before_mdns"] = bool(dora_frames and facts["initial_mdns"]
                                           and dora_frames[-1] < min(
                                               group["query"] for group in facts["initial_mdns"].values()))
        details[exchange["name"]] = facts
        checks.update({f"{exchange['name']}.{key}": value for key, value in checked.items()})
    goodbyes = {}
    for goodbye in plan["goodbyes"]:
        matched = {group: [r["n"] for r in rows if _multicast(r, group) and r["flow"]["src"] == phone
                           and Decimal(goodbye["start"]) <= r["when"] <= Decimal(goodbye["end"])
                           and _record_set(r, goodbye["port"], goodbye, goodbye=True)]
                   for group, _, phone in _families(goodbye)}
        goodbyes[goodbye["name"]] = matched
        checks[f"{goodbye['name']}.dual_stack_goodbye"] = all(matched.values())
    if "before_dhcp" in plan:
        first = min((frames[0] for frames in dora.values() if frames), default=None)
        checks["bt_before_dhcp"] = first is not None and (
            rows[first - 1]["when"] >= Decimal(plan["before_dhcp"]))
    return {"frames": len(rows), "counts": dict(counters), "assertions": checks,
            "dhcp_frames": dora, "exchanges": details, "goodbyes": goodbyes,
            "passed": all(checks.values())}
