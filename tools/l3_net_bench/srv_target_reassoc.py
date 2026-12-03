"""Compare a stable and a renamed SRV target with one real reassociation per case."""

import argparse
from dataclasses import asdict
from decimal import Decimal
from functools import partial
import ipaddress
import json
from pathlib import Path
import select
import socket
import struct
import sys
import time
from uuid import uuid4

from tools.l3_net_bench import frame_checks, mdns
from tools.l3_net_bench.common import RECEIVER_ID, emit
from tools.l3_net_bench.hu_mdns_ctrl import HU_IPV4, dial_http
from tools.l3_net_bench.phone_net_responder import Phone
from tools.l3_net_bench.run_l3_suite import (
    AssociationError, Case, Child, Environment, _ns_python, capture, capture_metrics,
    invoke, read_jsonl,
)


PORT = 37663
RENAMED = "mgu-lab-return.local."
CASES = {
    "same_target": (mdns.HOSTNAME, mdns.HOSTNAME, mdns.BT_MAC),
    "renamed_target": (RENAMED, RENAMED, mdns.BT_MAC),
    "missing_target_address": (RENAMED, mdns.HOSTNAME, mdns.BT_MAC),
    "unmatched_device": (RENAMED, RENAMED, "02:00:00:00:00:99"),
}
SERVICE_QUESTIONS = ((mdns.SERVICE, mdns.PTR), (mdns.INSTANCE, mdns.SRV),
                     (mdns.INSTANCE, mdns.TXT))


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def query(questions):
    return mdns._HEADER.pack(0, 0, len(questions), 0, 0, 0) + b"".join(
        mdns._name(name) + struct.pack("!HH", kind, 1) for name, kind in questions
    )


class TargetPhone(Phone):
    def __init__(self, interface, epoch, target, address_owner, bt_mac):
        super().__init__(interface, bt_mac, epoch)
        self.target = target
        self.address_owner = address_owner

    def send_records(self, sock, *, ttl=120, questions=()):
        txt = (f"id={self.mac}".encode(), f"srcvers={mdns.SRCVERS}".encode())
        service = (
            (mdns.SERVICE, mdns.PTR, mdns._name(mdns.INSTANCE)),
            (mdns.INSTANCE, mdns.SRV, struct.pack("!HHH", 0, 0, PORT) + mdns._name(self.target)),
            (mdns.INSTANCE, mdns.TXT, b"".join(bytes((len(item),)) + item for item in txt)),
        )
        addresses = (
            (self.address_owner, mdns.A, ipaddress.IPv4Address(self.ipv4).packed),
            (self.address_owner, mdns.AAAA, ipaddress.IPv6Address(self.ipv6).packed),
        )
        if not questions:
            records = service + addresses
        elif any(part in SERVICE_QUESTIONS for part in questions):
            records = service
        elif any(name == self.target and kind in (mdns.A, mdns.AAAA) for name, kind in questions):
            records = addresses
        else:
            return
        payload = mdns._HEADER.pack(0, 0x8400, 0, len(records), 0, 0)
        payload += b"".join(
            mdns._name(name) + mdns._RECORD.pack(
                kind, 1 if kind == mdns.PTR else 0x8001, ttl, len(value)
            ) + value
            for name, kind, value in records
        )
        sock.sendto(payload, self.multicast[sock])
        self.log("mdns_records_sent", family=sock.family.name, target=self.target,
                 address_owner=self.address_owner, questions=questions, ttl=ttl,
                 rrtypes=[mdns.RECORD_TYPES[kind] for _, kind, _ in records])

    def on_mdns(self, sock):
        packet, origin = sock.recvfrom(4096)
        message = mdns.decode(packet)
        if origin[1] == mdns.PORT and not message.response:
            self.send_records(sock, questions=message.questions)


def exchange(sockets, questions, log, accept, *, origins=None):
    packets = query(questions)
    families = {}
    for sock, destination in sockets.items():
        sock.sendto(packets, destination)
        log("mdns_query", family=sock.family.name, questions=questions)
    deadline = time.monotonic() + 2
    while len(families) < len(sockets) and (remaining := deadline - time.monotonic()) > 0:
        for sock in select.select(list(sockets), [], [], remaining)[0]:
            packet, origin = sock.recvfrom(4096)
            if origin[1] != mdns.PORT or (origins is not None and origin[0] != origins[sock.family]):
                continue
            reply = mdns.decode(packet)
            if reply.response and accept(reply):
                families[sock.family] = (reply, origin[0])
                log("mdns_response", family=sock.family.name, origin=origin[0],
                    records=[asdict(rr) | {"data": repr(rr.data)} for rr in reply.records])
    require(len(families) == len(sockets), f"incomplete dual-stack DNS-SD exchange for {questions!r}")
    return families


def service_answer(message):
    return any(rr.name == mdns.INSTANCE and rr.kind == mdns.SRV and rr.ttl > 0
               for rr in message.records)


def address_answer(message):
    return any(rr.kind in (mdns.A, mdns.AAAA) and rr.ttl > 0 for rr in message.records)


def discover_and_dial(args):
    log = partial(emit, "hu", epoch=args.epoch)
    # Start each epoch with fresh discovery state. Resolve each SRV target on the wire.
    with mdns.multicast_sockets("br67", HU_IPV4) as sockets:
        service = exchange(sockets, SERVICE_QUESTIONS, log, service_answer)
        targets = {
            rr.data[3] for reply, _ in service.values() for rr in reply.records
            if rr.name == mdns.INSTANCE and rr.kind == mdns.SRV and rr.ttl > 0
        }
        require(len(targets) == 1, f"inconsistent SRV targets: {targets!r}")
        target, = targets
        addresses = exchange(
            sockets, ((target, mdns.A), (target, mdns.AAAA)), log, address_answer,
            origins={family: peer for family, (_, peer) in service.items()},
        )
        discovered = []
        for family, (reply, peer) in service.items():
            address_records = addresses[family][0].records
            combined = mdns.Message(True, (), reply.records + address_records)
            candidate = mdns.select_endpoint(combined, mdns.BT_MAC, instance=mdns.INSTANCE)
            if candidate is not None:
                require(candidate.address == service[socket.AF_INET][1],
                        f"resolved address differs from peer's IPv4 source: {candidate}")
            discovered.append(candidate)
        require(all(candidate == discovered[0] for candidate in discovered),
                "IPv4 and IPv6 DNS-SD results diverged")
        selected = discovered[0]
    log("endpoint", target=target, selected=asdict(selected) if selected else None)
    status = dial_http(selected, interface="br67", ipv4=HU_IPV4, ipv6=args.ipv6, log=log) if selected else None
    log("finished", status=status)
    return 0


def phone_process(args):
    phone = TargetPhone(args.interface, args.epoch, args.target, args.address_owner, args.bt_mac)
    try:
        phone.online(args.ipv4, args.ipv6, PORT)
        phone.serve(sys.stdin.fileno())
    finally:
        phone.close()
    return 0


def visit(case, network, epoch, target, address_owner, bt_mac):
    phone_log = case.directory / f"{case.name}.{epoch}.phone.jsonl"
    hu_log = case.directory / f"{case.name}.{epoch}.hu.jsonl"
    command = _ns_python("ns_phone", "srv_target_reassoc", "phone", "--interface", case.env.phone,
                         "--ipv4", network["ipv4"], "--ipv6", network["ipv6"], "--epoch", str(epoch),
                         "--target", target, "--address-owner", address_owner, "--bt-mac", bt_mac)
    with Child(command, phone_log, phone_log.with_suffix(".stderr"), input_pipe=True) as phone:
        phone.event(lambda e: e["event"] == "network_online" and e["port"] == PORT)
        start = case.mark("visit_started", epoch, target=target, address_owner=address_owner)
        hu = _ns_python("ns_hu", "srv_target_reassoc", "hu", "--ipv6", network["hu_ipv6"],
                        "--epoch", str(epoch))
        with Child(hu, hu_log, hu_log.with_suffix(".stderr")) as child:
            require(child.process.wait(timeout=10) == 0, f"HU failed; see {child.stderr}")
        end = case.mark("visit_ended", epoch)
        phone.command("announce", goodbye=True)
        phone.command("stop")
        require(phone.process.wait(timeout=5) == 0, f"phone failed; see {phone.stderr}")
    return {"epoch": epoch, "start": start, "end": end, "target": target,
            "address_owner": address_owner, "bt_mac": bt_mac, "network": network,
            "hu": hu_log.name, "phone": phone_log.name}


def check_wire(rows, visit, directory):
    target, owner, network = (visit[key] for key in ("target", "address_owner", "network"))
    first, last = (Decimal(str(visit[key])) for key in ("start", "end"))
    window = [row for row in rows if first <= row["when"] <= last]
    positive = target == owner and visit["bt_mac"] == mdns.BT_MAC
    assert_info = {}
    for family, source, sender in (("ip", HU_IPV4, network["ipv4"]),
                                   ("ipv6", network["hu_ipv6"], network["ipv6"])):
        query_service = [
            row["n"] for row in window if row[f"{family}.src"] == source and row["message"]
            and not row["message"].response and tuple(row["message"].questions) == SERVICE_QUESTIONS
        ]
        query_address = [
            row["n"] for row in window if row[f"{family}.src"] == source and row["message"]
            and not row["message"].response
            and tuple(row["message"].questions) == ((target, mdns.A), (target, mdns.AAAA))
        ]
        answer_service, answer_address = [], []
        txt = (f"id={visit['bt_mac']}".encode(), f"srcvers={mdns.SRCVERS}".encode())
        for row in window:
            reply = row["message"]
            if row[f"{family}.src"] != sender or not reply or not reply.response:
                continue
            values = {(rr.name, rr.kind): rr.data for rr in reply.records if rr.ttl == 120}
            if values == {(mdns.SERVICE, mdns.PTR): mdns.INSTANCE,
                          (mdns.INSTANCE, mdns.SRV): (0, 0, PORT, target),
                          (mdns.INSTANCE, mdns.TXT): txt}:
                answer_service.append(row["n"])
            elif values == {(owner, mdns.A): network["ipv4"], (owner, mdns.AAAA): network["ipv6"]}:
                answer_address.append(row["n"])
        require(all(len(group) == 1 for group in (query_service, answer_service, query_address, answer_address)),
                f"{family}: expected one query/answer each for service and address")
        require(query_service < answer_service < query_address < answer_address,
                f"{family}: service and address frames are out of order")
        assert_info[family] = dict(service_query=query_service[0], service_answer=answer_service[0],
                                   target_query=query_address[0], target_answer=answer_address[0])
    tcp = [row for row in window if row["tcp.srcport"] == str(PORT) or row["tcp.dstport"] == str(PORT)]
    syn = [row["n"] for row in tcp if row["flags"] == 2]
    syn_ack = [row["n"] for row in tcp if row["flags"] == 0x12]
    get = [row["n"] for row in tcp if row["http.request.method"] == "GET"
           and row["http.request.uri"] == "/ctrl-int/1/connect"]
    ok = [row["n"] for row in tcp if row["http.response.code"] == "200"]
    expected = 1 if positive else 0
    require(all(len(group) == expected for group in (syn, syn_ack, get, ok)),
            f"unexpected TCP path for target={target}, owner={owner}: {(syn, syn_ack, get, ok)}")
    if positive:
        require(max(item["target_answer"] for item in assert_info.values()) < syn[0] < syn_ack[0] < get[0] < ok[0],
                "TCP invitation preceded completion of target resolution")
        flow = next(row["flow"] for row in tcp if row["n"] == syn[0])
        require(flow["src"] == HU_IPV4 and flow["dst"] == network["ipv4"] and flow["dport"] == PORT,
                f"unexpected TCP dial direction or destination: {flow}")
        streams = {row["tcp.stream"] for row in tcp}
        require(len(streams) == 1, "expected exactly one TCP stream")
    elif tcp:
        raise RuntimeError("the negative control generated TCP traffic")
    phone_events = read_jsonl(directory / visit["phone"])
    receipts = [row["receipt_id"] for row in phone_events if row["event"] == "receipt"]
    require(len(receipts) == expected, f"unexpected HTTP invitation receipts: {receipts}")
    hu_events = read_jsonl(directory / visit["hu"])
    endpoint, = [row for row in hu_events if row["event"] == "endpoint"]
    selected = endpoint["selected"]
    require(bool(selected) == positive and endpoint["target"] == target, "discovery log disagrees with the wire")
    return {"dns": assert_info, "tcp": {"syn": syn, "syn_ack": syn_ack, "get": get, "ok": ok},
            "receipts": receipts, "selected": selected}


def run_case(env, name, tshark):
    case = Case(name, env, tshark)
    diagnostic = case.pcap.with_suffix(".tcpdump.stderr")
    with capture(case.pcap, diagnostic) as sniff:
        first = case.attach(1)
        initial = visit(case, first, 1, mdns.HOSTNAME, mdns.HOSTNAME, mdns.BT_MAC)
        detached = env.detach()
        case.mark("link_down_observed", 1, detail=detached)
        second = case.attach(2)
        require(second == first, f"network addresses changed across reassociation: {first} -> {second}")
        returned = visit(case, second, 2, *CASES[name])
        env.detach()
    status = capture_metrics(diagnostic, sniff)
    rows = frame_checks._rows(case.pcap, tshark, {PORT})
    require(status["passed"] and status["captured"] == len(rows)
            and all(row["frame.len"] == row["frame.cap_len"] for row in rows), "incomplete PCAP")
    for episode, lease in zip((initial, returned), case.plan["leases"], strict=True):
        dora = frame_checks._dhcp_frames(rows, lease)
        require(len(dora) == 4, f"missing DHCP DORA in epoch {episode['epoch']}")
        episode.update(dhcp_frames=dora, wire=check_wire(rows, episode, case.directory))
    return {"pcap": str(case.pcap.name), "capture": status, "disassociated": detached,
            "visits": [initial, returned]}


def run_suite(args):
    run = args.out / f"run-{uuid4().hex[:10]}"
    run.mkdir(parents=True)
    env = Environment(run)
    report = {"mode": None, "port": PORT, "instance": mdns.INSTANCE,
              "scope": "fresh dual-stack mDNS state and scripted HU dispatch after each reassociation",
              "cases": {}}
    try:
        try:
            env.setup("hwsim")
            report["cases"]["same_target"] = run_case(env, "same_target", args.tshark)
        except (AssociationError, RuntimeError) as error:
            if not args.allow_veth or (env.mode is not None and not isinstance(error, AssociationError)):
                raise
            env.command("down")
            env.setup("veth")
            run = run / "veth"
            run.mkdir()
            env.directory = run
            report["cases"]["same_target"] = run_case(env, "same_target", args.tshark)
        for name in ("renamed_target", "missing_target_address", "unmatched_device"):
            report["cases"][name] = run_case(env, name, args.tshark)
        networks = [episode["network"] for case in report["cases"].values() for episode in case["visits"]]
        require(all(network == networks[0] for network in networks), "addresses differ between test cases")
    finally:
        env.command("down")
        remaining, _ = invoke(["ip", "netns", "list"])
        leftovers = [line for line in remaining.splitlines() if line.split()[0] in {"ns_hu", "ns_phone"}]
        require(not leftovers, f"lab namespaces remain after cleanup: {leftovers}")
    report.update(mode=env.mode, passed=True, cleanup={"passed": True, "leftover_netns": leftovers})
    (run / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(run / "report.json")
    return 0


def native_check(args):
    from mgu_lab.available import resolve
    from mgu_lab.control import PROFILES, _Cinemo
    from mgu_lab.firmware import DEFAULT_ROOT

    report = json.loads(args.report.read_text(encoding="utf-8"))
    evidence = {}
    for name, case in report["cases"].items():
        evidence[name] = []
        for visit in case["visits"]:
            selected = visit["wire"]["selected"]
            table = [(visit["bt_mac"], mdns.INSTANCE)] if visit["target"] == visit["address_owner"] else []
            runs = {}
            for version in PROFILES:
                lookup = resolve(DEFAULT_ROOT, version, mdns.BT_MAC, table)
                require(lookup["found"] == bool(selected), f"{version}: fixture lookup mismatch")
                native = None
                if selected:
                    record = dict(selected, host=visit["target"])
                    native = _Cinemo(DEFAULT_ROOT, version, record, lookup["service"], int(RECEIVER_ID)).run()
                    require(native["decision"] == "submit_connect" and native["command"]["port"] == PORT
                            and native["command"]["destination"] == f"{visit['target']}%1",
                            f"{version}: native command did not use the decoded wire target")
                runs[version] = {"lookup": lookup, "send_connect": native}
            evidence[name].append({"epoch": visit["epoch"], "target": visit["target"], "firmware": runs})
    output = args.report.with_name("firmware.json")
    output.write_text(json.dumps({
        "evidence": evidence,
        "scope": "Wire-selected entries seed a synthetic Qt table and one active service. Firmware stops "
                 "at HTTPClientSendMessageSync. The real HU candidate queue and DNS-SD cache are outside this result.",
    }, indent=2) + "\n", encoding="utf-8")
    print(output)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("run")
    run.add_argument("--out", required=True, type=lambda value: Path(value).resolve())
    run.add_argument("--tshark", default="tshark")
    run.add_argument("--allow-veth", action="store_true")
    run.set_defaults(execute=run_suite)
    native = sub.add_parser("native")
    native.add_argument("--report", required=True, type=Path)
    native.set_defaults(execute=native_check)
    for mode, execute in (("phone", phone_process), ("hu", discover_and_dial)):
        child = sub.add_parser(mode)
        child.add_argument("--epoch", required=True, type=int)
        child.add_argument("--ipv6", required=True)
        if mode == "phone":
            for name in ("interface", "ipv4", "target", "address-owner", "bt-mac"):
                child.add_argument("--" + name, required=True)
        child.set_defaults(execute=execute)
    args = parser.parse_args(argv)
    return args.execute(args)


if __name__ == "__main__":
    raise SystemExit(main())
