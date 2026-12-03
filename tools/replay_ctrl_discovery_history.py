"""Compare original BMW CAFE requests, IPv4 DNS-SD and control GETs across vehicle captures."""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
from mgu_lab.captures import CAFE
from mgu_lab.triage.pcap_reader import tshark_path
from tools.l3_net_bench import mdns

LAB = Path(__file__).resolve().parents[1]
DOCS = LAB.parent / "docs"
LATEST = LAB.parent / "sample_data/diag-20261202-223852"
SHANGHAI = timezone(timedelta(hours=8))
CAR, PHONE = "172.16.222.97", "172.16.222.105"
SERVICE = mdns.SERVICE.rstrip(".")
EXPECTED_GETS = {194: 2, 197: 1, 200: 1, 204: 1, 230: 2, 237: 2}
FIELDS = (
    "frame.number frame.time_epoch ip.src ip.dst ipv6.src tcp.srcport tcp.dstport "
    "tcp.flags tcp.payload udp.payload"
).split()
PAIR = f"((ip.src=={CAR} && ip.dst=={PHONE}) || (ip.src=={PHONE} && ip.dst=={CAR}))"
CONTROL = (
    f"(udp.port==5353 && (ip.src=={CAR} || ip.src=={PHONE} || ipv6) && "
    f'(dns.qry.name=="{SERVICE}" || dns.resp.name=="{SERVICE}"))'
)
TCP = (
    f"({PAIR} && (tcp.flags.syn==1 || tcp.flags.reset==1 || "
    'tcp contains "GET /ctrl-int/1/connect" || tcp.payload[0:8]==48:54:54:50:2f:31:2e:31))'
)


def rows(path, expression, fields):
    command = [tshark_path(), "-n", "-r", str(path), "-Y", expression, "-T", "fields"]
    for field in fields:
        command.extend(["-e", field])
    lines = subprocess.check_output(command, encoding="utf-8").splitlines()
    return [line.split("\t") for line in lines]


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def event(path, number, epoch, kind, **details):
    return dict(
        file=path.name,
        frame=int(number),
        epoch=round(float(epoch), 6),
        kind=kind,
        **details,
    )


def seconds(date):
    return datetime.fromisoformat(date).replace(tzinfo=SHANGHAI).timestamp()


def window(events, start, end, kind):
    return [e for e in events if start <= e["epoch"] < end and e["kind"] == kind]


def phone_identity():
    path = (
        DOCS
        / "bmw-156-vehicle-20261119-225037/raw/bluetooth/2_bt_hci_20261119_054111_d.cfa"
    )
    ((frame, address),) = rows(
        path,
        "bthci_evt.opcode==0x1009 && bthci_evt.status==0",
        ["frame.number", "bthci_evt.bd_addr"],
    )
    return address, dict(
        file=str(path.relative_to(DOCS)), frame=int(frame), sha256=sha(path)
    )


def wifi_events(path, identity):
    result = []
    for number, epoch, src, dst, ipv6, sport, dport, flags, tcp, udp in rows(
        path, CONTROL + " || " + TCP, FIELDS
    ):
        if udp:
            msg = mdns.decode(bytes.fromhex(udp.replace(":", "")))
            if (
                src == CAR
                and not msg.response
                and (mdns.SERVICE, mdns.PTR) in msg.questions
            ):
                result.append(event(path, number, epoch, "ptr_query"))
            if not msg.response or (src != PHONE and not ipv6):
                continue
            if src == PHONE and any(
                r.name == mdns.SERVICE and r.kind == mdns.PTR and r.ttl == 0
                for r in msg.records
            ):
                result.append(event(path, number, epoch, "goodbye"))
            ep = mdns.select_endpoint(msg, identity)
            if ep is not None:
                if ipv6 and not any(
                    r.kind == mdns.AAAA and r.data == ipv6 and r.ttl > 0
                    for r in msg.records
                ):
                    continue
                if ep.address != PHONE or mdns.select_endpoint(
                    msg, "02:00:00:00:00:99"
                ):
                    raise ValueError(
                        f"unmatched control identity/address in {path.name} f{number}"
                    )
                result.append(
                    event(
                        path,
                        number,
                        epoch,
                        "endpoint6" if ipv6 else "endpoint",
                        port=ep.port,
                        unicast_ipv4_to_bmw=dst == CAR,
                    )
                )
        elif sport and dport:
            flag = int(flags, 16)
            data = bytes.fromhex(tcp.replace(":", ""))
            if src == CAR and flag & 0x12 == 2:
                kind = "syn"
            elif src == PHONE and flag & 4:
                kind = "rst"
            elif src == CAR and data.startswith(b"GET /ctrl-int/1/connect HTTP/"):
                kind = "get"
            elif src == PHONE and data.startswith(b"HTTP/1.1 200"):
                kind = "ok"
            else:
                continue
            result.append(
                event(
                    path,
                    number,
                    epoch,
                    kind,
                    port=int(dport if src == CAR else sport),
                    car_port=int(sport if src == CAR else dport),
                )
            )
    return result


def compare_visits(version, bundle, identity):
    wifi = bundle / "wifi"
    pcaps = [wifi / "baseline-pcap0", *sorted(wifi.glob("wifi.pcap*"))]
    captures = sorted((bundle / "bluetooth").glob("*.cfa"))
    events = [e for path in pcaps for e in wifi_events(path, identity)]
    peer = "9c:df:03:41:20:45"
    for path in captures:
        expression = (
            f"bthci_acl.src.bd_addr=={peer} && btsdp.pdu==6 && "
            f"btsdp.data_element.value.custom_uuid=={CAFE}"
        )
        for number, epoch in rows(
            path, expression, ["frame.number", "frame.time_epoch"]
        ):
            events.append(event(path, number, float(epoch) - 28800, "cafe"))
    events.sort(key=lambda e: e["epoch"])
    gets = [e for e in events if e["kind"] == "get"]
    if len(gets) != EXPECTED_GETS[version]:
        raise ValueError(
            f"{version}: expected {EXPECTED_GETS[version]} GETs, found {len(gets)}"
        )
    pairs = []
    for get in gets:
        flow = (get["port"], get["car_port"])

        def same(e):
            return (e.get("port"), e.get("car_port")) == flow

        syn = next(
            e
            for e in reversed(events)
            if e["epoch"] <= get["epoch"] and e["kind"] == "syn" and same(e)
        )
        ok = next(
            e
            for e in events
            if e["epoch"] >= get["epoch"] and e["kind"] == "ok" and same(e)
        )
        cafe = next(
            e
            for e in reversed(events)
            if e["kind"] == "cafe" and e["epoch"] <= syn["epoch"]
        )
        if syn["epoch"] - cafe["epoch"] > 12 or ok["epoch"] - syn["epoch"] > 2:
            raise ValueError(f"{version}: ambiguous HCI or HTTP association {flow}")
        adverts = [
            e
            for e in events
            if e["kind"] == "endpoint"
            and e["port"] == get["port"]
            and e["epoch"] < syn["epoch"]
        ]
        last = adverts[-1] if adverts else None
        new = [e for e in adverts if e["epoch"] >= cafe["epoch"]]
        stale = [
            e
            for e in window(events, cafe["epoch"], syn["epoch"], "syn")
            if e["port"] != get["port"]
            and any(
                r["car_port"] == e["car_port"] and r["port"] == e["port"]
                for r in window(events, e["epoch"], syn["epoch"], "rst")
            )
        ]
        new6 = [
            e
            for e in window(events, cafe["epoch"], syn["epoch"], "endpoint6")
            if e["port"] == get["port"]
        ]
        pairs.append(
            dict(
                cafe=cafe,
                syn=syn,
                get=get,
                ok=ok,
                last_complete_ipv4=last,
                cafe_to_syn_s=round(syn["epoch"] - cafe["epoch"], 6),
                last_complete_to_syn_s=round(syn["epoch"] - last["epoch"], 6)
                if last
                else None,
                same_port_complete_since_cafe=new,
                same_port_ipv6_since_cafe=new6,
                stale_syn_with_reset=stale,
                goodbye_after_last=window(
                    events, last["epoch"], syn["epoch"], "goodbye"
                )
                if last
                else [],
            )
        )
    # Entry captures have a short snaplen. Use TCP flags only and count every inbound initial IPv4 SYN.
    entry = wifi / "entry.pcap0"
    cols = ["frame.number", "frame.time_epoch", "tcp.dstport"]
    flags = rows(
        entry,
        f"ip.src=={CAR} && ip.dst=={PHONE} && tcp.flags.syn==1 && tcp.flags.ack==0",
        cols,
    )
    bounds = rows(entry, "frame", ["frame.time_epoch"])
    return dict(
        digests={
            str(p.relative_to(bundle)): sha(p) for p in [*pcaps, *captures, entry]
        },
        events=events,
        pairs=pairs,
        entry_bounds=[float(bounds[0][0]), float(bounds[-1][0])],
        entry_syn=[event(entry, n, t, "syn", port=int(p)) for n, t, p in flags],
    )


def report_windows(archives):
    # Historical clicks without timestamp share an operation window. 237 supplies native UI markers.
    windows = [
        (
            204,
            "return_wait_and_list",
            seconds("2026-11-22 20:12:17.230"),
            seconds("2026-11-22 20:12:49.820"),
        ),
        (
            230,
            "return_wait_and_list",
            seconds("2026-11-23 21:47:56.350"),
            seconds("2026-11-23 21:48:25"),
        ),
    ]
    wire = (LATEST / "app/wire-events.jsonl").read_text(encoding="utf-8").splitlines()
    markers = [
        r for line in wire if (r := json.loads(line)).get("kind") == "capture_mark"
    ]
    (add,) = [
        r["epoch_ms"] / 1000
        for r in markers
        if r["event"] == "add_device_tap"
        and 1796221929 <= r["epoch_ms"] / 1000 <= 1796222331
    ]
    taps = [
        r["epoch_ms"] / 1000
        for r in markers
        if r["event"] == "first_list_tap"
        and 1796221929 <= r["epoch_ms"] / 1000 <= 1796222331
    ]
    (ret,) = [
        r["epoch_ms"] / 1000
        for r in markers
        if r["event"] == "return_car" and taps[0] < r["epoch_ms"] / 1000 < taps[1]
    ]
    (fail,) = [
        r["epoch_ms"] / 1000
        for r in markers
        if r["event"] == "fail_hold" and taps[1] < r["epoch_ms"] / 1000 < 1796222331
    ]
    windows.extend(
        [
            (237, "first_list_until_add", taps[0], add),
            (237, "return_untouched", ret, taps[1]),
            (237, "return_first_list", taps[1], fail),
        ]
    )
    out = []
    for version, label, begin, end in windows:
        report = archives[version]
        covering = report["entry_bounds"][0] <= begin < end <= report["entry_bounds"][1]
        events = report["events"]
        syn = window(report["entry_syn"], begin, end, "syn")
        full_syn = window(events, begin, end, "syn")
        if not covering or syn or full_syn or window(events, begin, end, "cafe"):
            raise ValueError(
                f"{version}/{label}: verify capture window or new positive frame"
            )
        out.append(
            dict(
                version=version,
                window=label,
                begin=begin,
                end=end,
                entry_covers=covering,
                entry_syn=syn,
                full_syn=full_syn,
                cafe=[],
                complete=window(events, begin, end, "endpoint"),
                ptr=window(events, begin, end, "ptr_query"),
            )
        )
    return out


def main():
    identity, origin = phone_identity()
    archives = {}
    for version in EXPECTED_GETS:
        bundle = (
            LATEST
            if version == 237
            else next(DOCS.glob(f"bmw-{version}-vehicle-*")) / "raw"
        )
        archives[version] = compare_visits(version, bundle, identity)
    result = dict(
        identity_source=origin,
        archives=archives,
        failure_windows=report_windows(archives),
    )
    dest = LAB / "out/242-history/discovery-order.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    for version, data in archives.items():
        for p in data["pairs"]:
            print(
                version,
                p["get"]["port"],
                p["cafe_to_syn_s"],
                p["last_complete_to_syn_s"],
                len(p["same_port_complete_since_cafe"]),
                [s["port"] for s in p["stale_syn_with_reset"]],
            )
    for w in result["failure_windows"]:
        print(
            w["version"],
            w["window"],
            "PTR/positive DNS/initial SYN",
            len(w["ptr"]),
            len(w["complete"]),
            len(w["entry_syn"]),
        )


if __name__ == "__main__":
    main()
