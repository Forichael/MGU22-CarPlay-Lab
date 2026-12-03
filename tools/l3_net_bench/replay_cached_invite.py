"""Replay a delayed control dial and contrast same-port and changed-port RST recovery in WSL."""

from decimal import Decimal
import json
import time
import uuid

from tools.l3_net_bench import frame_checks, mdns
from tools.l3_net_bench.run_l3_suite import (
    ROOT,
    Case,
    Child,
    Environment,
    _ns_python,
    capture,
    capture_metrics,
    invoke,
    read_jsonl,
)

PORT, PARK, NEW = 37663, 37664, 37665


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def exercise(env, case_name, network, delay):
    case = Case(case_name, env, "tshark")
    log = case.directory / f"{case_name}.hu.jsonl"
    tcpdump = case.pcap.with_suffix(".tcpdump.log")
    args = _ns_python(
        "ns_hu", "hu_mdns_ctrl", "--ipv6", network["hu_ipv6"], "--await-dial"
    )
    with capture(case.pcap, tcpdump) as sniff, case.phone(network, 1, PORT) as phone:
        with Child(args, log, log.with_suffix(".stderr"), input_pipe=True) as hu:
            selected = hu.event(lambda e: e["event"] == "endpoint_selected")
            require(selected["port"] == PORT, "initial endpoint mismatch")
            if case_name == "delayed":
                time.sleep(delay)
            else:
                phone.command("rotate", port=PARK, publish=False)
            hu.send("dial")
            restored = None
            if case_name != "delayed":
                hu.event(lambda e: e["event"] == "connection_failed")
                recovered_port = PORT if case_name == "recover_same" else NEW
                restored = phone.command("rotate", port=recovered_port, publish=True)
            rc = hu.process.wait(timeout=10)
        case.mark("primary_ended", 1)
    metrics = capture_metrics(tcpdump, sniff)
    rows = frame_checks._rows(case.pcap, "tshark", {PORT, NEW})
    require(
        metrics["passed"] and metrics["captured"] == len(rows),
        "capture missing packets",
    )
    def syn(r):
        return r["flags"] == 2 and r["tcp.dstport"] in {str(PORT), str(NEW)}

    def get(r):
        return (
            r["http.request.uri"] == "/ctrl-int/1/connect"
            and r["http.request.method"] == "GET"
        )

    def ok(r):
        return r["http.response.code"] == "200"

    syn_rows = [r for r in rows if syn(r)]
    gets = [r["n"] for r in rows if get(r)]
    oks = [r["n"] for r in rows if ok(r)]
    require(bool(syn_rows), "no first control SYN")
    first_syn = syn_rows[0]
    reset_rows = [r for r in rows if frame_checks._rst_ack(r, first_syn)]
    resolved = [
        r
        for r in rows
        if r["n"] < first_syn["n"]
        and r["message"]
        and mdns.select_endpoint(r["message"], mdns.BT_MAC)
    ]
    require(resolved, "no on-wire initial endpoint")
    age = float(first_syn["when"] - resolved[-1]["when"])
    report = dict(
        pcap=case.pcap.name,
        capture=metrics,
        initial_dns_frame=resolved[-1]["n"],
        age_at_first_syn_s=round(age, 6),
        syn=[r["n"] for r in syn_rows],
        rst=[r["n"] for r in reset_rows],
        get=gets,
        ok=oks,
    )
    if case_name == "delayed":
        require(
            rc == 0
            and len(syn_rows) == len(gets) == len(oks) == 1
            and not reset_rows
            and age >= delay,
            f"unexpected delayed exchange: {report}",
        )
    else:
        refresh = next(e for e in read_jsonl(log) if e["event"] == "refresh_started")
        require(
            float(restored["time_epoch"]) < float(refresh["time_epoch"]),
            "responder missed retry setup window",
        )
        require(
            rc == 0 and len(syn_rows) == 2 and len(reset_rows) == 1,
            f"expected initial RST and successful retry: {report}",
        )
        rst, = reset_rows
        retry = syn_rows[1]
        require(
            first_syn["flow"]["dport"] == PORT and retry["flow"]["dport"] == recovered_port,
            f"unexpected dial ports: {report}",
        )
        between = [r for r in rows if rst["n"] < r["n"] < retry["n"]]
        fresh = frame_checks._dns_exchange(between, network, recovered_port)
        require(
            len(fresh) == 2
            and all(Decimal(e["query_time"]) - rst["when"] >= Decimal("0.2") for e in fresh.values()),
            f"missing dual-stack refresh at least 200 ms after RST: {report}",
        )
        request, response, valid = frame_checks._matching_http(rows, retry, {"status": 200})
        require(valid and gets == [request] and oks == [response],
                f"missing HTTP 200 on the retry connection: {report}")
        report.update(
            fresh_dns_frames=sorted(e["answer"] for e in fresh.values()),
            recovered_port=recovered_port,
        )
    return report


def main():
    base = ROOT / "out/242-history"
    source = json.loads((base / "discovery-order.json").read_text())
    # Match the longest observed IPv4 publication-to-SYN interval among the no-fresh-reply sessions.
    delay = max(
        p["last_complete_to_syn_s"]
        for group in source["archives"].values()
        for p in group["pairs"]
        if not p["same_port_complete_since_cafe"] and p["last_complete_ipv4"]
    )
    directory = base / f"l3-{uuid.uuid4().hex[:10]}"
    directory.mkdir()
    env = Environment(directory)
    result = dict(input_hold_s=delay, cases={})
    try:
        env.setup("hwsim")
        case = Case("network", env, "tshark")
        network = case.attach(1)
        for name in ("delayed", "recover_same", "recover_new"):
            result["cases"][name] = exercise(env, name, network, delay)
        env.detach()
    finally:
        env.command("down")
        namespaces, _ = invoke(["ip", "netns", "list"])
        result["leftover_lab_namespaces"] = [
            line
            for line in namespaces.splitlines()
            if line.split()[0] in {"ns_hu", "ns_phone"}
        ]
        require(not result["leftover_lab_namespaces"], "lab namespaces still present")
    result.update(mode=env.mode, passed=True)
    dest = directory / "report.json"
    dest.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(dest)


if __name__ == "__main__":
    main()
