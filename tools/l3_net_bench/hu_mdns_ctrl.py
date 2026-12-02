#!/usr/bin/env python3
"""Browse on br67 and invite the phone through its advertised control port."""

import argparse
from functools import partial
from pathlib import Path
import select
import socket
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.l3_net_bench import mdns
from tools.l3_net_bench.common import CONTROL_URI, RECEIVER_ID, emit, recv_headers, tcp_tuple


RETRY_SECONDS = 0xc8 / 1000
HU_IPV4 = "172.16.222.97"


def run_invite(resolve, dial, log, *, refresh=True, before_dial=None,
               clock=time.monotonic, sleep=time.sleep):
    selected = resolve(None)
    if selected is None:
        log("discovery_failed")
        return None
    log("endpoint_selected", port=selected.port, address=selected.address,
        instance=selected.instance, srcvers=selected.srcvers, phase="initial")
    if before_dial:
        before_dial()
    try:
        return dial(selected)
    except OSError as error:
        failed_at = clock()
        log("connection_failed", port=selected.port, address=selected.address,
            error=type(error).__name__, errno=error.errno, detail=str(error))
    previous, selected = selected, None
    log("selection_cleared", selected=selected, port=previous.port)
    if not refresh:
        log("refresh_disabled")
        return None
    log("refresh_scheduled", delay_ms=0xc8)
    until = failed_at + RETRY_SECONDS
    while (remaining := until - clock()) > 0:
        sleep(remaining)
    log("refresh_started", delay_ms=(clock() - failed_at) * 1000)
    selected = resolve(previous)
    if selected is None or selected.port == previous.port:
        log("refresh_without_new_port", port=selected.port if selected else None)
        return None
    log("endpoint_selected", port=selected.port, address=selected.address,
        instance=selected.instance, srcvers=selected.srcvers, phase="refresh")
    try:
        return dial(selected)
    except OSError as error:
        log("connection_failed", port=selected.port, address=selected.address,
            error=type(error).__name__, errno=error.errno, detail=str(error), phase="refresh")
        log("selection_cleared", selected=None, port=selected.port)
        return None


def _query(sockets, mac, log, instance=None, old_port=None):
    packet = mdns.query(instance)
    # Discard earlier answers before issuing the next browse/resolve query.
    while ready := select.select(list(sockets), [], [], 0)[0]:
        for sock in ready:
            sock.recvfrom(4096)
    for sock, address in sockets.items():
        sock.sendto(packet, address)
        log("mdns_query_sent", family=sock.family.name, destination=address[0],
            name=mdns.SERVICE, instance=instance,
            rrtypes=["PTR", "SRV", "TXT"] if instance else ["PTR"])
    found, families = None, set()
    deadline = time.monotonic() + 2.0
    while (remaining := deadline - time.monotonic()) > 0:
        for sock in select.select(list(sockets), [], [], remaining)[0]:
            payload, origin = sock.recvfrom(4096)
            if origin[1] != mdns.PORT:
                continue
            try:
                reply = mdns.decode(payload)
            except ValueError:
                continue
            if not reply.response or not any(rr.name == mdns.SERVICE and rr.kind == mdns.PTR
                                             for rr in reply.records):
                continue
            candidate = mdns.select_endpoint(reply, mac, instance=instance)
            if candidate is None:
                log("mdns_answer_rejected", family=sock.family.name, address=origin[0],
                    detail="no matching live TXT id and SRV/address records")
                continue
            if candidate.port == old_port:
                log("mdns_old_port_ignored", family=sock.family.name, port=old_port)
                continue
            log("mdns_answer_received", family=sock.family.name, address=origin[0],
                port=candidate.port, instance=candidate.instance,
                rrtypes=[mdns.RECORD_TYPES.get(rr.kind, rr.kind) for rr in reply.records])
            if found is None:
                found = candidate
            if candidate == found:
                families.add(sock.family)
            if len(families) == len(sockets):
                return found
    return found


def discover(sockets, mac, log, previous):
    if previous is None:
        previous = _query(sockets, mac, log)
        if previous is None:
            return None
        return _query(sockets, mac, log, previous.instance)
    return _query(sockets, mac, log, previous.instance, old_port=previous.port)


def dial_http(endpoint, *, interface, ipv4, ipv6, log, request_epoch=None):
    v6 = ":" in endpoint.address
    index = socket.if_nametoindex(interface)
    src = ipv6 if v6 else ipv4
    with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
        sock.settimeout(3)
        sock.bind(mdns.socket_address(src, 0, index))
        log("tcp_dial", port=endpoint.port, tcp={"src": src, "sport": sock.getsockname()[1],
                                               "dst": endpoint.address, "dport": endpoint.port})
        sock.connect(mdns.socket_address(endpoint.address, endpoint.port, index))
        flow = tcp_tuple(sock)
        host = f"[{endpoint.address}]" if v6 else endpoint.address
        lines = [f"GET {CONTROL_URI} HTTP/1.1", f"Host: {host}:{endpoint.port}",
                 "User-Agent: MGU22-L3-Lab/1", f"AirPlay-Receiver-Device-ID: {RECEIVER_ID}",
                 "Connection: close"]
        # Only the explicit stale-generation control carries this lab metadata.
        if request_epoch is not None:
            lines.append(f"X-Lab-Network-Epoch: {request_epoch}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        log("http_get", port=endpoint.port, tcp=flow, uri=CONTROL_URI,
            request_epoch=request_epoch)
        status_line = recv_headers(sock).split(b"\r\n", 1)[0].split()
        if len(status_line) < 2 or status_line[0] != b"HTTP/1.1" or not status_line[1].isdigit():
            raise ValueError("invalid HTTP response status line")
        status = int(status_line[1])
        log("http_received", port=endpoint.port, tcp=flow, status=status)
        return status


def _gate():
    if sys.stdin.readline().strip() != "dial":
        raise ValueError("expected 'dial' on stdin after endpoint_selected")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", default="br67")
    parser.add_argument("--ipv4", default=HU_IPV4)
    parser.add_argument("--ipv6", required=True, help="br67 link-local IPv6 address")
    parser.add_argument("--bt-mac", type=mdns.normalize_mac, default=mdns.BT_MAC)
    parser.add_argument("--epoch", type=int, default=1)
    parser.add_argument("--request-epoch", type=int, help="explicit stale-generation control")
    parser.add_argument("--no-mdns-refresh", action="store_true")
    parser.add_argument("--await-dial", action="store_true", help="wait for 'dial' on stdin")
    args = parser.parse_args(argv)
    def log(event, **fields):
        emit("hu", event, args.epoch, **fields)

    try:
        with mdns.multicast_sockets(args.interface, args.ipv4) as sockets:
            def resolve(previous):
                return discover(sockets, args.bt_mac, log, previous)

            dial = partial(dial_http, interface=args.interface, ipv4=args.ipv4, ipv6=args.ipv6,
                           log=log, request_epoch=args.request_epoch)
            status = run_invite(resolve, dial, log, refresh=not args.no_mdns_refresh,
                                before_dial=_gate if args.await_dial else None)
        log("invite_finished", status=status)
        return 0 if status == 200 else 1
    except (OSError, ValueError) as error:
        log("error", error=type(error).__name__, detail=str(error))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
