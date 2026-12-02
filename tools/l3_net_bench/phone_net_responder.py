#!/usr/bin/env python3
"""Answer mDNS and CarPlay control requests inside the phone namespace.

With --control-stdin, read one JSON command per line and emit its result on
stdout alongside the wire events. Commands are announce, rotate, offline,
online and stop. Pass an id to correlate commands and their acknowledgements.
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import socket
import sys
import uuid

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.l3_net_bench import mdns
from tools.l3_net_bench.common import CONTROL_URI, OK, emit, recv_headers, tcp_tuple


class Receipts:
    def __init__(self):
        self.by_epoch = {}

    def record(self, epoch):
        receipt = self.by_epoch.get(epoch)
        if receipt is not None:
            return receipt, False
        receipt = uuid.uuid4().hex
        self.by_epoch[epoch] = receipt
        return receipt, True


def answer_http(conn, epoch, receipts, log):
    flow = tcp_tuple(conn, inbound=True)
    request, *lines = recv_headers(conn).split(b"\r\n")
    headers = {key.lower(): value.strip() for key, _, value in
               (line.partition(b":") for line in lines if b":" in line)}
    requested = headers.get(b"x-lab-network-epoch")
    invited = request == f"GET {CONTROL_URI} HTTP/1.1".encode("ascii")
    current_epoch = requested is None or requested == str(epoch).encode()
    request_path = request.decode("ascii", errors="replace")
    log("http_request", tcp=flow, port=flow["dport"], detail=request_path,
        request_epoch=requested.decode("ascii", errors="replace") if requested is not None else None)
    if invited and current_epoch:
        conn.sendall(OK)
        receipt, created = receipts.record(epoch)
        log("receipt" if created else "receipt_duplicate", receipt_id=receipt, tcp=flow,
            port=flow["dport"])
        status = 200
    else:
        status = 409 if invited else 404
        reason = "Conflict" if invited else "Not Found"
        conn.sendall(f"HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n"
                     "Connection: close\r\n\r\n".encode("ascii"))
        receipt = None
        if invited:
            log("stale_epoch_rejected", tcp=flow, port=flow["dport"], status=status, receipt_id=None)
    log("http_response", tcp=flow, port=flow["dport"], status=status, receipt_id=receipt)


class Phone:
    def __init__(self, interface, mac, epoch, *, cache_flush=True):
        self.interface, self.mac, self.epoch = interface, mac, epoch
        self.cache_flush = cache_flush
        self.index = socket.if_nametoindex(interface)
        self.receipts = Receipts()
        self.multicast = {}
        self.listeners = []
        self.network = ExitStack()
        self.port = self.advertised_port = None

    def log(self, event, **fields):
        emit("phone", event, self.epoch, **fields)

    def _open_listeners(self, port):
        with ExitStack() as new:
            listeners = []
            for family, address in ((socket.AF_INET, self.ipv4), (socket.AF_INET6, self.ipv6)):
                sock = new.enter_context(socket.socket(family, socket.SOCK_STREAM))
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                                self.interface.encode() + b"\0")
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind(mdns.socket_address(address, port, self.index))
                if not port:
                    port = sock.getsockname()[1]
                sock.listen()
                listeners.append(sock)
            new.pop_all()
        previous = self.port
        for sock in self.listeners:
            sock.close()
        self.listeners = listeners
        self.port = port
        if previous is not None:
            self.log("listener_closed", port=previous)
        self.log("listener_open", port=port, ipv4=self.ipv4, ipv6=self.ipv6)

    def online(self, ipv4, ipv6, port):
        if self.multicast:
            raise ValueError("take the previous network offline before rebinding")
        self.ipv4, self.ipv6 = ipv4, ipv6
        self.multicast = self.network.enter_context(mdns.multicast_sockets(self.interface, ipv4))
        try:
            self._open_listeners(port)
        except BaseException:
            self.close()
            raise
        self.advertised_port = self.port
        self.log("network_online", port=self.port, ipv4=ipv4, ipv6=ipv6)

    def close(self):
        for sock in self.listeners:
            sock.close()
        if self.listeners:
            self.log("listener_closed", port=self.port)
        self.listeners = []
        self.port = self.advertised_port = None
        self.network.close()
        self.multicast = {}

    def send_records(self, sock, *, ttl=120, questions=()):
        if self.advertised_port is None:
            raise ValueError("the phone has no active DNS-SD records")
        address = self.multicast[sock]
        packet = mdns.advertisement(self.advertised_port, self.ipv4, self.ipv6, self.mac,
                                    ttl=ttl, cache_flush=self.cache_flush, questions=questions)
        sock.sendto(packet, address)
        self.log("mdns_records_sent", family=sock.family.name, destination=address[0],
                 port=self.advertised_port, ttl=ttl, cache_flush=self.cache_flush,
                 rrtypes=["PTR", "SRV", "TXT", "A", "AAAA"])

    def on_mdns(self, sock):
        packet, origin = sock.recvfrom(4096)
        if origin[1] != mdns.PORT:
            return
        try:
            message = mdns.decode(packet)
        except ValueError:
            return
        names = {mdns.SERVICE: {mdns.PTR}, mdns.INSTANCE: {mdns.SRV, mdns.TXT},
                 mdns.HOSTNAME: {mdns.A, mdns.AAAA}}
        if message.response or not any(
            name in names and (kind == mdns.ANY or kind in names[name])
            for name, kind in message.questions
        ):
            return
        self.log("mdns_query_received", family=sock.family.name, address=origin[0],
                 questions=message.questions)
        self.send_records(sock, questions=message.questions)

    def on_tcp(self, sock):
        conn, origin = sock.accept()
        with conn:
            conn.settimeout(2)
            try:
                answer_http(conn, self.epoch, self.receipts, self.log)
            except (OSError, ValueError) as error:
                address, port = sock.getsockname()[:2]
                self.log("http_error", port=self.port, detail=str(error),
                         tcp={"src": origin[0], "sport": origin[1], "dst": address, "dport": port})

    def command(self, command):
        action = command["op"]
        if action == "announce":
            for sock in self.multicast:
                self.send_records(sock, ttl=0 if command.get("goodbye") else 120)
        elif action == "rotate":
            port = int(command["port"])
            if not self.listeners or not 1 <= port <= 65535 or port == self.port:
                raise ValueError("rotate requires an active network and a distinct port")
            old = self.port
            self._open_listeners(port)
            if command.get("publish", True):
                self.advertised_port = self.port
            self.log("port_rotated", old_port=old, port=self.port, advertised_port=self.advertised_port)
        elif action == "offline":
            epoch = int(command["epoch"])
            if epoch <= self.epoch or not self.listeners:
                raise ValueError("offline must advance an active network's epoch")
            self.close()
            old, self.epoch = self.epoch, epoch
            self.log("epoch_changed", previous_epoch=old)
        elif action == "online":
            self.online(command["ipv4"], command["ipv6"], int(command["port"]))
        elif action != "stop":
            raise ValueError(f"unknown phone command: {action}")
        self.log("command_completed", command_id=command.get("id"), op=action,
                 port=self.port, advertised_port=self.advertised_port)
        return action != "stop"

    def serve(self, control=None):
        pending = b""
        while True:
            inputs = [*self.multicast, *self.listeners]
            if control is not None:
                inputs.append(control)
            for ready in select.select(inputs, [], [])[0]:
                if ready in self.multicast:
                    self.on_mdns(ready)
                elif ready in self.listeners:
                    self.on_tcp(ready)
                elif ready == control:
                    data = os.read(control, 4096)
                    if not data:
                        return
                    pending += data
                    while b"\n" in pending:
                        line, pending = pending.split(b"\n", 1)
                        command = {}
                        try:
                            command = json.loads(line)
                            if not isinstance(command, dict):
                                raise ValueError("phone command must be a JSON object")
                            if not self.command(command):
                                return
                        except (KeyError, TypeError, OSError, ValueError) as error:
                            command_id = command.get("id") if isinstance(command, dict) else None
                            self.log("command_error", command_id=command_id, detail=str(error))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--ipv4", required=True)
    parser.add_argument("--ipv6", required=True)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--bt-mac", type=mdns.normalize_mac, default=mdns.BT_MAC)
    parser.add_argument("--epoch", type=int, default=1)
    parser.add_argument("--control-stdin", action="store_true")
    parser.add_argument("--no-cache-flush", action="store_true")
    args = parser.parse_args(argv)
    phone = Phone(args.interface, args.bt_mac, args.epoch, cache_flush=not args.no_cache_flush)
    try:
        phone.online(args.ipv4, args.ipv6, args.port)
        phone.serve(sys.stdin.fileno() if args.control_stdin else None)
    except (OSError, ValueError) as error:
        phone.log("error", error=type(error).__name__, detail=str(error))
        return 2
    finally:
        phone.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
