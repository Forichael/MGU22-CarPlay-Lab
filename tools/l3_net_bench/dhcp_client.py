#!/usr/bin/env python3
"""A DHCPv4 SELECTING client for the isolated phone namespace."""

import argparse
from dataclasses import dataclass
import ipaddress
import json
import secrets
import socket
import struct
import subprocess
import time


DISCOVER, OFFER, REQUEST, ACK, NAK = 1, 2, 3, 5, 6
SERVER = "172.16.222.97"
FIRST = ipaddress.IPv4Address("172.16.222.105")
LAST = ipaddress.IPv4Address("172.16.222.126")
MASK = "255.255.240.0"
_HEADER = struct.Struct("!BBBBIHH4s4s4s4s16s64s128s")
_COOKIE = b"\x63\x82\x53\x63"


def in_pool(address):
    return FIRST <= ipaddress.IPv4Address(address) <= LAST


def _option(code, value):
    return bytes((code, len(value))) + value


def client_packet(xid, mac, kind, *, offered=None, server=None, seconds=0):
    if len(mac) != 6 or kind not in (DISCOVER, REQUEST):
        raise ValueError("invalid DHCP client MAC or message type")
    if kind == REQUEST and (offered is None or server is None):
        raise ValueError("SELECTING requires the offered address and server identifier")
    packet = _HEADER.pack(1, 1, 6, 0, xid, seconds, 0x8000, *([bytes(4)] * 4),
                          mac, b"", b"") + _COOKIE
    packet += _option(53, bytes((kind,))) + _option(61, b"\x01" + mac)
    if kind == REQUEST:
        packet += _option(50, socket.inet_aton(offered)) + _option(54, socket.inet_aton(server))
    packet += _option(55, b"\x01\x03\x33\x36") + b"\xff"
    return packet.ljust(300, b"\x00")


@dataclass(frozen=True)
class Message:
    op: int
    xid: int
    mac: bytes
    offered: str
    options: dict

    @property
    def kind(self):
        return self.options[53][0]

    @property
    def server(self):
        value = self.options.get(54)
        return socket.inet_ntoa(value) if value is not None and len(value) == 4 else None


def decode(data):
    pos = _HEADER.size + len(_COOKIE)
    if data[_HEADER.size:pos] != _COOKIE:
        raise ValueError("missing DHCP magic cookie")
    op, htype, hlen, _, xid, _, _, _, yiaddr, _, _, chaddr, _, _ = _HEADER.unpack_from(data)
    if op not in (1, 2) or (htype, hlen) != (1, 6):
        raise ValueError("unsupported DHCP or hardware address type")
    options = {}
    while pos < len(data):
        code = data[pos]
        pos += 1
        if code == 0:
            continue
        if code == 255:
            if len(options.get(53, b"")) != 1:
                raise ValueError("missing or invalid DHCP message type")
            return Message(op, xid, bytes(chaddr[:hlen]), socket.inet_ntoa(yiaddr), options)
        if pos == len(data) or pos + 1 + data[pos] > len(data):
            raise ValueError("truncated DHCP option")
        size = data[pos]
        options[code] = bytes(data[pos + 1:pos + 1 + size])
        pos += size + 1
    raise ValueError("missing DHCP option END")


def _exchange(sock, xid, mac, kind, started, offer=None):
    label = "OFFER" if kind == DISCOVER else "ACK"
    for timeout in (1.0, 2.0, 4.0):
        elapsed = min(int(time.monotonic() - started), 65535)
        packet = client_packet(xid, mac, kind, seconds=elapsed,
                               offered=offer.offered if offer else None,
                               server=offer.server if offer else None)
        sock.sendto(packet, ("255.255.255.255", 67))
        deadline = time.monotonic() + timeout
        while (remaining := deadline - time.monotonic()) > 0:
            sock.settimeout(remaining)
            try:
                data, source = sock.recvfrom(4096)
            except TimeoutError:
                break
            if source != (SERVER, 67):
                continue
            try:
                reply = decode(data)
            except ValueError:
                continue
            if (reply.op, reply.xid, reply.mac, reply.server) != (2, xid, mac, SERVER):
                continue
            if kind == DISCOVER and reply.kind == OFFER and in_pool(reply.offered):
                return reply
            if kind == REQUEST and reply.kind == NAK:
                raise OSError("DHCP server rejected the selected address (NAK)")
            if kind == REQUEST and reply.kind == ACK and reply.offered == offer.offered:
                return reply
    raise TimeoutError(f"DHCP {label} timed out (xid=0x{xid:08x})")


def acquire(interface):
    info, = json.loads(subprocess.check_output(["ip", "-j", "link", "show", "dev", interface]))
    mac = bytes.fromhex(info["address"].replace(":", ""))
    xid = secrets.randbits(32)
    started = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("0.0.0.0", 68))
        offer = _exchange(sock, xid, mac, DISCOVER, started)
        ack = _exchange(sock, xid, mac, REQUEST, started, offer)
    if ack.options.get(1) != socket.inet_aton(MASK):
        raise ValueError("DHCP ACK did not supply the expected /20 subnet mask")
    lease = f"{ack.offered}/20"
    subprocess.run(["ip", "addr", "add", lease, "dev", interface], check=True)
    return {"address": ack.offered, "prefixlen": 20, "server": ack.server, "xid": xid,
            "mac": info["address"], "interface": interface}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interface")
    args = parser.parse_args()
    try:
        print(json.dumps(acquire(args.interface)), flush=True)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"DHCP {args.interface}: {error}\n")


if __name__ == "__main__":
    main()
