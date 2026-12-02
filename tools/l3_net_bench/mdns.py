"""DNS-SD records and real IPv4/IPv6 link-local mDNS sockets."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import ipaddress
import re
import socket
import struct


SERVICE = "_carplay-ctrl._tcp.local."
INSTANCE = "carplay-ctrl-lab." + SERVICE
HOSTNAME = "mgu-lab-phone.local."
BT_MAC = "02:00:00:00:00:2A"
SRCVERS = "950.7.1"
A, PTR, TXT, AAAA, SRV, ANY = 1, 12, 16, 28, 33, 255
RECORD_TYPES = {A: "A", PTR: "PTR", TXT: "TXT", AAAA: "AAAA", SRV: "SRV"}
GROUP4, GROUP6, PORT = "224.0.0.251", "ff02::fb", 5353
_HEADER = struct.Struct("!6H")
_RECORD = struct.Struct("!HHIH")


def normalize_mac(value):
    value = value.replace(":", "").replace("-", "").upper()
    if not re.fullmatch("[0-9A-F]{12}", value):
        raise ValueError("invalid Bluetooth MAC address")
    return ":".join(value[i:i + 2] for i in range(0, 12, 2))


def _name(name):
    labels = [label.encode("ascii") for label in name.rstrip(".").split(".")]
    if any(not 1 <= len(label) <= 63 for label in labels):
        raise ValueError("invalid DNS label")
    wire = b"".join(bytes((len(label),)) + label for label in labels) + b"\x00"
    if len(wire) > 255:
        raise ValueError("DNS name is too long")
    return wire


def _read_name(data, offset):
    labels, seen = [], set()
    end = None
    length = 1
    while offset < len(data) and offset not in seen:
        seen.add(offset)
        size = data[offset]
        if size == 0:
            return ".".join(labels).lower() + ".", end if end is not None else offset + 1
        if size >> 6 == 3 and offset + 1 < len(data):
            if end is None:
                end = offset + 2
            offset = ((size & 63) << 8) | data[offset + 1]
            continue
        stop = offset + 1 + size
        length += size + 1
        if size > 63 or stop > len(data) or length > 255:
            break
        labels.append(data[offset + 1:stop].decode("ascii"))
        offset = stop
    raise ValueError("invalid or cyclic DNS name")


@dataclass(frozen=True)
class Record:
    name: str
    kind: int
    ttl: int
    cache_flush: bool
    data: object


@dataclass(frozen=True)
class Message:
    response: bool
    questions: tuple
    records: tuple


def query(instance=None):
    questions = [(SERVICE, PTR)]
    if instance:
        questions += [(instance, SRV), (instance, TXT)]
    return _HEADER.pack(0, 0, len(questions), 0, 0, 0) + b"".join(
        _name(name) + struct.pack("!HH", kind, 1) for name, kind in questions)


def advertisement(port, ipv4, ipv6, mac=BT_MAC, *, ttl=120, cache_flush=True,
                  questions=()):
    if not 1 <= port <= 65535:
        raise ValueError("invalid SRV port")
    infos = (f"id={normalize_mac(mac)}".encode(), f"srcvers={SRCVERS}".encode())
    records = [(SERVICE, PTR, _name(INSTANCE)),
               (INSTANCE, SRV, struct.pack("!HHH", 0, 0, port) + _name(HOSTNAME)),
               (INSTANCE, TXT, b"".join(bytes((len(info),)) + info for info in infos)),
               (HOSTNAME, A, ipaddress.IPv4Address(ipv4).packed),
               (HOSTNAME, AAAA, ipaddress.IPv6Address(ipv6).packed)]
    answers, additional = [], []
    for name, kind, value in records:
        rrclass = 0x8001 if cache_flush and kind != PTR else 1
        wire = _name(name) + _RECORD.pack(kind, rrclass, ttl, len(value)) + value
        if (name, kind) in questions or (name, ANY) in questions or not questions and kind == PTR:
            answers.append(wire)
        else:
            additional.append(wire)
    return (_HEADER.pack(0, 0x8400, 0, len(answers), 0, len(additional))
            + b"".join(answers + additional))


def _rdata(data, kind, start, end):
    raw = data[start:end]
    if kind in (A, AAAA):
        return str((ipaddress.IPv4Address if kind == A else ipaddress.IPv6Address)(raw))
    if kind in (PTR, SRV):
        prefix = struct.unpack_from("!HHH", raw) if kind == SRV else ()
        name, stop = _read_name(data, start + (6 if prefix else 0))
        if stop != end:
            raise ValueError("DNS name crosses the RDATA boundary")
        return (*prefix, name) if prefix else name
    if kind == TXT:
        strings = []
        while raw:
            length = raw[0]
            if len(raw) <= length:
                raise ValueError("truncated DNS TXT string")
            strings.append(raw[1:1 + length])
            raw = raw[1 + length:]
        return tuple(strings)
    return raw


def decode(data):
    try:
        _, flags, qd, an, ns, ar = _HEADER.unpack_from(data)
        if flags & 0x0200:
            raise ValueError("truncated DNS message")
        questions, records, pos = [], [], _HEADER.size
        for _ in range(qd):
            name, pos = _read_name(data, pos)
            kind, qclass = struct.unpack_from("!HH", data, pos)
            if qclass & 0x7fff == 1:
                questions.append((name, kind))
            pos += 4
        for index in range(an + ns + ar):
            name, pos = _read_name(data, pos)
            kind, rrclass, ttl, length = _RECORD.unpack_from(data, pos)
            pos += _RECORD.size
            if pos + length > len(data):
                raise ValueError("truncated DNS record")
            if rrclass & 0x7fff == 1 and not an <= index < an + ns:
                records.append(Record(name, kind, ttl, bool(rrclass & 0x8000),
                                      _rdata(data, kind, pos, pos + length)))
            pos += length
    except struct.error as exc:
        raise ValueError("truncated DNS header or record") from exc
    return Message(bool(flags & 0x8000), tuple(questions), tuple(records))


@dataclass(frozen=True)
class Endpoint:
    instance: str
    address: str
    port: int
    srcvers: str


def select_endpoint(message, mac, *, instance=None):
    if not message.response:
        return None
    live = {(rr.name, rr.kind): rr.data for rr in message.records if rr.ttl > 0}
    target_mac = normalize_mac(mac)
    for ptr in message.records:
        if (ptr.name, ptr.kind) != (SERVICE, PTR) or ptr.ttl == 0:
            continue
        label = ptr.data
        if instance and label != instance:
            continue
        txt = live.get((label, TXT))
        srv = live.get((label, SRV))
        if not txt or not srv:
            continue
        fields = dict(item.split(b"=", 1) for item in txt if b"=" in item)
        try:
            srcvers = fields[b"srcvers"].decode("ascii")
            found = normalize_mac(fields[b"id"].decode("ascii"))
        except (KeyError, ValueError):
            continue
        if found != target_mac or not srcvers or srv[2] == 0:
            continue
        for kind in (A, AAAA):
            value = live.get((srv[3], kind))
            if value:
                address = ipaddress.ip_address(value)
                if not (address.is_multicast or address.is_unspecified or address.is_loopback):
                    return Endpoint(label, value, srv[2], srcvers)
    return None


def socket_address(address, port, ifindex):
    if ":" in address:
        return address, port, 0, ifindex
    return address, port


@contextmanager
def multicast_sockets(interface, ipv4):
    index = socket.if_nametoindex(interface)
    with ExitStack() as stack:
        v4 = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        v6 = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
        v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        for sock in (v4, v6):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
        v4.bind(("", PORT))
        v6.bind(("::", PORT))
        src4 = socket.inet_aton(ipv4)
        v4.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP4) + src4)
        v4.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, src4)
        v4.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
                      struct.pack("=16sI", socket.inet_pton(socket.AF_INET6, GROUP6), index))
        v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        yield {v4: (GROUP4, PORT), v6: (GROUP6, PORT, 0, index)}
