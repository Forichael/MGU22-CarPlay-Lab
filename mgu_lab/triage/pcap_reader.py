"""TShark and read-only packet decoding shared by network and HCI readers."""

import hashlib
import ipaddress
import os
import re
import shutil
import struct
import subprocess
from collections import defaultdict
from pathlib import Path

from mgu_lab.captures import _name as dns_name


CTRL = "_carplay-ctrl._tcp.local"
LOOPBACK_PORTS = {7240, 8240, 9340}
COMMON = ("frame.number frame.time_epoch frame.encap_type frame.interface_id "
          "frame.interface_name frame.len frame.cap_len frame.md5_hash").split()
NETWORK = ("frame.protocols sll.ifindex sll.pkttype ip.src ip.dst ip.id ipv6.src ipv6.dst "
           "eth.src eth.dst tcp.stream tcp.srcport tcp.dstport tcp.flags tcp.seq_raw "
           "tcp.ack_raw tcp.len tcp.payload udp.srcport udp.dstport udp.length udp.payload "
           "dns.id http.request.method http.request.uri http.response.code http.request_in "
           "rtsp.method rtsp.status tls.record.content_type").split()
HTTP_START = re.compile(rb"^(GET|POST) ([^ \r\n]+) HTTP/1\.[01]\r\n|^HTTP/1\.[01] ([1-5][0-9]{2})(?: |\r\n)")


def tshark_path():
    if override := os.environ.get("MGU_TSHARK"):
        return override
    default = Path(r"D:\Program Files\Wireshark\tshark.exe")
    return str(default) if default.is_file() else shutil.which("tshark")


def run_tshark(tshark, path, args):
    if not tshark:
        raise OSError("找不到 tshark，请设置 MGU_TSHARK")
    result = subprocess.run([tshark, "-n", "-r", str(path), *args], capture_output=True)
    # TShark may return usable frames before a corrupt or truncated tail.
    if result.returncode and not result.stdout:
        raise ValueError(result.stderr.decode("utf-8", errors="replace").strip()
                         .replace(str(path), path.name) or f"tshark exit={result.returncode}")
    warning = result.stderr.decode("utf-8", errors="replace").strip().replace(str(path), path.name)
    if result.returncode and not warning:
        warning = f"tshark exit={result.returncode}，部分结果可用"
    return result.stdout, warning


def field_rows(tshark, path, fields):
    args = ["-o", "frame.generate_md5_hash:TRUE", "-T", "fields", "-E", "occurrence=f"]
    for field in fields:
        args.extend(("-e", field))
    output, warning = run_tshark(tshark, path, args)
    return (dict(zip(fields, line.split("\t"), strict=True))
            for line in output.decode("utf-8", errors="replace").splitlines()), warning


def num(value):
    return int(value, 16 if value.startswith("0x") else 10) if value else None


def packet_ref(source, row):
    raw = row["frame.time_epoch"]
    return {"file": source.name, "frame": int(row["frame.number"]),
            "raw_time": raw, "epoch": float(raw) if raw else None}


class CaptureStats:
    def __init__(self, source, warning):
        self.data = {"file": source.name, "bytes": source.size, "status": "observed",
                     "frames": 0, "truncated_frames": 0, "duplicate_frames": 0,
                     "first": None, "last": None, "warnings": [warning] if warning else []}
        self.interfaces = defaultdict(int)
        self.first_time = self.last_time = None

    def add(self, row, location):
        data = self.data
        data["frames"] += 1
        if num(row["frame.cap_len"]) < num(row["frame.len"]):
            data["truncated_frames"] += 1
        interface = (row["frame.interface_id"], row["frame.interface_name"],
                     row["frame.encap_type"], row.get("sll.ifindex", ""))
        self.interfaces[interface] += 1
        if location["epoch"] is None:
            return
        time = location["epoch"]
        if self.first_time is None or time < self.first_time:
            data["first"], self.first_time = location, time
        if self.last_time is None or time >= self.last_time:
            data["last"], self.last_time = location, time

    def finish(self):
        self.data["interfaces"] = [
            {"id": num(key[0]), "name": key[1] or None, "link_type": num(key[2]),
             "ifindex": num(key[3]), "frames": count}
            for key, count in sorted(self.interfaces.items())
        ]
        if self.data["warnings"] or self.first_time is None:
            self.data["status"] = "unknown"
            if self.first_time is None:
                self.data["warnings"].append("无可用帧时间")
        return self.data


def dns_message(payload):
    message = {"complete": False, "questions": [], "records": []}
    try:
        data = bytes.fromhex(payload)
        txid, flags, qd, an, ns, ar = struct.unpack_from(">6H", data)
        message.update(txid=txid, response=bool(flags & 0x8000))
        pos = 12
        for _ in range(qd):
            name, pos = dns_name(data, pos)
            kind, qclass = struct.unpack_from(">HH", data, pos)
            message["questions"].append({
                "name": name.decode(errors="replace"), "qtype": kind,
                "unicast_requested": bool(qclass & 0x8000),
            })
            pos += 4
        for section, count in (("answer", an), ("authority", ns), ("additional", ar)):
            for _ in range(count):
                name, pos = dns_name(data, pos)
                kind, _, ttl, length = struct.unpack_from(">HHIH", data, pos)
                pos += 10
                stop = pos + length
                if stop > len(data):
                    return message
                record = {"name": name.decode(errors="replace"), "ttl": ttl, "section": section}
                if kind == 33 and length >= 7:
                    target, end = dns_name(data, pos + 6)
                    if end > stop:
                        return message
                    record.update(rrtype="SRV", port=struct.unpack_from(">H", data, pos + 4)[0],
                                  target=target.decode(errors="replace"))
                elif kind == 12:
                    target, end = dns_name(data, pos)
                    if end > stop:
                        return message
                    record.update(rrtype="PTR", target=target.decode(errors="replace"))
                elif (kind, length) in {(1, 4), (28, 16)}:
                    record.update(rrtype="A" if kind == 1 else "AAAA",
                                  address=str(ipaddress.ip_address(data[pos:stop])))
                if "rrtype" in record:
                    message["records"].append(record)
                pos = stop
        message["complete"] = not bool(flags & 0x0200)
    except (IndexError, ValueError, struct.error):
        pass
    return message


def _http(row):
    method, uri, code = (row[field] for field in (
        "http.request.method", "http.request.uri", "http.response.code"))
    if method or code:
        return method or None, uri or None, num(code)
    # Dynamic control ports often are left as TCP data by the dissector.
    prefix = row["tcp.payload"][:1024]
    if prefix and (match := HTTP_START.match(bytes.fromhex(prefix))):
        method, uri, code = match.groups()
        return (method.decode() if method else None, uri.decode(errors="replace") if uri else None,
                int(code) if code else None)
    return None, None, None


def read_pcap(source, path, tshark):
    rows, warning = field_rows(tshark, path, COMMON + NETWORK)
    stats = CaptureStats(source, warning)
    packets = []
    for row in rows:
        location = packet_ref(source, row)
        stats.add(row, location)
        packet = {**location, "capture_bytes": num(row["frame.cap_len"]),
                  "wire_bytes": num(row["frame.len"]), "hash": row["frame.md5_hash"],
                  "ifindex": num(row["sll.ifindex"]), "interface_id": num(row["frame.interface_id"]),
                  "packet_type": num(row["sll.pkttype"]),
                  "src": row["ip.src"] or row["ipv6.src"],
                  "dst": row["ip.dst"] or row["ipv6.dst"], "ip_id": row["ip.id"]}
        protocols = row["frame.protocols"].split(":")
        icmp = "icmp" in protocols or "icmpv6" in protocols
        if row["tcp.stream"] and not icmp:
            method, uri, status = _http(row)
            packet.update(protocol="tcp", stream=num(row["tcp.stream"]), sport=num(row["tcp.srcport"]),
                          dport=num(row["tcp.dstport"]), flags=num(row["tcp.flags"]),
                          seq=num(row["tcp.seq_raw"]), ack=num(row["tcp.ack_raw"]),
                          payload_length=num(row["tcp.len"]), http_method=method, http_uri=uri,
                          http_status=status, request_frame=num(row["http.request_in"]),
                          rtsp_method=row["rtsp.method"] or None, rtsp_status=num(row["rtsp.status"]),
                          encrypted=bool(row["tls.record.content_type"]))
        elif row["udp.srcport"] and not icmp:
            sport, dport = num(row["udp.srcport"]), num(row["udp.dstport"])
            payload = row["udp.payload"]
            packet.update(protocol="udp", sport=sport, dport=dport,
                          payload_length=num(row["udp.length"]), txid=num(row["dns.id"]),
                          udp_prefix=payload[:64])
            if 5353 in (sport, dport) and payload:
                packet["dns"] = dns_message(payload)
        packets.append(packet)
    return stats.finish(), packets


def packet_key(packet):
    time = packet["raw_time"]
    if not time:
        return None
    network = (packet.get("ifindex"), packet.get("packet_type"), packet.get("src"),
               packet.get("dst"), packet.get("ip_id"), packet.get("sport"), packet.get("dport"),
               packet.get("wire_bytes"))
    if packet.get("protocol") == "tcp":
        return time, "tcp", network, packet["seq"], packet["ack"], packet["flags"], packet["payload_length"]
    if packet.get("protocol") == "udp":
        return time, "udp", network, packet["txid"], packet["udp_prefix"], packet["payload_length"]
    if packet["hash"]:
        return time, packet["hash"]
    return None


def deduplicate(packets):
    groups = defaultdict(list)
    independent = []
    for packet in packets:
        if (key := packet_key(packet)) is None:
            independent.append(packet)
        else:
            groups[key].append(packet)
    duplicates = []
    for members in groups.values():
        per_file = defaultdict(list)
        for packet in members:
            per_file[packet["file"]].append(packet)
        # Preserve distinct occurrences within a file even at the same timestamp.
        for index in range(max(map(len, per_file.values()))):
            same = [rows[index] for rows in per_file.values() if index < len(rows)]
            keep = min(same, key=lambda p: (-p["capture_bytes"], "entry." in p["file"],
                                            p["file"], p["frame"]))
            keep["copies"] = [p for p in same if p is not keep]
            independent.append(keep)
            duplicates.extend((keep, p) for p in keep["copies"])
    independent.sort(key=lambda p: (p["epoch"] is None, p["epoch"] or 0, p["file"], p["frame"]))
    return independent, duplicates
