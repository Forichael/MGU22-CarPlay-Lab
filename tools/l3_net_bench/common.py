"""Shared HTTP and JSONL boundaries for the two lab endpoints."""

from datetime import datetime, timezone
import json
import time


CONTROL_URI = "/ctrl-int/1/connect"
RECEIVER_ID = "2199023255553"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


def wire_event(source, event, epoch, **fields):
    seconds, nanos = divmod(time.time_ns(), 1_000_000_000)
    stamp = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return dict(source=source, event=event, time_epoch=f"{seconds}.{nanos:09d}",
                timestamp=f"{stamp}.{nanos:09d}Z", monotonic_ns=time.monotonic_ns(),
                network_epoch=epoch, **fields)


def emit(source, event, epoch, **fields):
    print(json.dumps(wire_event(source, event, epoch, **fields), ensure_ascii=False), flush=True)


def tcp_tuple(sock, *, inbound=False):
    a, b = sock.getsockname()[:2], sock.getpeername()[:2]
    src, dst = (b, a) if inbound else (a, b)
    return {"src": src[0], "sport": src[1], "dst": dst[0], "dport": dst[1]}


def recv_headers(sock):
    data = bytearray()
    while len(data) < 8192:
        chunk = sock.recv(8192 - len(data))
        if not chunk:
            break
        data.extend(chunk)
        end = data.find(b"\r\n\r\n")
        if end != -1:
            return bytes(data[:end + 4])
    raise ValueError("incomplete or oversized HTTP headers")
