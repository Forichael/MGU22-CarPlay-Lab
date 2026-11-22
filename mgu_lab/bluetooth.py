"""经典 SDP 的定向 SearchAttribute 交换，仅实现本车样本的单属性、无续页形式。"""
import struct
from dataclasses import dataclass

CAFE = bytes.fromhex("00000000decafadedecadeafdecacafe")
L2CAP = bytes.fromhex("190100")
RFCOMM = bytes.fromhex("190003")
DESCRIPTOR_LIST = bytes.fromhex("090004")


def _seq(value, *, wide=False):
    if wide:
        return b"\x36" + struct.pack(">H", len(value)) + value
    return b"\x35" + bytes([len(value)]) + value


def _pdu(kind, tid, data):
    return struct.pack(">BHH", kind, tid, len(data)) + data


def _parameters(pdu, kind):
    if len(pdu) < 5:
        raise ValueError("truncated SDP header")
    actual, tid, size = struct.unpack_from(">BHH", pdu)
    if actual != kind or size != len(pdu) - 5:
        raise ValueError("invalid SDP header")
    return tid, pdu[5:]


def search_request(tid):
    pattern = _seq(b"\x1c" + CAFE + RFCOMM + L2CAP)
    return _pdu(6, tid, pattern + b"\x00\x64" + _seq(DESCRIPTOR_LIST) + b"\x00")


def _records(channel):
    if channel is None:
        return _seq(b"")
    stack = _seq(_seq(L2CAP) + _seq(RFCOMM + bytes([8, channel])))
    return _seq(_seq(DESCRIPTOR_LIST + stack, wide=True))


def read_channel(response, request_tid):
    tid, data = _parameters(response, 7)
    if tid != request_tid or len(data) < 5 or data[-1] != 0:
        raise ValueError("unmatched or incomplete SDP answer")
    records = data[2:-1]
    if len(records) != int.from_bytes(data[:2], "big"):
        raise ValueError("truncated attribute list")
    if records == _records(None):
        return None
    channel = records[-1]
    if not 1 <= channel <= 30 or records != _records(channel):
        raise ValueError("unsupported protocol descriptor")
    return channel


@dataclass(frozen=True)
class BluetoothPeer:
    channel: int | None = 25

    def __post_init__(self):
        if self.channel is not None and not 1 <= self.channel <= 30:
            raise ValueError("RFCOMM channel must be in 1..30")

    def answer(self, request):
        tid, _ = _parameters(request, 6)
        if request != search_request(tid):
            raise ValueError("unsupported SDP search or continuation")
        records = _records(self.channel)
        return _pdu(7, tid, struct.pack(">H", len(records)) + records + b"\x00")
