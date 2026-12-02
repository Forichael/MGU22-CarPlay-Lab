"""Glue to the existing L1 firmware slices and the L2 ABC229 private bus."""

import os
from pathlib import Path
import re
import signal
import struct
import subprocess
from tempfile import TemporaryDirectory

from mgu_lab import bluetooth as sdp


ROOT = Path(__file__).resolve().parents[2]
FIRMWARE_ROOT = ROOT.parent / "carplay-research/firmware-analysis/20261120-psdz-ivi"
VERSION = "007_022_010"
CAFF = bytes.fromhex("00000000decafadedecadeafdecacaff")


def _offline(error):
    return {"status": "offline_required", "reason": str(error), "error": type(error).__name__}


def _role_zero(firmware, root, version, callback):
    result = firmware.evaluate(root, version, exit_mode="lock", trigger="list", callback=callback)
    step = next(s for s in result["steps"] if s["stage"] == "updateDataWifiDisconnected.role8AndConfirmed")
    return {"wifi_role": step["wifi_role"], "guard": step, "callback": callback,
            "after": result["return_record"], "dial_requested": result["dial_requested"],
            "outcome": result["outcome"], "sha256": result["sha256"]}


def _role_eight(firmware, root, version):
    # Change the receiver's role input at exactly the guard used by firmware.hotspot_loss.
    m = firmware._Machine(root, version)
    m.put(firmware.GRADES + 8, 3, 4)
    m.put(firmware.CAPS[6], 1, 1)
    m.put(firmware.RESULT + 8, 8, 1)
    m.put(firmware.SP + 8, firmware.RESULT)
    m.put(firmware.SP + 0x10, firmware.RECORD)
    before = m.snapshot()
    start = m.address(0x13AB4A8, 0x1375CB4)
    skipped = m.address(0x13AB744, 0x1375F50)
    branch = m.run("updateDataWifiDisconnected.role8AndConfirmed", start, start + 0x78, skipped,
                   stubs={start + 0x6C: None})
    guard = m.steps[-1]
    cleanup = branch == start + 0x78
    if cleanup:
        m.cleanup(manual=True)
    return {"wifi_role": 8, "input": "injected_at_receiver", "before": before, "guard": guard,
            "cleanup": cleanup, "after": m.snapshot(), "steps": m.steps[1:]}


def firmware_roles(root=FIRMWARE_ROOT):
    try:
        from mgu_lab import firmware

        versions = {ver: {"role_0": _role_zero(firmware, root, ver, "missing"),
                          "role_0_with_idle_callback": _role_zero(firmware, root, ver, "idle"),
                          "role_8": _role_eight(firmware, root, ver)} for ver in firmware.DIGESTS}
    except (ModuleNotFoundError, FileNotFoundError) as error:
        if isinstance(error, ModuleNotFoundError) and error.name not in {"unicorn", "elftools"}:
            raise
        return _offline(error)
    passed = all(
        data["role_0"]["wifi_role"] == 0 and data["role_0"]["outcome"] == "already-confirmed"
        and data["role_0"]["after"]["cap6_connected"]
        and data["role_0_with_idle_callback"]["wifi_role"] == 0
        and data["role_0_with_idle_callback"]["dial_requested"]
        and not data["role_0_with_idle_callback"]["after"]["cap6_connected"]
        and data["role_8"]["cleanup"] and data["role_8"]["after"]["role2_grade"] == 1
        and not data["role_8"]["after"]["cap6_connected"] for data in versions.values()
    )
    return {"status": "observed", "versions": versions, "passed": passed}


def native_cafe(root=FIRMWARE_ROOT):
    try:
        from mgu_lab.btservice import exercise_btservice

        result = exercise_btservice(root, VERSION, dial_requested=True, channel=25, transaction_id=0xCAFE)
    except (ModuleNotFoundError, FileNotFoundError) as error:
        if isinstance(error, ModuleNotFoundError) and error.name not in {"unicorn", "elftools"}:
            raise
        return _offline(error)
    passed = (result["cafe_queries"] == 1 and result["rfcomm_requested"] and result["channel"] == 25
              and result["receive_boundary"] == "RF_OpenClientChannel")
    return {"status": "observed", "passed": passed, **result}


def _sequence(data):
    """Read the data elements of the bounded SearchAttribute fixture."""
    if not data or data[0] not in (0x35, 0x36):
        raise ValueError("SDP sequence required")
    size_bytes = 1 if data[0] == 0x35 else 2
    if int.from_bytes(data[1:1 + size_bytes], "big") != len(data) - 1 - size_bytes:
        raise ValueError("incorrect SDP sequence length")
    start = 1 + size_bytes
    while start < len(data):
        tag = data[start]
        index = tag & 7
        if index < 5:
            end = start + 1 + 2**index
        else:
            size_bytes = 2**(index - 5)
            end = start + 1 + size_bytes + int.from_bytes(data[start + 1:start + 1 + size_bytes], "big")
        if end > len(data):
            raise ValueError("truncated SDP data element")
        yield data[start:end]
        start = end


def _caff_reply(request):
    tid, data = sdp._parameters(request, 6)
    uuid = b"\x1c" + CAFF
    # SearchAttribute over the entire record, so both service-class records are returned.
    if data != sdp._seq(uuid) + b"\x01\x00" + sdp._seq(b"\x0a\x00\x00\xff\xff") + b"\0":
        raise ValueError("unexpected CAFF SearchAttribute parameters")
    profile = b"\x09\x00\x01" + sdp._seq(uuid)
    descriptors = sdp._seq(sdp._seq(sdp.L2CAP) + sdp._seq(sdp.RFCOMM + b"\x08\x04"))
    records = sdp._seq(sdp._seq(profile) + sdp._seq(profile + sdp.DESCRIPTOR_LIST + descriptors))
    return sdp._pdu(7, tid, struct.pack("!H", len(records)) + records + b"\0")


def _caff_records(response, request_tid):
    tid, data = sdp._parameters(response, 7)
    if tid != request_tid or len(data) < 5 or data[-1] or int.from_bytes(data[:2], "big") != len(data) - 3:
        raise ValueError("unmatched or incomplete CAFF response")
    out = []
    for record in _sequence(data[2:-1]):
        attrs = iter(_sequence(record))
        pairs = {int.from_bytes(key[1:], "big"): value for key, value in zip(attrs, attrs, strict=True)}
        classes = [item[1:].hex() for item in _sequence(pairs[1]) if item[0] == 0x1c]
        channel = None
        if 4 in pairs:
            for descriptor in _sequence(pairs[4]):
                elements = list(_sequence(descriptor))
                if elements[0] == sdp.RFCOMM and len(elements) == 2 and elements[1][0] == 8:
                    channel = elements[1][1]
        out.append({"service_classes": classes, "rfcomm_channel": channel})
    return out


def sdp_exchange():
    cafe = sdp.search_request(0xCAFE)
    cafe_reply = sdp.BluetoothPeer(25).answer(cafe)
    caff = sdp._pdu(6, 0xCAFF, sdp._seq(b"\x1c" + CAFF) + b"\x01\x00"
                   + sdp._seq(b"\x0a\x00\x00\xff\xff") + b"\0")
    caff_reply = _caff_reply(caff)
    records = _caff_records(caff_reply, 0xCAFF)
    cafe_channel = sdp.read_channel(cafe_reply, 0xCAFE)
    caff_channel = next((r["rfcomm_channel"] for r in records if r["rfcomm_channel"]), None)
    return {
        "transport": "userspace_sdp_pdus",
        "hu_to_phone": {"uuid": sdp.CAFE.hex(), "request_hex": cafe.hex(), "response_hex": cafe_reply.hex(),
                        "rfcomm_channel": cafe_channel},
        "phone_to_hu": {"uuid": CAFF.hex(), "request_hex": caff.hex(), "response_hex": caff_reply.hex(),
                        "records": records, "rfcomm_channel": caff_channel},
        "passed": cafe_channel == 25 and records == [
            {"service_classes": [CAFF.hex()], "rfcomm_channel": None},
            {"service_classes": [CAFF.hex()], "rfcomm_channel": 4},
        ],
    }


_BUS_SCRIPT = r'''
export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
ulimit -c 0
/usr/bin/python3 "$1" accept >"$2" 2>&1 &
peer=$!
trap 'kill "$peer" 2>/dev/null || true; wait "$peer" 2>/dev/null || true' EXIT
for ((i=0; i<100; ++i)); do
    grep -Fxq READY "$2" && break
    kill -0 "$peer" 2>/dev/null || break
    sleep 0.05
done
grep -Fxq READY "$2"
log=$3
shift 3
timeout --foreground --kill-after=3s 24s "$@" >"$log" 2>&1
'''


def _abc229_sysroot(work, scratch):
    cross = Path(os.environ.get("ABC229_CROSS_USR", Path.home() / ".cache/hcb229/cross/usr"))
    for sysroot in (cross / "aarch64-linux-gnu", Path("/usr/aarch64-linux-gnu")):
        loader = sysroot / "lib/ld-linux-aarch64.so.1"
        cxx = sysroot / "lib/libstdc++.so.6"
        if loader.is_file() and cxx.is_file() and b"GLIBCXX_3.4.32\0" in cxx.read_bytes():
            return sysroot
    for package in ("libc6-arm64-cross", "libgcc-s1-arm64-cross", "libstdc++6-arm64-cross"):
        archives = sorted(work.glob(f"{package}_*.deb"))
        if len(archives) != 1:
            raise FileNotFoundError(f"set ABC229_CROSS_USR to the ABC229 sysroot's usr directory "
                                    f"or provide one {package}_*.deb in {work}")
        subprocess.run(["dpkg-deb", "-x", str(archives[0]), str(scratch)], check=True,
                       capture_output=True, text=True, timeout=15)
    return scratch / "usr/aarch64-linux-gnu"


def dbus_accept(directory, work=ROOT / "out/229"):
    probe, qemu = work / "probe", work / "qemu-tree/usr/bin/qemu-aarch64"
    if missing := [str(p) for p in (probe, qemu) if not p.is_file()]:
        return {"status": "artifacts_unavailable", "missing": missing}
    proxy = work / f"lib/proxy-{VERSION}.so"
    runtime = work / "runtime"
    client, peer = directory / "abc229-client.log", directory / "abc229-peer.log"
    launcher_log = directory / "abc229-run.log"
    with TemporaryDirectory(prefix="mgu-l3-abc229-") as scratch:
        sysroot = _abc229_sysroot(work, Path(scratch))
        guest = ["-L", str(sysroot), "-E", f"LD_LIBRARY_PATH={sysroot / 'lib'}:{runtime}", str(probe)]
        command = ["dbus-run-session", "--", "bash", "-euo", "pipefail", "-c", _BUS_SCRIPT, "abc229",
                   str(ROOT / "tools/abc229/peer.py"), str(peer), str(client), str(qemu),
                   *guest, str(proxy), "accept"]
        with launcher_log.open("wb") as launcher:
            with subprocess.Popen(command, stdout=launcher, stderr=launcher, start_new_session=True) as proc:
                try:
                    status = proc.wait(timeout=38)
                finally:
                    if proc.poll() is None:
                        os.killpg(proc.pid, signal.SIGTERM)
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            os.killpg(proc.pid, signal.SIGKILL)
                            proc.wait()
    client_text = client.read_text(errors="replace") if client.is_file() else ""
    peer_text = peer.read_text(errors="replace") if peer.is_file() else ""
    replies = re.findall(r"^REPLY (\d+) (\d+) (\d+)$", client_text, re.M)
    finals = re.findall(r"^FINAL (\d+) (\d+)$", client_text, re.M)
    connects = peer_text.splitlines().count("METHOD org.bluez.bluez.Service.v3_0 /lab/returntest Connect")
    passed = status == 0 and connects == 1 and len(replies) == 1 and replies[0][:2] == ("0", "0")
    return {"status": "observed" if status == 0 else "execution_failed", "version": VERSION,
            "passed": passed and finals == [("0", "1")], "returncode": status, "connects": connects,
            "replies": replies, "finals": finals, "client_log": str(client), "peer_log": str(peer),
            "launcher_log": str(launcher_log)}
