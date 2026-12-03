"""Windows/WSL2 tests for the isolated L3 bench and its optional live report."""

import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "tools/l3_net_bench"
sys.path.insert(0, str(ROOT))


class DnsSdTests(unittest.TestCase):
    def test_service_records_and_goodbye_on_the_wire(self):
        from tools.l3_net_bench import mdns

        for ttl in (120, 0):
            with self.subTest(ttl=ttl):
                packet = mdns.advertisement(64289, "172.16.222.105", "fe80::2a", ttl=ttl)
                message = mdns.decode(packet)
                self.assertEqual(packet[:12], bytes.fromhex("000084000000000100000004"))
                self.assertTrue(message.response)
                self.assertEqual([(rr.kind, rr.cache_flush, rr.ttl) for rr in message.records],
                                 [(12, False, ttl), (33, True, ttl), (16, True, ttl),
                                  (1, True, ttl), (28, True, ttl)])
                self.assertEqual(message.records[0].data, mdns.INSTANCE)
                self.assertEqual(message.records[1].data, (0, 0, 64289, mdns.HOSTNAME))
                self.assertEqual(message.records[2].data,
                                 (b"id=02:00:00:00:00:2A", b"srcvers=950.7.1"))
                self.assertEqual([r.data for r in message.records[-2:]],
                                 ["172.16.222.105", "fe80::2a"])
                endpoint = mdns.select_endpoint(message, "02:00:00:00:00:2a")
                self.assertEqual(endpoint.port if endpoint else None, 64289 if ttl else None)
                self.assertIsNone(mdns.select_endpoint(message, "02:00:00:00:00:99"))

    def test_compressed_names_and_pointer_loop(self):
        from tools.l3_net_bench import mdns

        packet = bytes.fromhex("0000840000010001000000000178056c6f63616c00000c0001"
                               "c00c000c00010000007800040179c00e")
        self.assertEqual(mdns.decode(packet).records[0].data, "y.local.")
        with self.assertRaises(ValueError):
            mdns.decode(packet[:12] + b"\xc0\x0c" + packet[14:])

    def test_query_has_ptr_srv_txt_questions(self):
        from tools.l3_net_bench import mdns

        message = mdns.decode(mdns.query(mdns.INSTANCE))
        self.assertFalse(message.response)
        self.assertEqual(message.questions,
                         ((mdns.SERVICE, 12), (mdns.INSTANCE, 33), (mdns.INSTANCE, 16)))

    def test_refresh_selects_fresh_answer_on_the_same_port(self):
        from tools.l3_net_bench import hu_mdns_ctrl, mdns

        ipv4, ipv6 = "172.16.222.105", "fe80::2a"
        previous = mdns.Endpoint(mdns.INSTANCE, ipv4, 37663, "950.7.1")
        group = (mdns.GROUP4, mdns.PORT)
        sock = Mock(family=socket.AF_INET)
        sock.recvfrom.side_effect = [
            (mdns.advertisement(64289, ipv4, ipv6), (ipv4, mdns.PORT)),  # Queued before the query.
            (mdns.advertisement(37663, ipv4, ipv6), (ipv4, mdns.PORT)),
        ]
        readiness = [([sock], [], []), ([], [], []), ([sock], [], [])]
        with (patch.object(hu_mdns_ctrl.select, "select", side_effect=readiness),
              patch.object(hu_mdns_ctrl.time, "monotonic", side_effect=[0, 0, 2])):
            selected = hu_mdns_ctrl.discover({sock: group}, mdns.BT_MAC, lambda *_, **__: None, previous)

        self.assertEqual(selected, previous)
        packet, destination = sock.sendto.call_args.args
        self.assertEqual(destination, group)
        self.assertEqual(mdns.decode(packet).questions,
                         ((mdns.SERVICE, 12), (previous.instance, 33), (previous.instance, 16)))


class DhcpTests(unittest.TestCase):
    mac = bytes.fromhex("02000000002a")
    xid = 0x30405060

    def test_discover_and_selecting_request(self):
        from tools.l3_net_bench import dhcp_client as dhcp

        discover = dhcp.client_packet(self.xid, self.mac, dhcp.DISCOVER)
        request = dhcp.client_packet(self.xid, self.mac, dhcp.REQUEST,
                                     offered="172.16.222.105", server="172.16.222.97")
        self.assertEqual(discover[:12].hex(), "010106003040506000008000")
        self.assertEqual(discover[12:28], bytes(16))
        self.assertEqual(discover[28:34], self.mac)
        self.assertEqual(discover[236:243].hex(), "63825363350101")
        self.assertGreaterEqual(len(discover), 300)
        self.assertEqual(dhcp.decode(discover).kind, 1)
        self.assertEqual(dhcp.decode(request).kind, 3)
        self.assertEqual(dhcp.decode(request).options[50], b"\xac\x10\xdei")
        self.assertEqual(dhcp.decode(request).options[54], b"\xac\x10\xdea")

    def test_offer_and_ack_decode_and_truncated_option(self):
        from tools.l3_net_bench import dhcp_client as dhcp

        header = bytearray(240)
        struct.pack_into("!BBBBI", header, 0, 2, 1, 6, 0, self.xid)
        header[16:20] = b"\xac\x10\xdei"
        header[28:34] = self.mac
        header[236:240] = b"\x63\x82\x53\x63"
        for kind in (2, 5):
            packet = header + bytes([53, 1, kind]) + bytes.fromhex("3604ac10de610104fffff000ff")
            reply = dhcp.decode(packet)
            self.assertEqual((reply.op, reply.xid, reply.mac, reply.kind), (2, self.xid, self.mac, kind))
            self.assertEqual(reply.offered, "172.16.222.105")
            self.assertEqual(reply.server, "172.16.222.97")
            self.assertEqual(reply.options[1], bytes.fromhex("fffff000"))
            with self.assertRaises(ValueError):
                dhcp.decode(packet[:-4])


class RetryTests(unittest.TestCase):
    def simulate(self, *, refresh=True, retry_port=64289, retry_refused=False, match=True):
        from tools.l3_net_bench.hu_mdns_ctrl import run_invite
        from tools.l3_net_bench.mdns import Endpoint, INSTANCE

        endpoints = iter((Endpoint(INSTANCE, "172.16.222.105", 37663, "950.7.1") if match else None,
                          Endpoint(INSTANCE, "172.16.222.105", retry_port, "950.7.1")))
        calls, events = [], []
        now = 0.0

        def resolve(previous):
            calls.append(("resolve", previous.instance if previous else None, now))
            return next(endpoints)

        def dial(endpoint):
            calls.append(("dial", endpoint.port, now))
            if now == 0 or retry_refused:
                raise ConnectionRefusedError(f"closed port {endpoint.port}")
            return 200

        def sleep(delay):
            nonlocal now
            now += min(delay, 0.15)  # A premature wakeup must not fire the timer.

        status = run_invite(resolve, dial, lambda event, **row: events.append((event, row)),
                            refresh=refresh, clock=lambda: now, sleep=sleep)
        return status, calls, events

    def test_refresh_dials_new_port_after_200ms_and_recovers(self):
        from tools.l3_net_bench.mdns import INSTANCE

        status, calls, events = self.simulate()
        self.assertEqual(status, 200)
        self.assertEqual(calls, [("resolve", None, 0), ("dial", 37663, 0),
                                 ("resolve", INSTANCE, 0.2), ("dial", 64289, 0.2)])
        self.assertIsNone(dict(events)["selection_cleared"]["selected"])
        self.assertEqual(dict(events)["connection_failed"]["error"], "ConnectionRefusedError")

    def test_refresh_redials_same_port_and_clears_selection_if_still_closed(self):
        from tools.l3_net_bench.mdns import INSTANCE

        status, calls, events = self.simulate(retry_port=37663, retry_refused=True)
        self.assertIsNone(status)
        self.assertEqual(calls, [("resolve", None, 0), ("dial", 37663, 0),
                                 ("resolve", INSTANCE, 0.2), ("dial", 37663, 0.2)])
        (failure, failed), (clear, cleared) = events[-2:]
        self.assertEqual((failure, clear), ("connection_failed", "selection_cleared"))
        self.assertEqual((failed["phase"], failed["port"], failed["error"]),
                         ("refresh", 37663, "ConnectionRefusedError"))
        self.assertEqual(cleared, {"selected": None, "port": 37663})

    def test_refresh_redials_same_port_after_it_recovers(self):
        from tools.l3_net_bench.mdns import INSTANCE

        status, calls, _ = self.simulate(retry_port=37663)
        self.assertEqual(status, 200)
        self.assertEqual(calls, [("resolve", None, 0), ("dial", 37663, 0),
                                 ("resolve", INSTANCE, 0.2), ("dial", 37663, 0.2)])

    def test_no_refresh_does_not_query_or_redial(self):
        status, calls, _ = self.simulate(refresh=False)
        self.assertIsNone(status)
        self.assertEqual(calls, [("resolve", None, 0), ("dial", 37663, 0)])

    def test_no_matched_phone_means_no_tcp(self):
        status, calls, _ = self.simulate(match=False)
        self.assertIsNone(status)
        self.assertEqual(calls, [("resolve", None, 0)])


def bash_path():
    if os.name == "nt":
        # System32/bash.exe launches WSL. Use the native Git for Windows Bash.
        git = shutil.which("git")
        paths = [Path(git).resolve().parents[1] / "bin/bash.exe"] if git else []
        paths.append(Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git/bin/bash.exe")
        return next((str(candidate) for candidate in paths if candidate.is_file()), None)
    return shutil.which("bash")


class EnvironmentTests(unittest.TestCase):
    def test_shell_syntax_and_lf(self):
        from tools.l3_net_bench.native_checks import _BUS_SCRIPT

        for path in [*BENCH.glob("*.py"), BENCH / "env_setup.sh", Path(__file__)]:
            with self.subTest(file=path.name):
                self.assertNotIn(b"\r", path.read_bytes())
        bash = bash_path()
        self.assertIsNotNone(bash, "需要 Git for Windows Bash 或 Linux Bash 进行语法检查")
        subprocess.run([bash, "-n", "tools/l3_net_bench/env_setup.sh"], cwd=ROOT, check=True)
        subprocess.run([bash, "-n", "-c", _BUS_SCRIPT], cwd=ROOT, check=True)

    def test_cleanup_only_deletes_owned_namespaces_and_module(self):
        fixture = """
source tools/l3_net_bench/env_setup.sh
state=$1
module=$2
stop_daemon() { printf 'stop %s %s\\n' "$1" "$2"; }
namespace_exists() { return 0; }
namespace_identity() { printf '%s\\n' 1:23; }
ip() {
    if [[ $2 == pids ]]; then return 0; fi
    printf '%s\\n' "$*"
}
modprobe() { printf '%s\\n' "$*"; }
mkdir "$state"
printf '1:23\\n' >"$state/ns_hu.id"
if [[ $module == owned ]]; then touch "$state/loaded-hwsim"; fi
cleanup
test ! -e "$state"
"""
        bash = bash_path()
        self.assertIsNotNone(bash)
        with tempfile.TemporaryDirectory() as directory:
            state = (Path(directory) / "state").as_posix()
            for module in ("preloaded", "owned"):
                result = subprocess.run([bash, "-c", fixture, "bash", state, module],
                                        cwd=ROOT, capture_output=True, text=True, check=True)
                expected = ["stop supplicant ns_phone", "stop hostapd ns_hu",
                            "stop dnsmasq ns_hu", "netns delete ns_hu"]
                if module == "owned":
                    expected.append("-r mac80211_hwsim")
                self.assertEqual(result.stdout.splitlines(), expected)

    def test_up_failure_invokes_cleanup_trap(self):
        fixture = """
source tools/l3_net_bench/env_setup.sh
state=$1
namespace_exists() { return 1; }
modprobe() { :; }
start_state() { mkdir "$state"; }
create_namespaces() { return 17; }
cleanup() { rmdir "$state"; printf 'cleaned\\n'; }
up auto yes
"""
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state"
            result = subprocess.run([bash_path(), "-c", fixture, "bash", state.as_posix()],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 17, result.stderr)
            self.assertEqual(result.stdout.splitlines(), ["cleaned"])
            self.assertFalse(state.exists())

    def test_auto_fallback_releases_partial_hwsim_before_creating_veth(self):
        fixture = """
source tools/l3_net_bench/env_setup.sh
unset L3_BENCH_LOG_DIR
state=$1
namespace_exists() { return 1; }
modprobe() { :; }
create_namespaces() { printf 'created\\n'; }
setup_hwsim() { touch "$state/loaded-hwsim"; return 10; }
cleanup() {
    test -f "$state/loaded-hwsim"
    rm -- "$state"/{loaded-hwsim,owner,log-dir,hostapd.log,supplicant.log,dnsmasq.log}
    rmdir -- "$state"
    printf 'cleaned\\n'
}
setup_veth() { printf 'veth-phone\\n' >"$state/phone-iface"; }
start_dhcp_server() { :; }
ip() { test "$*" = 'netns list'; }
up auto yes
"""
        with tempfile.TemporaryDirectory() as directory:
            state = (Path(directory) / "state").as_posix()
            result = subprocess.run([bash_path(), "-c", fixture, "bash", state],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), ["created", "cleaned", "created",
                                                           "mode=veth", "phone_interface=veth-phone"])


class PhoneHttpTests(unittest.TestCase):
    def test_real_http_success_receipt_dedup_and_stale_epoch(self):
        from tools.l3_net_bench.phone_net_responder import Receipts, answer_http

        events, replies, errors = [], [], []
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(2)

            def server():
                receipts = Receipts()
                try:
                    for _ in range(3):
                        conn, _ = listener.accept()
                        with conn:
                            conn.settimeout(2)
                            answer_http(conn, 2, receipts,
                                        lambda name, **row: events.append((name, row)))
                except Exception as error:
                    errors.append(error)

            thread = threading.Thread(target=server)
            thread.start()
            for header in ("X-Lab-Network-Epoch: 1\r\n", "", ""):
                with socket.create_connection(listener.getsockname(), timeout=2) as client:
                    client.sendall(("GET /ctrl-int/1/connect HTTP/1.1\r\nHost: localhost\r\n"
                                    + header + "\r\n").encode())
                    with client.makefile("rb") as stream:
                        replies.append(stream.read())
            thread.join(3)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(replies[0].startswith(b"HTTP/1.1 409 Conflict\r\n"))
        self.assertEqual(replies[1:], [b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                                      b"Connection: close\r\n\r\n"] * 2)
        self.assertIsNone(dict(events)["stale_epoch_rejected"]["receipt_id"])
        receipts = [row for name, row in events if name == "receipt"]
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]["receipt_id"], dict(events)["receipt_duplicate"]["receipt_id"])


class NativeBoundaryTests(unittest.TestCase):
    def test_cafe_and_two_caff_records_identify_distinct_channels(self):
        from tools.l3_net_bench.native_checks import sdp_exchange

        result = sdp_exchange()
        self.assertEqual(result["hu_to_phone"]["rfcomm_channel"], 25)
        self.assertEqual([r["rfcomm_channel"] for r in result["phone_to_hu"]["records"]], [None, 4])
        self.assertEqual(result["phone_to_hu"]["rfcomm_channel"], 4)

    def test_firmware_wifi_role_0_and_8_cleanup_inputs(self):
        from tools.l3_net_bench.native_checks import firmware_roles

        result = firmware_roles()
        if result["status"] == "offline_required":
            self.skipTest(result["reason"])
        self.assertTrue(result["passed"], result)
        for version in ("007_022_010", "006_012_003"):
            runs = result["versions"][version]
            self.assertFalse(runs["role_0"]["dial_requested"])
            self.assertTrue(runs["role_0_with_idle_callback"]["dial_requested"])
            self.assertEqual(runs["role_8"]["after"]["role2_grade"], 1)
            self.assertFalse(runs["role_8"]["after"]["cap6_connected"])

    def test_native_cafe_pdu_matches_the_userspace_bridge(self):
        from tools.l3_net_bench.native_checks import native_cafe, sdp_exchange

        native = native_cafe()
        if native["status"] == "offline_required":
            self.skipTest(native["reason"])
        self.assertIs(native["passed"], True)
        wire = sdp_exchange()["hu_to_phone"]
        self.assertEqual(native["request_hex"], wire["request_hex"])
        self.assertEqual(native["response_hex"], wire["response_hex"])


def _fixture_capture(path, *, refresh_delay_us=220_000, negative=False, unsolicited=False):
    """Synthetic wire fixture for the auditor only. The live suite never calls this."""
    from tools.l3_net_bench import dhcp_client as dhcp, mdns

    epoch = 1_700_000_000
    hu, phone = "172.16.222.97", "172.16.222.105"
    hu6, phone6 = "fe80::67", "fe80::2a"
    xid, mac = 0x30405060, bytes.fromhex("02000000002a")
    p1, p2 = 64046, 64289
    frames = []

    def packet(us, src, dst, protocol, payload):
        a, b = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
        if len(a) == 4:
            layer3 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 255,
                                 protocol, 0, a, b)
            ether_type = b"\x08\x00"
        else:
            layer3 = struct.pack("!IHBB16s16s", 6 << 28, len(payload), protocol, 255, a, b)
            ether_type = b"\x86\xdd"
        wire = bytes.fromhex("02000000006702000000002a") + ether_type + layer3 + payload
        frames.append((us, wire))

    def udp(us, src, dst, sport, dport, body):
        packet(us, src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body)

    def tcp(us, src, dst, sport, dport, seq, ack, flags, data=b""):
        packet(us, src, dst, 6, struct.pack("!HHIIHHHH", sport, dport, seq, ack,
                                           5 << 12 | flags, 8192, 0, 0) + data)

    def discovery(us, port):
        for n, (src, dst, group) in enumerate(((hu, phone, mdns.GROUP4), (hu6, phone6, mdns.GROUP6))):
            query = mdns.query(mdns.INSTANCE)
            udp(us + 2 * n, src, group, 5353, 5353, query)
            udp(us + 2 * n + 1, dst, group, 5353, 5353,
                mdns.advertisement(port, phone, phone6, questions=mdns.decode(query).questions))

    response = bytearray(240)
    struct.pack_into("!BBBBI", response, 0, 2, 1, 6, 0, xid)
    response[16:20] = socket.inet_aton(phone)
    response[28:34] = mac
    response[236:240] = b"\x63\x82\x53\x63"
    broadcast = "255.255.255.255"
    udp(100, "0.0.0.0", broadcast, 68, 67, dhcp.client_packet(xid, mac, dhcp.DISCOVER))
    udp(200, hu, broadcast, 67, 68, response + bytes.fromhex("3501023604ac10de61ff"))
    udp(300, "0.0.0.0", broadcast, 68, 67,
        dhcp.client_packet(xid, mac, dhcp.REQUEST, offered=phone, server=hu))
    udp(400, hu, broadcast, 67, 68, response + bytes.fromhex("3501053604ac10de610104fffff000ff"))
    discovery(5_000, p1)
    tcp(15_000, hu, phone, 45100, p1, 1000, 0, 2)
    tcp(16_000, phone, hu, p1, 45100, 0, 1001, 0x14)
    if unsolicited:
        udp(50_000, phone, mdns.GROUP4, 5353, 5353, mdns.advertisement(p2, phone, phone6))
    if not negative:
        discovery(16_000 + refresh_delay_us, p2)
        tcp(350_000, hu, phone, 45101, p2, 2000, 0, 2)
        tcp(351_000, phone, hu, p2, 45101, 3000, 2001, 0x12)
        tcp(352_000, hu, phone, 45101, p2, 2001, 3001, 0x10)
        request = (f"GET /ctrl-int/1/connect HTTP/1.1\r\nHost: {phone}:{p2}\r\nUser-Agent: Test\r\n"
                   "AirPlay-Receiver-Device-ID: 2199023255553\r\n\r\n").encode()
        tcp(360_000, hu, phone, 45101, p2, 2001, 3001, 0x18, request)
        tcp(369_000, phone, hu, p2, 45101, 3001, 2001 + len(request), 0x18,
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    with path.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for us, wire in sorted(frames):
            output.write(struct.pack("<IIII", epoch, us, len(wire), len(wire)) + wire)
    return {"leases": [{"xid": xid, "address": phone, "mac": "02:00:00:00:00:2a", "server": hu,
                        "prefixlen": 20, "network_epoch": 1}],
            "exchanges": [{"name": "refresh", "start": str(epoch), "end": str(epoch + 1),
                           "ipv4": phone, "ipv6": phone6, "hu_ipv6": hu6, "port": p2, "old_port": p1,
                           "first_tcp": {"src": hu, "dst": phone, "sport": 45100, "dport": p1},
                           "tcp": None if negative else {"src": hu, "dst": phone, "sport": 45101, "dport": p2},
                           "status": None if negative else 200, "network_epoch": 1}],
            "goodbyes": []}


class FrameAuditTests(unittest.TestCase):
    def test_tshark_detects_early_query_and_unrequested_srv(self):
        from mgu_lab.triage import analyze
        from mgu_lab.triage.pcap_reader import tshark_path
        from tools.l3_net_bench.frame_checks import inspect_capture

        tshark = tshark_path()
        if not tshark:
            self.skipTest("tshark is unavailable")
        with tempfile.TemporaryDirectory() as directory:
            for name, params, rejected in (
                ("valid", {}, None),
                ("early", {"refresh_delay_us": 199_000}, "refresh.refresh_after_200ms"),
                ("negative", {"negative": True}, None),
                ("unsolicited", {"negative": True, "unsolicited": True}, "refresh.no_new_srv"),
            ):
                with self.subTest(name=name):
                    path = Path(directory) / f"{name}.pcap"
                    plan = _fixture_capture(path, **params)
                    audited = inspect_capture(path, tshark, plan)
                    failures = [key for key, ok in audited["assertions"].items() if not ok]
                    self.assertEqual(failures, [rejected] if rejected else [], audited)
                    self.assertIs(audited["passed"], rejected is None)
                    if name == "valid":
                        result = analyze(path, mode="iphone", tshark=tshark)
                        recovery, = result["old_port_recoveries"]
                        self.assertEqual(recovery["status"], "observed")
                        self.assertEqual((recovery["old_port"], recovery["new_port"]), (64046, 64289))


class LiveReportTests(unittest.TestCase):
    def test_report_replays_all_four_scenarios_and_the_negative_pcap(self):
        from mgu_lab.triage.pcap_reader import tshark_path
        from tools.l3_net_bench.frame_checks import SCENARIOS, inspect_capture
        from tools.l3_net_bench.native_checks import firmware_roles, native_cafe, sdp_exchange

        path = ROOT / "out/l3-bench-report.json"
        if not path.is_file():
            self.skipTest("live report is generated by run_l3_suite.py in WSL2")
        report = json.loads(path.read_text(encoding="utf-8"))
        self.assertIs(report["passed"], True)
        self.assertIn(report["mode"], ("hwsim", "veth"))
        self.assertIs(report["cleanup"]["passed"], True)
        self.assertEqual(report["cleanup"]["leftover_netns"], [])
        self.assertEqual(report["cleanup"]["errors"], [])
        self.assertEqual(set(report["scenarios"]), set(SCENARIOS))
        tshark = tshark_path()
        self.assertIsNotNone(tshark, "required to re-read the real PCAPs")
        cases = report["scenarios"]
        cases = {**cases, "no_dns_refresh": cases["iphone_stale_port_rst"]["no_dns_refresh"]}
        expected = {
            "cold_invite": [("invite", 1, 200)],
            "iphone_stale_port_rst": [("refresh", 1, 200)],
            "lock_drop_reassoc": [("initial", 1, 200), ("stale_r3", 2, 409), ("r3", 2, 200),
                                  ("stale_204", 3, 409), ("204", 3, 200)],
            "bt_to_wifi_handoff": [("invite", 1, 200)],
            "no_dns_refresh": [("no_dns_refresh", 1, None)],
        }
        for name, case in cases.items():
            with self.subTest(scenario=name):
                self.assertIs(case["passed"], True)
                self.assertEqual(case["errors"], [])
                self.assertIs(case["triage"]["passed"], True)
                self.assertIs(case["receipts"]["passed"], True)
                self.assertIs(case["capture"]["passed"], True)
                self.assertEqual(case["capture"]["kernel_drops"], 0)
                pcap = (ROOT / case["pcap"]).resolve()
                self.assertTrue(pcap.is_relative_to(ROOT / "out/l3"))
                self.assertEqual(pcap.name, name + ".pcap")
                plan = case["evidence_plan"]
                self.assertEqual([(e["name"], e["network_epoch"], e["status"]) for e in plan["exchanges"]],
                                 expected[name])
                self.assertEqual([lease["network_epoch"] for lease in plan["leases"]],
                                 sorted({epoch for _, epoch, _ in expected[name]}))
                for exchange in plan["exchanges"]:
                    if exchange["status"] == 409:
                        self.assertEqual(exchange["request_epoch"], exchange["network_epoch"] - 1)
                audited = inspect_capture(pcap, tshark, plan)
                self.assertIs(audited["passed"], True, audited)
                self.assertEqual(audited, case["tshark"])
                counts = audited["counts"]
                for key in ("dhcp_discover", "dhcp_offer", "dhcp_request", "dhcp_ack",
                            "udp_5353", "mdns_ipv4", "mdns_ipv6", "tcp_syn"):
                    self.assertGreater(counts[key], 0, key)
                self.assertEqual(counts["http_200"], sum(status == 200 for _, _, status in expected[name]))
                self.assertEqual(counts["http_409"], sum(status == 409 for _, _, status in expected[name]))
                self.assertEqual(len(case["receipts"]["receipts"]), counts["http_200"])
                if name == "iphone_stale_port_rst":
                    self.assertGreaterEqual(audited["exchanges"]["refresh"]["rst_to_query_ms"], 200)
                    self.assertEqual(len(case["triage"]["old_port_recoveries"]), 1)
                elif name == "no_dns_refresh":
                    self.assertGreater(counts["tcp_rst_ack"], 0)
                    self.assertEqual(counts["http_get"], 0)
                    for assertion in ("no_dns_refresh", "no_new_srv", "no_new_dial_or_http"):
                        self.assertIs(audited["assertions"][f"no_dns_refresh.{assertion}"], True)
                elif name == "lock_drop_reassoc":
                    self.assertEqual(set(audited["goodbyes"]), {"r3", "204"})
                elif name == "bt_to_wifi_handoff":
                    self.assertIs(audited["assertions"]["bt_before_dhcp"], True)
        lock = cases["lock_drop_reassoc"]
        policies = lock["policies"]
        self.assertEqual(policies["r3"]["old_port"], policies["r3"]["port"])
        self.assertNotEqual(policies["204"]["old_port"], policies["204"]["port"])
        self.assertEqual(lock["firmware"]["trigger"]["network_epoch"], 1)
        firmware = lock["firmware"]
        if firmware["status"] == "offline_required":
            self.assertTrue(firmware["reason"])
            if os.name == "nt":
                self.assertIs(firmware_roles().get("passed"), True)
        else:
            self.assertIs(firmware["passed"], True)
        bt = cases["bt_to_wifi_handoff"]["bluetooth"]
        self.assertEqual(bt["sdp"], sdp_exchange())
        self.assertIs(bt["native_sdp_match_or_offline_required"], True)
        if bt["l1"]["status"] == "offline_required" and os.name == "nt":
            self.assertIs(native_cafe().get("passed"), True)
        if bt["private_dbus"]["status"] == "artifacts_unavailable":
            self.assertTrue(bt["private_dbus"]["missing"])
        else:
            self.assertIs(bt["private_dbus"]["passed"], True)
            self.assertEqual(bt["private_dbus"]["connects"], 1)
            self.assertEqual(bt["private_dbus"]["finals"], [["0", "1"]])


if __name__ == "__main__":
    unittest.main()
