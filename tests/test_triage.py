import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from mgu_lab.triage.__main__ import _check_outputs, main
from mgu_lab.triage.align import align
from mgu_lab.triage.analyzer import analyze, compare
from mgu_lab.triage.coverage import audit_window, capture_spans
from mgu_lab.triage.hci_reader import _iap2
from mgu_lab.triage.inventory import inventory
from mgu_lab.triage.network import network_events, old_port_recovery
from mgu_lab.triage.pcap_reader import deduplicate, dns_message


CAR, PHONE = "172.16.1.1", "172.16.1.2"


def tcp(frame, time, flags, *, file="wifi.pcap0", stream=1, inbound=True, dport=33697, **extra):
    src, dst = (CAR, PHONE) if inbound else (PHONE, CAR)
    sport, dport = (51234, dport) if inbound else (dport, 51234)
    return dict({"file": file, "frame": frame, "raw_time": f"{time:.9f}", "epoch": time,
                 "protocol": "tcp", "src": src, "dst": dst, "sport": sport, "dport": dport,
                 "hash": "", "capture_bytes": 60, "wire_bytes": 60, "ifindex": 2,
                 "interface_id": None, "packet_type": 0 if inbound else 4, "flags": flags,
                 "stream": stream, "seq": 10, "ack": 0, "payload_length": 0,
                 "http_method": None, "http_uri": None, "http_status": None, "request_frame": None,
                 "rtsp_method": None, "rtsp_status": None, "encrypted": False}, **extra)


def advert(frame, time, port, *, response=True, ttl=120, section="answer"):
    name = "_carplay-ctrl._tcp.local"
    packet = tcp(frame, time, 0, inbound=False)
    packet.update(protocol="udp", sport=5353, dport=5353, txid=0, udp_prefix=port,
                  dns={"complete": True, "response": response, "txid": 0,
                       "questions": [] if response else [{"name": name, "qtype": 255}],
                       "records": [{"rrtype": "SRV", "name": f"instance.{name}", "target": "phone.local",
                                    "port": port, "section": section, "ttl": ttl}]})
    return packet


def fact(file, start, end):
    return {"file": file, "first": {"epoch": start, "file": file, "frame": 1},
            "last": {"epoch": end, "file": file, "frame": 100}, "status": "observed"}


class TriageTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_zip_inventory_and_unsafe_members(self):
        bundle = self.root / "bundle.zip"
        names = {
            "app/anycar-session.log": "app",
            "app/anycar-session.log.1": "app",
            "app/app-fallback.log": "app",
            "app/hypercar-session.log.2": "app",
            "root-capture/timeline.txt": "timeline",
            "root-capture/wifi.log": "capture_log",
            "root-capture/metadata.txt": "metadata",
            "root-capture/previous-part.pcap0": "pcap",
            "bluetooth/trace.pklg": "hci",
            "system/exit.txt": "system",
            "wire-events.jsonl": "wire",
        }
        with ZipFile(bundle, "w") as archive:
            for name in names:
                archive.writestr(name, "")
            archive.writestr("../entry.pcap0", "unsafe")
            archive.writestr("app/anycar-session.log.1.stderr", "not a session log")
        with inventory(bundle) as sources:
            self.assertEqual({s.name: s.kind for s in sources}, names)

    def test_anycar_archive_directory_and_cli_read_current_and_rotated_logs(self):
        bundle = self.root / "anycar-diagnostics-20261212-000030.zip"
        with ZipFile(bundle, "w") as archive:
            archive.writestr("metadata.txt", "time=2026-12-12T00:00:30+08:00")
            archive.writestr("app/anycar-session.log.1", "23:59:55.100  TEST-CONTEXT-v1: phase=old\n")
            archive.writestr("app/anycar-session.log", "00:00:05.100  TEST-CONTEXT-v1: phase=new\n")
        report = analyze(self.root)
        self.assertEqual(report["mode"], "anycar")
        old, new = [e for e in report["timeline"] if e["kind"] == "test_context"]
        self.assertEqual(new["epoch"] - old["epoch"], 10)
        result = self.root / "result.json"
        self.assertEqual(main(["analyze", str(bundle), "--mode", "anycar", "--out-json", str(result)]), 0)
        self.assertEqual(json.loads(result.read_text("utf-8"))["timeline"], report["timeline"])

    def test_app_only_and_malformed_optional_wire(self):
        (self.root / "metadata.txt").write_text("time=2026-11-30T23:19:00+08:00")
        (self.root / "hypercar-session.log").write_text(
            "23:18:00.001  TEST-CONTEXT-v1: startup\n"
            "23:18:01.001  BMW-FIX-v7: variant\n"
            "23:18:02.001  DIAG-BOARD-v1: state=waiting\n"
            "23:18:03.001  BT-POKE-v2: requested\n"
        )
        (self.root / "wire-events.jsonl").write_text(
            '{bad\n' + json.dumps({"kind": "StartHID", "time_epoch": 1796051880.2}) + "\n"
        )
        report = analyze(self.root)
        self.assertEqual(report["coverage"]["pcap"]["status"], "unknown")
        self.assertEqual(report["coverage"]["hci"]["status"], "unknown")
        self.assertEqual(report["first_divergence"]["status"], "unknown")
        self.assertIsNone(report["windows"][0]["control_syn_count"])
        self.assertIn("wire_event", {e["kind"] for e in report["timeline"]})
        self.assertTrue(report["coverage"]["wire"]["warnings"])

    def test_alignment_arbitrary_offset_and_ambiguous_pair(self):
        def event(kind, t, file, number, key):
            return {"kind": kind, "epoch": t, "file": file,
                    "frame" if file == "hci" else "line": number, "anchor_key": key}

        hci = [event("bt_link_syn", 903.0, "hci", 1, 9),
               event("bt_link_syn", 913.0, "hci", 2, 10)]
        app = [event("bt_link_syn", 103.02, "app", 1, 9),
               event("bt_link_syn", 113.042, "app", 2, 10)]
        result = align(hci, app)
        self.assertAlmostEqual(result["offset_seconds"], -799.969, places=3)
        self.assertEqual(result["confidence"], "high")
        self.assertEqual(len(result["anchors"]), 2)
        self.assertEqual(hci[0]["epoch"], 903.0)
        self.assertEqual(align(hci[:1], app[:1])["confidence"], "low")
        self.assertEqual(align(hci[:1], app + [
            event("bt_link_syn", 140, "app", 3, 9)
        ])["status"], "unknown")

    def test_dns_keeps_rr_owner_ttl_and_section(self):
        service = b"\x02cp\x0d_carplay-ctrl\x04_tcp\x05local\x00"
        target = b"\x05phone\x05local\x00"
        srv = struct.pack(">HHH", 0, 0, 33697) + target
        data = (struct.pack(">6H", 0, 0x8400, 0, 1, 0, 1) + service
                + struct.pack(">HHIH", 33, 1, 120, len(srv)) + srv + target
                + struct.pack(">HHIH", 1, 1, 120, 4) + bytes([172, 16, 1, 2]))
        msg = dns_message(data.hex())
        answer, additional = msg["records"]
        self.assertEqual((answer["rrtype"], answer["port"], answer["ttl"]), ("SRV", 33697, 120))
        self.assertEqual((additional["section"], additional["address"]), ("additional", "172.16.1.2"))
        self.assertFalse(dns_message(data[:-2].hex())["complete"])

    def test_probe_and_zero_ttl_are_not_announcements(self):
        events, *_ = network_events([advert(1, 1, 33697, response=False, section="authority"),
                                     advert(2, 2, 33697, ttl=0)])
        self.assertEqual([e["role"] for e in events if e["kind"] == "mdns_record"], ["probe", "unknown"])

    def test_dedup_chooses_full_frame_and_preserves_retransmission(self):
        original = tcp(3, 1.1, 2, capture_bytes=120)
        copy = tcp(7, 1.1, 2, file="entry.pcap0", stream=7)
        later = tcp(8, 1.6, 2, file="entry.pcap0", stream=7)
        unique, duplicates = deduplicate([copy, original, later])
        self.assertEqual([p["frame"] for p in unique], [3, 8])
        self.assertEqual([(a["frame"], b["frame"]) for a, b in duplicates], [(3, 7)])
        events, sessions, _, conflicts = network_events(deduplicate([advert(9, 1, 33697), *unique, copy])[0])
        self.assertFalse(conflicts)
        self.assertEqual([e["frame"] for e in events if e["kind"] == "tcp_syn"], [3, 8])
        self.assertEqual(len(sessions[0]["streams"]), 2)

    def test_same_tuple_next_stream_and_wrong_response_frame(self):
        rows = [advert(1, 1, 33697), tcp(2, 2, 2),
                tcp(3, 3, 0x12, inbound=False, seq=400, ack=11),
                tcp(4, 4, 0x10, seq=11, ack=401),
                tcp(5, 5, 0x18, http_method="GET", http_uri="/ctrl-int/1/connect"),
                tcp(6, 6, 0x18, inbound=False, http_status=200, request_frame=2),
                tcp(7, 7, 0x11, inbound=False),
                tcp(8, 8, 2, stream=2, seq=100),
                tcp(9, 9, 0x18, stream=2, inbound=False, http_status=200, request_frame=5)]
        _, sessions, _, _ = network_events(rows)
        first, second = sessions
        self.assertEqual(first["handshake_ack"]["frame"], 4)
        self.assertEqual(first["http"][0]["status"], "unknown")
        self.assertEqual(first["close_initiator"], "phone_to_car")
        self.assertEqual(second["http"], [])
        self.assertEqual(second["syns"][0]["stream"], 2)

    def test_reset_requires_reverse_tuple_and_raw_ack(self):
        rows = [tcp(1, 1, 2, dport=43593), tcp(2, 2, 0x14, dport=43593, inbound=False, ack=12),
                advert(3, 3, 33697), tcp(4, 4, 2, stream=2),
                tcp(5, 5, 0x12, stream=2, inbound=False, seq=400, ack=11),
                tcp(6, 6, 0x18, stream=2, seq=11, ack=401, http_method="GET", http_uri="/ctrl-int/1/connect"),
                tcp(7, 7, 0x18, stream=2, inbound=False, http_status=200, request_frame=6)]
        events, flows, _, _ = network_events(rows)
        self.assertEqual(old_port_recovery(flows, [e for e in events if e["kind"] == "mdns_record"]), [])
        rows[1]["ack"] = 11
        events, flows, _, _ = network_events(rows)
        recovery, = old_port_recovery(flows, [e for e in events if e["kind"] == "mdns_record"])
        self.assertEqual([recovery[key]["frame"] for key in ("old_syn", "rst_ack", "new_syn", "http_200")],
                         [1, 2, 4, 7])

    def test_partial_coverage_keeps_zero_observation_distinct(self):
        rows = [advert(2, 2, 33697)]
        events, sessions, pairs, _ = network_events(rows)
        w = {"id": "first_list_click", "start_epoch": 1, "end_epoch": 5, "boundary_status": "observed"}
        audited = audit_window(w, rows, events, sessions, pairs, [fact("wifi.pcap0", 2, 4)], [])
        self.assertEqual(audited["observed_syn_count"], 0)
        self.assertIsNone(audited["control_syn_count"])
        self.assertIsNone(audited["unicast_directions"]["car_to_phone"])
        self.assertEqual(audited["port_observations"][0]["status"], "unknown")
        self.assertTrue(any("车机→手机" in reason for reason in audited["reasons"]))

    def test_rotations_keep_raw_clock_and_midnight_date(self):
        (self.root / "metadata.txt").write_text("time=2026-12-01T00:00:30+08:00")
        (self.root / "hypercar-session.log.1").write_text("23:59:55.100  TEST-CONTEXT-v1: phase=old\n")
        (self.root / "hypercar-session.log").write_text("00:00:05.100  TEST-CONTEXT-v1: phase=new\n")
        report = analyze(self.root)
        old, new = [event for event in report["timeline"] if event["kind"] == "test_context"]
        self.assertEqual((old["raw_time"], new["raw_time"]), ("23:59:55.100", "00:00:05.100"))
        self.assertEqual(new["epoch"] - old["epoch"], 10)

    def test_semantic_markers_give_independent_windows(self):
        (self.root / "timeline.txt").write_text(
            "1796051928 861582.35 mark:return\n1796051930 mark:auto_wait_start\n"
            "1796051948 861602.2 mark:first_list_click\n1796051966 861620.28 sealed\n")
        report = analyze(self.root)
        self.assertEqual([(w["id"], w["start_epoch"], w["end_epoch"]) for w in report["windows"]], [
            ("return", 1796051928, 1796051930),
            ("auto_wait", 1796051930, 1796051948),
            ("first_list_click", 1796051948, 1796051966),
        ])
        self.assertEqual(report["focus_window"], "first_list_click")

    def test_gaps_and_failed_reader_are_visible(self):
        gaps = capture_spans([fact("baseline-pcap0", 1, 3), fact("wifi.pcap0", 4, 8),
                              fact("wifi.pcap1", 8.2, 13)])
        self.assertEqual([gap["seconds"] for gap in gaps], [1, 0.2])
        (self.root / "wifi.pcap0").write_bytes(b"corrupt capture")
        with patch("mgu_lab.triage.analyzer.read_pcap", side_effect=ValueError("read failed")):
            report = analyze(self.root)
        self.assertEqual(report["coverage"]["pcap"]["files"][0]["warnings"], ["read failed"])
        self.assertIsNone(report["windows"][0]["observed_syn_count"])

    def test_aa03_ack_requires_same_session_and_sequence(self):
        path = self.root / "hypercar-session.log"
        path.write_text(
            "12:34:56.002  WIFI-IAP#1: LINK RX ctl=0x40 seq=9 ack=105 session=1 bytes=74\n"
            "12:34:56.003  WIFI-IAP#1: RX phase=CHALLENGE id=0xaa03 body=68B\n"
            "12:34:56.004  WIFI-IAP#2: LINK TX ctl=0x40 seq=106 ack=9 session=1 bytes=6\n"
            "12:34:56.005  WIFI-IAP#1: LINK TX ctl=0x40 seq=106 ack=8 session=1 bytes=6\n")
        rejected = analyze(path)
        self.assertFalse(any(e["kind"] == "wifi_iap2_aa03_ack" for e in rejected["timeline"]))
        self.assertTrue(any("0xAA03" in reason for reason in rejected["missing_evidence"]))
        path.write_text(path.read_text().replace("ack=8 ", "ack=9 "))
        accepted = analyze(path)
        ack, = [e for e in accepted["timeline"] if e["kind"] == "wifi_iap2_aa03_ack"]
        self.assertEqual((ack["line"], ack["message"]["line"], ack["received_link"]["line"]), (4, 2, 1))

    def test_iap2_link_checks_header_and_partial_frames(self):
        location = {"file": "snoop", "frame": 1, "direction": "peer_to_phone"}
        head = bytes.fromhex("ff5a000980070000")
        packet = head + bytes([-sum(head) % 256])
        event, = _iap2(location, packet)
        self.assertEqual(event["anchor_key"], ("peer_to_phone", 7))
        self.assertEqual(list(_iap2(location, packet[:-1] + b"\x00")), [])
        long_head = bytes.fromhex("ff5a004080070000")
        partial, = _iap2(location, long_head + bytes([-sum(long_head) % 256]))
        self.assertEqual((partial["kind"], partial["status"]), ("bt_iap2_partial", "unknown"))

    def test_baseline_report_cli_and_output_protection(self):
        target = self.root / "one.log"
        target.write_text("12:34:56.001  ATTEMPT#1 source=acl outcome=CONNECTED elapsed=1ms milestones=[RECORD@1ms]\n")
        baseline = self.root / "baseline.json"
        baseline.write_text(json.dumps(analyze(target)), encoding="utf-8")
        other = self.root / "two.log"
        other.write_text("12:34:56.001  TEST-CONTEXT-v1: startup\n")
        result = self.root / "output.json"
        markdown = self.root / "output.md"
        self.assertEqual(main(["analyze", str(other), "--baseline", str(baseline),
                               "--out-json", str(result), "--out-md", str(markdown)]), 0)
        report = json.loads(result.read_bytes())
        self.assertEqual(report["baseline"]["baseline_last_passed_stage"], "rtsp")
        self.assertEqual(report["first_divergence"]["status"], "unknown")
        self.assertIn("## 第一分叉", markdown.read_text(encoding="utf-8"))
        with self.assertRaises(ValueError):
            _check_outputs((target,), (target,))
        with self.assertRaises(ValueError):
            _check_outputs((result, result), (target,))
        with self.assertRaises(ValueError):
            compare(analyze(other), {"wrong": True})


if __name__ == "__main__":
    unittest.main()
