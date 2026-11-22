import os
import unittest
from pathlib import Path

from mgu_lab.captures import NET_FIELDS, _network_events, read_observations


class CaptureClassifierTest(unittest.TestCase):
    def test_syn_before_announcement_is_counted_but_wrong_get_or_other_stream_200_is_not(self):
        def row(frame, **data):
            return {**dict.fromkeys(NET_FIELDS, ""), "frame": frame, "time": 1000+frame,
                    "sll.ifindex": "24", "sll.pkttype": "0", "ip.src": "car", "ip.dst": "phone",
                    **data}

        # Single positive-TTL SRV for test._carplay-ctrl._tcp.local, port 4321.
        dns = (b"\x00\x00\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00"
               b"\x04test\x0d_carplay-ctrl\x04_tcp\x05local\x00\x00\x21\x00\x01"
               b"\x00\x00\x00\x78\x00\x07\x00\x00\x00\x00\x10\xe1\x00")
        tcp = {"tcp.stream": "1", "tcp.flags": "0x18", "tcp.srcport": "1251", "tcp.dstport": "4321"}
        rows = [row(1, **{**tcp, "tcp.flags": "0x02", "tcp.seq_raw": "129"}),
                row(2, **{"sll.pkttype": "4", "ip.src": "phone", "udp.payload": dns.hex()}),
                row(3, **tcp, **{"http.request.method": "GET", "http.request.uri": "/elsewhere"}),
                row(4, **tcp, **{"http.request.method": "GET", "http.request.uri": "/ctrl-int/1/connect"}),
                row(5, **{**tcp, "tcp.stream": "2", "tcp.srcport": "4321", "ip.src": "phone",
                          "ip.dst": "car", "http.response.code": "200", "http.request_in": "4"})]
        events = _network_events("entry", rows, "car", ())
        self.assertEqual([(e["kind"], e["frame"]) for e in events], [("syn", 1), ("srv", 2), ("get", 4)])


class CaptureEvidenceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = Path(os.environ.get("MGU_DOCS", Path(__file__).resolve().parents[2] / "docs"))
        tshark = Path(os.environ.get("MGU_TSHARK", r"D:\Program Files\Wireshark\tshark.exe"))
        cls.windows = read_observations(docs, tshark)["windows"]

    def events(self, window, kind):
        return [e for e in self.windows[window]["events"] if e["kind"] == kind]

    def test_directory_reply_containing_cafe_is_not_an_inbound_search(self):
        self.assertEqual(self.windows["v15_first"]["cafe"], 0)
        self.assertIn((53541, 53542), [(e["request_frame"], e["frame"])
                                       for e in self.events("v15_first", "directory_cafe")])
        self.assertEqual({e["channel"] for e in self.events("v15_first", "rfcomm_open")}, {4, 5})
        self.assertEqual([e["frame"] for e in self.events("v15_search", "cafe")], [56351])
        self.assertIsNone(self.windows["v15_first"]["syn"])

    def test_same_disconnect_direction_can_precede_different_reconnects(self):
        for name in ["v15_manual", "v15_lock"]:
            self.assertEqual(self.events(name, "rfcomm_disc")[0]["direction"], "phone_to_car")
        self.assertEqual(self.windows["v15_manual"]["reconnect_delay_s"], 1.568)
        self.assertEqual(len(self.events("v15_lock", "car_acl_request")), 0)

    def test_discovery_queries_are_not_invitations_and_hits_stay_in_window(self):
        for name in ["v204_first", "v204_return"]:
            self.assertEqual(len(self.events(name, "ctrl_ptr")), 5)
            self.assertEqual(self.windows[name]["syn_ports_checked"], [33697, 43593])
            self.assertEqual([self.windows[name][k] for k in ("cafe", "syn", "get", "ok_200")], [0]*4)
        add = self.windows["v204_add"]
        self.assertEqual([add[k] for k in ("cafe", "syn", "get", "ok_200")], [1]*4)
        self.assertEqual(self.events("v204_add", "get")[0]["frame"], 101)
        self.assertEqual(self.events("v204_add", "ok_200")[0]["request_frame"], 101)

    def test_old_port_use_then_reset_is_distinct_from_new_port_invitation(self):
        old = self.events("iphone_previous", "get")[0]["port"]
        syn = self.events("iphone_auto", "syn")
        self.assertEqual([(e["frame"], e["port"]) for e in syn], [(121, old), (168, 64289)])
        self.assertEqual(self.events("iphone_auto", "reset")[0]["syn_frame"], 121)
        self.assertEqual(self.events("iphone_auto", "ok_200")[0]["request_frame"], 170)
        self.assertEqual(self.windows["iphone_auto"]["syn_interval_s"], 2.13919)
        self.assertEqual([e["frame"] for e in self.events("iphone_auto", "cafe")], [32346])

    def test_v17_held_out_return_pair_has_no_unicast_capture(self):
        self.assertEqual([e["frame"] for e in self.events("v17_manual_return", "cafe")], [2698])
        self.assertEqual(self.windows["v17_lock_return"]["cafe"], 0)
        for name in ["v17_manual_return", "v17_lock_return"]:
            self.assertTrue(self.windows[name]["holdout"])
            for k in ("syn", "get", "ok_200"):
                self.assertIsNone(self.windows[name][k])

    def test_log_header_and_receipt_count_once_and_remain_separate_from_wire_get(self):
        yes, no = [self.windows[k] for k in ("v17_manual_return", "v17_lock_return")]
        self.assertEqual([yes.get(k) for k in ("app_get", "app_receipt", "app_callback")], [1, 1, 1])
        self.assertEqual([no.get(k) for k in ("app_get", "app_receipt", "app_callback")], [0, 0, 0])
        anchors = {e["kind"]: e["line"] for e in yes["app_events"]}
        self.assertEqual((anchors["app_get"], anchors["app_receipt"], anchors["app_consumed"]),
                         (1510, 1512, 1551))
        self.assertEqual(no["app_events"][-1]["line"], 2146)
        self.assertIsNone(yes["get"])
        self.assertIsNone(yes["app_business_callback_count"])
