import json
import unittest

from mgu_lab.firmware import DIGESTS
from mgu_lab.inbound223 import OUT, acl_release, device_connection, ordinary_sdp


class Inbound223(unittest.TestCase):
    def test_normal_archived_sdp_requests_and_continuation(self):
        capture = json.loads((OUT / "204-return-sdp.json").read_text(encoding="utf-8-sig"))
        packets = {p["frame"]: p for p in capture["packets"]}
        for version in DIGESTS:
            with self.subTest(version=version):
                rows = ordinary_sdp(version, packets)
                self.assertEqual([r["branch"] for r in rows], [["local_record_search"], ["local_record_search"],
                                                               ["continuation"], ["local_record_search"]])
                self.assertEqual([r["source_uuid"] for r in rows], ["0x1200", "0x0100", "0x0100", "0x112e"])
                self.assertTrue(all(r["matches_observed"] for r in rows))
                for row in rows:
                    names = [s["function"] for s in row["trace"]]
                    self.assertIn("SdpServFinishUpPacket", names)
                    self.assertNotIn("SDP_Query", names)
                    self.assertEqual(row["boundary"], "L2CAP_SendData")

    def test_normal_disconnect_event_can_be_sent_or_saved(self):
        for version in DIGESTS:
            for reason, label in [(0x13, "REMOTE_TERMINATION"), (0x16, "LOCAL_TERMINATION")]:
                with self.subTest(version=version, reason=reason):
                    immediate = acl_release(version, reason, False)
                    pending = acl_release(version, reason, True)
                    self.assertEqual(immediate["submitted_event"], {
                        "event": "BSS_GAP_DEVICE_DISCONNECTED", "address": "02:00:00:00:00:2A",
                        "reason": "BSS_DISCONNECT_REASON_" + label})
                    self.assertEqual(pending["pending_reason"], immediate["submitted_event"]["reason"])
                    self.assertIsNone(pending["submitted_event"])
                    for row in (immediate, pending):
                        self.assertEqual([e["event"] for e in row["internal_events"]], [23, 34])
                        self.assertEqual([e["reason"] for e in row["internal_events"]], [reason, reason])

    def test_paired_device_property_retains_either_initial_iap_state(self):
        for version in DIGESTS:
            with self.subTest(version=version):
                rows = device_connection(version)
                self.assertEqual([r["device_connected"] for r in rows], [True, False, True, False])
                self.assertEqual([r["after_device_setter_cap5"] for r in rows], [False, False, True, True])
                self.assertTrue(all(r["device_connected"] == r["enters_did_version_subscription"] for r in rows))
