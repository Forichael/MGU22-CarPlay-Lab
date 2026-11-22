import importlib.util
import unittest
from mgu_lab.firmware import DEFAULT_ROOT, DIGESTS


class BtServiceTests(unittest.TestCase):
    def exercise(self, version, **options):
        self.assertIsNotNone(importlib.util.find_spec("mgu_lab.btservice"), "缺少固件 SPP/SDP 路径")
        from mgu_lab.btservice import exercise_btservice
        return exercise_btservice(DEFAULT_ROOT, version, **options)

    def test_native_l2cap_payload_and_rfcomm_channel(self):
        for version in DIGESTS:
            for ch in (7, 25):
                with self.subTest(version=version, channel=ch):
                    result = self.exercise(version, dial_requested=True, transaction_id=0x2345, channel=ch)
                    self.assertEqual(result["request_hex"], "062345002135171c00000000decafadedecadeafdecacafe1900031901000064350309000400")
                    self.assertEqual(result["channel"], ch)
                    self.assertTrue(result["rfcomm_requested"])
                    self.assertEqual(result["cafe_queries"], 1)
                    self.assertEqual(result["steps"][0]["function"], "BssSpp__WT_CB_Connect")
                    self.assertEqual(result["capability"], 5)

    def test_missing_service_produces_no_rfcomm(self):
        result = self.exercise("007_022_010", dial_requested=True, channel=None)
        self.assertEqual(result["cafe_queries"], 1)
        self.assertFalse(result["rfcomm_requested"])
        self.assertIsNone(result["channel"])

    def test_no_backend_order_or_pending_acl_does_not_submit_query(self):
        for dial, ready in ((False, True), (True, False)):
            result = self.exercise("006_012_003", dial_requested=dial, acl_ready=ready)
            self.assertEqual(result["cafe_queries"], 0)
            self.assertFalse(result["rfcomm_requested"])
