import importlib.util
import os
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
FIRMWARE = Path(os.environ.get("MGU_FIRMWARE_ROOT", PROJECT.parent / "carplay-research/firmware-analysis/20261120-psdz-ivi"))
VERSIONS = ("007_022_010", "006_012_003")


class ControlTests(unittest.TestCase):
    def run_control(self, version=VERSIONS[0], **options):
        self.assertIsNotNone(importlib.util.find_spec("mgu_lab.control"), "缺少控制邀请台架")
        from mgu_lab.control import exercise_control
        return exercise_control(FIRMWARE, version, **options)

    def test_firmware_submits_named_controller_and_loopback_phone_receives_get(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                data = self.run_control(version, dial_requested=True)
                self.assertEqual(data["native"][0]["decision"], "submit_connect")
                self.assertEqual(data["native"][0]["selected_service"], data["dns"][0]["instance"])
                self.assertEqual(data["attempts"][0]["port"], data["dns"][0]["port"])
                self.assertEqual(data["attempts"][0]["request_seen"], "GET /ctrl-int/1/connect")
                self.assertEqual(data["http_status"], 200)
                self.assertTrue(data["invitation_accepted"])

    def test_open_advertised_phone_does_not_trigger_get_without_vehicle_request(self):
        data = self.run_control(dial_requested=False)
        self.assertGreater(data["dns"][0]["port"], 0)
        self.assertEqual(data["native"], [])
        self.assertEqual(data["attempts"], [])
        self.assertFalse(data["invitation_accepted"])

    def test_empty_and_other_named_controller_are_distinct_native_failures(self):
        for version in VERSIONS:
            for options, result in (({"advertised": False}, 13), ({"requested_name": "another-phone"}, 118)):
                with self.subTest(version=version, options=options):
                    data = self.run_control(version, dial_requested=True, **options)
                    self.assertEqual(data["native"][0]["return_code"], result)
                    self.assertEqual(data["attempts"], [])
                    self.assertFalse(data["invitation_accepted"])

    def test_retired_endpoint_is_refused_before_fresh_endpoint_receives_get(self):
        data = self.run_control(dial_requested=True, fast_reconnect=True)
        self.assertEqual([r["result"] for r in data["attempts"]], ["connection_refused", "http_response"])
        old, current = data["attempts"]
        self.assertNotEqual(old["port"], current["port"])
        self.assertIsNone(old["http_status"])
        self.assertEqual(current["http_status"], 200)
        self.assertEqual([r["port"] for r in data["dns"]], [old["port"], current["port"]])
        self.assertEqual([r["phase"] for r in data["dns"]], ["previous_visit", "after_refusal"])
        self.assertEqual(len(data["native"]), 2)

    def test_refusing_phone_sends_http_and_does_not_accept_invitation(self):
        data = self.run_control(dial_requested=True, phone_accepts=False)
        self.assertEqual(data["http_status"], 403)
        self.assertEqual(len(data["attempts"]), 1)
        self.assertFalse(data["invitation_accepted"])

    def test_unresponsive_phone_records_timeout(self):
        data = self.run_control(dial_requested=True, phone_responds=False)
        self.assertEqual(data["attempts"][0]["result"], "timeout")
        self.assertIsNone(data["http_status"])
        self.assertFalse(data["invitation_accepted"])


if __name__ == "__main__":
    unittest.main()
