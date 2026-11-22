import tempfile
import unittest
from pathlib import Path

from mgu_lab import firmware


class NativeDecisionTests(unittest.TestCase):
    versions = ("007_022_010", "006_012_003")

    def test_same_record_reaches_different_native_endpoints(self):
        for version in self.versions:
            for trigger in ("auto", "list"):
                for exit_mode, callback, reload_record, grade, dial in (
                    ("manual", "missing", False, 1, True),
                    ("lock", "missing", False, 3, False),
                    ("lock", "early", False, 3, False),
                    ("lock", "idle", False, 1, True),
                    ("lock", "missing", True, 1, True),
                ):
                    with self.subTest(version=version, trigger=trigger, exit=exit_mode,
                                      callback=callback, reload=reload_record):
                        result = firmware.evaluate(firmware.DEFAULT_ROOT, version,
                            exit_mode=exit_mode, trigger=trigger, callback=callback,
                            reload_record=reload_record)
                        self.assertEqual(result["return_record"]["role2_grade"], grade)
                        self.assertEqual(result["return_record"]["cap6_connected"], grade == 3)
                        self.assertEqual(result["role_selected"], 2 if dial else None)
                        self.assertEqual(result["dial_requested"], dial)
                        if not dial:
                            self.assertEqual(result["outcome"], "auto-filtered" if trigger == "auto"
                                             else "already-confirmed")

    def test_separate_capability_and_proxy_guards(self):
        for version in self.versions:
            for kwargs, outcome in (
                ({"initial_role_grade": 1}, "cap6-connected"),
                ({"cap5_connected": True, "reload_record": True}, "cap5-connected"),
                ({"proxy": False, "reload_record": True}, "missing-proxy"),
            ):
                with self.subTest(version=version, outcome=outcome):
                    result = firmware.evaluate(firmware.DEFAULT_ROOT, version,
                        exit_mode="lock", trigger="list", **kwargs)
                    self.assertEqual((result["role_selected"], result["outcome"],
                                      result["dial_requested"]), (2, outcome, False))

    def test_modified_image_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            version = self.versions[0]
            elf = Path(temp) / version / "elf" / "devicemanager"
            elf.parent.mkdir(parents=True)
            elf.write_bytes(b"not the approved firmware")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                firmware.evaluate(Path(temp), version, exit_mode="manual", trigger="list")

    def test_first_click_after_auto_filter_preserves_the_live_record(self):
        for version in self.versions:
            with self.subTest(version=version):
                result = firmware.evaluate_pair(firmware.DEFAULT_ROOT, version, exit_mode="lock")
                auto, first_click = result["auto"], result["list"]
                self.assertEqual((auto["outcome"], first_click["outcome"]),
                                 ("auto-filtered", "already-confirmed"))
                self.assertEqual(auto["return_record"], first_click["return_record"])
                self.assertEqual(first_click["return_record"]["role2_grade"], 3)
                self.assertEqual(first_click["role_requested"], 2)
                self.assertEqual(first_click["steps"][0]["stage"], "isEnableCapabilityNeeded.capable")
                self.assertIsNone(result["skipped_reason"])

    def test_list_omitted_after_auto_submits_a_dial(self):
        result = firmware.evaluate_pair(firmware.DEFAULT_ROOT, self.versions[0], exit_mode="manual")
        self.assertTrue(result["auto"]["dial_requested"])
        self.assertIsNone(result["list"])
        self.assertTrue(result["skipped_reason"])

    def test_no_synthetic_sequence_reset_between_attempts(self):
        result = firmware.evaluate_pair(firmware.DEFAULT_ROOT, self.versions[0], exit_mode="manual",
                                        proxy=False)
        self.assertEqual(result["auto"]["outcome"], "missing-proxy")
        self.assertEqual(result["list"]["outcome"], "sequence-active")
        self.assertFalse(result["list"]["dial_requested"])

    def test_target_role_requested_before_failing_capability_check(self):
        result = firmware.evaluate(firmware.DEFAULT_ROOT, self.versions[1], exit_mode="lock",
                                   trigger="auto", initial_role_grade=0)
        self.assertEqual((result["role_requested"], result["role_selected"],
                          result["outcome"]), (2, None, "not-capable"))

    def test_ordinary_disconnect_stops_if_capability_is_already_down(self):
        for version in self.versions:
            with self.subTest(version=version):
                result = firmware.evaluate(firmware.DEFAULT_ROOT, version, exit_mode="manual",
                                           trigger="list", initial_cap6_connected=False)
                self.assertEqual(result["return_record"]["role2_grade"], 3)
                self.assertEqual(result["outcome"], "already-confirmed")
