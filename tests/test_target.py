import importlib.util
import unittest

from mgu_lab.firmware import DEFAULT_ROOT, DIGESTS


class AutoTargetTests(unittest.TestCase):
    def test_last_id_zero_matching_and_foreign_have_distinct_results(self):
        self.assertIsNotNone(importlib.util.find_spec("mgu_lab.target"), "需要原始固件的自动选机入口")
        from mgu_lab.target import select_target
        for version in DIGESTS:
            for last, selected in ((0, 42), (42, 42), (43, None)):
                with self.subTest(version=version, last=last):
                    result = select_target(DEFAULT_ROOT, version, last_id=last)
                    self.assertEqual(result["selected_id"], selected)
                    self.assertEqual(result["carplay_target"], selected == 42)
                    self.assertEqual(result["read_last_id"], last)
                    self.assertEqual(result["decision"], "next_device" if selected is None else "record_lookup")

    def test_last_device_restriction_applies_only_to_carplay_in_phase_one(self):
        from mgu_lab.target import select_target
        for phase, role, cp in ((2, True, True), (1, False, False)):
            result = select_target(DEFAULT_ROOT, "007_022_010", candidate_id=43, last_id=42,
                                   phase=phase, carplay_role=role)
            self.assertEqual(result["selected_id"], 43)
            self.assertEqual(result["carplay_target"], cp)

    def test_missing_candidate_and_reconnection_denial_precede_record_lookup(self):
        from mgu_lab.target import select_target
        for version in DIGESTS:
            for reason, values in (("no_candidate", {"candidate_id": 0, "last_id": 0}),
                                   ("reconnection_denied", {"reconnect_allowed": False})):
                with self.subTest(version=version, reason=reason):
                    result = select_target(DEFAULT_ROOT, version, **values)
                    self.assertIsNone(result["selected_id"])
                    self.assertEqual(result["decision"], reason)
                    self.assertFalse(result["carplay_target"])
