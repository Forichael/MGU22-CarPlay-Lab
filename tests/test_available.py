import os
import unittest
from pathlib import Path
from mgu_lab.available import resolve
from mgu_lab.available import send_result

ROOT = Path(os.getenv("MGU_FIRMWARE_ROOT", Path(__file__).resolve().parents[2] / "carplay-research/firmware-analysis/20261120-psdz-ivi"))


class DeviceLookup(unittest.TestCase):
    def test_only_failed_submission_schedules_retry(self):
        for version in ("007_022_010", "006_012_003"):
            failure = send_result(ROOT, version, False)
            self.assertEqual((failure["retry_delay_ms"], failure["selection_cleared"]), (200, True))
            self.assertIsNone(send_result(ROOT, version, True)["retry_delay_ms"])

    def test_collision_does_not_let_another_phone_receive_invitation(self):
        records = [("other-bt-key", "other"), ("lab-bt-key", "sender")]
        for version in ("007_022_010", "006_012_003"):
            found = resolve(ROOT, version, "lab-bt-key", records)
            self.assertEqual(found["service"], "sender")
            self.assertEqual(found["key_comparisons"], 2)
            for table in (records[:1], []):
                missing = resolve(ROOT, version, "lab-bt-key", table)
                self.assertIsNone(missing["service"])
