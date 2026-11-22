import os
import unittest
from pathlib import Path
from mgu_lab.scenarios import Visit, run_visit

ROOT = Path(os.getenv("MGU_FIRMWARE_ROOT", Path(__file__).resolve().parents[2] / "carplay-research/firmware-analysis/20261120-psdz-ivi"))


class Causality(unittest.TestCase):
    def test_cafe_and_invitation_are_separate_decisions(self):
        for case, expected in [
            (Visit("manual", "list"), (1, 200)),
            (Visit("lock", "list"), (0, None)),
            (Visit("lock", "list", callback="idle"), (1, 200)),
            (Visit("manual", "auto", service=False), (1, None)),
            (Visit("manual", "list", key_matches=False), (1, None)),
            (Visit("lock", "auto", independent_wifi_request=True), (0, 200)),
        ]:
            with self.subTest(case=case):
                result = run_visit(ROOT, "007_022_010", case)
                self.assertEqual((result["bluetooth"]["cafe_queries"],
                                  result["control"]["http_status"]), expected)
