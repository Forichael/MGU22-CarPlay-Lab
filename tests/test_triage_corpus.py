import os
import unittest
from pathlib import Path

from mgu_lab.triage import analyze
from mgu_lab.triage.corpus import CHECKS, corpus_paths


PATHS = corpus_paths(Path(os.environ.get("MGU_DOCS_ROOT", r"K:\code\docs")),
                     os.environ.get("MGU_TRIAGE_V7_BUNDLE"))


class TriageCorpusTest(unittest.TestCase):
    def _check(self, name):
        path = PATHS[name]
        if not path.exists():
            self.skipTest(f"样本不存在：{path}")
        CHECKS[name](analyze(path))

    def test_204_return_and_entry_deduplication(self):
        self._check("204")

    def test_iphone_old_port_recovery(self):
        self._check("iphone")

    def test_191_control_and_airplay_close(self):
        self._check("191")

    def test_595_app_only(self):
        self._check("595")

    def test_141_hci_and_app_coverage(self):
        self._check("141")

    def test_v7_bundle(self):
        self._check("v7")


if __name__ == "__main__":
    unittest.main()
