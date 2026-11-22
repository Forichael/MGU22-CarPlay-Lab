import importlib.util
import unittest

from mgu_lab.firmware import DEFAULT_ROOT, DIGESTS


class SearchExitTests(unittest.TestCase):
    def replay(self, v, queued=None):
        self.assertIsNotNone(importlib.util.find_spec("mgu_lab.search"), "缺少搜索结束的原生回放")
        from mgu_lab.search import exit_search
        return exit_search(DEFAULT_ROOT, v, queued)

    def test_empty_idle_does_not_target_a_phone(self):
        for v in DIGESTS:
            with self.subTest(version=v):
                data = self.replay(v)
                self.assertIsNone(data["request"])
                self.assertEqual(data["idle_notification"], {"event": 0, "device_id": 0, "role": 0})
                self.assertEqual(data["dispatch_delay"], 0)

    def test_retains_the_queued_target_and_role(self):
        for v in DIGESTS:
            for device, role in ((42, 2), (42, 9), (43, 2)):
                with self.subTest(version=v, device=device, role=role):
                    data = self.replay(v, (device, role))
                    self.assertEqual(data["outcome"], "queued_enable")
                    self.assertEqual(data["request"], {"device_id": device, "role": role})
