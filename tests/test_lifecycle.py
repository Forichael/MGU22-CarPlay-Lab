import unittest

from mgu_lab.firmware import DEFAULT_ROOT, DIGESTS
from mgu_lab.lifecycle import SCENARIOS, run_case
from mgu_lab.projection import session_report


def event(row, name, index=0):
    return [item for item in row["events"] if item["input"] == name][index]


class LifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = {v: {name: run_case(v, name) for name in SCENARIOS} for v in DIGESTS}

    def test_normal_projection_and_per_event_continuity(self):
        for version, rows in self.results.items():
            for name, row in rows.items():
                with self.subTest(version=version, case=name):
                    initial = row["initial_record"]
                    self.assertEqual((initial["role2_grade"], initial["cap5_connected"],
                                      initial["cap6_connected"]), (3, True, True))
                    self.assertIn("setFunctionStatus.write",
                                  [s["stage"] for s in event(row, "establish-normal-projection")["steps"]])
                    for prior, current in zip(row["events"], row["events"][1:]):
                        self.assertEqual(prior["after"], current["before"])
                    for item in row["events"]:
                        for step in item["steps"]:
                            self.assertGreater(step["instructions"], 0)
                            self.assertTrue(step["end_pc"].startswith("0x"))
                    hci = event(row, "hci")
                    self.assertEqual(hci["before"], hci["after"])
                    self.assertEqual(hci["steps"], [])

    def test_single_change_disconnect_completion_timing(self):
        for v, rows in self.results.items():
            for name, auto, clicked, end_grade in (
                ("lock-complete", "dial-requested", None, 1),
                ("lock-ack-after-auto", "auto-filtered", "dial-requested", 1),
                ("lock-ack-after-click", "auto-filtered", "already-confirmed", 1),
                ("lock-ack-missing", "auto-filtered", "already-confirmed", 3),
                ("lock-ack-in-idle", "auto-filtered", "already-confirmed", 3),
                ("lock-ack-before-property", "auto-filtered", "already-confirmed", 3),
                ("lock-second-ack", "dial-requested", None, 1),
            ):
                with self.subTest(version=v, case=name):
                    r = rows[name]
                    self.assertEqual(r["automatic"]["outcome"], auto)
                    self.assertEqual(r["first_click"] and r["first_click"]["outcome"], clicked)
                    self.assertEqual(r["final_record"]["role2_grade"], end_grade)
                    self.assertEqual(r["requested_disconnects"], 2 if name in
                                     ("lock-second-ack", "lock-ack-before-property") else 1)
                    ack = [e for e in r["events"] if e["input"] == "ack"]
                    self.assertEqual(r["outstanding_commands"], r["requested_disconnects"] - len(ack))
                    for e in ack:
                        self.assertEqual(e["arguments"], {"captured_id": 42, "command_result": 0})
                        self.assertIn("disconnectCallback.successGuard", [s["stage"] for s in e["steps"]])

    def test_realistic_early_bt_exit_and_finalize_counterexamples(self):
        for v, rows in self.results.items():
            for suffix, at_end, auto, first in (
                ("complete", 1, "dial-requested", None),
                ("no-finalize", 3, "auto-filtered", "already-confirmed"),
                ("late-finalize", 1, "auto-filtered", "already-confirmed"),
                ("property-delayed", 3, "auto-filtered", "already-confirmed"),
            ):
                with self.subTest(version=v, case=suffix):
                    row = rows["bt-exit-before-lock-" + suffix]
                    during_media = event(row, "media-live")["after"]
                    self.assertEqual(during_media["role2_grade"], 3)
                    self.assertEqual(during_media["cap5_connected"], suffix == "property-delayed")
                    self.assertEqual(row["requested_disconnects"], int(suffix == "property-delayed"))
                    self.assertEqual(row["final_record"]["role2_grade"], at_end)
                    self.assertEqual(row["automatic"]["outcome"], auto)
                    self.assertEqual(row["first_click"] and row["first_click"]["outcome"], first)

    def test_sender_and_receiver_use_identical_proxy_arguments(self):
        for version, rows in self.results.items():
            for name, expected_result in (("manual-list-only", 5), ("lock-complete", 3)):
                with self.subTest(version=version, case=name):
                    incoming = event(rows[name], "finalize")
                    sender = incoming["sender"]
                    self.assertEqual(sender["proxy_arguments"], incoming["arguments"])
                    self.assertEqual(incoming["arguments"], dict(id=42, handler=25, role=2,
                                                                result=expected_result))
                    self.assertEqual(sender["active_id_after_cleanup"], 0)
                    self.assertTrue(all(step["instructions"] for step in sender["steps"]))
                    forwarded = next(s for s in incoming["steps"] if s["stage"] == "connectionStatus.forwardResult")
                    self.assertEqual((forwarded["device_id"], forwarded["role"], forwarded["result"]),
                                     (42, 2, expected_result))
            with self.subTest(version=version):
                self.assertEqual(session_report(DEFAULT_ROOT, version, 0, False)["proxy_arguments"], None)
                self.assertEqual(session_report(DEFAULT_ROOT, version, 0x1234, True, 26)["proxy_arguments"],
                                 dict(id=0x1234, handler=26, role=2, result=5))

    def test_same_last_id_writer_and_distinct_list_target(self):
        for v, rows in self.results.items():
            with self.subTest(version=v):
                for name in ("manual-prior-43", "lock-prior-43"):
                    self.assertEqual(event(rows[name], "history43")["after"]["last_id"], 43)
                self.assertEqual(rows["manual-prior-43"]["automatic"]["record"]["last_id"], 42)
                other = rows["lock-prior-43"]
                self.assertEqual(other["automatic"]["outcome"], "last-id-filtered")
                self.assertIsNone(other["automatic"]["target_id"])
                self.assertEqual(other["first_click"]["target_id"], 42)
                self.assertEqual(other["first_click"]["outcome"], "dial-requested")
                direct = rows["manual-list-only"]
                self.assertIsNone(direct["automatic"])
                self.assertEqual(direct["first_click"]["outcome"], "dial-requested")

    def test_bt_exit_then_media_fin_both_completions_with_only_idle_moved(self):
        for version, rows in self.results.items():
            with self.subTest(version=version):
                early_idle = rows["bt-exit-before-lock-idle-before-ack"]
                late_idle = rows["bt-exit-before-lock-idle-after-ack"]
                inputs = lambda row: [e["input"] for e in row["events"] if e["input"] != "idle"]
                self.assertEqual(inputs(early_idle), inputs(late_idle))
                for row in (early_idle, late_idle):
                    self.assertTrue(event(row, "media-close")["after"]["cap5_connected"])
                    self.assertEqual(row["outstanding_commands"], 0)
                    self.assertEqual(row["requested_disconnects"], 1)
                self.assertEqual(early_idle["automatic"]["outcome"], "auto-filtered")
                self.assertEqual(early_idle["first_click"]["outcome"], "already-confirmed")
                self.assertEqual(late_idle["automatic"]["outcome"], "dial-requested")
                self.assertIsNone(late_idle["first_click"])
