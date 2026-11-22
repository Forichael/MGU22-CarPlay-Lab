import os
import shutil
import unittest

from mgu_lab.choice223 import LAB, SCENARIOS, generate
from mgu_lab.captures import SOURCES
from mgu_lab.firmware import DIGESTS


class Choice223Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tshark = os.environ.get("MGU_TSHARK") or shutil.which("tshark") or r"D:\Program Files\Wireshark\tshark.exe"
        cls.report = generate(LAB.parent / "docs" / SOURCES["bt204"][0], tshark)

    def test_wire_intervention_with_fixed_paired_record_and_schedule(self):
        expected = [8452, 8470, 8475, 8478]
        wifi = self.report["source"]["common_wifi_observations"]
        self.assertEqual(sum(e["kind"] == "ctrl_ptr" for e in wifi), 5)
        self.assertEqual([e["frame"] for e in wifi if e["kind"] == "dhcp_ack"], [5628])
        for version in DIGESTS:
            for name in SCENARIOS:
                with self.subTest(version=version, case=name):
                    pair = self.report["versions"][version][name]
                    passive, ordinary = pair["passive"], pair["ordinary"]
                    self.assertEqual(ordinary["teardown"], passive["teardown"])
                    self.assertEqual(ordinary["wifi_fixture"], passive["wifi_fixture"])
                    self.assertEqual(ordinary["pre_air_dm_record"], passive["pre_air_dm_record"])
                    self.assertEqual(passive["air_frames"], [])
                    self.assertEqual(passive["ordinary_sdp_native"], [])
                    self.assertEqual(ordinary["air_frames"][0], 8310)
                    self.assertEqual(ordinary["air_frames"][-1], 8953)
                    self.assertEqual([p["frame"] for p in ordinary["ordinary_sdp_native"]], expected)
                    for p in ordinary["ordinary_sdp_native"]:
                        self.assertEqual([s["stage"] for s in p["trace"]],
                                         ["SdpServParseQuery", "SdpServHandleServiceSearchAttribReq",
                                          "SdpValidateQueryParms", "accepted-parameters"])
                    self.assertNotEqual(ordinary["ordinary_sdp_native"][1]["hex"],
                                        ordinary["ordinary_sdp_native"][2]["hex"])
                    self.assertEqual(ordinary["dm_elf_sha256"], DIGESTS[version])
                    for stage in ("automatic", "first_click"):
                        self.assertEqual(ordinary[stage], passive[stage])

    def test_absent_candidate_history_filter_role_filter_and_confirmed_click(self):
        for version in DIGESTS:
            for name, auto_expected, list_expected in (
                ("clean", ("dial-requested", 42, 42), None),
                ("clean-list", None, ("dial-requested", None, 42)),
                ("empty-list", ("no-candidate", None, None), ("dial-requested", None, 42)),
                ("history43", ("last-id-filtered", 42, None), ("dial-requested", None, 42)),
                ("role3", ("auto-filtered", 42, 42), ("already-confirmed", None, 42)),
            ):
                with self.subTest(version=version, case=name):
                    row = self.report["versions"][version][name]["ordinary"]
                    for stage, expected in (("automatic", auto_expected), ("first_click", list_expected)):
                        value = row[stage]
                        if expected is None:
                            self.assertIsNone(value)
                            continue
                        self.assertEqual((value["outcome"], value["candidate_id"], value["target_id"]), expected)
                        native = [s["stage"] for s in value["native"]]
                        self.assertEqual(value["dial_requested"], "CAPIWrapper.connect.proxyCall" in native)
                        if stage == "automatic":
                            self.assertEqual("nextDevice.takeNodeId" in native, expected[1] is not None)
                            self.assertEqual("reconnectSequence.lastIDFilter" in native, expected[1] is not None)
                        self.assertEqual("isEnableCapabilityNeeded.confirmed" in native,
                                         value["outcome"] in ("already-confirmed", "dial-requested"))

    def test_assumed_properties_reach_real_setter_and_distinct_dial_guards(self):
        for version, rows in self.report["sensitivity"].items():
            for name, cap, short, state, auto in (
                ("a2dp-up", 3, "0000110A", 1, "dial-requested"),
                ("a2dp-up-down", 3, "0000110A", 0, "dial-requested"),
                ("iap-up", 5, "00000000-DECA", 1, "cap5-connected"),
            ):
                with self.subTest(version=version, notification=name):
                    row = rows[name]
                    p = row["hypothetical_property"]
                    self.assertTrue(p["uuid"].startswith(short))
                    self.assertEqual((p["capability"], p["before"], p["after_up"], p["at_trigger"]),
                                     (cap, 0, 1, state))
                    self.assertEqual(p["mapped_role"], 5)
                    self.assertEqual(row["automatic"]["outcome"], auto)
                    self.assertEqual(row["first_click"] and row["first_click"]["outcome"],
                                     "sequence-active" if cap == 5 else None)
                    self.assertEqual(row["air_frames"], [])
                    self.assertTrue(all(s["instructions"] > 0 for s in p["native"]))


if __name__ == "__main__":
    unittest.main()
