import unittest

from mgu_lab.btservice import STACK_PROFILES
from mgu_lab.release225 import A, B, DEVICE, OK, SERVICE, SERVICE_REASON, cases, static_callers


def messages(step, kind="event"):
    return [s["message"] for s in step["sites"] if s["stage"] == "router_submit" and s["message"]["kind"] == kind]


class Release225(unittest.TestCase):
    def test_same_vm_slot_lifecycle(self):
        remote = "BSS_DISCONNECT_REASON_REMOTE_TERMINATION"
        local = "BSS_DISCONNECT_REASON_LOCAL_TERMINATION"
        for version in STACK_PROFILES:
            with self.subTest(version=version):
                rows = {r["name"]: r["steps"] for r in cases(version)}
                expected_callers = {"CallServiceConnectedCB", "CallServiceDisconnectedCB", "BDMEventCB"}
                for refs in static_callers(version).values():
                    self.assertEqual({r["caller"] for r in refs}, expected_callers)
                for key, reason in (("last_service", remote), ("remote_vs_local", local)):
                    stored, closed = rows[key][:2]
                    self.assertEqual(messages(stored), [])
                    self.assertEqual(stored["after"], [{"index":0, "address":A, "reason":reason}])
                    self.assertEqual(closed["before"], stored["after"])
                    service, device = messages(closed)
                    self.assertEqual((service["name"], device["name"]), (SERVICE, DEVICE))
                    self.assertNotEqual(service["destination"], device["destination"])
                    self.assertEqual(service["fields"]["reason"], SERVICE_REASON)
                    self.assertEqual(device["fields"], {"address":A, "reason":reason})
                    self.assertEqual(closed["after"], [])
                    self.assertIn("ME_FindRemoteDeviceP", [s["function"] for s in closed["trace"]])
                    self.assertEqual([s["value"] for s in closed["sites"] if s["stage"] == "bdm_write_result"], [1])
                self.assertEqual(messages(rows["last_service"][2]), [])
                for key, address in (("same_address_two_services", A), ("other_address", B)):
                    first, last = rows[key][1:]
                    self.assertEqual([m["fields"]["address"] for m in messages(first)], [address])
                    self.assertEqual(first["before"], first["after"])
                    self.assertEqual([m["name"] for m in messages(last)], [SERVICE, DEVICE])
                self.assertEqual([m["name"] for m in messages(rows["service_without_acl"][0])], [SERVICE])
                self.assertEqual(messages(rows["busy_then_last"][1]), [])
                self.assertEqual(rows["busy_then_last"][1]["after"], rows["busy_then_last"][0]["after"])
                first, again, last, immediate = rows["duplicate_acl_before_close"]
                self.assertEqual([s["reason"] for s in again["after"]], [remote, local])
                self.assertEqual(messages(last)[-1]["fields"]["reason"], local)
                self.assertEqual(last["after"], first["after"])
                self.assertEqual(messages(immediate)[0]["fields"]["reason"], local)
                self.assertEqual(immediate["after"], [])
                no_receiver = rows["no_device_subscriber"][1]
                self.assertEqual([m["name"] for m in messages(no_receiver)], [SERVICE])
                self.assertEqual(no_receiver["after"], [])
                replied = rows["service_command_and_unsolicited_acl"][1]
                self.assertEqual([s["message"]["name"] for s in replied["sites"] if s["stage"] == "router_submit"],
                                 [SERVICE, "pending_service_command", "service_callback_ack", DEVICE])
                self.assertEqual(messages(replied, "response")[0]["fields"],
                                 {"address":A, "service":"SPP", "reason":SERVICE_REASON, "error":OK})
                self.assertEqual([m["name"] for m in messages(rows["connect_failed"][1])], [DEVICE])
                self.assertEqual(rows["connect_failed"][1]["after"], [])
                self.assertEqual(messages(rows["connect_ok"][1]), [])
                self.assertTrue(rows["connect_ok"][1]["after"])
                _, retained, immediate = rows["controller_record_still_present"]
                self.assertEqual([s["value"] for s in retained["sites"] if s["stage"] == "bdm_write_result"], [0])
                self.assertEqual(retained["after"], retained["before"])
                self.assertEqual(immediate["after"], [])
