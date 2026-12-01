import hashlib
import subprocess
import unittest
from http.client import HTTPConnection, RemoteDisconnected
from pathlib import Path
from tempfile import TemporaryDirectory

from mgu_lab.control import RECEIVER_ID
from mgu_lab.phone import _cached_jar, production_phone


WORKSPACE = Path(__file__).resolve().parents[2]
APPS = {"145a": WORKSPACE / "HyperCarBridge-145A", "mainline": WORKSPACE / "HyperCarBridge"}
CLASSES = {
    "control": "net/CarPlayCtrlAdvertiser",
    "mailbox": "net/CtrlInvitationMailbox",
    "iap2": "iap2/Iap2SenderSession",
    "trust": "iap2/MfiAccessoryTrust",
    "link_engine": "iap2/Iap2LinkEngine",
    "airplay_dns_records": "net/AirplayDnsRecords",
}


class PhoneTracks(unittest.TestCase):
    def test_local_jar_selection_uses_numeric_versions_and_ignores_sources(self):
        with TemporaryDirectory() as tmp:
            cache = Path(tmp)
            group, artifact = "org.jetbrains.kotlin", "kotlin-stdlib"
            for version, suffix in (("1.9.24", ""), ("1.10.0-RC", ""), ("1.10.0", ""), ("2.0.0", "-sources")):
                jar = cache / group / artifact / version / "hash" / f"{artifact}-{version}{suffix}.jar"
                jar.parent.mkdir(parents=True)
                jar.touch()
            self.assertEqual("kotlin-stdlib-1.10.0.jar", _cached_jar(cache, group, artifact).name)

    def test_auto_selects_profiles_and_records_loaded_class_hashes(self):
        for profile, repo in APPS.items():
            with self.subTest(profile=profile), production_phone(repo) as (_, manifest):
                git = ["git", "--no-optional-locks", "-C", str(repo)]
                head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
                dirty = bool(subprocess.check_output([*git, "status", "--porcelain"]).strip())
                self.assertEqual(str(repo.resolve()), manifest["app_repo"])
                self.assertEqual(profile, manifest["app_profile"])
                self.assertEqual(head, manifest["git_head"])
                self.assertIs(dirty, manifest["git_dirty"])
                self.assertEqual("shipping_trust_anchor" if profile == "145a" else "compat_passthrough",
                                 manifest["mfi_trust_mode"])

                classes = repo / "app/build/tmp/kotlin-classes/debug/io/github/hypercar"
                for key, name in CLASSES.items():
                    path = classes / f"{name}.class"
                    if key != "trust" or profile == "145a":
                        self.assertTrue(path.is_file(), path)
                    digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
                    self.assertEqual(digest, manifest["class_sha256"][key], name)

                samples = manifest["historical_bluetooth_samples"]
                if profile == "145a":
                    self.assertGreater(samples["identifications"], 0)
                    self.assertGreater(samples["verified_proofs"], 0)
                else:
                    self.assertEqual("mainline_self_check", samples["mode"])
                    self.assertEqual(0, samples["verified_proofs"])

    def test_mainline_claims_fresh_invitation_and_rejects_stale_ticket(self):
        with production_phone(APPS["mainline"], profile="mainline", check_samples=False) as (phone, manifest):
            self.assertEqual("skipped", manifest["historical_bluetooth_samples"]["mode"])
            self.assertEqual("connection_id", manifest["claimed_receiver_source"])

            for stale in (False, True):
                with self.subTest(stale=stale):
                    client = HTTPConnection("127.0.0.1", phone.open(stale=stale), timeout=4)
                    try:
                        client.request("GET", "/ctrl-int/1/connect",
                                       headers={"AirPlay-Receiver-Device-ID": str(RECEIVER_ID)})
                        if stale:
                            with self.assertRaises((RemoteDisconnected, ConnectionResetError)):
                                client.getresponse()
                        else:
                            with client.getresponse() as response:
                                self.assertEqual(200, response.status)
                                self.assertEqual(b"", response.read())
                    finally:
                        client.close()
                    self.assertEqual({"tcp_accepted": 1, "invitation_callbacks": int(not stale),
                                      "mailbox_receipts": int(not stale), "claimed_receiver": None if stale else 1},
                                     phone.finish())

    def test_mainline_iap2_good_and_corrupt_proofs_reach_wifi(self):
        fields = ("identification_1d02", "authentication_aa05", "wifi_request_5702", "wifi_credentials_received")
        with production_phone(APPS["mainline"], profile="mainline", check_samples=False) as (phone, _):
            for valid_proof in (True, False):
                with self.subTest(valid_proof=valid_proof):
                    observed = phone.bluetooth(valid_proof)
                    self.assertEqual((1, 1, 1, 1), tuple(observed[name] for name in fields))
