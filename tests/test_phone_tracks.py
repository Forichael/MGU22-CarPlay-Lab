import hashlib
import subprocess
import unittest
from http.client import HTTPConnection, RemoteDisconnected
from pathlib import Path
from tempfile import TemporaryDirectory

from mgu_lab.captures import identification_body
from mgu_lab.control import RECEIVER_ID
from mgu_lab.phone import _cached_jar, _class_hashes, _mainline_identification, production_phone


WORKSPACE = Path(__file__).resolve().parents[2]
APPS = {"145a": WORKSPACE / "HyperCarBridge-145A", "mainline": WORKSPACE / "AnyCar"}
CLASSES = {
    "control": "net/CarPlayCtrlAdvertiser",
    "mailbox": "net/CtrlInvitationMailbox",
    "iap2": "iap2/Iap2SenderSession",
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

    def test_class_hashes_never_cross_profiles(self):
        with TemporaryDirectory() as tmp:
            for package in ("com/forichael/anycar", "io/github/hypercar"):
                binary = Path(tmp) / package / "iap2/Iap2SenderSession.class"
                binary.parent.mkdir(parents=True)
                binary.write_bytes(package.encode())
            for profile, package in (("mainline", "com/forichael/anycar"), ("145a", "io/github/hypercar")):
                self.assertEqual(_class_hashes([Path(tmp)], profile)["iap2"],
                                 hashlib.sha256(package.encode()).hexdigest())

    def test_mainline_tsv_override_uses_only_v2(self):
        with TemporaryDirectory() as tmp:
            tsv = Path(tmp) / "ident.tsv"
            tsv.write_text("a\t1\t01\nb\t2\t02ff\n", encoding="ascii")
            self.assertEqual(_mainline_identification(tsv, None), b"\x02\xff")
            tsv.write_text("a\t1\t01\n", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "v2"):
                _mainline_identification(tsv, None)

    def test_identification_frame_rejects_truncation_corruption_and_wrong_message(self):
        body = bytes.fromhex("0005000000")

        def frame(message):
            header = bytes.fromhex("ff5a001540030201")
            data = bytes.fromhex("4040000b") + message + body
            return header + bytes([-sum(header) % 256]) + data + bytes([-sum(data) % 256])

        good = frame(b"\x1d\x01")
        self.assertEqual(identification_body(good), body)
        for bad in (good[:-1], good[:-1] + bytes([good[-1] ^ 1]), frame(b"\x1d\x02")):
            with self.assertRaisesRegex(ValueError, "0x1D01"):
                identification_body(bad)

    def check_loaded_classes(self, profile, package, verifier):
        repo = APPS[profile]
        with production_phone(repo) as (_, manifest):
            git = ["git", "--no-optional-locks", "-C", str(repo)]
            head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
            dirty = bool(subprocess.check_output([*git, "status", "--porcelain"]).strip())
            self.assertEqual(str(repo.resolve()), manifest["app_repo"])
            self.assertEqual(profile, manifest["app_profile"])
            self.assertEqual(head, manifest["git_head"])
            self.assertIs(dirty, manifest["git_dirty"])
            classes = repo / "app/build/tmp/kotlin-classes/debug" / package
            for key, name in {**CLASSES, "trust": verifier}.items():
                path = classes / f"{name}.class"
                self.assertTrue(path.is_file(), path)
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), manifest["class_sha256"][key], name)
            return manifest

    def test_mainline_auto_selects_anycar_and_records_loaded_class_hashes(self):
        manifest = self.check_loaded_classes("mainline", "com/forichael/anycar", "iap2/Mfi3AccessoryVerifier")
        for jar in manifest["classpath_jars"]:
            self.assertFalse(jar.startswith(("junit-", "hamcrest-", "dnsjava-", "slf4j-")), jar)
        self.assertEqual("compat_passthrough", manifest["mfi_trust_mode"])
        samples = manifest["historical_bluetooth_samples"]
        self.assertEqual("mainline_self_check", samples["mode"])
        self.assertEqual(0, samples["verified_proofs"])

    @unittest.skipUnless(APPS["145a"].is_dir(), "未提供独立的 145A 历史工作树")
    def test_145a_auto_selects_baseline_and_verifies_proofs(self):
        manifest = self.check_loaded_classes("145a", "io/github/hypercar", "iap2/MfiAccessoryTrust")
        self.assertEqual("shipping_trust_anchor", manifest["mfi_trust_mode"])
        samples = manifest["historical_bluetooth_samples"]
        self.assertGreater(samples["identifications"], 0)
        self.assertGreater(samples["verified_proofs"], 0)

    def test_mainline_claims_fresh_invitation_and_rejects_stale_ticket(self):
        with production_phone(APPS["mainline"], profile="mainline", check_samples=False,
                              identification_path=WORKSPACE / "missing-ident.tsv") as (phone, manifest):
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
