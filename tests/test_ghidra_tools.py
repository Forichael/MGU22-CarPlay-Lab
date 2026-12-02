import json
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from tools.ghidra import run_mgu_ghidra as batch


class GhidraToolsTests(unittest.TestCase):
    def setUp(self):
        self.profile = batch.load_targets(batch.TARGETS)

    def test_target_profile_covers_both_elf_directories_and_required_anchors(self):
        self.assertEqual(self.profile["versions"], ["006_012_003", "007_022_010"])
        expected = {
            "elf": {"devicemanager", "carplay", "libNmeCarPlay.so", "GeniviBTService", "libbssservice.so"},
            "elf-net": {"sdip-connman", "connmand", "mdnsd", "wpa_supplicant", "libdns_sd.so.1",
                        "libconnman.proxy.dbus.so.3.2.3-2", "libconnman.stub.dbus.so.3.2.3-2"},
        }
        for directory, names in expected.items():
            self.assertEqual(names, {name for name, spec in self.profile["elfs"].items()
                                     if spec["directory"] == directory})
        self.assertEqual({"wifi", "mdns", "projection"},
                         {target["stack"] for spec in self.profile["elfs"].values()
                          for target in spec["targets"]})

        required = {
            "libNmeCarPlay.so": {"006_012_003": {"0xafdcc", "0xd6fcc", "0xd65a8", "0xd5b40"},
                                 "007_022_010": {"0xafeac", "0xd70ec", "0xd66c8", "0xd5c60"}},
            "devicemanager": {"006_012_003": {"0xef0560", "0x13749a8", "0x10c5930"},
                              "007_022_010": {"0xf18c28", "0x13aa11c", "0x10f0ca4"}},
        }
        for elf, by_version in required.items():
            for version, addresses in by_version.items():
                found = {anchor[version]["va"] for target in self.profile["elfs"][elf]["targets"]
                         for anchor in target.get("anchors", {}).values()}
                self.assertLessEqual(addresses, found, (elf, version))

    def test_all_firmware_sha256s(self):
        if not batch.FIRMWARE_ROOT.is_dir():
            self.skipTest(f"缺少固件目录 {batch.FIRMWARE_ROOT}")
        for elf, spec in self.profile["elfs"].items():
            for version in self.profile["versions"]:
                with self.subTest(elf=elf, version=version):
                    path = batch.FIRMWARE_ROOT / version / spec["directory"] / elf
                    self.assertEqual(batch.verified_digest(path, spec["sha256"][version]),
                                     spec["sha256"][version])

    def test_wrong_input_digest_fails_before_headless(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "mdnsd"
            path.write_bytes(b"not the pinned ELF")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                batch.verified_digest(path, "0" * 64)

    def test_headless_import_and_cached_process_arguments_are_distinct(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            source = directory / "devicemanager"
            output = directory / "dump.json"
            options = (directory, "project", source, output, batch.TARGETS, "007_022_010",
                       directory / "run.log", directory / "script.log")
            initial = batch.headless_command(*options, mode="import")
            cached = batch.headless_command(*options, mode="process")
        self.assertEqual(initial[0], "/opt/ghidra/support/analyzeHeadless")
        self.assertEqual(initial[initial.index("-import") + 1], str(source))
        self.assertEqual(initial[initial.index("-analysisTimeoutPerFile") + 1], "180")
        self.assertIn("-preScript", initial)
        self.assertEqual(cached[cached.index("-process") + 1], source.name)
        self.assertIn("-noanalysis", cached)
        self.assertNotIn("-import", cached)
        for command in (initial, cached):
            self.assertEqual(command[command.index("-log") + 1], str(options[-2]))
            self.assertEqual(command[command.index("-scriptlog") + 1], str(options[-1]))
            self.assertIn(str(output), command)

    def test_empty_cache_is_reimported_and_missing_completion_marker_preserves_export(self):
        version = "006_012_003"
        sha = "1" * 64
        spec = {"sha256": {version: sha}, "targets": [{"id": "fixture", "stack": "mdns",
                                                      "anchors": {"entry": {version: "0x100"}}}]}
        valid = {"schema_version": 1, "ghidra_version": "12.2", "elf": "fixture", "version": version,
                 "sha256": sha, "ghidra_image_base": "0x100000", "elf_image_base": "0x0",
                 "analysis_timed_out": False, "function_count": 1,
                 "functions": [{"name": "fixture", "entry_va": "0x100", "size": 4,
                                "body_sha256": "2" * 64, "callers": [], "callees": [], "strings": [],
                                "decompile_status": "ok", "decompiled_c": "void fixture(void) {}"}],
                 "targets": [{"id": "fixture", "stack": "mdns", "function_entries": ["0x100"],
                              "symbols": {}, "strings": {}, "anchors": {"entry": {"va": "0x100",
                                  "entry_va": "0x100", "expected_entry_va": None, "instruction": "ret"}}}]}

        def run(command, **_):
            if "-process" in command and attempts.call_count == 1:
                Path(command[command.index("-log") + 1]).write_text(
                    "Requested project program file(s) not found: fixture", encoding="utf-8")
                return CompletedProcess(command, 1)
            out_index = command.index("-postScript") + 3
            payload = valid if "-import" in command else {**valid, "functions": []}
            Path(command[out_index]).write_text(json.dumps(payload), encoding="utf-8")
            if "-import" in command:
                Path(command[command.index("-scriptlog") + 1]).write_text(batch.MARKER, encoding="utf-8")
            return CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as temp, patch.object(batch.subprocess, "run", side_effect=run) as attempts:
            work = Path(temp)
            (work / f"mgu22-{version}-fixture-{sha[:16]}.gpr").touch()
            source = work / "fixture"
            row, export = batch.run_elf(work, work / "out", batch.TARGETS, "first", version, source, spec, sha)
            self.assertEqual(row["status"], "ok")
            self.assertEqual(["process", "import"], [a["mode"] for a in row["attempts"]])
            self.assertEqual(export, valid)

            latest, output = batch.run_elf(work, work / "out", batch.TARGETS, "second", version, source, spec, sha)
            self.assertIsNone(output)
            self.assertEqual(latest["status"], "error")
            self.assertIn(batch.MARKER, latest["issues"][0])
            self.assertEqual(batch.read_export(work / "out" / row["export"], version, "fixture", spec), valid)

    def test_exports_when_present(self):
        files = list(batch.OUT.glob("*/*.json"))
        if not files:
            self.skipTest("尚无 Ghidra 反编译导出")
        for path in files:
            version, name = path.parent.name, path.stem
            with self.subTest(path=path):
                self.assertIn(version, self.profile["versions"])
                spec = self.profile["elfs"][name]
                export = batch.read_export(path, version, name, spec)
                self.assertGreater(export["function_count"], 0)
                self.assertTrue(any(fn["decompile_status"] == "ok" for fn in export["functions"]))

        summary_path = batch.OUT / "summary.json"
        self.assertTrue(summary_path.is_file())
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        self.assertEqual(summary["versions"], self.profile["versions"])
        for row in summary["elfs"]:
            name, version = row["elf"], row["version"]
            self.assertEqual(row["sha256"], self.profile["elfs"][name]["sha256"][version])
            if row.get("export"):
                path = batch.OUT / row["export"]
                export = batch.read_export(path, version, name, self.profile["elfs"][name])
                self.assertEqual(row["function_count"], export["function_count"])
        self.assertIsInstance(summary["differences"], dict)
