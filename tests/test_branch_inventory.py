import subprocess
import unittest
from pathlib import Path

from tree_sitter import Language, Parser
import tree_sitter_rust
import tree_sitter_python

from tools.branch_inventory import (
    APP_REPO, OUTCOMES, REV, ROOT, app_sources, archive_ref, find_kotlin_lib, kotlin_sites,
    lab_sources, parse_tree, protocol_matrix,
)


class BranchInventory(unittest.TestCase):
    def test_rust_nested_cfg_test_is_separate_and_quoted_if_is_data(self):
        source = b'''
fn live(x: bool, y: bool) -> bool { let _ = "if test"; x && y }
#[cfg(test)]
mod checks { fn example(x: bool) -> bool { if x { return true; } false } }
'''
        parser = Parser(Language(tree_sitter_rust.language()))
        sites, errors = parse_tree(parser, source, "rust", "production")
        self.assertEqual([], errors)
        self.assertEqual([("&&", "live", "production"), ("if", "checks.example", "test"),
                          ("return", "checks.example", "test")],
                         [(b["kind"], b["owner"], b.get("scope", "production")) for b in sites])
        self.assertTrue(all(OUTCOMES[b["kind"]] for b in sites))

    def test_python_comment_comprehension_and_both_same_line_sites(self):
        parser = Parser(Language(tree_sitter_python.language()))
        sites, errors = parse_tree(parser, b"def a(xs):\n    return [x for x in xs if x and x.y] # if noisy\n", "python", "lab_runtime")
        self.assertEqual([], errors)
        self.assertEqual({"return", "for_in_clause", "if_clause", "and"}, {s["kind"] for s in sites})
        self.assertEqual({2}, {s["line"] for s in sites})
        self.assertEqual(len(sites), len({s["column"] for s in sites}))
        self.assertTrue(all(s["owner"] == "a" for s in sites))

    def test_kotlin_uses_psi_and_returns_when_labels_without_lambda_arrows(self):
        import shutil
        from os import name
        java = Path.home() / ".local/lib/jdk-17/bin" / ("java.exe" if name == "nt" else "java")
        parser = find_kotlin_lib()
        self.assertIsNotNone(parser)
        sources = {"T.kt": b'fun choose(a: Int?) = when (a) {\n  null -> 0\n  else -> a.let { x -> if (x > 0 && x < 8) x else -1 }\n}\n'}
        sites, errors = kotlin_sites(sources, parser, str(java) if java.is_file() else shutil.which("java"))["T.kt"]
        self.assertEqual([], errors)
        self.assertEqual(["when", "when.arm", "when.else", "if", "&&"], [s["kind"] for s in sites])
        self.assertEqual(["null", "else"], [s["snippet"] for s in sites[1:3]])
        self.assertEqual("x > 0 && x < 8", sites[3]["snippet"])

    def test_matrix_source_anchors_and_absence_owners_are_verified(self):
        self.assertEqual(APP_REPO, ROOT.parent / "AnyCar")
        sources = app_sources(APP_REPO)
        path = "rust-core/src/airplay.rs"
        self.assertEqual(sources[path], subprocess.check_output(["git", "-C", APP_REPO, "show", f"{REV}:{path}"]))
        rows = protocol_matrix({"app": sources, "lab": lab_sources()})
        by_id = {r["id"]: r for r in rows}
        self.assertEqual("app", by_id["wifi_unsupported"]["gap_owner"])
        self.assertEqual("lab", by_id["os_pair"]["gap_owner"])
        self.assertEqual("vehicle", by_id["car_delivery"]["gap_owner"])
        self.assertEqual("evidence", by_id["wifi"]["gap_owner"])
        self.assertTrue(all(r["anchors"] for r in rows))
        self.assertEqual("stale_network_ticket", by_id["invite"]["archive"]["value"]["case"])
        self.assertEqual(40, len(REV))
        with self.assertRaises(ValueError):
            archive_ref("test/rows/@duplicate", {"test": ("x", {"rows": [{"case": "duplicate"}] * 2})})
