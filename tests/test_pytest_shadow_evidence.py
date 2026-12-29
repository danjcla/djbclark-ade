"""Report-only CI shadow evidence contract and its CLI boundary."""
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / ".github/scripts/pytest-shadow-evidence.py"
SPEC = importlib.util.spec_from_file_location("shadow_evidence", SCRIPT)
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)


def records():
    identity = {
        "event": "pull_request", "tested_sha": "1" * 40, "pr_head_sha": "2" * 40,
        "pr_base_sha": "3" * 40, "push_before_sha": None, "pr_number": 1268,
        "run_id": 123, "run_attempt": 1, "selector_version": "sha256-" + "a" * 64,
    }
    selected = "tests/test_skills.py::test_vm[private-parameter]"
    excluded = "tests/test_elsewhere.py::test_elsewhere"
    return (
        {"schema": 1, "identity": identity.copy(), "plan": "select", "selected": [selected],
         "exclusions": {"outside-family": 1}},
        {"schema": 1, "identity": identity.copy(), "session_complete": True, "pytest_exit": 0,
         "collected": 2, "results": [[selected, "passed"], [excluded, "passed"]]},
    )


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.prediction, self.outcome = records()

    def expect_unknown(self, reason):
        self.assertEqual(evidence.compare(self.prediction, self.outcome),
                         {"schema": 1, "status": "unknown", "reason": reason})

    def test_distinct_merge_and_submitted_head(self):
        result = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(result["status"], "match")
        self.assertNotEqual(result["identity"]["tested_sha"], result["identity"]["pr_head_sha"])
        self.assertNotIn("private-parameter", json.dumps(result))
        self.assertEqual(result["selected_sha256"], [evidence.digest(self.prediction["selected"][0])])

    def test_missed_failure(self):
        self.outcome["pytest_exit"] = 1
        self.outcome["results"][1][1] = "error"
        result = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(result["status"], "miss")
        self.assertEqual(result["counts"]["missed"], 1)
        self.assertEqual(result["missed_sha256_sample"], [evidence.digest(self.outcome["results"][1][0])])

    def test_same_head_changed_base_or_tested_tree(self):
        for key in ("pr_base_sha", "tested_sha"):
            with self.subTest(key=key):
                self.outcome["identity"] = self.prediction["identity"].copy()
                self.outcome["identity"][key] = "4" * 40
                self.expect_unknown("provenance-mismatch")

    def test_stale_attempt_run_or_selector(self):
        for key, value in [("run_attempt", 2), ("run_id", 124), ("selector_version", "sha256-" + "b" * 64)]:
            with self.subTest(key=key):
                self.outcome["identity"] = self.prediction["identity"].copy()
                self.outcome["identity"][key] = value
                self.expect_unknown("provenance-mismatch")

    def test_partial_even_with_matching_provenance(self):
        self.outcome["session_complete"] = False
        self.expect_unknown("incomplete-session")
        self.outcome["session_complete"] = True
        self.outcome["results"].pop()
        self.expect_unknown("incomplete-results")

    def test_cancelled_or_inconsistent_exit(self):
        self.outcome["pytest_exit"] = 2
        self.expect_unknown("ineligible-pytest-exit")
        self.outcome["pytest_exit"] = 1
        self.expect_unknown("inconsistent-pytest-exit")

    def test_bad_exclusions_and_invalid_selection(self):
        self.prediction["exclusions"]["outside-family"] = 2
        self.expect_unknown("inconsistent-exclusions")
        self.prediction["selected"] = ["a" * (evidence.MAX_NODE_ID + 1)]
        self.expect_unknown("invalid-node-id")
        self.prediction["selected"] = ["some-other-test"]
        self.prediction["exclusions"]["outside-family"] = 1
        self.expect_unknown("selection-not-collected")

    def test_full_or_unexecuted_selection_does_not_count(self):
        self.outcome["results"][0][1] = "skipped"
        self.expect_unknown("selection-all-skipped")
        self.prediction["selected"].append(self.outcome["results"][1][0])
        self.prediction["exclusions"] = {}
        self.expect_unknown("no-omitted-tests")

    def test_duplicates_do_not_supply_coverage(self):
        self.outcome["results"][1] = self.outcome["results"][0].copy()
        self.expect_unknown("duplicate-outcome")

    def test_unknown_full_plan(self):
        self.prediction["plan"] = "full"
        self.expect_unknown("full-plan")

    def test_push_has_own_base_and_cannot_increment_pr_gate(self):
        for item in (self.prediction, self.outcome):
            item["identity"].update(event="push", pr_number=None, pr_head_sha=None, pr_base_sha=None,
                                    push_before_sha="4" * 40)
        result = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(result["status"], "match")
        self.assertEqual(evidence.summarize([result])["eligible_heads"], 0)
        for bad in ("0" * 40, None, ""):
            self.prediction["identity"]["push_before_sha"] = bad
            self.expect_unknown("missing-comparison-base")

    def test_reruns_and_changed_base_do_not_inflate_gate_and_miss_is_sticky(self):
        first = evidence.compare(self.prediction, self.outcome)
        for item in (self.prediction, self.outcome):
            item["identity"].update(pr_base_sha="4" * 40, tested_sha="5" * 40, run_attempt=2)
        self.outcome["results"][1][1] = "failed"
        self.outcome["pytest_exit"] = 1
        second = evidence.compare(self.prediction, self.outcome)
        self.outcome["session_complete"] = False
        unknown = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(evidence.summarize([first, first, second, unknown]), {
            "eligible_heads": 1, "distinct_prs": 1, "matched_heads": 0, "heads_with_misses": 1})

    def test_conflicting_attempt_requires_investigation(self):
        first = evidence.compare(self.prediction, self.outcome)
        second = copy.deepcopy(first)
        second["identity"]["tested_sha"] = "8" * 40
        with self.assertRaisesRegex(evidence.EvidenceError, "conflicting-attempt"):
            evidence.summarize([first, second])

    def test_cli_missing_and_duplicate_json_stay_sanitized(self):
        with tempfile.TemporaryDirectory() as temp:
            prediction, outcome = Path(temp, "private-prediction"), Path(temp, "private-outcome")
            prediction.write_text(json.dumps(self.prediction), encoding="utf-8")
            args = [sys.executable, str(SCRIPT), str(prediction), str(outcome)]
            self.assertEqual(json.loads(subprocess.check_output(args))["reason"], "unreadable-input")
            outcome.write_text('{"sensitive-field": 1, "sensitive-field": 2}', encoding="utf-8")
            result = subprocess.check_output(args, text=True)
            self.assertNotIn("sensitive", result)
            self.assertEqual(json.loads(result)["reason"], "duplicate-json-key")


def _join(*parts):
    return "".join(parts)


class InputGuardTests(unittest.TestCase):
    def test_validate_path_rejects_invalid_and_traversal_inputs(self):
        bad_paths = (
            "",
            ".",
            "..",
            "../secret.json",
            "dir/../secret.json",
            "dir\\..\\secret.json",
            "-flag",
            "--flag",
            "a\x00b.json",
            "a\x1bb.json",
            "a\x85b.json",
            "a\u202eb.json",
            "a\u2028b.json",
            "a\ud800b.json",
            "a" * (evidence.MAX_PATH_LEN + 1),
            b"bytes.json",
            123,
        )
        for bad in bad_paths:
            with self.subTest(bad_type=type(bad).__name__, bad_len=len(bad) if hasattr(bad, "__len__") else 0):
                with self.assertRaisesRegex(evidence.EvidenceError, "invalid-input-path"):
                    evidence.validate_path(bad)
        self.assertEqual(evidence.validate_path("prediction.json"), Path("prediction.json"))

    def test_read_input_rejects_symlink_hardlink_fifo_dir_and_oversized(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            regular = root / "regular.json"
            regular.write_text('{"ok": true}', encoding="utf-8")
            self.assertEqual(evidence.read_input(regular), {"ok": True})

            symlink = root / "sym.json"
            symlink.symlink_to(regular)
            with self.assertRaises(OSError):
                evidence.read_input(symlink)

            hardlink = root / "hl.json"
            import os
            os.link(regular, hardlink)
            try:
                with self.assertRaisesRegex(evidence.EvidenceError, "unreadable-input"):
                    evidence.read_input(regular)
            finally:
                hardlink.unlink()

            if hasattr(os, "mkfifo"):
                fifo = root / "pipe.json"
                os.mkfifo(fifo)
                with self.assertRaisesRegex(evidence.EvidenceError, "unreadable-input"):
                    evidence.read_input(fifo)

            with self.assertRaises((OSError, evidence.EvidenceError)):
                evidence.read_input(root)

            oversized = root / "oversized.json"
            oversized.write_bytes(b" " * (evidence.MAX_INPUT + 1))
            with self.assertRaisesRegex(evidence.EvidenceError, "oversized-input"):
                evidence.read_input(oversized)

    def test_parse_json_bytes_guards(self):
        deep = b"[" * (evidence.MAX_JSON_DEPTH + 1) + b"]" * (evidence.MAX_JSON_DEPTH + 1)
        with self.assertRaisesRegex(evidence.EvidenceError, "json-too-deep"):
            evidence.parse_json_bytes(deep)
        with self.assertRaisesRegex(evidence.EvidenceError, "duplicate-json-key"):
            evidence.parse_json_bytes(b'{"a":1,"a":2}')
        huge_int = b'{"n":' + b"9" * (evidence.MAX_INT_DIGITS + 1) + b"}"
        with self.assertRaisesRegex(evidence.EvidenceError, "invalid-json-number"):
            evidence.parse_json_bytes(huge_int)
        for bad_num in (b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}', b'{"x":1e9999}'):
            with self.subTest(bad_num=bad_num):
                with self.assertRaisesRegex(evidence.EvidenceError, "invalid-json-number"):
                    evidence.parse_json_bytes(bad_num)
        for bad_enc in (b'{"s":"\\ud800"}', b"\xef\xbb\xbf{}", b"\xff\xfe"):
            with self.subTest(bad_enc=bad_enc):
                with self.assertRaisesRegex(evidence.EvidenceError, "invalid-json-encoding"):
                    evidence.parse_json_bytes(bad_enc)
        self.assertEqual(evidence.parse_json_bytes(b'{"s":"\\ud83d\\ude00"}'), {"s": "\U0001f600"})
        self.assertEqual(evidence.parse_json_bytes(b'{"s":"a\\"b\\\\c"}'), {"s": 'a"b\\c'})

    def test_cli_rejects_bad_paths_and_sanitizes_stderr(self):
        secret = _join("S3c", "r3t", "Arg", "Val", "77")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "../outside.json", "outcome.json"],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["reason"], "invalid-input-path")

        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "a", "b", f"--bad=\x1b[31m{_join('Bea', 'rer ', secret)}\x1b[0m"],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("\x1b", proc.stderr)
        self.assertNotIn(secret, proc.stderr)
        self.assertEqual(proc.stderr, "error: invalid arguments\n")


if __name__ == "__main__":
    unittest.main()
