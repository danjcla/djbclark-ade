#!/usr/bin/env python3
"""Tests for bin/checkpoint-probe parsing and aggregation (no model calls).

The probe drives `acp-run`; these tests pin the parsers against the shapes
acp-run actually prints: the --info JSON plus capabilities line, the --log
JSONL event stream, the --json result object, and the state-root diff.
"""
from __future__ import annotations

import importlib.util
import json
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_loader(
    "checkpoint_probe", SourceFileLoader("checkpoint_probe", str(ROOT / "bin" / "checkpoint-probe")))
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


class TestAgentList(unittest.TestCase):
    def test_ok_and_missing_rows(self):
        text = (
            "ok claude    claude-agent-acp\n"
            "-- devin     devin acp\n"
            "ok pi        pi-acp\n"
        )
        self.assertEqual(cp.agent_names_from_list(text), ["claude", "devin", "pi"])

    def test_noise_ignored(self):
        self.assertEqual(cp.agent_names_from_list("some other text\n"), [])


class TestParseInfo(unittest.TestCase):
    def test_pi_shape(self):
        stdout = (
            'acp-run: capabilities loadSession=true sessionCapabilities={"list": {}, "delete": {}}\n'
            "{\n"
            ' "agent": {"name": "pi-acp", "title": "pi ACP adapter", "version": "0.0.34"},\n'
            ' "capabilities": {"loadSession": true, "sessionCapabilities": {"list": {}, "delete": {}}},\n'
            ' "auth_methods": [{"id": "pi_terminal_login"}]\n'
            "}\n"
        )
        rec = cp.parse_info(stdout)
        self.assertEqual(rec["agent_name"], "pi-acp")
        self.assertEqual(rec["agent_version"], "0.0.34")
        self.assertTrue(rec["load_session"])
        self.assertFalse(rec["resume_supported"])
        self.assertEqual(rec["auth"], ["pi_terminal_login"])
        self.assertIn("loadSession=true", rec["caps_line"])

    def test_resume_capability(self):
        stdout = json.dumps(
            {"agent": {"name": "x", "version": "1"},
             "capabilities": {"loadSession": False,
                              "sessionCapabilities": {"resume": {}, "load": {}}}}
        )
        rec = cp.parse_info(stdout)
        self.assertFalse(rec["load_session"])
        self.assertTrue(rec["resume_supported"])

    def test_no_json(self):
        self.assertEqual(cp.parse_info("acp-run: agent not installed"), {})


class TestParseLog(unittest.TestCase):
    def test_tool_call_and_session(self):
        rows = [
            {"t": 1, "kind": "session_update", "data": {"sessionId": "s1", "update": {
                "sessionUpdate": {"role": "assistant", "content": [
                    {"type": "toolCall", "kind": "edit", "title": "Write probe-marker.txt"}]}}}},
            {"t": 2, "kind": "session_update", "data": {"sessionId": "s1", "update": {
                "sessionUpdate": {"role": "assistant", "content": [{"type": "text", "text": "DONE"}]}}}},
        ]
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")
        ev = cp.parse_log_events(Path(fh.name))
        self.assertEqual(ev["session_ids"], ["s1"])
        self.assertEqual(ev["tool_calls"], 1)
        self.assertEqual(ev["tool_kinds"], ["edit"])
        self.assertEqual(ev["updates"], 2)

    def test_missing_file(self):
        ev = cp.parse_log_events(Path("/nonexistent/x.jsonl"))
        self.assertEqual(ev["tool_calls"], 0)


class TestParseJsonOutput(unittest.TestCase):
    def test_pretty_printed_object(self):
        obj = {"stop_reason": "end_turn", "text": "DONE", "seconds": 3}
        out = "acp-run: applied: model=x\n" + json.dumps(obj, indent=1) + "\n"
        self.assertEqual(cp.parse_json_output(out), obj)

    def test_none(self):
        self.assertEqual(cp.parse_json_output("no json here"), {})


class TestStateScan(unittest.TestCase):
    def test_changed_files(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.jsonl").write_text("x")
            before = cp.scan_state([root])
            (root / "b.jsonl").write_text("y")  # new
            (root / "a.jsonl").write_text("xyz")  # modified
            after = cp.scan_state([root])
            changes = {c["path"]: c["change"] for c in cp.changed_files(before, after)}
            self.assertEqual(changes[str(root / "a.jsonl")], "modified")
            self.assertEqual(changes[str(root / "b.jsonl")], "new")


class TestMarkdown(unittest.TestCase):
    def test_matrix_rows(self):
        recs = [
            {"agent": "pi", "info": {"agent_version": "0.0.34", "load_session": True,
                                     "resume_supported": False},
             "capture": {"session_id": "abcdefghijklmnop", "tool_calls": 2,
                         "marker_file_written": True, "changed_state_files": [{"path": "p"}]},
             "resume": {"marker_recovered": True}},
            {"agent": "grok", "info": {}},
        ]
        md = cp.markdown_matrix(recs)
        self.assertIn("| pi | 0.0.34 | yes | no | abcdefghijkl | 2 | yes | 1 | skipped | yes |", md)
        self.assertIn("| grok | ? | no | no | skipped | skipped | skipped | skipped | skipped | skipped |", md)


if __name__ == "__main__":
    unittest.main()
