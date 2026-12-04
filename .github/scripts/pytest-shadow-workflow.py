"""Default-off Linux pytest shadow harness. Never chooses or skips tests."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
ARGS = ["tests/", "-q"]
DIR = re.compile(r"ade-shadow-[a-z0-9_]{8}")


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def live_head():
    return subprocess.check_output(
        ["git", "rev-parse", "--verify", "HEAD"], stderr=subprocess.DEVNULL,
        text=True, timeout=2,
    ).strip()


def identity(env, reader):
    pr = env.get("GITHUB_EVENT_NAME") == "pull_request"
    data = {
        "event": env.get("GITHUB_EVENT_NAME"),
        "tested_sha": live_head(),
        "pr_head_sha": env.get("ADE_SHADOW_PR_HEAD") if pr else None,
        "pr_base_sha": env.get("ADE_SHADOW_PR_BASE") if pr else None,
        "push_before_sha": None if pr else env.get("ADE_SHADOW_PUSH_BEFORE"),
        "pr_number": int(env.get("ADE_SHADOW_PR_NUMBER", "0")) if pr else None,
        "run_id": int(env.get("GITHUB_RUN_ID", "0")),
        "run_attempt": int(env.get("GITHUB_RUN_ATTEMPT", "0")),
        # No selector is wired. This is the explicitly reviewed selector
        # version the operator intends to pair with this collector later.
        "selector_version": env.get("ADE_SHADOW_SELECTOR_VERSION"),
    }
    reader.validate_identity(data)
    return data


def configure(env):
    if env.get("ADE_SHADOW_ENABLED") != "true":
        return None
    try:
        collector = load("ade_pytest_shadow_collect", "ade_pytest_shadow_collect.py")
        meta = identity(env, collector.evidence)
        root = Path(env["RUNNER_TEMP"]).resolve(strict=True)
        stage = Path(tempfile.mkdtemp(prefix="ade-shadow-", dir=root))
        reg = collector.Enrollment(meta, stage / "outcome.json")
        return stage, reg
    except Exception:
        # No extra output or exception details: optional setup cannot block
        # the normal pytest call, and a missing record is not evidence.
        return None


def run(env, pytest_main):
    prepared = configure(env)
    if prepared is None:
        return int(pytest_main(ARGS.copy()))
    stage, registration = prepared
    code = int(pytest_main(ARGS.copy(), plugins=[registration]))
    try:
        # Bind this private stage to this particular completed process, not
        # to a file from an earlier invocation on the same runner.
        (stage / "exit.json").write_text(json.dumps({"pytest_exit": code}), encoding="utf-8")
        if (stage / "outcome.json").is_file():
            with Path(env["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as handle:
                handle.write(f"shadow_stage={stage.name}\n")
    except (KeyError, OSError):
        pass
    return code


def report(env):
    if env.get("ADE_SHADOW_ENABLED") != "true":
        return None
    stage_name = env.get("ADE_SHADOW_STAGE", "")
    step_outcome = env.get("ADE_SHADOW_TEST_STEP_OUTCOME")
    if not DIR.fullmatch(stage_name) or step_outcome not in ("failure", "success"):
        return None
    evidence = load("shadow_evidence", "pytest-shadow-evidence.py")
    try:
        stage = Path(env["RUNNER_TEMP"]) / stage_name
        value = evidence.read_input(stage / "outcome.json")
        process = evidence.read_input(stage / "exit.json")
        evidence.shape(process, {"pytest_exit"})
        evidence.validate_top(value, {
            "node_encoding", "session_complete", "pytest_exit", "collected", "results",
        })
        code = process["pytest_exit"]
        if (value["identity"] != identity(env, evidence) or value["node_encoding"] != "sha256"
                or value["session_complete"] is not True
                or not evidence.integer(code, 0, 1)
                or not evidence.integer(value["pytest_exit"], code, code)
                or (code == 0) != (step_outcome == "success")
                or not evidence.integer(value["collected"], 1, evidence.MAX_COLLECTED)
                or not isinstance(value["results"], list)
                or len(value["results"]) != value["collected"]):
            return None
        counts = Counter()
        seen = set()
        for pair in value["results"]:
            if not isinstance(pair, list) or len(pair) != 2:
                return None
            node, status = pair
            if (not isinstance(node, str) or not re.fullmatch(r"[0-9a-f]{64}", node)
                    or node in seen or not isinstance(status, str) or status not in evidence.STATUSES):
                return None
            seen.add(node)
            counts[status] += 1
        if bool(counts["failed"] + counts["error"]) != (code == 1):
            return None
        # No raw or hashed node IDs are posted by this collector-only hook.
        # A future selector can consume the private same-attempt file.
        return {
            "status": "collected-not-compared", "identity": value["identity"],
            "outcomes": {state: counts[state] for state in sorted(evidence.STATUSES)},
        }
    except (KeyError, OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return None


def summarize(env):
    data = report(env)
    if data is not None:
        try:
            with Path(env["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as handle:
                handle.write("\n### ADE CI shadow collector (no selection)\n\n")
                handle.write("```json\n" + json.dumps(data, sort_keys=True) + "\n```\n")
        except (KeyError, OSError):
            pass


def main():
    if sys.argv[1:] == ["summarize"]:
        summarize(os.environ)
        return
    import pytest

    raise SystemExit(run(os.environ, pytest.main))


if __name__ == "__main__":
    main()
