"""Run the dependency-free ade-coord plugin missing-deps JS unit tests under pytest."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
JS_TEST = ROOT / "lib/ade-coord/test/unit-hook-deps.test.js"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is unavailable")
def test_ade_coord_hook_missing_deps_js_suite():
    proc = subprocess.run(
        ["node", "--test", str(JS_TEST)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"node --test failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
