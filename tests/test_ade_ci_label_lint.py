import json
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

TOOL = Path(__file__).resolve().parents[1] / "bin/ade-ci-label-lint"


def run(*args):
    return subprocess.run([sys.executable, str(TOOL), *map(str, args)], capture_output=True, text=True)


def workflow(tmp_path, source, name="ci.yml"):
    directory = tmp_path / ".github" / "workflows"
    directory.mkdir(parents=True, exist_ok=True)
    file = directory / name
    file.write_text(textwrap.dedent(source).lstrip("\n"), encoding="utf-8")
    return file


@pytest.mark.parametrize("label", [
    "ubuntu-latest", "ubuntu-24.04", "ubuntu-22.04", "ubuntu-20.04",
    "macos-26", "macos-latest", "windows-2025", "windows-latest",
])
def test_hosted_labels(tmp_path, label):
    path = workflow(tmp_path, f"jobs:\n  build:\n    runs-on: {label}\n")
    result = run("--private", "--json", tmp_path, path)
    assert result.returncode == 1
    assert json.loads(result.stdout) == {
        "violations": [{"path": str(path), "line": 3, "job": "build", "label": label}],
        "errors": [],
    }


def test_sequences_mapping_matrix_and_non_job_text(tmp_path):
    workflow(tmp_path, """
        jobs:
          flow:
            runs-on: [self-hosted, ubuntu-22.04]
          block:
            runs-on:
              - self-hosted
              - windows-latest
          group:
            runs-on:
              group: private-group
              labels: macos-latest
          matrix:
            strategy:
              matrix:
                os: [self-hosted, ubuntu-24.04]
                unrelated: [ubuntu-20.04]
                include:
                  - os: macos-26
            runs-on: "${{ matrix['os'] }}"
          step:
            runs-on: ubuntu-slim
            steps:
              - run: |
                  runs-on: ubuntu-latest
        """, "ci.yaml")
    result = run("--private", "--json", tmp_path)
    assert result.returncode == 1
    assert [item["label"] for item in json.loads(result.stdout)["violations"]] == [
        "ubuntu-22.04", "windows-latest", "macos-latest", "ubuntu-24.04", "macos-26",
    ]


def test_overrides_and_allowed_labels(tmp_path):
    workflow(tmp_path, """
        jobs:
          scalar:
            runs-on: 'ubuntu-latest' # ade-ci-label-lint: allow-hosted migration
          list:
            runs-on: [ubuntu-24.04, macos-26] # ade-ci-label-lint: allow-hosted migration
          block:
            runs-on: # ade-ci-label-lint: allow-hosted migration
              - ubuntu-22.04
          item:
            runs-on:
              - windows-latest # ade-ci-label-lint: allow-hosted migration
              - self-hosted
          allowed:
            runs-on: [self-hosted, blacksmith-2vcpu-ubuntu-2404, warp-ubuntu, ubuntu-slim]
          called:
            uses: owner/repo/.github/workflows/test.yml@main
        """)
    assert run("--private", tmp_path).returncode == 0

    path = workflow(tmp_path, """
        jobs:
          missing-reason:
            runs-on: ubuntu-latest # ade-ci-label-lint: allow-hosted
          fake:
            runs-on:
              - ubuntu-latest
              - 'label # ade-ci-label-lint: allow-hosted fake'
        """, "extra.yml")
    result = run("--private", path)
    assert result.returncode == 1
    assert "missing-reason" in result.stdout
    assert "fake" in result.stdout
    assert run(path).returncode == 0
    assert run("--private", "--allow-hosted", path).returncode == 0


def test_bad_input_and_no_workflows(tmp_path):
    assert run("--private", tmp_path).returncode == 0
    assert run("--private").returncode == 2
    assert run("--private", tmp_path / "absent.yml").returncode == 2
    path = workflow(tmp_path, "jobs: [")
    result = run("--private", "--json", path)
    assert result.returncode == 2
    report = json.loads(result.stdout)
    assert report["violations"] == []
    assert str(path) in report["errors"][0]
