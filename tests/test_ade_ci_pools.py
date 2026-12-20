import json
import plistlib
from pathlib import Path
import subprocess
import sys
import textwrap
import tomllib

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_ci_pools as pools  # noqa: E402

CONFIG = tomllib.loads((ROOT / "config/ci-pools.toml").read_text())
FAKE_TOKEN = "private-test-fixture"
CREATED = "2026-12-20T00:00:00Z"
STARTED = "2026-12-20T00:12:00Z"
COMPLETED = "2026-12-20T00:13:00Z"
NOW = "2026-12-20T00:20:00Z"
CHA = "a" * 40
CHB = "b" * 40
CHC = "c" * 40


def workflow():
    return {"id": 4, "run_attempt": 1, "path": ".github/workflows/test.yml", "event": "push",
            "head_branch": "master", "status": "in_progress", "updated_at": NOW}


def raw_job():
    return {"id": 5, "status": "completed", "conclusion": "success", "runner_id": 1,
            "runner_group_name": "GitHub Actions", "created_at": CREATED, "started_at": STARTED,
            "completed_at": COMPLETED}


def job():
    return pools.job_row("frdminc", "frdminc/demo", workflow(), raw_job())


def fake_binary(tmp_path, name, script):
    path = tmp_path / name
    path.write_text(f"#!{sys.executable}\n" + textwrap.dedent(script))
    path.chmod(0o700)
    return path


def test_compute_wait():
    row = job()
    assert row["wait_seconds"] == 720
    assert row["duration_seconds"] == 60
    assert row["runner"] == "hosted"
    assert row["workflow_path"] == ".github/workflows/test.yml"
    skipped = {**raw_job(), "runner_id": None, "conclusion": "skipped"}
    assert pools.job_row("frdminc", "frdminc/demo", workflow(), skipped)["wait_seconds"] is None
    assert pools.runner_type({"runner_group_name": "Default", "labels": ["self-hosted"]}) == "self-hosted"


def test_sample_deduplicates_jobs(tmp_path, monkeypatch):
    end = {**raw_job(), "completed_at": NOW}
    gh = fake_binary(tmp_path, "gh", f"""
        import json, sys
        endpoint = sys.argv[-1].split("?")[0]
        if endpoint == "rate_limit":
            data = {{"resources": {{"core": {{"remaining": 5000}}}}}}
        elif endpoint.endswith("/jobs"):
            data = {{"total_count": 1, "jobs": [{end!r}]}}
        elif endpoint.endswith("/runs"):
            data = {{"total_count": 1, "workflow_runs": [{workflow()!r}]}}
        else:
            data = [{{"full_name": "frdminc/demo"}}]
        print(json.dumps(data))
    """)
    monkeypatch.setenv("ADE_CI_POOLS_GH", str(gh))
    config = {**CONFIG, "pools": {"frdminc": CONFIG["pools"]["frdminc"]}}
    monkeypatch.setattr(pools, "utcnow", lambda: pools.stamp(NOW))
    assert pools.sample(config, tmp_path) == 0
    assert pools.sample(config, tmp_path) == 0
    assert len(pools.read_rows(tmp_path / "samples.jsonl")) == 1
    monkeypatch.setattr(pools, "utcnow", lambda: pools.stamp("2026-12-20T00:25:00Z"))
    assert pools.sample(config, tmp_path) == 0
    assert len(pools.read_rows(tmp_path / "jobs.jsonl")) == 1
    assert len(pools.read_rows(tmp_path / "samples.jsonl")) == 2


def test_append_rows_recovers_incomplete_tail(tmp_path):
    path = tmp_path / "jobs.jsonl"
    path.write_text('{"id":1}\n{"id":')
    assert pools.read_rows(path) == [{"id": 1}]
    pools.append_rows(path, [{"id": 2}])
    assert pools.read_rows(path) == [{"id": 1}, {"id": 2}]


def test_report_thresholds_and_shared_hosted_peak():
    rows = [job(), {**job(), "id": 6, "repo": "frdminc/other"},
            {**job(), "id": 7, "runner": "self-hosted"}]
    config = {**CONFIG, "pools": {**CONFIG["pools"], "frdminc": {"plan_limit": 40}}}
    data = pools.build_report(config, rows, [], pools.stamp(CREATED), pools.stamp(NOW))
    org = data["pools"]["frdminc"]
    assert org["queue_wait_minutes"] == dict.fromkeys(("p50", "p90", "p99", "max"), 12)
    assert org["slow_hours"] == {CREATED: 12}
    assert org["significant_hours"] == org["active_hours"] == 1
    assert org["runner_minutes"] == 3
    assert org["hosted_runner_minutes"] == org["peak_hosted"] == 2
    assert org["plan_limit"] == 40
    assert org["repos"]["frdminc/demo"]["peak_hosted"] == 1
    assert data["verdict"].startswith("Yes")
    config["thresholds"] = {**config["thresholds"], "significant_minutes": 12}
    assert pools.build_report(config, rows, [], pools.stamp(CREATED), pools.stamp(NOW))["verdict"].startswith("No")


@pytest.fixture
def binaries(tmp_path, monkeypatch):
    log = tmp_path / "calls.jsonl"
    gh = fake_binary(tmp_path, "gh", f"""
        import json, sys
        with open({str(log)!r}, "a") as out:
            print(json.dumps(sys.argv[1:]), file=out)
        if sys.argv[1:3] == ["auth", "token"]:
            print({FAKE_TOKEN!r})
        elif sys.argv[-1] == "rate_limit":
            print(json.dumps({{"resources": {{"core": {{"remaining": 5000}}}}}}))
        else:
            print(json.dumps({{"total_count":1,"workflow_runs":[{{"head_branch":"master","head_sha":{CHB!r}}}]}}))
    """)
    git = fake_binary(tmp_path, "git", f"""
        import json, os, sys
        from pathlib import Path
        args = sys.argv[1:]
        with open({str(log)!r}, "a") as out:
            print(json.dumps(args), file=out)
        if args[0] == "init":
            Path(args[-1]).mkdir()
        elif "ls-remote" in args:
            if "--exit-code" in args:
                raise SystemExit(2)
            print("ref: refs/heads/master\tHEAD")
        elif "for-each-ref" in args:
            upstream = args[-1] == "refs/upstream/"
            ref = args[-1]
            print(({CHB!r} if upstream else {CHA!r}) + " " + ref + "master")
            print(({CHB!r} if upstream else {CHC!r}) + " " + ref + "split")
            if upstream:
                print({CHB!r} + " " + ref + "new")
            else:
                print({CHA!r} + " " + ref + "deleted")
                print({CHC!r} + " " + ref + "fork-only")
        elif "merge-base" in args:
            raise SystemExit(0 if args[-2:] == [{CHA!r}, {CHB!r}] else 1)
        elif "push" in args:
            assert os.environ["ADE_CI_PUSH_TOKEN"] == {FAKE_TOKEN!r}
            assert os.environ["ADE_CI_PUSH_USER"] == "danjcla"
    """)
    monkeypatch.setenv("ADE_CI_POOLS_GH", str(gh))
    monkeypatch.setenv("ADE_CI_POOLS_GIT", str(git))
    return log


@pytest.mark.parametrize("apply", [False, True])
def test_sync_pushes_only_safe_refs(binaries, tmp_path, apply):
    config = tmp_path / "pools.toml"
    original = (ROOT / "config/ci-pools.toml").read_text()
    config.write_text(original.split("repos = ")[0] + 'repos = ["demo"]\n')
    state = tmp_path / "state"
    state.mkdir()
    histories = {"repos": {"demo": {"upstream_refs": ["refs/heads/deleted"]}}}
    (state / "sync.json").write_text(json.dumps(histories))
    command = [str(ROOT / "bin/ade-ci-pools"), "--config", str(config), "--state-dir", str(state),
               "--cache-dir", str(tmp_path / "mirrors"), "sync-forks"]
    result = subprocess.run(command + (["--apply"] if apply else []), capture_output=True, text=True, check=False)
    assert result.returncode == 1  # Diverged branch is skipped.
    assert "skip diverged refs/heads/split" in result.stdout
    assert FAKE_TOKEN not in result.stdout + result.stderr + binaries.read_text()
    argv = [json.loads(line) for line in binaries.read_text().splitlines()]
    pushes = [args for args in argv if "push" in args]
    if apply:
        assert pushes[0][-1] == f"{CHB}:refs/heads/master"
        assert pushes[1][-1] == f"{CHB}:refs/heads/new"
        assert pushes[2][-1] == ":refs/heads/deleted"
        assert [ref for call in pushes for ref in call if ref.startswith("--force")] == [
            f"--force-with-lease=refs/heads/deleted:{CHA}"
        ]
        assert all("--porcelain" in call for call in pushes)
        assert not any("fork-only" in call[-1] for call in pushes)
        assert ["auth", "token", "--hostname", "github.com", "--user", "danjcla"] in argv
        assert "First sync: 1 matching push workflow runs (provisional)" in result.stdout
    else:
        assert not pushes
        assert not any(args[:2] == ["auth", "token"] for args in argv)
        assert json.loads((state / "sync.json").read_text()) == histories


def test_opt_in_schedule_matches_config():
    catalog = tomllib.loads((ROOT / "config/ade.toml").read_text())
    cadence = CONFIG["sync"]["cadence_seconds"]
    for name, args in (("sample", ["sample"]), ("sync", ["sync-forks", "--apply"])):
        job_spec, = [job for job in catalog["install"]["jobs"] if job["name"] == f"ade-ci-pools-{name}"]
        assert not job_spec["chosen"]
        assert job_spec["platforms"] == ["linux"]
        assert job_spec["schedule"] == f"StartInterval {cadence}"
        plist = plistlib.loads((ROOT / job_spec["plist"]).read_bytes())
        assert plist["StartInterval"] == cadence
        assert plist["ProgramArguments"][-len(args):] == args
