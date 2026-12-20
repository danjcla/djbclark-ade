import json
import os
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
    assert path.stat().st_mode & 0o777 == 0o600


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
        scenario = os.environ.get("TEST_CI_SCENARIO")
        with open({str(log)!r}, "a") as out:
            print(json.dumps(args), file=out)
        if args[0] == "init":
            Path(args[-1]).mkdir()
        elif "ls-remote" in args:
            if "--exit-code" in args:
                raise SystemExit(0 if scenario == "recreated" else 2)
            if scenario == "all-fail":
                raise SystemExit(1)
            if scenario != "empty" or "frdminc" in args[-2]:
                print("ref: refs/heads/master\tHEAD")
        elif "for-each-ref" in args:
            upstream = args[-1] == "refs/upstream/"
            ref = args[-1]
            if not upstream and scenario == "empty":
                raise SystemExit(0)
            print(({CHB!r} if upstream else {CHA!r}) + " " + ref + "master")
            print(({CHB!r} if upstream else {CHC!r}) + " " + ref + "split")
            if upstream:
                print({CHB!r} + " " + ref + "new")
            else:
                print({CHA!r} + " " + ref + "deleted")
                print({CHC!r} + " " + ref + "fork-only")
        elif "merge-base" in args:
            ahead = scenario == "ahead" and args[-2:] == [{CHB!r}, {CHC!r}]
            raise SystemExit(0 if ahead or args[-2:] == [{CHA!r}, {CHB!r}] else 1)
        elif "push" in args:
            assert os.environ["ADE_CI_PUSH_TOKEN"] == {FAKE_TOKEN!r}
            assert os.environ["ADE_CI_PUSH_USER"] == "danjcla"
            assert os.environ["GIT_CONFIG_GLOBAL"] == os.devnull
            assert os.environ["GIT_CONFIG_NOSYSTEM"] == "1"
            assert os.environ["GIT_CONFIG_KEY_0"] == "core.hooksPath"
            assert os.environ["GIT_CONFIG_VALUE_0"] == os.devnull
            assert "GIT_CONFIG_PARAMETERS" not in os.environ
            assert args[2:6] == ["-c", "credential.helper=", "-c", "http.followRedirects=false"]
            if scenario == "race" and args[-1] == ":refs/heads/deleted":
                assert "--force-with-lease=refs/heads/deleted:" + {CHA!r} in args
                raise SystemExit(1)
    """)
    monkeypatch.setenv("ADE_CI_POOLS_GH", str(gh))
    monkeypatch.setenv("ADE_CI_POOLS_GIT", str(git))
    return log


@pytest.fixture
def sync_command(tmp_path):
    """Prepare a disposable cache and the previous upstream branch receipt."""
    config = tmp_path / "pools.toml"
    original = (ROOT / "config/ci-pools.toml").read_text()
    config.write_text(original.split("repos = ")[0] + 'repos = ["demo"]\n')
    state = tmp_path / "state"
    state.mkdir()
    histories = {"repos": {"demo": {"upstream_refs": ["refs/heads/deleted"]}}}
    (state / "sync.json").write_text(json.dumps(histories))
    command = [str(ROOT / "bin/ade-ci-pools"), "--config", str(config), "--state-dir", str(state),
               "--cache-dir", str(tmp_path / "mirrors"), "sync-forks"]
    return command, state, histories


@pytest.mark.parametrize("apply", [False, True])
def test_sync_pushes_only_safe_refs(binaries, sync_command, apply):
    command, state, histories = sync_command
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


@pytest.mark.parametrize(("scenario", "message", "code"), [
    ("all-fail", "failed: git exited 1", 1),
    ("ahead", "skip ahead refs/heads/split", 1),
    ("recreated", "skip recreated upstream ref refs/heads/deleted", 1),
    ("race", "failed delete refs/heads/deleted", 1),
    ("empty", "create=3", 0),
])
def test_sync_edge_cases(binaries, sync_command, monkeypatch, scenario, message, code):
    command, state, _ = sync_command
    monkeypatch.setenv("TEST_CI_SCENARIO", scenario)
    result = subprocess.run([*command, "--apply"], capture_output=True, text=True, check=False)
    assert result.returncode == code
    assert message in result.stdout
    assert "KeyError" not in result.stderr
    if scenario == "all-fail":
        assert "first" not in json.loads((state / "sync.json").read_text())
    if scenario == "recreated":
        assert ":refs/heads/deleted" not in binaries.read_text()
    if scenario in {"ahead", "race", "recreated"}:
        # A repeat only succeeds if no per-branch operation still fails.
        repeat = subprocess.run([*command, "--apply"], capture_output=True, text=True, check=False)
        assert "skip ahead refs/heads/split" not in repeat.stdout
        assert "skip diverged refs/heads/split" not in repeat.stdout
        assert repeat.returncode == (0 if scenario == "ahead" else 1)


def test_password_helper():
    env = {**os.environ, "ADE_CI_PUSH_TOKEN": FAKE_TOKEN, "ADE_CI_PUSH_USER": "danjcla"}
    for kind, expected in (("Username", "danjcla"), ("Password", FAKE_TOKEN), ("Other", None)):
        result = subprocess.run([str(ROOT / "bin/ade-ci-pools"), f"{kind} for 'https://github.com':"],
                                env=env, capture_output=True, text=True, check=False)
        assert result.returncode == int(expected is None)
        assert result.stdout.strip() == (expected or "")
        assert not result.stderr


def test_budget_reserves_probes_and_rotation_converges(tmp_path, monkeypatch, capsys):
    repos = [f"frdminc/repo-{i}" for i in range(6)]
    monkeypatch.setattr(pools, "discover", lambda *args: {"frdminc": repos})
    calls = []

    def respond(argv):
        endpoint = argv[-1].split("?")[0]
        calls.append(endpoint)
        if endpoint == "rate_limit":
            data = {"resources": {"core": {"remaining": 5000}}}
        elif endpoint.endswith("/jobs"):
            data = {"total_count": 0, "jobs": []}
        else:
            runs = [workflow()] if endpoint.split("/")[2] == "repo-0" else []
            data = {"total_count": len(runs), "workflow_runs": runs}
        return subprocess.CompletedProcess(argv, 0, json.dumps(data))

    monkeypatch.setattr(pools, "run", respond)
    now = pools.stamp(NOW)
    monkeypatch.setattr(pools, "utcnow", lambda: now)
    config = {**CONFIG, "sample": {**CONFIG["sample"], "max_api_calls": 3, "repos_per_sample": 2}}
    assert pools.sample(config, tmp_path) == 4
    assert "3 runs at normal quota" in capsys.readouterr().out
    for _ in range(2):
        now += pools.timedelta(minutes=5)
        assert pools.sample(config, tmp_path) == 0
    assert len(set(calls) - {"rate_limit"}) == 6
    samples = pools.read_rows(tmp_path / "samples.jsonl")
    assert [sample["api_calls"] for sample in samples] == [3, 3, 3]
    assert samples[0]["budget_limited"]
    # Preserve both records even when older writers used the same second.
    samples[1]["at"] = samples[0]["at"]
    data = pools.build_report(config, [], samples, pools.stamp(CREATED), now)
    coverage = data["pools"]["frdminc"]["coverage"]
    assert coverage["observed_repos"] == 6
    assert coverage["complete_repos"] == 5
    assert "5/6 repositories" in data["verdict"]
    assert "1 budget-limited samples" in data["verdict"]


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
