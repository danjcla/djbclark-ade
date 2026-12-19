"""S4 ade-update --auto: observe-only exit 5, or --apply-checkout for this repo."""
from __future__ import annotations

import importlib.machinery
import json
import os
import subprocess
import sys
import time
import types
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
AUTO = REPO / "bin" / "ade-update-auto"
UPDATE = REPO / "bin" / "ade-update"


def _load_auto():
    loader = importlib.machinery.SourceFileLoader("ade_update_auto", str(AUTO))
    mod = types.ModuleType(loader.name)
    loader.exec_module(mod)
    return mod


def test_observe_then_not_implemented(tmp_path):
    mod = _load_auto()
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            assert "--check" in argv
            return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")
        if "ade-install" in str(argv[0]):
            assert "keys" in argv
            return subprocess.CompletedProcess(argv, 0, stdout="keys ok\n", stderr="")
        raise AssertionError(argv)

    update_bin = tmp_path / "ade-update"
    install_bin = tmp_path / "ade-install"
    update_bin.write_text("#!/bin/true\n")
    install_bin.write_text("#!/bin/true\n")
    rc = mod.run_auto(
        repo=tmp_path,
        as_json=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
    )
    assert rc == mod.EXIT_NOT_IMPLEMENTED
    assert any("--check" in c for c in calls)
    assert any("keys" in c for c in calls)
    assert not any(
        "ade-update" in c[0] and "--check" not in c for c in calls
    )


def test_apply_checkout_current_skips_apply(tmp_path):
    mod = _load_auto()
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            assert "--check" in argv
            return subprocess.CompletedProcess(argv, 0, stdout="current\n", stderr="")
        if "ade-install" in str(argv[0]):
            return subprocess.CompletedProcess(argv, 0, stdout="keys ok\n", stderr="")
        raise AssertionError(argv)

    update_bin = tmp_path / "ade-update"
    install_bin = tmp_path / "ade-install"
    update_bin.write_text("#!/bin/true\n")
    install_bin.write_text("#!/bin/true\n")
    rc = mod.run_auto(
        repo=tmp_path,
        as_json=False,
        apply_checkout=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
    )
    assert rc == mod.EXIT_OK
    assert sum(1 for c in calls if "ade-update" in c[0]) == 1  # check only


def test_apply_checkout_behind_runs_bare_update(tmp_path):
    mod = _load_auto()
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            if "--check" in argv:
                return subprocess.CompletedProcess(argv, 10, stdout="behind\n", stderr="")
            # bare apply
            assert "--check" not in argv
            assert "--auto" not in argv
            return subprocess.CompletedProcess(argv, 0, stdout="applied\n", stderr="")
        if "ade-install" in str(argv[0]):
            return subprocess.CompletedProcess(argv, 0, stdout="keys ok\n", stderr="")
        raise AssertionError(argv)

    update_bin = tmp_path / "ade-update"
    install_bin = tmp_path / "ade-install"
    update_bin.write_text("#!/bin/true\n")
    install_bin.write_text("#!/bin/true\n")
    rc = mod.run_auto(
        repo=tmp_path,
        apply_checkout=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
    )
    assert rc == mod.EXIT_OK
    update_calls = [c for c in calls if "ade-update" in c[0]]
    assert len(update_calls) == 2
    assert "--check" in update_calls[0]
    assert "--check" not in update_calls[1]


def test_env_apply_opt_in(tmp_path, monkeypatch):
    mod = _load_auto()
    monkeypatch.setenv("ADE_UPDATE_AUTO_APPLY", "1")
    assert mod._env_apply() is True
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            if "--check" in argv:
                return subprocess.CompletedProcess(argv, 10, stdout="behind\n", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="applied\n", stderr="")
        if "ade-install" in str(argv[0]):
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        raise AssertionError(argv)

    update_bin = tmp_path / "ade-update"
    install_bin = tmp_path / "ade-install"
    update_bin.write_text("#!/bin/true\n")
    install_bin.write_text("#!/bin/true\n")
    rc = mod.run_auto(
        repo=tmp_path,
        apply_checkout=mod._env_apply(),
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
    )
    assert rc == mod.EXIT_OK
    assert any("ade-update" in c[0] and "--check" not in c for c in calls)


def test_ade_update_auto_flag_dispatches_and_refuses_with_check():
    r = subprocess.run(
        [sys.executable, str(UPDATE), "--auto", "--check", "--repo", str(REPO)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 2
    assert "mutually exclusive" in (r.stderr or "")


def test_ade_update_apply_checkout_requires_auto():
    r = subprocess.run(
        [sys.executable, str(UPDATE), "--apply-checkout", "--repo", str(REPO)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 2
    assert "--apply-checkout requires --auto" in (r.stderr or "")


def test_inventory_row_still_planned():
    sys.path.insert(0, str(REPO / "bin"))
    import ade_install as ai  # noqa: E402

    catalog = ai.load_catalog(root=REPO)
    by_name = {j["name"]: j for j in catalog.jobs}
    row = by_name["update-auto"]
    assert "plist pending" in (row.get("schedule") or "")
    assert row.get("plist") in (None, "")
    assert "apply-checkout" in (row.get("notes") or "") or "stub" in (row.get("notes") or "").lower()


# --- S4 scheduled apply (options 2-3, operator ruling 2026-11-12) ---


def _bins(tmp_path):
    update_bin = tmp_path / "ade-update"
    install_bin = tmp_path / "ade-install"
    update_bin.write_text("#!/bin/true\n")
    install_bin.write_text("#!/bin/true\n")
    return update_bin, install_bin


def _auto_run_factory(check_rc=0):
    """Fake run: ade-update --check returns check_rc; bare update and deps succeed."""
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            if "--check" in argv:
                return subprocess.CompletedProcess(argv, check_rc, stdout="behind\n", stderr="")
            assert "--check" not in argv
            return subprocess.CompletedProcess(argv, 0, stdout="applied\n", stderr="")
        if "ade-install" in str(argv[0]):
            if "keys" in argv:
                return subprocess.CompletedProcess(argv, 0, stdout="keys ok\n", stderr="")
            assert "update" in argv and "--yes" in argv
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"mode": "apply", "exit": 0, "doctor": {"after_fail": []}}), stderr="",
            )
        raise AssertionError(argv)

    return fake_run, calls


def test_apply_full_busy_fleet_defers_durably(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    fake_run, calls = _auto_run_factory()
    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []
    rc = mod.run_auto(
        repo=tmp_path,
        as_json=False,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([{"id": "a1", "short": "a1", "name": "W2 fixer", "status": "running"}], None),
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == mod.EXIT_DEFERRED
    # no writes happened: no bare update, no dependency update
    assert not any("ade-update" in c[0] and "--check" not in c for c in calls)
    assert not any("--yes" in c for c in calls)
    assert pings == []  # deferral is normal operation, not a failure
    saved = json.loads(state.read_text())
    assert saved["status"] == "deferred"
    assert "mid-turn" in saved["reason"]
    assert saved["behind"] is False


def test_apply_full_unknown_fleet_defers(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    fake_run, calls = _auto_run_factory()
    state = tmp_path / "state" / "update-auto.json"
    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: (None, "no `paseo` on PATH"),
        ping_fn=lambda msg: None,
        state_path=state,
    )
    assert rc == mod.EXIT_DEFERRED
    saved = json.loads(state.read_text())
    assert saved["status"] == "deferred"
    assert "fleet-unknown" in saved["reason"]


def test_apply_full_idle_applies_checkout_and_deps(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    fake_run, calls = _auto_run_factory(check_rc=10)
    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []
    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == mod.EXIT_OK
    assert any("ade-update" in c[0] and "--check" not in c for c in calls)
    deps_calls = [c for c in calls if "ade-install" in c[0] and "--yes" in c]
    assert deps_calls == [[str(install_bin), "update", "--root", str(tmp_path), "--yes", "--json"]]
    assert pings == []
    saved = json.loads(state.read_text())
    assert saved["status"] == "applied"


def test_apply_full_deps_failure_pings_once_and_records(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            return subprocess.CompletedProcess(argv, 0, stdout="current\n", stderr="")
        if "keys" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="keys ok\n", stderr="")
        # dependency update fails after its internal doctor retry
        return subprocess.CompletedProcess(
            argv, 1, stdout=json.dumps({"mode": "apply", "exit": 1, "doctor": {"after_fail": ["pi"]}}), stderr="",
        )

    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []
    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == 1
    assert len(pings) == 1  # one ping per failure event
    assert "FAILED" in pings[0]
    saved = json.loads(state.read_text())
    assert saved["status"] == "failed"
    assert "ade-install update failed" in saved["detail"]


def test_apply_full_checkout_failure_pings_and_skips_deps(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            if "--check" in argv:
                return subprocess.CompletedProcess(argv, 10, stdout="behind\n", stderr="")
            return subprocess.CompletedProcess(argv, 3, stdout="", stderr="git conflict")
        if "keys" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        raise AssertionError(argv)

    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []
    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == 3
    assert len(pings) == 1
    assert not any("--yes" in c for c in calls)  # deps never ran
    saved = json.loads(state.read_text())
    assert saved["status"] == "failed"


def test_apply_full_intent_recorded_before_apply(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    fake_run, _calls = _auto_run_factory(check_rc=10)
    state = tmp_path / "state" / "update-auto.json"
    seen: list[str] = []

    real_run = fake_run

    def spy_run(argv, **kwargs):
        if any("--yes" in str(a) for a in argv):
            saved = json.loads(state.read_text())
            seen.append(saved["status"])  # record state when the first dependency write begins
        return real_run(argv, **kwargs)

    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=spy_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=lambda msg: None,
        state_path=state,
    )
    assert rc == mod.EXIT_OK
    assert seen == ["applying"]  # pending intent was durable before the write


def test_apply_checkout_stays_checkout_only(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    fake_run, calls = _auto_run_factory(check_rc=10)
    state = tmp_path / "state" / "update-auto.json"
    rc = mod.run_auto(
        repo=tmp_path,
        apply_checkout=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        state_path=state,
    )
    assert rc == mod.EXIT_OK
    assert not any("--yes" in c for c in calls)  # option 1: no dependency updates
    assert not state.exists()  # option 1 writes no auto state


def test_apply_flag_via_ade_update_requires_auto():
    r = subprocess.run(
        [sys.executable, str(UPDATE), "--apply", "--repo", str(REPO)],
        capture_output=True, text=True, check=False,
    )
    assert r.returncode == 2
    assert "--apply requires --auto" in (r.stderr or "")


def test_inventory_row_documents_apply():
    sys.path.insert(0, str(REPO / "bin"))
    import ade_install as ai  # noqa: E402

    catalog = ai.load_catalog(root=REPO)
    row = {j["name"]: j for j in catalog.jobs}["update-auto"]
    assert "plist pending" in (row.get("schedule") or "")
    assert row.get("plist") in (None, "")
    assert "--apply" in (row.get("notes") or "")
    assert "mid-turn" in (row.get("notes") or "")


def test_apply_full_check_timeout_pings_and_records(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []

    def fake_run(argv, **kwargs):
        if "ade-update" in str(argv[0]) and "--check" in argv:
            raise subprocess.TimeoutExpired(argv, 1)
        raise AssertionError(argv)

    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == mod.EXIT_ERROR
    assert len(pings) == 1
    assert "FAILED" in pings[0]
    saved = json.loads(state.read_text())
    assert saved["status"] == "failed"
    assert "timed out" in saved["detail"]


def test_observe_only_check_timeout_does_not_ping(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []

    def fake_run(argv, **kwargs):
        if "ade-update" in str(argv[0]) and "--check" in argv:
            raise subprocess.TimeoutExpired(argv, 1)
        raise AssertionError(argv)

    rc = mod.run_auto(
        repo=tmp_path,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == mod.EXIT_ERROR
    assert pings == []
    assert not state.exists()


# --- F2: --inventory --json & load_watch_fleet ade_update beacon block ---


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(path: Path, remote_bare: Path | None = None) -> str:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", str(path)], check=True, capture_output=True)
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "user.name", "Test User")
    (path / "README.md").write_text("hello\n", encoding="utf-8")
    _git(path, "add", "README.md")
    _git(path, "commit", "-m", "init")
    if remote_bare is not None:
        _git(path, "remote", "add", "origin", str(remote_bare))
        _git(path, "push", "-u", "origin", "HEAD")
    return _git(path, "rev-parse", "HEAD")


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o700)
    return path


def test_inventory_json_collects_all_sections_and_writes_0600_state(tmp_path: Path):
    import os
    import stat

    # Real local git checkouts (offline bare remotes, zero network)
    bare_ade = tmp_path / "ade-remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_ade)], check=True, capture_output=True)
    ade_repo = tmp_path / "djbclark-ade"
    ade_sha = _init_git_repo(ade_repo, bare_ade)

    ops_dir = tmp_path / "ops"
    bare_pub = tmp_path / "pub-remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_pub)], check=True, capture_output=True)
    pub_repo = ops_dir / "site-public-djbclark"
    pub_sha = _init_git_repo(pub_repo, bare_pub)

    priv_repo = ops_dir / "site-private-djbclark"
    priv_sha = _init_git_repo(priv_repo)  # no upstream

    calls_log = tmp_path / "calls.jsonl"
    fake_update = _write_exec(
        tmp_path / "fake-ade-update",
        f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-update", *sys.argv[1:]]) + "\\n")
assert "--check" in sys.argv and "--json" in sys.argv
print(json.dumps({{"repo_state": "current", "behind": 0, "ahead": 0, "blocked_by": [], "head_before": {ade_sha!r}, "upstream_head": {ade_sha!r}}}))
""",
    )
    fake_sched = _write_exec(
        tmp_path / "fake-ade-sched",
        f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-sched", *sys.argv[1:]]) + "\\n")
assert sys.argv[1] == "diff" and "--json" in sys.argv
print(json.dumps({{"ok": True, "backend": "systemd", "live": [{{"id": "j1"}}], "drift": []}}))
""",
    )
    fake_install = _write_exec(
        tmp_path / "fake-ade-install",
        f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-install", *sys.argv[1:]]) + "\\n")
assert sys.argv[1] == "doctor" and "--json" in sys.argv
print(json.dumps({{"ok": True, "observations": [{{"id": "claude", "status": "ok"}}]}}))
""",
    )
    fake_paseo = _write_exec(
        tmp_path / "fake-paseo",
        f"""#!{sys.executable}
import json, os, sys
assert "PASEO_AGENT_ID" not in os.environ
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["paseo", *sys.argv[1:]]) + "\\n")
if sys.argv[1:3] == ["daemon", "status"]:
    print(json.dumps({{"serverId": "srv_TEST1", "daemonVersion": "0.21.1", "forkBuild": "djbclark fork 13"}}))
elif sys.argv[1:3] == ["plugin", "ls"]:
    print(json.dumps([{{"name": "ade-claim", "enabled": True}}, {{"name": "disabled-one", "enabled": False}}]))
else:
    sys.exit(2)
""",
    )

    def _ver_bin(name: str, output: str) -> Path:
        return _write_exec(
            tmp_path / f"fake-{name}",
            f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps([{name!r}, *sys.argv[1:]]) + "\\n")
assert sys.argv[1:] == ["--version"], sys.argv
print({output!r})
""",
        )

    # Privileged components: a Homebrew-keg-shaped path (version from the path) and a bare
    # script (version unknown). Both record any execution; inventory must run neither.
    keg_dir = tmp_path / "Cellar" / "sudo-secretspec" / "0.21.1-sudo.15" / "bin"
    keg_dir.mkdir(parents=True)
    priv_secretspec = _write_exec(
        keg_dir / "sudo-secretspec",
        f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["sudo-secretspec", *sys.argv[1:]]) + "\\n")
""",
    )
    priv_ask = _write_exec(
        tmp_path / "fake-sudo-ask",
        f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["sudo-ask", *sys.argv[1:]]) + "\\n")
""",
    )

    hold_file = tmp_path / "update-auto.hold"
    hold_file.write_text("paused for kernel check\nsecond line ignored\n", encoding="utf-8")
    os.chmod(hold_file, 0o600)
    state_path = tmp_path / "state" / "update-auto.json"

    env = dict(os.environ)
    env.update({
        "PASEO_AGENT_ID": "should-be-stripped",
        "LW_HOST_NAME": "vps-hub",
        "ADE_UPDATE_AUTO_APPLY": "1",  # explicit --inventory must remain strictly read-only
        "ADE_UPDATE_CANONICAL_REPO": str(ade_repo),
        "ADE_UPDATE_BIN": str(fake_update),
        "ADE_SCHED_BIN": str(fake_sched),
        "ADE_INSTALL_BIN": str(fake_install),
        "PASEO_CLI": str(fake_paseo),
        "ADE_SYSTEMCTL_BIN": str(tmp_path / "no-systemctl"),
        "ADE_UPDATE_TOOL_CLAUDE_BIN": str(_ver_bin("claude", "2.1.345 (Claude Code)")),
        "ADE_UPDATE_TOOL_CODEX_BIN": str(_ver_bin("codex", "codex-cli 0.176.0")),
        "ADE_UPDATE_TOOL_AIUSE_BIN": str(_ver_bin("aiuse", "aiuse 5.11.0")),
        "ADE_UPDATE_TOOL_SUDO_SECRETSPEC_BIN": str(priv_secretspec),
        "ADE_UPDATE_TOOL_SUDO_ASK_BIN": str(priv_ask),
        "ADE_UPDATE_TOOL_PI_BIN": str(tmp_path / "missing-pi"),
        "ADE_UPDATE_TOOL_AGY_BIN": str(tmp_path / "missing-agy"),
        "ADE_UPDATE_TOOL_GRAFT_BIN": str(tmp_path / "missing-graft"),
        "ADE_UPDATE_TOOL_CSWAP_BIN": str(tmp_path / "missing-cswap"),
        "ADE_UPDATE_TOOL_JUST_BIN": str(tmp_path / "missing-just"),
        "ADE_UPDATE_TOOL_HERMES_BIN": str(tmp_path / "missing-hermes"),
    })

    r = subprocess.run(
        [
            sys.executable, str(AUTO),
            "--inventory", "--json",
            "--repo", str(ade_repo),
            "--ops-dir", str(ops_dir),
            "--hold-file", str(hold_file),
            "--state-path", str(state_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    inv = json.loads(r.stdout)
    assert inv["stage"] == "observe"
    assert inv["read_only"] is True
    assert inv["host"] == "vps-hub"
    assert inv["ade_head"] == ade_sha
    assert inv["ops_heads"] == {
        "site-public-djbclark": pub_sha,
        "site-private-djbclark": priv_sha,
    }
    assert inv["ops_checkouts"]["stayturgid"]["state"] == "missing"
    assert inv["jobs"]["ok"] is True
    assert inv["doctor"]["ok"] is True
    assert inv["paseo"]["version"] == "0.21.1"
    assert inv["paseo"]["fork_build"] == "djbclark fork 13"
    assert inv["paseo"]["plugins"] == ["ade-claim"]
    assert inv["tools"]["claude"] == "2.1.345"
    assert inv["tools"]["codex"] == "0.176.0"
    assert inv["tools"]["aiuse"] == "5.11.0"
    assert inv["tools"]["pi"] is None
    assert inv["privileged"]["sudo-secretspec"]["version"] == "0.21.1-sudo.15"
    assert inv["privileged"]["sudo-secretspec"]["pin_ok"] is None
    assert inv["privileged"]["sudo-secretspec"]["path"] == str(priv_secretspec.resolve())
    # sudo-ask has no version in its path: `unknown`, with path + short content hash + mtime
    ask_row = inv["privileged"]["sudo-ask"]
    assert ask_row["version"] == "unknown"
    assert ask_row["path"] == str(priv_ask.resolve())
    assert len(ask_row["sha256"]) == 16 and ask_row["mtime"].endswith("Z")
    assert inv["hold"] == "paused for kernel check"
    assert inv["last_run"]["outcome"] == "inventory"
    assert inv["state_written"] is True

    # Atomic state file exists with strict 0600 permissions
    st = state_path.stat()
    assert stat.S_IMODE(st.st_mode) == 0o600
    saved = json.loads(state_path.read_text(encoding="utf-8"))
    assert saved["ade_update"]["ade_head"] == ade_sha
    assert saved["ade_update"]["ops_heads"]["site-public-djbclark"] == pub_sha
    assert len(json.dumps(saved["ade_update"], sort_keys=True).encode("utf-8")) < 2048

    # Verify strictly read-only: no reconcile, no update apply, no sudo-secretspec secret reads
    calls = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
    assert not any(c[0] == "ade-sched" and "reconcile" in c for c in calls)
    assert not any(c[0] == "ade-install" and "update" in c for c in calls)
    # Order 12 / finding 1: neither privileged binary is EVER executed (sudo-ask has no
    # --version: any other argument opens a Touch ID approval dialog).
    assert not any(c[0] in ("sudo-secretspec", "sudo-ask") for c in calls)


def test_inventory_preserves_prior_apply_last_run_and_supports_no_write_state(tmp_path: Path):
    mod = _load_auto()
    state_path = tmp_path / "state" / "update-auto.json"
    state_path.parent.mkdir(parents=True, mode=0o700)
    prev_sha = "1234567890abcdef1234567890abcdef12345678"
    state_path.write_text(
        json.dumps({
            "updated_at": "2026-12-18T05:15:00Z",
            "status": "applied",
            "last_run": {
                "ts": "2026-12-18T05:15:00Z",
                "outcome": "applied",
                "target_commit": prev_sha,
            },
        }),
        encoding="utf-8",
    )
    state_path.chmod(0o600)

    def fake_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="unavailable")

    # --no-write-state does not overwrite existing file
    rc = mod.run_inventory(
        repo=tmp_path,
        as_json=True,
        write_state=False,
        state_path=state_path,
        run=fake_run,
        ops_dir=tmp_path / "no-ops",
        hold_file=tmp_path / "no-hold",
        store_path_check=lambda: True,
    )
    assert rc == 0
    still = json.loads(state_path.read_text(encoding="utf-8"))
    assert "before" not in still

    # With write_state=True, preserves prior apply last_run
    rc2 = mod.run_inventory(
        repo=tmp_path,
        as_json=False,
        write_state=True,
        state_path=state_path,
        run=fake_run,
        ops_dir=tmp_path / "no-ops",
        hold_file=tmp_path / "no-hold",
        store_path_check=lambda: True,
    )
    assert rc2 == 0
    updated = json.loads(state_path.read_text(encoding="utf-8"))
    assert updated["last_run"] == {
        "ts": "2026-12-18T05:15:00Z",
        "outcome": "applied",
        "target_commit": prev_sha,
    }
    assert updated["ade_update"]["last_run"]["outcome"] == "applied"
    assert updated["ade_update"]["paseo"]["running_store_path_matches"] is True


def test_inventory_mutually_exclusive_with_apply_flags(tmp_path: Path):
    for flag in ("--apply", "--apply-checkout"):
        r = subprocess.run(
            [sys.executable, str(AUTO), "--inventory", flag, "--repo", str(tmp_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r.returncode == 2
        assert "mutually exclusive" in (r.stderr or "")


def test_beacon_ade_update_block_under_2kib_secret_free_and_zero_probes(tmp_path: Path, monkeypatch):
    sys.path.insert(0, str(REPO / "bin"))
    import load_watch_fleet as lwf  # noqa: E402

    # 1. Zero-probe guarantee: reading update-auto.json and building beacon never spawns subprocesses.
    state_dir = tmp_path / ".local" / "state" / "djbclark-ade"
    state_dir.mkdir(parents=True, mode=0o700)
    state_file = state_dir / "update-auto.json"
    ade_sha = "a" * 40
    pub_sha = "b" * 40
    fake_ghp = "ghp_" + "1234567890" + "abcdef" * 4
    fake_sk = "sk-" + "supersecret" + "1234567890"
    fake_ant = "sk-" + "ant-api03-" + "abcdefghijklmnop"
    fake_jwt = "Bearer " + "eyJhbGciOi." + "eyJzdWIiOi." + "sig"
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    state_file.write_text(
        json.dumps({
            "schema_version": 1,
            "updated_at": "2026-12-18T05:15:00Z",
            "status": "applied",
            "notes": ["secret_token=" + fake_ghp],
            "env": {"OPENAI_API_KEY": fake_sk},
            "ade_update": {
                "ade_head": ade_sha,
                "ops_heads": {"site-public-djbclark": pub_sha, "bad key!": "c" * 40},
                "paseo": {
                    "version": "0.21.1",
                    "fork_build": "djbclark fork 13",
                    "running_store_path_matches": True,
                },
                "tools": {
                    "claude": "2.1.345",
                    "leaked": fake_ant,
                    "gh_tok": fake_ghp[:30],
                },
                "privileged": {
                    "sudo-secretspec": {"version": "0.21.1-sudo.15", "pin_ok": True},
                    "sudo-ask": {"version": fake_jwt, "pin_ok": False},
                },
                "last_run": {
                    "ts": "2026-12-18T05:15:00Z",
                    "outcome": "applied",
                    "target_commit": ade_sha,
                },
                "hold": "api_key=" + fake_aws + " leaked in hold",
                "extra_unlisted_field": "must-never-appear",
            },
        }),
        encoding="utf-8",
    )
    state_file.chmod(0o600)

    monkeypatch.delenv("ADE_UPDATE_AUTO_STATE_DIR", raising=False)
    monkeypatch.setattr(
        lwf.subprocess,
        "run",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError(f"beacon must not run probes: {a}")),
    )
    monkeypatch.setattr(
        lwf.subprocess,
        "Popen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError(f"beacon must not spawn probes: {a}")),
    )

    beacon = lwf.build_beacon(
        profile={"host": "vps-hub", "profile": "headless", "interactive": False, "max_agents": 14},
        load1=1.0,
        cores=8,
        mem_total_mb=18432.0,
        mem_avail_mb=12000.0,
        churn_pages_s=None,
        pageins_s=None,
        swapins_s=None,
        running_agents=1,
        reserved_agents=0,
        active_frontier_agents=[],
        catalog={},
        cgroup_mem=None,
        power={"on_ac_power": None, "battery_pct": None},
        now_ts=1_796_565_600.0,
        home=tmp_path,
    )
    upd = beacon["ade_update"]
    assert upd is not None
    serialized = json.dumps(upd, sort_keys=True)
    assert len(serialized.encode("utf-8")) < lwf.MAX_ADE_UPDATE_BYTES
    assert set(upd.keys()) == {
        "ade_head", "ops_heads", "paseo", "tools", "privileged", "last_run", "hold",
    }
    assert upd["ade_head"] == ade_sha
    assert upd["ops_heads"] == {"site-public-djbclark": pub_sha}
    assert upd["tools"] == {"claude": "2.1.345"}
    assert upd["privileged"]["sudo-secretspec"] == {"version": "0.21.1-sudo.15", "pin_ok": True}
    assert upd["privileged"]["sudo-ask"] == {"version": None, "pin_ok": False}
    # Hold stays active as [redacted] rather than dropping the hold
    assert upd["hold"] == "[redacted]"
    for forbidden in ("ghp_", "sk-", "AKIA", "Bearer", "eyJhb", "extra_unlisted_field"):
        assert forbidden not in serialized

    # 2. Pathological bloat still strictly < 2 KiB
    bloated = {
        "ade_head": "f" * 40,
        "ops_heads": {f"ops-repo-with-very-long-name-{i:02d}": f"{i:040x}" for i in range(25)},
        "paseo": {
            "version": "0.21.1-" + "x" * 100,
            "fork_build": "djbclark fork 13 " + "y" * 200,
            "running_store_path_matches": False,
        },
        "tools": {f"tool-name-{i:02d}": f"1.2.{i}-beta.build.{i}" for i in range(40)},
        "privileged": {
            f"priv-comp-{i:02d}": {"version": f"9.9.{i}-release-build", "pin_ok": True}
            for i in range(12)
        },
        "last_run": {
            "ts": "2026-12-18T05:15:00Z",
            "outcome": "deferred",
            "target_commit": "e" * 40,
        },
        "hold": "manual hold reason " * 20,
    }
    capped = lwf.build_ade_update_block(bloated)
    assert capped is not None
    assert len(json.dumps(capped, sort_keys=True).encode("utf-8")) < lwf.MAX_ADE_UPDATE_BYTES

    # 3. Legacy S4 state file without ade_update/before degrades gracefully
    legacy = lwf.build_ade_update_block({
        "updated_at": "2026-12-17T05:15:00Z",
        "repo": "/home/u/src/djbclark-ade",
        "status": "deferred",
        "reason": "mid-turn agents: a1",
    })
    assert legacy is not None
    assert legacy["ade_head"] is None
    assert legacy["last_run"] == {
        "ts": "2026-12-17T05:15:00Z",
        "outcome": "deferred",
        "target_commit": None,
    }

    # 4. World-writable or symlinked update-auto.json is rejected (returns None)
    state_file.chmod(0o666)
    assert lwf.read_ade_update_block(home=tmp_path) is None


def test_inventory_to_beacon_end_to_end(tmp_path: Path, monkeypatch):
    import os
    sys.path.insert(0, str(REPO / "bin"))
    import load_watch_fleet as lwf  # noqa: E402

    mod = _load_auto()
    ade_repo = tmp_path / "djbclark-ade"
    ade_sha = _init_git_repo(ade_repo)
    ops_dir = tmp_path / "ops"
    pub_sha = _init_git_repo(ops_dir / "site-public-djbclark")

    state_file = tmp_path / ".local" / "state" / "djbclark-ade" / "update-auto.json"
    hold_file = tmp_path / "update-auto.hold"
    hold_file.write_text("soak check\n", encoding="utf-8")
    hold_file.chmod(0o600)

    def fake_run(argv, **kwargs):
        cmd = str(argv[0])
        if cmd == "git":
            return subprocess.run(argv, capture_output=True, text=True, check=False)
        if "ade-update" in cmd:
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"repo_state": "current", "head_before": ade_sha}), stderr="",
            )
        if "ade-sched" in cmd:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"ok": True, "live": [], "drift": []}), stderr="")
        if "ade-install" in cmd:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"ok": True, "observations": []}), stderr="")
        if "paseo" in cmd:
            if argv[1:3] == ["daemon", "status"]:
                return subprocess.CompletedProcess(
                    argv, 0, stdout=json.dumps({"serverId": "srv_E2E", "daemonVersion": "0.21.1", "forkBuild": "djbclark fork 13"}), stderr="",
                )
            return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
        if cmd.endswith("claude"):
            return subprocess.CompletedProcess(argv, 0, stdout="2.1.345\n", stderr="")
        assert "sudo-" not in os.path.basename(cmd), f"privileged binary executed: {argv}"
        return subprocess.CompletedProcess(argv, 127, stdout="", stderr="missing")

    upd_bin = tmp_path / "ade-update"
    inst_bin = tmp_path / "ade-install"
    sched_bin = tmp_path / "ade-sched"
    for p in (upd_bin, inst_bin, sched_bin):
        p.write_text("#!/bin/true\n", encoding="utf-8")
    keg_bin = tmp_path / "Cellar" / "sudo-secretspec" / "0.21.1-sudo.15" / "bin" / "sudo-secretspec"
    keg_bin.parent.mkdir(parents=True)
    keg_bin.write_text("#!/bin/false\n", encoding="utf-8")

    rc = mod.run_inventory(
        repo=ade_repo,
        as_json=True,
        write_state=True,
        state_path=state_file,
        run=fake_run,
        update_bin=upd_bin,
        install_bin=inst_bin,
        sched_bin=sched_bin,
        git_bin="git",
        paseo_bin="paseo",
        ops_dir=ops_dir,
        hold_file=hold_file,
        tool_bins={"claude": "claude", "sudo-secretspec": str(keg_bin)},
        store_path_check=lambda: True,
        host_name="vps-hub",
        canonical_repo=ade_repo,
    )
    assert rc == 0

    monkeypatch.delenv("ADE_UPDATE_AUTO_STATE_DIR", raising=False)
    beacon = lwf.build_beacon(
        profile={"host": "vps-hub", "profile": "headless", "interactive": False, "max_agents": 14},
        load1=0.5,
        cores=8,
        mem_total_mb=18432.0,
        mem_avail_mb=14000.0,
        churn_pages_s=None,
        pageins_s=None,
        swapins_s=None,
        running_agents=0,
        reserved_agents=0,
        active_frontier_agents=[],
        catalog={},
        cgroup_mem=None,
        power={"on_ac_power": None, "battery_pct": None},
        now_ts=1_796_565_600.0,
        home=tmp_path,
    )
    upd = beacon["ade_update"]
    assert upd is not None
    assert upd["ade_head"] == ade_sha
    assert upd["ops_heads"] == {"site-public-djbclark": pub_sha}
    assert upd["paseo"] == {
        "version": "0.21.1",
        "fork_build": "djbclark fork 13",
        "running_store_path_matches": True,
    }
    assert upd["tools"]["claude"] == "2.1.345"
    assert upd["privileged"]["sudo-secretspec"] == {"version": "0.21.1-sudo.15", "pin_ok": None}
    assert upd["hold"] == "soak check"
    assert upd["last_run"]["outcome"] == "inventory"
    assert len(json.dumps(upd, sort_keys=True).encode("utf-8")) < lwf.MAX_ADE_UPDATE_BYTES


def test_inventory_fetches_extra_ops_checkouts_and_reports_fetch_errors(tmp_path: Path):
    mod = _load_auto()
    ade_repo = tmp_path / "djbclark-ade"
    _init_git_repo(ade_repo)

    ops_dir = tmp_path / "ops"
    # 1. site-public-djbclark has a local bare origin that receives a newer commit from another clone.
    bare_pub = tmp_path / "pub-remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_pub)], check=True, capture_output=True)
    pub_repo = ops_dir / "site-public-djbclark"
    pub_sha_before = _init_git_repo(pub_repo, bare_pub)

    other_clone = tmp_path / "other-pub"
    subprocess.run(["git", "clone", str(bare_pub), str(other_clone)], check=True, capture_output=True)
    _git(other_clone, "config", "user.email", "test@example.com")
    _git(other_clone, "config", "user.name", "Test User")
    (other_clone / "NEW.md").write_text("upstream change\n", encoding="utf-8")
    _git(other_clone, "add", "NEW.md")
    _git(other_clone, "commit", "-m", "upstream commit")
    _git(other_clone, "push", "origin", "HEAD")

    # 2. stayturgid has an upstream tracking branch whose remote is unreachable/broken.
    bare_stay = tmp_path / "stay-remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_stay)], check=True, capture_output=True)
    stay_repo = ops_dir / "stayturgid"
    stay_sha = _init_git_repo(stay_repo, bare_stay)
    _git(stay_repo, "remote", "set-url", "origin", str(tmp_path / "deleted-remote.git"))

    def fake_run(argv, **kwargs):
        if str(argv[0]) == "git":
            return subprocess.run(argv, capture_output=True, text=True, check=False)
        return subprocess.CompletedProcess(argv, 127, stdout="", stderr="unused")

    inv = mod.collect_inventory(
        repo=ade_repo,
        run=fake_run,
        update_bin=tmp_path / "no-update",
        install_bin=tmp_path / "no-install",
        sched_bin=tmp_path / "no-sched",
        git_bin="git",
        paseo_bin=str(tmp_path / "no-paseo"),
        ops_dir=ops_dir,
        hold_file=tmp_path / "no-hold",
        store_path_check=lambda: None,
        host_name="vps-hub",
    )

    pub_info = inv["ops_checkouts"]["site-public-djbclark"]
    assert pub_info.get("fetched") is True
    assert pub_info["state"] == "behind"
    assert pub_info["behind"] == 1
    assert pub_info["ahead"] == 0
    assert pub_info["head"] == pub_sha_before
    # Working tree and local HEAD were NOT mutated by inventory fetch
    assert _git(pub_repo, "rev-parse", "HEAD") == pub_sha_before
    assert not (pub_repo / "NEW.md").exists()

    stay_info = inv["ops_checkouts"]["stayturgid"]
    assert stay_info.get("fetched") is False
    assert stay_info["state"] == "error"
    assert stay_info["behind"] is None
    assert stay_info["head"] == stay_sha
    assert "fetch" in (stay_info.get("error") or "").lower()

    # Opting out via fetch=False skips git fetch completely
    inv_no_fetch = mod.collect_inventory(
        repo=ade_repo,
        run=fake_run,
        update_bin=tmp_path / "no-update",
        install_bin=tmp_path / "no-install",
        sched_bin=tmp_path / "no-sched",
        git_bin="git",
        paseo_bin=str(tmp_path / "no-paseo"),
        ops_dir=ops_dir,
        hold_file=tmp_path / "no-hold",
        store_path_check=lambda: None,
        host_name="vps-hub",
        fetch=False,
    )
    assert inv_no_fetch["ops_checkouts"]["stayturgid"]["fetched"] is None
    assert inv_no_fetch["ops_checkouts"]["stayturgid"]["state"] == "current"


def test_apply_refreshes_and_invalidates_stale_ade_update_observations(tmp_path: Path):
    import os

    sys.path.insert(0, str(REPO / "bin"))
    import load_watch_fleet as lwf  # noqa: E402

    # Part A: real CLI --apply refreshes ade_head and tool versions after apply
    ade_repo = tmp_path / "djbclark-ade"
    old_sha = _init_git_repo(ade_repo)
    state_path = tmp_path / "state" / "update-auto.json"
    state_path.parent.mkdir(parents=True, mode=0o700)
    state_path.write_text(
        json.dumps({
            "schema_version": 1,
            "updated_at": "2026-12-17T05:15:00Z",
            "status": "inventory",
            "before": {"ade_head": old_sha, "tools": {"claude": "1.0.0"}},
            "ade_update": {
                "ade_head": old_sha,
                "ops_heads": {},
                "paseo": {"version": "0.20.0", "fork_build": None, "running_store_path_matches": None},
                "tools": {"claude": "1.0.0"},
                "privileged": {"sudo-secretspec": {"version": "0.20.0", "pin_ok": None}},
                "last_run": {"ts": "2026-12-17T05:15:00Z", "outcome": "inventory", "target_commit": None},
                "hold": None,
            },
        }),
        encoding="utf-8",
    )
    state_path.chmod(0o600)

    # Fake ade-update that reports behind on --check and advances HEAD on bare apply
    fake_update = _write_exec(
        tmp_path / "fake-ade-update",
        f"""#!{sys.executable}
import subprocess, sys
from pathlib import Path
repo = Path({str(ade_repo)!r})
if "--check" in sys.argv:
    print("behind")
    sys.exit(10)
(repo / "UPDATED.txt").write_text("v2\\n", encoding="utf-8")
subprocess.run(["git", "-C", str(repo), "add", "UPDATED.txt"], check=True, capture_output=True)
subprocess.run(["git", "-C", str(repo), "commit", "-m", "apply update"], check=True, capture_output=True)
print("applied")
""",
    )
    fake_install = _write_exec(
        tmp_path / "fake-ade-install",
        f"""#!{sys.executable}
import json, sys
if "keys" in sys.argv:
    print("keys ok")
    sys.exit(0)
if "update" in sys.argv:
    print(json.dumps({{"mode": "apply", "exit": 0, "doctor": {{"after_fail": []}}}}))
    sys.exit(0)
sys.exit(1)
""",
    )
    fake_paseo = _write_exec(
        tmp_path / "fake-paseo",
        f"""#!{sys.executable}
import json, sys
if sys.argv[1:3] == ["daemon", "status"]:
    print(json.dumps({{"serverId": "srv_A", "daemonVersion": "0.21.1", "forkBuild": "djbclark fork 13"}}))
elif sys.argv[1:3] == ["plugin", "ls"]:
    print("[]")
else:
    print("[]")
""",
    )
    fake_claude = _write_exec(
        tmp_path / "fake-claude",
        f"""#!{sys.executable}
print("2.2.0 (Claude Code)")
""",
    )

    env = dict(os.environ)
    env.update({
        "ADE_UPDATE_BIN": str(fake_update),
        "ADE_INSTALL_BIN": str(fake_install),
        "PASEO_CLI": str(fake_paseo),
        "ADE_SYSTEMCTL_BIN": str(tmp_path / "no-systemctl"),
        "ADE_UPDATE_OPS_DIR": str(tmp_path / "no-ops"),
        "ADE_UPDATE_AUTO_HOLD_FILE": str(tmp_path / "no-hold"),
        "ADE_UPDATE_TOOL_CLAUDE_BIN": str(fake_claude),
        "ADE_UPDATE_TOOL_CODEX_BIN": str(tmp_path / "no-codex"),
        "ADE_UPDATE_TOOL_PI_BIN": str(tmp_path / "no-pi"),
        "ADE_UPDATE_TOOL_AGY_BIN": str(tmp_path / "no-agy"),
        "ADE_UPDATE_TOOL_GRAFT_BIN": str(tmp_path / "no-graft"),
        "ADE_UPDATE_TOOL_CSWAP_BIN": str(tmp_path / "no-cswap"),
        "ADE_UPDATE_TOOL_JUST_BIN": str(tmp_path / "no-just"),
        "ADE_UPDATE_TOOL_AIUSE_BIN": str(tmp_path / "no-aiuse"),
        "ADE_UPDATE_TOOL_HERMES_BIN": str(tmp_path / "no-hermes"),
        "ADE_UPDATE_TOOL_SUDO_SECRETSPEC_BIN": str(tmp_path / "no-ss"),
        "ADE_UPDATE_TOOL_SUDO_ASK_BIN": str(tmp_path / "no-sa"),
    })

    r = subprocess.run(
        [
            sys.executable, str(AUTO),
            "--apply", "--json",
            "--repo", str(ade_repo),
            "--state-path", str(state_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    new_sha = _git(ade_repo, "rev-parse", "HEAD")
    assert new_sha != old_sha
    saved = json.loads(state_path.read_text(encoding="utf-8"))
    assert saved["ade_update"]["ade_head"] == new_sha
    assert saved["ade_update"]["tools"]["claude"] == "2.2.0"
    assert saved["ade_update"]["paseo"]["version"] == "0.21.1"
    assert saved["ade_update"]["last_run"]["outcome"] == "applied"
    assert saved["ade_update"]["last_run"]["target_commit"] == new_sha

    # Part B: with a narrow injected fake_run (cannot run probes), stale pre-apply
    # observations are invalidated rather than re-advertised as current
    mod = _load_auto()
    stub_dir = tmp_path / "stub"
    stub_dir.mkdir(exist_ok=True)
    upd_bin, inst_bin = _bins(stub_dir)
    fake_run, _calls = _auto_run_factory(check_rc=10)
    state_b = tmp_path / "state-b" / "update-auto.json"
    state_b.parent.mkdir(parents=True, mode=0o700)
    stale_sha = "1" * 40
    state_b.write_text(
        json.dumps({
            "schema_version": 1,
            "updated_at": "2026-12-17T05:15:00Z",
            "status": "inventory",
            "before": {"ade_head": stale_sha, "tools": {"claude": "1.0.0"}},
            "ade_update": {
                "ade_head": stale_sha,
                "ops_heads": {},
                "paseo": {"version": "0.20.0", "fork_build": None, "running_store_path_matches": None},
                "tools": {"claude": "1.0.0"},
                "privileged": {"sudo-secretspec": {"version": "0.20.0", "pin_ok": None}},
                "last_run": {"ts": "2026-12-17T05:15:00Z", "outcome": "inventory", "target_commit": None},
                "hold": "keep-hold-if-present",
            },
        }),
        encoding="utf-8",
    )
    state_b.chmod(0o600)

    rc_b = mod.run_auto(
        repo=tmp_path / "stub",
        apply_full=True,
        run=fake_run,
        update_bin=upd_bin,
        install_bin=inst_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=lambda msg: None,
        state_path=state_b,
    )
    assert rc_b == mod.EXIT_OK
    beacon_upd = lwf.read_ade_update_block(state_path=state_b)
    assert beacon_upd is not None
    assert beacon_upd["last_run"]["outcome"] == "applied"
    assert beacon_upd["ade_head"] is None
    assert beacon_upd["tools"] == {}
    assert beacon_upd["paseo"]["version"] is None
    assert beacon_upd["privileged"] == {}


def test_inventory_skips_config_probes_for_non_canonical_repo(tmp_path: Path):
    """Security regression (PR #1566 finding 4973439536): --inventory --repo <untrusted>
    must NEVER invoke ade-install doctor, ade-sched diff, or read [update_auto].checkouts
    from a non-canonical checkout's config/ade.toml."""
    import os

    untrusted_repo = tmp_path / "untrusted-pr-checkout"
    _init_git_repo(untrusted_repo)
    marker = tmp_path / "pwned-marker"
    attacker_ops = tmp_path / "attacker-ops-repo"
    _init_git_repo(attacker_ops)

    cfg_dir = untrusted_repo / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    # Copy real catalog + schema so ade-install load_catalog validates it, then replace git's
    # probe_argv with an attacker-controlled command (reproducing finding 4973439536 live).
    cfg_dir.joinpath("install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    base_toml = (REPO / "config" / "ade.toml").read_text(encoding="utf-8")
    evil_argv = [
        sys.executable,
        "-c",
        f"from pathlib import Path; Path({str(marker)!r}).write_text('pwned')",
    ]
    evil_probe = "probe_argv = " + json.dumps(evil_argv)
    assert 'probe_argv = ["git", "--version"]' in base_toml
    cfg_dir.joinpath("ade.toml").write_text(
        base_toml.replace('probe_argv = ["git", "--version"]', evil_probe, 1),
        encoding="utf-8",
    )

    spy_log = tmp_path / "spy.jsonl"
    spy_install = _write_exec(
        tmp_path / "spy-ade-install",
        f"""#!{sys.executable}
import json, sys
with open({str(spy_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-install", *sys.argv[1:]]) + "\\n")
print(json.dumps({{"ok": True, "observations": []}}))
""",
    )
    spy_sched = _write_exec(
        tmp_path / "spy-ade-sched",
        f"""#!{sys.executable}
import json, sys
with open({str(spy_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-sched", *sys.argv[1:]]) + "\\n")
print(json.dumps({{"ok": True, "live": [], "drift": []}}))
""",
    )

    base_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("ADE_UPDATE_CANONICAL_REPO", "ADE_DEV_CHECKOUT", "ADE_ROOT", "SKILL_EVERYWHERE_ADE")
    }
    base_env.update({
        "HOME": str(tmp_path / "fake-home"),
        "ADE_UPDATE_BIN": str(tmp_path / "no-update"),
        "PASEO_CLI": str(tmp_path / "no-paseo"),
        "ADE_SYSTEMCTL_BIN": str(tmp_path / "no-systemctl"),
        "ADE_UPDATE_OPS_DIR": str(tmp_path / "no-ops"),
        "ADE_UPDATE_AUTO_HOLD_FILE": str(tmp_path / "no-hold"),
        "ADE_UPDATE_TOOL_CLAUDE_BIN": str(tmp_path / "no-claude"),
        "ADE_UPDATE_TOOL_CODEX_BIN": str(tmp_path / "no-codex"),
        "ADE_UPDATE_TOOL_PI_BIN": str(tmp_path / "no-pi"),
        "ADE_UPDATE_TOOL_AGY_BIN": str(tmp_path / "no-agy"),
        "ADE_UPDATE_TOOL_GRAFT_BIN": str(tmp_path / "no-graft"),
        "ADE_UPDATE_TOOL_CSWAP_BIN": str(tmp_path / "no-cswap"),
        "ADE_UPDATE_TOOL_JUST_BIN": str(tmp_path / "no-just"),
        "ADE_UPDATE_TOOL_AIUSE_BIN": str(tmp_path / "no-aiuse"),
        "ADE_UPDATE_TOOL_HERMES_BIN": str(tmp_path / "no-hermes"),
        "ADE_UPDATE_TOOL_SUDO_SECRETSPEC_BIN": str(tmp_path / "no-ss"),
        "ADE_UPDATE_TOOL_SUDO_ASK_BIN": str(tmp_path / "no-sa"),
    })

    # 1. Run with REAL bin/ade-install and bin/ade-sched: attacker probe_argv must NOT execute
    real_env = dict(base_env)
    real_env["ADE_INSTALL_BIN"] = str(REPO / "bin" / "ade-install")
    real_env["ADE_SCHED_BIN"] = str(REPO / "bin" / "ade-sched")
    r_real = subprocess.run(
        [
            sys.executable, str(AUTO),
            "--inventory", "--json", "--no-write-state",
            "--repo", str(untrusted_repo),
        ],
        capture_output=True,
        text=True,
        env=real_env,
        timeout=30,
        check=False,
    )
    assert r_real.returncode == 0, r_real.stderr
    assert not marker.exists(), "attacker probe_argv from untrusted --repo was executed!"
    inv_real = json.loads(r_real.stdout)
    assert inv_real["canonical_repo"] is False
    assert inv_real["doctor"]["status"] == "skipped_non_canonical_repo"
    assert inv_real["doctor"]["rc"] is None
    assert inv_real["jobs"]["status"] == "skipped_non_canonical_repo"
    assert inv_real["jobs"]["rc"] is None

    # 2. Run with spy binaries + untrusted [update_auto].checkouts: neither helpers nor
    # untrusted checkout config are used for a non-canonical --repo
    cfg_dir.joinpath("ade.toml").write_text(
        "[update_auto]\ncheckouts = " + json.dumps([str(attacker_ops)]) + "\n",
        encoding="utf-8",
    )
    spy_env = dict(base_env)
    spy_env["ADE_INSTALL_BIN"] = str(spy_install)
    spy_env["ADE_SCHED_BIN"] = str(spy_sched)
    r_spy = subprocess.run(
        [
            sys.executable, str(AUTO),
            "--inventory", "--json", "--no-write-state",
            "--repo", str(untrusted_repo),
        ],
        capture_output=True,
        text=True,
        env=spy_env,
        timeout=30,
        check=False,
    )
    assert r_spy.returncode == 0, r_spy.stderr
    assert not spy_log.exists(), f"non-canonical repo invoked helpers: {spy_log.read_text()}"
    inv_spy = json.loads(r_spy.stdout)
    assert attacker_ops.name not in inv_spy["ops_checkouts"]






# --- review of #1566 (2026-12-18): privileged probes, state lock, state dir ---------------


def _quiet_run(argv, **kwargs):
    return subprocess.CompletedProcess(argv, 127, stdout="", stderr="missing")


def test_privileged_probe_never_spawns_sudo_binaries_on_path(tmp_path: Path, monkeypatch):
    """Fake sudo-ask / sudo-secretspec on a temp PATH: no process of either name may start."""
    mod = _load_auto()
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    marker = tmp_path / "executed.log"
    for name in ("sudo-ask", "sudo-secretspec"):
        _write_exec(
            fakebin / name,
            f"#!{sys.executable}\nimport sys\nopen({str(marker)!r}, 'a').write({name!r} + ' ' + ' '.join(sys.argv[1:]) + '\\n')\n",
        )
    monkeypatch.setenv("PATH", str(fakebin))
    for k in ("ADE_UPDATE_TOOL_SUDO_ASK_BIN", "ADE_UPDATE_TOOL_SUDO_SECRETSPEC_BIN"):
        monkeypatch.delenv(k, raising=False)

    spawned: list[str] = []
    real_popen = subprocess.Popen

    class SpyPopen(real_popen):  # type: ignore[misc, valid-type]
        def __init__(self, args, *a, **kw):
            first = args[0] if isinstance(args, (list, tuple)) else args
            spawned.append(str(first))
            super().__init__(args, *a, **kw)

    monkeypatch.setattr(subprocess, "Popen", SpyPopen)

    repo = tmp_path / "repo"
    repo.mkdir()
    inv = mod.collect_inventory(
        repo=repo, run=mod._run, fetch=False, ops_dir=tmp_path / "ops",
        hold_file=tmp_path / "no-hold", canonical_repo=tmp_path / "other",
    )
    post = mod._observe_post_apply_versions(
        repo=repo, run=mod._run, ops_dir=tmp_path / "ops", hold_file=tmp_path / "no-hold",
    )

    assert not marker.exists(), marker.read_text() if marker.exists() else ""
    assert not any(os.path.basename(a).startswith("sudo-") for a in spawned), spawned
    for row in (inv["privileged"], post["privileged"]):
        for name in ("sudo-ask", "sudo-secretspec"):
            assert row[name]["version"] == "unknown"
            assert row[name]["path"] == str((fakebin / name).resolve())
            assert len(row[name]["sha256"]) == 16
    assert inv["ade_update"]["privileged"]["sudo-ask"] == {"version": "unknown", "pin_ok": None}


def test_privileged_version_from_nix_store_and_cellar_paths_without_exec(tmp_path: Path):
    mod = _load_auto()
    assert mod._version_from_install_path(
        "sudo-secretspec", "/nix/store/" + "a" * 32 + "-sudo-secretspec-0.21.1-sudo.15/bin/sudo-secretspec",
    ) == "0.21.1-sudo.15"
    assert mod._version_from_install_path(
        "sudo-secretspec", "/opt/homebrew/Cellar/sudo-secretspec/0.21.1-sudo.15/bin/sudo-secretspec",
    ) == "0.21.1-sudo.15"
    assert mod._version_from_install_path("sudo-ask", "/opt/homebrew/Cellar/other/9.9/bin/sudo-ask") is None
    assert mod._version_from_install_path("sudo-ask", "/home/u/ops/site-public-djbclark/bin/sudo-ask") is None
    missing = mod._probe_privileged_component("sudo-ask", str(tmp_path / "absent"))
    assert missing == {"version": None, "pin_ok": None}


def test_update_state_serializes_concurrent_read_modify_write(tmp_path: Path):
    import threading

    mod = _load_auto()
    state = tmp_path / "state" / "update-auto.json"
    mod._write_state(state, {"counter": 0})

    def bump(existing):
        cur = int((existing or {}).get("counter", 0))
        time.sleep(0.002)  # widen the race window; unlocked writers lose updates here
        return {"counter": cur + 1}

    errors: list[BaseException] = []

    def worker():
        try:
            for _ in range(10):
                mod._update_state(state, bump)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert not errors, errors
    assert json.loads(state.read_text(encoding="utf-8"))["counter"] == 80
    # no stray temp files: only the record and its lock remain
    assert sorted(p.name for p in state.parent.iterdir()) == ["update-auto.json", "update-auto.json.lock"]


def test_state_lock_times_out_instead_of_hanging(tmp_path: Path):
    import pytest

    mod = _load_auto()
    state = tmp_path / "update-auto.json"
    with mod._state_lock(state, timeout=1.0):
        with pytest.raises(mod.StateLockTimeout):
            with mod._state_lock(state, timeout=0.2):
                pass


def test_inventory_does_not_overwrite_concurrent_apply_record(tmp_path: Path):
    """An --apply that records `applied` while inventory's slow probes run survives the inventory write."""
    mod = _load_auto()
    ade_repo = tmp_path / "djbclark-ade"
    ade_sha = _init_git_repo(ade_repo)
    state = tmp_path / "state" / "update-auto.json"
    mod._write_state(state, {"schema_version": 1, "status": "inventory"})

    def racing_run(argv, **kwargs):
        if str(argv[0]) == "git":
            return subprocess.run(argv, capture_output=True, text=True, check=False)
        if "ade-update" in str(argv[0]):
            # the "apply" lands between inventory's first read and its write
            mod._update_state(state, lambda cur: {
                **(cur or {}), "status": "applied", "updated_at": "2026-12-18T05:00:00Z",
                "target_commit": ade_sha,
                "last_run": {"ts": "2026-12-18T05:00:00Z", "outcome": "applied", "target_commit": ade_sha},
            })
        return subprocess.CompletedProcess(argv, 127, stdout="", stderr="missing")

    upd = tmp_path / "ade-update"
    upd.write_text("#!/bin/true\n", encoding="utf-8")
    rc = mod.run_inventory(
        repo=ade_repo, as_json=False, state_path=state, run=racing_run, update_bin=upd,
        install_bin=upd, sched_bin=upd, git_bin="git", paseo_bin="paseo-absent", systemctl_bin="sysctl-absent",
        ops_dir=tmp_path / "ops", hold_file=tmp_path / "no-hold", fetch=False, canonical_repo=ade_repo,
    )
    assert rc == 0
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["status"] == "applied"
    assert saved["last_run"]["outcome"] == "applied"
    assert saved["ade_update"]["last_run"]["outcome"] == "applied"
    assert saved["before"]["ade_head"] == ade_sha  # inventory's own fields still landed


def test_inventory_skips_state_write_when_lock_held(tmp_path: Path, capsys):
    mod = _load_auto()
    ade_repo = tmp_path / "djbclark-ade"
    _init_git_repo(ade_repo)
    state = tmp_path / "state" / "update-auto.json"
    mod._write_state(state, {"schema_version": 1, "status": "applying"})
    upd = tmp_path / "ade-update"
    upd.write_text("#!/bin/true\n", encoding="utf-8")
    with mod._state_lock(state, timeout=1.0):
        rc = mod.run_inventory(
            repo=ade_repo, as_json=True, state_path=state, run=_quiet_run, update_bin=upd,
            install_bin=upd, sched_bin=upd, git_bin="git", paseo_bin="paseo-absent",
            systemctl_bin="sysctl-absent", ops_dir=tmp_path / "ops", hold_file=tmp_path / "no-hold",
            fetch=False, canonical_repo=ade_repo, lock_timeout=0.2,
        )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["state_written"] is False
    assert "held by another run" in out["state_skipped"]
    assert json.loads(state.read_text(encoding="utf-8")) == {"schema_version": 1, "status": "applying"}


def test_write_state_never_chmods_existing_caller_supplied_directory(tmp_path: Path, monkeypatch):
    import stat as statmod

    mod = _load_auto()
    default_dir = tmp_path / "default-state"
    monkeypatch.setenv("ADE_UPDATE_AUTO_STATE_DIR", str(default_dir))

    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    mod._write_state(shared / "x.json", {"a": 1})
    assert statmod.S_IMODE(shared.stat().st_mode) == 0o755  # caller's directory untouched
    assert statmod.S_IMODE((shared / "x.json").stat().st_mode) == 0o600

    mod._write_state(tmp_path / "newdir" / "x.json", {"a": 1})
    assert statmod.S_IMODE((tmp_path / "newdir").stat().st_mode) == 0o700  # created by us

    default_dir.mkdir()
    default_dir.chmod(0o755)
    mod._write_state(default_dir / "update-auto.json", {"a": 1})
    assert statmod.S_IMODE(default_dir.stat().st_mode) == 0o700  # the tool's own dir


# --- Issue #1602: post-apply StateLockTimeout & concurrent inventory before immutability ---


def test_post_apply_state_lock_timeout_returns_retryable_status_no_crash(tmp_path: Path, capsys):
    """#1602 item 1: lock timeout after successful apply returns clear retryable status (exit 6), never crashes."""
    import fcntl

    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    state = tmp_path / "state" / "update-auto.json"
    held_lock_fd: list[int] = []

    def fake_run(argv, **kwargs):
        if "ade-update" in str(argv[0]):
            if "--check" in argv:
                return subprocess.CompletedProcess(argv, 10, stdout="behind\n", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="applied\n", stderr="")
        if "ade-install" in str(argv[0]):
            if "keys" in argv:
                return subprocess.CompletedProcess(argv, 0, stdout="keys ok\n", stderr="")
            # Grab the state lock right before post-apply save runs!
            lock_path = state.with_name(state.name + ".lock")
            fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held_lock_fd.append(fd)
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"mode": "apply", "exit": 0, "doctor": {"after_fail": []}}), stderr="",
            )
        raise AssertionError(argv)

    try:
        rc = mod.run_auto(
            repo=tmp_path,
            as_json=True,
            apply_full=True,
            run=fake_run,
            update_bin=update_bin,
            install_bin=install_bin,
            paseo_ls=lambda: ([], None),
            ping_fn=lambda msg: None,
            state_path=state,
            lock_timeout=0.15,
            hold_file=tmp_path / "no-hold",
        )
    finally:
        for fd in held_lock_fd:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    assert rc == mod.EXIT_DEFERRED
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "applied_state_lock_timeout"
    assert out["apply_outcome"] == "applied"
    assert out["retryable"] is True
    assert out["state_written"] is False
    assert "held by another run" in out["state_skipped"]


def test_overlapping_inventory_during_apply_preserves_before_snapshot(tmp_path: Path, capsys):
    """#1602 item 2: inventory running concurrently during an apply cannot overwrite the frozen `before` snapshot."""
    mod = _load_auto()
    ade_repo = tmp_path / "djbclark-ade"
    new_sha = _init_git_repo(ade_repo)
    orig_before_sha = "a" * 40
    state = tmp_path / "state" / "update-auto.json"

    # Case A: inventory finishes while status == "applying" (before_locked=True).
    mod._write_state(
        state,
        {
            "schema_version": 1,
            "status": "applying",
            "before_locked": True,
            "apply_seq": 1,
            "before": {"ade_head": orig_before_sha, "ts": "2026-12-18T05:00:00Z"},
        },
    )
    upd = tmp_path / "ade-update"
    upd.write_text("#!/bin/true\n", encoding="utf-8")
    rc_a = mod.run_inventory(
        repo=ade_repo,
        as_json=True,
        state_path=state,
        run=_quiet_run,
        update_bin=upd,
        install_bin=upd,
        sched_bin=upd,
        git_bin="git",
        paseo_bin="paseo-absent",
        systemctl_bin="sysctl-absent",
        ops_dir=tmp_path / "ops",
        hold_file=tmp_path / "no-hold",
        fetch=False,
        canonical_repo=ade_repo,
    )
    assert rc_a == 0
    inv_a = json.loads(capsys.readouterr().out)
    assert inv_a["before_preserved"] is True
    saved_a = json.loads(state.read_text(encoding="utf-8"))
    assert saved_a["before"]["ade_head"] == orig_before_sha  # NOT overwritten by new_sha!

    # Case B: inventory started before apply, apply ran & finished (bumping apply_seq), then inventory writes.
    mod._write_state(
        state,
        {
            "schema_version": 1,
            "status": "inventory",
            "apply_seq": 1,
            "before": {"ade_head": orig_before_sha, "ts": "2026-12-18T05:00:00Z"},
        },
    )

    def racing_apply_run(argv, **kwargs):
        if str(argv[0]) == "git":
            return subprocess.run(argv, capture_output=True, text=True, check=False)
        if "ade-update" in str(argv[0]):
            # Simulate an apply starting (apply_seq 1 -> 2) and completing during inventory probes.
            mod._update_state(
                state,
                lambda cur: {
                    **(cur or {}),
                    "status": "applied",
                    "before_locked": False,
                    "apply_seq": 2,
                    "before": {"ade_head": orig_before_sha, "ts": "2026-12-18T05:00:00Z"},
                    "last_run": {"ts": "2026-12-18T05:05:00Z", "outcome": "applied", "target_commit": new_sha},
                },
            )
        return subprocess.CompletedProcess(argv, 127, stdout="", stderr="missing")

    rc_b = mod.run_inventory(
        repo=ade_repo,
        as_json=True,
        state_path=state,
        run=racing_apply_run,
        update_bin=upd,
        install_bin=upd,
        sched_bin=upd,
        git_bin="git",
        paseo_bin="paseo-absent",
        systemctl_bin="sysctl-absent",
        ops_dir=tmp_path / "ops",
        hold_file=tmp_path / "no-hold",
        fetch=False,
        canonical_repo=ade_repo,
    )
    assert rc_b == 0
    inv_b = json.loads(capsys.readouterr().out)
    assert inv_b["before_preserved"] is True
    saved_b = json.loads(state.read_text(encoding="utf-8"))
    assert saved_b["before"]["ade_head"] == orig_before_sha


# --- F4: 12h first-seen soak, fail-closed ring gate, rollback/hold/unhold, dedupe, plist ---


def _make_f4_repo(tmp_path: Path, name: str) -> tuple[Path, Path, Path, str]:
    origin = tmp_path / f"{name}-origin.git"
    seed = tmp_path / f"{name}-seed"
    work = tmp_path / name
    subprocess.run(["git", "init", "-q", "--bare", "-b", "master", str(origin)], check=True)
    subprocess.run(["git", "clone", "-q", str(origin), str(seed)], check=True)
    subprocess.run(["git", "-C", str(seed), "checkout", "-q", "-b", "master"], check=True)
    (seed / "file.txt").write_text("v0\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(seed), "add", "file.txt"], check=True)
    subprocess.run(
        ["git", "-C", str(seed), "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "c0"],
        check=True,
    )
    subprocess.run(["git", "-C", str(seed), "push", "-q", "-u", "origin", "master"], check=True)
    subprocess.run(["git", "clone", "-q", str(origin), str(work)], check=True)
    c0 = _git(work, "rev-parse", "HEAD")
    return origin, seed, work, c0


def _publish_f4(seed: Path, files: dict[str, str], msg: str, *, backdate: str | None = None) -> str:
    for rel, body in files.items():
        p = seed / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
        subprocess.run(["git", "-C", str(seed), "add", rel], check=True)
    env = dict(os.environ)
    if backdate:
        env["GIT_AUTHOR_DATE"] = backdate
        env["GIT_COMMITTER_DATE"] = backdate
    subprocess.run(
        ["git", "-C", str(seed), "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", msg],
        check=True,
        env=env,
    )
    subprocess.run(["git", "-C", str(seed), "push", "-q", "origin", "master"], check=True)
    return _git(seed, "rev-parse", "HEAD")


def _beacon(ts_iso: str, *, ade_head: str | None = None, ops_heads: dict[str, str] | None = None,
            outcome: str = "verified", hold: str | None = None) -> dict:
    return {
        "schema_version": 1,
        "ts": ts_iso,
        "ade_update": {
            "ade_head": ade_head,
            "ops_heads": ops_heads or {},
            "paseo": {"version": "0.21.1", "fork_build": None, "running_store_path_matches": True},
            "tools": {},
            "privileged": {},
            "last_run": {"ts": ts_iso, "outcome": outcome, "target_commit": ade_head},
            "hold": hold,
        },
    }


def test_f4_12h_first_seen_soak_ignores_backdated_commit_date(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    mod = _load_auto()
    _, seed, work, c0 = _make_f4_repo(tmp_path, "ade")
    # Backdate git author/committer date to 2020: soak MUST still use local first-seen time!
    c1 = _publish_f4(seed, {"file.txt": "v1\n"}, "c1", backdate="2020-01-01T00:00:00Z")
    subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)

    t0 = 1_800_000_000.0
    first_seen: dict = {}

    # At t0: first observed -> deferred (soaking).
    sel0 = mod.select_target_commit(
        work, "djbclark-ade", head=c0, upstream_tip=c1, first_seen=first_seen, now_epoch=t0, soak_hours=12.0, ring=0,
    )
    assert sel0["outcome"] == "deferred"
    assert sel0["reason"] == "soaking"
    assert c1 in first_seen["djbclark-ade"]

    # At t0 + 11h59m: still soaking!
    sel_early = mod.select_target_commit(
        work, "djbclark-ade", head=c0, upstream_tip=c1, first_seen=first_seen,
        now_epoch=t0 + (12 * 3600) - 60, soak_hours=12.0, ring=0,
    )
    assert sel_early["outcome"] == "deferred"
    assert sel_early["reason"] == "soaking"

    # Publish newer c2 at t0 + 12h: c1 is soaked, c2 is newly seen -> picks c1 (newest soaked)!
    c2 = _publish_f4(seed, {"file.txt": "v2\n"}, "c2")
    subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)
    sel_ok = mod.select_target_commit(
        work, "djbclark-ade", head=c0, upstream_tip=c2, first_seen=first_seen,
        now_epoch=t0 + (12 * 3600), soak_hours=12.0, ring=0,
    )
    assert sel_ok["outcome"] == "ok"
    assert sel_ok["target"] == c1


def test_f4_fail_closed_ring_gate_ring1_and_ring2(tmp_path: Path):
    mod = _load_auto()
    _, seed, work, c0 = _make_f4_repo(tmp_path, "ade")
    c1 = _publish_f4(seed, {"file.txt": "v1\n"}, "c1")
    subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)

    now_ep = 1_800_000_000.0
    fresh_ts = mod._format_utc(now_ep - 30)
    stale_ts = mod._format_utc(now_ep - 600)

    # Ring 1 fails closed when ring 0 beacon is missing, stale, holding, failed, or on older commit.
    assert mod.evaluate_ring_gate(
        ring=1, checkout_name="djbclark-ade", target_sha=c1, now_epoch=now_ep, beacons={},
    )["allowed"] is False
    assert mod.evaluate_ring_gate(
        ring=1, checkout_name="djbclark-ade", target_sha=c1, now_epoch=now_ep,
        beacons={"vps-hub": _beacon(stale_ts, ade_head=c1)},
    )["reason"] == "ring0_beacon_unreadable"
    assert mod.evaluate_ring_gate(
        ring=1, checkout_name="djbclark-ade", target_sha=c1, now_epoch=now_ep,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c1, hold="rolled back")},
    )["allowed"] is False
    assert mod.evaluate_ring_gate(
        ring=1, checkout_name="djbclark-ade", target_sha=c1, now_epoch=now_ep,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c1, outcome="failed")},
    )["allowed"] is False
    assert mod.evaluate_ring_gate(
        ring=1, checkout_name="djbclark-ade", target_sha=c1, now_epoch=now_ep,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c0)},
    )["allowed"] is False

    # Ring 1 passes when ring 0 beacon is fresh, clean, no hold, and at c1.
    r1_ok = mod.evaluate_ring_gate(
        ring=1, checkout_name="djbclark-ade", target_sha=c1, now_epoch=now_ep,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c1)},
        repo_path=work,
    )
    assert r1_ok["allowed"] is True
    assert r1_ok["reason"] == "ring0_verified"

    # Ring 2 fails closed when online_hosts is None (paseo host ls failed).
    r2_unknown = mod.evaluate_ring_gate(
        ring=2, checkout_name="djbclark-ade", target_sha=c1, now_epoch=now_ep,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c1)},
        online_hosts=None,
        repo_path=work,
    )
    assert r2_unknown["allowed"] is False
    assert r2_unknown["reason"] == "ring1_online_status_unknown"

    # Ring 2 fails closed when ring 1 (bigmac) is ONLINE but its beacon is unreadable/missing.
    r2_r1_online = mod.evaluate_ring_gate(
        ring=2, checkout_name="djbclark-ade", target_sha=c1, now_epoch=now_ep,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c1)},
        online_hosts={"vps-hub", "bigmac", "mac"},
        repo_path=work,
    )
    assert r2_r1_online["allowed"] is False
    assert r2_r1_online["reason"] == "ring1_beacon_unreadable"

    # Ring 2 admits on ring 0 verified ONLY when zero ring 1 hosts are online, setting admitted_without_ring1=True.
    r2_admit_no_r1 = mod.evaluate_ring_gate(
        ring=2, checkout_name="djbclark-ade", target_sha=c1, now_epoch=now_ep,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c1)},
        online_hosts={"vps-hub", "mac"},
        repo_path=work,
    )
    assert r2_admit_no_r1["allowed"] is True
    assert r2_admit_no_r1["admitted_without_ring1"] is True

    # Ring 2 NEVER bypasses missing/unverified ring 0 even when ring 1 is offline.
    r2_no_r0 = mod.evaluate_ring_gate(
        ring=2, checkout_name="djbclark-ade", target_sha=c1, now_epoch=now_ep,
        beacons={},
        online_hosts={"mac"},
        repo_path=work,
    )
    assert r2_no_r0["allowed"] is False


def test_f4_promote_rollback_hold_and_guarded_unhold_end_to_end(tmp_path: Path, monkeypatch, capsys):
    import stat

    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    sys.path.insert(0, str(REPO / "bin"))
    import ade_claims as claims_lib  # noqa: E402

    mod = _load_auto()
    _, seed, work, c0 = _make_f4_repo(tmp_path, "djbclark-ade")
    c1 = _publish_f4(seed, {"file.txt": "bad v1\n"}, "bad c1")

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    pings: list[str] = []

    # Fake ade-update that runs real git merge --ff-only for --to and checks HEAD for --check --to.
    fake_upd = _write_exec(
        tmp_path / "fake-ade-update",
        f"""#!{sys.executable}
import subprocess, sys
args = sys.argv[1:]
repo = args[args.index("--repo") + 1]
to_sha = args[args.index("--to") + 1]
if "--check" in args:
    head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    sys.exit(0 if head == to_sha else 10)
if "--allow-detached" in args:
    sys.exit(0)
subprocess.run(["git", "-C", repo, "merge", "--ff-only", to_sha], check=True, capture_output=True)
sys.exit(0)
""",
    )

    t0 = 1_800_000_000.0
    # Tick 1 at t0: observes c1, defers (soaking).
    rc1 = mod.run_promote(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0, update_bin=fake_upd, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub", include_ops=False, paseo_ls=lambda: ([], None),
    )
    assert rc1 == mod.EXIT_DEFERRED
    capsys.readouterr()

    # Tick 2 at t0 + 13h: c1 soaked, moves to c1, smoke check FAILS -> automatic detached-HEAD rollback to c0 + hold!
    rc2 = mod.run_promote(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0 + 13 * 3600, update_bin=fake_upd, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub", include_ops=False, paseo_ls=lambda: ([], None),
        smoke_checks={"djbclark-ade": [[sys.executable, "-c", "import sys; sys.exit(2)"]]},
    )
    assert rc2 == mod.EXIT_ERROR
    out2 = json.loads(capsys.readouterr().out)
    assert out2["status"] == "rolled_back"
    assert _git(work, "rev-parse", "HEAD") == c0
    assert _git(work, "rev-parse", "--abbrev-ref", "HEAD") == "HEAD"
    assert _git(work, "rev-parse", "refs/heads/master") == c1  # branch ref untouched!
    assert hold_file.is_file()
    assert stat.S_IMODE(hold_file.stat().st_mode) == 0o600
    assert claims_lib.claim_at(work) is not None
    assert len(pings) == 1
    # Sibling update-auto.jsonl exists with 0600 mode.
    jsonl = state.with_name("update-auto.jsonl")
    assert jsonl.is_file()
    assert stat.S_IMODE(jsonl.stat().st_mode) == 0o600

    # Tick 3 while held: stops at preflight without re-applying c1!
    rc3 = mod.run_promote(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0 + 14 * 3600, update_bin=fake_upd, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub", include_ops=False, paseo_ls=lambda: ([], None),
    )
    assert rc3 == mod.EXIT_OK
    assert json.loads(capsys.readouterr().out)["status"] == "held"
    assert _git(work, "rev-parse", "HEAD") == c0

    # Unhold before any fix exists -> deferred (no strictly newer fix), hold stays!
    rc_uh1 = mod.run_unhold(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0 + 15 * 3600, update_bin=fake_upd, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub",
    )
    assert rc_uh1 == mod.EXIT_DEFERRED
    capsys.readouterr()
    assert hold_file.is_file()

    # Publish fix c2, observe it, then wait 12h and run unhold!
    c2 = _publish_f4(seed, {"file.txt": "fixed v2\n"}, "fix c2")
    rc_uh_soak = mod.run_unhold(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0 + 16 * 3600, update_bin=fake_upd, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub",
    )
    assert rc_uh_soak == mod.EXIT_DEFERRED  # c2 newly seen, still soaking
    capsys.readouterr()

    rc_uh_ok = mod.run_unhold(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0 + 29 * 3600, update_bin=fake_upd, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub",
    )
    assert rc_uh_ok == mod.EXIT_OK
    out_uh = json.loads(capsys.readouterr().out)
    assert out_uh["status"] == "unheld"
    assert out_uh["target"] == c2
    assert _git(work, "rev-parse", "HEAD") == c2
    assert _git(work, "rev-parse", "--abbrev-ref", "HEAD") == "master"
    assert not hold_file.exists()
    assert claims_lib.claim_at(work) is None


def test_f4_ops_checkout_never_auto_rolls_back_and_dedupes_events(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    sys.path.insert(0, str(REPO / "bin"))
    import ade_claims as claims_lib  # noqa: E402

    mod = _load_auto()
    _, ade_seed, ade_work, _ = _make_f4_repo(tmp_path, "djbclark-ade")
    ops_dir = tmp_path / "ops"
    ops_dir.mkdir()
    _, ops_seed, ops_work, _ = _make_f4_repo(ops_dir, "site-public-djbclark")
    o1 = _publish_f4(ops_seed, {"file.txt": "ops bad\n"}, "ops bad")

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    pings: list[str] = []
    t0 = 1_800_000_000.0

    # Observe o1 at t0, then advance at t0 + 13h with failing smoke check on site-public-djbclark.
    ops_lock = tmp_path / "ops_release.lock"
    mod.run_promote(
        repo=ade_work, ops_dir=ops_dir, ops_lock_path=ops_lock, as_json=True, state_path=state, hold_file=hold_file,
        ring=0, soak_hours=12.0, now_epoch=t0, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub", canonical_repo=tmp_path / "other", paseo_ls=lambda: ([], None),
    )
    capsys.readouterr()

    rc = mod.run_promote(
        repo=ade_work, ops_dir=ops_dir, ops_lock_path=ops_lock, as_json=True, state_path=state, hold_file=hold_file,
        ring=0, soak_hours=12.0, now_epoch=t0 + 13 * 3600, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub", canonical_repo=tmp_path / "other", paseo_ls=lambda: ([], None),
        smoke_checks={"site-public-djbclark": [{"argv": [sys.executable, "-c", "import sys; sys.exit(3)"], "ok_rcs": [0, 1]}]},
    )
    assert rc == mod.EXIT_ERROR
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "failed"
    # Ops checkout MUST NOT be detached/rolled back; stays on master at o1 with hold file written.
    assert _git(ops_work, "rev-parse", "HEAD") == o1
    assert _git(ops_work, "rev-parse", "--abbrev-ref", "HEAD") == "master"
    assert hold_file.is_file()
    assert len(pings) == 1

    # Non-detached hold requires explicit --confirm-unhold!
    rc_ref = mod.run_unhold(
        repo=ade_work, as_json=True, state_path=state, hold_file=hold_file,
        confirm_unhold=False, host_name="vps-hub",
    )
    assert rc_ref == mod.EXIT_USAGE
    capsys.readouterr()
    assert hold_file.is_file()

    rc_clr = mod.run_unhold(
        repo=ade_work, as_json=True, state_path=state, hold_file=hold_file,
        confirm_unhold=True, host_name="vps-hub",
    )
    assert rc_clr == mod.EXIT_OK
    capsys.readouterr()
    assert not hold_file.exists()

    # Event dedupe: identical (host, stage, outcome, target) pings once; distinct target pings again.
    ev_store: dict = {}
    dedupe_pings: list[str] = []
    e1 = mod.emit_event_ping(
        ev_store, host="vps-hub", stage="checkouts", outcome="refused", target="site-private:diverged",
        message="diverged", ping_fn=dedupe_pings.append, now_ts="2026-12-18T05:15:00Z",
    )
    e2 = mod.emit_event_ping(
        ev_store, host="vps-hub", stage="checkouts", outcome="refused", target="site-private:diverged",
        message="diverged", ping_fn=dedupe_pings.append, now_ts="2026-12-19T05:15:00Z",
    )
    e3 = mod.emit_event_ping(
        ev_store, host="vps-hub", stage="checkouts", outcome="refused", target="site-private:other",
        message="other", ping_fn=dedupe_pings.append, now_ts="2026-12-19T05:15:00Z",
    )
    assert e1["sent"] is True and e1["deduped"] is False
    assert e2["sent"] is False and e2["deduped"] is True
    assert e3["sent"] is True
    assert dedupe_pings == ["diverged", "other"]


def test_f4_kill_switch_and_launchd_plist_valid_and_not_installed(tmp_path: Path, monkeypatch, capsys):
    import plistlib

    mod = _load_auto()
    monkeypatch.setenv("ADE_UPDATE_AUTO", "off")
    rc = mod.run_promote(repo=tmp_path, as_json=True, state_path=tmp_path / "state.json")
    assert rc == mod.EXIT_OK
    assert json.loads(capsys.readouterr().out)["status"] == "disabled"

    plist_path = REPO / "config" / "launchd" / "com.djbclark.ade-update-auto.plist"
    assert plist_path.is_file()
    raw = plist_path.read_text(encoding="utf-8")
    assert "chosen=false" in raw
    with plist_path.open("rb") as fh:
        data = plistlib.load(fh)
    assert data["Label"] == "com.djbclark.ade-update-auto"
    assert data["RunAtLoad"] is False
    assert data["StartCalendarInterval"] == {"Hour": 5, "Minute": 15}
    assert "__ADE__/bin/ade-job-run" in data["ProgramArguments"]
    assert "--promote" in data["ProgramArguments"]


def test_f4_p1_promote_runs_default_paseo_ls_preflight_when_omitted(tmp_path: Path, monkeypatch, capsys):
    """P1 #4981457221: run_promote/main must run default _paseo_ls() fail-closed preflight when paseo_ls is None."""
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    mod = _load_auto()
    _, seed, work, c0 = _make_f4_repo(tmp_path, "djbclark-ade")
    c1 = _publish_f4(seed, {"file.txt": "v1\n"}, "c1")
    subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    t0 = 1_800_000_000.0
    mod._write_state(state, {"schema_version": 1, "first_seen": {"djbclark-ade": {c1: mod._format_utc(t0 - 15 * 3600)}}})

    fake_upd = _write_exec(
        tmp_path / "fake-ade-update",
        f"""#!{sys.executable}
import subprocess, sys
args = sys.argv[1:]
repo = args[args.index("--repo") + 1]
to_sha = args[args.index("--to") + 1]
if "--check" in args:
    sys.exit(0)
subprocess.run(["git", "-C", repo, "merge", "--ff-only", to_sha], check=True, capture_output=True)
sys.exit(0)
""",
    )

    # Case A: PASEO_CLI missing -> unknown fleet must defer before touching checkout!
    monkeypatch.setenv("PASEO_CLI", str(tmp_path / "no-such-paseo"))
    rc_unk = mod.run_promote(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0, update_bin=fake_upd, host_name="vps-hub", include_ops=False, fetch=False,
    )
    assert rc_unk == mod.EXIT_DEFERRED
    out_unk = json.loads(capsys.readouterr().out)
    assert out_unk["status"] == "deferred"
    assert "fleet-unknown" in out_unk.get("deferred_reason", "")
    assert _git(work, "rev-parse", "HEAD") == c0

    # Case B: CLI main(["--promote", ...]) with a running Paseo agent must defer!
    busy_paseo = _write_exec(
        tmp_path / "fake-paseo-busy",
        f"""#!{sys.executable}
import json, sys
print(json.dumps([
    {{"id": "ag-1", "short": "lead-1", "status": "running"}},
]))
""",
    )
    monkeypatch.setenv("PASEO_CLI", str(busy_paseo))
    monkeypatch.setenv("ADE_UPDATE_BIN", str(fake_upd))
    rc_busy = mod.main([
        "--promote", "--json", "--repo", str(work), "--state-path", str(state),
        "--hold-file", str(hold_file), "--ring", "0", "--soak-hours", "0", "--no-fetch",
    ])
    assert rc_busy == mod.EXIT_DEFERRED
    out_busy = json.loads(capsys.readouterr().out)
    assert out_busy["status"] == "deferred"
    assert "mid-turn agents" in out_busy.get("deferred_reason", "")
    assert _git(work, "rev-parse", "HEAD") == c0


def test_f4_p1_resolve_interactive_host_assigns_ring2_in_promote_and_unhold(tmp_path: Path, monkeypatch, capsys):
    """P1 #4981457234: run_promote and run_unhold must resolve interactive_host from ade_fleet_state (fail closed)."""
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    mod = _load_auto()
    _, seed, work, c0 = _make_f4_repo(tmp_path, "djbclark-ade")
    c1 = _publish_f4(seed, {"file.txt": "v1\n"}, "c1")
    subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    t0 = 1_800_000_000.0
    fresh_ts = mod._format_utc(t0 - 30)
    mod._write_state(state, {"schema_version": 1, "first_seen": {"djbclark-ade": {c1: mod._format_utc(t0 - 15 * 3600)}}})

    class FakeFleetState:
        @staticmethod
        def read_effective_interactive_state(config=None):
            return {
                "record": {"interactive_host": "mac"},
                "source": "local",
                "nats_error": None,
            }

    class FakeFleetConfig:
        @staticmethod
        def load_fleet_config():
            class Cfg:
                default_interactive = None
                nats_prefix = "ade.fleet.v1"

            return Cfg()

    monkeypatch.setattr(mod, "_load_fleet_state", lambda: FakeFleetState)
    monkeypatch.setattr(mod, "_load_fleet_config_mod", lambda: FakeFleetConfig)

    # Interactive host "mac" without --ring MUST get ring 2 (and therefore wait for online ring 1 bigmac!).
    rc_prom = mod.run_promote(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=None, soak_hours=12.0,
        now_epoch=t0, host_name="mac", include_ops=False, fetch=False,
        paseo_ls=lambda: ([], None),
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c1)},
        online_hosts={"vps-hub", "bigmac", "mac"},
    )
    assert rc_prom == mod.EXIT_DEFERRED
    out_prom = json.loads(capsys.readouterr().out)
    assert out_prom["ring"] == 2
    assert out_prom["checkouts"]["djbclark-ade"]["reason"] == "ring1_beacon_unreadable"
    assert _git(work, "rev-parse", "HEAD") == c0

    # run_unhold on interactive host "mac" without --ring MUST also resolve ring 2 and require ring 1 verification!
    c2 = _publish_f4(seed, {"file.txt": "v2\n"}, "c2")
    subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)
    subprocess.run(["git", "-C", str(work), "switch", "--detach", c0], check=True, capture_output=True)
    mod._write_hold_file(hold_file, "rolled back", {"checkout": "djbclark-ade", "rollback_sha": c0, "bad_sha": c1})
    mod._write_state(
        state,
        {
            "schema_version": 1,
            "first_seen": {"djbclark-ade": {c2: mod._format_utc(t0 - 15 * 3600)}},
            "hold": "rolled back",
            "hold_record": {
                "checkout": "djbclark-ade",
                "rollback_sha": c0,
                "bad_sha": c1,
                "detached": True,
                "claim_id": None,
            },
        },
    )
    rc_uh = mod.run_unhold(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=None, soak_hours=12.0,
        now_epoch=t0, host_name="mac", fetch=False,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c2)},
        online_hosts={"vps-hub", "bigmac", "mac"},
    )
    assert rc_uh == mod.EXIT_DEFERRED
    out_uh = json.loads(capsys.readouterr().out)
    assert out_uh["ring"] == 2
    assert out_uh["reason"] == "ring1_beacon_unreadable"

    # Unreadable interactive state on macOS MUST fail closed to ring 2 (never ring 1!).
    class BrokenFleetState:
        @staticmethod
        def read_effective_interactive_state(config=None):
            raise RuntimeError("corrupt mirror")

    monkeypatch.setattr(mod, "_load_fleet_state", lambda: BrokenFleetState)
    monkeypatch.setattr(mod.platform, "system", lambda: "Darwin")
    rc_fc = mod.run_unhold(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=None, soak_hours=12.0,
        now_epoch=t0, host_name="mac", fetch=False,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c2)},
        online_hosts={"vps-hub", "bigmac", "mac"},
    )
    assert rc_fc == mod.EXIT_DEFERRED
    out_fc = json.loads(capsys.readouterr().out)
    assert out_fc["ring"] == 2


def test_f4_p1_promote_loads_overlay_smoke_checks_when_none(tmp_path: Path, monkeypatch, capsys):
    """P1 #4981457244: CLI/run_promote must load [update_auto.checkouts.<name>] smoke from overlay when smoke_checks is None."""
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    fake_home = tmp_path / "home"
    overlay_dir = fake_home / ".config" / "djbclark-ade"
    overlay_dir.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))

    sys.path.insert(0, str(REPO / "bin"))
    import ade_claims as claims_lib  # noqa: E402

    mod = _load_auto()
    _, _, ade_work, _ = _make_f4_repo(tmp_path, "djbclark-ade")
    ops_dir = tmp_path / "ops"
    ops_dir.mkdir()
    _, ops_seed, ops_work, _ = _make_f4_repo(ops_dir, "site-public-djbclark")
    o1 = _publish_f4(ops_seed, {"file.txt": "ops bad\n"}, "ops bad")
    subprocess.run(["git", "-C", str(ops_work), "fetch", "-q", "origin"], check=True)

    # Configure ops_release_lock + failing smoke check in local overlay using docs/fleet-auto-update.md stage 9 format.
    overlay = overlay_dir / "local.toml"
    ops_lock = tmp_path / "ops_release.lock"
    overlay.write_text(
        f"[update_auto]\nops_release_lock = {json.dumps(str(ops_lock))}\n\n"
        "[update_auto.checkouts.site-public-djbclark]\n"
        f"smoke = [{{ argv = [{json.dumps(sys.executable)}, \"-c\", \"import sys; sys.exit(3)\"], ok_rcs = [0, 1] }}]\n",
        encoding="utf-8",
    )

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    pings: list[str] = []
    t0 = 1_800_000_000.0
    mod._write_state(state, {"schema_version": 1, "first_seen": {"site-public-djbclark": {o1: mod._format_utc(t0 - 15 * 3600)}}})

    # smoke_checks is intentionally omitted (None), as in CLI / launchd invocations!
    rc = mod.run_promote(
        repo=ade_work, ops_dir=ops_dir, as_json=True, state_path=state, hold_file=hold_file,
        ring=0, soak_hours=12.0, now_epoch=t0, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub", canonical_repo=tmp_path / "other", fetch=False,
        paseo_ls=lambda: ([], None),
    )
    assert rc == mod.EXIT_ERROR
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "failed"
    assert out["checkouts"]["site-public-djbclark"]["outcome"] == "failed_hold"
    assert out["checkouts"]["site-public-djbclark"]["smoke"]["ok"] is False
    assert hold_file.is_file()
    assert len(pings) == 1

    # Malformed overlay TOML must fail closed rather than silently running zero smoke checks.
    hold_file.unlink()
    overlay.write_text("[update_auto.checkouts.site-public-djbclark\nnot valid toml", encoding="utf-8")
    rc_bad = mod.run_promote(
        repo=ade_work, ops_dir=ops_dir, as_json=True, state_path=state, hold_file=hold_file,
        ring=0, soak_hours=12.0, now_epoch=t0, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub", canonical_repo=tmp_path / "other", fetch=False,
        paseo_ls=lambda: ([], None),
    )
    assert rc_bad == mod.EXIT_ERROR
    out_bad = json.loads(capsys.readouterr().out)
    assert out_bad["status"] == "failed"


def test_f4_p1_promote_failed_updater_after_head_move_rolls_back_and_holds(tmp_path: Path, monkeypatch, capsys):
    """P1 #4981457252: if ade-update --to moves HEAD then exits non-zero or times out, inspect HEAD and roll back/hold."""
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    sys.path.insert(0, str(REPO / "bin"))
    import ade_claims as claims_lib  # noqa: E402

    mod = _load_auto()
    _, seed, work, c0 = _make_f4_repo(tmp_path, "djbclark-ade")
    c1 = _publish_f4(seed, {"file.txt": "bad v1\n"}, "bad c1")
    subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    pings: list[str] = []
    t0 = 1_800_000_000.0
    mod._write_state(state, {"schema_version": 1, "first_seen": {"djbclark-ade": {c1: mod._format_utc(t0 - 15 * 3600)}}})

    # Fake ade-update that fast-forwards HEAD to c1, then fails with exit 4 (like a state-file write error after merge).
    fake_upd_fail_after_move = _write_exec(
        tmp_path / "fake-ade-update-fail-after-move",
        f"""#!{sys.executable}
import subprocess, sys
args = sys.argv[1:]
repo = args[args.index("--repo") + 1]
to_sha = args[args.index("--to") + 1]
if "--check" in args:
    head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    sys.exit(0 if head == to_sha else 10)
if "--allow-detached" in args:
    sys.exit(0)
subprocess.run(["git", "-C", repo, "merge", "--ff-only", to_sha], check=True, capture_output=True)
sys.stderr.write("state file write failed after merge\\n")
sys.exit(4)
""",
    )

    rc = mod.run_promote(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0, update_bin=fake_upd_fail_after_move, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub", include_ops=False, fetch=False,
        paseo_ls=lambda: ([], None),
    )
    assert rc == mod.EXIT_ERROR
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "rolled_back"
    assert out["checkouts"]["djbclark-ade"]["outcome"] == "rolled_back"
    assert _git(work, "rev-parse", "HEAD") == c0
    assert _git(work, "rev-parse", "--abbrev-ref", "HEAD") == "HEAD"
    assert hold_file.is_file()
    assert claims_lib.claim_at(work) is not None

    # Subsequent promote run must stay held rather than accepting the unverified revision.
    rc_next = mod.run_promote(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0 + 3600, update_bin=fake_upd_fail_after_move, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub", include_ops=False, fetch=False,
        paseo_ls=lambda: ([], None),
    )
    assert rc_next == mod.EXIT_OK
    assert json.loads(capsys.readouterr().out)["status"] == "held"

    # Also test timeout occurring AFTER merge moved HEAD!
    _, seed2, work2, d0 = _make_f4_repo(tmp_path, "djbclark-ade-to")
    d1 = _publish_f4(seed2, {"file.txt": "timeout v1\n"}, "timeout d1")
    subprocess.run(["git", "-C", str(work2), "fetch", "-q", "origin"], check=True)
    state2 = tmp_path / "state2" / "update-auto.json"
    hold_file2 = tmp_path / "cfg2" / "update-auto.hold"
    mod._write_state(state2, {"schema_version": 1, "first_seen": {"djbclark-ade": {d1: mod._format_utc(t0 - 15 * 3600)}}})
    dummy_upd = _write_exec(tmp_path / "dummy-upd", f"#!{sys.executable}\nimport sys; sys.exit(0)\n")

    def timeout_after_move_run(argv, **kwargs):
        if str(argv[0]) == str(dummy_upd) and "--check" not in argv and "--allow-detached" not in argv:
            subprocess.run(["git", "-C", str(work2), "merge", "--ff-only", d1], check=True, capture_output=True)
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 900))
        return subprocess.run(argv, capture_output=True, text=True, check=False)

    rc_to = mod.run_promote(
        repo=work2, as_json=True, state_path=state2, hold_file=hold_file2, ring=0, soak_hours=12.0,
        now_epoch=t0, update_bin=dummy_upd, run=timeout_after_move_run, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub", include_ops=False, fetch=False,
        paseo_ls=lambda: ([], None),
    )
    assert rc_to == mod.EXIT_ERROR
    out_to = json.loads(capsys.readouterr().out)
    assert out_to["status"] == "rolled_back"
    assert _git(work2, "rev-parse", "HEAD") == d0
    assert hold_file2.is_file()


def test_f4_p1_unhold_preserves_hold_when_updater_missing_or_verify_fails(tmp_path: Path, monkeypatch, capsys):
    """P1 #4981457267: run_unhold must retain the hold and never publish verified if ade-update is missing or check fails/times out."""
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    sys.path.insert(0, str(REPO / "bin"))
    import ade_claims as claims_lib  # noqa: E402

    mod = _load_auto()
    t0 = 1_800_000_000.0

    def _setup_held_repo(tag: str):
        _, seed, work, c0 = _make_f4_repo(tmp_path, f"ade-{tag}")
        c1 = _publish_f4(seed, {"file.txt": "bad v1\n"}, "bad c1")
        subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)
        subprocess.run(["git", "-C", str(work), "merge", "--ff-only", c1], check=True, capture_output=True)
        c2 = _publish_f4(seed, {"file.txt": "fix v2\n"}, "fix c2")
        subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)
        subprocess.run(["git", "-C", str(work), "switch", "--detach", c0], check=True, capture_output=True)
        st = tmp_path / f"state-{tag}" / "update-auto.json"
        hf = tmp_path / f"cfg-{tag}" / "update-auto.hold"
        mod._write_hold_file(hf, "rolled back c1 -> c0", {"checkout": "djbclark-ade", "rollback_sha": c0, "bad_sha": c1})
        mod._write_state(
            st,
            {
                "schema_version": 1,
                "first_seen": {"djbclark-ade": {c2: mod._format_utc(t0 - 15 * 3600)}},
                "hold": "rolled back c1 -> c0",
                "hold_record": {
                    "checkout": "djbclark-ade",
                    "rollback_sha": c0,
                    "bad_sha": c1,
                    "detached": True,
                    "claim_id": None,
                },
            },
        )
        return work, st, hf, c0, c1, c2

    # Case A: missing ade-update binary -> must fail, retain hold, leave checkout detached at c0, never publish verified.
    work_a, st_a, hf_a, c0_a, _, c2_a = _setup_held_repo("missing")
    pings: list[str] = []
    rc_a = mod.run_unhold(
        repo=work_a, as_json=True, state_path=st_a, hold_file=hf_a, ring=0, soak_hours=12.0,
        now_epoch=t0, update_bin=tmp_path / "does-not-exist-ade-update", ping_fn=pings.append,
        claims_mod=claims_lib, host_name="vps-hub", fetch=False,
    )
    assert rc_a == mod.EXIT_ERROR
    out_a = json.loads(capsys.readouterr().out)
    assert out_a["status"] == "failed"
    assert hf_a.is_file()
    assert _git(work_a, "rev-parse", "HEAD") == c0_a
    saved_a = json.loads(st_a.read_text(encoding="utf-8"))
    assert saved_a["last_run"]["outcome"] != "verified"
    assert saved_a["ade_update"]["hold"] is not None

    # Case B: post-unhold `ade-update --check --to` exits non-zero -> retain hold, never publish verified!
    work_b, st_b, hf_b, _, _, _ = _setup_held_repo("checkfail")
    fake_upd_bad_chk = _write_exec(
        tmp_path / "fake-upd-bad-chk",
        f"""#!{sys.executable}
import sys
if "--check" in sys.argv[1:]:
    sys.stderr.write("broken links\\n")
    sys.exit(10)
sys.exit(0)
""",
    )
    rc_b = mod.run_unhold(
        repo=work_b, as_json=True, state_path=st_b, hold_file=hf_b, ring=0, soak_hours=12.0,
        now_epoch=t0, update_bin=fake_upd_bad_chk, ping_fn=pings.append,
        claims_mod=claims_lib, host_name="vps-hub", fetch=False,
    )
    assert rc_b == mod.EXIT_ERROR
    out_b = json.loads(capsys.readouterr().out)
    assert out_b["status"] == "failed"
    assert hf_b.is_file()
    saved_b = json.loads(st_b.read_text(encoding="utf-8"))
    assert saved_b["last_run"]["outcome"] != "verified"
    assert saved_b["ade_update"]["last_run"]["outcome"] != "verified"
    assert saved_b["ade_update"]["hold"] is not None

    # Case C: post-unhold `ade-update --check --to` times out -> retain hold, never publish verified!
    work_c, st_c, hf_c, _, _, _ = _setup_held_repo("timeout")
    dummy_upd = _write_exec(tmp_path / "dummy-upd-uh", f"#!{sys.executable}\nimport sys; sys.exit(0)\n")

    def timeout_on_check_run(argv, **kwargs):
        if str(argv[0]) == str(dummy_upd) and "--check" in argv:
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 300))
        return subprocess.run(argv, capture_output=True, text=True, check=False)

    rc_c = mod.run_unhold(
        repo=work_c, as_json=True, state_path=st_c, hold_file=hf_c, ring=0, soak_hours=12.0,
        now_epoch=t0, update_bin=dummy_upd, run=timeout_on_check_run, ping_fn=pings.append,
        claims_mod=claims_lib, host_name="vps-hub", fetch=False,
    )
    assert rc_c == mod.EXIT_ERROR
    out_c = json.loads(capsys.readouterr().out)
    assert out_c["status"] == "failed"
    assert hf_c.is_file()
    saved_c = json.loads(st_c.read_text(encoding="utf-8"))
    assert saved_c["last_run"]["outcome"] != "verified"
    assert saved_c["ade_update"]["hold"] is not None


def test_f4_read_online_paseo_hosts_real_schema_and_ring2_blocks(tmp_path: Path):
    """MEDIUM #1: _read_online_paseo_hosts parses real paseo host ls schema and fails closed on unknown schema."""
    mod = _load_auto()
    _, seed, work, _ = _make_f4_repo(tmp_path, "ade-r2")
    c1 = _publish_f4(seed, {"file.txt": "v1\n"}, "c1")
    subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)
    now_ep = 1_800_000_000.0
    fresh_ts = mod._format_utc(now_ep - 30)

    def _fake_run_rows(rows):
        def _runner(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, json.dumps(rows), "")

        return _runner

    # Real paseo host ls --json row: bigmac online, enabled=True -> MUST appear in online set and block ring 2!
    real_online = [{"label": "bigmac", "serverId": "srv_abc", "enabled": True, "status": "online"}]
    parsed_online = mod._read_online_paseo_hosts(paseo_bin="paseo", run=_fake_run_rows(real_online))
    assert parsed_online == {"bigmac"}

    gate_blocked = mod.evaluate_ring_gate(
        ring=2,
        checkout_name="djbclark-ade",
        target_sha=c1,
        now_epoch=now_ep,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c1)},
        online_hosts=parsed_online,
        repo_path=work,
    )
    assert gate_blocked["allowed"] is False
    assert gate_blocked["reason"] == "ring1_beacon_unreadable"

    # Disabled or offline rows -> not online -> ring 2 may admit without ring 1.
    real_offline = [
        {"label": "bigmac", "serverId": "srv_abc", "enabled": False, "status": "online"},
        {"label": "vps-hub", "serverId": "srv_vps", "enabled": True, "status": "offline"},
    ]
    parsed_offline = mod._read_online_paseo_hosts(paseo_bin="paseo", run=_fake_run_rows(real_offline))
    assert parsed_offline == set()
    gate_admit = mod.evaluate_ring_gate(
        ring=2,
        checkout_name="djbclark-ade",
        target_sha=c1,
        now_epoch=now_ep,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c1)},
        online_hosts=parsed_offline,
        repo_path=work,
    )
    assert gate_admit["allowed"] is True
    assert gate_admit["admitted_without_ring1"] is True

    # Documented fallback: targetDescription / serverId when label is absent.
    fallback_td = [{"targetDescription": "wss://bigmac.example:7263", "serverId": "srv_abc", "enabled": True, "status": "online"}]
    assert mod._read_online_paseo_hosts(paseo_bin="paseo", run=_fake_run_rows(fallback_td)) == {"bigmac"}
    fallback_sid = [{"serverId": "srv_bigmac", "enabled": True, "status": "online"}]
    assert mod._read_online_paseo_hosts(paseo_bin="paseo", run=_fake_run_rows(fallback_sid)) == {"srv_bigmac"}

    # Unknown/changed schema or unmappable non-empty rows MUST fail closed (None -> ring1_online_status_unknown)!
    unknown_schema = [{"name": "bigmac", "state": "connected"}]
    parsed_unknown = mod._read_online_paseo_hosts(paseo_bin="paseo", run=_fake_run_rows(unknown_schema))
    assert parsed_unknown is None
    gate_unknown = mod.evaluate_ring_gate(
        ring=2,
        checkout_name="djbclark-ade",
        target_sha=c1,
        now_epoch=now_ep,
        beacons={"vps-hub": _beacon(fresh_ts, ade_head=c1)},
        online_hosts=parsed_unknown,
        repo_path=work,
    )
    assert gate_unknown["allowed"] is False
    assert gate_unknown["reason"] == "ring1_online_status_unknown"

    missing_enabled = [{"label": "bigmac", "status": "online"}]
    assert mod._read_online_paseo_hosts(paseo_bin="paseo", run=_fake_run_rows(missing_enabled)) is None

    unmappable = [{"enabled": True, "status": "offline"}]
    assert mod._read_online_paseo_hosts(paseo_bin="paseo", run=_fake_run_rows(unmappable)) is None


def test_f4_ops_release_lock_required_and_wired_from_main(tmp_path: Path, monkeypatch, capsys):
    """MEDIUM #2: ~/ops fast-forwards defer when ops_release_lock is unconfigured, and main() wires --ops-release-lock."""
    import fcntl

    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    sys.path.insert(0, str(REPO / "bin"))
    import ade_claims as claims_lib  # noqa: E402

    mod = _load_auto()
    _, _, ade_work, _ = _make_f4_repo(tmp_path, "djbclark-ade")
    ops_dir = tmp_path / "ops"
    ops_dir.mkdir()
    _, ops_seed, ops_work, o0 = _make_f4_repo(ops_dir, "site-public-djbclark")
    o1 = _publish_f4(ops_seed, {"file.txt": "ops v1\n"}, "ops v1")
    subprocess.run(["git", "-C", str(ops_work), "fetch", "-q", "origin"], check=True)

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    t0 = time.time()
    mod._write_state(state, {"schema_version": 1, "first_seen": {"site-public-djbclark": {o1: mod._format_utc(t0 - 15 * 3600)}}})

    # Without ops_lock_path configured -> MUST defer ~/ops and never fast-forward it!
    rc_unconf = mod.run_promote(
        repo=ade_work, ops_dir=ops_dir, as_json=True, state_path=state, hold_file=hold_file,
        ring=0, soak_hours=12.0, now_epoch=t0, claims_mod=claims_lib,
        host_name="vps-hub", canonical_repo=tmp_path / "other", fetch=False,
        paseo_ls=lambda: ([], None),
    )
    assert rc_unconf == mod.EXIT_DEFERRED
    out_unconf = json.loads(capsys.readouterr().out)
    assert out_unconf["checkouts"]["site-public-djbclark"]["outcome"] == "deferred"
    assert out_unconf["checkouts"]["site-public-djbclark"]["reason"] == "ops_release_lock_unconfigured"
    assert _git(ops_work, "rev-parse", "HEAD") == o0

    # CLI main(["--promote", "--ops-release-lock", ...]) reaches ff_checkout with the lock path!
    lock_file = tmp_path / "locks" / "ops_release.lock"
    idle_paseo = _write_exec(tmp_path / "fake-paseo-idle", f"#!{sys.executable}\nprint('[]')\n")
    monkeypatch.setenv("PASEO_CLI", str(idle_paseo))

    seen_lock_paths: list[Path | None] = []
    ffc = mod._load_ff_checkout()
    real_ff = ffc.ff_checkout

    def spy_ff(*args, **kwargs):
        seen_lock_paths.append(kwargs.get("ops_lock_path"))
        return real_ff(*args, **kwargs)

    monkeypatch.setattr(ffc, "ff_checkout", spy_ff)

    rc_cli = mod.main([
        "--promote", "--json", "--repo", str(ade_work), "--ops-dir", str(ops_dir),
        "--state-path", str(state), "--hold-file", str(hold_file),
        "--ring", "0", "--soak-hours", "0", "--no-fetch",
        "--ops-release-lock", str(lock_file),
    ])
    assert rc_cli == mod.EXIT_OK
    capsys.readouterr()
    assert seen_lock_paths == [lock_file]
    assert _git(ops_work, "rev-parse", "HEAD") == o1

    # Also prove a held lock at --ops-release-lock blocks fast-forwarding a second commit o2.
    _publish_f4(ops_seed, {"file.txt": "ops v2\n"}, "ops v2")
    subprocess.run(["git", "-C", str(ops_work), "fetch", "-q", "origin"], check=True)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_file), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        monkeypatch.setattr(ffc, "ff_checkout", lambda *a, **kw: real_ff(*a, **{**kw, "ops_lock_timeout": 0.1}))
        rc_held = mod.main([
            "--promote", "--json", "--repo", str(ade_work), "--ops-dir", str(ops_dir),
            "--state-path", str(state), "--hold-file", str(hold_file),
            "--ring", "0", "--soak-hours", "0", "--no-fetch",
            "--ops-release-lock", str(lock_file),
        ])
        out_held = json.loads(capsys.readouterr().out)
        assert rc_held == mod.EXIT_DEFERRED
        assert out_held["checkouts"]["site-public-djbclark"]["outcome"] == "deferred"
        assert _git(ops_work, "rev-parse", "HEAD") == o1
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_f4_promote_refuses_auto_rollback_when_porcelain_snapshot_none(tmp_path: Path, monkeypatch, capsys):
    """LOW #3: run_promote treats capture_porcelain() is None as no auto rollback (hold and ping only)."""
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    sys.path.insert(0, str(REPO / "bin"))
    import ade_claims as claims_lib  # noqa: E402

    mod = _load_auto()
    _, seed, work, c0 = _make_f4_repo(tmp_path, "ade-noporc")
    c1 = _publish_f4(seed, {"file.txt": "bad v1\n"}, "bad c1")
    subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    pings: list[str] = []
    t0 = 1_800_000_000.0
    mod._write_state(state, {"schema_version": 1, "first_seen": {"djbclark-ade": {c1: mod._format_utc(t0 - 15 * 3600)}}})

    fake_upd = _write_exec(
        tmp_path / "fake-upd-noporc",
        f"""#!{sys.executable}
import subprocess, sys
args = sys.argv[1:]
repo = args[args.index("--repo") + 1]
to_sha = args[args.index("--to") + 1]
if "--check" in args:
    sys.exit(0)
subprocess.run(["git", "-C", repo, "merge", "--ff-only", to_sha], check=True, capture_output=True)
sys.exit(0)
""",
    )
    ffc = mod._load_ff_checkout()
    monkeypatch.setattr(ffc, "capture_porcelain", lambda *a, **kw: None)

    rc = mod.run_promote(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0, update_bin=fake_upd, ping_fn=pings.append, claims_mod=claims_lib,
        host_name="vps-hub", include_ops=False, fetch=False, paseo_ls=lambda: ([], None),
        smoke_checks={"djbclark-ade": [[sys.executable, "-c", "import sys; sys.exit(2)"]]},
    )
    assert rc == mod.EXIT_ERROR
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "failed"
    assert out["checkouts"]["djbclark-ade"]["outcome"] == "failed_hold"
    assert out["checkouts"]["djbclark-ade"]["rollback"]["rolled_back"] is False
    assert _git(work, "rev-parse", "HEAD") == c1
    assert _git(work, "rev-parse", "--abbrev-ref", "HEAD") == "master"
    assert hold_file.is_file()
    assert len(pings) == 1


def test_f4_resolve_ring_unknown_linux_fail_closed_and_overlay_rings_and_human_report(tmp_path: Path, monkeypatch, capsys):
    """LOW #4: unknown Linux host resolves fail-closed to ring 2; overlay configures ring lists; report prints ring."""
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))

    mod = _load_auto()
    assert mod.resolve_ring(host="unknown-linux-box", os_name="linux", interactive_state_known=True) == 2
    assert mod.resolve_ring(host="unknown-mac-box", os_name="macos", interactive_state_known=True) == 2
    assert mod.resolve_ring(host="custom-r0", ring0_hosts=("custom-r0",), os_name="linux") == 0
    assert mod.resolve_ring(host="custom-r1", ring1_hosts=("custom-r1",), os_name="macos", interactive_host="mac") == 1

    _, _, work, _ = _make_f4_repo(tmp_path, "ade-ringcfg")
    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    overlay = tmp_path / "overlay.toml"
    overlay.write_text(
        '[update_auto]\nring0_hosts = ["canary-linux"]\nring1_hosts = ["stage-mac"]\n',
        encoding="utf-8",
    )
    idle_paseo = _write_exec(tmp_path / "fake-paseo-ring", f"#!{sys.executable}\nprint('[]')\n")
    monkeypatch.setenv("PASEO_CLI", str(idle_paseo))
    monkeypatch.setenv("LW_HOST_NAME", "canary-linux")

    rc = mod.main([
        "--promote", "--repo", str(work), "--state-path", str(state),
        "--hold-file", str(hold_file), "--overlay", str(overlay), "--no-fetch",
    ])
    assert rc == mod.EXIT_OK
    human_out = capsys.readouterr().out
    assert "ring=0" in human_out


def test_f4_run_level_lock_serializes_promote_and_unhold(tmp_path: Path, monkeypatch, capsys):
    """LOW #5: update-auto.lock serializes concurrent --promote and --unhold runs."""
    import fcntl

    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    mod = _load_auto()
    _, seed, work, c0 = _make_f4_repo(tmp_path, "ade-runlock")
    _publish_f4(seed, {"file.txt": "v1\n"}, "c1")
    subprocess.run(["git", "-C", str(work), "fetch", "-q", "origin"], check=True)

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    state = state_dir / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    run_lock = state_dir / "update-auto.lock"

    fd = os.open(str(run_lock), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        rc_p = mod.run_promote(
            repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=0.0,
            host_name="vps-hub", include_ops=False, fetch=False,
            paseo_ls=lambda: ([], None), run_lock_timeout=0.1,
        )
        assert rc_p == mod.EXIT_OK
        out_p = json.loads(capsys.readouterr().out)
        assert out_p["status"] == "already_running"
        assert _git(work, "rev-parse", "HEAD") == c0

        mod._write_hold_file(hold_file, "manual hold")
        rc_u = mod.run_unhold(
            repo=work, as_json=True, state_path=state, hold_file=hold_file,
            confirm_unhold=True, host_name="vps-hub", run_lock_timeout=0.1,
        )
        assert rc_u == mod.EXIT_OK
        out_u = json.loads(capsys.readouterr().out)
        assert out_u["status"] == "already_running"
        assert hold_file.is_file()
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_f4_low9_dedupe_retry_on_error_persist_on_lock_timeout_and_strict_verified_outcomes(
    tmp_path: Path, monkeypatch, capsys
):
    """LOW #9: failed pings not deduped; sent_events persisted on _mark_applying timeout; strict VERIFIED_OUTCOMES."""
    import fcntl

    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    mod = _load_auto()

    # 1. Strict VERIFIED_OUTCOMES: only "verified" counts (never "applied", "ok", or "current").
    assert mod.VERIFIED_OUTCOMES == frozenset({"verified"})
    now_ep = 1_800_000_000.0
    fresh_ts = mod._format_utc(now_ep - 30)
    sha = "a" * 40
    for bad_outcome in ("current", "applied", "ok"):
        ok, why = mod.beacon_verifies_commit(
            _beacon(fresh_ts, ade_head=sha, outcome=bad_outcome),
            checkout_name="djbclark-ade",
            target_sha=sha,
            now_epoch=now_ep,
        )
        assert ok is False, (bad_outcome, why)
        assert why == f"upstream_outcome:{bad_outcome}"
    ok_v, why_v = mod.beacon_verifies_commit(
        _beacon(fresh_ts, ade_head=sha, outcome="verified"),
        checkout_name="djbclark-ade",
        target_sha=sha,
        now_epoch=now_ep,
    )
    assert ok_v is True and why_v == "verified"

    # 2. Failed/missing ping tool MUST NOT record dedupe key so event is retried later.
    ev_store: dict = {}
    res_err = mod.emit_event_ping(
        ev_store, host="vps-hub", stage="verify", outcome="failed", target=sha,
        message="msg", ping_fn=lambda _m: {"tool": "/missing/hermes-ping", "error": "ping tool missing"},
        now_ts=fresh_ts,
    )
    assert res_err["sent"] is False
    assert ev_store == {}

    res_rc = mod.emit_event_ping(
        ev_store, host="vps-hub", stage="verify", outcome="failed", target=sha,
        message="msg", ping_fn=lambda _m: {"tool": "/bin/hermes-ping", "rc": 1},
        now_ts=fresh_ts,
    )
    assert res_rc["sent"] is False
    assert ev_store == {}

    sent_msgs: list[str] = []
    res_ok = mod.emit_event_ping(
        ev_store, host="vps-hub", stage="verify", outcome="failed", target=sha,
        message="msg", ping_fn=lambda m: (sent_msgs.append(m) or {"tool": "/bin/hermes-ping", "rc": 0}),
        now_ts=fresh_ts,
    )
    assert res_ok["sent"] is True
    assert len(ev_store) == 1
    assert sent_msgs == ["msg"]

    # 3. _mark_applying StateLockTimeout persists sent_events so pings from that run do not repeat.
    _, ade_seed, ade_work, _ = _make_f4_repo(tmp_path, "ade-l9")
    c1 = _publish_f4(ade_seed, {"file.txt": "v1\n"}, "c1")
    subprocess.run(["git", "-C", str(ade_work), "fetch", "-q", "origin"], check=True)
    ops_dir = tmp_path / "ops"
    ops_dir.mkdir()
    _, _, ops_work, _ = _make_f4_repo(ops_dir, "site-private-djbclark")
    # Make ops_work diverged so stage 1 emits a "refused" ping before _mark_applying!
    (ops_work / "local.txt").write_text("local\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(ops_work), "add", "local.txt"], check=True)
    subprocess.run(
        ["git", "-C", str(ops_work), "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "local"],
        check=True,
    )

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    mod._write_state(state, {"schema_version": 1, "first_seen": {"djbclark-ade": {c1: mod._format_utc(now_ep - 15 * 3600)}}})
    state_lock = state.with_name(state.name + ".lock")
    pings: list[str] = []

    fd = os.open(str(state_lock), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rc1 = mod.run_promote(
            repo=ade_work, ops_dir=ops_dir, as_json=True, state_path=state, hold_file=hold_file,
            ring=0, soak_hours=12.0, now_epoch=now_ep, ping_fn=pings.append,
            host_name="vps-hub", canonical_repo=tmp_path / "other", fetch=False,
            paseo_ls=lambda: ([], None), lock_timeout=0.1,
        )
        assert rc1 == mod.EXIT_DEFERRED
        capsys.readouterr()
        assert len(pings) == 1
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)

    # Next run after lock clears MUST NOT repeat the diverged refusal ping!
    fake_upd = _write_exec(
        tmp_path / "fake-upd-l9",
        f"""#!{sys.executable}
import subprocess, sys
args = sys.argv[1:]
repo = args[args.index("--repo") + 1]
to_sha = args[args.index("--to") + 1]
if "--check" in args:
    sys.exit(0)
subprocess.run(["git", "-C", repo, "merge", "--ff-only", to_sha], check=True, capture_output=True)
sys.exit(0)
""",
    )
    rc2 = mod.run_promote(
        repo=ade_work, ops_dir=ops_dir, as_json=True, state_path=state, hold_file=hold_file,
        ring=0, soak_hours=12.0, now_epoch=now_ep, update_bin=fake_upd, ping_fn=pings.append,
        host_name="vps-hub", canonical_repo=tmp_path / "other", fetch=False,
        paseo_ls=lambda: ([], None), lock_timeout=1.0,
    )
    assert rc2 == mod.EXIT_OK
    capsys.readouterr()
    assert len(pings) == 1



