"""Fixture-only proof for local directory plugin reconciliation."""

import copy
import json
import os
import runpy
from pathlib import Path

import pytest

from test_ade_update import env, load_module, sh  # noqa: F401

MODULE = Path(__file__).resolve().parents[1] / "bin/ade_local_plugins.py"
LOCAL = runpy.run_path(str(MODULE))
CANARY = LOCAL["CANARY"]
SCHEME = LOCAL["SCHEME"]
PLUGIN = Path("plugins") / CANARY
HELPER = Path("bin/ade_ws_names.py")
OLD = "a" * 64


def commit(repo):
    sh("git", "add", "-A", cwd=repo)
    sh("git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
       "commit", "-qm", "deploy inputs", cwd=repo)
    sh("git", "update-ref", "refs/remotes/origin/master", "HEAD", cwd=repo)


class Harness:
    def __init__(self, tmp_path):
        self.repo = tmp_path / "canonical"
        self.home = tmp_path / "home"
        self.profile = self.home / ".paseo"
        self.state = self.home / "state" / "applied"
        self.journal = self.state.with_name("applied.plugins.json")
        self.repo.mkdir()
        self.home.mkdir()
        sh("git", "init", "-qb", "master", cwd=self.repo)
        sh("git", "remote", "add", "origin", "https://github.com/frdminc/djbclark-ade.git", cwd=self.repo)
        sh("git", "config", "branch.master.remote", "origin", cwd=self.repo)
        sh("git", "config", "branch.master.merge", "refs/heads/master", cwd=self.repo)
        self.write(PLUGIN / "paseo-plugin.json", '{"id":"ade-window-name","server":"index.server.ts"}')
        self.write(PLUGIN / "index.server.ts", 'export { boot } from "./server/impl.mjs";\n')
        self.write(PLUGIN / "server/impl.mjs", "export const boot = () => 1;\n")
        self.write(PLUGIN / "README.md", "one\n")
        self.write("bin/ade_ws_autoname.py", "import ade_ws_names\n")
        self.write(HELPER, "version = 1\n")
        self.write(".gitignore", "*.ignored\n")
        commit(self.repo)
        self.source = str(self.repo / PLUGIN)
        self.status = {"serverId": "srv_fixture", "startedAt": 123456, "pid": 200,
                       "workerPid": 201, "localDaemon": "running", "connectedDaemon": "reachable",
                       "home": str(self.profile)}
        self.row = self.directory(CANARY, self.source)
        self.row["activation"] = {"epoch": self.epoch, "source": self.source, "scheme": SCHEME,
                                  "generation": 4, "fingerprint": OLD, "conditionalReload": 1}
        self.other_rows = []
        self.calls = []
        self.on_reload = lambda: None
        self.response = "success"

    @property
    def epoch(self):
        return {k: self.status[k] for k in ("serverId", "startedAt", "pid", "workerPid")} | {"profile": str(self.profile)}

    @staticmethod
    def directory(pid, source):
        return {"id": pid, "path": source, "enabled": True, "status": "running",
                "installation": {"identity": {"kind": "directory", "path": source}}}

    def write(self, relative, data):
        path = self.repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    def digest(self):
        return LOCAL["fingerprint"](self.repo, os.environ, CANARY, "HEAD")

    def call(self, profile, *argv, timeout=8):
        assert profile == self.profile
        self.calls.append(argv[:2])
        if argv == ("daemon", "status"):
            return copy.deepcopy(self.status)
        if argv == ("plugin", "ls"):
            return copy.deepcopy([self.row, *self.other_rows])
        assert argv[:4] == ("plugin", "reload", CANARY, "--expect-activation")
        assert timeout == 45
        intent = json.loads(argv[4])
        pending = json.loads(self.journal.read_text())["pending"]
        assert all(pending[key] == value for key, value in intent.items())
        assert intent["epoch"] == self.epoch
        assert intent["source"] == self.source
        assert intent["candidate"] == self.digest()
        assert intent["loaded"] != intent["candidate"]
        self.row["activation"].update(fingerprint=intent["candidate"], generation=intent["generation"] + 1,
                                      operationId=intent["operation_id"], windowNamingProbe="passed",
                                      hooks=sorted(LOCAL["REQUIRED_HOOKS"]))
        reply = copy.deepcopy(self.row)
        self.on_reload()
        if self.response == "timeout":
            raise LOCAL["Unverified"]("Paseo request timed out")
        if self.response == "partial":
            reply["status"] = "failed"
        return reply

    def run(self, *, apply=False, repo=None, invoked_from=None):
        report = {}
        ok = LOCAL["run_local_plugins"](report, repo or self.repo, str(self.state), apply=apply,
                                        canonical=self.repo, invoked_from=invoked_from or self.repo,
                                        git_env=os.environ, call=self.call)
        return ok, report


@pytest.fixture
def machine(tmp_path, monkeypatch):
    fixture = Harness(tmp_path)
    monkeypatch.setenv("HOME", str(fixture.home))
    monkeypatch.delenv("PASEO_HOME", raising=False)
    monkeypatch.delenv("PASEO_HOST", raising=False)
    return fixture


def test_current_checkout_lagging_activation_logs_and_verifies_one_reload(machine):
    current, report = machine.run()
    assert current
    row, = report["plugins"]
    assert row["checkout_fingerprint"] == machine.digest() != row["loaded_digest"] == OLD
    assert row["last_verified_reload"] is None
    assert machine.calls == [("daemon", "status"), ("plugin", "ls"), ("daemon", "status")]
    assert not machine.state.parent.exists()

    ok, report = machine.run(apply=True)
    assert ok and report["plugin_reload"] == "reloaded"
    receipt = report["plugins"][0]["last_verified_reload"]
    assert receipt["verified_generation"] == 5 and receipt["epoch"] == machine.epoch
    assert json.loads(machine.journal.read_text()) == {"schema": 1, "receipt": receipt}
    assert machine.journal.stat().st_mode & 0o777 == 0o600
    assert machine.run(apply=True)[1]["plugin_reload"] == "unchanged"
    assert machine.calls.count(("plugin", "reload")) == 1

    # A fresh daemon or an unobserved manual reload never inherits a receipt's digest.
    machine.status["workerPid"] += 1
    _, report = machine.run()
    assert report["plugins"][0]["loaded_digest"] is None
    assert report["plugins"][0]["last_verified_reload"] == receipt
    machine.row.pop("activation")
    _, report = machine.run()
    assert report["plugins"][0]["loaded_digest"] is None


def test_ignored_documentation_and_committed_transitive_changes(machine):
    original = machine.digest()
    machine.write(PLUGIN / "README.md", "documentation edits\n")
    machine.write(PLUGIN / "server/impl.test.mjs", "a local test\n")
    machine.write(PLUGIN / ".cache/cache.ignored", "cache\n")
    assert machine.digest() == original
    commit(machine.repo)
    assert machine.digest() == original
    machine.write(HELPER, "version = 2\n")
    commit(machine.repo)
    assert machine.digest() != original
    second = machine.digest()
    (machine.repo / HELPER).chmod(0o755)
    commit(machine.repo)
    assert machine.digest() != second


@pytest.mark.parametrize("mode", ["dirty", "ignored", "untracked", "escaping-link", "missing", "chmod"])
def test_unsafe_inputs_refuse_without_reload(machine, mode):
    if mode == "dirty":
        machine.write(HELPER, "version = 2\n")
    elif mode == "ignored":
        machine.write(PLUGIN / "server/dynamic.ignored", "unverified\n")
    elif mode == "untracked":
        machine.write(PLUGIN / "server/dynamic.mjs", "export default 7;\n")
    elif mode == "escaping-link":
        machine.write(PLUGIN / "server/dynamic.mjs", "").unlink()
        (machine.repo / PLUGIN / "server/dynamic.mjs").symlink_to(machine.home)
        commit(machine.repo)
    elif mode == "missing":
        (machine.repo / HELPER).unlink()
    else:
        (machine.repo / HELPER).chmod(0o755)

    ok, report = machine.run(apply=True)
    assert not ok and report["plugins"][0]["checkout_fingerprint"] is None
    assert report["plugins"][0]["fingerprint_issue"]
    assert ("plugin", "reload") not in machine.calls and not machine.journal.exists()


@pytest.mark.parametrize("reason", ["unknown", "unchanged", "disabled", "source", "fork",
                                   "other-host", "other-epoch", "other-profile", "no-conditional"])
def test_only_known_differing_local_activation_can_reload(machine, reason):
    proof = machine.row["activation"]
    if reason == "unknown":
        del machine.row["activation"]
    elif reason == "unchanged":
        proof["fingerprint"] = machine.digest()
    elif reason == "disabled":
        machine.row.update(enabled=False, status="disabled")
    elif reason == "source":
        machine.row = machine.directory(CANARY, str(machine.repo / "other"))
    elif reason == "fork":
        machine.row["installation"]["identity"]["kind"] = "git"
    elif reason == "other-host":
        machine.status["serverId"] = "srv_other"
    elif reason == "other-epoch":
        machine.status["startedAt"] += 1
    elif reason == "other-profile":
        proof["epoch"]["profile"] += "-other"
    else:
        proof.pop("conditionalReload")

    ok, report = machine.run(apply=True)
    assert ok == (reason == "unchanged")
    assert report["plugin_reload"] == ("unchanged" if ok else "refused")
    assert ("plugin", "reload") not in machine.calls and not machine.journal.exists()


@pytest.mark.parametrize("reason", ["fork-origin", "linked-source", "unpromoted", "linked-invocation", "remote", "profile"])
def test_ineligible_targets_are_refused_before_contact(machine, tmp_path, monkeypatch, reason):
    options = {}
    if reason == "fork-origin":
        sh("git", "remote", "set-url", "origin", "https://github.com/other/djbclark-ade", cwd=machine.repo)
    elif reason == "linked-source":
        linked = tmp_path / "linked"
        sh("git", "worktree", "add", "-q", "--detach", str(linked), cwd=machine.repo)
        machine.repo = linked
    elif reason == "unpromoted":
        machine.write("other.txt", "local")
        sh("git", "add", "other.txt", cwd=machine.repo)
        sh("git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-qm", "local",
           cwd=machine.repo)
    elif reason == "linked-invocation":
        options["invoked_from"] = tmp_path / "other"
    elif reason == "remote":
        monkeypatch.setenv("PASEO_HOST", "ws://example.invalid")
    else:
        monkeypatch.setenv("PASEO_HOME", str(tmp_path / "alternate"))
    assert machine.run(apply=True, **options)[0] is False
    assert not machine.calls


@pytest.mark.parametrize("outcome", ["timeout", "partial", "worker-change", "manual-race", "changed-input", "failed-probe"])
def test_failed_or_ambiguous_reload_keeps_debt_and_reads_back(machine, outcome):
    if outcome in {"timeout", "partial"}:
        machine.response = outcome
    elif outcome == "worker-change":
        machine.on_reload = lambda: machine.status.update(workerPid=301)
    elif outcome == "manual-race":
        machine.on_reload = lambda: machine.row["activation"].update(generation=6)
    elif outcome == "changed-input":
        machine.on_reload = lambda: machine.write(HELPER, "version = 2")
    else:
        machine.on_reload = lambda: machine.row["activation"].update(windowNamingProbe="failed")

    ok, report = machine.run(apply=True)
    assert not ok and "intent remains pending" in report["plugin_observation_error"]
    assert machine.calls[-3:] == [("daemon", "status"), ("plugin", "ls"), ("daemon", "status")]
    journal = json.loads(machine.journal.read_text())
    assert "receipt" not in journal
    assert journal["pending"]["phase"] == ("reload_response" if outcome in {"timeout", "partial"} else "readback")
    assert machine.run(apply=True)[0] is False
    assert machine.calls.count(("plugin", "reload")) == 1


@pytest.mark.parametrize("use_current", [False, True])
def test_directory_inventory_uses_safe_fields_and_recognizes_coord_archive(machine, use_current):
    digest = "b" * 64
    release = machine.home / ".local/share/djbclark-ade/coord/releases" / ("a" * 12 + "-" + digest[:12])
    coord = release / "plugins/ade-coord"
    coord.mkdir(parents=True)
    (release / ".archive-sha256").write_text(digest + "\n")
    current = release.parent.parent / "current"
    if use_current:
        current.symlink_to(Path("releases") / release.name)
        coord = current / "plugins/ade-coord"
    machine.other_rows = [
        machine.directory("foreign", str(machine.home / "other")),
        machine.directory("ade-coord", str(coord)),
        {"id": "managed", "path": "/managed", "installation": {"identity": {"kind": "npm"}}},
    ]
    machine.row["error"] = "do not echo arbitrary daemon payloads"
    _, report = machine.run()
    rows = {row["id"]: row for row in report["plugins"]}
    assert set(rows) == {"foreign", "ade-coord", CANARY}
    assert rows["foreign"]["checkout_fingerprint"] is None
    assert rows["ade-coord"]["dependency_artifact"] == digest
    assert "arbitrary daemon payloads" not in json.dumps(report)
    if use_current:
        current.unlink()
        current.symlink_to(release)
        row = next(row for row in machine.run()[1]["plugins"] if row["id"] == "ade-coord")
        assert row["dependency_artifact"] is None
        assert row["loaded_digest"] is None


def test_update_cli_check_is_observation_only(env):
    (env.bin / MODULE.name).write_bytes(MODULE.read_bytes())
    fake = env.bin / "paseo"
    fake.write_text(f"""#!{os.sys.executable}
import json, sys
args = sys.argv[1:]
with open({str(env.tmp / "paseo-argv")!r}, "a") as log:
    log.write(json.dumps(args) + "\\n")
if args[2:] == ["daemon", "status", "--json"]:
    print(json.dumps({{"home": args[1], "connectedDaemon": "unreachable"}}))
elif args[2:] == ["plugin", "ls", "--json"]:
    print(json.dumps([{{"id":"foreign", "path":"/local/foreign", "source":"directory",
                        "enabled":False, "status":"disabled"}}]))
else:
    sys.exit(75)
""")
    fake.chmod(0o755)
    base = env.run("--check", "--json", extra_env={"PASEO_HOST": "", "PASEO_HOME": ""})
    report = json.loads(base.stdout)
    row, = report["plugins"]
    assert report["plugin_schema"] == 1
    assert row["id"] == "foreign" and not row["enabled"] and row["loaded_digest"] is None
    calls = [json.loads(line)[2:] for line in (env.tmp / "paseo-argv").read_text().splitlines()]
    assert calls == [["daemon", "status", "--json"], ["plugin", "ls", "--json"], ["daemon", "status", "--json"]]
    assert not env.state.exists()
    (env.tmp / "paseo-argv").unlink()
    assert env.run("--reload-plugin", "ade-coord", "--json").returncode == 2
    assert env.run("--reload-plugin", CANARY, "--check").returncode == 2
    assert not (env.tmp / "paseo-argv").exists()


def test_reload_and_link_repair_are_mutually_exclusive(monkeypatch):
    update = load_module()

    def unexpected(*_args, **_kwargs):
        pytest.fail("incompatible options reached an updater action")

    for action in ("plugin_report", "fix_claude_links", "update"):
        monkeypatch.setattr(update, action, unexpected)
    with pytest.raises(SystemExit) as exc:
        update.main(["--reload-plugin", CANARY, "--fix-links"])
    assert exc.value.code == 2
