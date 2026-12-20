"""Authenticated evaluator provenance, archive integrity and retention boundaries."""
from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "bin"))
from ade_fork_ci import ContractError, Evaluation, GitHubEvaluation, VerifiedArtifact, validate_metadata
from ade_fork_release import Receipt

ZIP = b"opaque qualified archive bytes; never executed or extracted"
RECEIPT = Receipt(b"{}")  # authentication identity only, NOT qualified evidence


def fixture():
    expected = Evaluation(
        repository="djbclark/evaluator", repository_id=1, workflow_id=2,
        workflow_path=".github/workflows/qualify.yml", evaluator_commit="a" * 40,
        run_id=3, run_attempt=1, actor_id=4, event="workflow_dispatch",
        jobs=("qualified-features",), artifact_id=5, artifact_name="qualified-pilot-3-1",
        archive_sha256=hashlib.sha256(ZIP).hexdigest(), receipt_sha256=RECEIPT.sha256,
    )
    run = {
        "id": 3, "run_attempt": 1, "workflow_id": 2,
        "path": expected.workflow_path, "head_sha": expected.evaluator_commit,
        "event": expected.event, "status": "completed", "conclusion": "success",
        "repository": {"id": 1, "full_name": expected.repository},
        "head_repository": {"id": 1, "full_name": expected.repository},
        "triggering_actor": {"id": 4},
    }
    jobs = [{"name": "qualified-features", "run_id": 3, "run_attempt": 1,
             "head_sha": expected.evaluator_commit, "status": "completed", "conclusion": "success"}]
    artifact = {"id": 5, "name": expected.artifact_name, "expired": False,
                "digest": "sha256:" + expected.archive_sha256, "size_in_bytes": len(ZIP),
                "workflow_run": {"id": 3, "head_sha": expected.evaluator_commit}}
    return expected, run, jobs, artifact


@pytest.mark.parametrize("field,value", [
    ("repository", "../upstream"), ("repository", "djbclark/.."),
    ("repository_id", True), ("run_id", -1),
    ("workflow_path", ".github/workflows/../../other.yml"),
    ("evaluator_commit", "short"), ("receipt_sha256", "invalid"),
    ("event", "pull_request_target"), ("jobs", ()), ("jobs", ("x", "x")),
    ("artifact_name", "qualified-pilot-3-2"),
    ("workflow_ref", "bad ref"),
])
def test_invalid_protected_expectations(field, value):
    with pytest.raises(ContractError):
        replace(fixture()[0], **{field: value})


@pytest.mark.parametrize("key,value", [
    ("id", 99), ("id", True), ("run_attempt", 2), ("workflow_id", 88),
    ("path", ".github/workflows/untrusted.yml"), ("head_sha", "b" * 40),
    ("event", "push"), ("status", "in_progress"), ("conclusion", "failure"),
    ("repository", {"id": 1, "full_name": "other/evaluator"}),
    ("head_repository", {"id": 999, "full_name": "outside/fork"}),
    ("triggering_actor", {"id": 99}),
])
def test_wrong_or_pending_run_never_authenticates(key, value):
    expected, run, jobs, artifact = fixture()
    run[key] = value
    with pytest.raises(ContractError):
        validate_metadata(expected, run, jobs, artifact)


@pytest.mark.parametrize("key,value", [("run_attempt", 2), ("head_sha", "b" * 40), ("status", "queued"), ("conclusion", "skipped"), ("conclusion", None)])
def test_skipped_pending_or_stale_jobs_fail(key, value):
    expected, run, jobs, artifact = fixture()
    jobs[0][key] = value
    with pytest.raises(ContractError):
        validate_metadata(expected, run, jobs, artifact)


def test_missing_and_duplicate_jobs_fail():
    expected, run, jobs, artifact = fixture()
    for values in ([], jobs + jobs):
        with pytest.raises(ContractError):
            validate_metadata(expected, run, values, artifact)


def test_documented_workflow_path_ref_and_bare_api_variant():
    expected, run, jobs, artifact = fixture()
    run["path"] += "@main"
    validate_metadata(expected, run, jobs, artifact)
    validate_metadata(replace(expected, workflow_ref="main"), run, jobs, artifact)
    with pytest.raises(ContractError, match="workflow path or ref"):
        validate_metadata(replace(expected, workflow_ref="other"), run, jobs, artifact)
    for wrong in (".github/workflows/untrusted.yml@main", expected.workflow_path + "@", expected.workflow_path + "@bad ref"):
        run["path"] = wrong
        with pytest.raises(ContractError):
            validate_metadata(expected, run, jobs, artifact)
    run["path"] = expected.workflow_path
    validate_metadata(expected, run, jobs, artifact)


@pytest.mark.parametrize("key,value", [
    ("id", 6), ("name", "qualified-pilot-3-0"), ("expired", True),
    ("digest", "sha256:" + "0" * 64), ("size_in_bytes", 0),
    ("workflow_run", {"id": 33, "head_sha": "a" * 40}),
])
def test_wrong_expired_or_mismatched_archive_fails(key, value):
    expected, run, jobs, artifact = fixture()
    artifact[key] = value
    with pytest.raises(ContractError):
        validate_metadata(expected, run, jobs, artifact)


class FakeGitHub:
    def __init__(self, *, body=ZIP, revoked=False, fail=False):
        self.expected, self.run, self.jobs, self.artifact = fixture()
        self.body, self.revoked, self.fail = body, revoked, fail
        self.calls = []
        self.reads = 0

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        assert argv[:6] == ["gh", "api", "--hostname", "github.com", "--method", "GET"]
        if "stdout" in kwargs:
            kwargs["stdout"].write(self.body)
            return subprocess.CompletedProcess(argv, 1 if self.fail else 0)
        path = argv[6]
        if "/jobs?" in path:
            value = [{"jobs": self.jobs[:0]}, {"jobs": self.jobs}]
        elif "/artifacts/" in path:
            value = self.artifact
        else:
            self.reads += 1
            value = copy.deepcopy(self.run)
            if self.revoked and self.reads > 1:
                value["run_attempt"] += 1
        return subprocess.CompletedProcess(argv, 0, json.dumps(value))


def test_authenticated_download_retains_content_and_exact_receipt(tmp_path):
    github = FakeGitHub()
    verified = GitHubEvaluation(github).verify(github.expected, tmp_path)
    assert verified.archive.read_bytes() == ZIP
    assert verified.authenticates(RECEIPT) is True
    assert verified.authenticates(Receipt(b'{"other":true}')) is False
    assert VerifiedArtifact(github.expected, verified.archive, object()).authenticates(RECEIPT) is False
    assert any("--paginate" in call and "--slurp" in call for call in github.calls)
    again = GitHubEvaluation(github).verify(github.expected, tmp_path)
    assert again.archive == verified.archive
    assert [p.name for p in tmp_path.iterdir()] == [github.expected.archive_sha256 + ".zip"]


@pytest.mark.parametrize("kwargs,reason", [
    ({"body": b"different"}, "digest_mismatch"),
    ({"revoked": True}, "run identity"),
    ({"fail": True}, "download_failed"),
])
def test_failed_or_changed_download_never_publishes(tmp_path, kwargs, reason):
    github = FakeGitHub(**kwargs)
    with pytest.raises(ContractError, match=reason):
        GitHubEvaluation(github).verify(github.expected, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_retained_corruption_is_not_overwritten(tmp_path):
    github = FakeGitHub()
    destination = tmp_path / (github.expected.archive_sha256 + ".zip")
    destination.write_bytes(b"unexpected existing contents")
    with pytest.raises(ContractError, match="retained_artifact_corrupt"):
        GitHubEvaluation(github).verify(github.expected, tmp_path)
    assert destination.read_bytes() == b"unexpected existing contents"


@pytest.mark.parametrize("output", ["not json", "null"])
def test_bad_api_response_cannot_authenticate(output, tmp_path):
    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, output)
    with pytest.raises(ContractError):
        GitHubEvaluation(runner).verify(fixture()[0], tmp_path)


def test_cli_failure_does_not_echo_raw_output():
    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, "private error", "private error")
    with pytest.raises(ContractError, match="^github_read_failed$"):
        GitHubEvaluation(runner).api("repos/djbclark/evaluator")


@pytest.mark.parametrize("operation", ["mkdir", "open", "fsync", "link"])
def test_archive_io_errors_use_stable_contract(tmp_path, monkeypatch, operation):
    import ade_fork_ci as module
    def fail(*args, **kwargs):
        raise OSError("private underlying path")
    target = tmp_path / "nested" if operation == "mkdir" else tmp_path
    monkeypatch.setattr(module.os, operation, fail)
    github = FakeGitHub()
    with pytest.raises(ContractError, match="^archive_io_failed$"):
        GitHubEvaluation(github).verify(github.expected, target)


@pytest.mark.parametrize("body,reason", [(ZIP, "archive_cleanup_failed"), (b"wrong", "artifact_download_digest_mismatch")])
def test_cleanup_does_not_mask_primary_failure(tmp_path, monkeypatch, body, reason):
    import ade_fork_ci as module
    def fail(*args, **kwargs):
        raise OSError("cleanup path")
    monkeypatch.setattr(module.os, "unlink", fail)
    github = FakeGitHub(body=body)
    with pytest.raises(ContractError, match="^" + reason + "$"):
        GitHubEvaluation(github).verify(github.expected, tmp_path)


def test_regexes_reject_trailing_newline():
    import ade_fork_ci as module
    for pattern, valid in (
        (module.REPOSITORY, "djbclark/evaluator"),
        (module.WORKFLOW_PATH, ".github/workflows/qualify.yml"),
        (module.SHA256, "a" * 64),
        (module.COMMIT, "a" * 40),
        (module.COMMIT, "a" * 64),
    ):
        assert pattern.match(valid) is not None
        assert pattern.fullmatch(valid) is not None
        assert pattern.match(valid + "\n") is None
        assert pattern.fullmatch(valid + "\n") is None


@pytest.mark.parametrize("field,value", [
    ("repository", "djbclark/evaluator\n"),
    ("repository", "djbclark/eval\u202euator"),
    ("repository", "djbclark/eval\x00uator"),
    ("workflow_path", ".github/workflows/qualify.yml\n"),
    ("evaluator_commit", "a" * 40 + "\n"),
    ("archive_sha256", "a" * 64 + "\n"),
    ("receipt_sha256", "a" * 64 + "\n"),
    ("repository_id", 0),
    ("workflow_id", False),
    ("run_id", True),
    ("run_attempt", 0),
    ("actor_id", False),
    ("artifact_id", True),
    ("jobs", ["qualified-features"]),
    ("jobs", ("ok\u200bname",)),
    ("jobs", ("ok\u2028name",)),
    ("jobs", ("ok\ud800name",)),
    ("artifact_name", "qualified\x00-3-1"),
    ("artifact_name", "qualified\u202e-3-1"),
    ("artifact_name", "qualified\u2029-3-1"),
    ("workflow_ref", "main\u200b"),
    ("workflow_ref", "main\x7f"),
    ("workflow_ref", "main\ud800"),
])
def test_evaluation_rejects_newline_bool_and_forbidden_unicode(field, value):
    with pytest.raises(ContractError):
        replace(fixture()[0], **{field: value})


def test_validate_metadata_strict_types_unicode_and_job_id():
    expected, run, jobs, artifact = fixture()
    class SubDict(dict):
        pass
    class SubList(list):
        pass
    class SubStr(str):
        pass
    class SubInt(int):
        pass

    with pytest.raises(ContractError):
        validate_metadata(expected, SubDict(run), jobs, artifact)
    with pytest.raises(ContractError):
        validate_metadata(expected, run, SubList(jobs), artifact)
    with pytest.raises(ContractError):
        validate_metadata(expected, run, jobs, SubDict(artifact))
    with pytest.raises(ContractError):
        validate_metadata(object(), run, jobs, artifact)

    bad_branch = dict(run, head_branch="main\u202e")
    with pytest.raises(ContractError):
        validate_metadata(expected, bad_branch, jobs, artifact)

    bad_repo_name = copy.deepcopy(run)
    bad_repo_name["repository"]["full_name"] = SubStr(expected.repository)
    with pytest.raises(ContractError):
        validate_metadata(expected, bad_repo_name, jobs, artifact)

    bad_job_id = [dict(jobs[0], id=True)]
    with pytest.raises(ContractError):
        validate_metadata(expected, run, bad_job_id, artifact)

    zero_job_id = [dict(jobs[0], id=0)]
    with pytest.raises(ContractError):
        validate_metadata(expected, run, zero_job_id, artifact)

    bad_other_job = jobs + [{"name": "other\x00job"}]
    with pytest.raises(ContractError):
        validate_metadata(expected, run, bad_other_job, artifact)

    bad_size = dict(artifact, size_in_bytes=True)
    with pytest.raises(ContractError):
        validate_metadata(expected, run, jobs, bad_size)

    sub_size = dict(artifact, size_in_bytes=SubInt(len(ZIP)))
    with pytest.raises(ContractError):
        validate_metadata(expected, run, jobs, sub_size)

    oversized = dict(artifact, size_in_bytes=128 * 1024 * 1024 + 1)
    with pytest.raises(ContractError):
        validate_metadata(expected, run, jobs, oversized)

    bad_verified = VerifiedArtifact(expected, Path("/archive/a.zip"), object())
    assert bad_verified.authenticates("not-a-receipt") is False
    with pytest.raises(ContractError):
        VerifiedArtifact(expected, Path("/archive/bad\u202epath.zip"), object())


@pytest.mark.parametrize("bad_timeout", [True, False, 0, -1, float("nan"), float("inf"), float("-inf"), "90", 10**400])
def test_invalid_timeout_rejected(bad_timeout):
    with pytest.raises(ContractError, match="invalid timeout"):
        GitHubEvaluation(timeout=bad_timeout)
    evaluator = GitHubEvaluation(lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "{}"))
    with pytest.raises(ContractError, match="invalid timeout"):
        evaluator.api("repos/djbclark/evaluator", timeout=bad_timeout)


def test_subprocess_uses_devnull_and_replace_errors(tmp_path):
    seen = []
    github = FakeGitHub()

    def recording_runner(argv, **kwargs):
        seen.append(kwargs)
        return github(argv, **kwargs)

    GitHubEvaluation(recording_runner, timeout=12.5).verify(github.expected, tmp_path)
    api_calls = [kw for kw in seen if "stdout" not in kw]
    dl_calls = [kw for kw in seen if "stdout" in kw]
    assert api_calls and dl_calls
    for kw in api_calls:
        assert kw["stdin"] is subprocess.DEVNULL
        assert kw["errors"] == "replace"
        assert kw["check"] is False
        assert kw["timeout"] == 12.5
    for kw in dl_calls:
        assert kw["stdin"] is subprocess.DEVNULL
        assert kw["check"] is False
        assert kw["timeout"] == 12.5


@pytest.mark.parametrize("payload,error_match", [
    ("NaN", "^github_evidence_unavailable$"),
    ("Infinity", "^github_evidence_unavailable$"),
    ("-Infinity", "^github_evidence_unavailable$"),
    ("1e500", "^github_evidence_unavailable$"),
    ("-1e500", "^github_evidence_unavailable$"),
    ('{"a": 1, "a": 2}', "^github_evidence_unavailable$"),
    ('"\ud800"', "^github_evidence_unavailable$"),
    ('["\\ud800"]', "^github_evidence_unavailable$"),
    ('{"\\udfff": 1}', "^github_evidence_unavailable$"),
    ("[" * 80 + "]" * 80, "^github_evidence_unavailable$"),
    ("[" * 1500 + "]" * 1500, "^github_evidence_unavailable$"),
    ("1" * 4301, "^github_evidence_unavailable$"),
    ('"' + ("\U0001f600" * (1024 * 1024 + 1)) + '"', "^github_metadata_too_large$"),
])
def test_strict_json_rejects_malformed_and_oversized_payloads(payload, error_match):
    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, payload)
    with pytest.raises(ContractError, match=error_match):
        GitHubEvaluation(runner).api("repos/djbclark/evaluator")


def test_strict_json_node_cap_and_valid_surrogate_pair():
    import ade_fork_ci as module
    assert module._parse_json_strict('{"emoji": "\\ud83d\\ude00"}') == {"emoji": "\U0001f600"}
    too_many = "[" + ",".join(["0"] * (module.MAX_JSON_NODES + 1)) + "]"
    with pytest.raises(ContractError, match="^github_evidence_unavailable$"):
        module._parse_json_strict(too_many)


def test_sanitize_error_text_strips_ansi_unicode_and_url_creds():
    import ade_fork_ci as module
    raw = (
        "\x1b[31merr\x1b[0m "
        "\x1b]0;hidden-osc\x07 "
        "\x1bP1;2|hidden-dcs\x1b\\ "
        "\x9b32mc1\x9d0;title\x9c "
        "\x1bhello "
        "a\u202eb\u200bc\u2028d\u2029e\ud800f\x00 "
        "https://alice:pa/ss@github.com/org/repo "
        "https://tok:sec\x1b[0m@example.com/api "
        "https://github.com/@djbclark/repo "
        "https://example.com:8443/@alice/pkg"
    )
    cleaned = module._sanitize_error_text(raw)
    for forbidden in ("hidden-osc", "hidden-dcs", "title", "alice:pa/ss", "tok:sec", "\x1b", "\x9b", "\x9d", "\u202e", "\u200b", "\u2028", "\u2029", "\ud800", "\x00"):
        assert forbidden not in cleaned
    assert "err" in cleaned
    assert "c1" in cleaned
    assert "hello" in cleaned
    assert "https://***@github.com/org/repo" in cleaned
    assert "https://***@example.com/api" in cleaned
    assert "https://github.com/@djbclark/repo" in cleaned
    assert "https://example.com:8443/@alice/pkg" in cleaned

    def failing_runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, "", raw)
    evaluator = GitHubEvaluation(failing_runner)
    with pytest.raises(ContractError, match="^github_read_failed$"):
        evaluator.api("repos/djbclark/evaluator")
    assert "alice:pa/ss" not in evaluator._last_error
    assert "https://github.com/@djbclark/repo" in evaluator._last_error


def test_archive_dir_rejects_symlink_and_enforces_mode_and_size_cap(tmp_path, monkeypatch):
    import ade_fork_ci as module
    import os
    import stat

    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)
    github = FakeGitHub()
    with pytest.raises(ContractError, match="^archive_io_failed$"):
        GitHubEvaluation(github).verify(github.expected, link_dir)

    verified = GitHubEvaluation(github).verify(github.expected, real_dir)
    assert stat.S_IMODE(verified.archive.lstat().st_mode) == 0o444

    monkeypatch.setattr(module, "MAX_ARCHIVE_BYTES", len(ZIP) - 1)
    big_dir = tmp_path / "big"
    with pytest.raises(ContractError, match="^artifact size outside bound$"):
        GitHubEvaluation(github).verify(github.expected, big_dir)

    # Even when metadata lies about size, download enforcement rejects > MAX_ARCHIVE_BYTES.
    monkeypatch.setattr(module, "MAX_ARCHIVE_BYTES", len(ZIP))
    oversized_body = ZIP + b"x"
    lying_github = FakeGitHub(body=oversized_body)
    with pytest.raises(ContractError, match="^artifact_download_too_large$"):
        GitHubEvaluation(lying_github).verify(lying_github.expected, tmp_path / "lie")
    assert list((tmp_path / "lie").iterdir()) == []

    # _file_digest rejects symlinks and files exceeding MAX_ARCHIVE_BYTES.
    sym = tmp_path / "sym.zip"
    sym.symlink_to(verified.archive)
    with pytest.raises(OSError):
        module._file_digest(sym)
    big_file = tmp_path / "big.zip"
    big_file.write_bytes(oversized_body)
    with pytest.raises(ContractError, match="^artifact_download_too_large$"):
        module._file_digest(big_file)

    # Existing symlink at retained destination is reported as corrupt and preserved.
    corrupt_dir = tmp_path / "corrupt"
    corrupt_dir.mkdir()
    dest = corrupt_dir / (github.expected.archive_sha256 + ".zip")
    dest.symlink_to(verified.archive)
    with pytest.raises(ContractError, match="^retained_artifact_corrupt$"):
        GitHubEvaluation(github).verify(github.expected, corrupt_dir)
    assert dest.is_symlink()

    # Temp file is created with mode 0o600 and O_EXCL | O_NOFOLLOW | O_CLOEXEC.
    seen_flags = []
    real_open = os.open
    def spy_open(path, flags, *args, **kwargs):
        if isinstance(path, str) and path.startswith(".download-"):
            seen_flags.append((flags, args[0] if args else None))
        return real_open(path, flags, *args, **kwargs)
    monkeypatch.setattr(module.os, "open", spy_open)
    GitHubEvaluation(github).verify(github.expected, tmp_path / "spy")
    assert seen_flags
    flags, mode = seen_flags[0]
    assert flags & os.O_CREAT
    assert flags & os.O_EXCL
    assert flags & os.O_WRONLY
    assert flags & os.O_NOFOLLOW
    assert mode == 0o600


def test_open_archive_dir_macos_alias_gate(tmp_path, monkeypatch):
    import ade_fork_ci as module
    import os
    import stat
    from types import SimpleNamespace

    # Verify non-darwin refuses symlinked /var alias; darwin allows only root-owned private/* alias.
    real_open = os.open
    real_lstat = os.lstat
    real_readlink = os.readlink
    private_dir = tmp_path / "private" / "var"
    private_dir.mkdir(parents=True)

    calls = []
    def fake_open(path, flags, *args, **kwargs):
        calls.append((path, flags, kwargs.get("dir_fd")))
        if path == "/" and kwargs.get("dir_fd") is None:
            return real_open(tmp_path, flags)
        if path == "var" and len(calls) == 2:
            raise OSError(40, "too many levels of symbolic links")
        return real_open(path, flags, *args, **kwargs)

    def fake_lstat(path, dir_fd=None):
        if path == "var":
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
        return real_lstat(path, dir_fd=dir_fd)

    def fake_readlink(path, dir_fd=None):
        if path == "var":
            return "private/var"
        return real_readlink(path, dir_fd=dir_fd)

    monkeypatch.setattr(module.os, "open", fake_open)
    monkeypatch.setattr(module.os, "lstat", fake_lstat)
    monkeypatch.setattr(module.os, "readlink", fake_readlink)
    monkeypatch.setattr(module.sys, "platform", "darwin")
    fd = module._open_archive_dir(Path("/var"))
    os.close(fd)

    # Non-root symlink owner rejected even on darwin.
    monkeypatch.setattr(
        module.os, "lstat",
        lambda path, dir_fd=None: SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=501)
        if path == "var" else real_lstat(path, dir_fd=dir_fd),
    )
    calls.clear()
    with pytest.raises(OSError):
        module._open_archive_dir(Path("/var"))

    # Linux never honors the alias.
    monkeypatch.setattr(module.os, "lstat", fake_lstat)
    monkeypatch.setattr(module.sys, "platform", "linux")
    calls.clear()
    with pytest.raises(OSError):
        module._open_archive_dir(Path("/var"))


def test_base_exception_cleans_temp_file_and_fifo_rejected(tmp_path):
    import ade_fork_ci as module
    import os

    github = FakeGitHub()

    def interrupting_runner(argv, **kwargs):
        if "stdout" in kwargs:
            kwargs["stdout"].write(b"partial")
            raise KeyboardInterrupt()
        return github(argv, **kwargs)

    dl_dir = tmp_path / "dl"
    with pytest.raises(KeyboardInterrupt):
        GitHubEvaluation(interrupting_runner).verify(github.expected, dl_dir)
    assert list(dl_dir.iterdir()) == []

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ContractError, match="^archive_not_regular_file$"):
        module._file_digest(fifo)

    def stderr_bytes_runner(argv, **kwargs):
        if "stdout" in kwargs:
            return subprocess.CompletedProcess(
                argv, 1, b"", b"\x1b[31mhttps://u:p/w@example.com/r \xff\x1b[0m"
            )
        return github(argv, **kwargs)

    evaluator = GitHubEvaluation(stderr_bytes_runner)
    with pytest.raises(ContractError, match="^artifact_download_failed$"):
        evaluator.verify(github.expected, tmp_path / "err")
    assert "u:p/w" not in evaluator._last_error
    assert "https://***@example.com/r" in evaluator._last_error
    assert "\x1b" not in evaluator._last_error
