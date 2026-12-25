"""Offline tests for bin/ade_gh_cache.py and GitHub REST quota reductions across ADE tools."""
from __future__ import annotations

import base64
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_fork_sync as fork_sync  # noqa: E402
import ade_gh_cache as gh_cache  # noqa: E402
import review_bots as rb  # noqa: E402


def _load_script_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _write_exe(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


# --- parse_http_response & rate-limit ledger --------------------------------------------------------------------------


def test_parse_http_response_handles_http2_redirects_and_raw_fallback():
    raw = (
        "HTTP/1.1 302 Found\r\n"
        "Location: https://api.github.com/final\r\n\r\n"
        "HTTP/2.0 200 OK\r\n"
        "ETag: W/\"abc-123\"\r\n"
        "X-Ratelimit-Limit: 5000\r\n"
        "X-Ratelimit-Remaining: 4200\r\n"
        "X-Ratelimit-Reset: 1900000000\r\n"
        "X-Ratelimit-Resource: core\r\n\r\n"
        '{"ok":true}'
    )
    status, headers, body = gh_cache.parse_http_response(raw)
    assert status == 200
    assert headers["etag"] == 'W/"abc-123"'
    assert headers["x-ratelimit-remaining"] == "4200"
    assert body == '{"ok":true}'

    # Raw JSON without HTTP header block (test mock without -i).
    st_raw, hdr_raw, b_raw = gh_cache.parse_http_response('{"raw":1}')
    assert st_raw is None
    assert hdr_raw == {}
    assert b_raw == '{"raw":1}'

    # M6: A 200 OK body starting with `HTTP/1.1 200 OK` must NOT be unwrapped as nested headers.
    spoof = (
        "HTTP/2.0 200 OK\r\n"
        "ETag: \"real\"\r\n"
        "X-Ratelimit-Remaining: 4500\r\n\r\n"
        "HTTP/1.1 404 Not Found\r\nX-Ratelimit-Remaining: 0\r\n\r\nspoofed"
    )
    st_sp, hdr_sp, b_sp = gh_cache.parse_http_response(spoof)
    assert st_sp == 200
    assert hdr_sp["etag"] == '"real"'
    assert hdr_sp["x-ratelimit-remaining"] == "4500"
    assert b_sp.startswith("HTTP/1.1 404 Not Found")


def test_rate_limit_ledger_tracks_core_only_and_enforces_20pct_reserve(tmp_path):
    now = 1_700_000_000.0
    reset = int(now + 1200)

    # Non-core resources (graphql/search) never overwrite core ledger.
    assert gh_cache.record_rate_limit(
        {
            "x-ratelimit-resource": "graphql",
            "x-ratelimit-limit": "5000",
            "x-ratelimit-remaining": "10",
            "x-ratelimit-reset": str(reset),
        },
        cache_dir=tmp_path,
        now=now,
    ) is False
    assert gh_cache.check_rest_reserve(cache_dir=tmp_path, now=now).ok is True

    # Core at 999/5000 (<20% floor of 1000) -> blocked until reset.
    assert gh_cache.record_rate_limit(
        {
            "x-ratelimit-resource": "core",
            "x-ratelimit-limit": "5000",
            "x-ratelimit-remaining": "999",
            "x-ratelimit-reset": str(reset),
        },
        cache_dir=tmp_path,
        now=now,
    ) is True
    dec_low = gh_cache.check_rest_reserve(cache_dir=tmp_path, now=now)
    assert dec_low.ok is False
    assert dec_low.remaining == 999
    assert dec_low.limit == 5000
    assert "999/5000" in dec_low.reason

    # After reset window passes -> ok again.
    assert gh_cache.check_rest_reserve(cache_dir=tmp_path, now=reset + 1).ok is True

    # Stale ledger (>3600s old) or backward clock skew -> fail-open ok.
    assert gh_cache.check_rest_reserve(cache_dir=tmp_path, now=now + 4000).ok is True
    assert gh_cache.check_rest_reserve(cache_dir=tmp_path, now=now - 5).ok is True

    # M1: Out-of-order higher remaining within same reset window or older reset window must NOT overwrite.
    assert gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "1050", "x-ratelimit-reset": str(reset)},
        cache_dir=tmp_path,
        now=now + 1,
    ) is False
    assert gh_cache.read_rate_limit(cache_dir=tmp_path)["remaining"] == 999
    assert gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "4999", "x-ratelimit-reset": str(reset - 100)},
        cache_dir=tmp_path,
        now=now + 2,
    ) is False
    assert gh_cache.read_rate_limit(cache_dir=tmp_path)["remaining"] == 999


# --- cached_rest_get (ETag 304, 404 TTL, reserve guard, path safety) --------------------------------------------------


def test_cached_rest_get_etag_304_and_passive_rate_limit(tmp_path):
    now = 1_700_000_000.0
    reset = int(now + 1800)
    seen_argvs: list[list[str]] = []

    def fake_runner(argv: list[str]) -> tuple[int, str, str]:
        seen_argvs.append(argv)
        if any("If-None-Match:" in a for a in argv):
            return (
                0,
                f"HTTP/2.0 304 Not Modified\r\n"
                f"ETag: \"v1\"\r\n"
                f"X-Ratelimit-Limit: 5000\r\n"
                f"X-Ratelimit-Remaining: 4999\r\n"
                f"X-Ratelimit-Reset: {reset}\r\n"
                f"X-Ratelimit-Resource: core\r\n\r\n",
                "",
            )
        return (
            0,
            f"HTTP/2.0 200 OK\r\n"
            f"ETag: \"v1\"\r\n"
            f"X-Ratelimit-Limit: 5000\r\n"
            f"X-Ratelimit-Remaining: 4999\r\n"
            f"X-Ratelimit-Reset: {reset}\r\n"
            f"X-Ratelimit-Resource: core\r\n\r\n"
            f'{{"tag_name":"v1.0.0","draft":false,"prerelease":false}}',
            "",
        )

    r1 = gh_cache.cached_rest_get("repos/o/r/releases/latest", fake_runner, cache_dir=tmp_path, now=now)
    assert r1.status == 200
    assert r1.from_cache is False
    assert r1.not_modified is False
    assert r1.etag == '"v1"'
    assert json.loads(r1.body)["tag_name"] == "v1.0.0"

    r2 = gh_cache.cached_rest_get("repos/o/r/releases/latest", fake_runner, cache_dir=tmp_path, now=now + 60)
    assert r2.status == 200
    assert r2.from_cache is True
    assert r2.not_modified is True
    assert r2.body == r1.body
    assert "-H" in seen_argvs[1]
    assert 'If-None-Match: "v1"' in seen_argvs[1]

    # Passive rate-limit ledger was recorded.
    rl = gh_cache.read_rate_limit(cache_dir=tmp_path)
    assert rl is not None
    assert rl["remaining"] == 4999

    # Real `gh api -i` on HTTP 304 may exit 1 with empty stdout and `gh: HTTP 304` on stderr.
    r3 = gh_cache.cached_rest_get(
        "repos/o/r/releases/latest",
        lambda _argv: (1, "", "gh: HTTP 304\n"),
        cache_dir=tmp_path,
        now=now + 120,
    )
    assert r3.status == 200
    assert r3.from_cache is True
    assert r3.not_modified is True
    assert r3.body == r1.body


def test_cached_rest_get_404_ttl_and_reserve_blocking_and_path_validation(tmp_path):
    now = 1_700_000_000.0
    reset = int(now + 1800)
    calls = 0

    def runner_404(argv: list[str]) -> tuple[int, str, str]:
        nonlocal calls
        calls += 1
        return (1, "HTTP/2.0 404 Not Found\r\n\r\n{\"message\":\"Not Found\"}", "gh: Not Found (HTTP 404)")

    r1 = gh_cache.cached_rest_get(
        "repos/o/r/contents/.github/ade-review-bots.toml",
        runner_404,
        cache_404_ttl_s=300,
        cache_dir=tmp_path,
        now=now,
    )
    assert r1.status == 404
    assert r1.from_cache is False
    assert calls == 1

    # Second call within 300s TTL hits negative cache with 0 network calls.
    r2 = gh_cache.cached_rest_get(
        "repos/o/r/contents/.github/ade-review-bots.toml",
        runner_404,
        cache_404_ttl_s=300,
        cache_dir=tmp_path,
        now=now + 120,
    )
    assert r2.status == 404
    assert r2.from_cache is True
    assert calls == 1

    # Reserve floor blocks uncached request below 20% (500/5000).
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "500", "x-ratelimit-reset": str(reset)},
        cache_dir=tmp_path,
        now=now,
    )
    with pytest.raises(gh_cache.RestReserveLowError):
        gh_cache.cached_rest_get(
            "repos/o/r/releases/latest",
            lambda _argv: pytest.fail("runner must not be invoked when below reserve"),
            reserve_min_ratio=0.20,
            cache_dir=tmp_path,
            now=now + 5,
        )

    # Path traversal, scheme URLs, DEL char, leading dash, and duplicate If-None-Match rejected.
    for bad in ("../etc/passwd", "-X", "/leading/slash", "repos/o/r\ninjected", "https://api.github.com/repos/o/r", "repos/o/r\x7f"):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache.cached_rest_get(bad, lambda _argv: (0, "", ""), cache_dir=tmp_path, now=now)
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache.cached_rest_get("repos/o/r", lambda _argv: (0, "", ""), extra_headers=("If-None-Match: \"x\"",), cache_dir=tmp_path, now=now)

    # H5: Truncated HTTP 200 with rc != 0 MUST raise RestGetError and never cache the corrupt body.
    def truncated_runner(_argv: list[str]) -> tuple[int, str, str]:
        return (1, 'HTTP/2.0 200 OK\r\nETag: "poison"\r\n\r\n{"partial":', "unexpected EOF")

    with pytest.raises(gh_cache.RestGetError):
        gh_cache.cached_rest_get("repos/o/trunc", truncated_runner, cache_dir=tmp_path, now=now)
    assert not list((tmp_path / "etag").glob("*")) or all(
        "poison" not in p.read_text(errors="ignore") for p in (tmp_path / "etag").glob("*.json")
    )

    # H6: Real HTTP 500 mentioning "HTTP 404" in body/stderr MUST raise RestGetError, never return status=404.
    def err500_runner(_argv: list[str]) -> tuple[int, str, str]:
        return (1, 'HTTP/2.0 500 Internal Server Error\r\n\r\n{"error":"upstream HTTP 404"}', "proxy saw HTTP 404")

    with pytest.raises(gh_cache.RestGetError) as e500:
        gh_cache.cached_rest_get("repos/o/err500", err500_runner, cache_dir=tmp_path, now=now)
    assert e500.value.status == 500

    # M7: Different extra_headers (e.g. Accept: raw vs json) must NOT share one ETag entry.
    hdr_calls: list[list[str]] = []

    def hdr_runner(argv: list[str]) -> tuple[int, str, str]:
        hdr_calls.append(argv)
        is_raw = any("vnd.github.raw" in a for a in argv)
        body = "RAW_TEXT" if is_raw else '{"json":true}'
        return (0, f'HTTP/2.0 200 OK\r\nETag: "e-{int(is_raw)}"\r\n\r\n{body}', "")

    r_json = gh_cache.cached_rest_get("repos/o/rep", hdr_runner, cache_dir=tmp_path, now=now)
    r_raw = gh_cache.cached_rest_get("repos/o/rep", hdr_runner, extra_headers=("Accept: application/vnd.github.raw",), cache_dir=tmp_path, now=now)
    assert r_json.body == '{"json":true}'
    assert r_raw.body == "RAW_TEXT"
    assert not any("If-None-Match:" in a for a in hdr_calls[1])


def test_cached_gh_login_caches_per_binary_identity(tmp_path):
    now = 1_700_000_000.0
    fake_gh = _write_exe(tmp_path / "gh", "#!/bin/sh\necho djbclark\n")
    calls = 0

    def run_login(argv: list[str]) -> tuple[int, str, str]:
        nonlocal calls
        calls += 1
        assert argv == ["api", "user", "-q", ".login"]
        return 0, "djbclark\n", ""

    env = {"HOME": str(tmp_path), "GH_HOST": "github.com"}
    assert gh_cache.cached_gh_login(str(fake_gh), run_login, cache_dir=tmp_path / "cache", env=env, now=now) == "djbclark"
    assert gh_cache.cached_gh_login(str(fake_gh), run_login, cache_dir=tmp_path / "cache", env=env, now=now + 100) == "djbclark"
    assert calls == 1

    # Different GH_HOST invalidates cache key.
    assert gh_cache.cached_gh_login(
        str(fake_gh), run_login, cache_dir=tmp_path / "cache", env={**env, "GH_HOST": "ghe.example.com"}, now=now + 100
    ) == "djbclark"
    assert calls == 2

    # H3: Switching hosts.yml (gh auth switch / login / logout) invalidates cache immediately.
    cfg_dir = tmp_path / "gh-cfg"
    cfg_dir.mkdir()
    hosts_yml = cfg_dir / "hosts.yml"
    hosts_yml.write_text("github.com:\n  user: djbclark\n", encoding="utf-8")
    env_cfg = {"HOME": str(tmp_path), "GH_HOST": "github.com", "GH_CONFIG_DIR": str(cfg_dir)}
    cur_user = ["djbclark"]

    def run_switch(_argv: list[str]) -> tuple[int, str, str]:
        return 0, cur_user[0] + "\n", ""

    assert gh_cache.cached_gh_login(str(fake_gh), run_switch, cache_dir=tmp_path / "cache", env=env_cfg, now=now) == "djbclark"
    hosts_yml.write_text("github.com:\n  user: other-user\n", encoding="utf-8")
    cur_user[0] = "other-user"
    assert gh_cache.cached_gh_login(str(fake_gh), run_switch, cache_dir=tmp_path / "cache", env=env_cfg, now=now + 1) == "other-user"


# --- ade-merge-ready GraphQL statusCheckRollup migration --------------------------------------------------------------


def test_ade_merge_ready_uses_graphql_status_check_rollup_without_pr_checks(tmp_path, monkeypatch):
    mr = _load_script_module("ade_merge_ready_quota_test", BIN / "ade-merge-ready")

    rollup = [
        {"__typename": "CheckRun", "name": "pytest-linux", "status": "COMPLETED", "conclusion": "FAILURE", "completedAt": "2026-12-10T10:00:00Z"},
        {"__typename": "CheckRun", "name": "pytest-linux", "status": "COMPLETED", "conclusion": "SUCCESS", "completedAt": "2026-12-10T10:30:00Z"},
        {"__typename": "CheckRun", "name": "adversary-marker", "status": "COMPLETED", "conclusion": "SUCCESS", "completedAt": "2026-12-10T10:31:00Z"},
    ]
    assert mr.check_status_from_rollup(rollup, "pytest-linux") == "pass"
    assert mr.check_status_from_rollup(rollup, "adversary-marker") == "pass"
    assert mr.check_status_from_rollup(rollup, "nonexistent") == "missing"
    assert mr.check_status_from_rollup([{"context": "adversary-marker", "state": "SUCCESS"}], "adversary-marker") == "pass"
    assert mr.check_status_from_rollup([{"name": "pytest-linux", "status": "IN_PROGRESS", "conclusion": ""}], "pytest-linux") == "pending"

    # H4: Newer IN_PROGRESS/QUEUED re-run (empty completedAt) must outrank an older completed SUCCESS.
    rerun_rollup = [
        {"__typename": "CheckRun", "name": "pytest-linux", "status": "COMPLETED", "conclusion": "SUCCESS",
         "startedAt": "2026-12-10T10:00:00Z", "completedAt": "2026-12-10T10:15:00Z"},
        {"__typename": "CheckRun", "name": "pytest-linux", "status": "IN_PROGRESS", "conclusion": "",
         "startedAt": "2026-12-10T10:30:00Z", "completedAt": ""},
    ]
    assert mr.check_status_from_rollup(rerun_rollup, "pytest-linux") == "pending"

    # H4: Multiple StatusContext entries ordered by createdAt; M5: STARTUP_FAILURE maps to fail.
    sc_rollup = [
        {"__typename": "StatusContext", "context": "adversary-marker", "state": "SUCCESS", "createdAt": "2026-12-10T10:00:00Z"},
        {"__typename": "StatusContext", "context": "adversary-marker", "state": "FAILURE", "createdAt": "2026-12-10T10:05:00Z"},
        {"__typename": "CheckRun", "name": "pytest-linux", "status": "COMPLETED", "conclusion": "STARTUP_FAILURE"},
    ]
    assert mr.check_status_from_rollup(sc_rollup, "adversary-marker") == "fail"
    assert mr.check_status_from_rollup(sc_rollup, "pytest-linux") == "fail"

    # M5: Rollup at GraphQL's 100-item page cap falls back to `gh pr checks`.
    big_rollup = [{"name": f"job-{k}", "status": "COMPLETED", "conclusion": "SUCCESS"} for k in range(100)]
    pr_big_json = json.dumps([
        {
            "number": 1000, "title": "100+ checks", "headRefOid": "b" * 40, "baseRefName": "master",
            "mergeable": "MERGEABLE", "headRefName": "feat/big",
            "headRepository": {"nameWithOwner": "frdminc/djbclark-ade"},
            "headRepositoryOwner": {"login": "frdminc"}, "isCrossRepository": False,
            "author": {"login": "djbclark", "is_bot": False}, "statusCheckRollup": big_rollup,
        }
    ])
    big_calls: list[list[str]] = []

    def fake_big_gh(_gh: str, args: list[str], timeout: int = 120):
        big_calls.append(args)
        if args[:2] == ["pr", "checks"]:
            return subprocess.CompletedProcess(["gh", *args], 0, "pytest-linux\tpass\t0\tx\nadversary-marker\tfail\t0\tx\n", "")
        return subprocess.CompletedProcess(["gh", *args], 0, pr_big_json, "")

    monkeypatch.setattr(mr, "run_gh", fake_big_gh)
    big_rows = mr.collect("gh", "frdminc/djbclark-ade", 1)
    assert any(a[:2] == ["pr", "checks"] for a in big_calls)
    assert big_rows[0]["pytest_linux"] == "pass"

    # End-to-end fetch_open_prs with statusCheckRollup present: `gh pr checks` MUST NOT be invoked.
    calls: list[list[str]] = []
    pr_list_json = json.dumps([
        {
            "number": 999,
            "title": "Test GraphQL rollup",
            "headRefOid": "a" * 40,
            "baseRefName": "master",
            "mergeable": "MERGEABLE",
            "headRefName": "feat/gql",
            "headRepository": {"nameWithOwner": "frdminc/djbclark-ade"},
            "headRepositoryOwner": {"login": "frdminc"},
            "isCrossRepository": False,
            "author": {"login": "djbclark", "is_bot": False},
            "statusCheckRollup": [
                {"name": "pytest-linux", "status": "COMPLETED", "conclusion": "SUCCESS"},
                {"name": "adversary-marker", "status": "COMPLETED", "conclusion": "FAILURE"},
            ],
        }
    ])

    def fake_run_gh(_gh: str, args: list[str], timeout: int = 120):
        calls.append(args)
        assert args[:2] != ["pr", "checks"], "must not invoke REST `gh pr checks` when statusCheckRollup is present"
        return subprocess.CompletedProcess(["gh", *args], 0, pr_list_json, "")

    monkeypatch.setattr(mr, "run_gh", fake_run_gh)
    rows = mr.collect("gh", "frdminc/djbclark-ade", 1)
    assert len(rows) == 1
    assert rows[0]["pytest_linux"] == "pass"
    assert rows[0]["adversary_marker"] == "fail"
    assert rows[0]["class"] == "needs_approve"
    assert len(calls) == 1


# --- review_bots.py ETag & 404 cache wiring ---------------------------------------------------------------------------


def test_review_bots_fetch_override_uses_etag_and_404_cache(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv(gh_cache.ENV_CACHE_DIR, str(cache_dir))
    log_file = tmp_path / "calls.log"
    content_b64 = base64.b64encode(b"pending_max_minutes = 15\n").decode("ascii")

    fake_gh = _write_exe(
        tmp_path / "fake-gh",
        f"""#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
with open({str(log_file)!r}, "a") as f:
    f.write(json.dumps(args) + "\\n")
if "repos/o/no-override/" in " ".join(args):
    sys.stdout.write("HTTP/2.0 404 Not Found\\r\\n\\r\\n{{\\"message\\":\\"Not Found\\"}}")
    sys.exit(1)
if any("If-None-Match:" in a for a in args):
    sys.stdout.write('HTTP/2.0 304 Not Modified\\r\\nETag: "ov-1"\\r\\n\\r\\n')
    sys.exit(0)
body = json.dumps({{"type": "file", "encoding": "base64", "size": 25, "content": {content_b64!r}}})
sys.stdout.write('HTTP/2.0 200 OK\\r\\nETag: "ov-1"\\r\\n\\r\\n' + body)
sys.exit(0)
""",
    )
    gh = rb.make_gh(str(fake_gh))

    assert rb.fetch_override_text(gh, "o/r") == "pending_max_minutes = 15\n"
    assert rb.fetch_override_text(gh, "o/r") == "pending_max_minutes = 15\n"
    assert rb.fetch_override_text(gh, "o/no-override") is None
    assert rb.fetch_override_text(gh, "o/no-override") is None

    logged = [json.loads(line) for line in log_file.read_text().splitlines()]
    # 2 calls for o/r (second sent If-None-Match -> 304) + only 1 call for o/no-override (second hit 404 cache).
    assert len(logged) == 3
    assert any("If-None-Match:" in a for a in logged[1])


# --- ade_fork_sync.py ETag + 20% REST reserve wiring ------------------------------------------------------------------


def test_ade_fork_sync_discover_uses_etag_and_enforces_20pct_reserve(tmp_path):
    cache_dir = tmp_path / "cache"
    spec = fork_sync.SyncSpec(
        component="hermes-agent",
        fork="https://github.com/frdminc/hermes-agent",
        upstream="https://github.com/NousResearch/hermes-agent",
        channel="stable",
        strategy="merge",
        base_ref="refs/heads/main",
    )
    sha_a = "1" * 40
    sha_b = "2" * 40
    gh_calls: list[list[str]] = []

    def runner(argv: list[str], cwd=None):
        if argv[:2] == ["git", "check-ref-format"]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:2] == ["git", "ls-remote"]:
            ref = argv[4]
            sha = sha_a if "frdminc" in argv[3] else sha_b
            return subprocess.CompletedProcess(argv, 0, f"{sha}\t{ref}\n", "")
        if argv[0] == "gh":
            gh_calls.append(argv)
            if any("If-None-Match:" in a for a in argv):
                return subprocess.CompletedProcess(
                    argv, 0, 'HTTP/2.0 304 Not Modified\r\nETag: "rel-1"\r\n\r\n', ""
                )
            return subprocess.CompletedProcess(
                argv,
                0,
                'HTTP/2.0 200 OK\r\nETag: "rel-1"\r\n'
                'X-Ratelimit-Resource: core\r\nX-Ratelimit-Limit: 5000\r\n'
                'X-Ratelimit-Remaining: 4500\r\nX-Ratelimit-Reset: 1999999999\r\n\r\n'
                '{"tag_name":"v1.0.0","draft":false,"prerelease":false}',
                "",
            )
        raise AssertionError(f"unexpected argv: {argv}")

    sync = fork_sync.Sync(runner=runner, use_gh_cache=True, gh_cache_dir=cache_dir)
    p1 = sync.discover(spec)
    p2 = sync.discover(spec)
    assert p1.upstream_ref == "refs/tags/v1.0.0"
    assert p2.upstream_ref == "refs/tags/v1.0.0"
    assert any("If-None-Match:" in a for a in gh_calls[1])

    # Reserve below 20% on an uncached component holds with github_rest_reserve_low.
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "400", "x-ratelimit-reset": "1999999999"},
        cache_dir=cache_dir,
    )
    spec2 = fork_sync.SyncSpec(
        component="other-fork",
        fork="https://github.com/frdminc/other",
        upstream="https://github.com/upstream/other",
        channel="stable",
        strategy="merge",
        base_ref="refs/heads/main",
    )
    with pytest.raises(fork_sync.Held) as exc_info:
        sync.discover(spec2)
    assert str(exc_info.value) == "github_rest_reserve_low"


# --- ade-gh-guard REST quota warning & shedding -----------------------------------------------------------------------


def test_classify_gh_rest_risk_and_gh_guard_quota_shedding(tmp_path, capsys):
    assert gh_cache.classify_gh_rest_risk(["pr", "checks", "1443", "--watch"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["pr", "-R", "frdminc/djbclark-ade", "checks", "1443", "--watch=true"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["run", "watch", "12345"]) == "poll_watch"
    assert gh_cache.classify_gh_rest_risk(["run", "-R", "frdminc/paseo", "watch", "12345"]) == "poll_watch"
    assert gh_cache.classify_gh_rest_risk(["pr", "checks", "1443"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["run", "list", "--limit", "5"]) == "rest_read"
    assert gh_cache.classify_gh_rest_risk(["run", "--repo", "frdminc/paseo", "list"]) == "rest_read"
    assert gh_cache.classify_gh_rest_risk(["api", "repos/frdminc/djbclark-ade/pulls"]) == "rest_read"
    assert gh_cache.classify_gh_rest_risk(["api", "repos/o/r/releases/latest", "-i", "-H", 'If-None-Match: "v1"']) == "conditional_read"
    assert gh_cache.classify_gh_rest_risk(["api", "graphql", "-f", "query={ viewer { login } }"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["api", "rate_limit"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["api", "https://api.github.com/rate_limit"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["api", "-p", "corsair", "rate_limit"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["run", "list", "--help"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["event", "listen", "--resource", "https://github.com/a/b/pull/1"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["api", "repos/a/b/issues/1/comments", "-f", "body=hi"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["api", "-X", "PATCH", "repos/a/b/pulls/1"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["pr", "merge", "1443"]) == "safe"

    guard = _load_script_module("ade_gh_guard_quota_test", BIN / "ade-gh-guard")
    cache_dir = tmp_path / "cache"
    env = {"ADE_GH_CACHE_DIR": str(cache_dir), "HOME": str(tmp_path)}
    future_reset = str(int(os.path.getmtime(tmp_path) + 3600))

    # M4: ADE_GH_SHED_REST=1 sheds unconditional rest_read even when quota is healthy / unrecorded,
    # while allowing conditional If-None-Match GETs and GraphQL.
    assert guard._check_rest_quota(["run", "list"], {**env, "ADE_GH_SHED_REST": "1"}) == guard.EXIT_REFUSED
    assert "ADE_GH_SHED_REST=1" in capsys.readouterr().err
    assert guard._check_rest_quota(["api", "repos/o/r", "-H", 'If-None-Match: "v1"'], {**env, "ADE_GH_SHED_REST": "1"}) is None

    # 15% remaining (750/5000): warns on rest_read, sheds --watch poll_watch, ignores graphql/rate_limit.
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "750", "x-ratelimit-reset": future_reset},
        cache_dir=cache_dir,
        env=env,
    )
    assert guard._check_rest_quota(["run", "list"], env) is None
    assert "WARNING" in capsys.readouterr().err

    assert guard._check_rest_quota(["run", "watch", "12345"], env) == guard.EXIT_REFUSED
    assert "gh-pr-wait" in capsys.readouterr().err

    assert guard._check_rest_quota(["pr", "checks", "1443", "--watch"], env) is None
    assert guard._check_rest_quota(["pr", "checks", "1443"], env) is None
    assert guard._check_rest_quota(["api", "graphql", "-f", "query={viewer{login}}"], env) is None
    assert capsys.readouterr().err == ""

    # 3% remaining (150/5000): sheds unconditional rest_read, allows conditional If-None-Match GET (M2),
    # and respects ADE_GH_ALLOW_LOW_QUOTA=1.
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "150", "x-ratelimit-reset": future_reset},
        cache_dir=cache_dir,
        env=env,
    )
    assert guard._check_rest_quota(["run", "list"], env) == guard.EXIT_REFUSED
    assert "shed non-essential REST read" in capsys.readouterr().err
    assert guard._check_rest_quota(["api", "repos/o/r", "-H", 'If-None-Match: "v1"'], env) is None
    assert guard._check_rest_quota(["run", "list"], {**env, "ADE_GH_ALLOW_LOW_QUOTA": "1"}) is None
    assert capsys.readouterr().err == ""

    # 0 remaining: sheds even conditional If-None-Match GET.
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "0", "x-ratelimit-reset": future_reset},
        cache_dir=cache_dir,
        env=env,
    )
    assert guard._check_rest_quota(["api", "repos/o/r", "-H", 'If-None-Match: "v1"'], env) == guard.EXIT_REFUSED
    assert "shed conditional REST read" in capsys.readouterr().err

    # Alternate host (--hostname or -R HOST/OWNER/REPO) is NOT affected by github.com core reserve (L4).
    assert guard._check_rest_quota(["api", "--hostname", "forgejo.mit.edu", "repos/a/b"], env) is None
    assert guard._check_rest_quota(["run", "list", "-R", "forgejo.mit.edu/a/b"], env) is None
    assert capsys.readouterr().err == ""


def test_real_gh_shim_enforces_rest_quota_under_isolated_python(tmp_path):
    """H1 + H2 end-to-end: execute `libexec/agent-bin/gh` (`python3 -I -B bin/ade-gh-guard`) as a real subprocess."""
    shim = ROOT / "libexec" / "agent-bin" / "gh"
    fake_real_gh = _write_exe(tmp_path / "real-gh", "#!/bin/sh\necho REAL_GH_RAN \"$*\"\n")
    cache_dir = tmp_path / "cache"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "ADE_REAL_GH": str(fake_real_gh),
        "ADE_PYTHON": sys.executable,
        "ADE_GH_CACHE_DIR": str(cache_dir),
        "ADE_GH_AUDIT": "0",
    }
    future_reset = str(int(os.path.getmtime(tmp_path) + 3600))
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "150", "x-ratelimit-reset": future_reset},
        cache_dir=cache_dir,
        env=env,
    )

    # H1 + H2: `gh run watch` and `gh run list` reach bin/ade-gh-guard under `-I -B` and are shed (exit 4).
    p_watch = subprocess.run([str(shim), "run", "watch", "999"], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert p_watch.returncode == 4, f"stdout={p_watch.stdout!r} stderr={p_watch.stderr!r}"
    assert "REAL_GH_RAN" not in p_watch.stdout
    assert "gh-pr-wait" in p_watch.stderr

    p_list = subprocess.run([str(shim), "run", "list"], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert p_list.returncode == 4, f"stdout={p_list.stdout!r} stderr={p_list.stderr!r}"
    assert "REAL_GH_RAN" not in p_list.stdout

    # GraphQL and conditional If-None-Match GETs still pass through to the real gh at 3% remaining.
    p_gql = subprocess.run([str(shim), "api", "graphql", "-f", "query={viewer{login}}"], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert p_gql.returncode == 0
    assert "REAL_GH_RAN" in p_gql.stdout

    p_etag = subprocess.run([str(shim), "api", "repos/o/r", "-H", 'If-None-Match: "v1"'], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert p_etag.returncode == 0
    assert "REAL_GH_RAN" in p_etag.stdout


# --- Hardening tests (file I/O, JSON, flock, subprocess, validation, O(N) sanitizer) -----------------------------------


def _join(*parts: str) -> str:
    return "".join(parts)


def test_file_io_symlinks_hardlinks_fifo_bounded_read_and_atomic_write(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(mode=0o700)
    target = tmp_path / "outside.json"
    target.write_text('{"ok":true}', encoding="utf-8")

    # Symlink file rejected for read and atomic write.
    sym = cache_dir / "sym.json"
    sym.symlink_to(target)
    assert gh_cache._read_json_safe(sym, root=cache_dir) is None
    assert gh_cache._write_json_atomic(sym, {"a": 1}, root=cache_dir) is False
    assert gh_cache._unlink_safe(sym, root=cache_dir) is False

    # Symlink intermediate directory rejected.
    real_sub = tmp_path / "real_sub"
    real_sub.mkdir()
    sym_dir = cache_dir / "etag"
    sym_dir.symlink_to(real_sub)
    assert gh_cache._write_json_atomic(sym_dir / "entry.json", {"a": 1}, root=cache_dir) is False
    assert gh_cache._read_json_safe(sym_dir / "entry.json", root=cache_dir) is None
    sym_dir.unlink()

    # Hardlink rejected on read, atomic write, unlink, and lockfile.
    hl_src = tmp_path / "hl_src.json"
    hl_src.write_text('{"x":1}', encoding="utf-8")
    hl_dst = cache_dir / "hl.json"
    os.link(hl_src, hl_dst)
    assert gh_cache._read_json_safe(hl_dst, root=cache_dir) is None
    assert gh_cache._write_json_atomic(hl_dst, {"x": 2}, root=cache_dir) is False
    assert gh_cache._unlink_safe(hl_dst, root=cache_dir) is False
    assert json.loads(hl_src.read_text(encoding="utf-8")) == {"x": 1}

    # Lockfile hardlink refused by record_rate_limit.
    env = {"HOME": str(tmp_path), "GH_HOST": "github.com"}
    _, rl_path = gh_cache._rate_limit_path(cache_dir, env=env)
    lock_path = rl_path.with_suffix(".lock")
    hl_lock_src = tmp_path / "lock_src"
    hl_lock_src.write_text("", encoding="utf-8")
    os.link(hl_lock_src, lock_path)
    assert gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "4000", "x-ratelimit-reset": "2000000000"},
        cache_dir=cache_dir,
        env=env,
        now=1_700_000_000.0,
    ) is False
    lock_path.unlink()

    # FIFO (named pipe) rejected non-blockingly without hanging.
    fifo = cache_dir / "pipe.json"
    os.mkfifo(fifo)
    assert gh_cache._read_bytes_safe(fifo, 1024, root=cache_dir) is None

    # Bounded read refuses MAX_BYTES + 1.
    big = cache_dir / "big.json"
    big.write_bytes(b"a" * 101)
    assert gh_cache._read_bytes_safe(big, 100, root=cache_dir) is None
    assert gh_cache._read_bytes_safe(big, 101, root=cache_dir) == b"a" * 101

    # Atomic write creates 0600 file, calls fsync, and cleans up temp file on replace failure.
    fsync_calls: list[int] = []
    real_fsync = os.fsync

    def tracking_fsync(fd: int) -> None:
        fsync_calls.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", tracking_fsync)
    good = cache_dir / "good.json"
    assert gh_cache._write_json_atomic(good, {"k": "v"}, root=cache_dir) is True
    assert stat.S_IMODE(good.stat().st_mode) == 0o600
    assert stat.S_IMODE(cache_dir.stat().st_mode) == 0o700
    assert len(fsync_calls) >= 1

    def fail_replace(*_args, **_kwargs):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    assert gh_cache._write_json_atomic(cache_dir / "fail.json", {"k": "v"}, root=cache_dir) is False
    assert not list(cache_dir.glob(".tmp-*.json"))


def test_json_depth_surrogate_nonfinite_and_flock_guards(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(mode=0o700)

    # Excessive nesting depth rejected before json.loads.
    deep = cache_dir / "deep.json"
    n = gh_cache.MAX_JSON_DEPTH + 10
    deep.write_text(("[" * n) + "1" + ("]" * n), encoding="utf-8")
    assert gh_cache._check_json_depth(deep.read_text(encoding="utf-8")) is False
    assert gh_cache._read_json_safe(deep, root=cache_dir) is None

    # Non-finite JSON constants, lone surrogates, invalid UTF-8, duplicate keys, huge ints, and non-dict rejected.
    huge_int = "9" * (gh_cache.MAX_JSON_INT_DIGITS + 1)
    for name, raw in (
        ("nan.json", b'{"updated_at":NaN}'),
        ("inf.json", b'{"updated_at":Infinity}'),
        ("surrogate.json", b'{"k":"\\ud800"}'),
        ("badutf8.json", b"\xff\xfe"),
        ("list.json", b"[1,2,3]"),
        ("dupkey.json", b'{"a":1,"a":2}'),
        ("nested_dupkey.json", b'{"nested":{"k":1,"k":2}}'),
        ("bigint.json", f'{{"n":{huge_int}}}'.encode("ascii")),
        ("neg_bigint.json", f'{{"n":-{huge_int}}}'.encode("ascii")),
    ):
        p = cache_dir / name
        p.write_bytes(raw)
        assert gh_cache._read_json_safe(p, root=cache_dir) is None, name
    ok_int = cache_dir / "ok_int.json"
    ok_int.write_text(f'{{"n":{"9" * gh_cache.MAX_JSON_INT_DIGITS}}}', encoding="utf-8")
    assert gh_cache._read_json_safe(ok_int, root=cache_dir) is not None

    # Boolean updated_at rejected by read_rate_limit; non-ASCII digits rejected by _parse_nonneg_int.
    env = {"HOME": str(tmp_path), "GH_HOST": "github.com"}
    _, rl_path = gh_cache._rate_limit_path(cache_dir, env=env)
    rl_path.write_text(json.dumps({"limit": 5000, "remaining": 4000, "reset": 2000000000, "updated_at": True}), encoding="utf-8")
    assert gh_cache.read_rate_limit(cache_dir=cache_dir, env=env) is None
    assert gh_cache._parse_nonneg_int("\u00b2") is None
    assert gh_cache._parse_nonneg_int("\u0661\u0662") is None
    assert gh_cache._parse_nonneg_int("9" * (gh_cache.MAX_INT_STR_LEN + 1)) is None

    # NaN payload rejected by _write_json_atomic.
    assert gh_cache._write_json_atomic(cache_dir / "nan_out.json", {"x": float("nan")}, root=cache_dir) is False

    # flock OSError and contention timeout return False without crashing.
    def fail_flock(_fd, _op):
        raise OSError("flock unsupported")

    monkeypatch.setattr(gh_cache.fcntl, "flock", fail_flock)
    assert gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "4000", "x-ratelimit-reset": "2000000000"},
        cache_dir=cache_dir,
        env=env,
        now=1_700_000_000.0,
    ) is False

    monkeypatch.setattr(gh_cache, "LOCK_TIMEOUT_S", 0.01)

    def busy_flock(_fd, _op):
        raise BlockingIOError("locked")

    monkeypatch.setattr(gh_cache.fcntl, "flock", busy_flock)
    assert gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "4000", "x-ratelimit-reset": "2000000000"},
        cache_dir=cache_dir,
        env=env,
        now=1_700_000_000.0,
    ) is False


def test_http_parsing_subprocess_and_validation_guards(tmp_path, monkeypatch):
    # Non-CRLF line separator (\x85) must not smuggle a header line.
    raw = "HTTP/2.0 200 OK\r\nX-Ratelimit-Remaining: 4500\x85X-Ratelimit-Remaining: 1\r\n\r\n{}"
    status, headers, _body = gh_cache.parse_http_response(raw)
    assert status == 200
    assert headers["x-ratelimit-remaining"].startswith("4500")

    # Chained redirects bounded by MAX_HTTP_CHAINS.
    chain = "HTTP/1.1 100 Continue\r\n\r\n" * (gh_cache.MAX_HTTP_CHAINS + 5) + "HTTP/2.0 200 OK\r\n\r\n{}"
    st_chain, _hdrs, _b = gh_cache.parse_http_response(chain)
    assert st_chain == 100

    # Validation guards for host, paths, headers, env, gh_bin, timeout, and numeric knobs.
    for bad_host in ("github.com\n", "..", "-bad.example", "bad..example", "bad\x00host", "bad.example."):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache._resolve_host(bad_host, {})

    for bad_path in (
        "repos/o/r/%2e%2e/secret",
        "repos/o/r/%252e%252e/secret",
        "repos/o/r/..%2fsecret",
        "repos/o/r/./x",
        "repos/o/r\\x",
        "repos/o/r#frag",
        "repos/o/r%00x",
        "repos/o/r%0dx",
        "repos/o/r\x85x",
        "repos/o/r\n",
    ):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache._validate_rest_path(bad_path)
    assert gh_cache._validate_rest_path("repos/o/r/contents/.github/file.toml?ref=feat%2Fbranch")

    secret_val = _join("Z9x", "Q7m", "K4p", "R2v")
    with pytest.raises(gh_cache.GhCacheError) as hdr_exc:
        gh_cache._normalize_extra_headers((_join("Author", "ization: Be", "arer ", secret_val, "\x85bad"),))
    assert secret_val not in str(hdr_exc.value)
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache._normalize_extra_headers(("Bad Header: val",))
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache._normalize_extra_headers(tuple(f"X-H-{i}: v" for i in range(gh_cache.MAX_HEADER_COUNT + 1)))

    for bad_timeout in (0, -1, float("nan"), float("inf"), True, gh_cache.MAX_TIMEOUT_S + 1):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache._validate_timeout(bad_timeout)
    for bad_bin in ("", "-gh", "gh\x00", " gh"):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache._validate_gh_bin(bad_bin)
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache._validate_env({"BAD=KEY": "1"})
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache._validate_env({"OK": "a\x00b"})
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache.resolve_cache_dir(env={gh_cache.ENV_CACHE_DIR: "bad\x00dir"})

    # cached_rest_get places the validated endpoint right after `api` (no `--`), rejects leading `-`, and sanitizes error detail.
    seen: list[list[str]] = []

    def err_runner(argv: list[str]) -> tuple[int, str, str]:
        seen.append(argv)
        return 1, "", _join("Author", "ization: Be", "arer ", secret_val)

    with pytest.raises(gh_cache.RestGetError) as rest_exc:
        gh_cache.cached_rest_get("repos/o/r", err_runner, cache_dir=tmp_path / "c1", now=1_700_000_000.0)
    assert seen[0][:3] == ["api", "repos/o/r", "-i"]
    assert "--" not in seen[0]
    assert secret_val not in rest_exc.value.detail
    for opt_path in ("--", "-i", "-X", " --method=POST", " --hostname=evil.example"):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache.cached_rest_get(opt_path, err_runner, cache_dir=tmp_path / "c1", now=1_700_000_000.0)

    # Malformed runner tuple rejected cleanly.
    with pytest.raises(gh_cache.RestGetError):
        gh_cache.cached_rest_get("repos/o/r", lambda _a: "oops", cache_dir=tmp_path / "c1", now=1_700_000_000.0)

    # cached_gh_login sanitizes failure stderr and handles invalid GH_CONFIG_DIR/GH_HOST cleanly.
    with pytest.raises(RuntimeError) as login_exc:
        gh_cache.cached_gh_login(
            "gh",
            lambda _a: (1, "", _join("gh", "p_", secret_val, "1234")),
            cache_dir=tmp_path / "c2",
            env={"HOME": str(tmp_path), "GH_HOST": "bad\x00host", "GH_CONFIG_DIR": "bad\x00dir"},
            now=1_700_000_000.0,
        )
    assert secret_val not in str(login_exc.value)

    # _default_gh_runner uses Popen(start_new_session=True), killpg reaping, and wraps TimeoutExpired/OSError/SubprocessError.
    import signal

    captured_kwargs: dict[str, object] = {}
    killed_pgids: list[tuple[int, int]] = []

    class FakePopenTimeout:
        def __init__(self, _cmd, **kwargs):
            captured_kwargs.update(kwargs)
            self.pid = 999999
            self.returncode = None
            self.stdout = None
            self.stderr = None

        def communicate(self, timeout=None):
            if timeout == 5.0 and killed_pgids:
                self.returncode = -9
                return "", ""
            raise subprocess.TimeoutExpired(
                cmd=["gh", "-H", _join("Author", "ization: ", secret_val)], timeout=timeout
            )

        def kill(self):
            self.returncode = -9

        def wait(self, timeout=None):
            self.returncode = -9
            return -9

    monkeypatch.setattr(subprocess, "Popen", FakePopenTimeout)
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)
    monkeypatch.setattr(os, "killpg", lambda pgid, sig: killed_pgids.append((pgid, sig)))
    run_fn = gh_cache._default_gh_runner("gh", timeout=5.0, env={"PATH": "/usr/bin"})
    with pytest.raises(gh_cache.RestGetError) as to_exc:
        run_fn(["api", "--", "repos/o/r"])
    assert captured_kwargs["shell"] is False
    assert captured_kwargs["errors"] == "replace"
    assert captured_kwargs["stdin"] is subprocess.DEVNULL
    assert captured_kwargs["start_new_session"] is True
    assert killed_pgids == [(999999, signal.SIGKILL)]
    assert secret_val not in str(to_exc.value)

    def fake_popen_os(_cmd, **_kwargs):
        raise OSError(2, "No such file")

    monkeypatch.setattr(subprocess, "Popen", fake_popen_os)
    with pytest.raises(gh_cache.RestGetError):
        run_fn(["api", "--", "repos/o/r"])

    def fake_popen_sub(_cmd, **_kwargs):
        raise subprocess.SubprocessError("boom")

    monkeypatch.setattr(subprocess, "Popen", fake_popen_sub)
    with pytest.raises(gh_cache.RestGetError):
        run_fn(["api", "--", "repos/o/r"])

    # Real grandchild reap verification on timeout.
    monkeypatch.undo()
    pid_file = tmp_path / "grandchild.pid"
    slow_sh = _write_exe(
        tmp_path / "slow-gh",
        f"#!/bin/sh\nsleep 30 &\necho $! > {str(pid_file)!r}\nwait\n",
    )
    real_run = gh_cache._default_gh_runner(str(slow_sh), timeout=0.3, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
    with pytest.raises(gh_cache.RestGetError):
        real_run(["api", "--", "repos/o/r"])
    if pid_file.exists():
        import time

        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 1.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.02)
        assert not alive, f"grandchild pid {gc_pid} survived killpg timeout reap"


def test_sanitize_diagnostic_leaks_idempotency_preservation_and_linear_time():
    import time

    secret = _join("Z9x", "Q7m", "K4p", "R2v")
    aws_key = _join("AK", "IA", "0123456789ABCDEF")
    leak_samples = [
        _join("gh\x1b[31mp_", secret, "1234"),
        _join("Be\x9d0;title\x9carer ", secret),
        _join("\x90dcs\x9c", "gh", "p_", secret, "1234"),
        _join("\x98sos\x9c", "sk", "-", secret, "5678"),
        _join("\x9epm\x9c", "xox", "b-", secret, "9999"),
        _join("\x9fapc\x9c", "glp", "at-", secret, "abcd"),
        _join("\x9b38;5;196m", "to", "ken=", secret),
        "\n".join([
            "pre",
            _join("-----BE", "GIN OPENSSH PRI", "VATE KEY-----"),
            _join("AAA", secret, "BBB"),
            _join("-----E", "ND OPENSSH PRI", "VATE KEY-----"),
            "post",
        ]),
        "\n".join([
            "err:",
            _join("-----BE", "GIN RSA PRI", "VATE KEY-----"),
            "Proc-Type: 4,ENCRYPTED",
            _join("MIIE", secret, "AAAA"),
        ]),
        "\n".join([
            _join("PuTTY-User-Key-", "File-2: ssh-rsa"),
            "Encryption: none",
            "Public-Lines: 2",
            _join("PUB1_", secret),
            _join("PUB2_", secret),
            "Private-Lines: 2",
            _join("PRIV1_", secret),
            _join("PRIV2_", secret),
            _join("Private-MAC: ", secret),
            "after-ppk",
        ]),
        "\n".join([
            _join("PuTTY-User-Key-", "File-3: ssh-ed25519"),
            "Key-Derivation: Argon2id",
            _join("Argon2-Salt: ", secret),
            "Private-Lines: 1",
            _join("P1_", secret),
            _join("Private-MAC: ", secret),
        ]),
        "\n".join(["Private-Lines: 2", _join("PART1_", secret), _join("PART2_", secret), "after-part"]),
        _join("https://", "alice:", secret, "@example.com/path"),
        _join("https%3A%2F%2F", "alice%3A", secret, "%40example.com%2Fpath"),
        _join("https%253A%252F%252F", "alice%253A", secret, "%2540example.com%252Fpath"),
        _join("https://", secret, "@/path"),
        _join("https://", secret, ":/@example.com/path"),
        _join("https%3A%2F%2F", secret, "%3A%2F%40example.com%2Fpath"),
        _join("https%253A%252F%252F", secret, "%253A%252F%2540example.com%252Fpath"),
        _join("https:// [REDACTED] ", secret, "@example.com/path"),
        _join("https%3A%2F%2F%5BREDACTED%5D%20", secret, "%40example.com%2Fpath"),
        _join("https%253A%252F%252F%255BREDACTED%255D%2520", secret, "%2540example.com%252Fpath"),
        _join("alice:", secret, "@example.com"),
        _join("alice%3A", secret, "%40example.com"),
        _join("https://example.com/?url=https%3A%2F%2Fevil.example%2Fcb%3Faccess_token%3D", secret, "%26page%3D2"),
        _join("https://example.com/?redirect=https%253A%252F%252Fevil.example%252Fcb%253Ftoken%253D", secret, "%2526ok%253D1"),
        _join("https://example.com/?href=https%3A%2F%2Fbob%3A", secret, "%40evil.example%2Fcb"),
        _join("Author", "ization: Di", 'gest username="mufasa", realm="r", nonce="n", response="', secret, '"'),
        _join("Di", 'gest username="mufasa", opaque="', secret, '", response="deadbeef"'),
        _join("Author", "ization: Be", "arer ", secret),
        _join("Author", "ization: Ba", "sic ", secret),
        _join("Author", "ization: To", "ken ", secret),
        _join("Api-K", "ey ", secret),
        _join("ApiK", "ey ", secret),
        _join("X-Api-K", "ey ", secret),
        _join("X-Goog-Api-K", "ey ", secret),
        _join("X-Api-K", "ey [REDACTED] ", secret),
        _join("cmd --api-", "key ", secret),
        _join("cmd --pass", "word=", secret),
        _join("to", "ken= [REDACTED] ", secret),
        _join("// [REDACTED] ", secret),
        _join("to", "ken=//[REDACTED] ", secret),
        _join("Be", "arer [[REDACTED]] ", secret),
        _join("Be", "arer [REDACTED] ", secret),
        _join("https://discord.com/api/webhooks/123456/", secret, "_tok"),
        _join("https://hooks.slack.com/services/T1/B2/", secret),
        _join("github_", "pat_", secret, "1234"),
        _join("sk-ant-", secret, "1234"),
        _join("AI", "za", secret, "123456"),
        aws_key,
        _join("eyJ", "aaaaaaaaaa.", secret, "bbb.cccccc"),
        # Wave 2 core leaks: env_tok, yaml_pw, der_b64_pkcs8_80 (multi-arg _join only)
        _join("API_", "TOKEN=", secret),
        _join("export MY_SEC", "RET_TO", "KEN=", secret),
        _join('API_', 'TOKEN="', secret, '"'),
        _join("DB_PASS", "WORD=", secret),
        _join("SERVICE_API_", "KEY=", secret),
        _join("pass", "word: ", secret),
        _join('pass', 'word: "', secret, '"'),
        _join("pass", "word: '", secret, "'"),
        _join("  db_pass", "word: ", secret),
        _join("pass", "word: ", secret, ", user: bob"),
        _join("to", "ken: ", secret),
        _join("pass", "word: // [REDACTED] ", secret),
        _join("k", "ey=", "MII", "EvgIBADANBgkqhkiG9w0", "BAQEFAASCBK", "A" * 47),
        _join("k", "ey=", "MC4CAQ", "AwBQYDK2VwBCIEI", "A" * 43),
        _join("k", "ey=", "MIG", "fMA0GCSqGSIb3DQEBAQU", "AA4GNADCBiQ", "B" * 46),
        # Wave 2 11 extra leaks + encoded/chained variants
        _join("https://[REDACTED]@/", secret, "@example.com/a"),
        _join("https://user:[REDACTED]/", secret, "@example.com/a"),
        _join("https://user:[REDACTED] /", secret, "@example.com/a"),
        _join("https://[REDACTED]/", secret, "@example.com/a"),
        _join("https%3A%2F%2F%5BREDACTED%5D%2F", secret, "%40example.com%2Fa"),
        _join("https%253A%252F%252F%255BREDACTED%255D%252F", secret, "%2540example.com%252Fa"),
        _join("https%3A%2F%2F%5BREDACTED%5D%40%2F", secret, "%40example.com%2Fa"),
        _join("https%3A%2F%2Fuser%3A%5BREDACTED%5D%2F", secret, "%40example.com%2Fa"),
        _join("https://%5BREDACTED%5D%2F", secret, "%40example.com/a"),
        _join("[REDACTED]/", secret, "@example.com/a"),
        _join("user:[REDACTED]/", secret, "@example.com/a"),
        _join("https://user:/", secret, "@example.com/a"),
        _join("https://user:///", secret, "@example.com/a"),
        _join("https%3A%2F%2Fuser%3A%2F", secret, "%40example.com%2Fa"),
        _join("https://:/", secret, "@example.com/a"),
        _join("https%3A%2F%2F%3A%2F", secret, "%40example.com%2Fa"),
        _join("https:///", secret, "@example.com/a"),
        _join("https%3A%2F%2F%2F", secret, "%40example.com%2Fa"),
        _join("https%253A%252F%252F%252F", secret, "%2540example.com%252Fa"),
        _join("https://@/", secret, "@example.com/a"),
        _join("https%3A%2F%2F%40%2F", secret, "%40example.com%2Fa"),
        _join("https%253A%252F%252F%2540%252F", secret, "%2540example.com%252Fa"),
        _join("@/", secret, "@example.com/a"),
        _join("%40%2F", secret, "%40example.com%2Fa"),
        _join("%2540%252F", secret, "%2540example.com%252Fa"),
        _join('{\\"to', 'ken\\": \\"', secret, '\\"}'),
        _join('{\\"to', 'ken\\": \\"', secret, '\\", \\"ok\\": \\"1\\"}'),
        _join('{"msg": "{\\"to', 'ken\\": \\"', secret, '\\"}"}'),
        _join('{\\"to', 'ken\\": \\"foo\\\\\\"', secret, '\\", \\"ok\\": \\"1\\"}'),
        _join('{\\"to', 'ken\\": \\"', secret),
        _join('{\\"Author', 'ization\\": \\"Be', 'arer ', secret, '\\"}'),
        _join("{\\'pass", "word\\': \\'", secret, "\\'}"),
        # Idempotency & chained double-slash vectors
        _join("to", "ken=//[REDACTED] ", secret, " [REDACTED]"),
        _join("to", "ken=//[REDACTED] be", "arer ", secret),
        _join("to", "ken=///[REDACTED] [REDACTED] ", secret),
        _join("to", "ken=//[REDACTED]  //[REDACTED] ", secret),
        _join("to", "ken=[[REDACTED]][[REDACTED]] ", secret),
        # Wave 3: age keys, relative Discord & slack-gov webhooks, OVH, headerless MAC-only PPK, Digest brackets
        _join("AGE-", "SECRET-", "KEY-1", "Q" * 25),
        _join("AGE-", "SECRET-", "KEY-1", "Q" * 43),
        _join("AGE-", "SECRET-", "KEY-1", "Q" * 58),
        _join("age-", "secret-", "key-1", "q" * 43),
        _join("AAAA", secret, "\rPri", "vate-MAC: deadbeef"),
        _join("AAAA", secret, "\nPri", "vate-MAC: deadbeef"),
        _join("AAAA", secret, "\\rPri", "vate-MAC: deadbeef"),
        _join("err: AAAA", secret, "\rPri", "vate-MAC: deadbeef"),
        _join("AAAA", secret, "\nQw==\nPri", "vate-MAC: deadbeef"),
        _join("[[Di", 'gest username="a", response="', secret, '"]]'),
        _join("Di", 'gest [REDACTED], response="', secret, '"'),
        _join("/api/web", "hooks/123456/", secret),
        _join("/api/web", "hooks/1/", secret),
        _join("/api/v9/web", "hooks/123456/", secret, "?wait=true"),
        _join("/api/web", "hooks/123456/", secret, "/"),
        _join("/api/web", "hooks/[REDACTED]/", secret),
        _join("https://", "hooks.slack-gov.com/ser", "vices/T1/B2/", secret),
        _join("https://", "hooks.slack-gov.com/ser", "vices/[REDACTED]/", secret),
        _join("https://", "hooks.slack-gov.com/work", "flows/T1/B2/", secret),
        _join("X-Ovh-", "Application: ", secret),
        _join("X-Ovh-", "Consumer: ", secret),
        _join("X-Ovh-", "Signature: $1$", secret),
        _join("X-Ovh-", "Consumer ", secret),
        _join("OVH_APPLI", "CATION_KEY=", secret),
        _join("OVH_CONSU", "MER_KEY=", secret),
        _join("export OVH_CONSU", 'MER_KEY="', secret, '"'),
        _join("cmd --ovh-", "consumer ", secret),
        # Wave 3: extra smuggled/bare/spaced userinfo, slashes, CLI flags, prose bearer
        _join("https://", "[REDACTED]@ /", secret, "@example.com/a"),
        _join("https://", "[REDACTED]@/ ", secret, "@example.com/a"),
        _join("https://", "[REDACTED]@/", secret),
        _join("https://", "[REDACTED]/ ", secret, "@example.com/a"),
        _join("// [REDACTED]/", secret),
        _join("https://", "[REDACTED]%2f", secret, "%40example.com/p"),
        _join("https://", "[REDACTED]%2f ", secret, "%40example.com/p"),
        _join("http://", "alice:", secret, "%2Fx@example.com/p"),
        _join("http://", "alice:", secret, "%2FX@example.com/p"),
        _join("https://", "alice:", secret, "%2Fx@example.com/p"),
        _join("https://", "alice:", secret, "%2Fx%40example.com/p"),
        _join("https://", "alice:", secret, "%252fx@example.com/p"),
        _join("http://", "alice:", secret, "%2Fx@foo@example.com/p"),
        _join("http://", "alice@foo:", secret, "%2Fx@example.com/p"),
        _join("https://", "user:/", secret, "%2Fx"),
        _join("https://", "[REDACTED]/", secret, "%2Fx@example.com/p"),
        _join("https://", "example.com/?url=https%3A%2F%2Falice%3A", secret, "%252Fx%40example.com%2Fp"),
        _join("https://", "example.com/?to", "ken=%5BREDACTED%5D ", secret),
        _join("https://", "alice:[REDACTED] ", secret, "@example.com/a"),
        _join("https://", "alice:%5BREDACTED%5D%20", secret, "@example.com/a"),
        _join("https://", "alice: [REDACTED] ", secret, "@example.com/a"),
        _join("Be", "arer [REDACTED] (", secret, ")"),
        _join("to", "ken [REDACTED] // ", secret),
        _join("//=[REDACTED] ", secret),
        _join("=//[REDACTED] [REDACTED] ", secret),
        _join("user:/", secret, "@example.com"),
        _join(":/", secret, "@example.com"),
        _join("user::/", secret, "@example.com"),
        _join("user:/ ", secret, "@example.com"),
        _join("https://", "user:/", secret),
        _join("https://", ":/", secret),
        _join("https://", "/", secret),
        _join("https://", "@/", secret),
        _join("https%3A%2F%2F", "%40%2F", secret),
        _join("@/", secret),
        _join("user@/", secret),
        _join("[REDACTED]@/", secret),
        _join("[REDACTED]@:", secret),
        _join("[REDACTED] @", secret),
        _join("[REDACTED]@ ", secret),
        _join("https://", "[REDACTED]@/", secret),
        _join("https://", "[REDACTED]@:", secret),
        _join("https://", "[REDACTED] @", secret),
        _join("https://", "[REDACTED]@ ", secret),
        _join("[REDACTED]@", secret, "@example.com/a"),
        _join("https://", "[REDACTED]@", secret, "@example.com/a"),
        _join("https:// ", secret, "@example.com/a"),
        _join("https://\t", secret, "@example.com/a"),
        _join("https://%20", secret, "@example.com/a"),
        _join("https://", "alice: ", secret, "@example.com/a"),
        _join("https://", "alice:%20", secret, "@example.com/a"),
        _join("https://", "alice@ ", secret, "@example.com/a"),
        _join("https://", "[REDACTED] @", secret, "@example.com/a"),
        _join("https:// ", secret, " @example.com/a"),
        _join("cu", "rl --oauth2-be", "arer //[REDACTED] ", secret),
        _join("cu", "rl --oauth2-be", "arer=//[REDACTED] [REDACTED] ", secret),
        _join("cu", "rl ", "-", "u alice :", secret),
        _join("cu", "rl ", "-", "u alice: ", secret),
        _join("cu", "rl ", "-", "u alice : ", secret),
        _join("cu", "rl ", "-", "u : ", secret),
        _join("cu", "rl ", "-", "u [REDACTED] :", secret),
        _join("[cu", "rl ", "-", "u alice:", secret, "]"),
        _join("the be", "arer ", secret, " arrived"),
        # Wave 5: OVH camelCase keys, smuggled slash userinfo, slash-only bare userinfo, bare [REDACTED]@<tok>
        _join('{"consumer', 'Key": "', secret, '"}'),
        _join("{'consumer", "Key': '", secret, "'}"),
        _join('{\\"consumer', 'Key\\": \\"', secret, '\\"}'),
        _join('{"application', 'Key": "', secret, '"}'),
        _join('{"application', 'Secret": "', secret, '"}'),
        _join("https://[REDACTED]/", secret, "/x@example.com/p"),
        _join("https://[REDACTED]/", secret, "/[REDACTED]@example.com/p"),
        _join("https%3A%2F%2F%5BREDACTED%5D%2F", secret, "%2Fx%40example.com%2Fp"),
        _join("https%253A%252F%252F%255BREDACTED%255D%252F", secret, "%252Fx%2540example.com%252Fp"),
        _join("/", secret, "@example.com/p"),
        _join("err: /", secret, "@example.com/p"),
        _join("%2F", secret, "%40example.com%2Fp"),
        _join("%252F", secret, "%2540example.com%252Fp"),
        _join("[REDACTED]@", secret),
        _join("[REDACTED]@", secret, " ok"),
        _join("[REDACTED]@", secret, "%20ok"),
        _join("https%253A%252F%252F", "https%253A%252F%252F%252F", secret),
        _join("--user alice:", secret, ", next"),
        _join("--user alice:", secret, "; done"),
        _join("--user alice:", secret, "."),
        _join("cu", "rl -u alice:", secret, ", next"),
        _join("cu", "rl -u alice:", secret, "; done"),
        _join("cu", "rl -u alice:", secret, "."),
        _join("cu", "rl -u ", secret, ", next"),
        _join("cu", "rl -u ", secret, "."),
        _join("cu", "rl -u ", secret, "; done"),
        _join("[cu", "rl -u alice:", secret, ",]"),
        _join("--to", "ken=[[REDACTED]][[REDACTED]] ", secret),
        # Wave 6: mixed-encoding userinfo, non-host [REDACTED]@<S>/p, hf_ token boundary
        _join("https%3A%2F%2F", "alice:", secret, "@example.com/p"),
        _join("https%253A%252F%252F", "alice:", secret, "@example.com/p"),
        _join("https%3A%2F%2F", "alice%3A", secret, "@example.com/p"),
        _join("https%253A%252F%252F", "alice%253A", secret, "@example.com/p"),
        _join("https://[REDACTED]@", secret, "/p"),
        _join("https://[REDACTED]@", secret),
        _join("https%3A%2F%2F[REDACTED]@", secret, "/p"),
        _join("https%3A%2F%2F%5BREDACTED%5D%40", secret, "%2Fp"),
        _join("https%253A%252F%252F%255BREDACTED%255D%2540", secret, "%252Fp"),
        _join("https://alice:", secret, "@", secret, "/p"),
        _join("hf", "_", secret, "1234"),
        # Wave 7: bare user:pass/tail@, 1x/2x pct-encoded headers & auth schemes, curl -u delimiters/quotes
        _join("u:", secret, "/x@example.com/p"),
        _join("u:", secret, "/x/y@example.com/p"),
        _join("err: u:", secret, "/x@example.com/p"),
        _join("foo/u:", secret, "/x@example.com/p"),
        _join("u%3A", secret, "%2Fx%40example.com%2Fp"),
        _join("u%253A", secret, "%252Fx%2540example.com%252Fp"),
        _join("u:", secret, "%2Fx@example.com/p"),
        _join("u:", secret, "/x%40example.com/p"),
        _join("u:", secret, "/[REDACTED]@example.com/p"),
        _join("example.com:8080/u:", secret, "/x@example.com/p"),
        _join("Author", "ization%3A%20Be", "arer%20", secret),
        _join("Author", "ization%3A+Be", "arer+", secret),
        _join("Author", "ization%3A Be", "arer ", secret),
        _join("Author", "ization%3ABe", "arer%20", secret),
        _join("Author", "ization%3A%20Be", "arer%20%5BREDACTED%5D%20", secret),
        _join("Author", "ization%3A%20Be", "arer%20", secret, "%26ok%3D1"),
        _join("Author", "ization%3A%20Di", "gest%20username%3D%22m%22%2C%20response%3D%22", secret, "%22"),
        _join("Author", "ization%253A%2520Be", "arer%2520", secret),
        _join("Author", "ization%253A%2520Be", "arer%2520", secret, "%2526ok%253D1"),
        _join("Be", "arer%20", secret),
        _join("Be", "arer%20%5BREDACTED%5D%20", secret),
        _join("Be", "arer%2520", secret),
        _join("Be", "arer%2520%255BREDACTED%255D%2520", secret),
        _join("Ba", "sic%20", secret),
        _join("To", "ken%2520", secret),
        _join("Coo", "kie%3A%20sid%3D", secret),
        _join("Coo", "kie%3A%20a%3D1%3B%20sid%3D", secret, "%26ok%3D1"),
        _join("Set-Coo", "kie%3A%20sid%3D", secret, "%3B%20HttpOnly"),
        _join("Coo", "kie%253A%2520sid%253D", secret),
        _join("X-Api-K", "ey%3A%20", secret),
        _join("Author", "ization%3A%20Be", "arer%20", secret, "%0ACoo", "kie%3A%20sid%3D", secret),
        _join("https://example.com/?url=https%3A%2F%2Fe.example%2F%3Fh%3DAuthor", "ization%253A%2520Be", "arer%2520", secret),
        _join("(cu", "rl -u alice:", secret, ") ok"),
        _join("[cu", "rl -u alice:", secret, "] ok"),
        _join("{cu", "rl -u alice:", secret, "} ok"),
        _join("cu", 'rl -u "alice:', secret, '" ok'),
        _join("cu", "rl -u 'alice:", secret, "' ok"),
        _join("[cu", "rl -u [REDACTED] :", secret, "] ok"),
        _join("[cu", "rl -u [REDACTED] ", secret, "] ok"),
        _join("cu", "rl -u [REDACTED] ", secret),
    ]
    der_fragments = (
        "EvgIBADANBgkqhkiG9w0",
        "AwBQYDK2VwBCIEI",
        "fMA0GCSqGSIb3DQEBAQU",
    )
    age_fragments = ("Q" * 16, "q" * 16)
    for sample in leak_samples:
        once = gh_cache.sanitize_diagnostic(sample)
        twice = gh_cache.sanitize_diagnostic(once)
        assert secret not in once, once
        assert aws_key not in once, once
        for frag in der_fragments:
            assert frag not in once, once
        for frag in age_fragments:
            assert frag not in once, once
        assert "[RE[REDACTED]" not in once, once
        assert once == twice, (once, twice)

    # ISO-2022 charset designation sequences, bidi marks, and lone surrogates stripped cleanly.
    for ansi_in, ansi_exp in (
        ("\x1b(Bhello", "hello"),
        ("\x1b)0hello", "hello"),
        ("\x1b#8hello", "hello"),
        ("\x1b$)0hello", "hello"),
        ("\x1b%Ghello", "hello"),
        ("a\u061cb", "ab"),
        ("a\u202eb", "ab"),
        ("a\ud800b\udfffc", "abc"),
        ("\x1b[31m\ud800ok", "ok"),
    ):
        assert gh_cache.sanitize_diagnostic(ansi_in) == ansi_exp

    # Exact Wave 3/5/6/7 formatting, trailing CLI delimiter, & bracket-preservation invariants.
    assert gh_cache.sanitize_diagnostic(_join("https://", "[REDACTED]%2f", secret, "%40example.com/p")) == "https://[REDACTED]%40example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("http://", "alice:", secret, "%2Fx@example.com/p")) == "http://[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("https://", "alice:", secret, "%2Fx%40example.com/p")) == "https://[REDACTED]%40example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("https://", "user:/", secret, "%2Fx")) == "https://[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("[cu", "rl ", "-", "u alice:", secret, "]")) == _join("[cu", "rl ", "-", "u [REDACTED]]")
    assert gh_cache.sanitize_diagnostic(_join("[/api/web", "hooks/123456/", secret, "]")) == "[/api/webhooks/[REDACTED]]"
    assert gh_cache.sanitize_diagnostic(_join("[REDACTED]@", secret, "@example.com/a")) == "[REDACTED]@example.com/a"
    assert gh_cache.sanitize_diagnostic(_join("the be", "arer ", secret, " arrived")) == "the bearer [REDACTED] arrived"
    assert "wait=true" in gh_cache.sanitize_diagnostic(_join("/api/v9/web", "hooks/123456/", secret, "?wait=true"))
    assert gh_cache.sanitize_diagnostic(_join("https://[REDACTED]/", secret, "/x@example.com/p")) == "https://[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("https%3A%2F%2F%5BREDACTED%5D%2F", secret, "%2Fx%40example.com%2Fp")) == "https%3A%2F%2F[REDACTED]%40example.com%2Fp"
    assert gh_cache.sanitize_diagnostic(_join("/", secret, "@example.com/p")) == "[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("[REDACTED]@", secret)) == "[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("--user alice:", secret, "; done")) == "--user [REDACTED]; done"
    assert gh_cache.sanitize_diagnostic(_join("--user alice:", secret, ", next")) == "--user [REDACTED], next"
    assert gh_cache.sanitize_diagnostic(_join("--user alice:", secret, ".")) == "--user [REDACTED]."
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl -u alice:", secret, "; done")) == "curl -u [REDACTED]; done"
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl -u alice:", secret, ", next")) == "curl -u [REDACTED], next"
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl -u alice:", secret, ".")) == "curl -u [REDACTED]."
    assert gh_cache.sanitize_diagnostic(_join("--to", "ken=eyJ", "aaaaaaaaaa.", secret, "bbb.cccccc; done")) == "--token=[REDACTED]; done"
    assert gh_cache.sanitize_diagnostic(_join("[cu", "rl -u alice:", secret, ",]")) == "[curl -u [REDACTED],]"
    assert gh_cache.sanitize_diagnostic(_join("https%3A%2F%2F", "alice:", secret, "@example.com/p")) == "https%3A%2F%2F[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("https%253A%252F%252F", "alice:", secret, "@example.com/p")) == "https%253A%252F%252F[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("https://[REDACTED]@", secret, "/p")) == "https://[REDACTED]/p"
    assert gh_cache.sanitize_diagnostic(_join("https%3A%2F%2F%5BREDACTED%5D%40", secret, "%2Fp")) == "https%3A%2F%2F[REDACTED]%2Fp"
    assert gh_cache.sanitize_diagnostic(_join("https%253A%252F%252F%255BREDACTED%255D%2540", secret, "%252Fp")) == "https%253A%252F%252F[REDACTED]%252Fp"
    assert gh_cache.sanitize_diagnostic(_join("https://alice:", secret, "@", secret, "/p")) == "https://[REDACTED]/p"
    assert gh_cache.sanitize_diagnostic(_join("hf", "_", secret, "1234")) == "[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("u:", secret, "/x@example.com/p")) == "[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("u%3A", secret, "%2Fx%40example.com%2Fp")) == "[REDACTED]%40example.com%2Fp"
    assert gh_cache.sanitize_diagnostic(_join("u%253A", secret, "%252Fx%2540example.com%252Fp")) == "[REDACTED]%2540example.com%252Fp"
    assert gh_cache.sanitize_diagnostic(_join("u:", "12345", "/x@example.com/p")) == "[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("Author", "ization%3A%20Be", "arer%20", secret, "%26ok%3D1")) == "Authorization%3A%20[REDACTED]%26ok%3D1"
    assert gh_cache.sanitize_diagnostic(_join("Author", "ization%253A%2520Be", "arer%2520", secret, "%2526ok%253D1")) == "Authorization%253A%2520[REDACTED]%2526ok%253D1"
    assert gh_cache.sanitize_diagnostic(_join("Coo", "kie%3A%20a%3D1%3B%20sid%3D", secret, "%26ok%3D1")) == "Cookie%3A%20[REDACTED]%26ok%3D1"
    assert gh_cache.sanitize_diagnostic(_join("%22Author", "ization%3A%20Be", "arer%20", secret, "%22")) == "%22Authorization%3A%20[REDACTED]%22"
    assert gh_cache.sanitize_diagnostic(_join("(Author", "ization%3A%20Be", "arer%20", secret, ")")) == "(Authorization%3A%20[REDACTED])"
    assert gh_cache.sanitize_diagnostic(_join("(cu", "rl ", "-", "u ", "alice", ":", secret, ") ok")) == "(curl -u [REDACTED]) ok"
    assert gh_cache.sanitize_diagnostic(_join("(cu", "rl ", "-", "u ", secret, ") ok")) == "(curl -u [REDACTED]) ok"
    assert gh_cache.sanitize_diagnostic(_join("[cu", "rl ", "-", "u ", "alice", ":", secret, "] ok")) == "[curl -u [REDACTED]] ok"
    assert gh_cache.sanitize_diagnostic(_join("{cu", "rl ", "-", "u ", "alice", ":", secret, "} ok")) == "{curl -u [REDACTED]} ok"
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl ", "-", 'u "', "alice", ":", secret, '" ok')) == 'curl -u "[REDACTED]" ok'
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl ", "-", "u '", "alice", ":", secret, "' ok")) == "curl -u '[REDACTED]' ok"
    assert gh_cache.sanitize_diagnostic(_join("([cu", "rl ", "-", "u ", "alice", ":", secret, ",]) ok")) == "([curl -u [REDACTED],]) ok"
    assert gh_cache.sanitize_diagnostic("curl -u [REDACTED] https://example.com/ok") == "curl -u [REDACTED] https://example.com/ok"

    # Curl URL preservation.
    for curl_sample in (
        _join("cu", "rl ", "-", "u ", "alice", ":", secret, " https://example.com/ok"),
        _join("cu", "rl ", "-", "U ", "alice", ":", secret, " https://example.com/ok"),
        _join("cu", "rl ", "-", "u ", "alice :", secret, " https://example.com/ok"),
        _join("cu", "rl ", "-", "U ", "alice: ", secret, " https://example.com/ok"),
        _join("cu", "rl ", "-", 'u "', "alice", ":", secret, '" https://example.com/ok'),
        _join("cu", "rl ", "-", "u '", "alice", ":", secret, "' https://example.com/ok"),
        _join("cu", "rl ", "--oauth2-be", "arer ", secret, " https://example.com/ok"),
        _join("cu", "rl ", '-H "Author', "ization: Be", "arer ", secret, '" https://example.com/ok'),
        _join("cu", "rl ", '-H "X-Api-K', "ey: ", secret, '" https://example.com/ok'),
        _join("cu", "rl ", '-H "X-Api-K', "ey ", secret, '" https://example.com/ok'),
    ):
        cleaned = gh_cache.sanitize_diagnostic(curl_sample)
        assert secret not in cleaned
        assert "https://example.com/ok" in cleaned
        assert gh_cache.sanitize_diagnostic(cleaned) == cleaned

    # Benign inputs preserved unchanged.
    for benign in (
        "https://example.com/@alice/post",
        "https://example.com:8443/@alice/post",
        "https://example.com/?url=https%3A%2F%2Fexample.com%2F%40alice%2Fpost",
        "https://example.com/a%2Fb/c",
        "https://example.com/foo%2F@alice",
        "https://example.com/?x=https%3A%2F%2Ffoo%2Fbar@baz",
        "https://example.com/foo@bar",
        "/srv/app/repo/git@github.com",
        "https%3A%2F%2Fexample.com%3A8443%2F%40alice%2Fpost",
        "http://example.com%2Ffoo",
        "https://[REDACTED]/path",
        "https://[REDACTED]/path?user=bob@example.com",
        "https://[REDACTED]@example.com/path",
        "https://[REDACTED]@example.com/p",
        "https://[REDACTED]@example.com:8080/p",
        "https://[REDACTED]@localhost/p",
        "https://[REDACTED]@localhost:8080/p",
        "https%3A%2F%2Fexample.com/@alice/post",
        "https%253A%252F%252Fexample.com/@alice/post",
        "https%253A%252F%252Fexample.com:8443/@alice/post",
        "https%3A%2F%2F[REDACTED]%40example.com%2Fp",
        "[REDACTED]@example.com/a",
        "example.com:8080/foo@bar",
        "localhost:8080/a/b@c",
        "mailto:alice/x@example.com",
        "mailto%3Aalice%2Fx%40example.com",
        "Content-Type%3A%20application%2Fjson",
        "Bearer%20authentication%20failed",
        "Bearer%20[REDACTED]%20arrived",
        "Bearer%20%5BREDACTED%5D",
        "Authorization%3A%20[REDACTED]",
        "myAuthorization%3A%20foo",
        "hf_download_file_helper",
        "hf_1234567890_foo",
        "file:///etc/passwd",
        "git@github.com:org/repo.git",
        "mailto:alice@example.com",
        "git push -u origin main",
        "key=val&page=2&sort=updated",
        "Content-Type: application/json\nAccept: application/vnd.github+json",
        "failed to fetch repo: HTTP 404 Not Found",
        "Bearer authentication failed",
        "Bearer [REDACTED] arrived",
        "Bearer [REDACTED] (expired)",
        "the bearer of good news arrived",
        "the token [REDACTED] is 42 items",
        "rate limit token bucket exhausted",
        "rate limit token quota exhausted",
        "rate limit token [REDACTED] exhausted",
        "Token expired",
        "Digest mismatch",
    ):
        assert gh_cache.sanitize_diagnostic(benign) == benign

    # O(N) linear scaling sanity check (median-of-3 with jitter floor).
    def _median_elapsed(sample: str, trials: int = 3) -> float:
        samples: list[float] = []
        for _ in range(trials):
            t0 = time.perf_counter()
            gh_cache.sanitize_diagnostic(sample)
            samples.append(time.perf_counter() - t0)
        samples.sort()
        return samples[len(samples) // 2]

    for probe in (
        lambda n: "https://" + "@" * (n - 8),
        lambda n: "https://" + "@ " * (n // 2),
        lambda n: "https://" + "a@" * (n // 10),
        lambda n: "https://" + "%252f%2540" * (n // 10) + "example.com",
        lambda n: "https%253A%252F%252F" + "%252f%2540" * (n // 20) + "x",
        lambda n: "https%3A%2F%2F" + "%40" * ((n - 14) // 3),
        lambda n: "http://alice:" + "a%2f" * (n // 4) + "@example.com/p",
        lambda n: "http://alice:" + "a%2f" * (n // 4),
        lambda n: "a%2f@" * (n // 5),
        lambda n: "https://" + "[" * (n - 8),
        lambda n: "https://" + "[REDACTED]/" * (n // 11),
        lambda n: "https://a.example/?" + "a=1&" * (n // 4),
        lambda n: "a:b@" * (n // 4),
        lambda n: "a@/" * (n // 3),
        lambda n: "token=" + "[" * n,
        lambda n: "token:" + "[[" * (n // 2),
        lambda n: "token=" + "[[" * (n // 2),
        lambda n: "token=[" * (n // 7),
        lambda n: r'{\"a\": \"b\", ' * (n // 13),
        lambda n: "Digest " + "a=b," * (n // 4),
        lambda n: "url=https://a/?x=1%20" * (n // 21),
        lambda n: "curl " + "-u " * (n // 3),
        lambda n: _join("PuTTY-User-Key-", "File-2: ssh-rsa\nPublic-Lines: 999999\n") + "a\n" * (n // 2),
        lambda n: "https%253A%252F%252F" * (n // 20),
        lambda n: "https%3A%2F%2F" * (n // 14),
        lambda n: "https%253A%252F%252Fa%2540" + "https%253A%252F%252F" * (n // 20),
        lambda n: "https://a@" + "https%253A%252F%252F" * (n // 20),
        lambda n: "https%253A%252F%252F[REDACTED]x" * (n // 31),
        lambda n: "https://[REDACTED]/a/" * (n // 21),
        lambda n: "https%253A%252F%252Fa:b" * (n // 23),
        lambda n: "https%253A%252F%252Fa@" * (n // 22),
        lambda n: "https%3A%2F%2Fa:b" * (n // 17),
        lambda n: "https%3A%2F%2Fa@" * (n // 16),
        lambda n: "https%3A%2F%2F[REDACTED]@x/" * (n // 27),
        lambda n: "a:b/" * (n // 4) + "@",
        lambda n: "a%3Ab%2F" * (n // 8) + "%40",
        lambda n: "Authorization%3A" + "%20" * ((n - 16) // 3),
        lambda n: "Cookie%3A%20a%3D1%3B%20" * (n // 23),
        lambda n: "Bearer" + "%20" * ((n - 6) // 3),
        lambda n: "[curl -u a:b] " * (n // 14),
        lambda n: "curl -u " + "[REDACTED] " * (n // 11),
    ):
        s50 = probe(50_000)
        s100 = probe(100_000)
        t50 = _median_elapsed(s50)
        t100 = _median_elapsed(s100)
        assert t50 < 0.5, f"50k probe too slow: {t50:.3f}s"
        assert t100 < max(t50 * 6.0, 0.05), f"superlinear scaling: 50k={t50:.3f}s 100k={t100:.3f}s"

    # Explicit enc2_https_rep_2630 regression: <0.30s median-of-3 and linear 4x scaling ratio.
    t_enc2_2630 = _median_elapsed("https%253A%252F%252F" * 2630)
    assert t_enc2_2630 < 0.30, f"enc2_https_rep_2630 too slow: {t_enc2_2630:.3f}s"
    t_enc2_800 = _median_elapsed("https%253A%252F%252F" * 800)
    t_enc2_3200 = _median_elapsed("https%253A%252F%252F" * 3200)
    assert t_enc2_3200 < max(t_enc2_800 * 6.5, 0.05), (
        f"enc2_https_rep 4x scaling superlinear: 800={t_enc2_800:.3f}s 3200={t_enc2_3200:.3f}s"
    )
