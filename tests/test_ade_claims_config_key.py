"""Differential and regression tests for ade_claims config-key validity (M2), GIT_CONFIG_COUNT (N1) and L2."""
import os
import random
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_claims  # pyright: ignore[reportMissingImports]  # noqa: E402


def _clean_env(**extra):
    env = {
        "PATH": os.environ["PATH"],
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    env.update(extra)
    return env


def _git_config_list(cwd, args=(), env_extra=None):
    """Run real git `config --null --list`; return list[(key, val)] on rc 0 or None on failure."""
    env = _clean_env(**(env_extra or {}))
    r = subprocess.run(["git", *args, "config", "--null", "--list"], cwd=cwd, env=env, capture_output=True)
    if r.returncode != 0:
        return None
    out = []
    for item in r.stdout.split(b"\0"):
        if item:
            k, sep, v = item.partition(b"\n")
            out.append((k.decode("utf-8"), v.decode("utf-8") if sep else "true"))
    return out


# --------------------------------------------------------------------------------------------
# M2: config-key validity on GIT_CONFIG_PARAMETERS, GIT_CONFIG_COUNT, -c and --config-env
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("parameters", [
    # Issue #158 M2 table (invalid keys)
    "'a b'='v'",
    "'a_b'='v'",
    "'a.b=c'='v'",
    "'a.b c'='v'",
    "' . '='v'",
    "''='v'",
    "'.=x'",
    "'.x'='y'",
    # Additional section / variable / subsection invalidity cases
    "''=",
    "'a.'='v'",
    "'a.b.'='v'",
    "'a.9b'='v'",
    "'a.-b'='v'",
    "'a.b_c'='v'",
    "'x_y.z'='v'",
    "' a.b'='v'",
    "'a.b '='v'",
    "'a.sub\nb.c'='v'",
    "'é.a'='v'",
    "'a.é'='v'",
    "'a.bé'='v'",
    # Valid entry mixed with an invalid key: git aborts the whole run
    "'a.b'='1' 'bad'='2'",
    "'bad'='2' 'a.b'='1'",
    "'a.b'='1' 'a.b=c'='2'",
])
def test_m2_invalid_key_in_parameters_is_rejected_like_git(tmp_path, parameters):
    assert _git_config_list(tmp_path, env_extra={"GIT_CONFIG_PARAMETERS": parameters}) is None
    assert ade_claims._parse_config_parameters(parameters) is None
    call = ade_claims.parse_git_argv(["status"], str(tmp_path), _clean_env(GIT_CONFIG_PARAMETERS=parameters))
    assert call.config == []
    assert call.config_problem


@pytest.mark.parametrize("parameters", [
    # Issue #158 M2 table (accepted keys)
    "'a..b'='v'",
    "'9x.y'='v'",
    "'x-y.z'='v'",
    # Additional valid section / subsection / variable shapes
    "'.a.b'='v'",
    "'..b'='v'",
    "'-x.y'='v'",
    "'A.Sub.B'='v'",
    "'a.sub=x.b'='v'",
    "'a.b=c=d'",
    r"'a.sub\b.c'='v'",
    r"'a.sub\"b.c'='v'",
    "'a.é.b'='v'",
    "'a.sub\tb.c'='v'",
    # Characters absent from the original diff-params.py alphabet: ", #, $, ;, {, }, digits, non-ASCII
    "'a.sub\"#$;{}09.b'='val\"#$;{}09é'",
    "'a.b'='\"#$;{}'",
])
def test_m2_valid_key_in_parameters_matches_git(tmp_path, parameters):
    expected = _git_config_list(tmp_path, env_extra={"GIT_CONFIG_PARAMETERS": parameters})
    assert expected is not None
    parsed = ade_claims._parse_config_parameters(parameters)
    assert parsed is not None
    assert parsed == expected
    call = ade_claims.parse_git_argv(["status"], str(tmp_path), _clean_env(GIT_CONFIG_PARAMETERS=parameters))
    assert call.config == expected
    assert call.config_problem == ""


@pytest.mark.parametrize("args", [
    ["-c", "a b=v"],
    ["-c", "a_b=v"],
    ["-c", "a.b c=v"],
    ["-c", " . =v"],
    ["-c", "=v"],
    ["-c", ""],
    ["-c", ".=x"],
    ["-c", ".x=y"],
    ["-c", "a.=v"],
    ["-c", "a.9b=v"],
    ["-c", "a.-b=v"],
    ["-c", "x_y.z=v"],
    ["-c", "a=b.c"],
    ["-c", "a.sub\nb.c=v"],
    ["-c", "é.a=v"],
    ["-c", "a.é=v"],
    ["-c", "a.b=1", "-c", "bad=2"],
    ["-c", "bad=2", "-c", "a.b=1"],
])
def test_m2_invalid_key_in_dash_c_matches_git(tmp_path, args):
    assert _git_config_list(tmp_path, args=args) is None
    call = ade_claims.parse_git_argv([*args, "status"], str(tmp_path), _clean_env())
    assert call.config == []
    assert call.config_problem


@pytest.mark.parametrize("args", [
    ["-c", "a..b=v"],
    ["-c", "9x.y=v"],
    ["-c", "x-y.z=v"],
    ["-c", ".a.b=v"],
    ["-c", "A.Sub.B=v"],
    ["-c", "a.b=c=d"],
    ["-c", "a.b"],
    ["-c", "a.b="],
    ["-c", "a.sub\"#$;{}.b=v"],
    ["-c", "a.é.b=v"],
])
def test_m2_valid_key_in_dash_c_matches_git(tmp_path, args):
    expected = _git_config_list(tmp_path, args=args)
    assert expected is not None
    call = ade_claims.parse_git_argv([*args, "status"], str(tmp_path), _clean_env())
    assert call.config == expected
    assert call.config_problem == ""


def test_m2_config_env_valid_and_invalid_keys_match_git(tmp_path):
    # `--config-env` splits at the LAST `=`, so a subsection may contain `=`.
    valid_cases = [
        (["--config-env=a.sub=1.b=FOO"], {"FOO": "bar"}),
        (["--config-env", "A.Sub=1.B=FOO"], {"FOO": "baz"}),
    ]
    for args, extra in valid_cases:
        expected = _git_config_list(tmp_path, args=args, env_extra=extra)
        assert expected is not None
        call = ade_claims.parse_git_argv([*args, "status"], str(tmp_path), _clean_env(**extra))
        assert call.config == expected
        assert call.config_problem == ""

    invalid_cases = [
        (["--config-env=a b=FOO"], {"FOO": "bar"}),
        (["--config-env==FOO"], {"FOO": "bar"}),
        (["--config-env=a.b"], {"FOO": "bar"}),
        (["--config-env=a.b="], {"FOO": "bar"}),
        (["--config-env=a.b=UNSET"], {}),
        (["-c", "a.b=1", "--config-env=bad=FOO"], {"FOO": "bar"}),
    ]
    for args, extra in invalid_cases:
        assert _git_config_list(tmp_path, args=args, env_extra=extra) is None
        call = ade_claims.parse_git_argv([*args, "status"], str(tmp_path), _clean_env(**extra))
        assert call.config == []
        assert call.config_problem


@pytest.mark.parametrize("args,env_extra", [
    ([], {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "a.b", "GIT_CONFIG_VALUE_0": "1",
          "GIT_CONFIG_PARAMETERS": "'bad'='2'"}),
    ([], {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "bad", "GIT_CONFIG_VALUE_0": "1",
          "GIT_CONFIG_PARAMETERS": "'a.b'='2'"}),
    (["-c", "bad=1"], {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "a.b", "GIT_CONFIG_VALUE_0": "2"}),
    (["-c", "a.b=2"], {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "bad", "GIT_CONFIG_VALUE_0": "1"}),
    (["-c", "a.b=2"], {"GIT_CONFIG_PARAMETERS": "'bad'='1'"}),
    (["-c", "a.b=2"], {"GIT_CONFIG_PARAMETERS": "bogus"}),
])
def test_m2_invalid_entry_in_one_source_drops_entire_config_like_git(tmp_path, args, env_extra):
    assert _git_config_list(tmp_path, args=args, env_extra=env_extra) is None
    call = ade_claims.parse_git_argv([*args, "status"], str(tmp_path), _clean_env(**env_extra))
    assert call.config == []
    assert call.config_problem


def test_m2_differential_against_real_git_with_expanded_alphabet(tmp_path):
    """Seeded differential covering keys and transports with \", #, $, ;, {, }, digits and non-ASCII."""
    rng = random.Random(20261030)
    # Deduplicated alphabet explicitly covering config-file metacharacters, digits, whitespace and non-ASCII
    key_chars = ("a", "B", "0", "9", "-", "_", ".", "=", " ", "\t", "\n", "\r",
                 '"', "#", "$", ";", "{", "}", "\\", "!", "é")
    param_chars = ("'", "=", "\\", "!", "a", ".", "b", "A", "0", "-", "_",
                   '"', "#", "$", ";", "{", "}", " ", "\t", "\n", "\r", "\v", "\f", "é")

    def sq(s):
        return "'" + s.replace("'", "'\\''").replace("!", "'\\!'") + "'"

    # 1. Keys via GIT_CONFIG_COUNT
    for _ in range(60):
        parts = rng.choice((1, 2, 3))
        key = ".".join("".join(rng.choices(key_chars, k=rng.randint(0, 3))) for _ in range(parts))
        env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": key, "GIT_CONFIG_VALUE_0": "v"}
        git_out = _git_config_list(tmp_path, env_extra=env)
        mine = ade_claims._env_count_config(_clean_env(**env))
        assert (mine is None) == (git_out is None), (key, mine, git_out)
        if git_out is not None:
            assert mine == git_out, (key, mine, git_out)

    # 2. Transports via GIT_CONFIG_PARAMETERS
    for _ in range(60):
        if rng.random() < 0.7:
            pieces = []
            for _e in range(rng.randint(1, 2)):
                key = ".".join("".join(rng.choices(key_chars, k=rng.randint(0, 3)))
                               for _ in range(rng.choice((1, 2, 3))))
                val = "".join(rng.choices(param_chars, k=rng.randint(0, 4)))
                form = rng.choice(("new", "new_bool", "old_eq", "old_bool"))
                if form == "new":
                    pieces.append(f"{sq(key)}={sq(val)}")
                elif form == "new_bool":
                    pieces.append(f"{sq(key)}=")
                elif form == "old_eq":
                    pieces.append(sq(f"{key}={val}"))
                else:
                    pieces.append(sq(key))
            params = rng.choice((" ", "\t", "\n", "\r", "\v", "")).join(pieces)
        else:
            params = "".join(rng.choices(param_chars, k=rng.randint(1, 16)))
        git_out = _git_config_list(tmp_path, env_extra={"GIT_CONFIG_PARAMETERS": params})
        mine = ade_claims._parse_config_parameters(params)
        assert (mine is None) == (git_out is None), (params, mine, git_out)
        if git_out is not None:
            assert mine == git_out, (params, mine, git_out)


# --------------------------------------------------------------------------------------------
# N1: GIT_CONFIG_COUNT zero formats (including empty string) and invalid counts
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("count", ["", "0", " 0", "+0", "-0", "00"])
def test_n1_zero_count_formats_including_empty_string_match_git(tmp_path, count):
    env_extra = {
        "GIT_CONFIG_COUNT": count,
        "GIT_CONFIG_KEY_0": "a.b",
        "GIT_CONFIG_VALUE_0": "ignored",
        "GIT_CONFIG_PARAMETERS": "'c.d'='ok'",
    }
    expected = _git_config_list(tmp_path, env_extra=env_extra)
    assert expected == [("c.d", "ok")]
    counted = ade_claims._env_count_config(_clean_env(**env_extra))
    assert counted == []
    call = ade_claims.parse_git_argv(["status"], str(tmp_path), _clean_env(**env_extra))
    assert call.config == expected
    assert call.config_problem == ""


@pytest.mark.parametrize("count", ["1", " 1", "\t1", "+1", "01"])
def test_n1_positive_count_formats_match_git(tmp_path, count):
    env_extra = {"GIT_CONFIG_COUNT": count, "GIT_CONFIG_KEY_0": "A.B", "GIT_CONFIG_VALUE_0": "v"}
    expected = _git_config_list(tmp_path, env_extra=env_extra)
    assert expected == [("a.b", "v")]
    counted = ade_claims._env_count_config(_clean_env(**env_extra))
    assert counted == expected


@pytest.mark.parametrize("env_extra", [
    {"GIT_CONFIG_COUNT": " "},
    {"GIT_CONFIG_COUNT": "\t"},
    {"GIT_CONFIG_COUNT": "0 "},
    {"GIT_CONFIG_COUNT": "1 ", "GIT_CONFIG_KEY_0": "a.b", "GIT_CONFIG_VALUE_0": "v"},
    {"GIT_CONFIG_COUNT": "-1", "GIT_CONFIG_KEY_0": "a.b", "GIT_CONFIG_VALUE_0": "v"},
    {"GIT_CONFIG_COUNT": "0x1", "GIT_CONFIG_KEY_0": "a.b", "GIT_CONFIG_VALUE_0": "v"},
    {"GIT_CONFIG_COUNT": "1_0", "GIT_CONFIG_KEY_0": "a.b", "GIT_CONFIG_VALUE_0": "v"},
    {"GIT_CONFIG_COUNT": "abc"},
    {"GIT_CONFIG_COUNT": "+"},
    {"GIT_CONFIG_COUNT": "-"},
    {"GIT_CONFIG_COUNT": "99999999999999999999999"},
    {"GIT_CONFIG_COUNT": "1"},  # missing KEY_0
    {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "a.b"},  # missing VALUE_0
    {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "", "GIT_CONFIG_VALUE_0": "v"},
    {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "a b", "GIT_CONFIG_VALUE_0": "v"},
    {"GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "a.b", "GIT_CONFIG_VALUE_0": "1",
     "GIT_CONFIG_KEY_1": "a.b=c", "GIT_CONFIG_VALUE_1": "2"},
])
def test_n1_invalid_count_or_missing_pair_matches_git(tmp_path, env_extra):
    assert _git_config_list(tmp_path, env_extra=env_extra) is None
    assert ade_claims._env_count_config(_clean_env(**env_extra)) is None
    call = ade_claims.parse_git_argv(["status"], str(tmp_path), _clean_env(**env_extra))
    assert call.config == []
    assert call.config_problem


def test_n1_huge_digit_count_does_not_raise_int_str_digits():
    assert ade_claims._env_count_config({"GIT_CONFIG_COUNT": "9" * 5000}) is None


# --------------------------------------------------------------------------------------------
# L2: exempted command pair matches literal path only, never via realpath / symlink
# --------------------------------------------------------------------------------------------

def test_l2_symlink_to_guard_and_realpath_target_are_not_exempt(monkeypatch, tmp_path):
    home = tmp_path / "home"
    guard = home / ".cache" / "acp-run" / "git-identity-guard.sh"
    guard.parent.mkdir(parents=True)
    guard.write_text("#!/usr/bin/env bash\nexit 0\n")

    # 1. Agent-owned symlink pointing at the real guard script must NOT be exempt.
    agent_link = tmp_path / "agent-link.sh"
    agent_link.symlink_to(guard)
    monkeypatch.setenv("HOME", str(home))
    assert ade_claims._acp_run_pair(ade_claims.ACP_RUN_IDENTITY_COMMAND_KEY, shlex.quote(str(guard)))
    assert not ade_claims._acp_run_pair(ade_claims.ACP_RUN_IDENTITY_COMMAND_KEY, shlex.quote(str(agent_link)))

    # 2. If the guard location itself is a symlink to another file, passing that target
    #    path directly must NOT be exempt via realpath resolution either.
    real_target = tmp_path / "real-target.sh"
    real_target.write_text("#!/usr/bin/env bash\nexit 0\n")
    guard.unlink()
    guard.symlink_to(real_target)
    assert ade_claims._acp_run_pair(ade_claims.ACP_RUN_IDENTITY_COMMAND_KEY, shlex.quote(str(guard)))
    assert not ade_claims._acp_run_pair(ade_claims.ACP_RUN_IDENTITY_COMMAND_KEY, shlex.quote(str(real_target)))


# --------------------------------------------------------------------------------------------
# Fail-closed regression: unparsable config keys MUST refuse, never clear config = []
# --------------------------------------------------------------------------------------------

SHIM = ROOT / "libexec" / "agent-bin" / "git"


def _agent_env(state_dir: Path, **extra: str) -> dict:
    return _clean_env(
        ACP_RUN_AGENT="1",
        ADE_CLAIM_ID="B",
        ADE_STATE_DIR=str(state_dir),
        **extra,
    )


@pytest.mark.parametrize("parameters", [
    "' include.path'='/tmp/evil'",
    "'include.path '='evil'",
    "' include.path=/tmp/evil'",
    "' includeIf.gitdir:/.path'='/tmp/evil'",
    "' core.hooksPath'='/tmp/x'",
    "'core.hooksPath '='/tmp/x'",
    "' hook.evil.command'='true'",
    "'hook.evil.event '='reference-transaction'",
    "'user.name'='ok' ' include.path'='/tmp/evil'",
    "'user.name'='ok' ' hook.evil.command'='true'",
])
def test_fail_closed_space_padded_keys_in_parameters_even_on_git_le_251(monkeypatch, tmp_path, parameters):
    """Git <= 2.51 trims whitespace on config keys; unparsable keys must fail closed, never clear config."""
    state = tmp_path / "state"
    monkeypatch.setenv("ADE_STATE_DIR", str(state))
    # Simulate Git <= 2.51 accepting space-padded include.*/hook.* keys while reporting core.hooksPath unset.
    monkeypatch.setattr(ade_claims, "_config_scopes", lambda *a, **k: ("unset", []))

    env = _agent_env(state, GIT_CONFIG_PARAMETERS=parameters)
    call = ade_claims.parse_git_argv(["branch", "nb"], str(tmp_path), env)
    assert call.config_problem
    d = ade_claims.evaluate(call, env)
    assert not d.allowed and d.rule == "hook-config", d

    # Direct evaluate() with a hand-built GitCall must also fail closed when env config is unparsable.
    direct = ade_claims.GitCall(str(tmp_path), None, "branch", ["nb"], [])
    d_direct = ade_claims.evaluate(direct, env)
    assert not d_direct.allowed and d_direct.rule == "hook-config", d_direct


@pytest.mark.parametrize("argv,extra", [
    (["branch", "nb"], {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": " include.path", "GIT_CONFIG_VALUE_0": "/tmp/evil"}),
    (["branch", "nb"], {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": " core.hooksPath", "GIT_CONFIG_VALUE_0": "/tmp/x"}),
    (["branch", "nb"], {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": " hook.evil.command", "GIT_CONFIG_VALUE_0": "true"}),
    (["branch", "nb"], {
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "user.name", "GIT_CONFIG_VALUE_0": "ok",
        "GIT_CONFIG_KEY_1": " include.path", "GIT_CONFIG_VALUE_1": "/tmp/evil",
    }),
    (["branch", "nb"], {
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "user.name", "GIT_CONFIG_VALUE_0": "ok",
        "GIT_CONFIG_KEY_1": "bad", "GIT_CONFIG_VALUE_1": "1",
    }),
    (["branch", "nb"], {"GIT_CONFIG_COUNT": "abc"}),
    (["-c", " include.path=/tmp/evil", "branch", "nb"], {}),
    (["-c", " core.hooksPath=/tmp/x", "branch", "nb"], {}),
    (["-c", " hook.evil.command=true", "branch", "nb"], {}),
    (["-c", "user.name=ok", "-c", " include.path=/tmp/evil", "branch", "nb"], {}),
    (["-c", "user.name=ok", "-c", "bad=1", "branch", "nb"], {}),
    (["--config-env= include.path=EVIL", "branch", "nb"], {"EVIL": "/tmp/evil"}),
    (["-c", "user.name=ok", "--config-env=bad=EVIL", "branch", "nb"], {"EVIL": "1"}),
])
def test_fail_closed_invalid_keys_in_count_dash_c_and_config_env_even_on_git_le_251(monkeypatch, tmp_path, argv, extra):
    state = tmp_path / "state"
    monkeypatch.setenv("ADE_STATE_DIR", str(state))
    monkeypatch.setattr(ade_claims, "_config_scopes", lambda *a, **k: ("unset", []))

    env = _agent_env(state, **extra)
    call = ade_claims.parse_git_argv(argv, str(tmp_path), env)
    assert call.config_problem
    d = ade_claims.evaluate(call, env)
    assert not d.allowed and d.rule == "hook-config", d


def test_end_to_end_ade_git_guard_refuses_unparsable_config_keys(tmp_path):
    """End-to-end through the ade-git-guard shim: unparsable config keys refuse with exit 77 [hook-config]."""
    state = tmp_path / "state"
    repo = tmp_path / "repo"
    repo.mkdir()
    git_env = _clean_env(
        GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
        GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
    )
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, env=git_env, check=True)
    (repo / "f").write_text("hi\n")
    subprocess.run(["git", "add", "f"], cwd=repo, env=git_env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, env=git_env, check=True)

    cases = [
        (["branch", "nb"], {"GIT_CONFIG_PARAMETERS": "' include.path'='/tmp/evil'"}),
        (["branch", "nb"], {"GIT_CONFIG_PARAMETERS": "' includeIf.gitdir:/.path'='/tmp/evil'"}),
        (["branch", "nb"], {"GIT_CONFIG_PARAMETERS": "' core.hooksPath'='/tmp/x'"}),
        (["branch", "nb"], {"GIT_CONFIG_PARAMETERS": "' hook.evil.command'='true'"}),
        (["branch", "nb"], {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": " include.path", "GIT_CONFIG_VALUE_0": "/tmp/evil"}),
        (["-c", " include.path=/tmp/evil", "branch", "nb"], {}),
        (["-c", "user.name=ok", "-c", "bad=1", "branch", "nb"], {}),
        (["--config-env= include.path=EVIL", "branch", "nb"], {"EVIL": "/tmp/evil"}),
    ]
    for argv, extra in cases:
        r = subprocess.run([str(SHIM), *argv], cwd=repo, env=_agent_env(state, **extra),
                           capture_output=True, text=True, timeout=60)
        assert r.returncode == 77, (argv, extra, r.returncode, r.stderr)
        assert "REFUSED" in r.stderr and "[hook-config]" in r.stderr, (argv, extra, r.stderr)

    branches = subprocess.run(["git", "branch", "--list", "nb"], cwd=repo, env=git_env,
                              capture_output=True, text=True, check=True).stdout.strip()
    assert branches == ""

    # Valid config still succeeds through the shim.
    ok = subprocess.run([str(SHIM), "-c", "user.name=ok", "branch", "nb-ok"], cwd=repo,
                        env=_agent_env(state), capture_output=True, text=True, timeout=60)
    assert ok.returncode == 0, ok.stderr

