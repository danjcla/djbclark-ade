"""Operator 2026-12-31: every kind needs at least 2 pools on separate quotas; no suggested line uses xhigh or max."""
import contextlib
import dataclasses
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import route_agent as r  # noqa: E402


def test_every_kind_except_api_only_has_two_separate_pools():
    counts = r.kind_pool_counts(disabled=set())
    short = {k for k, pools in counts.items() if len(pools) < r.MIN_POOLS_PER_KIND}
    # api-only is the Claude API credit grant by definition and still has one pool (reported, not approved a second)
    assert short == {"api-only"}, short
    assert "writing" in counts and "writing-important" in counts


def test_neon_and_carbon_count_as_one_pool():
    assert r.quota_pool_key(r.BY_NAME["antigravity-carbon"]) == r.quota_pool_key(r.BY_NAME["antigravity-neon"])
    research = r.kind_pool_counts(disabled=set())["research"]
    neon_pool = r.quota_pool_key(r.BY_NAME["antigravity-neon"])
    assert sorted(research[neon_pool]) == ["antigravity-carbon", "antigravity-neon"]


def test_retired_and_switched_off_pools_are_not_counted():
    assert r.BY_NAME["claude-mit"].retired and r.BY_NAME["zai"].retired
    counted = {n for pools in r.kind_pool_counts(disabled=set()).values() for names in pools.values() for n in names}
    assert "claude-mit" not in counted and "zai" not in counted
    # a pool the operator switched off in aiuse drops out of the count
    assert "claude" in {n for names in r.kind_pool_counts(disabled=set())["code"].values() for n in names}
    assert "claude" not in {n for names in r.kind_pool_counts(disabled={"claude"})["code"].values() for n in names}


def test_a_kind_below_two_pools_is_flagged(monkeypatch):
    only_claude = [dataclasses.replace(s, retired=True) if s.name != "claude" else s for s in r.SERVICES]
    monkeypatch.setattr(r, "SERVICES", only_claude)
    assert "code" in r.kinds_below_min_pools(disabled=set())
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        assert r.main(["policy", "--md"]) == 0
    assert "FEWER THAN 2" in out.getvalue()
    assert "fewer than 2 separate quota pools" in err.getvalue()


def test_policy_md_prints_the_pool_count_table():
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        r.main(["policy", "--md"])
    assert "## Pools per kind" in out.getvalue()


def test_no_suggested_model_line_uses_xhigh_or_max():
    for s in r.SERVICES:
        for kind, spec in {**s.models, **s.fallback_models}.items():
            words = spec.lower().split()
            assert "xhigh" not in words and "max" not in words, (s.name, kind, spec)
            assert not words[0].endswith(("-xhigh", "-max")), (s.name, kind, spec)


def test_effort_defaults_of_2026_12_31():
    m = {s.name: s.models for s in r.SERVICES}
    assert m["claude"]["writing"] == "claude-sonnet-* --effort medium"
    assert m["codex"]["writing"] == "gpt-*-sol --effort medium"
    assert m["claude"]["writing-important"] == "claude-opus-* --effort high"
    assert m["codex"]["writing-important"] == "gpt-*-astra --effort medium"
    for kind in ("judgment", "research", "ui-automation"):
        for name in ("claude", "codex", "antigravity-neon", "antigravity-carbon", "anthropic"):
            if kind in m[name]:
                assert m[name][kind].endswith("--effort medium"), (name, kind, m[name][kind])
    for kind in ("github", "realtime-web"):
        for name in ("claude", "codex", "antigravity-neon"):
            assert m[name][kind].endswith("--effort medium"), (name, kind)
    assert m["claude"]["frontier"].endswith("--effort high")
    assert m["codex"]["mechanical"].endswith("--effort low")
    assert not any("gemini" in spec for spec in (m["antigravity-neon"].get("writing", ""),
                                                 m["antigravity-neon"].get("writing-important", "")))


def test_claude_gpt_quota_spellings_map_to_its_service():
    assert r.pool_service("antigravity", "default") == "antigravity-claude-gpt"
    assert r.pool_service("antigravity", "claude_gpt") == "antigravity-claude-gpt"
    assert r.pool_service("antigravity", "gemini") == "antigravity-neon"
    assert r.pool_service("antigravity", None) is None
    q = r._providers_from_accounts([{"provider": "antigravity", "windows": [
        {"label": "Gemini weekly", "pool_family": "gemini", "remaining_percent": 70, "headroom_percent": 70},
        {"label": "Claude weekly", "remaining_percent": 50, "headroom_percent": 50}]}], 10)
    assert q["antigravity-claude-gpt"]["remaining"] == 50
    assert q["antigravity-neon"]["remaining"] == 70


def test_antigravity_quota_exclusion_aliases():
    for name in ("google:default", "antigravity:default", "antigravity:claude_gpt", "antigravity-claude-gpt"):
        assert r.shared_pool_peers({name}, strict=True) == {"antigravity-claude-gpt"}, name
    assert r.shared_pool_peers({"google:gemini"}, strict=True) == {"antigravity-neon", "antigravity-carbon"}
    # non-strict exclusion of the whole provider still excludes every Antigravity pool
    assert r.shared_pool_peers({"antigravity"}) == {"antigravity-neon", "antigravity-carbon", "antigravity-claude-gpt"}


def test_important_writing_on_astra_shows_the_frontier_reservation():
    import argparse
    args = argparse.Namespace(slices=["rewrite"], lead="lead", cwd="/tmp", window_middle=None,
                              worker_repo=None, reservation=None)
    astra = r.Choice(r.BY_NAME["codex"], 90.0, 1.0, model="gpt-6.3-astra --effort medium", kind="writing-important")
    opus = r.Choice(r.BY_NAME["claude"], 90.0, 1.0, model="claude-opus-5-6 --effort high", kind="writing-important")
    r.apply_placement([("writing-important", astra)], args, argparse.ArgumentParser(), ["writing-important"])
    r.apply_placement([("writing-important", opus)], args, argparse.ArgumentParser(), ["writing-important"])
    assert "--reservation" in astra.dispatch
    assert any("no --reservation" in w for w in astra.dispatch_warnings)
    assert "--reservation" not in opus.dispatch
    args.reservation = "res-1"
    r.apply_placement([("writing-important", astra)], args, argparse.ArgumentParser(), ["writing-important"])
    assert "--reservation res-1" in astra.dispatch
