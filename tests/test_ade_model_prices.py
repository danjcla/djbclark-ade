"""Offline tests for bin/ade_model_prices.py (no network access).

Fixture tests/fixtures/models_dev_sample.json is a trimmed 4-provider snapshot
of https://models.dev/api.json fetched on 2026-12-19 (zero secrets).
"""
from __future__ import annotations

import io
import json
import math
from pathlib import Path
import stat
import sys
import urllib.error

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

import ade_model_prices as mp  # noqa: E402

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "models_dev_sample.json"
FIXTURE_FETCH_DATE = "2026-12-19T00:00:00+00:00"


class FakeResponse:
    """Minimal HTTPResponse stand-in supporting context manager, read, status, headers."""

    def __init__(
        self,
        body: bytes,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        ignore_size: bool = False,
    ) -> None:
        self._stream = io.BytesIO(body)
        self._raw = body
        self.status = status
        self.headers = headers or {}
        self._ignore_size = ignore_size
        self._delivered = False

    def read(self, amt: int = -1) -> bytes:
        if self._ignore_size:
            if self._delivered:
                return b""
            self._delivered = True
            return self._raw
        return self._stream.read(amt)

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *_exc: object) -> bool:
        return False


def _sample_row(
    provider: str = "anthropic",
    model: str = "claude-opus-5-5",
    inp: float = 4.0,
    out: float = 20.0,
    *,
    cache_read: float | None = 0.2,
    cache_write: float | None = 5.0,
    source: str = mp.SOURCE_MODELS_DEV,
    fetched_at: str = "2026-12-19T12:00:00+00:00",
) -> mp.PriceRow:
    return mp.PriceRow(
        provider=provider,
        model=model,
        input=inp,
        output=out,
        cache_read=cache_read,
        cache_write=cache_write,
        source=source,
        fetched_at=fetched_at,
    )


def test_parse_models_dev_fixture():
    # Fixture fetched 2026-12-19 from https://models.dev/api.json (4 providers, 8 models).
    payload = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    stats: dict[str, int] = {}
    rows = mp.parse_models_dev(payload, fetched_at=FIXTURE_FETCH_DATE, stats=stats)

    assert stats == {"total": 8, "parsed": 8, "malformed": 0}
    opus = rows["anthropic/claude-opus-5-5"]
    assert opus.provider == "anthropic"
    assert opus.model == "claude-opus-5-5"
    assert opus.input == 4.0
    assert opus.output == 20.0
    assert opus.cache_read == 0.2
    assert opus.cache_write == 5.0
    assert opus.source == mp.SOURCE_MODELS_DEV
    assert opus.fetched_at == FIXTURE_FETCH_DATE

    # Model with tiers / context_over_200k uses base input/output/cache prices.
    astra = rows["openai/gpt-6-astra"]
    assert (astra.input, astra.output, astra.cache_read, astra.cache_write) == (
        10.0,
        50.0,
        1.0,
        12.5,
    )
    # Embedding model with output cost 0 is kept.
    embed = rows["google/gemini-embedding-2"]
    assert (embed.input, embed.output, embed.cache_read, embed.cache_write) == (
        0.2,
        0.0,
        None,
        None,
    )
    assert "amazon-bedrock/anthropic.claude-opus-5-5" in rows


def test_parse_models_dev_malformed_rows_counted_without_raising():
    stats: dict[str, int] = {}
    assert mp.parse_models_dev(["not-a-dict"], stats=stats) == {}  # type: ignore[arg-type]
    assert stats["malformed"] == 1

    payload = {
        "": {"models": {"m": {"cost": {"input": 1, "output": 2}}}},
        "bad-prov": "not-a-dict",
        "no-models": {"name": "X"},
        "mixed": {
            "models": {
                "good": {"cost": {"input": 1, "output": 2, "cache_read": "bad", "cache_write": True}},
                "bad-entry": None,
                "no-cost": {},
                "str-price": {"cost": {"input": "1", "output": 2}},
                "bool-price": {"cost": {"input": True, "output": 2}},
                "nan-price": {"cost": {"input": math.nan, "output": 2}},
                "inf-price": {"cost": {"input": 1, "output": math.inf}},
                "neg-price": {"cost": {"input": -0.5, "output": 2}},
                "missing-out": {"cost": {"input": 1}},
                "   ": {"cost": {"input": 1, "output": 2}},
            }
        },
    }
    stats = {}
    rows = mp.parse_models_dev(payload, stats=stats)
    assert list(rows.keys()) == ["mixed/good"]
    assert rows["mixed/good"].cache_read is None
    assert rows["mixed/good"].cache_write is None
    assert stats == {"total": 13, "parsed": 1, "malformed": 12}


def test_parse_openrouter_conversion_and_malformed():
    payload = {
        "data": [
            {
                "id": "openai/gpt-example",
                "pricing": {
                    "prompt": "0.00000014",
                    "completion": "0.000003",
                    "input_cache_read": "0.000000019",
                    "input_cache_write": "0.00001",
                },
            },
            {
                "id": "vendor/free:free",
                "pricing": {"prompt": "0", "completion": "0"},
            },
            {
                "id": "vendor/optional-bad",
                "pricing": {
                    "prompt": "0.000002",
                    "completion": "0.000008",
                    "input_cache_read": "nope",
                    "input_cache_write": "-1",
                },
            },
            # Dynamic router sentinel (-1) and malformed entries.
            {"id": "openrouter/auto", "pricing": {"prompt": "-1", "completion": "-1"}},
            {"id": "bad/nan", "pricing": {"prompt": "NaN", "completion": "0.000001"}},
            {"id": "bad/inf", "pricing": {"prompt": "Infinity", "completion": "0.000001"}},
            {"id": "bad/overflow", "pricing": {"prompt": "1e400", "completion": "0.000001"}},
            {"id": "bad/huge-str", "pricing": {"prompt": "0." + "0" * 80 + "1", "completion": "0"}},
            {"id": "bad/bool", "pricing": {"prompt": True, "completion": "0"}},
            {"id": "bad/missing", "pricing": {"prompt": "0.000001"}},
            {"id": "", "pricing": {"prompt": "0", "completion": "0"}},
            {"id": "bad/no-pricing"},
            "not-a-dict",
        ]
    }
    stats: dict[str, int] = {}
    rows = mp.parse_openrouter(payload, fetched_at=FIXTURE_FETCH_DATE, stats=stats)

    assert stats == {"total": 13, "parsed": 3, "malformed": 10}
    ex = rows["openrouter/openai/gpt-example"]
    # Exact Decimal conversion avoids 0.13999999999999999 / 0.019000000000000003 drift.
    assert ex.input == 0.14
    assert ex.output == 3.0
    assert ex.cache_read == 0.019
    assert ex.cache_write == 10.0
    assert ex.provider == "openrouter"
    assert ex.model == "openai/gpt-example"
    assert ex.source == mp.SOURCE_OPENROUTER

    assert rows["openrouter/vendor/free:free"].input == 0.0
    assert rows["openrouter/vendor/free:free"].output == 0.0
    opt_bad = rows["openrouter/vendor/optional-bad"]
    assert opt_bad.cache_read is None
    assert opt_bad.cache_write is None

    bad_stats: dict[str, int] = {}
    assert mp.parse_openrouter({"data": "nope"}, stats=bad_stats) == {}
    assert bad_stats["malformed"] == 1
    bad_stats = {}
    assert mp.parse_openrouter("nope", stats=bad_stats) == {}  # type: ignore[arg-type]
    assert bad_stats["malformed"] == 1


def test_merge_ratio_bounds_zero_safety_and_missing_rows():
    old_ts = "2026-12-18T00:00:00+00:00"
    new_ts = "2026-12-19T00:00:00+00:00"
    cache = {
        "p/exact-5x-up": _sample_row("p", "exact-5x-up", 1.0, 5.0, fetched_at=old_ts),
        "p/exact-5x-down": _sample_row("p", "exact-5x-down", 5.0, 10.0, fetched_at=old_ts),
        "p/jump-up-in": _sample_row("p", "jump-up-in", 1.0, 5.0, fetched_at=old_ts),
        "p/jump-down-out": _sample_row("p", "jump-down-out", 1.0, 10.0, fetched_at=old_ts),
        "p/both-jump": _sample_row("p", "both-jump", 2.0, 4.0, fetched_at=old_ts),
        "p/zero-stay": _sample_row("p", "zero-stay", 0.0, 0.0, fetched_at=old_ts),
        "p/zero-to-pos": _sample_row("p", "zero-to-pos", 0.0, 1.0, fetched_at=old_ts),
        "p/pos-to-zero": _sample_row("p", "pos-to-zero", 1.0, 2.0, fetched_at=old_ts),
        "p/missing": _sample_row("p", "missing", 3.0, 9.0, fetched_at=old_ts),
    }
    new = {
        "p/exact-5x-up": _sample_row("p", "exact-5x-up", 5.0, 25.0, fetched_at=new_ts),
        "p/exact-5x-down": _sample_row("p", "exact-5x-down", 1.0, 2.0, fetched_at=new_ts),
        "p/jump-up-in": _sample_row("p", "jump-up-in", 5.1, 5.0, fetched_at=new_ts),
        "p/jump-down-out": _sample_row("p", "jump-down-out", 1.0, 1.5, fetched_at=new_ts),
        "p/both-jump": _sample_row("p", "both-jump", 20.0, 0.5, fetched_at=new_ts),
        "p/zero-stay": _sample_row("p", "zero-stay", 0.0, 0.0, fetched_at=new_ts),
        "p/zero-to-pos": _sample_row("p", "zero-to-pos", 0.1, 1.0, fetched_at=new_ts),
        "p/pos-to-zero": _sample_row("p", "pos-to-zero", 0.0, 2.0, fetched_at=new_ts),
        "p/brand-new": _sample_row("p", "brand-new", 7.0, 14.0, fetched_at=new_ts),
    }

    merged, rejected = merge_result = mp.merge(new, cache, max_ratio=5.0)
    assert isinstance(merge_result, tuple)

    # Accepted rows.
    assert merged["p/exact-5x-up"].fetched_at == new_ts
    assert merged["p/exact-5x-down"].fetched_at == new_ts
    assert merged["p/zero-stay"].fetched_at == new_ts
    assert merged["p/brand-new"].fetched_at == new_ts
    # Missing row preserved with old fetched_at.
    assert merged["p/missing"] == cache["p/missing"]
    assert merged["p/missing"].fetched_at == old_ts

    # Rejected rows preserve cached values and emit one entry per row.
    by_key = {item["key"]: item for item in rejected}
    assert set(by_key) == {
        "p/jump-up-in",
        "p/jump-down-out",
        "p/both-jump",
        "p/zero-to-pos",
        "p/pos-to-zero",
    }
    assert merged["p/jump-up-in"] == cache["p/jump-up-in"]
    assert merged["p/jump-down-out"] == cache["p/jump-down-out"]
    assert merged["p/zero-to-pos"] == cache["p/zero-to-pos"]
    assert merged["p/pos-to-zero"] == cache["p/pos-to-zero"]
    assert len(by_key["p/both-jump"]["fields"]) == 2
    assert by_key["p/zero-to-pos"]["fields"][0]["reason"] == "zero_to_nonzero"
    assert by_key["p/zero-to-pos"]["fields"][0]["ratio"] is None
    assert by_key["p/pos-to-zero"]["fields"][0]["reason"] == "nonzero_to_zero"

    for bad_ratio in (0, -1, 0.5, math.nan, math.inf, True):
        with pytest.raises(ValueError):
            mp.merge(new, cache, max_ratio=bad_ratio)  # type: ignore[arg-type]


def test_save_and_load_cache_atomic_mode_and_errors(tmp_path: Path):
    cache_file = tmp_path / "sub" / "prices.json"
    rows = {
        "anthropic/claude-opus-5-5": _sample_row(),
        "openrouter/openai/gpt-x": _sample_row(
            "openrouter",
            "openai/gpt-x",
            1.0,
            2.0,
            cache_read=None,
            cache_write=None,
            source=mp.SOURCE_OPENROUTER,
            fetched_at="2026-12-19T12:01:00+00:00",
        ),
    }

    mp.save_cache(cache_file, rows)
    mode = stat.S_IMODE(cache_file.stat().st_mode)
    assert mode == 0o600
    assert [p.name for p in cache_file.parent.iterdir()] == ["prices.json"]

    raw = json.loads(cache_file.read_text(encoding="utf-8"))
    assert raw["schema"] == mp.SCHEMA_VERSION
    assert raw["fetched_at"] == {
        "models.dev": "2026-12-19T12:00:00+00:00",
        "openrouter": "2026-12-19T12:01:00+00:00",
    }

    loaded = mp.load_cache(cache_file)
    assert loaded.schema == mp.SCHEMA_VERSION
    assert loaded.rows == rows
    assert loaded.fetched_at == raw["fetched_at"]

    # Refuse symlink on save; return empty cache on load through symlink.
    link = tmp_path / "link.json"
    link.symlink_to(cache_file)
    with pytest.raises(ValueError, match="symlink"):
        mp.save_cache(link, rows)
    assert mp.load_cache(link).rows == {}

    # Refuse directory overwrite.
    with pytest.raises(ValueError, match="non-regular"):
        mp.save_cache(tmp_path / "sub", rows)

    # Corrupt, wrong-schema, missing, and invalid-row caches never raise.
    assert mp.load_cache(tmp_path / "missing.json").rows == {}
    for content in (
        b"\xff\xfe",
        b"{not json",
        b"[]",
        json.dumps({"schema": 999, "fetched_at": {}, "rows": {}}).encode(),
        json.dumps({"schema": True, "fetched_at": {}, "rows": {}}).encode(),
        json.dumps({"schema": 1, "fetched_at": [], "rows": {}}).encode(),
        json.dumps({"schema": 1, "fetched_at": {}, "rows": []}).encode(),
    ):
        bad = tmp_path / "bad.json"
        bad.write_bytes(content)
        assert mp.load_cache(bad).rows == {}

    partial_corrupt = tmp_path / "partial.json"
    partial_corrupt.write_text(
        json.dumps(
            {
                "schema": 1,
                "fetched_at": {"models.dev": "2026-12-19T12:00:00+00:00", "bad": 123},
                "rows": {
                    "anthropic/claude-opus-5-5": rows["anthropic/claude-opus-5-5"].to_dict(),
                    "bad/mismatch": {"provider": "other", "model": "x", "input": 1, "output": 2},
                    "bad/price": {"provider": "bad", "model": "price", "input": "x", "output": 2},
                },
            }
        ),
        encoding="utf-8",
    )
    recovered = mp.load_cache(partial_corrupt)
    assert list(recovered.rows) == ["anthropic/claude-opus-5-5"]
    assert recovered.fetched_at == {"models.dev": "2026-12-19T12:00:00+00:00"}


def test_lookup_exact_and_normalizations():
    rows = {
        "anthropic/claude-opus-4-5": _sample_row("anthropic", "claude-opus-4-5", 5.0, 25.0),
        "openai/gpt-5.6-luna": _sample_row("openai", "gpt-5.6-luna", 2.0, 8.0),
        "openai/gpt-4o": _sample_row("openai", "gpt-4o", 2.5, 10.0),
        "cohere/command-r": _sample_row("cohere", "command-r", 0.5, 1.5),
        "anthropic/claude-opus-4-5-20251101": _sample_row(
            "anthropic", "claude-opus-4-5-20251101", 4.5, 22.5
        ),
    }

    # Exact match wins over dated stripping.
    assert mp.lookup(rows, "anthropic", "claude-opus-4-5-20251101").input == 4.5  # type: ignore[union-attr]
    # Case folding.
    assert mp.lookup(rows, "Anthropic", "CLAUDE-OPUS-4-5").input == 5.0  # type: ignore[union-attr]
    # Dot vs dash normalization in both directions.
    assert mp.lookup(rows, "anthropic", "claude-opus-4.5").input == 5.0  # type: ignore[union-attr]
    assert mp.lookup(rows, "openai", "gpt-5-6-luna").input == 2.0  # type: ignore[union-attr]
    # Separator normalization preserves the dated snapshot when present.
    assert mp.lookup(rows, "anthropic", "claude-opus-4.5-20251101").input == 4.5  # type: ignore[union-attr]
    # Dated suffixes stripped (YYYYMMDD, YYYY-MM-DD, MM-YYYY) when no dated row exists.
    assert mp.lookup(rows, "anthropic", "claude-opus-4.5-20251201").input == 5.0  # type: ignore[union-attr]
    assert mp.lookup(rows, "openai", "gpt-4o-2024-11-20").input == 2.5  # type: ignore[union-attr]
    assert mp.lookup(rows, "cohere", "command-r-08-2024").input == 0.5  # type: ignore[union-attr]
    # Unknown and malformed calls return None without raising.
    assert mp.lookup(rows, "anthropic", "does-not-exist") is None
    assert mp.lookup(rows, "", "gpt-4o") is None
    assert mp.lookup(rows, "openai", None) is None  # type: ignore[arg-type]
    assert mp.lookup("not-a-dict", "openai", "gpt-4o") is None  # type: ignore[arg-type]


def test_fetch_with_fake_opener_and_guards():
    seen: list[str] = []

    def ok_opener(req, timeout=10):
        seen.append(req.full_url)
        assert timeout == 7
        return FakeResponse(b'{"ok": true}')

    assert mp.fetch("https://example.invalid/prices.json", opener=ok_opener, timeout=7) == {
        "ok": True
    }
    assert seen == ["https://example.invalid/prices.json"]

    class Director:
        def open(self, req, timeout=10):
            return FakeResponse(b"[1, 2, 3]")

    assert mp.fetch("https://example.invalid/list.json", opener=Director()) == [1, 2, 3]

    # Disallowed scheme / invalid args.
    with pytest.raises(mp.PriceFetchError, match="scheme"):
        mp.fetch("file:///etc/passwd", opener=ok_opener)
    with pytest.raises(mp.PriceFetchError, match="timeout"):
        mp.fetch("https://example.invalid/x", opener=ok_opener, timeout=0)
    with pytest.raises(mp.PriceFetchError, match="max_bytes"):
        mp.fetch("https://example.invalid/x", opener=ok_opener, max_bytes=0)

    # HTTP error status.
    with pytest.raises(mp.PriceFetchError, match="HTTP 503"):
        mp.fetch(
            "https://example.invalid/err",
            opener=lambda req, timeout=10: FakeResponse(b"{}", status=503),
        )

    # Declared Content-Length over cap.
    with pytest.raises(mp.PriceFetchError, match="Content-Length"):
        mp.fetch(
            "https://example.invalid/big-header",
            opener=lambda req, timeout=10: FakeResponse(
                b"{}", headers={"Content-Length": "999"}
            ),
            max_bytes=100,
        )

    # Actual streamed body over cap (even when opener ignores read size).
    with pytest.raises(mp.PriceFetchError, match="exceeded"):
        mp.fetch(
            "https://example.invalid/big-body",
            opener=lambda req, timeout=10: FakeResponse(b"x" * 200, ignore_size=True),
            max_bytes=100,
        )

    # Network error and invalid JSON.
    def fail_net(req, timeout=10):
        raise urllib.error.URLError("offline")

    with pytest.raises(mp.PriceFetchError, match="offline"):
        mp.fetch("https://example.invalid/net", opener=fail_net)
    with pytest.raises(mp.PriceFetchError, match="invalid JSON"):
        mp.fetch(
            "https://example.invalid/bad-json",
            opener=lambda req, timeout=10: FakeResponse(b"{bad"),
        )


def test_default_cache_path_xdg_and_fallback(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("XDG_CACHE_HOME", "/tmp/custom-xdg-cache")
    assert mp.default_cache_path() == Path("/tmp/custom-xdg-cache/djbclark-ade/model-prices.json")

    monkeypatch.setenv("XDG_CACHE_HOME", "relative/path")
    fallback = mp.default_cache_path()
    assert fallback.is_absolute()
    assert fallback.parts[-2:] == ("djbclark-ade", "model-prices.json")

    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.setattr(mp.sys, "platform", "darwin")
    assert mp.default_cache_path() == Path.home() / "Library" / "Caches" / "djbclark-ade" / "model-prices.json"


def test_refresh_cache_openrouter_priority_and_partial(tmp_path: Path):
    cache_path = tmp_path / "cache.json"
    md_payload = {
        "anthropic": {"models": {"claude-opus-5-5": {"cost": {"input": 4, "output": 20}}}},
        "openrouter": {
            "models": {
                "deepseek/flash": {"cost": {"input": 0.034, "output": 0.6}},
            }
        },
    }
    or_payload = {
        "data": [
            {
                "id": "deepseek/flash",
                "pricing": {"prompt": "0.000000019", "completion": "0.000000095"},
            },
            {"id": "openrouter/auto", "pricing": {"prompt": "-1", "completion": "-1"}},
        ]
    }

    def fake_opener(req, timeout=10):
        if "models.dev" in req.full_url:
            return FakeResponse(json.dumps(md_payload).encode())
        return FakeResponse(json.dumps(or_payload).encode())

    code, report = mp.refresh_cache(cache_path, opener=fake_opener)
    assert code == mp.EXIT_OK
    assert report["rejected"] == []
    assert report["total_rows"] == 2
    assert report["sources"]["openrouter"]["malformed"] == 1
    loaded = mp.load_cache(cache_path)
    # Live OpenRouter API wins over models.dev mirror on cold cache (no spurious 6.3x reject).
    assert loaded.rows["openrouter/deepseek/flash"].output == 0.095
    assert loaded.rows["openrouter/deepseek/flash"].source == mp.SOURCE_OPENROUTER

    # Subsequent run where OpenRouter fails and Anthropic price jumps >5x: exit 1, keep both old rows.
    md_jump = {
        "anthropic": {"models": {"claude-opus-5-5": {"cost": {"input": 40, "output": 200}}}},
        "openrouter": {
            "models": {
                "deepseek/flash": {"cost": {"input": 0.034, "output": 0.6}},
            }
        },
    }

    def partial_fail_opener(req, timeout=10):
        if "models.dev" in req.full_url:
            return FakeResponse(json.dumps(md_jump).encode())
        raise urllib.error.URLError("timeout")

    code, report = mp.refresh_cache(cache_path, opener=partial_fail_opener)
    assert code == mp.EXIT_PARTIAL
    assert "openrouter" in report["failed_sources"]
    assert len(report["rejected"]) == 1
    assert report["rejected"][0]["key"] == "anthropic/claude-opus-5-5"
    reloaded = mp.load_cache(cache_path)
    assert reloaded.rows["anthropic/claude-opus-5-5"].input == 4.0
    assert reloaded.rows["openrouter/deepseek/flash"].source == mp.SOURCE_OPENROUTER
    assert reloaded.rows["openrouter/deepseek/flash"].output == 0.095

    # Both sources failing leaves cache untouched and exits 1.
    def all_fail(req, timeout=10):
        raise urllib.error.URLError("down")

    code, report = mp.refresh_cache(cache_path, opener=all_fail)
    assert code == mp.EXIT_PARTIAL
    assert report["saved"] is False
    assert mp.load_cache(cache_path).rows == reloaded.rows


def test_cli_refresh_show_lookup_and_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    cache_path = tmp_path / "cli-cache.json"
    rows = {
        "anthropic/claude-opus-5-5": _sample_row(),
    }

    def fake_refresh(path, *, max_ratio=5.0):
        assert path == cache_path
        mp.save_cache(path, rows)
        return mp.EXIT_OK, {
            "cache_path": str(path),
            "sources": {
                "models.dev": {"parsed": 1, "malformed": 0, "total": 1, "fetched_at": FIXTURE_FETCH_DATE}
            },
            "failed_sources": {},
            "saved": True,
            "save_error": None,
            "total_rows": 1,
            "rejected": [],
        }

    monkeypatch.setattr(mp, "refresh_cache", fake_refresh)
    assert mp.main(["refresh", "--cache", str(cache_path)]) == 0
    assert "parsed=1" in capsys.readouterr().out

    assert mp.main(["--cache", str(cache_path), "show"]) == 0
    show_out = capsys.readouterr().out
    assert "rows: 1" in show_out
    assert "source models.dev: rows=1" in show_out

    assert mp.main(["lookup", "Anthropic", "claude-opus-5.5", "--cache", str(cache_path)]) == 0
    assert "input=$4" in capsys.readouterr().out

    assert mp.main(["lookup", "anthropic", "unknown-model", "--cache", str(cache_path)]) == 1
    assert "not found" in capsys.readouterr().err

    assert mp.main(["refresh", "--cache", str(cache_path), "--max-ratio", "0.5"]) == 2
    with pytest.raises(SystemExit) as exc_info:
        mp.main(["bogus"])
    assert exc_info.value.code == 2

    # Symlinked cache path refuses show and lookup cleanly.
    link = tmp_path / "link.json"
    link.symlink_to(cache_path)
    assert mp.main(["show", "--cache", str(link)]) == 1
    assert mp.main(["lookup", "anthropic", "claude-opus-5-5", "--cache", str(link)]) == 1
