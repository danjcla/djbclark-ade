from __future__ import annotations

import argparse
import errno
import hashlib
import json
import math
import os
import re
import stat
import sys
import unicodedata
from collections import Counter
from pathlib import Path

# Inputs are bounded before JSON decoding, and node IDs are not emitted.
MAX_INPUT = 8 * 1024 * 1024
MAX_COLLECTED = 30_000
MAX_SELECTED = 512
MAX_NODE_ID = 512
MAX_SHOWN_MISSES = 32
MAX_PATH_LEN = 4096
MAX_JSON_DEPTH = 32
MAX_INT_DIGITS = 64
MAX_FLOAT_CHARS = 64
SCHEMA = 1
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"sha256-[0-9a-f]{64}")
STATUSES = {"passed", "failed", "error", "skipped"}
EXCLUSIONS = {"outside-mapping", "outside-family"}
IDENTITY = {
    "event", "tested_sha", "pr_head_sha", "pr_base_sha", "push_before_sha",
    "pr_number", "run_id", "run_attempt", "selector_version",
}


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_JSON_DELIM_RE = re.compile(r'\\.|"|[\[\]{}]', re.DOTALL)
_BAD_PATH_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


class EvidenceError(ValueError):
    """A safe, fixed reason code for unusable shadow evidence."""


def require(ok, reason):
    if not ok:
        raise EvidenceError(reason)


def shape(record, keys):
    require(isinstance(record, dict) and set(record) == keys, "malformed-record")


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def sha(value):
    return isinstance(value, str) and bool(SHA.fullmatch(value)) and int(value, 16) != 0


def digest(node):
    return hashlib.sha256(node.encode("utf-8")).hexdigest()


def valid_node(node):
    if not isinstance(node, str):
        return False
    # No need to expose parameters here; reject controls for unambiguous IDs.
    try:
        return 0 < len(node.encode("utf-8")) <= MAX_NODE_ID and node.isprintable()
    except UnicodeEncodeError:
        return False


def validate_path(path):
    """Validate an input or output filesystem path without resolving symlinks."""
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise EvidenceError("invalid-input-path") from exc
    require(isinstance(raw, str), "invalid-input-path")
    require(0 < len(raw) <= MAX_PATH_LEN, "invalid-input-path")
    require(not any(unicodedata.category(ch) in _BAD_PATH_CATEGORIES for ch in raw), "invalid-input-path")
    try:
        require(len(raw.encode("utf-8")) <= MAX_PATH_LEN, "invalid-input-path")
    except UnicodeEncodeError as exc:
        raise EvidenceError("invalid-input-path") from exc
    require(raw != "." and not raw.startswith("-"), "invalid-input-path")
    require(".." not in raw.replace("\\", "/").split("/"), "invalid-input-path")
    return Path(raw)


def validate_identity(identity):
    shape(identity, IDENTITY)
    event = identity["event"]
    require(event in ("pull_request", "push"), "unsupported-event")
    require(sha(identity["tested_sha"]), "invalid-tested-sha")
    require(integer(identity["run_id"], 1, 2**63 - 1), "invalid-run")
    require(integer(identity["run_attempt"], 1, 2**31 - 1), "invalid-attempt")
    v = identity["selector_version"]
    require(isinstance(v, str) and bool(VERSION.fullmatch(v)), "invalid-selector-version")
    if event == "pull_request":
        require(sha(identity["pr_head_sha"]) and sha(identity["pr_base_sha"]), "missing-comparison-base")
        require(integer(identity["pr_number"], 1, 2**31 - 1), "invalid-pr-number")
        require(identity["push_before_sha"] is None, "mixed-event-provenance")
    else:
        require(sha(identity["push_before_sha"]), "missing-comparison-base")
        require(all(identity[key] is None for key in ("pr_head_sha", "pr_base_sha", "pr_number")),
                "mixed-event-provenance")


def validate_top(record, keys):
    shape(record, keys | {"schema", "identity"})
    require(integer(record["schema"], SCHEMA, SCHEMA), "unknown-schema")
    validate_identity(record["identity"])


def compare(prediction, outcome):
    """Return an observation; unusable inputs never imply a successful match."""
    try:
        prediction_keys = {"plan", "selected", "exclusions"}
        selected_hashed = isinstance(prediction, dict) and "node_encoding" in prediction
        if selected_hashed:
            prediction_keys.add("node_encoding")
        validate_top(prediction, prediction_keys)
        outcome_keys = {"session_complete", "pytest_exit", "collected", "results"}
        hashed = isinstance(outcome, dict) and "node_encoding" in outcome
        if hashed:
            outcome_keys.add("node_encoding")
        validate_top(outcome, outcome_keys)
        require(not hashed or outcome["node_encoding"] == "sha256", "invalid-node-encoding")
        require(not selected_hashed or (hashed and prediction["node_encoding"] == "sha256"),
                "incompatible-selection-encoding")
        identity = prediction["identity"]
        require(identity == outcome["identity"], "provenance-mismatch")
        plan = prediction["plan"]
        require(plan in ("select", "full"), "invalid-plan")
        require(plan == "select", "full-plan")
        selected = prediction["selected"]
        require(isinstance(selected, list) and 0 < len(selected) <= MAX_SELECTED, "invalid-selection")
        require(all(valid_node(node) for node in selected), "invalid-node-id")
        if selected_hashed:
            require(all(bool(DIGEST.fullmatch(node)) for node in selected), "invalid-node-digest")
        selected_set = {digest(node) if hashed and not selected_hashed else node for node in selected}
        require(len(selected_set) == len(selected), "duplicate-selection")
        exclusions = prediction["exclusions"]
        require(isinstance(exclusions, dict) and set(exclusions) <= EXCLUSIONS, "invalid-exclusions")
        require(all(integer(count, 1, MAX_COLLECTED) for count in exclusions.values()), "invalid-exclusions")
        require(outcome["session_complete"] is True, "incomplete-session")
        require(integer(outcome["pytest_exit"], 0, 1), "ineligible-pytest-exit")
        collected = outcome["collected"]
        results = outcome["results"]
        require(integer(collected, 1, MAX_COLLECTED) and isinstance(results, list)
                and len(results) == collected, "incomplete-results")
        observed = {}
        for result in results:
            require(isinstance(result, list) and len(result) == 2, "malformed-outcome")
            node, status = result
            require(valid_node(node), "invalid-node-id")
            if hashed:
                require(bool(DIGEST.fullmatch(node)), "invalid-node-digest")
            require(isinstance(status, str) and status in STATUSES, "invalid-outcome")
            require(node not in observed, "duplicate-outcome")
            observed[node] = status
        require(selected_set <= observed.keys(), "selection-not-collected")
        require(sum(exclusions.values()) == collected - len(selected), "inconsistent-exclusions")
        require(collected > len(selected), "no-omitted-tests")
        require(any(observed[node] != "skipped" for node in selected_set), "selection-all-skipped")
        failed = {node for node, status in observed.items() if status in {"failed", "error"}}
        require(outcome["pytest_exit"] == int(bool(failed)), "inconsistent-pytest-exit")
        missed = failed - selected_set
        return {
            "schema": SCHEMA,
            "status": "miss" if missed else "match",
            "identity": identity.copy(),
            "counts": {
                "collected": collected, "selected": len(selected), "failed": len(failed),
                "failed_selected": len(failed & selected_set), "missed": len(missed),
            },
            "exclusions": dict(exclusions),
            "selected_sha256": sorted(node if selected_hashed else digest(node) for node in selected),
            "missed_sha256_sample": sorted(node if hashed else digest(node) for node in missed)[:MAX_SHOWN_MISSES],
        }
    except EvidenceError as exc:
        return {"schema": SCHEMA, "status": "unknown", "reason": str(exc)}


def summarize(observations):
    """Only completed PR observations count, once per submitted PR head.

    The caller must supply outputs of compare(), not JSON from an untrusted job.
    Do not turn this into an enforcement decision or a PR-side trust boundary.
    """
    heads = {}
    attempts = {}
    for observation in observations:
        if observation["status"] not in {"match", "miss"}:
            continue
        identity = observation["identity"]
        if identity["event"] != "pull_request":
            continue
        attempt = identity["run_id"], identity["run_attempt"]
        previous = attempts.setdefault(attempt, observation)
        # One run attempt cannot legitimately report two different observations
        # for this single job. Do not hide conflicting completed evidence.
        require(previous == observation, "conflicting-attempt")
        head = identity["pr_head_sha"]
        prior = heads.get(head)
        heads[head] = "miss" if observation["status"] == "miss" or prior == "miss" else "match"
    counts = Counter(heads.values())
    prs = {o["identity"]["pr_number"] for o in attempts.values()}
    return {"eligible_heads": len(heads), "distinct_prs": len(prs),
            "matched_heads": counts["match"], "heads_with_misses": counts["miss"]}


def _check_no_surrogates(value):
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            require(not _SURROGATE_RE.search(item), "invalid-json-encoding")
        elif isinstance(item, dict):
            for key, child in item.items():
                if isinstance(key, str):
                    require(not _SURROGATE_RE.search(key), "invalid-json-encoding")
                stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)


def _check_json_depth(text):
    in_string = False
    stack: list[str] = []
    for match in _JSON_DELIM_RE.finditer(text):
        tok = match.group(0)
        if in_string:
            if tok == '"':
                in_string = False
            continue
        if tok == '"':
            in_string = True
        elif tok in "{[":
            expected = "}" if tok == "{" else "]"
            stack.append(expected)
            require(len(stack) <= MAX_JSON_DEPTH, "json-too-deep")
        elif tok in "}]":
            require(bool(stack) and stack.pop() == tok, "unreadable-input")
        else:
            raise EvidenceError("unreadable-input")
    require(not in_string and not stack, "unreadable-input")


def _parse_json_int(raw):
    digits = raw[1:] if raw.startswith("-") else raw
    require(len(digits) <= MAX_INT_DIGITS, "invalid-json-number")
    return int(raw)


def _parse_json_float(raw):
    require(len(raw) <= MAX_FLOAT_CHARS, "invalid-json-number")
    value = float(raw)
    require(math.isfinite(value), "invalid-json-number")
    return value


def _reject_json_constant(_value):
    raise EvidenceError("invalid-json-number")


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        require(not _SURROGATE_RE.search(key), "invalid-json-encoding")
        require(key not in result, "duplicate-json-key")
        result[key] = value
    return result


def parse_json_bytes(data):
    """Decode bounded UTF-8 JSON with depth, duplicate-key, number, and surrogate guards."""
    require(isinstance(data, (bytes, bytearray)), "unreadable-input")
    require(len(data) <= MAX_INPUT, "oversized-input")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise EvidenceError("invalid-json-encoding") from exc
    require(not text.startswith("\ufeff"), "invalid-json-encoding")
    _check_json_depth(text)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=no_duplicate_keys,
            parse_int=_parse_json_int,
            parse_float=_parse_json_float,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise EvidenceError("json-too-deep") from exc
    _check_no_surrogates(parsed)
    return parsed


def _read_bounded_fd(fd, *, max_bytes=MAX_INPUT):
    buf = bytearray()
    while len(buf) <= max_bytes:
        to_read = min(65536, (max_bytes + 1) - len(buf))
        try:
            chunk = os.read(fd, to_read)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if not chunk:
            break
        buf.extend(chunk)
    require(len(buf) <= max_bytes, "oversized-input")
    return bytes(buf)


def read_input(path, *, max_bytes=MAX_INPUT, nofollow_parent=False):
    target = validate_path(path)
    require(type(max_bytes) is int and 0 < max_bytes <= MAX_INPUT, "invalid-input-limit")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    flags = os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0) | cloexec
    parent_fd = None
    fd = None
    try:
        if nofollow_parent:
            parent_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow | cloexec)
            fd = os.open(target.name, flags, dir_fd=parent_fd)
        else:
            fd = os.open(target, flags)
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode), "unreadable-input")
        require(st.st_nlink == 1, "unreadable-input")
        require(st.st_size <= max_bytes, "oversized-input")
        data = _read_bounded_fd(fd, max_bytes=max_bytes)
        st_after = os.fstat(fd)
        require(stat.S_ISREG(st_after.st_mode) and st_after.st_nlink == 1, "unreadable-input")
    finally:
        try:
            if fd is not None:
                os.close(fd)
        finally:
            if parent_fd is not None:
                os.close(parent_fd)
    return parse_json_bytes(data)


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        sys.stderr.write("error: invalid arguments\n")
        raise SystemExit(2)


def main():
    parser = _SafeArgumentParser(
        description="Compare two report-only CI shadow records.",
        allow_abbrev=False,
    )
    parser.add_argument("prediction", type=str)
    parser.add_argument("outcome", type=str)
    args = parser.parse_args()
    try:
        result = compare(read_input(args.prediction), read_input(args.outcome))
    except EvidenceError as exc:
        result = {"schema": SCHEMA, "status": "unknown", "reason": str(exc)}
    except (OSError, UnicodeError, ValueError, RecursionError):
        # Do not leak filenames, raw node IDs, or exception context.
        result = {"schema": SCHEMA, "status": "unknown", "reason": "unreadable-input"}
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
