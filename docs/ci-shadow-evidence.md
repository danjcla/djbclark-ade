# Selective Linux CI shadow evidence

Report-only foundation for [#1268](https://github.com/djbclark/djbclark-ade/issues/1268).
This does **not** change a workflow, the existing suite selector, or which tests
run. It does not yet collect telemetry or enable the pilot.

Run `python3 .github/scripts/pytest-shadow-evidence.py prediction.json outcome.json`.
It produces a single bounded observation: `match` (no failures outside the
prediction), `miss` (at least one), or `unknown` (not usable). An unknown
observation is not a pass. The CLI always exits zero for input problems; it
must not be used as a gate or as a test-selection command.

Both input objects have `schema: 1` and identical `identity` objects:
`event`, `tested_sha`, `pr_head_sha`, `pr_base_sha`, `push_before_sha`,
`pr_number`, `run_id`, `run_attempt`, `selector_version`. Populate
`tested_sha` from the actual checkout (`git rev-parse HEAD`), not from
the submitted head. A default PR checkout normally tests a synthetic merge
commit. The selector version is `sha256-` followed by the 64 lowercase
hexadecimal digits of its content digest. PR-specific fields are null for pushes; push-before is null for
PRs. Missing or zero comparison SHA, dispatch, and mismatched identity are
not usable. Capture observation metadata for both phases from the same
test checkout and the same run/attempt; the helper validates consistency,
not CI source provenance.

The prediction adds `plan` (`select` or `full`), `selected` (up to 512
exact collected pytest node IDs), and `exclusions` (counts by
`outside-family` or `outside-mapping`, spanning every unselected ID).
Full plans, a selection covering the entire suite, and selections where all
predicted tests were skipped do not contribute evidence. A separately reviewed selector
will have to classify the exact tree/diff, inspect both rename sides,
and fail closed to full for unknown or mixed changes. This helper
deliberately does **not** attempt to classify a changed path.

The outcome adds `session_complete` (actual producer completion marker),
`pytest_exit` (only 0 or 1 accepted), `collected` (full-suite collection
count), and `results` (one exact node ID and terminal outcome per collected
item: `[node_id, "passed"|"failed"|"error"|"skipped"]`). A test/setup error
counts as a failure. Cancelled runs, incomplete results, collection errors,
and missing records are unknown. Do not infer session completion just from
the file's existence or pytest exit code. Do not approximate exact IDs from
JUnit classname/name strings: a future collector must bind those outcomes
to exact collected node IDs and verify it handles parametrization, skipped
items, setup/teardown failures, and retries. Keep raw records private; the
comparison result contains counts/provenance and hash-only IDs/samples, not
raw parameters or test output.

The pure `summarize()` helper counts at most once per submitted PR head
across reruns and other test bases, does not count push/unknown observations,
and reports distinct PRs separately. Any recorded miss stays visible; do not
selectively discard unsuccessful observations. Conflicting completed records
for one run attempt are an error. A downstream collector must still verify
artifact provenance, identify infrastructure-only failures, measure p90
time saved, and check the minimum observation window and 100 eligible heads.
No observation may be treated as authorization to skip tests.
