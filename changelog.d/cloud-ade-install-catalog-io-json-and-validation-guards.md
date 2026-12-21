### Security

- Hardened `bin/ade_install_catalog.py` pure catalog validation with exact type checks across tables, arrays, strings, booleans, and numeric fields (rejecting subclasses, non-boolean `chosen`, wrong-typed falsy domains, and huge integers safely without `OverflowError`), full ASCII/C1/Unicode control rejection (`Cc`/`Cf`/`Cs`/`Zl`/`Zp`, including tab/LF/CR; preserving free-text `component.summary` for display-layer `_printable` sanitization and multiline TOML compatibility while still enforcing exact `str`), `..` path-segment traversal guards on `plist` and Paseo `cwd`, iterative container depth/node/cycle bounds, and `probe_summary_re` length capping (#1881)
- Added a linear O(N) idempotent diagnostic sanitizer in `bin/ade_install_catalog.py` using monotonic `_NeedleFinder` scans and wired it into `CatalogValidationError` messages so ANSI/C1/control sequences, PEM/DER blocks, auth headers, YAML block scalars, URI userinfo (raw, 1x/2x percent-encoded, and backslash-escaped), query/matrix/fragment/bare secret params, `[REDACTED]` smuggling, CLI credential flags, and known token prefixes are redacted without altering benign strings (#1881)

### Added

- Added `tests/test_ade_install_catalog.py` covering exact-type validation, control/Unicode rejection, traversal and container bounds, diagnostic sanitization, benign-string preservation, idempotence, and linear timing probes (#1881)
