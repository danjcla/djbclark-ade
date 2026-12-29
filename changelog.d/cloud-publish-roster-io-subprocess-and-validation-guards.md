### Security

- Hardened `.github/scripts/publish-roster.py` with `O_NOFOLLOW | O_NONBLOCK` regular-file verification and bounded reads for `bin/ade-roster`, strict `--root`/`HOME`/OID/env validation (including UTF-8 byte caps, Unicode `Cc`/`Cf`/`Cs`/`Zl`/`Zp` rejection, and git/Python environment sanitization with `core.fsmonitor` and `core.hooksPath` disabled), session-isolated bounded subprocess execution with explicit timeouts and pgrp-guarded `killpg` reaping, `KeyboardInterrupt` exit 130, and stderr diagnostic redaction delegated to shared `lib/ade_diag_redact.py` (#1895)
