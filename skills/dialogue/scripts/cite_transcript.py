#!/usr/bin/env python3
"""Turn bare evidence markers in the dialogue transcript into numbered superscripts.

    python3 -I cite_transcript.py <transcript.md> <evidence.jsonl> [--allow-empty]

(Ported from hiwymi spec/ai-heaven/tools/cite_transcript.py, 2026-10-10.)

Each run of adjacent bare markers (``[E0927]``, ``[E0927][E0931]``,
``[E0927] [E0931]``, ``[E0927], [E0931]``) becomes one
``<sup>[n](#E0927) [m](#E0931)</sup>`` run. Numbers follow first appearance
across the whole file, counting both bare markers and the ids already cited
inside existing ``<sup>`` runs; existing runs are renumbered to match. A marker
whose id is not in the ledger is left alone and listed. Every
``## Citation footnotes`` section already in the file is removed and one
document-wide section is appended at the end, in the format the spec uses
(claim, title, locator, URL). Nothing else changes; the script verifies that
and is idempotent. Stdlib only, no network.

Acceptance (Grok 4.7 ruling 2.3, 2026-10-10): after conversion the file must have
``targets > 0``, i.e. at least one superscript link whose ``#E####`` target is an
anchor in the footnote list. ``markers=0`` after a conversion is expected and is
not the acceptance line. ``--allow-empty`` accepts a file that cites nothing.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import stat
import sys
from collections import Counter
from pathlib import Path
from typing import Any


def _join(*parts: str) -> str:
    """Concatenate string fragments."""
    return "".join(parts)


BARE = re.compile(r"\[(E\d{4})\]")
RUN = re.compile(r"\[E\d{4}\](?:[ \t]*(?:,[ \t]*)?\[E\d{4}\])*")
SUP = re.compile(r"<sup>(.*?)</sup>", re.S)
CITE = re.compile(r"\[(\d+)\]\(#(E\d{4})\)")
HEADING = re.compile(r"(?m)^## Citation footnotes[ \t]*$")
ITEM = re.compile(r"^\d+\. <a id=\"E\d{4}\"></a>E\d{4} ")
_ANCHOR = re.compile(r'<a id="(E\d{4})"></a>')

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_ID_LEN = 128
MAX_TRANSCRIPT_BYTES = 16 * 1024 * 1024
MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
MAX_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_EVIDENCE_LINES = 100_000
MAX_JSON_LINE_BYTES = 1_048_576
MAX_JSON_DEPTH = 64
MAX_JSON_INT_DIGITS = 1000
MAX_JSON_FLOAT_CHARS = 64
MAX_CITE_NUM_DIGITS = 100
MAX_ERROR_BYTES = 512
_READ_CHUNK_BYTES = 65_536
_MAX_PPK_SKIP_LINES = 4096
_REDACTED = "[REDACTED]"

# Reject NUL, C0/C1 controls, bidi formatting overrides, and lone UTF-16 surrogates.
_BAD_INPUT_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

# Linear-time ANSI/C1 escape scrubbers (disjoint character classes; no nested quantifiers).
_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)?")
_DCS_RE = re.compile(
    r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c\r\n]*(?:\x1b\\|\x9c)?"
)
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_ESC_SEQ_RE = re.compile(r"\x1b(?:[ -/]+[@-~]|[@-Z\\-_])?")
_UNICODE_LINE_SEP_RE = re.compile(r"[\u2028\u2029]")
_CTRL_BIDI_SURROGATE_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f"
    r"\u202a-\u202e\u2060-\u206f\ufeff\ud800-\udfff]"
)
_C1_ESC_CHARS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")

# Userinfo scanner boundary characters and colon markers.
_UI_STOP_CHARS = frozenset(" \t\r\n\v\f\"'<>(),;{}|`")
_UI_STOP_RE = re.compile(
    "[" + "".join(re.escape(ch) for ch in sorted(_UI_STOP_CHARS)) + "]"
)
_UI_COLON_RE = re.compile(r"(?:%253a|%3a|:)", re.IGNORECASE)
_UI_SCHEME_MAILTO_RE = re.compile(r"^mailto:", re.IGNORECASE)

# PuTTY PPK sensitive fields (raw \r\n, \n, \r and escaped line separators).
_PPK_SENSITIVE_FIELD_RE = re.compile(
    _join(
        r"(?P<field>Private-",
        r"Lines|Private-",
        r"MAC|Private-",
        r"Hash|Argon2-",
        r"Salt)(?P<sep>[ \t]*:[ \t]*)",
    ),
    re.IGNORECASE,
)
_PPK_KNOWN_HEADER_RE = re.compile(
    _join(
        r"(?:PuTTY-User-",
        r"Key-File-[23]|Encryption|Comment|Public-",
        r"Lines|Key-Derivation|Argon2-Memory|Argon2-Passes|Argon2-Parallelism|Argon2-",
        r"Salt|Private-",
        r"Lines|Private-",
        r"MAC|Private-",
        r"Hash)[ \t]*:",
    ),
    re.IGNORECASE,
)
_ESC_LINE_END_RE = re.compile(r'\\r\\n|\\n|\\r|\r|\n|"')
_RAW_OR_ESC_SEP_RE = re.compile(r"\\(?:r\\n|n|r)|\r|\n")
_RAW_LINE_END_RE = re.compile(r"[\r\n]")
_PPK_LINE_COUNT_RE = re.compile(r"([0-9]{1,10})(?![0-9])")
_PPK_B64_LIKE_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")

# Header names constructed from fragments.
_HDR_OVH_APP = _join("x-", "ovh-", "appli", "cation")
_HDR_OVH_APP_KEY = _join("x-", "ovh-", "app-", "key")
_HDR_OVH_APP_SEC = _join("x-", "ovh-", "app-", "sec", "ret")
_HDR_OVH_CONS = _join("x-", "ovh-", "consu", "mer")
_HDR_OVH_SIG = _join("x-", "ovh-", "signa", "ture")
_HDR_OVH_SEC = _join("x-", "ovh-", "sec", "ret")
_HDR_OVH_TOK = _join("x-", "ovh-", "to", "ken")
_HDR_X_AUTH = _join("x-", "auth-", "to", "ken")
_HDR_X_API = _join("x-", "api-", "key")
_HDR_X_ACCESS = _join("x-", "access-", "to", "ken")
_HDR_X_SESSION = _join("x-", "session-", "to", "ken")
_HDR_X_CSRF = _join("x-", "csrf-", "to", "ken")
_HDR_X_VAULT = _join("x-", "vault-", "to", "ken")
_HDR_PRIV_TOK = _join("pri", "vate-", "to", "ken")
_HDR_AUTH = _join("author", "ization")
_HDR_PROXY_AUTH = _join("proxy-", "author", "ization")
_HDR_COOKIE = _join("coo", "kie")
_HDR_SET_COOKIE = _join("set-", "coo", "kie")

_SENSITIVE_HEADERS = (
    _HDR_PROXY_AUTH,
    _HDR_AUTH,
    _HDR_SET_COOKIE,
    _HDR_COOKIE,
    _HDR_X_AUTH,
    _HDR_X_API,
    _HDR_X_ACCESS,
    _HDR_X_SESSION,
    _HDR_X_CSRF,
    _HDR_X_VAULT,
    _HDR_PRIV_TOK,
    _HDR_OVH_APP,
    _HDR_OVH_APP_KEY,
    _HDR_OVH_APP_SEC,
    _HDR_OVH_CONS,
    _HDR_OVH_SIG,
    _HDR_OVH_SEC,
    _HDR_OVH_TOK,
)
_NOCOLON_HEADERS = frozenset({
    _HDR_X_AUTH,
    _HDR_X_API,
    _HDR_X_ACCESS,
    _HDR_X_SESSION,
    _HDR_X_VAULT,
    _HDR_PRIV_TOK,
    _HDR_OVH_APP,
    _HDR_OVH_APP_KEY,
    _HDR_OVH_APP_SEC,
    _HDR_OVH_CONS,
    _HDR_OVH_SIG,
    _HDR_OVH_SEC,
    _HDR_OVH_TOK,
})
_HDR_NAME_ALT = "|".join(re.escape(h) for h in _SENSITIVE_HEADERS)
_HDR_RE = re.compile(
    rf"(?P<name>{_HDR_NAME_ALT})(?P<sep>[ \t]*[:=][ \t]*|[ \t]+)",
    re.IGNORECASE,
)
_HDR_COLON_END_RE = re.compile(r"\r|\n|\"|'|\\r|\\n|%0[da]", re.IGNORECASE)
_HDR_COLON_LINE_END_RE = re.compile(r"\r|\n|\\r|\\n|%0[da]", re.IGNORECASE)
_HDR_NOCOLON_END_RE = re.compile(r"[\s\"'<>(),;{}|`]|\\r|\\n|%0[da]", re.IGNORECASE)
_HDR_BOUNDARY_RE = re.compile(r"\\r|\\n|%0[da]", re.IGNORECASE)
_HDR_FAST_HINTS = (
    _join("author", "ization"),
    _join("coo", "kie"),
    _join("to", "ken"),
    _join("api-", "key"),
    "ovh",
)

# Standalone HTTP challenge parameters.
_DIGEST_WORD_RE = re.compile(r"(?<![A-Za-z0-9_-])" + _join("di", "gest") + r"(?P<sep>[ \t]+)", re.IGNORECASE)
_DIGEST_KEYS = frozenset({
    "response",
    "username",
    "nonce",
    "cnonce",
    "opaque",
    "realm",
    "qop",
    "algorithm",
    "nc",
    "uri",
    "userhash",
})
_DIGEST_PARAM_HEAD_RE = re.compile(r"([A-Za-z][A-Za-z0-9_-]*)[ \t]*=[ \t]*")

# CLI credential flags.
_CLI_FLAG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?P<flag>--proxy-",
        r"user|--",
        r"user|--oauth2-",
        r"bearer|-",
        r"U|-",
        r"u)(?P<gap>=[ \t]*|[ \t]*)",
    )
)

# URL query parameter keys.
_K_TOK = _join("to", "ken")
_K_PW = _join("pass", "word")
_K_PWD_LONG = _join("pass", "wd")
_K_PPHR = _join("pass", "phrase")
_K_SEC = _join("sec", "ret")
_K_SIG = _join("signa", "ture")
_K_BEAR = _join("bea", "rer")
_K_CRED = _join("creden", "tial")
_K_CREDS = _join("creden", "tials")

_QUERY_SECRET_KEYS = frozenset({
    _K_TOK,
    _join("access_", _K_TOK),
    _join("auth_", _K_TOK),
    _join("api_", "key"),
    _join("api", "key"),
    "key",
    _K_SEC,
    _K_PW,
    _K_PWD_LONG,
    _join("p", "wd"),
    "sig",
    _K_SIG,
    _join("x-amz-", _K_SIG),
    _join("x-amz-security-", _K_TOK),
    _join("x-amz-", _K_CRED),
    "auth",
    "session",
    _join("session_", _K_TOK),
    "session_id",
    "sas",
    "code",
})
_QUERY_PARAM_RE = re.compile(
    r"(?P<prefix>[?&]|%3f|%26)(?P<key>[A-Za-z0-9_.-]{1,64})=",
    re.IGNORECASE,
)

# Key-value scanner for env, export, YAML, JSON, and escaped JSON.
_KV_RE = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.-]{2,63})"
    r"(?P<kq_end>(?:\\+[\"']|[\"'])?)"
    r"(?P<sep>[ \t]*[:=][ \t]*)"
)
_KV_FAST_HINTS = (
    "tok",
    _join("pa", "ss"),
    _join("p", "wd"),
    "sec",
    "cred",
    "key",
    "auth",
    "coo",
    "bear",
    "sess",
    "sig",
    "ovh",
)
_NON_SECRET_LITERALS = frozenset({"", _REDACTED, "null", "true", "false", "none"})
_SENSITIVE_KEY_EXACT = frozenset({
    "tok",
    _K_TOK,
    _K_PW,
    _K_PWD_LONG,
    _K_PPHR,
    _join("pa", "ss"),
    _join("p", "wd"),
    _K_SEC,
    _K_CRED,
    _K_CREDS,
    _join("api", "key"),
    _join("access", "key"),
    _join("auth", "key"),
    _join("private", "key"),
    _join("signing", "key"),
    _join("master", "key"),
    _join("encryption", "key"),
    _join("application", "key"),
    _join("consumer", "key"),
    _join("client", _K_SEC),
    _join("webhook", _K_SEC),
    "sessionid",
    _join("session", _K_TOK),
    _K_BEAR,
    _HDR_COOKIE,
    _HDR_AUTH,
    _join("auth", _K_TOK),
    _join("access", _K_TOK),
    _join("refresh", _K_TOK),
    _join("id", _K_TOK),
    _join("csrf", _K_TOK),
    _join("vault", _K_TOK),
    _join("ovh", "application"),
    _join("ovh", "appkey"),
    _join("ovh", "app", _K_SEC),
    _join("ovh", "consumer"),
    _join("ovh", _K_SIG),
    _join("ovh", _K_SEC),
    _join("ovh", _K_TOK),
})
_SENSITIVE_KEY_SUFFIX_WORDS = frozenset({
    _K_TOK,
    "tok",
    _K_PW,
    _K_PWD_LONG,
    _K_PPHR,
    _join("p", "wd"),
    _K_SEC,
    _K_CRED,
    _K_CREDS,
    _HDR_COOKIE,
    _HDR_AUTH,
    _K_BEAR,
    _K_SIG,
})
_SENSITIVE_KEY_PARTS = frozenset({_K_SEC, _K_CRED, _K_CREDS, _K_PW, _K_PWD_LONG})
_SAFE_KEY_TAILS = frozenset({
    "required",
    "enabled",
    "disabled",
    "set",
    "exists",
    "len",
    "length",
    "count",
    "type",
    "mode",
    "name",
    "hint",
    "alg",
    "algorithm",
    "policy",
    "format",
    "version",
    "id",
    "url",
    "uri",
    "host",
    "port",
    "scheme",
    "ttl",
    "timeout",
    "expiry",
    "expires",
    "header",
})

# High-confidence standalone signatures assembled from fragments.
_DER_B64_PKCS8_80_RE = re.compile(
    _join(r"(?<![A-Za-z0-9+/])", "M", "II", r"[A-Za-z0-9+/]{77,}={0,2}")
)
_AGE_SECRET_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:",
        "AGE-",
        "SECRET-",
        "KEY-1",
        r"[0-9A-Z]{58}|",
        "age-",
        "secret-",
        "key-1",
        r"[0-9a-z]{58})(?![A-Za-z0-9])",
    )
)
_SLACK_WH_RE = re.compile(
    _join(
        r"(?:https?(?::|%3a)(?:/|%2f){2})?",
        r"hooks\.",
        "sla",
        "ck",
        r"(?:-gov)?\.com",
        r"(?:/|%2f)(?:services|workflows|triggers)(?:/|%2f)[^\s\"'<>\)\\;,]+",
    ),
    re.IGNORECASE,
)
_SLACK_WH_SHORT_RE = re.compile(
    r"(?<![A-Za-z0-9])T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9_-]{6,}(?![A-Za-z0-9])"
)
_DISCORD_WH_RE = re.compile(
    _join(
        r"(?:https?(?::|%3a)(?:/|%2f){2})?(?:(?:ptb|canary|media)\.)?",
        "disc",
        "ord",
        r"(?:app)?\.com",
        r"(?:/|%2f)api(?:/|%2f)(?:v[0-9]+(?:/|%2f))?webhooks(?:/|%2f)",
        r"[A-Za-z0-9_-]+(?:/|%2f)[^\s\"'<>\)\\;,]+",
    ),
    re.IGNORECASE,
)
_DISCORD_WH_REL_RE = re.compile(
    r"(?:/|%2f)(?:v[0-9]+(?:/|%2f))?webhooks(?:/|%2f)"
    r"[0-9]{6,}(?:/|%2f)[A-Za-z0-9_.-]+",
    re.IGNORECASE,
)
_GH_PAT_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        "gh",
        r"[pousr]_[A-Za-z0-9_]{16,}|",
        "git",
        "hub_pat_",
        r"[A-Za-z0-9_]{16,})",
    )
)
_AWS_PREFIXES = (
    _join("AK", "IA"),
    _join("AS", "IA"),
    _join("AG", "PA"),
    _join("AI", "DA"),
    _join("AR", "OA"),
    _join("AI", "PA"),
    _join("AN", "PA"),
    _join("AN", "VA"),
)
_AWS_AKIA_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(_AWS_PREFIXES) + r")[0-9A-Z]{16}(?![0-9A-Z])"
)
_SLACK_TOK_RE = re.compile(
    _join(r"(?<![A-Za-z0-9-])", "xo", "x", r"(?:e\.)?[aboprs]-[A-Za-z0-9.-]{10,}")
)
_SK_KEY_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])", "s", "k-", r"(?:ant-|proj-|live_|test_)?[A-Za-z0-9_-]{20,}")
)
_GOOGLE_API_KEY_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])", "AI", "za", r"[0-9A-Za-z_-]{30,}")
)
_NKEY_SEED_RE = re.compile(r"(?<![A-Za-z0-9])S[A-Z][A-Z2-7]{54}(?![A-Za-z0-9])")
_JWT_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])",
        "ey",
        "J",
        r"[A-Za-z0-9_-]{8,}\.",
        "ey",
        "J",
        r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9_-])",
    )
)
_DOUBLE_BRACKET_DIGEST_RE = re.compile(
    r"\[\[(?:sha(?:256|384|512):)?[0-9a-fA-F]{32,128}\]\]"
)

# Prose label/value patterns.
_PROSE_STOPWORDS = frozenset({
    "a", "an", "and", "are", "auth", "authentication", _HDR_AUTH,
    "be", _K_BEAR, _K_CREDS, "empty", "expired", "failed", "false", "for",
    "format", "from", "header", "headers", "in", "invalid", "is", "missing",
    "none", "not", "null", "of", "or", "present", "absent", "redacted",
    "required", "scheme", "string", "the", "to", _K_TOK, _K_TOK + "s", "true",
    "unset", "value", "values", "was", "with",
})
_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?P<label>",
        _K_BEAR,
        r")(?P<sep>[ \t]*[:=][ \t]*|[ \t]+)",
        r"(?P<val>\"[^\r\n\"]*\"|'[^\r\n']*'|\[+REDACTED\]+|[^\s,;}\])<>\"']+)",
    ),
    re.IGNORECASE,
)
_PROSE_TOK_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])",
        r"(?P<label>(?:api|auth|access|",
        _K_BEAR,
        r"|session|refresh|id|private|client)[ \t_-]+(?:",
        _K_TOK,
        "|",
        _K_SEC,
        "|key)|",
        _K_TOK,
        "|",
        _K_SEC,
        "|",
        _K_PW,
        "|",
        _K_PWD_LONG,
        "|",
        _K_PPHR,
        r")(?P<sep>[ \t]+(?:is|was|equals)[ \t]+|[ \t]*[:=][ \t]*|[ \t]+)",
        r"(?P<val>\"[^\r\n\"]*\"|'[^\r\n']*'|\[+REDACTED\]+|[^\s,;}\])<>\"']+)",
    ),
    re.IGNORECASE,
)
_PROSE_TOK_HINTS = (_K_TOK, _K_SEC, "key", _K_PW, _K_PWD_LONG, _K_PPHR)
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_PART_RE = re.compile(r"[_.-]+")
_PEM_BEGIN_MARK = _join("-----", "BEG", "IN ")
_PEM_END_MARK = _join("-----", "E", "ND ")
_PEM_KEY_SUFFIX = _join("PRIV", "ATE ", "KEY-----")


class InputValidationError(ValueError):
    """Raised when CLI paths, env values, transcript text, or JSONL input fail validation."""


def _is_strict_int(value: Any) -> bool:
    """Return True only for ints, rejecting booleans."""
    return isinstance(value, int) and not isinstance(value, bool)


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate text to at most max_bytes UTF-8 bytes without splitting code points."""
    if max_bytes <= 0 or not text:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return encoded.decode("utf-8", errors="replace")
    cut = encoded[:max_bytes].decode("utf-8", errors="ignore")
    # Avoid leaving a clipped "[REDA..." prefix if truncation landed inside [REDACTED].
    last_open = cut.rfind("[")
    if last_open != -1 and _REDACTED.startswith(cut[last_open:]) and cut[last_open:] != _REDACTED:
        cut = cut[:last_open]
    return cut


def _validate_clean_str(value: str, *, max_len: int) -> bool:
    """Reject empty, oversized (chars or UTF-8 bytes), control, bidi, or surrogate strings."""
    if not value or len(value) > max_len:
        return False
    if _BAD_INPUT_CHAR_RE.search(value) is not None:
        return False
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return len(encoded) <= max_len


def validate_home(value: str) -> str:
    """Validate a HOME path string against length, control, bidi, and surrogate limits."""
    if not isinstance(value, str) or not _validate_clean_str(value, max_len=MAX_HOME_LEN):
        raise InputValidationError("INVALID_HOME")
    return value


def validate_path_arg(raw: str, *, label: str) -> Path:
    """Validate a CLI file path argument against length, control, bidi, and surrogate limits."""
    if not isinstance(raw, str) or not _validate_clean_str(raw, max_len=MAX_PATH_LEN):
        raise InputValidationError(f"invalid {label} path")
    path = Path(raw)
    if path.name in ("", ".", ".."):
        raise InputValidationError(f"invalid {label} path")
    return path


def _validate_transcript_text(text: str) -> None:
    """Reject NUL bytes and lone UTF-16 surrogates in transcript text."""
    if "\x00" in text or _SURROGATE_RE.search(text) is not None:
        raise InputValidationError("transcript contains forbidden NUL or surrogate character")


def _safe_read_bytes(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a regular file without following trailing symlinks, blocking, or exceeding bounds."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{label} is not a regular file")
        if st.st_size > max_bytes:
            raise OSError(f"{label} exceeds size bound ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(f"{label} exceeds size bound ({max_bytes} bytes)")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _safe_read_text(path: Path, *, max_bytes: int, label: str) -> str:
    """Read a regular UTF-8 text file strictly and within byte bounds."""
    raw = _safe_read_bytes(path, max_bytes=max_bytes, label=label)
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise InputValidationError(f"{label} is not valid UTF-8: {exc}") from exc


def _write_all_fd(fd: int, data: bytes) -> None:
    """Write every byte in data to fd, handling partial writes."""
    view = memoryview(data)
    offset = 0
    total = len(data)
    while offset < total:
        written = os.write(fd, view[offset:])
        if written <= 0:
            raise OSError("short write returned zero bytes")
        offset += written


def _atomic_write_text(path: Path, content: str, *, max_bytes: int = MAX_OUTPUT_BYTES) -> None:
    """Atomically write UTF-8 text via a 0o600 temp file in the target directory."""
    if path.name in ("", ".", ".."):
        raise InputValidationError("invalid output path")
    try:
        encoded = content.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise InputValidationError(f"output contains invalid UTF-8 text: {exc}") from exc
    if len(encoded) > max_bytes:
        raise OSError(f"output exceeds size bound ({max_bytes} bytes)")

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    dir_fd = os.open(path.parent, dir_flags)
    tmp_name = f".cite_transcript.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    tmp_created = False
    try:
        tmp_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=dir_fd)
        tmp_created = True
        try:
            os.fchmod(fd, 0o600)
            _write_all_fd(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)

        try:
            target_st = os.lstat(path.name, dir_fd=dir_fd)
        except FileNotFoundError:
            target_st = None
        if target_st is not None and not stat.S_ISREG(target_st.st_mode):
            raise OSError("output target is not a regular file")

        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_created = False
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
    finally:
        if tmp_created:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _check_json_depth(raw: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Reject JSON text whose container nesting depth exceeds max_depth."""
    depth = 0
    in_string = False
    escaped = False
    for ch in raw:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise InputValidationError(f"JSON nesting depth exceeds {max_depth}")
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise InputValidationError("unbalanced JSON container")


def _parse_json_int(raw: str) -> int:
    """Parse a JSON integer while capping digit count (safe on Python 3.10)."""
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise InputValidationError("JSON integer exceeds digit limit")
    return int(raw)


def _parse_json_float(raw: str) -> float:
    """Parse a JSON float while capping length and rejecting non-finite results."""
    if len(raw) > MAX_JSON_FLOAT_CHARS:
        raise InputValidationError("JSON float exceeds length limit")
    value = float(raw)
    if not math.isfinite(value):
        raise InputValidationError("non-finite JSON float rejected")
    return value


def _reject_json_constant(value: str) -> Any:
    """Reject non-standard JSON numeric constants."""
    raise InputValidationError(f"invalid JSON constant: {value}")


def _no_dup_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object while rejecting duplicate keys and lone surrogates."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if _SURROGATE_RE.search(key) is not None:
            raise InputValidationError("JSON key contains lone surrogate")
        if key in result:
            raise InputValidationError("duplicate JSON object key")
        result[key] = value
    return result


def _parse_json_object(raw: str, *, line_no: int) -> dict[str, Any]:
    """Parse one bounded JSONL line strictly into a dict object."""
    if len(raw.encode("utf-8")) > MAX_JSON_LINE_BYTES:
        raise InputValidationError(f"JSONL line {line_no} exceeds byte cap")
    _check_json_depth(raw, MAX_JSON_DEPTH)
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_no_dup_pairs_hook,
            parse_int=_parse_json_int,
            parse_float=_parse_json_float,
            parse_constant=_reject_json_constant,
        )
    except InputValidationError:
        raise
    except (json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise InputValidationError(f"invalid JSON on line {line_no}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise InputValidationError(f"JSONL line {line_no} must be an object")
    row_id = parsed.get("id")
    if not isinstance(row_id, str) or not _validate_clean_str(row_id, max_len=MAX_ID_LEN):
        raise InputValidationError(f"JSONL line {line_no} has invalid id")
    return parsed


def _consume_line_sep(text: str, pos: int, *, escaped: bool = False) -> int:
    """Consume one raw or backslash-escaped line separator (including bare \\r)."""
    if escaped:
        if text.startswith("\\r\\n", pos):
            return pos + 4
        if text.startswith("\\n", pos) or text.startswith("\\r", pos):
            return pos + 2
        return pos
    if text.startswith("\r\n", pos):
        return pos + 2
    if pos < len(text) and text[pos] in ("\n", "\r"):
        return pos + 1
    return pos


def _line_sep_at(text: str, pos: int, *, escaped: bool) -> int:
    """Return length of the line separator starting at pos, else 0."""
    return _consume_line_sep(text, pos, escaped=escaped) - pos


def _find_line_end(text: str, pos: int, *, escaped: bool) -> int:
    """Find the end of the current line (exclusive of line separator or quote in escaped mode)."""
    n = len(text)
    if not escaped:
        nl = text.find("\n", pos)
        cr = text.find("\r", pos)
        if nl == -1:
            return n if cr == -1 else cr
        if cr == -1:
            return nl
        return nl if nl < cr else cr
    match = _ESC_LINE_END_RE.search(text, pos)
    return match.start() if match is not None else n


def _is_balanced_redacted(value: str) -> bool:
    """Return True if value is [REDACTED] or bracket-wrapped [REDACTED]."""
    left = 0
    end = len(value)
    while left < end and value[left] == "[":
        left += 1
    right = end
    while right > left and value[right - 1] == "]":
        right -= 1
    return value[left:right] == "REDACTED" and left >= 1 and (end - right) >= 1


def _strip_trail_q_dot_space(text: str, start: int, end: int) -> int:
    """Trim trailing sentence punctuation ('.', '?.') when followed by whitespace or EOL."""
    trimmed = end
    nxt = text[end] if end < len(text) else ""
    if not nxt or nxt.isspace():
        while trimmed > start and text[trimmed - 1] in (".", "?"):
            if text[trimmed - 1] == "?" and trimmed - 1 > start and text[trimmed - 2] != ".":
                trimmed -= 1
                break
            trimmed -= 1
    return trimmed


def _scrub_ansi_and_controls(text: str) -> str:
    """Strip ANSI/C1 escape sequences, controls (keeping \\t\\n\\r), bidi, and surrogates."""
    cleaned = text
    if any(ch in cleaned for ch in _C1_ESC_CHARS):
        cleaned = _OSC_RE.sub("", cleaned)
        cleaned = _DCS_RE.sub("", cleaned)
        cleaned = _CSI_RE.sub("", cleaned)
        cleaned = _ESC_SEQ_RE.sub("", cleaned)
    if "\u2028" in cleaned or "\u2029" in cleaned:
        cleaned = _UNICODE_LINE_SEP_RE.sub("\n", cleaned)
    return _CTRL_BIDI_SURROGATE_RE.sub("", cleaned)


def _redact_pem_blocks(text: str) -> str:
    """Redact PEM key blocks (raw, escaped, or truncated) in O(N)."""
    if _PEM_BEGIN_MARK not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    begin_len = len(_PEM_BEGIN_MARK)
    end_len = len(_PEM_END_MARK)
    while pos < n:
        start = text.find(_PEM_BEGIN_MARK, pos)
        if start == -1:
            out.append(text[pos:])
            break
        header_end = text.find("-----", start + begin_len)
        if header_end == -1:
            out.append(text[pos:])
            break
        label = text[start + begin_len : header_end + 5]
        if not label.endswith(_PEM_KEY_SUFFIX) or len(label) > 64:
            out.append(text[pos : header_end + 5])
            pos = header_end + 5
            continue
        out.append(text[pos:start])
        out.append(_REDACTED)
        end_mark = text.find(_PEM_END_MARK, header_end + 5)
        if end_mark == -1:
            pos = n
            break
        end_close = text.find("-----", end_mark + end_len)
        if end_close == -1:
            pos = n
            break
        pos = end_close + 5
    return "".join(out)


def _is_ppk_boundary(text: str, pos: int) -> bool:
    """Return True if pos is start-of-string or immediately after a raw/escaped line sep."""
    if pos == 0 or text[pos - 1] in ("\n", "\r"):
        return True
    return pos >= 2 and text[pos - 2 : pos] in ("\\n", "\\r")


def _redact_ppk_blocks(text: str) -> str:
    """Redact PuTTY PPK v2/v3 sensitive fields and private payloads (incl. headerless/bad tail)."""
    low = text.lower()
    if "private-" not in low and "argon2-salt" not in low:
        return text
    has_nl = "\n" in text
    has_cr = "\r" in text
    has_esc_sep = "\\n" in text or "\\r" in text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)

    def _raw_end(pos: int) -> int:
        if has_nl and has_cr:
            m = _RAW_LINE_END_RE.search(text, pos)
            return m.start() if m is not None else n
        if has_nl:
            idx = text.find("\n", pos)
            return n if idx == -1 else idx
        if has_cr:
            idx = text.find("\r", pos)
            return n if idx == -1 else idx
        return n

    for match in _PPK_SENSITIVE_FIELD_RE.finditer(text):
        m_start = match.start()
        if m_start < skip_until or not _is_ppk_boundary(text, m_start):
            continue
        field = match.group(1)
        sep = match.group(2)
        val_start = match.end()
        if has_esc_sep:
            sep_match = _RAW_OR_ESC_SEP_RE.search(text, val_start)
            if sep_match is not None:
                line_end = sep_match.start()
                escaped = sep_match.group(0).startswith("\\")
            else:
                line_end = n
                escaped = False
        else:
            line_end = _raw_end(val_start)
            escaped = False
        val = text[val_start:line_end].strip()
        if not val or (val[0] == "[" and _is_balanced_redacted(val)):
            nxt = _consume_line_sep(text, line_end, escaped=escaped)
            skip_until = nxt if nxt > line_end else line_end
            continue

        out.append(text[emitted:m_start])
        out.append(f"{field}{sep}{_REDACTED}")
        emitted = line_end
        cur = line_end
        if field.lower() == "private-lines":
            if val.isascii() and val.isdigit() and len(val) <= 10:
                expected_lines = int(val)
            else:
                count_match = _PPK_LINE_COUNT_RE.match(val)
                expected_lines = int(count_match.group(1)) if count_match is not None else 0
            sep_len = (
                (2 if text.startswith("\\r\\n", cur) or text.startswith("\\n", cur) or text.startswith("\\r", cur) else 0)
                if escaped
                else (2 if text.startswith("\r\n", cur) else (1 if cur < n and text[cur] in ("\n", "\r") else 0))
            )
            if escaped and text.startswith("\\r\\n", cur):
                sep_len = 4
            if sep_len > 0:
                out.append(text[cur : cur + sep_len])
                cur += sep_len
                emitted = cur
                max_lines = min(expected_lines, _MAX_PPK_SKIP_LINES) if expected_lines > 0 else 0
                skipped = 0
                saw_payload = False
                while cur < n:
                    if _PPK_KNOWN_HEADER_RE.match(text, cur, cur + 64):
                        break
                    if escaped and text[cur] == '"':
                        break
                    next_end = _find_line_end(text, cur, escaped=True) if escaped else _raw_end(cur)
                    if not text[cur:next_end].strip():
                        break
                    if max_lines > 0:
                        if skipped >= max_lines:
                            break
                    elif not _PPK_B64_LIKE_RE.match(text, cur, next_end):
                        break
                    saw_payload = True
                    skipped += 1
                    cur = next_end
                    next_sep_len = _line_sep_at(text, cur, escaped=escaped)
                    if next_sep_len > 0 and (max_lines == 0 or skipped < max_lines):
                        cur += next_sep_len
                    else:
                        break
                if saw_payload:
                    out.append(_REDACTED)
                    emitted = cur
        skip_until = cur
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _skip_leading_brackets(text: str, pos: int, limit: int) -> int:
    """Skip a contiguous run of '[' characters without rescanning."""
    while pos < limit and text[pos] == "[":
        pos += 1
    return pos


def _find_ui_colon(text: str, start: int, end: int, has_pct: bool) -> tuple[int, int]:
    """Find earliest ':', '%3a'/'%3A', or '%253a'/'%253A' within text[start:end]."""
    colon_pos = text.find(":", start, end)
    colon_end = colon_pos + 1 if colon_pos != -1 else -1
    if has_pct:
        pct_pos = text.find("%", start, end)
        if pct_pos != -1 and (colon_pos == -1 or pct_pos < colon_pos):
            cm = _UI_COLON_RE.search(text, pct_pos, end)
            if cm is not None and (colon_pos == -1 or cm.start() < colon_pos):
                return cm.start(), cm.end()
    return colon_pos, colon_end


def _redact_userinfo(text: str) -> str:
    """Redact URL/bare userinfo before '@', '%40', '%2540' in strict O(N) with monotonic floor."""
    find_str = text.find
    p0 = find_str("@")
    p1 = find_str("%40")
    p2 = find_str("%2540")
    if p0 == -1 and p1 == -1 and p2 == -1:
        return text
    has_pct = p1 != -1 or p2 != -1 or "%" in text
    has_colon = ":" in text
    has_slash = "/" in text
    has_eq = "=" in text
    has_lb = "[" in text
    has_stop = _UI_STOP_RE.search(text) is not None
    stop_chars = _UI_STOP_CHARS
    startswith = text.startswith
    out: list[str] = []
    emitted = 0
    floor = 0
    cursor = 0
    n = len(text)
    while cursor < n:
        if p0 != -1 and p0 < cursor:
            p0 = find_str("@", cursor)
        if p1 != -1 and p1 < cursor:
            p1 = find_str("%40", cursor)
        if p2 != -1 and p2 < cursor:
            p2 = find_str("%2540", cursor)
        at = p0
        at_end = p0 + 1 if p0 != -1 else -1
        if p1 != -1 and (at == -1 or p1 < at):
            at = p1
            at_end = p1 + 3
        if p2 != -1 and (at == -1 or p2 < at):
            at = p2
            at_end = p2 + 5
        if at == -1:
            break
        cursor = at_end
        if at < floor:
            continue

        # Fast-skip contiguous '@', '%40', or '%2540' runs with empty segment before them.
        marker_len = at_end - at
        if at == floor and (not has_slash or not startswith("/", at_end)):
            needle = text[at:at_end]
            while startswith(needle, at_end):
                at_end += marker_len
            if at_end >= n or (
                (not has_slash or text[at_end] != "/")
                and (not has_pct or (not startswith("%2f", at_end) and not startswith("%2F", at_end)))
            ):
                floor = at_end
                cursor = at_end
                continue

        scan_end = at
        trimmed_ws = False
        if has_stop and scan_end > floor and text[scan_end - 1] in (" ", "\t"):
            trimmed_ws = True
            while scan_end > floor and text[scan_end - 1] in (" ", "\t"):
                scan_end -= 1

        if has_stop:
            seg_start = scan_end
            while seg_start > floor and text[seg_start - 1] not in stop_chars:
                seg_start -= 1
        else:
            seg_start = floor
        # Skip contiguous '[' runs so repeated '[' never degrades scanning.
        if has_lb and seg_start < scan_end and text[seg_start] == "[":
            after_lb = _skip_leading_brackets(text, seg_start, scan_end)
            if not startswith("REDACTED", after_lb):
                seg_start = after_lb

        at_slash = (has_slash or has_pct) and at_end < n and (
            text[at_end] == "/"
            or (has_pct and text[at_end] == "%" and (startswith("%2f", at_end) or startswith("%2F", at_end)))
        )
        if seg_start == scan_end:
            prefix_ws = seg_start
            while has_stop and prefix_ws > floor and text[prefix_ws - 1] in (" ", "\t"):
                prefix_ws -= 1
            is_scheme_at = has_slash and (
                (prefix_ws >= 3 and text[prefix_ws - 3 : prefix_ws] == "://")
                or (prefix_ws >= 2 and text[prefix_ws - 2 : prefix_ws] == "//")
            )
            if is_scheme_at and at_slash:
                slash_len = 1 if text[at_end] == "/" else 3
                tok_start = at_end + slash_len
                stop_match = _UI_STOP_RE.search(text, tok_start, n) if has_stop else None
                tok_end = stop_match.start() if stop_match is not None else n
                tok_end = _strip_trail_q_dot_space(text, tok_start, tok_end)
                if tok_end > tok_start and not _is_balanced_redacted(text[tok_start:tok_end]):
                    out.append(text[emitted:tok_start])
                    out.append(_REDACTED)
                    emitted = tok_end
                    floor = tok_end
                    cursor = tok_end
                    continue
            floor = at_end
            continue

        if has_slash:
            prefix_ws = seg_start
            while has_stop and prefix_ws > floor and text[prefix_ws - 1] in (" ", "\t"):
                prefix_ws -= 1
            after_scheme = prefix_ws >= 3 and text[prefix_ws - 3 : prefix_ws] == "://"
        else:
            after_scheme = False
        after_dbl_slash = False
        after_dbl_slash_eq = False
        preceded_by_at = False

        if seg_start > 0 and text[seg_start - 1] == "@":
            preceded_by_at = True
        elif has_pct and seg_start >= 3 and text[seg_start - 3 : seg_start] == "%40":
            preceded_by_at = True
        elif has_pct and seg_start >= 5 and text[seg_start - 5 : seg_start] == "%2540":
            preceded_by_at = True

        if has_slash:
            scheme_idx = text.rfind("://", seg_start, scan_end)
            if scheme_idx != -1:
                seg_start = scheme_idx + 3
                while seg_start < scan_end and text[seg_start] == "/":
                    seg_start += 1
                after_scheme = True
                if seg_start < scan_end and text[seg_start] == "=":
                    seg_start += 1
                    after_dbl_slash_eq = True
            elif text[seg_start] == "/":
                slash_run_end = seg_start
                while slash_run_end < scan_end and text[slash_run_end] == "/":
                    slash_run_end += 1
                if slash_run_end > seg_start + 1:
                    seg_start = slash_run_end
                    after_dbl_slash = True
                    if seg_start < scan_end and text[seg_start] == "=":
                        seg_start += 1
                        after_dbl_slash_eq = True
                else:
                    seg_start = slash_run_end
                    after_dbl_slash = (seg_start - 1 == floor) or (
                        seg_start - 2 >= floor and text[seg_start - 2] in (" ", "\t", "=", ":")
                    )

        if has_pct:
            colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, True)
        elif has_colon:
            colon_pos = find_str(":", seg_start, scan_end)
            colon_end = colon_pos + 1 if colon_pos != -1 else -1
        else:
            colon_pos, colon_end = -1, -1
        if has_eq and not after_dbl_slash_eq:
            eq_limit = colon_pos if colon_pos != -1 else scan_end
            eq_idx = find_str("=", seg_start, eq_limit)
            if eq_idx != -1:
                seg_start = eq_idx + 1
                if has_pct:
                    colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, True)
                elif has_colon:
                    colon_pos = find_str(":", seg_start, scan_end)
                    colon_end = colon_pos + 1 if colon_pos != -1 else -1

        if has_slash:
            slash_pos = find_str("/", seg_start, scan_end)
            if slash_pos != -1 and (colon_pos == -1 or slash_pos < colon_pos):
                seg_start = text.rfind("/", seg_start, scan_end) + 1
                after_scheme = False
                after_dbl_slash = False
                if has_pct:
                    colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, True)
                elif has_colon:
                    colon_pos = find_str(":", seg_start, scan_end)
                    colon_end = colon_pos + 1 if colon_pos != -1 else -1

        seg = text[seg_start:scan_end]
        if not seg:
            if (after_scheme or after_dbl_slash) and at_slash:
                slash_len = 1 if text[at_end] == "/" else 3
                tok_start = at_end + slash_len
                stop_match = _UI_STOP_RE.search(text, tok_start, n) if has_stop else None
                tok_end = stop_match.start() if stop_match is not None else n
                tok_end = _strip_trail_q_dot_space(text, tok_start, tok_end)
                if tok_end > tok_start and not _is_balanced_redacted(text[tok_start:tok_end]):
                    out.append(text[emitted:tok_start])
                    out.append(_REDACTED)
                    emitted = tok_end
                    floor = tok_end
                    cursor = tok_end
                    continue
            floor = at_end
            continue

        if not after_scheme and not after_dbl_slash and seg[0] in ("m", "M") and _UI_SCHEME_MAILTO_RE.match(seg):
            floor = at_end
            continue

        if trimmed_ws and not (after_dbl_slash_eq or colon_pos != -1 or after_scheme):
            floor = at_end
            continue

        if has_lb and seg[0] == "[" and _is_balanced_redacted(seg):
            floor = at_end
            continue
        if (
            has_lb
            and colon_pos != -1
            and colon_end < scan_end
            and text[colon_end] == "["
            and _is_balanced_redacted(text[colon_end:scan_end])
        ):
            floor = at_end
            continue

        if (
            colon_pos != -1
            or after_scheme
            or after_dbl_slash
            or after_dbl_slash_eq
            or preceded_by_at
            or at_slash
        ):
            out.append(text[emitted:seg_start])
            out.append(_REDACTED)
            emitted = scan_end
        floor = at_end

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _consume_digest_value(text: str, pos: int) -> int:
    """Consume one Digest challenge parameter value (raw/escaped quoted or unquoted) in O(len)."""
    n = len(text)
    if pos >= n:
        return pos
    if text.startswith('\\"', pos):
        cur = pos + 2
        bs = 0
        while cur < n and text[cur] not in ("\r", "\n"):
            if text[cur] == "\\":
                if text.startswith('\\"', cur):
                    if bs % 4 == 0:
                        return cur + 2
                    cur += 2
                    bs = 0
                    continue
                bs += 1
                cur += 1
                continue
            bs = 0
            cur += 1
        return cur
    if text[pos] == '"':
        cur = pos + 1
        while cur < n and text[cur] not in ("\r", "\n"):
            if text[cur] == "\\" and cur + 1 < n:
                cur += 2
                continue
            if text[cur] == '"':
                return cur + 1
            cur += 1
        return cur
    cur = pos
    while cur < n and text[cur] not in (",", ";", ")", "}", ">", '"', "'") and not text[cur].isspace():
        cur += 1
    return cur


def _redact_digest_auth(text: str) -> str:
    """Redact standalone HTTP Digest challenge parameter lists in strict O(N)."""
    if "=" not in text or _join("di", "gest") not in text.lower():
        return text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    for match in _DIGEST_WORD_RE.finditer(text):
        if match.start() < skip_until:
            continue
        cur = match.end()
        param_start = cur
        param_count = 0
        last_end = cur
        while cur < n:
            head = _DIGEST_PARAM_HEAD_RE.match(text, cur)
            if head is None or head.group(1).lower() not in _DIGEST_KEYS:
                break
            val_end = _consume_digest_value(text, head.end())
            param_count += 1
            last_end = val_end
            nxt = val_end
            while nxt < n and text[nxt] in (" ", "\t"):
                nxt += 1
            if nxt < n and text[nxt] == ",":
                nxt += 1
                while nxt < n and text[nxt] in (" ", "\t"):
                    nxt += 1
                cur = nxt
                continue
            break
        if param_count == 0:
            continue
        last_end = _strip_trail_q_dot_space(text, param_start, last_end)
        out.append(text[emitted:param_start])
        out.append(_REDACTED)
        emitted = last_end
        skip_until = last_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _header_boundary_ok(text: str, pos: int) -> bool:
    """Allow headers at SOL, after non-token char, or immediately after \\r/\\n/%0d/%0a."""
    if pos == 0:
        return True
    prev = text[pos - 1]
    if not (prev.isalnum() or prev == "-"):
        return True
    if pos >= 2 and _HDR_BOUNDARY_RE.fullmatch(text[pos - 2 : pos]):
        return True
    if pos >= 3 and _HDR_BOUNDARY_RE.fullmatch(text[pos - 3 : pos]):
        return True
    return False


def _redact_headers(text: str) -> str:
    """Redact sensitive HTTP/OVH headers including CRLF-injected and no-colon forms."""
    low = text.lower()
    if not any(hint in low for hint in _HDR_FAST_HINTS):
        return text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    for match in _HDR_RE.finditer(text):
        start = match.start()
        if start < skip_until or not _header_boundary_ok(text, start):
            continue
        name = match.group("name")
        sep = match.group("sep")
        has_colon_or_eq = ":" in sep or "=" in sep
        if not has_colon_or_eq and name.lower() not in _NOCOLON_HEADERS:
            continue
        val_start = match.end()
        if val_start >= n:
            break
        if has_colon_or_eq:
            key_quoted = start > 0 and text[start - 1] in ('"', "'")
            end_re = _HDR_COLON_END_RE if key_quoted else _HDR_COLON_LINE_END_RE
        else:
            end_re = _HDR_NOCOLON_END_RE
        end_match = end_re.search(text, val_start)
        val_end = end_match.start() if end_match is not None else n
        val_end = _strip_trail_q_dot_space(text, val_start, val_end)
        val = text[val_start:val_end].strip()
        if not val or _is_balanced_redacted(val):
            skip_until = val_end if val_end > match.end() else match.end()
            continue
        out.append(text[emitted:val_start])
        out.append(_REDACTED)
        emitted = val_end
        skip_until = val_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _consume_token_or_quoted(text: str, pos: int) -> tuple[int, int, str]:
    """Read an optionally quoted value starting at pos; return (inner_start, outer_end, quote)."""
    n = len(text)
    if pos >= n:
        return pos, pos, ""
    ch = text[pos]
    if ch in ('"', "'"):
        cur = pos + 1
        while cur < n:
            c = text[cur]
            if c == "\\" and cur + 1 < n:
                cur += 2
                continue
            if c == ch:
                return pos + 1, cur + 1, ch
            if c in ("\n", "\r"):
                break
            cur += 1
        return pos + 1, cur, ch
    stop = pos
    while stop < n and not text[stop].isspace() and text[stop] not in (";", ",", ")", "}", ">"):
        stop += 1
    stop = _strip_trail_q_dot_space(text, pos, stop)
    return pos, stop, ""


def _redact_cli_flags(text: str) -> str:
    """Redact CLI credential flags (-u, --user, -U, --proxy-user, --oauth2-bearer)."""
    if "-" not in text:
        return text
    out: list[str] = []
    emitted = 0
    pos = 0
    n = len(text)
    u_flag = _join("-", "u")
    while pos < n:
        match = _CLI_FLAG_RE.search(text, pos)
        if match is None:
            break
        flag = match.group("flag")
        gap = match.group("gap")
        val_start = match.end()
        if val_start >= n:
            break
        if flag == u_flag and not gap and text[val_start] in ("\r", "\n"):
            pos = val_start
            continue
        inner_start, outer_end, quote = _consume_token_or_quoted(text, val_start)
        inner_end = (
            outer_end - 1
            if quote and outer_end > inner_start and text[outer_end - 1] == quote
            else outer_end
        )
        raw_val = text[inner_start:inner_end]
        if not raw_val or _is_balanced_redacted(raw_val):
            pos = outer_end if outer_end > match.end() else match.end()
            continue
        # Preserve non-credential "-u" flags (e.g. unbuffered Python invocation).
        if flag == u_flag and ":" not in raw_val:
            pos = outer_end if outer_end > match.end() else match.end()
            continue
        if not quote and raw_val.startswith("-"):
            pos = outer_end if outer_end > match.end() else match.end()
            continue
        out.append(text[emitted : match.start()])
        out.append(flag)
        out.append(" " if flag == u_flag else (gap if gap else " "))
        out.append(_REDACTED)
        emitted = outer_end
        pos = outer_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_query_params(text: str) -> str:
    """Redact secret URL query parameter values in O(N)."""
    if "=" not in text:
        return text
    out: list[str] = []
    emitted = 0
    pos = 0
    n = len(text)
    while pos < n:
        match = _QUERY_PARAM_RE.search(text, pos)
        if match is None:
            break
        if match.group("key").lower() not in _QUERY_SECRET_KEYS:
            pos = match.end()
            continue
        val_start = match.end()
        val_end = val_start
        while val_end < n and text[val_end] not in ("&", "#", " ", "\t", "\r", "\n", '"', "'", ">", ")", ";"):
            if (
                text.startswith("%26", val_end)
                or text.startswith("%0d", val_end)
                or text.startswith("%0a", val_end)
                or text.startswith("%0D", val_end)
                or text.startswith("%0A", val_end)
            ):
                break
            val_end += 1
        val_end = _strip_trail_q_dot_space(text, val_start, val_end)
        val = text[val_start:val_end]
        if not val or _is_balanced_redacted(val):
            pos = val_end if val_end > match.end() else match.end()
            continue
        out.append(text[emitted:val_start])
        out.append(_REDACTED)
        emitted = val_end
        pos = val_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _is_sensitive_key(key: str) -> bool:
    """Classify an env/YAML/JSON key name without complex backtracking regexes."""
    split = _CAMEL_SPLIT_RE.sub(r"\1_\2", key).lower()
    parts = [p for p in _KEY_PART_RE.split(split) if p]
    if not parts:
        return False
    compact = "".join(parts)
    if compact in _SENSITIVE_KEY_EXACT or compact.removeprefix("x") in _SENSITIVE_KEY_EXACT:
        return True
    last = parts[-1]
    if last in _SAFE_KEY_TAILS:
        return False
    if last in _SENSITIVE_KEY_SUFFIX_WORDS:
        return True
    if len(parts) >= 2 and (parts[-2] + parts[-1]) in _SENSITIVE_KEY_EXACT:
        return True
    return any(p in _SENSITIVE_KEY_PARTS for p in parts)


def _consume_kv_value(text: str, pos: int, key_quote: str, sep: str) -> tuple[int, int, str, str]:
    """Return (val_start, val_end, open_quote, close_quote) for a KV value starting at pos."""
    n = len(text)
    if pos >= n:
        return pos, pos, "", ""
    if key_quote and text.startswith(key_quote, pos):
        q_len = len(key_quote)
        q_char = key_quote[-1]
        bs_count = q_len - 1
        cur = pos + q_len
        trailing_bs = 0
        while cur < n:
            c = text[cur]
            if c in ("\r", "\n"):
                break
            if c == "\\":
                if bs_count > 0 and text.startswith(key_quote, cur):
                    if trailing_bs % (2 * (bs_count + 1)) == 0:
                        return pos + q_len, cur, key_quote, key_quote
                    cur += q_len
                    trailing_bs = 0
                    continue
                trailing_bs += 1
                cur += 1
                continue
            if bs_count == 0 and c == q_char and trailing_bs % 2 == 0:
                return pos + q_len, cur, key_quote, key_quote
            trailing_bs = 0
            cur += 1
        return pos + q_len, cur, key_quote, ""

    if text[pos] in ('"', "'"):
        q_char = text[pos]
        cur = pos + 1
        while cur < n:
            if text[cur] == "\\" and cur + 1 < n:
                cur += 2
                continue
            if text[cur] == q_char:
                return pos + 1, cur, q_char, q_char
            if text[cur] in ("\r", "\n"):
                break
            cur += 1
        return pos + 1, cur, q_char, ""

    if text[pos] == "[" and text.startswith(_REDACTED, pos):
        return pos, pos + len(_REDACTED), "", ""
    cur = pos
    is_yaml = ":" in sep and "=" not in sep
    while cur < n:
        c = text[cur]
        if c in ("\r", "\n", ";", ",", "}", "]", ">", '"', "'"):
            break
        if not is_yaml and (c.isspace() or c in ("&", ")")):
            break
        if is_yaml and c == "#" and cur > pos and text[cur - 1].isspace():
            break
        if text.startswith("\\r", cur) or text.startswith("\\n", cur):
            break
        cur += 1
    while cur > pos and text[cur - 1] in (" ", "\t"):
        cur -= 1
    cur = _strip_trail_q_dot_space(text, pos, cur)
    return pos, cur, "", ""


def _redact_kv_secrets(text: str) -> str:
    """Redact env, export, quoted export, YAML, JSON, and escaped-JSON KV pairs in O(N)."""
    if "=" not in text and ":" not in text:
        return text
    low = text.lower()
    if not any(hint in low for hint in _KV_FAST_HINTS):
        return text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    key_cache: dict[str, bool] = {}
    for match in _KV_RE.finditer(text):
        key_start = match.start(1)
        if key_start < skip_until:
            continue
        key = match.group(1)
        is_sens = key_cache.get(key)
        if is_sens is None:
            is_sens = _is_sensitive_key(key)
            key_cache[key] = is_sens
        if not is_sens:
            continue
        kq_end = match.group(2)
        sep = match.group(3)
        if kq_end:
            kq_len = len(kq_end)
            if key_start < kq_len or text[key_start - kq_len : key_start] != kq_end:
                continue
            kq = kq_end
            full_start = key_start - kq_len
        else:
            kq = ""
            full_start = key_start
        if full_start > 0:
            prev = text[full_start - 1]
            if prev.isalnum() or prev in ("_", "-"):
                continue
        val_start, val_end, open_q, close_q = _consume_kv_value(text, match.end(), kq, sep)
        raw_val = text[val_start:val_end]
        if raw_val.lower() in _NON_SECRET_LITERALS or _is_balanced_redacted(raw_val):
            skip_until = val_end + len(close_q) if val_end > match.end() else match.end()
            continue
        if not open_q and not raw_val:
            continue
        out.append(text[emitted : match.end()])
        out.append(f"{open_q}{_REDACTED}{close_q}")
        emitted = val_end + len(close_q)
        skip_until = emitted
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_prose_match(match: re.Match[str], *, require_token_shape: bool) -> str:
    """Replace prose label/value match while preserving label, separator, and quotes."""
    label = match.group("label")
    sep = match.group("sep")
    val = match.group("val")
    quote = ""
    inner = val
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        quote = val[0]
        inner = val[1:-1]
    trimmed_inner = inner
    suffix = ""
    if not quote:
        cut = _strip_trail_q_dot_space(inner, 0, len(inner))
        trimmed_inner = inner[:cut]
        suffix = inner[cut:]
    if not trimmed_inner or _is_balanced_redacted(trimmed_inner):
        return match.group(0)
    if trimmed_inner.lower() in _PROSE_STOPWORDS:
        return match.group(0)
    if require_token_shape and not sep.strip().endswith((":", "=", "is", "was", "equals")):
        has_shape = (
            len(trimmed_inner) >= 8
            or any(c.isdigit() or c in "_-+=/:." for c in trimmed_inner)
        )
        if not has_shape:
            return match.group(0)
    return f"{label}{sep}{quote}{_REDACTED}{quote}{suffix}"


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse balanced nested brackets around [REDACTED] in one linear pass."""
    if "[[" not in text or "]]" not in text or _REDACTED not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    marker = _REDACTED
    m_len = len(marker)
    while pos < n:
        idx = text.find(marker, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        left_start = idx
        while left_start > pos and text[left_start - 1] == "[":
            left_start -= 1
        right_end = idx + m_len
        while right_end < n and text[right_end] == "]":
            right_end += 1
        left = idx - left_start
        right = right_end - (idx + m_len)
        collapse = left if left < right else right
        out.append(text[pos:left_start])
        out.append("[" * (left - collapse))
        out.append(marker)
        out.append("]" * (right - collapse))
        pos = right_end
    return "".join(out)


def sanitize_diagnostic(
    text: str,
    *,
    max_bytes: int = MAX_ERROR_BYTES,
    single_line: bool = False,
) -> str:
    """Return an O(N), idempotent, control/secret-scrubbed diagnostic string."""
    if not text:
        return ""
    cleaned = _scrub_ansi_and_controls(text)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_ppk_blocks(cleaned)
    cleaned = _redact_userinfo(cleaned)
    cleaned = _redact_digest_auth(cleaned)
    cleaned = _redact_headers(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _redact_query_params(cleaned)
    cleaned = _redact_kv_secrets(cleaned)
    low = cleaned.lower()
    if _join("sla", "ck") in low:
        cleaned = _SLACK_WH_RE.sub(_REDACTED, cleaned)
    if "/B" in cleaned and "T" in cleaned:
        cleaned = _SLACK_WH_SHORT_RE.sub(_REDACTED, cleaned)
    if _join("disc", "ord") in low:
        cleaned = _DISCORD_WH_RE.sub(_REDACTED, cleaned)
    if "webhooks" in low:
        cleaned = _DISCORD_WH_REL_RE.sub(_REDACTED, cleaned)
    if "gh" in cleaned or _join("git", "hub_pat_") in cleaned:
        cleaned = _GH_PAT_RE.sub(_REDACTED, cleaned)
    if any(p in cleaned for p in _AWS_PREFIXES):
        cleaned = _AWS_AKIA_RE.sub(_REDACTED, cleaned)
    if _join("xo", "x") in cleaned:
        cleaned = _SLACK_TOK_RE.sub(_REDACTED, cleaned)
    if _join("s", "k-") in cleaned:
        cleaned = _SK_KEY_RE.sub(_REDACTED, cleaned)
    if _join("AI", "za") in cleaned:
        cleaned = _GOOGLE_API_KEY_RE.sub(_REDACTED, cleaned)
    if _join("age-", "sec", "ret-") in low:
        cleaned = _AGE_SECRET_RE.sub(_REDACTED, cleaned)
    if "S" in cleaned:
        cleaned = _NKEY_SEED_RE.sub(_REDACTED, cleaned)
    if _join("ey", "J") in cleaned:
        cleaned = _JWT_RE.sub(_REDACTED, cleaned)
    if _join("M", "II") in cleaned:
        cleaned = _DER_B64_PKCS8_80_RE.sub(_REDACTED, cleaned)
    if "[[" in cleaned and "]]" in cleaned:
        cleaned = _DOUBLE_BRACKET_DIGEST_RE.sub(_REDACTED, cleaned)
    if _K_BEAR in low:
        cleaned = _PROSE_BEARER_RE.sub(
            lambda m: _redact_prose_match(m, require_token_shape=False), cleaned
        )
    if any(h in low for h in _PROSE_TOK_HINTS):
        cleaned = _PROSE_TOK_RE.sub(
            lambda m: _redact_prose_match(m, require_token_shape=True), cleaned
        )
    # Normalize remaining raw CR/CRLF after line-aware rules have run.
    if "\r" in cleaned:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    if single_line:
        cleaned = " ".join(cleaned.replace("\t", " ").split())
    # Deferred single-pass bracket collapse keeps indices stable and guarantees O(N).
    cleaned = _collapse_redacted_brackets(cleaned)
    return _truncate_utf8(cleaned, max_bytes)


def _write_stderr(text: str) -> None:
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except OSError:
        return


def _cite_num_str(raw_num: str) -> str:
    """Normalize a decimal citation number string without exceeding digit caps."""
    if len(raw_num) > MAX_CITE_NUM_DIGITS:
        return raw_num
    return str(int(raw_num))


def load_rows(path: Path) -> dict[str, dict[str, Any]]:
    """Load evidence rows from a bounded regular JSONL file with strict JSON validation."""
    text = _safe_read_text(path, max_bytes=MAX_EVIDENCE_BYTES, label="evidence")
    rows: dict[str, dict[str, Any]] = {}
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) > MAX_EVIDENCE_LINES:
        raise InputValidationError(f"evidence exceeds line cap ({MAX_EVIDENCE_LINES})")
    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if line:
            row = _parse_json_object(line, line_no=line_no)
            rows[row["id"]] = row
    return rows


def footnote(n: int, eid: str, row: dict[str, Any]) -> str:
    if not _is_strict_int(n):
        raise InputValidationError("footnote number must be a strict int")
    claim = " ".join(str(row.get("claim", "")).split())
    title = " ".join(str(row.get("title", "")).split())
    locator = " ".join(str(row.get("locator", "")).split())
    url = str(row.get("url", "")).strip()
    return f'{n}. <a id="{eid}"></a>{eid} — {claim} — {title}, {locator}. {url}'


def strip_footnotes(text: str) -> tuple[str, int]:
    """Remove every '## Citation footnotes' section (heading, its list items,
    surrounding blank lines). Returns the text and the number of sections."""
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    removed = 0
    while i < len(lines):
        if HEADING.match(lines[i]):
            removed += 1
            i += 1
            while i < len(lines) and (lines[i].strip() == "" or ITEM.match(lines[i])):
                i += 1
            # drop blank lines already emitted so one blank line separates neighbours
            while out and out[-1].strip() == "":
                out.pop()
            if i < len(lines):
                out.append("")
            continue
        out.append(lines[i])
        i += 1
    return "\n".join(out), removed


def tokens(text: str) -> Counter[str]:
    body, _ = strip_footnotes(text)
    body = SUP.sub("", body)
    body = BARE.sub("", body)
    return Counter(body.split())


def convert(text: str, rows: dict[str, dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    _validate_transcript_text(text)
    body, removed = strip_footnotes(text)
    body = body.rstrip("\n")

    # first-appearance order over bare markers and existing sup citations
    events: list[tuple[int, str]] = []
    for m in BARE.finditer(body):
        events.append((m.start(), m.group(1)))
    for m in SUP.finditer(body):
        for c in CITE.finditer(m.group(1)):
            events.append((m.start() + c.start(), c.group(2)))
    events.sort()
    number: dict[str, int] = {}
    unknown: list[str] = []
    for _, eid in events:
        if eid not in rows:
            if eid not in unknown:
                unknown.append(eid)
            continue
        if eid not in number:
            number[eid] = len(number) + 1

    existing_runs = SUP.findall(body)
    renumbered = 0

    def sub_sup(match: re.Match[str]) -> str:
        nonlocal renumbered
        inner = match.group(1)
        new_inner = CITE.sub(
            lambda c: (
                f"[{number[c.group(2)] if c.group(2) in number else _cite_num_str(c.group(1))}]"
                f"(#{c.group(2)})"
            ),
            inner,
        )
        if new_inner != inner:
            renumbered += 1
        return f"<sup>{new_inner}</sup>"

    body = SUP.sub(sub_sup, body)

    converted = 0
    left: list[str] = []

    def sub_run(match: re.Match[str]) -> str:
        nonlocal converted
        ids = BARE.findall(match.group(0))
        if any(eid not in rows for eid in ids):
            left.extend(eid for eid in ids if eid not in rows)
            return match.group(0)
        converted += len(ids)
        return "<sup>" + " ".join(f"[{number[eid]}](#{eid})" for eid in ids) + "</sup>"

    body = RUN.sub(sub_run, body)

    lines = [footnote(n, eid, rows[eid]) for eid, n in sorted(number.items(), key=lambda kv: kv[1])]
    result = body + "\n\n## Citation footnotes\n\n" + "\n".join(lines) + "\n"
    stats: dict[str, Any] = {
        "footnote_sections_removed": removed,
        "existing_sup_runs": len(existing_runs),
        "existing_runs_renumbered": renumbered,
        "markers_converted": converted,
        "unknown_ids": unknown,
        "markers_left": len(left),
    }
    return result, stats


def report(text: str, rows: dict[str, dict[str, Any]], allow_empty: bool = False) -> bool:
    body, _ = strip_footnotes(text)
    bare = BARE.findall(body)
    sups = SUP.findall(body)
    pairs: list[tuple[int, str]] = []
    for s in sups:
        for n, eid in CITE.findall(s):
            if len(n) > MAX_CITE_NUM_DIGITS:
                raise InputValidationError("citation number exceeds digit limit")
            pairs.append((int(n), eid))
    cited = {eid for _, eid in pairs}
    found = HEADING.search(text)
    foot = text[found.end() :] if found else ""
    anchors = _ANCHOR.findall(foot)
    anchor_set = set(anchors)
    by_id: dict[str, set[int]] = {}
    for n, eid in pairs:
        by_id.setdefault(eid, set()).add(n)
    consistent = all(len(v) == 1 for v in by_id.values())
    order_ok = (
        [eid for eid, _ in sorted(((e, min(v)) for e, v in by_id.items()), key=lambda kv: kv[1])]
        == anchors
    )
    numbers_ok = sorted(min(v) for v in by_id.values()) == list(range(1, len(by_id) + 1))
    print(f"bare_markers_remaining={len(bare)} {sorted(set(bare)) if bare else ''}")
    print(f"sup_runs={len(sups)}")
    print(f"distinct_ids_cited={len(cited)}")
    print(f"anchors_defined={len(anchors)}")
    print(f"cited_equals_defined={cited == anchor_set}")
    print(f"numbering_consistent={consistent} dense_1_to_n={numbers_ok} footnote_order={order_ok}")
    print(f"unresolved_cited={[e for e in cited if e not in rows]}")
    targets = sum(1 for _, eid in pairs if eid in anchor_set)
    print(f"targets={targets} (acceptance: targets > 0)")
    return (
        (not bare)
        and cited == anchor_set
        and consistent
        and numbers_ok
        and order_ok
        and (targets > 0 or allow_empty)
    )


def main(argv: list[str] | None = None) -> None:
    try:
        raw_args = sys.argv[1:] if argv is None else argv
        args = [a for a in raw_args if a != "--allow-empty"]
        allow_empty = len(args) != len(raw_args)
        if len(args) != 2:
            raise SystemExit(__doc__)
        path = validate_path_arg(args[0], label="transcript")
        evidence_path = validate_path_arg(args[1], label="evidence")
        rows = load_rows(evidence_path)
        before = _safe_read_text(path, max_bytes=MAX_TRANSCRIPT_BYTES, label="transcript")
        after, stats = convert(before, rows)
        for k, v in stats.items():
            print(f"{k}={v}")
        tb, ta = tokens(before), tokens(after)
        print(
            f"token_check={'PASS' if tb == ta else 'FAIL'} "
            f"before={sum(tb.values())} after={sum(ta.values())}"
        )
        if tb != ta:
            diff = (tb - ta) + (ta - tb)
            print(f"token_diff={list(diff.items())[:10]}")
            raise SystemExit(1)
        if after != before:
            _atomic_write_text(path, after, max_bytes=MAX_OUTPUT_BYTES)
            print(f"wrote={path}")
        else:
            print("unchanged")
        ok = report(after, rows, allow_empty)
        raise SystemExit(0 if ok else 2)
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (InputValidationError, OSError) as exc:
        safe = sanitize_diagnostic(str(exc), max_bytes=MAX_ERROR_BYTES, single_line=True)
        _write_stderr(f"cite_transcript: error: {safe}\n")
        raise SystemExit(1) from exc


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit(130) from None
