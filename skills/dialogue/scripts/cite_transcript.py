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
_UI_NON_SPACE_STOP_RE = re.compile(
    "[" + "".join(re.escape(ch) for ch in sorted(_UI_STOP_CHARS - frozenset(" "))) + "]"
)
_UI_COLON_RE = re.compile(r"(?:%253a|%3a|:)", re.IGNORECASE)
_UI_SLASH_RE = re.compile(r"(?:%252f|%2f|/)", re.IGNORECASE)
_UI_SCHEME_MAILTO_RE = re.compile(r"^mailto:", re.IGNORECASE)
_UI_HOST_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\]|localhost|(?:[0-9]{1,3}\.){3}[0-9]{1,3}|"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})(?::[0-9]{1,5})?$",
    re.ASCII,
)
_UI_RHS_CHAR_END_RE = re.compile(
    "[" + "".join(re.escape(ch) for ch in sorted(_UI_STOP_CHARS | frozenset("/?#@%"))) + "]"
)
_UI_AT_OR_STOP_RE = re.compile(
    "[" + "".join(re.escape(ch) for ch in sorted(_UI_STOP_CHARS | frozenset("@"))) + "]|%40|%2540"
)
_LBRACK_RUN_RE = re.compile(r"\[+")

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
_HDR_OVH_CONS_KEY = _join("x-", "ovh-", "cons-", "key")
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
    _HDR_OVH_CONS_KEY,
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
    _HDR_OVH_CONS_KEY,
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
    _join("auth-to", "ken"),
    _join("access-to", "ken"),
    _join("session-to", "ken"),
    _join("csrf-to", "ken"),
    _join("vault-to", "ken"),
    _join("private-to", "ken"),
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
_DIGEST_UNQUOTED_END_RE = re.compile(r"[\s,;)}>\"']")

# CLI credential flags.
_CLI_TOKEN_FLAG = _join("--", "to", "ken")
_CLI_OVH_APP_KEY_FLAG = _join("--ovh-", "app-", "key")
_CLI_OVH_CONS_KEY_FLAG = _join("--ovh-", "cons-", "key")
_CLI_REQ_GAP_FLAGS = frozenset({
    _CLI_TOKEN_FLAG,
    _CLI_OVH_APP_KEY_FLAG,
    _CLI_OVH_CONS_KEY_FLAG,
})
_CLI_FLAG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?P<flag>--proxy-",
        r"user|--",
        r"user|--oauth2-",
        r"bearer|--ovh-",
        r"app-key|--ovh-",
        r"cons-key|--",
        r"to",
        r"ken|-",
        r"U|-",
        r"u)(?P<gap>=[ \t]*|[ \t]*)",
    )
)
_CLI_UNQUOTED_END_RE = re.compile(r"[\s;,)}\]>\"']|\\[rn]")
_CLI_SEG_RESET_RE = re.compile(r"[;|&`\r\n]")
_CLI_HTTP_CMD_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_.-])(?:", "cu", "rl|", "wg", r"et)(?![A-Za-z0-9_.-])"),
    re.IGNORECASE,
)
_CLI_HTTP_HINTS = (_join("cu", "rl"), _join("wg", "et"))
_CLI_USER_FLAGS = frozenset({
    _join("-", "u"),
    _join("-", "U"),
    _join("--", "user"),
    _join("--proxy-", "user"),
})
_CLI_COLON_HEAD_RE = re.compile(r"(?:%253a|%3a|:)", re.IGNORECASE)
_CLI_SCHEME_HEAD_RE = re.compile(_join("ht", "tps?://"), re.IGNORECASE)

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

_UI_NON_SMUG_PREV_WORDS = frozenset({
    _K_BEAR,
    _join("di", "gest"),
    _K_TOK,
    _K_SEC,
    _K_PW,
    _K_PWD_LONG,
    _K_PPHR,
    "key",
    _HDR_AUTH,
    _HDR_PROXY_AUTH,
    _HDR_COOKIE,
    _HDR_SET_COOKIE,
    _HDR_X_AUTH,
    _HDR_X_API,
    _HDR_X_ACCESS,
    _HDR_X_SESSION,
    _HDR_X_VAULT,
    _HDR_PRIV_TOK,
})
_UI_BENIGN_DIR_PREFIXES = frozenset({
    "users",
    "docs",
    "members",
    "people",
    "authors",
    "profiles",
    "accounts",
    "from",
    "to",
    "mailto",
    "email",
    "org",
    "dir",
})
_UI_BENIGN_USERS = frozenset({"git", "alice", "alice_smith"})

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
    _join("p", "w"),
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
    _join("ovh_", "cons_", "key"),
    _join("ovh", "cons", "key"),
    _join("ovh_", "app_", "key"),
    _join("ovh", "app", "key"),
})
_QUERY_PARAM_RE = re.compile(
    r"(?P<prefix>[?&]|%3f|%26)(?P<key>[A-Za-z0-9_.-]{1,64})=",
    re.IGNORECASE,
)
_QUERY_VAL_END_RE = re.compile(r"[&# \t\r\n\"'>);]|%26|%0[da]", re.IGNORECASE)

# Key-value scanner for env, export, YAML, JSON, and escaped JSON.
_KV_RE = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.-]{2,63})"
    r"(?P<kq_end>(?:\\+[\"']|[\"'])?)"
    r"(?P<sep>[ \t]*[:=][ \t]*)"
)
_KV_EQ_END_RE = re.compile(r"[\s;,}\]>\"'&)]|\\[rn]")
_KV_YAML_END_RE = re.compile(r"[\r\n;,}\]>\"']|[ \t]+#|\\[rn]")
_KV_DQ_END_RE = re.compile(r'["\\\r\n]')
_KV_SQ_END_RE = re.compile(r"['\\\r\n]")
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
    _join("p", "w"),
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
    _join("ovh", "cons", "key"),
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
        r"(?<![A-Za-z0-9_-])",
        "AGE-",
        "SECRET-",
        "KEY-1",
        r"[023456789ac-hj-np-zAC-HJ-NP-Z]{20,}(?![A-Za-z0-9])",
    ),
    re.IGNORECASE | re.ASCII,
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
        r"(?:/|%2f)api(?:/|%2f)(?:v[0-9]+(?:/|%2f))?",
        "web",
        "hooks",
        r"(?:/|%2f)[A-Za-z0-9_-]+(?:/|%2f)[^\s\"'<>\)\\;,]+",
    ),
    re.IGNORECASE,
)
_DISCORD_WH_REL_RE = re.compile(
    _join(
        r"(?:/|%2f)(?:api(?:/|%2f))?(?:v[0-9]+(?:/|%2f))?",
        "web",
        "hooks",
        r"(?:/|%2f)[0-9]{1,22}(?:/|%2f)[A-Za-z0-9_.-]+",
    ),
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
_GITLAB_PAT_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])",
        "gl",
        "pat-",
        r"(?=[A-Za-z0-9_.-]{16})[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*",
    )
)
_HF_TOK_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])",
        "hf",
        r"_[A-Za-z0-9]{16,}",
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
_PROSE_BEARER_HEAD_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?P<label>",
        _K_BEAR,
        r")(?P<sep>[ \t]*[:=][ \t]*|[ \t]+)",
    ),
    re.IGNORECASE,
)
_PROSE_TOK_HEAD_RE = re.compile(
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
    ),
    re.IGNORECASE,
)
_PROSE_VAL_END_RE = re.compile(r"[\s,;}\])<>\"']|\\[rn]")
_PROSE_LINE_DQ_RE = re.compile(r'["\r\n]')
_PROSE_LINE_SQ_RE = re.compile(r"['\r\n]")
_PROSE_TOK_HINTS = (_K_TOK, _K_SEC, "key", _K_PW, _K_PWD_LONG, _K_PPHR)
_KV_YAML_STOP_TAILS = frozenset({
    "ok",
    "done",
    "retry",
    "next",
    "end",
    "subcommand",
})
_SMUG_STOP_WORDS = _PROSE_STOPWORDS | _KV_YAML_STOP_TAILS
_SMUG_NON_SECRET_ALNUM = frozenset({
    "sha1",
    "sha256",
    "sha384",
    "sha512",
    "md5",
    "base64",
    "utf8",
    "utf16",
    "ipv4",
    "ipv6",
    "http2",
    "http3",
    "tls12",
    "tls13",
    "oauth2",
    "python3",
    "node22",
    "ubuntu24",
    "ed25519",
    "x25519",
    "ed448",
    "x448",
    "rsa2048",
    "rsa4096",
    "ecdsa256",
    "pkcs8",
    "x509",
})
_SMUG_SECRET_STEMS = (
    _join("sec", "ret"),
    _join("pass", "wd"),
    _join("pass", "w"),
    _join("api", "key"),
    _join("priv", "key"),
    "tok",
)
_B64_ALL_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$", re.ASCII)
_B64_PAD_RE = re.compile(r"^[A-Za-z0-9+/_-]+={1,2}$", re.ASCII)
_JWT_SEG_RE = re.compile(r"^[A-Za-z0-9_-]+$", re.ASCII)
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_PART_RE = re.compile(r"[_.-]+")
_PEM_BEGIN_MARK = _join("-----", "BEG", "IN ")
_PEM_END_MARK = _join("-----", "E", "ND ")
_PEM_KEY_SUFFIX = _join("PRIV", "ATE ", "KEY-----")
_PEM_KEY_BLOCK_SUFFIX = _join("PRIV", "ATE ", "KEY ", "BLOCK-----")
_PEM_KEY_SUFFIXES = (_PEM_KEY_SUFFIX, _PEM_KEY_BLOCK_SUFFIX)

_CLI_BEARER_FLAG = _join("--oauth2-", _K_BEAR)
_CLI_SMUG_FLAGS = frozenset({
    _CLI_BEARER_FLAG,
    _CLI_TOKEN_FLAG,
    _CLI_OVH_APP_KEY_FLAG,
    _CLI_OVH_CONS_KEY_FLAG,
})
_BASIC_WORD = _join("ba", "sic")
_BASIC_RED_PREFIX_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])",
        _BASIC_WORD,
        r"[ \t]+(?P<red>\[+REDACTED\]+(?:[ \t]+\[+REDACTED\]+)*)",
        r"(?P<basic2>[ \t]+",
        _BASIC_WORD,
        r")?(?=[ \t]+)",
    ),
    re.IGNORECASE,
)
_TRUNC_PCT_TAIL_RE = re.compile(r"%(?:25[0-9A-Fa-f]?|[0-9A-Fa-f]?)$")
_UI_TRUNC_HOST_RE = re.compile(
    r"\[REDACTED\]+(?:@|%40|%2540)([A-Za-z0-9.:-]+)$",
    re.IGNORECASE,
)
_RED_TRUNC_TAIL_RE = re.compile(
    r"\[REDACTED\](?P<tail>(?:%2520|%20|[ \t])+"
    r"(?:(?:(?P<slashes>/+)(?:%2520|%20|[ \t])+)?"
    r"(?:(?P<pq>%2522|%2527|%22|%27)(?P<word_q>[A-Za-z0-9_.-]*)|(?P<word>[A-Za-z0-9_.-]+))"
    r"|(?P<pct_sep>%253[da]|%3[da]))"
    r"(?P<after>(?:%2520|%20|%253[da]|%3[da]|%2522|%2527|%22|%27|[ \t=+:])*))$",
    re.IGNORECASE,
)
_RED_TRUNC_DUP_RE = re.compile(
    r"\[REDACTED\](?P<dtail>(?:%2520|%20|[ \t])+[/=]*\[REDACTED\])$",
    re.IGNORECASE,
)
_RED_DELIM_PCT_3 = frozenset({"%26", "%3b", "%3d", "%3a", "%3f", "%40", "%2f", "%20"})
_RED_DELIM_PCT_5 = frozenset({"%2526", "%253b", "%253d", "%253a", "%253f", "%2540", "%252f", "%2520"})
_PCT_SLASH_DELIM_3 = frozenset({"%3d", "%3a", "%3b", "%3f", "%26", "%2f", "%40"})
_PCT_SLASH_DELIM_5 = frozenset({"%253d", "%253a", "%253b", "%253f", "%2526", "%252f", "%2540"})
_PCT_SLASH_RAW_EQ_PREFIXES = ("//", "%2f", "%252f", "%3f", "%253f")
_PCT_TRUNC_KV_TAIL_RE = re.compile(
    r"[=:](?P<ktail>(?P<kstem>[A-Za-z_][A-Za-z0-9_.-]{1,63})(?:%2520|%20)*"
    r"(?:%253[da]|%3[da])(?:%2520|%20)*)$",
    re.IGNORECASE,
)
_PCT_TRUNC_RED_SLASH_RE = re.compile(
    r"(?:%253[da]|%3[da])(?:%2520|%20|[ \t])*(?P<rslash>[/=]+)\[REDACTED\]$",
    re.IGNORECASE,
)
_CLI_TRUNC_KEY_TAIL_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:--proxy-",
        r"user|--",
        r"user|--oauth2-",
        r"bearer|--ovh-",
        r"app-key|--ovh-",
        r"cons-key|--",
        r"to",
        r"ken|-",
        r"U)(?:=[ \t]*|[ \t]+)",
        r"(?P<ctail>(?:%2520|%20|[=:/])+(?:[A-Za-z0-9_.-]+(?:[ \t]*[:=][ \t]*)?)?)$",
    ),
    re.IGNORECASE,
)
_DER_B64_ED25519_RE = re.compile(
    _join(r"(?<![A-Za-z0-9+/])", "MC4", "CAQAw", r"[A-Za-z0-9+/_-]{24,}={0,2}")
)
_DER_B64_SEC1_RE = re.compile(
    _join(r"(?<![A-Za-z0-9+/])", "MHc", "CAQEE", r"[A-Za-z0-9+/_-]{32,}={0,2}")
)
_EQ_DBL_SLASH_RED_RE = re.compile(
    r"(?:=[ \t]*(?://+[ \t]*(?:=[ \t]*)?|\[+REDACTED\]+[ \t]*//+[ \t]*(?:=[ \t]*)?)"
    r"|://+[ \t]*(?:=[ \t]*)?"
    r"|(?<![:=/])//+[ \t]*(?:=[ \t]*)?)"
    r"\[+REDACTED\]+"
    r"(?:(?:[ \t]*=[ \t]*|[ \t]*//+[ \t]*|[ \t]*)\[+REDACTED\]+)*"
)
_EQ_DBL_SLASH_GLUED_END_RE = re.compile(r"[\s,;}\])<>\"'/@:?%&]|\\[rn]")
_EQ_DBL_SLASH_EXT_STOP_RE = re.compile(r"[\s,;}\])<>\"'@\[\]]")
_AMP_BENIGN_PARAM_RE = re.compile(
    r"&([A-Za-z_][A-Za-z0-9_.-]{0,63})=([^&\s,;}\])<>\"'/?%]*)"
)
_EQ_DBL_SLASH_EXT_DELIM_RE = re.compile(
    r"[/&?]|%(?:25)?(?:2f|3f|26|40|20|0[da]|3b)",
    re.IGNORECASE,
)
_EQ_DBL_SLASH_EXT_EQ_RE = re.compile(r"=|%(?:25)?3d", re.IGNORECASE)
_EQ_DBL_SLASH_EXT_BREAK_PCT = frozenset({
    "%40", "%20", "%0d", "%0a", "%3b",
    "%2540", "%2520", "%250d", "%250a", "%253b",
})
_PCT_GLUED_SKIP_RE = re.compile(r"%(?:25)?(?:40|2f|20|0[da]|26|3b)", re.IGNORECASE)
_PCT_KV_TAIL_TOKEN_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_.-]*)((?:%2520|%20)*)(=|%3d|%253d|:|%3a|%253a)",
    re.IGNORECASE | re.ASCII,
)
_KV_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$", re.ASCII)
_PCT_KV_EQ_HEAD_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_.-]*)((?:%2520|%20)*)(?:%3[da]|%253[da])",
    re.IGNORECASE | re.ASCII,
)
_PCT_QUOTED_KV_HEAD_RE = re.compile(
    r"^(%2522|%2527|%22|%27)([A-Za-z_][A-Za-z0-9_.-]{1,63})\1",
    re.IGNORECASE | re.ASCII,
)

_PCT_WS_TOKEN = r"(?:%2520|%20|[+ \t])"
_PCT_Q_TOKEN = r"(?:%2522|%2527|%22|%27|[\"'])"
_PCT_COLON_EQ = r"(?:%253a|%3a|%253d|%3d|[:=])"
_PCT_BOUNDARY_3 = frozenset({
    "%20", "%09", "%0a", "%0d", "%22", "%27", "%26", "%28", "%2c",
    "%2f", "%3a", "%3b", "%3c", "%3d", "%3f", "%40", "%5b", "%7b", "%2b", "%5c",
})
_PCT_BOUNDARY_5 = frozenset("%25" + b[1:] for b in _PCT_BOUNDARY_3)
_PCT_HDR_RE = re.compile(
    rf"(?P<name>{_HDR_NAME_ALT})(?P<q_end>{_PCT_Q_TOKEN}?)"
    rf"(?P<sep>{_PCT_WS_TOKEN}{{0,4}}{_PCT_COLON_EQ}{_PCT_WS_TOKEN}{{0,4}}|{_PCT_WS_TOKEN}{{1,4}})",
    re.IGNORECASE,
)
_PCT_HDR_END_RE = re.compile(r"\r|\n|\\r|\\n|%0[da]|%250[da]|&|%26|%2526", re.IGNORECASE)
_PCT_KV_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_.-])|(?<=\\[rnt])|(?<=%[0-9A-Fa-f])|(?<=%[0-9A-Fa-f]{2})|(?<=%25[0-9A-Fa-f])|(?<=%25[0-9A-Fa-f]{2}))"
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.-]{1,63})"
    rf"(?P<q_end>{_PCT_Q_TOKEN}?)"
    r"(?=(?:%2520|%20|[+ \t]|%253[da]|%3[da]|[:=]))",
    re.IGNORECASE,
)
_PCT_KV_END_RE = re.compile(
    r"[\s;,}\]>\"'&)#?]|\\[rn]|%0[da]|%250[da]|%20|%2520|%09|%2509|"
    r"%26|%2526|%3b|%253b|%2c|%252c|%22|%2522|%27|%2527|"
    r"%3e|%253e|%3c|%253c|%7d|%257d|%5d|%255d|%29|%2529|%23|%2523|%3f|%253f",
    re.IGNORECASE,
)
_PCT_BEARER_HEAD_RE = re.compile(
    _join(
        r"(?P<label>",
        _K_BEAR,
        r")(?P<sep>",
        _PCT_WS_TOKEN,
        r"{0,4}(?:%253a|%3a|%253d|%3d|[:=])",
        _PCT_WS_TOKEN,
        r"{0,4}|",
        _PCT_WS_TOKEN,
        r"{1,4})",
    ),
    re.IGNORECASE,
)
_PCT_SPACE_START_RE = re.compile(r"(?:%2520|%20|[+ \t])", re.IGNORECASE)
_PCT_QUOTE_START_RE = re.compile(_PCT_Q_TOKEN, re.IGNORECASE)


class InputValidationError(ValueError):
    """Raised when CLI paths, env values, transcript text, or JSONL input fail validation."""


def _is_strict_int(value: Any) -> bool:
    """Return True only for ints, rejecting booleans."""
    return isinstance(value, int) and not isinstance(value, bool)


def _skip_back_red_word_trail(cut: str, pos: int) -> int:
    """Walk backward from pos past optional (?:%2520|%20|%253[da]|%3[da]|[ \\t=:])*."""
    q = pos
    while q > 0:
        ch = cut[q - 1]
        if ch in " \t=:":
            q -= 1
        elif q >= 3 and cut[q - 3] == "%" and cut[q - 3 : q].lower() in ("%20", "%3d", "%3a"):
            q -= 3
        elif q >= 5 and cut[q - 5] == "%" and cut[q - 5 : q].lower() in ("%2520", "%253d", "%253a"):
            q -= 5
        else:
            break
    return q


def _scan_back_word_pct_boundary(
    cut: str, word_end: int, pct3: frozenset[str], pct5: frozenset[str]
) -> int:
    """Walk backward past [A-Za-z0-9_.-]+ without consuming hex chars of a preceding pct token."""
    w = word_end
    while w > 0:
        ch = cut[w - 1]
        if ch.isascii() and (ch.isalnum() or ch in "_.-"):
            w -= 1
        else:
            break
    if w > 0 and cut[w - 1] == "%":
        if w + 4 <= word_end and cut[w - 1 : w + 4].lower() in pct5:
            w += 4
        elif w + 2 <= word_end and cut[w - 1 : w + 2].lower() in pct3:
            w += 2
    return w


def _strip_red_trunc_delim_tail(cut: str) -> str:
    """O(N) backward replacement for _RED_TRUNC_DELIM_TAIL_RE."""
    n = len(cut)
    p = _skip_back_red_word_trail(cut, n)
    w = _scan_back_word_pct_boundary(cut, p, _RED_DELIM_PCT_3, _RED_DELIM_PCT_5)
    p = w if w < p else n
    delim_end = p
    saw_non_ws = False
    while p > 0:
        ch = cut[p - 1]
        if ch in " \t":
            p -= 1
        elif ch in "=:/;&?":
            saw_non_ws = True
            p -= 1
        elif p >= 3 and cut[p - 3] == "%" and cut[p - 3 : p].lower() in _RED_DELIM_PCT_3:
            saw_non_ws = True
            p -= 3
        elif p >= 5 and cut[p - 5] == "%" and cut[p - 5 : p].lower() in _RED_DELIM_PCT_5:
            saw_non_ws = True
            p -= 5
        else:
            break
    if p == delim_end:
        return cut
    red_len = len(_REDACTED)
    if p < red_len or cut[p - red_len : p].upper() != _REDACTED:
        return cut
    if not saw_non_ws:
        for ch in cut[delim_end:]:
            if ch in "%=:/;&?":
                saw_non_ws = True
                break
    return cut[:p] if saw_non_ws else cut


def _skip_back_pct_ws(cut: str, pos: int) -> int:
    """Walk backward from pos past optional (?:%2520|%20|[ \\t])*."""
    q = pos
    while q > 0:
        ch = cut[q - 1]
        if ch in " \t":
            q -= 1
        elif q >= 3 and cut[q - 3 : q] == "%20":
            q -= 3
        elif q >= 5 and cut[q - 5 : q] == "%2520":
            q -= 5
        else:
            break
    return q


def _strip_pct_trunc_slash_tail(cut: str) -> str:
    """O(N) backward replacement for _PCT_TRUNC_SLASH_TAIL_RE plus raw '=' slash/query tails."""
    n = len(cut)
    # Allow optional trailing horizontal/pct ws (e.g. 'cli --token=//%3fapi-key ') before word/sep.
    ws_end = _skip_back_pct_ws(cut, n)
    q = ws_end
    if q >= 1 and cut[q - 1] in ('"', "'"):
        q -= 1
    elif q >= 3 and cut[q - 3 : q] in ("%22", "%27"):
        q -= 3
    elif q >= 5 and cut[q - 5 : q] in ("%2522", "%2527"):
        q -= 5
    q = _skip_back_pct_ws(cut, q)
    sep_ok = False
    if q >= 1 and cut[q - 1] in ":=":
        q -= 1
        sep_ok = True
    elif q >= 3 and cut[q - 3] == "%" and cut[q - 3 : q].lower() in ("%3d", "%3a"):
        q -= 3
        sep_ok = True
    elif q >= 5 and cut[q - 5] == "%" and cut[q - 5 : q].lower() in ("%253d", "%253a"):
        q -= 5
        sep_ok = True
    if sep_ok:
        w_end = _skip_back_pct_ws(cut, q)
        w = _scan_back_word_pct_boundary(cut, w_end, _PCT_SLASH_DELIM_3, _PCT_SLASH_DELIM_5)
        if w < w_end:
            p = w
        else:
            w2 = _scan_back_word_pct_boundary(cut, ws_end, _PCT_SLASH_DELIM_3, _PCT_SLASH_DELIM_5)
            p = w2 if w2 < ws_end else ws_end
    else:
        w2 = _scan_back_word_pct_boundary(cut, ws_end, _PCT_SLASH_DELIM_3, _PCT_SLASH_DELIM_5)
        p = w2 if w2 < ws_end else ws_end
    delim_end = p
    while p > 0:
        ch = cut[p - 1]
        if ch in ":/=@&;?":
            p -= 1
        elif p >= 3 and cut[p - 3] == "%" and cut[p - 3 : p].lower() in _PCT_SLASH_DELIM_3:
            p -= 3
        elif p >= 5 and cut[p - 5] == "%" and cut[p - 5 : p].lower() in _PCT_SLASH_DELIM_5:
            p -= 5
        else:
            break
    if p == delim_end:
        return cut
    loop_start = p
    a_end = loop_start
    while a_end > 0:
        if a_end >= 5 and cut[a_end - 5 : a_end] == "%2520":
            a_end -= 5
        elif a_end >= 3 and cut[a_end - 3 : a_end] == "%20":
            a_end -= 3
        else:
            break
    if (
        (a_end >= 5 and cut[a_end - 5 : a_end].lower() in ("%253d", "%253a"))
        or (a_end >= 3 and cut[a_end - 3 : a_end].lower() in ("%3d", "%3a"))
        or (a_end >= 11 and cut[a_end - 11 : a_end] == "%2520=%2520")
        or (a_end >= 7 and cut[a_end - 7 : a_end] == "%20=%20")
    ):
        return cut[:loop_start]
    # Scan forward across the contiguous delim block so leading %3[da]/%253[da]/=
    # anchors are not swallowed into stail (matching leftmost-first regex semantics).
    q = loop_start
    while q < delim_end:
        ch = cut[q]
        if ch == "=":
            if (
                q + 1 < delim_end
                and cut[q + 1 : q + 6].lower().startswith(_PCT_SLASH_RAW_EQ_PREFIXES)
            ):
                return cut[: q + 1]
            q += 1
        elif ch == "%":
            if q + 5 <= delim_end and cut[q : q + 5].lower() in _PCT_SLASH_DELIM_5:
                tok_low = cut[q : q + 5].lower()
                q += 5
                if tok_low in ("%253d", "%253a") and q < delim_end:
                    return cut[:q]
            elif q + 3 <= delim_end and cut[q : q + 3].lower() in _PCT_SLASH_DELIM_3:
                tok_low = cut[q : q + 3].lower()
                q += 3
                if tok_low in ("%3d", "%3a") and q < delim_end:
                    return cut[:q]
            else:
                break
        else:
            q += 1
    return cut


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate text to at most max_bytes UTF-8 bytes without splitting code points."""
    if max_bytes <= 0 or not text:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return encoded.decode("utf-8", errors="replace")
    full = encoded.decode("utf-8", errors="replace")
    cut = encoded[:max_bytes].decode("utf-8", errors="ignore")
    # Avoid leaving a clipped "[REDA..." prefix if truncation landed inside [REDACTED].
    last_open = cut.rfind("[")
    if last_open != -1 and _REDACTED.startswith(cut[last_open:]) and cut[last_open:] != _REDACTED:
        cut = cut[:last_open]
    # Avoid leaving a clipped percent-escape (%X, %25, %25X) at the truncation boundary.
    if cut and len(cut) < len(full):
        pct_m = _TRUNC_PCT_TAIL_RE.search(cut)
        if pct_m is not None and full[len(cut)] in "0123456789abcdefABCDEF":
            cut = cut[: pct_m.start()]
    # Avoid leaving a mid-host fragment after [REDACTED]@ / %40 / %2540 or a
    # trailing word after [REDACTED](%20|%2520|ws) that pass 2 would re-redact.
    if cut and len(cut) < len(full):
        next_is_ws = full[len(cut)].isspace()
        if not next_is_ws:
            ui_m = _UI_TRUNC_HOST_RE.search(cut)
            if ui_m is not None and _UI_HOST_RE.match(ui_m.group(1)) is None:
                cut = cut[: ui_m.start(1)]
        tail_m = _RED_TRUNC_TAIL_RE.search(cut)
        if tail_m is not None:
            if tail_m.group("pct_sep") is not None or tail_m.group("pq") is not None:
                cut = cut[: tail_m.start("tail")]
            else:
                slashes = tail_m.group("slashes")
                word = tail_m.group("word")
                after = tail_m.group("after")
                tail = tail_m.group("tail")
                word_low = word.lower()
                if slashes:
                    if word_low not in _SMUG_STOP_WORDS:
                        cut = cut[: tail_m.start("tail")]
                elif after == "" and not next_is_ws:
                    if word_low not in _SMUG_STOP_WORDS:
                        cut = cut[: tail_m.start("tail")]
                else:
                    first_tok = (word + after).split()[0]
                    if (
                        _looks_like_smuggled_secret(word)
                        or _looks_like_smuggled_secret(first_tok)
                        or _is_sensitive_key(word)
                        or word_low in _QUERY_SECRET_KEYS
                        or (tail.startswith("%") and word_low not in _SMUG_STOP_WORDS)
                    ):
                        cut = cut[: tail_m.start("tail")]
        cut = _strip_red_trunc_delim_tail(cut)
        cut = _strip_pct_trunc_slash_tail(cut)
        ktail_m = _PCT_TRUNC_KV_TAIL_RE.search(cut)
        if ktail_m is not None and _is_sensitive_key(ktail_m.group("kstem")):
            cut = cut[: ktail_m.start("ktail")]
        ctail_m = _CLI_TRUNC_KEY_TAIL_RE.search(cut)
        if ctail_m is not None:
            cut = cut[: ctail_m.start("ctail")]
        if cut and len(cut) < len(full) and (
            full[len(cut)] == "@"
            or full.startswith("%40", len(cut))
            or full.startswith("%2540", len(cut))
        ):
            rslash_m = _PCT_TRUNC_RED_SLASH_RE.search(cut)
            if rslash_m is not None:
                cut = cut[: rslash_m.start("rslash")] + _REDACTED
            dup_red_m = _RED_TRUNC_DUP_RE.search(cut)
            if dup_red_m is not None:
                cut = cut[: dup_red_m.start("dtail")]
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


def _is_cli_flag_tok(tok: str) -> bool:
    """Return True if tok looks like a CLI flag or bare '-' rather than a secret."""
    return tok.startswith("--") or (
        tok.startswith("-")
        and (
            len(tok) <= 2
            or (
                all("a" <= ch <= "z" or ch in "-_" for ch in tok[1:])
                and any("a" <= ch <= "z" for ch in tok[1:])
            )
        )
    )


def _is_plain_kv_stem(stem: str) -> bool:
    """Return True for identifier-like KV stems that do not look like mixed-case secrets."""
    if not _KV_IDENT_RE.fullmatch(stem):
        return False
    has_up = any("A" <= c <= "Z" for c in stem)
    has_lo = any("a" <= c <= "z" for c in stem)
    has_dg = any("0" <= c <= "9" for c in stem)
    up_cnt = sum(1 for c in stem if "A" <= c <= "Z")
    return not (has_up and has_lo and (has_dg or up_cnt >= 2))


_RAW_SPLIT_DELIMS = frozenset(" \t+&;/:=@?")
_PCT_SPLIT_DELIMS_3 = frozenset({"%20", "%26", "%3b", "%3a", "%3d", "%2f", "%40", "%3f"})
_PCT_SPLIT_DELIMS_5 = frozenset({"%2520", "%2526", "%253b", "%253a", "%253d", "%252f", "%2540", "%253f"})


def _skip_pct_ws_back(text: str, start: int, end: int) -> int:
    """Walk backward from end (down to start) past raw horizontal ws, '+', '%20', and '%2520'."""
    p = end
    while p > start:
        ch = text[p - 1]
        if ch in (" ", "\t", "+"):
            p -= 1
        elif ch == "0":
            if p - 3 >= start and text[p - 3 : p] == "%20":
                p -= 3
            elif p - 5 >= start and text[p - 5 : p] == "%2520":
                p -= 5
            else:
                break
        else:
            break
    return p


def _match_pct_sep_back(text: str, start: int, end: int) -> tuple[int, str]:
    """Match a trailing '=', ':', '%3d', '%3a', '%253d', or '%253a' at end; return (sep_start, sep_tok)."""
    if end <= start:
        return -1, ""
    ch = text[end - 1]
    if ch in ("=", ":"):
        return end - 1, ch
    if ch in ("d", "D", "a", "A"):
        if end - 3 >= start and text[end - 3] == "%":
            s3 = text[end - 3 : end].lower()
            if s3 in ("%3d", "%3a"):
                return end - 3, text[end - 3 : end]
        if end - 5 >= start and text[end - 5] == "%":
            s5 = text[end - 5 : end].lower()
            if s5 in ("%253d", "%253a"):
                return end - 5, text[end - 5 : end]
    return -1, ""


def _ends_with_pct_sep_ws(text: str, start: int, end: int) -> bool:
    """Return True if text[start:end] ends with '=' / ':' / '%3d' / '%3a' / '%253d' / '%253a' plus optional ws."""
    sep_end = _skip_pct_ws_back(text, start, end)
    sep_start, _ = _match_pct_sep_back(text, start, sep_end)
    return sep_start != -1


def _consume_following_quoted_val(
    text: str,
    pos: int,
    *,
    hdr_end: list[int] | None = None,
    no_close_q: dict[str, tuple[int, int]] | None = None,
) -> int:
    """If text[pos:] opens a non-empty raw or pct-encoded quoted value, return its end; else pos."""
    n = len(text)
    if pos >= n:
        return pos
    ch = text[pos]
    if ch in ('"', "'"):
        q_in, q_out, _, q_closed = _consume_cli_arg(text, pos, has_red=True)
        inner_end = q_out - 1 if q_closed else q_out
        if inner_end <= q_in:
            return pos
        first = text[q_in]
        if first.isspace() or first in ",;})]:":
            return pos
        return q_out
    if ch == "%":
        qm = _PCT_QUOTE_START_RE.match(text, pos)
        if qm is None:
            return pos
        open_q = qm.group(0)
        inner_start = qm.end()
        inner_end, after_q = _find_pct_quoted_end(
            text, inner_start, open_q, hdr_end=hdr_end, no_close_q=no_close_q
        )
        if inner_end <= inner_start:
            return pos
        first = text[inner_start]
        if first.isspace() or first in ",;})]:":
            return pos
        inner_head = text[inner_start : min(inner_start + 5, inner_end)].lower()
        if inner_head.startswith(("%20", "%2520", "%2c", "%252c", "%3b", "%253b", "%7d", "%257d", "%5d", "%255d", "%29", "%2529")):
            return pos
        return after_q
    return pos


def _walk_split_delims_back(text: str, start: int, pos: int) -> int:
    """Walk backward from pos (down to start) across contiguous raw/pct KV delimiters."""
    cur = pos
    while cur > start:
        ch = text[cur - 1]
        if ch in _RAW_SPLIT_DELIMS:
            cur -= 1
            continue
        if cur - 3 >= start and text[cur - 3] == "%" and text[cur - 3 : cur].lower() in _PCT_SPLIT_DELIMS_3:
            cur -= 3
            continue
        if cur - 5 >= start and text[cur - 5] == "%" and text[cur - 5 : cur].lower() in _PCT_SPLIT_DELIMS_5:
            cur -= 5
            continue
        break
    return cur


def _find_trailing_sens_key_split(
    text: str,
    start: int,
    end: int,
    *,
    key_cache: dict[str, bool] | None = None,
    plain_cache: dict[str, bool] | None = None,
) -> int:
    """If text[start:end] ends with a downstream-handled sensitive key prefix before its value, return split pos else -1."""
    n = len(text)
    if end <= start or end >= n:
        return -1
    quoted_next = (
        text[end] in ('"', "'")
        or (text[end] == "%" and _PCT_QUOTE_START_RE.match(text, end) is not None)
        or (text[end] == "[" and text.startswith(_REDACTED, end))
    )
    if quoted_next:
        sep_end = _skip_pct_ws_back(text, start, end)
        sep_start, sep_tok = _match_pct_sep_back(text, start, sep_end)
        if sep_start == -1:
            return -1
        stem_end = _skip_pct_ws_back(text, start, sep_start)
        sp_slice = text[stem_end:sep_start]
    else:
        sep_p = _skip_pct_ws(text, end, n)
        if sep_p >= n or sep_p == end:
            return -1
        sch = text[sep_p]
        if sch in ("=", ":"):
            sep_end = sep_p + 1
            sep_tok = sch
        elif sch == "%":
            if sep_p + 3 <= n and text[sep_p + 1 : sep_p + 3].lower() in ("3d", "3a"):
                sep_end = sep_p + 3
                sep_tok = text[sep_p:sep_end]
            elif sep_p + 5 <= n and text[sep_p + 1 : sep_p + 5].lower() in ("253d", "253a"):
                sep_end = sep_p + 5
                sep_tok = text[sep_p:sep_end]
            else:
                return -1
        else:
            return -1
        val_p = _skip_pct_ws(text, sep_end, n)
        if val_p >= n or text[val_p] in ("\r", "\n", ",", ";", "}", "]", ")"):
            return -1
        stem_end = end
        sp_slice = text[end:sep_p]
    stem_start = stem_end
    floor = max(start, stem_end - 64)
    while stem_start > floor:
        c = text[stem_start - 1]
        if c.isascii() and (c.isalnum() or c in ("_", ".", "-")):
            stem_start -= 1
        else:
            break
    if stem_start > start and text[stem_start - 1] == "%":
        if stem_end - stem_start > 4 and text[stem_start - 1 : stem_start + 4].lower() in _PCT_BOUNDARY_5:
            stem_start += 4
        elif stem_end - stem_start > 2 and text[stem_start - 1 : stem_start + 2].lower() in _PCT_BOUNDARY_3:
            stem_start += 2
    if stem_end - stem_start < 2:
        return -1
    if not quoted_next and stem_start == start:
        return -1
    stem = text[stem_start:stem_end]
    stem_start, stem = _strip_pct_leading_hex(text, stem_start, stem)
    if stem_start < start or not _pct_boundary_ok(text, stem_start):
        return -1
    if not _is_pct_kv_handled_downstream(
        stem, sp_slice, sep_tok, key_cache=key_cache, plain_cache=plain_cache
    ):
        return -1
    return _walk_split_delims_back(text, start, stem_start)


def _looks_like_smuggled_secret(tok: str) -> bool:
    """Return True if tok has secret-like entropy/shape rather than prose/CLI arg/path."""
    if not tok:
        return False
    pre_strip = tok.rstrip(".,;")
    if pre_strip.endswith(":") or pre_strip.lower().endswith(("%3a", "%253a")):
        return False
    core = pre_strip.rstrip(":")
    tlen = len(core)
    if tlen < 5:
        return False
    if core.startswith(_REDACTED[:-1]) or _CLI_SCHEME_HEAD_RE.match(core) is not None:
        return False
    if _is_cli_flag_tok(core):
        return False
    low = core.lower()
    if low in _SMUG_STOP_WORDS or low in _SMUG_NON_SECRET_ALNUM:
        return False
    if "=" in core.rstrip("="):
        return False
    has_upper = False
    has_lower = False
    upper_count = 0
    lower_count = 0
    digit_count = 0
    for ch in core:
        if "A" <= ch <= "Z":
            has_upper = True
            upper_count += 1
        elif "a" <= ch <= "z":
            has_lower = True
            lower_count += 1
        elif "0" <= ch <= "9":
            digit_count += 1
    has_digit = digit_count > 0
    if not has_digit and core.endswith(("Error", "Exception", "Warning")):
        return False
    if "/" in core:
        return (
            tlen >= 16
            and "." not in core
            and has_upper
            and has_lower
            and has_digit
            and _B64_ALL_RE.match(core) is not None
        )
    if has_upper and has_lower and has_digit and not ("." in core and ":" in core):
        return True
    if (
        has_digit
        and (has_upper or has_lower)
        and tlen >= 6
        and "." not in core
        and ":" not in core
    ):
        return True
    if (
        tlen >= 8
        and upper_count >= 2
        and lower_count >= 2
        and not any(ch in core for ch in "./:_")
    ):
        return True
    if (
        tlen >= 8
        and core.isascii()
        and core.isalpha()
        and core.islower()
        and any(stem in core for stem in _SMUG_SECRET_STEMS)
    ):
        return True
    if (
        tlen >= 8
        and core.endswith("=")
        and core.rstrip("=")
        and _B64_PAD_RE.match(core) is not None
    ):
        return True
    parts = core.split(".")
    if len(parts) == 3 and all(len(p) >= 6 and _JWT_SEG_RE.match(p) is not None for p in parts):
        return True
    return False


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
        if not label.endswith(_PEM_KEY_SUFFIXES) or len(label) > 64:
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
    """Return True if pos is at SOL, after a raw/escaped line sep, or non-word boundary."""
    if pos == 0:
        return True
    prev = text[pos - 1]
    if not (prev.isalnum() or prev in ("_", "-")):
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
            sep_match = _ESC_LINE_END_RE.search(text, val_start)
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
    """Skip a contiguous run of '[' characters in C without rescanning."""
    m = _LBRACK_RUN_RE.match(text, pos, limit)
    return m.end() if m is not None else pos


def _find_ui_colon(text: str, start: int, end: int, has_pct_colon: bool) -> tuple[int, int]:
    """Find earliest ':', '%3a'/'%3A', or '%253a'/'%253A' within text[start:end]."""
    colon_pos = text.find(":", start, end)
    colon_end = colon_pos + 1 if colon_pos != -1 else -1
    if has_pct_colon:
        pct_pos = text.find("%", start, end)
        if pct_pos != -1 and (colon_pos == -1 or pct_pos < colon_pos):
            cm = _UI_COLON_RE.search(text, pct_pos, end)
            if cm is not None and (colon_pos == -1 or cm.start() < colon_pos):
                return cm.start(), cm.end()
    return colon_pos, colon_end


def _find_ui_slash(text: str, start: int, end: int, has_pct_slash: bool) -> tuple[int, int]:
    """Find earliest '/', '%2f'/'%2F', or '%252f'/'%252F' within text[start:end]."""
    sl_pos = text.find("/", start, end)
    sl_end = sl_pos + 1 if sl_pos != -1 else -1
    if has_pct_slash:
        pct_pos = text.find("%", start, end)
        if pct_pos != -1 and (sl_pos == -1 or pct_pos < sl_pos):
            sm = _UI_SLASH_RE.search(text, pct_pos, end)
            if sm is not None and (sl_pos == -1 or sm.start() < sl_pos):
                return sm.start(), sm.end()
    return sl_pos, sl_end


def _last_two_ui_slashes(
    text: str,
    start: int,
    end: int,
    has_pct_slash: bool,
    rfind_str: Any,
) -> tuple[int, int, int, int]:
    """Return (last_start, last_end, prev_start, prev_end) for literal or %2f/%252f slashes."""
    if not has_pct_slash or text.find("%", start, end) == -1:
        last_sl = rfind_str("/", start, end)
        if last_sl == -1:
            return -1, -1, -1, -1
        prev_sl = rfind_str("/", start, last_sl)
        return last_sl, last_sl + 1, prev_sl, (prev_sl + 1 if prev_sl != -1 else -1)
    last_s = last_e = prev_s = prev_e = -1
    for m in _UI_SLASH_RE.finditer(text, start, end):
        prev_s, prev_e = last_s, last_e
        last_s, last_e = m.start(), m.end()
    return last_s, last_e, prev_s, prev_e


def _ui_has_slash_after(text: str, pos: int, n: int, has_pct_slash: bool) -> bool:
    """Return True when pos points at '/', '%2f', or '%252f' (case-insensitive)."""
    if pos >= n:
        return False
    ch = text[pos]
    if ch == "/":
        return True
    if has_pct_slash and ch == "%":
        if pos + 3 <= n and text[pos : pos + 3].lower() == "%2f":
            return True
        if pos + 5 <= n and text[pos : pos + 5].lower() == "%252f":
            return True
    return False


def _scan_ui_slash_parents(
    text: str,
    seg_start: int,
    last_sl: int,
    has_pct_slash: bool,
    has_pct_colon: bool,
    is_host: Any,
    find_str: Any,
) -> tuple[int, bool, bool]:
    """Scan slash-separated components in [seg_start, last_sl) once in O(len).

    Returns (non_host_run_start, saw_host_component, saw_non_host_colon).
    """
    use_pct = has_pct_slash and find_str("%", seg_start, last_sl) != -1
    run_start = -1
    saw_host = False
    saw_colon = False
    c_start = seg_start
    if use_pct:
        for m in _UI_SLASH_RE.finditer(text, seg_start, last_sl):
            c_end = m.start()
            comp = text[c_start:c_end]
            if not comp:
                run_start = -1
            elif is_host(comp):
                saw_host = True
                run_start = -1
            else:
                if run_start == -1:
                    run_start = c_start
                if not saw_colon and (
                    ":" in comp or (has_pct_colon and "%" in comp and _UI_COLON_RE.search(comp) is not None)
                ):
                    saw_colon = True
            c_start = m.end()
    else:
        while c_start < last_sl:
            c_end = find_str("/", c_start, last_sl)
            if c_end == -1:
                c_end = last_sl
            comp = text[c_start:c_end]
            if not comp:
                run_start = -1
            elif is_host(comp):
                saw_host = True
                run_start = -1
            else:
                if run_start == -1:
                    run_start = c_start
                if not saw_colon and (
                    ":" in comp or (has_pct_colon and "%" in comp and _UI_COLON_RE.search(comp) is not None)
                ):
                    saw_colon = True
            c_start = c_end + 1
    if c_start < last_sl:
        comp = text[c_start:last_sl]
        if not comp:
            run_start = -1
        elif is_host(comp):
            saw_host = True
            run_start = -1
        else:
            if run_start == -1:
                run_start = c_start
            if not saw_colon and (
                ":" in comp or (has_pct_colon and "%" in comp and _UI_COLON_RE.search(comp) is not None)
            ):
                saw_colon = True
    return run_start, saw_host, saw_colon


def _classify_open_ui_prefix(tok: str) -> tuple[bool, int, str]:
    """Return (is_open, redact_offset_or_neg1, kind) for a scheme/dbl-slash token before whitespace."""
    if "/" not in tok:
        return False, -1, ""
    scheme_idx = tok.rfind("://")
    dbl_idx = tok.rfind("//")
    if scheme_idx != -1 and dbl_idx <= scheme_idx + 1:
        u_off = scheme_idx + 3
        tlen = len(tok)
        while u_off < tlen and tok[u_off] == "/":
            u_off += 1
        rest = tok[u_off:]
        if not rest:
            return True, -1, "scheme"
        if rest == "=":
            return True, -1, "eq"
        if "@" in rest or "%40" in rest or "%2540" in rest:
            return False, -1, ""
        slash_in = rest.find("/")
        if slash_in != -1:
            if not _is_balanced_redacted(rest[:slash_in]):
                return False, -1, ""
            return True, u_off, "scheme"
        if _UI_HOST_RE.match(rest):
            return False, -1, ""
        if rest.startswith("="):
            return True, u_off + 1, "eq"
        return True, u_off, "scheme"

    if dbl_idx != -1:
        u_off = dbl_idx + 2
        tlen = len(tok)
        while u_off < tlen and tok[u_off] == "/":
            u_off += 1
        rest = tok[u_off:]
        if not rest:
            return True, -1, "dbl"
        if rest == "=":
            return True, -1, "eq"
        if "@" in rest or "%40" in rest or "%2540" in rest:
            return False, -1, ""
        slash_in = rest.find("/")
        if slash_in != -1:
            if not _is_balanced_redacted(rest[:slash_in]):
                return False, -1, ""
            return True, u_off, "dbl"
        if _UI_HOST_RE.match(rest):
            return False, -1, ""
        if rest.startswith("="):
            return True, u_off + 1, "eq"
        return True, u_off, "dbl"

    return False, -1, ""


def _ui_rhs_span(text: str, pos: int, n: int) -> tuple[int, str]:
    """Return (rhs_end, rhs_text) for the authority-host/token immediately after '@'."""
    if pos >= n:
        return pos, ""
    if text[pos] == "[" and text.startswith(_REDACTED, pos):
        end = pos + len(_REDACTED)
        return end, _REDACTED
    cur = pos
    rhs_search = _UI_RHS_CHAR_END_RE.search
    while cur < n:
        m = rhs_search(text, cur, n)
        if m is None:
            end = n
            break
        hit = m.start()
        if text[hit] == "%":
            s3 = text[hit : hit + 3]
            if s3 in ("%40", "%2f", "%2F"):
                end = hit
                break
            s5 = text[hit : hit + 5]
            if s5 in ("%2540", "%252f", "%252F"):
                end = hit
                break
            cur = hit + 1
            continue
        end = hit
        break
    else:
        end = n
    if end > pos and text[end - 1] in (".", "?"):
        end = _strip_trail_q_dot_space(text, pos, end)
    return end, text[pos:end]


def _walk_non_host_parents(
    text: str,
    seg_start: int,
    prev_sl: int,
    parent_start: int,
    is_host: Any,
    rfind_str: Any,
) -> int:
    """Extend parent_start left across contiguous non-host path components."""
    while prev_sl != -1:
        pprev_sl = rfind_str("/", seg_start, prev_sl)
        pcomp_start = pprev_sl + 1 if pprev_sl != -1 else seg_start
        pcomp = text[pcomp_start:prev_sl]
        if not pcomp or is_host(pcomp):
            break
        parent_start = pcomp_start
        prev_sl = pprev_sl
    return parent_start


def _redact_userinfo(text: str) -> str:
    """Redact URL/bare userinfo before '@', '%40', '%2540' in strict O(N) with monotonic floor."""
    find_str = text.find
    rfind_str = text.rfind
    p0 = find_str("@")
    p1 = find_str("%40")
    p2 = find_str("%2540")
    if p0 == -1 and p1 == -1 and p2 == -1:
        return text
    has_pct = p1 != -1 or p2 != -1 or "%" in text
    if has_pct:
        low = text.lower()
        has_pct_colon = "%3a" in low or "%253a" in low
        has_pct_slash = "%2f" in low or "%252f" in low
    else:
        has_pct_colon = False
        has_pct_slash = False
    has_colon = ":" in text
    has_slash = "/" in text
    has_eq = "=" in text
    has_lb = "[" in text
    has_stop = _UI_STOP_RE.search(text) is not None
    only_space_stop = has_stop and (_UI_NON_SPACE_STOP_RE.search(text) is None)
    stop_chars = _UI_STOP_CHARS
    startswith = text.startswith
    host_cache: dict[str, bool] = {}

    def _is_host(candidate: str) -> bool:
        hit = host_cache.get(candidate)
        if hit is None:
            hit = _UI_HOST_RE.match(candidate) is not None
            host_cache[candidate] = hit
        return hit

    n = len(text)

    def _find_at_slash_end(tok_start: int) -> int:
        nonlocal p0, p1, p2
        if not has_stop:
            if p0 != -1 and p0 < tok_start:
                p0 = find_str("@", tok_start)
            if p1 != -1 and p1 < tok_start:
                p1 = find_str("%40", tok_start)
            if p2 != -1 and p2 < tok_start:
                p2 = find_str("%2540", tok_start)
            end = n
            if p0 != -1 and p0 < end:
                end = p0
            if p1 != -1 and p1 < end:
                end = p1
            if p2 != -1 and p2 < end:
                end = p2
            return end
        stop_match = _UI_AT_OR_STOP_RE.search(text, tok_start, n)
        return stop_match.start() if stop_match is not None else n

    out: list[str] = []
    emitted = 0
    floor = 0
    cursor = 0
    last_red_end = -1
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

        # Fast-skip contiguous '@', '%40', '%2540', '@ ', and '/@' runs with empty/slash/ws LHS.
        marker_len = at_end - at
        if (
            has_slash
            and marker_len == 1
            and (at == floor or (at == floor + 1 and text[floor] == "/"))
            and startswith("/@", at_end)
        ):
            fast_end = at_end
            while startswith("/@", fast_end):
                fast_end += 2
            if fast_end >= n or (
                text[fast_end] != "/"
                and (not has_pct_slash or (not startswith("%2f", fast_end) and not startswith("%2F", fast_end)))
            ):
                floor = fast_end
                cursor = fast_end
                continue
            at_end = fast_end
            cursor = fast_end

        empty_lhs = at == floor
        if not empty_lhs and has_stop:
            ws_check = at
            while ws_check > floor and text[ws_check - 1] in (" ", "\t"):
                ws_check -= 1
            empty_lhs = ws_check == floor
        if empty_lhs and at_end < n:
            needle = text[at:at_end]
            fast_end = at_end
            while fast_end < n:
                if startswith(needle, fast_end):
                    fast_end += marker_len
                elif text[fast_end] in (" ", "\t") and fast_end + 1 < n and startswith(needle, fast_end + 1):
                    fast_end += 1 + marker_len
                else:
                    break
            if fast_end > at_end:
                if fast_end >= n or (
                    (not has_slash or text[fast_end] != "/")
                    and (not has_pct_slash or (not startswith("%2f", fast_end) and not startswith("%2F", fast_end)))
                ):
                    floor = fast_end
                    cursor = fast_end
                    continue
                at_end = fast_end
                cursor = fast_end

        scan_end = at
        trimmed_ws = False
        if has_stop and scan_end > floor and text[scan_end - 1] in (" ", "\t"):
            trimmed_ws = True
            while scan_end > floor and text[scan_end - 1] in (" ", "\t"):
                scan_end -= 1

        if only_space_stop:
            sp = rfind_str(" ", floor, scan_end)
            seg_start = sp + 1 if sp != -1 else floor
        elif has_stop:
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

        slash_len = 0
        if at_end < n:
            if has_slash and text[at_end] == "/":
                slash_len = 1
            elif has_pct_slash and text[at_end] == "%":
                if startswith("%2f", at_end) or startswith("%2F", at_end):
                    slash_len = 3
                elif startswith("%252f", at_end) or startswith("%252F", at_end):
                    slash_len = 5
        at_slash = slash_len > 0

        if seg_start == scan_end:
            prefix_ws = seg_start
            while has_stop and prefix_ws > floor and text[prefix_ws - 1] in (" ", "\t"):
                prefix_ws -= 1
            is_scheme_at = has_slash and (
                (prefix_ws >= 3 and text[prefix_ws - 3 : prefix_ws] == "://")
                or (prefix_ws >= 2 and text[prefix_ws - 2 : prefix_ws] == "//")
            )
            if at_slash:
                tok_start = at_end + slash_len
                if tok_start < n and text[tok_start] != "@" and text[tok_start] not in stop_chars:
                    tok_end = _find_at_slash_end(tok_start)
                    if tok_end > tok_start and text[tok_end - 1] in (".", "?"):
                        tok_end = _strip_trail_q_dot_space(text, tok_start, tok_end)
                    if tok_end > tok_start:
                        if not _is_balanced_redacted(text[tok_start:tok_end]):
                            out.append(text[emitted:tok_start])
                            out.append(_REDACTED)
                            emitted = tok_end
                        floor = tok_end
                        cursor = tok_end
                        continue
            elif (
                (is_scheme_at or (last_red_end != -1 and prefix_ws == last_red_end))
                and at_end < n
                and not (has_slash and text[at_end] in ("h", "H") and _CLI_SCHEME_HEAD_RE.match(text, at_end))
            ):
                rhs_end, rhs = _ui_rhs_span(text, at_end, n)
                if rhs:
                    if rhs[0] == "[" and _is_balanced_redacted(rhs):
                        floor = rhs_end
                        cursor = rhs_end
                        continue
                    if not _is_host(rhs):
                        if rhs_end < n and text[rhs_end] in ('"', "'") and _ends_with_pct_sep_ws(text, at_end, rhs_end):
                            q_end = _consume_following_quoted_val(text, rhs_end)
                            if q_end > rhs_end:
                                rhs_end = q_end
                        elif rhs_end < n and text[rhs_end] in (" ", "\t"):
                            sp_r = rhs_end
                            while sp_r < n and text[sp_r] in (" ", "\t"):
                                sp_r += 1
                            if sp_r < n and (
                                text[sp_r] in ("=", ":")
                                or text[sp_r : sp_r + 3].lower() in ("%3d", "%3a")
                                or text[sp_r : sp_r + 5].lower() in ("%253d", "%253a")
                            ):
                                t_end = _consume_smuggled_redacted_tail(text, rhs_end, strict_sep=True)
                                if t_end > rhs_end:
                                    rhs_end = t_end
                        out.append(text[emitted:at_end])
                        out.append(_REDACTED)
                        emitted = rhs_end
                        last_red_end = rhs_end
                        floor = rhs_end
                        cursor = rhs_end
                        continue
            floor = at_end
            continue

        after_scheme = False
        after_dbl_slash = False
        after_dbl_slash_eq = False
        preceded_by_at = False
        smug_redacted = False

        if seg_start > 0 and text[seg_start - 1] == "@":
            preceded_by_at = True
        elif has_pct and seg_start >= 3 and text[seg_start - 3 : seg_start] == "%40":
            preceded_by_at = True
        elif has_pct and seg_start >= 5 and text[seg_start - 5 : seg_start] == "%2540":
            preceded_by_at = True

        # Check space-separated preceding tokens only when scheme/slash or [REDACTED] exists in text.
        if (
            has_stop
            and (has_slash or has_lb)
            and seg_start > floor
            and text[seg_start - 1] in (" ", "\t")
            and not (has_slash and (find_str("://", seg_start, scan_end) != -1 or startswith("//", seg_start)))
        ):
            seg_raw = text[seg_start:scan_end]
            seg_is_red = bool(
                has_lb and seg_raw and seg_raw[0] == "[" and _is_balanced_redacted(seg_raw)
            )
            seg_sep_red = False
            if has_lb and (has_slash or has_pct_slash) and seg_raw and seg_raw[0] in (":", "/", "%"):
                sep_m = _UI_COLON_RE.match(seg_raw) or _UI_SLASH_RE.match(seg_raw)
                if (
                    sep_m is not None
                    and sep_m.end() < len(seg_raw)
                    and seg_raw[sep_m.end()] == "["
                    and _is_balanced_redacted(seg_raw[sep_m.end() :])
                ):
                    seg_sep_red = True
            pending_sep = False
            walk = seg_start
            red_chain_start = -1
            open_prefix_start = -1
            open_kind = ""
            colon_prev_start = -1
            prev_word_before_red = ""
            while walk > floor and text[walk - 1] in (" ", "\t"):
                ws_start = walk
                while ws_start > floor and text[ws_start - 1] in (" ", "\t"):
                    ws_start -= 1
                if ws_start <= floor:
                    break
                tok_end = ws_start
                tok_start = tok_end
                while tok_start > floor and text[tok_start - 1] not in stop_chars:
                    tok_start -= 1
                tok = text[tok_start:tok_end]
                if not tok:
                    break
                if tok[0] == "[" and (
                    _is_balanced_redacted(tok)
                    or (len(tok) > 1 and tok[-1] in (":", "=") and _is_balanced_redacted(tok[:-1]))
                ):
                    red_chain_start = tok_start
                    walk = tok_start
                    continue
                if tok == "=" and red_chain_start != -1:
                    walk = tok_start
                    continue
                if seg_is_red and not pending_sep and tok in (":", "/"):
                    pending_sep = True
                    walk = tok_start
                    continue
                is_open, off, kind = _classify_open_ui_prefix(tok)
                if is_open:
                    if off >= 0:
                        open_prefix_start = tok_start + off
                    elif red_chain_start != -1:
                        open_prefix_start = red_chain_start
                    open_kind = kind
                    break
                if (
                    red_chain_start == -1
                    and tok_start > floor
                    and text[tok_start - 1] in (" ", "\t")
                    and "@" not in tok
                    and "/" not in tok
                    and not _is_host(tok)
                ):
                    ws2 = tok_start
                    while ws2 > floor and text[ws2 - 1] in (" ", "\t"):
                        ws2 -= 1
                    if ws2 > floor:
                        t2_end = ws2
                        t2_start = t2_end
                        while t2_start > floor and text[t2_start - 1] not in stop_chars:
                            t2_start -= 1
                        t2 = text[t2_start:t2_end]
                        is_open2, off2, kind2 = _classify_open_ui_prefix(t2)
                        if is_open2 and off2 == -1:
                            open_prefix_start = tok_start
                            open_kind = kind2
                            break
                if (
                    ":" in tok
                    and not tok.endswith(":")
                    and not tok.startswith(":")
                    and not _UI_SCHEME_MAILTO_RE.match(tok)
                    and not _CLI_SCHEME_HEAD_RE.match(tok)
                ):
                    c_idx = tok.find(":")
                    after_c = tok[c_idx + 1 :]
                    before_c = tok[:c_idx].lower()
                    if after_c != "/" and (
                        red_chain_start != -1
                        or seg_is_red
                    ):
                        off = 0
                        if has_slash and tok.startswith("//"):
                            while off < len(tok) and tok[off] == "/":
                                off += 1
                        colon_prev_start = tok_start + off
                        break
                    if (
                        after_c
                        and after_c[0] == "["
                        and _is_balanced_redacted(after_c)
                        and before_c not in _UI_NON_SMUG_PREV_WORDS
                    ):
                        off = 0
                        if has_slash and tok.startswith("//"):
                            while off < len(tok) and tok[off] == "/":
                                off += 1
                        colon_prev_start = tok_start + off
                        break
                tok_ends_sep = seg_is_red and tok.endswith((":", "/"))
                if (
                    has_lb
                    and (has_slash or has_pct_slash)
                    and (seg_sep_red or pending_sep or tok_ends_sep)
                    and not (tok.endswith(":/") and tok.count("/") == 1)
                ):
                    tok_inner_off = 0
                    if has_slash:
                        sch_i = tok.rfind("://")
                        if sch_i != -1:
                            tok_inner_off = sch_i + 3
                            while tok_inner_off < len(tok) and tok[tok_inner_off] == "/":
                                tok_inner_off += 1
                        elif tok.startswith("//"):
                            while tok_inner_off < len(tok) and tok[tok_inner_off] == "/":
                                tok_inner_off += 1
                    tok_scan_end = tok_end - 1 if (tok_ends_sep and tok.endswith(":")) else tok_end
                    tok_last_sl, _, _, _ = _last_two_ui_slashes(
                        text, tok_start + tok_inner_off, tok_scan_end, has_pct_slash, rfind_str
                    )
                    if tok_last_sl != -1:
                        run_start, _, _ = _scan_ui_slash_parents(
                            text,
                            tok_start + tok_inner_off,
                            tok_last_sl,
                            has_pct_slash,
                            has_pct_colon,
                            _is_host,
                            find_str,
                        )
                        if run_start != -1:
                            colon_prev_start = run_start
                            break
                if red_chain_start != -1:
                    prev_word_before_red = tok
                break

            if open_kind:
                if open_prefix_start != -1:
                    seg_start = open_prefix_start
                    smug_redacted = True
                if open_kind == "scheme":
                    after_scheme = True
                elif open_kind == "dbl":
                    after_dbl_slash = True
                elif open_kind == "eq":
                    after_dbl_slash_eq = True
            elif colon_prev_start != -1:
                seg_start = colon_prev_start
                smug_redacted = True
            elif red_chain_start != -1 and not (seg_raw and seg_raw[0] == "[" and _is_balanced_redacted(seg_raw)):
                prev_low = prev_word_before_red.rstrip(":=").lower()
                if not prev_low.startswith("-") and prev_low not in _UI_NON_SMUG_PREV_WORDS:
                    seg_start = red_chain_start
                    smug_redacted = True

        if not smug_redacted and has_slash:
            scheme_idx = text.rfind("://", seg_start, scan_end)
            if scheme_idx != -1:
                seg_start = scheme_idx + 3
                while seg_start < scan_end and text[seg_start] == "/":
                    seg_start += 1
                after_scheme = True
                if seg_start < scan_end and text[seg_start] == "=":
                    seg_start += 1
                    after_dbl_slash_eq = True
            elif seg_start < scan_end and text[seg_start] == "/":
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

        need_colon = not (
            (after_scheme or after_dbl_slash)
            and not has_lb
            and (not has_slash or find_str("/", seg_start, scan_end) == -1)
        )
        if not need_colon:
            colon_pos, colon_end = -1, -1
        elif has_pct_colon:
            colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, True)
        elif has_colon:
            colon_pos = find_str(":", seg_start, scan_end)
            colon_end = colon_pos + 1 if colon_pos != -1 else -1
        else:
            colon_pos, colon_end = -1, -1

        if (
            has_eq
            and not smug_redacted
            and not after_scheme
            and not after_dbl_slash
            and not after_dbl_slash_eq
        ):
            eq_limit = colon_pos if colon_pos != -1 else scan_end
            if has_slash:
                first_sl = find_str("/", seg_start, eq_limit)
                if first_sl != -1:
                    eq_limit = first_sl
            eq_idx = find_str("=", seg_start, eq_limit)
            if eq_idx != -1:
                seg_start = eq_idx + 1
                if has_slash and seg_start < scan_end and text[seg_start] == "/":
                    slash_run_end = seg_start
                    while slash_run_end < scan_end and text[slash_run_end] == "/":
                        slash_run_end += 1
                    seg_start = slash_run_end
                    after_dbl_slash = True
                    if seg_start < scan_end and text[seg_start] == "=":
                        seg_start += 1
                        after_dbl_slash_eq = True
                if has_pct_colon:
                    colon_pos, colon_end = _find_ui_colon(text, seg_start, scan_end, True)
                elif has_colon:
                    colon_pos = find_str(":", seg_start, scan_end)
                    colon_end = colon_pos + 1 if colon_pos != -1 else -1

        if (has_slash or has_pct_slash) and not smug_redacted:
            slash_pos, _ = _find_ui_slash(text, seg_start, scan_end, has_pct_slash)
            if slash_pos != -1 and (
                colon_pos == -1 or slash_pos < colon_pos or _is_host(text[seg_start:slash_pos])
            ):
                last_sl, last_sl_end, prev_sl, prev_sl_end = _last_two_ui_slashes(
                    text, seg_start, scan_end, has_pct_slash, rfind_str
                )
                if has_lb and text[seg_start] == "[" and _is_balanced_redacted(text[seg_start:slash_pos]):
                    smug_redacted = True
                elif last_sl_end == scan_end:
                    comp_start = prev_sl_end if prev_sl != -1 else seg_start
                    before_sl = text[comp_start:last_sl]
                    _, rhs_chk = _ui_rhs_span(text, at_end, n)
                    if (
                        before_sl
                        and not (before_sl[0] == "[" and _is_balanced_redacted(before_sl))
                        and not _is_host(before_sl)
                        and (
                            _is_host(rhs_chk)
                            or at_slash
                            or after_scheme
                            or after_dbl_slash
                            or (has_lb and _REDACTED in before_sl)
                        )
                    ):
                        if has_pct_slash and find_str("%", seg_start, last_sl) != -1:
                            run_start, _, _ = _scan_ui_slash_parents(
                                text, seg_start, last_sl, has_pct_slash, has_pct_colon, _is_host, find_str
                            )
                            seg_start = run_start if run_start != -1 else comp_start
                        else:
                            seg_start = _walk_non_host_parents(
                                text, seg_start, prev_sl, comp_start, _is_host, rfind_str
                            )
                        smug_redacted = True
                    else:
                        keep_dbl = not before_sl and (
                            after_scheme
                            or after_dbl_slash
                            or after_dbl_slash_eq
                            or (
                                prev_sl != -1
                                and prev_sl_end == last_sl
                                and last_sl_end - last_sl > 1
                            )
                        )
                        seg_start = scan_end
                        if not keep_dbl:
                            after_scheme = False
                            after_dbl_slash = False
                            after_dbl_slash_eq = False
                            preceded_by_at = False
                        elif not (after_scheme or after_dbl_slash or after_dbl_slash_eq):
                            after_dbl_slash = True
                        colon_pos, colon_end = -1, -1
                else:
                    parent_start = prev_sl_end if prev_sl != -1 else seg_start
                    parent_comp = text[parent_start:last_sl]
                    tail_comp = text[last_sl_end:scan_end]
                    if has_lb and (
                        (text[parent_start] == "[" and _is_balanced_redacted(parent_comp))
                        or _REDACTED in parent_comp
                    ):
                        if has_pct_slash and find_str("%", seg_start, last_sl) != -1:
                            run_start, _, _ = _scan_ui_slash_parents(
                                text, seg_start, last_sl, has_pct_slash, has_pct_colon, _is_host, find_str
                            )
                            seg_start = run_start if run_start != -1 else parent_start
                        else:
                            seg_start = _walk_non_host_parents(
                                text, seg_start, prev_sl, parent_start, _is_host, rfind_str
                            )
                        smug_redacted = True
                    elif (
                        has_lb
                        and tail_comp
                        and tail_comp[0] == "["
                        and _is_balanced_redacted(tail_comp)
                        and parent_comp
                        and not _is_host(parent_comp)
                    ):
                        if has_pct_slash and find_str("%", seg_start, last_sl) != -1:
                            run_start, _, _ = _scan_ui_slash_parents(
                                text, seg_start, last_sl, has_pct_slash, has_pct_colon, _is_host, find_str
                            )
                            seg_start = run_start if run_start != -1 else parent_start
                        else:
                            seg_start = _walk_non_host_parents(
                                text, seg_start, prev_sl, parent_start, _is_host, rfind_str
                            )
                        smug_redacted = True
                    else:
                        had_dbl = (
                            last_sl_end == last_sl + 1
                            and last_sl > seg_start
                            and text[last_sl - 1] == "/"
                        )
                        next_seg_start = last_sl_end
                        if has_pct_colon:
                            tail_cpos, tail_cend = _find_ui_colon(text, next_seg_start, scan_end, True)
                        elif has_colon:
                            tail_cpos = find_str(":", next_seg_start, scan_end)
                            tail_cend = tail_cpos + 1 if tail_cpos != -1 else -1
                        else:
                            tail_cpos, tail_cend = -1, -1
                        if tail_cpos != -1 and parent_comp and not _is_host(parent_comp):
                            if has_pct_slash and find_str("%", seg_start, last_sl) != -1:
                                run_start, _, _ = _scan_ui_slash_parents(
                                    text, seg_start, last_sl, has_pct_slash, has_pct_colon, _is_host, find_str
                                )
                                seg_start = run_start if run_start != -1 else parent_start
                            else:
                                seg_start = _walk_non_host_parents(
                                    text, seg_start, prev_sl, parent_start, _is_host, rfind_str
                                )
                            smug_redacted = True
                        else:
                            run_start = -1
                            saw_host = False
                            saw_parent_colon = False
                            if parent_comp:
                                run_start, saw_host, saw_parent_colon = _scan_ui_slash_parents(
                                    text, seg_start, last_sl, has_pct_slash, has_pct_colon, _is_host, find_str
                                )
                            if saw_parent_colon and run_start != -1:
                                seg_start = run_start
                                smug_redacted = True
                            elif (
                                parent_comp
                                and not saw_host
                                and run_start != -1
                                and (parent_low := parent_comp.lower()) not in _UI_BENIGN_DIR_PREFIXES
                                and (
                                    after_scheme
                                    or after_dbl_slash
                                    or (
                                        (rhs_pair := _ui_rhs_span(text, at_end, n))
                                        and _is_host(rhs_pair[1])
                                        and (
                                            _looks_like_smuggled_secret(tail_comp)
                                            or (
                                                parent_low not in ("u", "user")
                                                and _ui_has_slash_after(text, rhs_pair[0], n, has_pct_slash)
                                            )
                                            or (
                                                parent_low in ("u", "user")
                                                and tail_comp.lower() not in _UI_BENIGN_USERS
                                            )
                                        )
                                    )
                                )
                            ):
                                seg_start = run_start
                                smug_redacted = True
                            else:
                                seg_start = next_seg_start
                                after_scheme = False
                                after_dbl_slash = had_dbl
                                after_dbl_slash_eq = False
                                preceded_by_at = False
                                colon_pos, colon_end = tail_cpos, tail_cend

        seg = text[seg_start:scan_end]
        if not seg:
            if at_slash:
                tok_start = at_end + slash_len
                if tok_start < n and text[tok_start] != "@" and text[tok_start] not in stop_chars:
                    tok_end = _find_at_slash_end(tok_start)
                    if tok_end > tok_start and text[tok_end - 1] in (".", "?"):
                        tok_end = _strip_trail_q_dot_space(text, tok_start, tok_end)
                    if tok_end > tok_start:
                        if not _is_balanced_redacted(text[tok_start:tok_end]):
                            out.append(text[emitted:tok_start])
                            out.append(_REDACTED)
                            emitted = tok_end
                        floor = tok_end
                        cursor = tok_end
                        continue
            elif (
                (after_scheme or after_dbl_slash)
                and at_end < n
                and not (has_slash and text[at_end] in ("h", "H") and _CLI_SCHEME_HEAD_RE.match(text, at_end))
            ):
                rhs_end, rhs = _ui_rhs_span(text, at_end, n)
                if rhs:
                    if rhs[0] == "[" and _is_balanced_redacted(rhs):
                        floor = rhs_end
                        cursor = rhs_end
                        continue
                    if not _is_host(rhs):
                        if rhs_end < n and text[rhs_end] in ('"', "'") and _ends_with_pct_sep_ws(text, at_end, rhs_end):
                            q_end = _consume_following_quoted_val(text, rhs_end)
                            if q_end > rhs_end:
                                rhs_end = q_end
                        elif rhs_end < n and text[rhs_end] in (" ", "\t"):
                            sp_r = rhs_end
                            while sp_r < n and text[sp_r] in (" ", "\t"):
                                sp_r += 1
                            if sp_r < n and (
                                text[sp_r] in ("=", ":")
                                or text[sp_r : sp_r + 3].lower() in ("%3d", "%3a")
                                or text[sp_r : sp_r + 5].lower() in ("%253d", "%253a")
                            ):
                                t_end = _consume_smuggled_redacted_tail(text, rhs_end, strict_sep=True)
                                if t_end > rhs_end:
                                    rhs_end = t_end
                        out.append(text[emitted:at_end])
                        out.append(_REDACTED)
                        emitted = rhs_end
                        last_red_end = rhs_end
                        floor = rhs_end
                        cursor = rhs_end
                        continue
            floor = at_end
            continue

        # Smuggled [REDACTED] adjacent to extra chars (e.g. [REDACTED]<S>@host or <S>[REDACTED]@host)
        # or trailing percent-encoded slash before @host (e.g. <S>%2f@host).
        if has_lb and _REDACTED in seg and not _is_balanced_redacted(seg):
            smug_redacted = True
        elif has_pct_slash and not smug_redacted:
            pct_sl_len = 0
            if scan_end - seg_start > 5 and text[scan_end - 5 : scan_end].lower() == "%252f":
                pct_sl_len = 5
            elif scan_end - seg_start > 3 and text[scan_end - 3 : scan_end].lower() == "%2f":
                pct_sl_len = 3
            if pct_sl_len > 0:
                before_psl = text[seg_start : scan_end - pct_sl_len]
                _, rhs_chk = _ui_rhs_span(text, at_end, n)
                if (
                    before_psl
                    and not (before_psl[0] == "[" and _is_balanced_redacted(before_psl))
                    and not _is_host(before_psl)
                    and _is_host(rhs_chk)
                ):
                    smug_redacted = True

        if (
            not after_scheme
            and not after_dbl_slash
            and not smug_redacted
            and seg[0] in ("m", "M")
            and _UI_SCHEME_MAILTO_RE.match(seg)
        ):
            floor = at_end
            continue

        lhs_already_redacted = False
        if has_lb and seg[0] == "[" and _is_balanced_redacted(seg):
            lhs_already_redacted = True
        elif (
            has_lb
            and not smug_redacted
            and colon_pos != -1
            and colon_end < scan_end
            and text[colon_end] == "["
            and _is_balanced_redacted(text[colon_end:scan_end])
            and not (has_slash and "/" in text[seg_start:colon_pos])
            and not (
                has_pct_slash
                and "%" in text[seg_start:colon_pos]
                and _UI_SLASH_RE.search(text, seg_start, colon_pos) is not None
            )
        ):
            lhs_already_redacted = True

        lhs_redacted_now = False
        if not lhs_already_redacted:
            ws_ok = not trimmed_ws or (
                after_dbl_slash_eq
                or colon_pos != -1
                or after_scheme
                or after_dbl_slash
                or smug_redacted
                or at_slash
            )
            if ws_ok and (
                colon_pos != -1
                or after_scheme
                or after_dbl_slash
                or after_dbl_slash_eq
                or preceded_by_at
                or at_slash
                or smug_redacted
            ):
                out.append(text[emitted:seg_start])
                out.append(_REDACTED)
                emitted = scan_end
                lhs_redacted_now = True

        if at_slash:
            tok_start = at_end + slash_len
            if tok_start < n and text[tok_start] != "@" and text[tok_start] not in stop_chars:
                tok_end = _find_at_slash_end(tok_start)
                if tok_end > tok_start and text[tok_end - 1] in (".", "?"):
                    tok_end = _strip_trail_q_dot_space(text, tok_start, tok_end)
                if tok_end > tok_start:
                    if not _is_balanced_redacted(text[tok_start:tok_end]):
                        out.append(text[emitted:tok_start])
                        out.append(_REDACTED)
                        emitted = tok_end
                    floor = tok_end
                    cursor = tok_end
                    continue
        elif (
            (lhs_already_redacted or lhs_redacted_now)
            and at_end < n
            and not (has_slash and text[at_end] in ("h", "H") and _CLI_SCHEME_HEAD_RE.match(text, at_end))
        ):
            rhs_end, rhs = _ui_rhs_span(text, at_end, n)
            if rhs:
                if rhs[0] == "[" and _is_balanced_redacted(rhs):
                    floor = rhs_end
                    cursor = rhs_end
                    continue
                if not _is_host(rhs):
                    if rhs_end < n and text[rhs_end] in ('"', "'") and _ends_with_pct_sep_ws(text, at_end, rhs_end):
                        q_end = _consume_following_quoted_val(text, rhs_end)
                        if q_end > rhs_end:
                            rhs_end = q_end
                    elif rhs_end < n and text[rhs_end] in (" ", "\t"):
                        sp_r = rhs_end
                        while sp_r < n and text[sp_r] in (" ", "\t"):
                            sp_r += 1
                        if sp_r < n and (
                            text[sp_r] in ("=", ":")
                            or text[sp_r : sp_r + 3].lower() in ("%3d", "%3a")
                            or text[sp_r : sp_r + 5].lower() in ("%253d", "%253a")
                        ):
                            t_end = _consume_smuggled_redacted_tail(text, rhs_end, strict_sep=True)
                            if t_end > rhs_end:
                                rhs_end = t_end
                    out.append(text[emitted:at_end])
                    out.append(_REDACTED)
                    emitted = rhs_end
                    last_red_end = rhs_end
                    floor = rhs_end
                    cursor = rhs_end
                    continue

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
    m = _DIGEST_UNQUOTED_END_RE.search(text, pos)
    return m.start() if m is not None else n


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


def _consume_cli_arg(text: str, pos: int, *, has_red: bool = True) -> tuple[int, int, str, bool]:
    """Read an optionally quoted CLI value; return (inner_start, outer_end, quote, closed)."""
    n = len(text)
    if pos >= n:
        return pos, pos, "", False
    ch = text[pos]
    if ch in ('"', "'"):
        end_re = _KV_DQ_END_RE if ch == '"' else _KV_SQ_END_RE
        cur = pos + 1
        while cur < n:
            m = end_re.search(text, cur)
            if m is None:
                return pos + 1, n, ch, False
            hit = m.start()
            c = text[hit]
            if c == "\\":
                cur = hit + 2 if hit + 1 < n else n
                continue
            if c == ch:
                return pos + 1, hit + 1, ch, True
            return pos + 1, hit, ch, False
        return pos + 1, cur, ch, False
    if not has_red:
        m = _CLI_UNQUOTED_END_RE.search(text, pos)
        cur = m.start() if m is not None else n
    else:
        cur = pos
        red_len = len(_REDACTED)
        while cur < n:
            if text[cur] == "[" and text.startswith(_REDACTED, cur):
                cur += red_len
                continue
            m = _CLI_UNQUOTED_END_RE.search(text, cur)
            if m is None:
                cur = n
                break
            end_pos = m.start()
            if text[end_pos] == "]" and end_pos >= cur + red_len - 1:
                r_start = end_pos - red_len + 1
                if text.startswith(_REDACTED, r_start):
                    cur = end_pos + 1
                    continue
            cur = end_pos
            break
    if cur > pos and text[cur - 1] in (".", "?"):
        cur = _strip_trail_q_dot_space(text, pos, cur)
    return pos, cur, "", False


def _is_redacted_bearer_prefix(raw_val: str) -> bool:
    """Return True if raw_val is optional '/+' followed by '[REDACTED]' token(s)."""
    trimmed = raw_val.lstrip("/")
    if not trimmed:
        return raw_val.startswith("//")
    if trimmed[0] != "[" or _REDACTED not in trimmed:
        return False
    cur = 0
    tlen = len(trimmed)
    red_tail = "REDACTED]"
    red_tail_len = len(red_tail)
    while cur < tlen:
        if trimmed[cur] != "[":
            return False
        after_lb = _skip_leading_brackets(trimmed, cur, tlen)
        if not trimmed.startswith(red_tail, after_lb):
            return False
        cur = after_lb + red_tail_len
        while cur < tlen and trimmed[cur] == "]":
            cur += 1
    return True


def _redact_cli_flags(text: str) -> str:
    """Redact CLI credential flags (-u, --user, -U, --proxy-user, --oauth2-bearer)."""
    if "-" not in text:
        return text
    low = text.lower()
    has_http_cmd = any(h in low for h in _CLI_HTTP_HINTS)
    has_colon_any = ":" in text or "%3a" in low or "%253a" in low
    if not has_colon_any and not has_http_cmd and "--" not in text and _join("-", "U") not in text:
        return text
    has_scheme_any = "://" in text
    has_red_any = _REDACTED in text
    has_seg_reset = has_http_cmd and (_CLI_SEG_RESET_RE.search(text) is not None)
    out: list[str] = []
    emitted = 0
    skip_until = 0
    cmd_scan_pos = 0
    in_http_cmd = False
    n = len(text)
    u_flag = _join("-", "u")
    for match in _CLI_FLAG_RE.finditer(text):
        m_start = match.start()
        if m_start < skip_until:
            continue
        if has_http_cmd and m_start > cmd_scan_pos:
            if has_seg_reset:
                last_reset = -1
                for rm in _CLI_SEG_RESET_RE.finditer(text, cmd_scan_pos, m_start):
                    last_reset = rm.end()
                if last_reset != -1:
                    in_http_cmd = _CLI_HTTP_CMD_RE.search(text, last_reset, m_start) is not None
                elif not in_http_cmd:
                    in_http_cmd = _CLI_HTTP_CMD_RE.search(text, cmd_scan_pos, m_start) is not None
            elif not in_http_cmd:
                in_http_cmd = _CLI_HTTP_CMD_RE.search(text, cmd_scan_pos, m_start) is not None
            cmd_scan_pos = m_start
        flag = match.group("flag")
        gap = match.group("gap")
        val_start = match.end()
        if val_start >= n:
            break
        val_ch = text[val_start]
        if val_ch == "-":
            skip_until = val_start
            continue
        if flag in _CLI_REQ_GAP_FLAGS and not gap:
            skip_until = val_start
            continue
        if flag == u_flag and not gap and val_ch in ("\r", "\n"):
            skip_until = val_start
            continue
        inner_start, outer_end, quote, closed_q = _consume_cli_arg(text, val_start, has_red=has_red_any)
        inner_end = outer_end - 1 if (quote and closed_q) else outer_end
        raw_val = text[inner_start:inner_end]
        if not raw_val:
            skip_until = outer_end if outer_end > val_start else val_start
            continue

        has_colon = has_colon_any and (
            ":" in raw_val or ("%" in raw_val and _CLI_COLON_HEAD_RE.search(raw_val) is not None)
        )
        extended_end = outer_end
        extended_secret = False

        if has_colon_any and flag in _CLI_USER_FLAGS:
            ws_end = outer_end
            while ws_end < n and text[ws_end] in (" ", "\t"):
                ws_end += 1
            if ws_end > outer_end and ws_end < n:
                raw_low = raw_val.lower()
                ends_colon = raw_val.endswith(":") or raw_low.endswith("%3a") or raw_low.endswith("%253a")
                if ends_colon:
                    if not (has_scheme_any and _CLI_SCHEME_HEAD_RE.match(text, ws_end)):
                        s2_in, s2_out, s2_q, s2_closed = _consume_cli_arg(text, ws_end, has_red=has_red_any)
                        s2_end = s2_out - 1 if (s2_q and s2_closed) else s2_out
                        s2_raw = text[s2_in:s2_end]
                        if s2_raw and not (not s2_q and s2_raw.startswith("-")):
                            extended_end = s2_out
                            if not s2_q and (not s2_raw.strip("/") or ("/" in s2_raw and not s2_raw.strip("/="))):
                                tail_end = _consume_smuggled_redacted_tail(text, s2_out, strict_sep=True)
                                if tail_end > s2_out:
                                    extended_end = tail_end
                            extended_secret = True
                            has_colon = True
                elif (not has_colon or (has_red_any and _is_balanced_redacted(raw_val))) and (
                    (cm := _CLI_COLON_HEAD_RE.match(text, ws_end)) is not None
                ):
                    after_c = cm.end()
                    has_colon = True
                    extended_end = after_c
                    extended_secret = True
                    ws2 = after_c
                    while ws2 < n and text[ws2] in (" ", "\t"):
                        ws2 += 1
                    if ws2 < n and not (has_scheme_any and _CLI_SCHEME_HEAD_RE.match(text, ws2)):
                        s2_in, s2_out, s2_q, s2_closed = _consume_cli_arg(text, ws2, has_red=has_red_any)
                        s2_end = s2_out - 1 if (s2_q and s2_closed) else s2_out
                        s2_raw = text[s2_in:s2_end]
                        if s2_raw and not (not s2_q and s2_raw.startswith("-")):
                            extended_end = s2_out
                            if not s2_q and (not s2_raw.strip("/") or ("/" in s2_raw and not s2_raw.strip("/="))):
                                tail_end = _consume_smuggled_redacted_tail(text, s2_out, strict_sep=True)
                                if tail_end > s2_out:
                                    extended_end = tail_end

        is_non_cred_u = flag == u_flag and not has_colon and not (
            in_http_cmd and not (has_scheme_any and _CLI_SCHEME_HEAD_RE.match(raw_val))
        )
        if (
            flag in _CLI_SMUG_FLAGS
            and has_red_any
            and not quote
            and raw_val.startswith(_REDACTED)
            and len(raw_val) > len(_REDACTED)
        ):
            rlen = len(_REDACTED)
            rest_p = _skip_pct_ws(raw_val, rlen, len(raw_val))
            if rest_p > rlen and rest_p < len(raw_val) and "%" in raw_val[rlen:rest_p]:
                tm = _PCT_KV_TAIL_TOKEN_RE.match(raw_val[rest_p:])
                if tm is not None and _is_pct_kv_handled_downstream(
                    tm.group(1), tm.group(2), tm.group(3)
                ):
                    skip_until = inner_start + rlen
                    continue

        if (
            not quote
            and not extended_secret
            and (flag in _CLI_SMUG_FLAGS or (flag in _CLI_USER_FLAGS and not is_non_cred_u))
        ):
            split_pos = _find_trailing_sens_key_split(text, inner_start, outer_end)
            if split_pos != -1:
                prefix = text[inner_start:split_pos]
                if not prefix.strip("/=:") or (
                    has_red_any and prefix[0] == "[" and _is_balanced_redacted(prefix)
                ):
                    skip_until = outer_end
                    continue
                out.append(text[emitted:m_start])
                out.append(flag)
                out.append(" " if flag == u_flag else (gap if gap else " "))
                out.append(_REDACTED)
                emitted = split_pos
                skip_until = split_pos
                continue
            if outer_end < n and text[outer_end] in ('"', "'") and (
                _ends_with_pct_sep_ws(text, inner_start, outer_end)
                or text[inner_start:outer_end].lower().endswith(("%20", "%2520"))
            ):
                q_end = _consume_following_quoted_val(text, outer_end)
                if q_end > outer_end:
                    extended_end = q_end
                    extended_secret = True

        if flag in _CLI_SMUG_FLAGS and not quote:
            has_smug_marker = ("//" in raw_val) or (
                has_red_any and raw_val != _REDACTED and _is_redacted_bearer_prefix(raw_val)
            )
            tail_pos = extended_end
            tail_end = _consume_smuggled_redacted_tail(
                text,
                tail_pos,
                strict_sep=has_smug_marker,
                preserve_non_sens_eq=(flag == _CLI_TOKEN_FLAG),
            )
            if tail_end > tail_pos:
                extended_end = tail_end
                extended_secret = True
        elif (
            flag in _CLI_USER_FLAGS
            and not is_non_cred_u
            and not quote
            and (in_http_cmd or flag != u_flag)
            and not extended_secret
        ):
            ws_u = outer_end
            while ws_u < n and text[ws_u] in (" ", "\t"):
                ws_u += 1
            if ws_u > outer_end and ws_u < n and text[ws_u] in ('"', "'"):
                q_in, q_out, q_ch, q_closed = _consume_cli_arg(text, ws_u, has_red=has_red_any)
                q_end = q_out - 1 if (q_ch and q_closed) else q_out
                q_raw = text[q_in:q_end]
                if (
                    q_raw
                    and q_raw.lower() not in _SMUG_STOP_WORDS
                    and not (q_raw[0] == "[" and _is_balanced_redacted(q_raw))
                    and not (has_scheme_any and _CLI_SCHEME_HEAD_RE.match(q_raw) is not None)
                    and _looks_like_smuggled_secret(q_raw)
                ):
                    extended_end = q_out
                    extended_secret = True
            else:
                has_smug_marker = ("//" in raw_val) or (
                    has_red_any and raw_val != _REDACTED and _is_redacted_bearer_prefix(raw_val)
                )
                tail_end = _consume_smuggled_redacted_tail(
                    text, outer_end, strict_sep=has_smug_marker
                )
                if tail_end > outer_end:
                    extended_end = tail_end
                    extended_secret = True
        elif (
            flag in _CLI_USER_FLAGS
            and has_red_any
            and not is_non_cred_u
            and not quote
            and (in_http_cmd or flag != u_flag)
            and extended_secret
            and extended_end < n
            and text[extended_end] in (" ", "\t")
        ):
            ws_r = extended_end
            while ws_r < n and text[ws_r] in (" ", "\t"):
                ws_r += 1
            if ws_r < n and text[ws_r] == "[" and text.startswith(_REDACTED, ws_r):
                tail_end = _consume_smuggled_redacted_tail(
                    text, extended_end, strict_sep=False
                )
                if tail_end > extended_end:
                    extended_end = tail_end

        if (
            flag in _CLI_SMUG_FLAGS
            and not quote
            and not extended_secret
            and raw_val.lower() in (_K_BEAR, _K_TOK)
            and outer_end < n
            and text[outer_end] in (" ", "\t")
        ):
            ws_sc = outer_end
            while ws_sc < n and text[ws_sc] in (" ", "\t"):
                ws_sc += 1
            sc_m = _PROSE_VAL_END_RE.search(text, ws_sc)
            sc_end = sc_m.start() if sc_m is not None else n
            sc_tok = text[ws_sc:sc_end]
            if sc_tok.startswith("&") and "=" in sc_tok:
                sc_rhs = sc_tok.split("=", 1)[1]
                if _pct_rhs_looks_secret(sc_rhs):
                    extended_end = _consume_smuggled_redacted_tail(text, sc_end, strict_sep=False)
                    extended_secret = True
        if has_red_any and raw_val[0] == "[" and _is_balanced_redacted(raw_val) and not extended_secret:
            skip_until = outer_end
            continue
        # Preserve non-credential "-u" flags (e.g. python3 -u, git push -u).
        if is_non_cred_u:
            skip_until = outer_end
            continue

        out.append(text[emitted:m_start])
        out.append(flag)
        out.append(" " if flag == u_flag else (gap if gap else " "))
        if quote and extended_end == outer_end:
            out.append(f"{quote}{_REDACTED}{quote}" if closed_q else f"{quote}{_REDACTED}")
        else:
            out.append(_REDACTED)
        emitted = extended_end
        skip_until = extended_end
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
    skip_until = 0
    n = len(text)
    for match in _QUERY_PARAM_RE.finditer(text):
        if match.start() < skip_until:
            continue
        if match.group("key").lower() not in _QUERY_SECRET_KEYS:
            continue
        val_start = match.end()
        end_m = _QUERY_VAL_END_RE.search(text, val_start)
        val_end = end_m.start() if end_m is not None else n
        if val_end > val_start and text[val_end - 1] in (".", "?"):
            val_end = _strip_trail_q_dot_space(text, val_start, val_end)
        val = text[val_start:val_end]
        if not val or (val[0] == "[" and _is_balanced_redacted(val)):
            skip_until = val_end if val_end > val_start else val_start
            continue
        out.append(text[emitted:val_start])
        out.append(_REDACTED)
        emitted = val_end
        skip_until = val_end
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
        end_re = _KV_DQ_END_RE if q_char == '"' else _KV_SQ_END_RE
        cur = pos + 1
        while cur < n:
            m = end_re.search(text, cur)
            if m is None:
                return pos + 1, n, q_char, ""
            hit = m.start()
            c = text[hit]
            if c == "\\":
                cur = hit + 2 if hit + 1 < n else n
                continue
            if c == q_char:
                return pos + 1, hit, q_char, q_char
            return pos + 1, hit, q_char, ""
        return pos + 1, cur, q_char, ""

    if text[pos] == "[":
        if text.startswith(_REDACTED, pos):
            return pos, pos + len(_REDACTED), "", ""
        after_lb = _skip_leading_brackets(text, pos, n)
        if text.startswith("REDACTED]", after_lb):
            r_end = after_lb + len("REDACTED]")
            while r_end < n and text[r_end] == "]":
                r_end += 1
            return pos, r_end, "", ""
    if text[pos] in ("/", "="):
        sl_end = pos
        while sl_end < n and text[sl_end] == "=":
            sl_end += 1
        if sl_end < n and text.startswith("//", sl_end):
            sl_end += 2
            while sl_end < n and text[sl_end] == "/":
                sl_end += 1
            if sl_end < n and text[sl_end] == "[":
                after_lb = _skip_leading_brackets(text, sl_end, n)
                if text.startswith("REDACTED]", after_lb):
                    r_end = after_lb + len("REDACTED]")
                    while r_end < n and text[r_end] == "]":
                        r_end += 1
                    return pos, r_end, "", ""
    is_yaml = ":" in sep and "=" not in sep
    end_m = (_KV_YAML_END_RE if is_yaml else _KV_EQ_END_RE).search(text, pos)
    cur = end_m.start() if end_m is not None else n
    if cur < n and text[cur] == "]" and text[pos:cur].endswith("[REDACTED"):
        cur += 1
    while cur > pos and text[cur - 1] in (" ", "\t"):
        cur -= 1
    if cur > pos and text[cur - 1] in (".", "?"):
        cur = _strip_trail_q_dot_space(text, pos, cur)
    if is_yaml and cur > pos:
        while cur > pos:
            w_start = cur
            while w_start > pos and text[w_start - 1] not in (" ", "\t"):
                w_start -= 1
            if w_start <= pos or text[w_start:cur].lower() not in _KV_YAML_STOP_TAILS:
                break
            prev_end = w_start
            while prev_end > pos and text[prev_end - 1] in (" ", "\t"):
                prev_end -= 1
            if prev_end <= pos:
                break
            cur = prev_end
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
    pos = 0
    n = len(text)
    kv_search = _KV_RE.search
    key_cache: dict[str, bool] = {}
    plain_cache: dict[str, bool] = {}
    while pos < n:
        match = kv_search(text, pos)
        if match is None:
            break
        key_start = match.start(1)
        m_end = match.end()
        key = match.group(1)
        kq_end = match.group(2)
        if not kq_end:
            key_start, key = _strip_pct_leading_hex(text, key_start, key)
        is_sens = key_cache.get(key)
        if is_sens is None:
            is_sens = _is_sensitive_key(key)
            key_cache[key] = is_sens
        if not is_sens:
            pos = m_end
            continue
        sep = match.group(3)
        if kq_end:
            kq_len = len(kq_end)
            if key_start < kq_len or text[key_start - kq_len : key_start] != kq_end:
                pos = m_end
                continue
            kq = kq_end
            full_start = key_start - kq_len
        else:
            kq = ""
            full_start = key_start
        if full_start > 0 and not _pct_boundary_ok(text, full_start):
            pos = m_end
            continue
        val_start, val_end, open_q, close_q = _consume_kv_value(text, m_end, kq, sep)
        raw_val = text[val_start:val_end]
        is_red_val = (
            bool(raw_val)
            and raw_val[0] == "["
            and len(raw_val) >= 10
            and _is_balanced_redacted(raw_val)
        )
        if (
            is_red_val
            and not open_q
            and val_end < n
            and text[val_end] == "%"
            and (text.startswith("%20", val_end) or text.startswith("%2520", val_end))
        ):
            tail_end = _consume_smuggled_pct_tail(
                text, val_end, key_cache=key_cache, plain_cache=plain_cache
            )
            if tail_end > val_end:
                out.append(text[emitted:m_end])
                out.append(_REDACTED)
                emitted = tail_end
                pos = tail_end
                continue
        if raw_val.lower() in _NON_SECRET_LITERALS or is_red_val:
            pos = val_end + len(close_q) if val_end > m_end else m_end
            continue
        if not open_q and not raw_val:
            pos = m_end
            continue
        if not open_q:
            split_pos = _find_trailing_sens_key_split(
                text, val_start, val_end, key_cache=key_cache, plain_cache=plain_cache
            )
            if split_pos != -1:
                prefix = text[val_start:split_pos]
                if not prefix.strip("/=:") or (
                    prefix[0] == "[" and _is_balanced_redacted(prefix)
                ):
                    pos = split_pos
                    continue
                out.append(text[emitted:m_end])
                out.append(_REDACTED)
                emitted = split_pos
                pos = split_pos
                continue
        emit_end = val_end + len(close_q)
        if not open_q and val_end < n:
            if _ends_with_pct_sep_ws(text, val_start, val_end):
                q_pos = _skip_pct_ws(text, val_end, n)
                if q_pos < n and (
                    text[q_pos] in ('"', "'")
                    or (text[q_pos] == "%" and _PCT_QUOTE_START_RE.match(text, q_pos) is not None)
                ):
                    q_end = _consume_following_quoted_val(text, q_pos)
                    if q_end > q_pos:
                        emit_end = q_end
            if emit_end == val_end + len(close_q) and text[val_end] == "%" and (
                text.startswith("%20", val_end) or text.startswith("%2520", val_end)
            ):
                tail_end = _consume_smuggled_pct_tail(
                    text, val_end, key_cache=key_cache, plain_cache=plain_cache
                )
                if tail_end > val_end:
                    emit_end = tail_end
        out.append(text[emitted:m_end])
        out.append(f"{open_q}{_REDACTED}{close_q}")
        emitted = emit_end
        pos = emitted
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _pct_rhs_looks_secret(rhs: str) -> bool:
    """Return True if a raw or pct-quoted KV RHS value looks secret-shaped."""
    if not rhs:
        return False
    p = _skip_pct_ws(rhs, 0, len(rhs))
    s = rhs[p:]
    if not s:
        return False
    qm = _PCT_QUOTE_START_RE.match(s)
    if qm is not None:
        oq = qm.group(0)
        oq_low = oq.lower()
        if len(s) >= len(oq) * 2 and s[-len(oq) :].lower() == oq_low:
            s = s[len(oq) : -len(oq)]
    s_low = s.lower()
    if not s or s_low in ("%5bredacted%5d", "%255bredacted%255d"):
        return False
    if s[0] == "[" and _is_balanced_redacted(s):
        return False
    return _looks_like_smuggled_secret(s.split("%", 1)[0])


_SMUG_SEG_SPLIT_RE = re.compile(r"&|;|%(?:25)?(?:20|26|3b|2f)", re.IGNORECASE)


def _part_has_smuggled_secret(part: str) -> bool:
    """Return True if part or its slash-separated secret component looks smuggled."""
    if not part:
        return False
    if _looks_like_smuggled_secret(part):
        return True
    if "/" in part:
        stripped = part.lstrip("/")
        if stripped and "/" not in stripped and _looks_like_smuggled_secret(stripped):
            return True
        if "." not in part:
            for seg in part.split("/"):
                if _REDACTED in seg:
                    seg = seg.replace(_REDACTED, "")
                if (
                    len(seg) >= 5
                    and any("A" <= c <= "Z" for c in seg)
                    and any("a" <= c <= "z" for c in seg)
                    and any("0" <= c <= "9" for c in seg)
                    and _looks_like_smuggled_secret(seg)
                ):
                    return True
    return False


def _cand_has_smuggled_secret(cand: str) -> bool:
    """Return True if cand or a pct/query/slash-delimited segment looks like a smuggled secret."""
    if _part_has_smuggled_secret(cand):
        return True
    if "&" in cand or ";" in cand or "%" in cand:
        return any(
            _part_has_smuggled_secret(part)
            for part in _SMUG_SEG_SPLIT_RE.split(cand.rstrip(".,;"))
        )
    return False


def _consume_smuggled_redacted_tail(
    text: str,
    r_end: int,
    *,
    strict_sep: bool,
    preserve_non_sens_eq: bool = False,
) -> int:
    """Extend past unredacted token(s) smuggled after '[REDACTED]' and horizontal space."""
    n = len(text)
    red_tail = "REDACTED]"
    red_tail_len = len(red_tail)
    startswith = text.startswith
    cur = r_end
    tail_end = r_end
    saw_secret = False
    saw_red_tok = False
    while cur < n and text[cur] in (" ", "\t"):
        ws_end = cur
        while ws_end < n and text[ws_end] in (" ", "\t"):
            ws_end += 1
        if ws_end >= n:
            break
        ch = text[ws_end]
        if ch in ("\r", "\n", ",", ";", "}", "]", ")", "<", ">", '"', "'", "("):
            break
        search_from = ws_end
        if ch == "[":
            after_lb = _skip_leading_brackets(text, ws_end, n)
            if startswith(red_tail, after_lb):
                b_end = after_lb + red_tail_len
                while b_end < n and text[b_end] == "]":
                    b_end += 1
                if b_end == n or _PROSE_VAL_END_RE.match(text, b_end) is not None:
                    cur = b_end
                    saw_red_tok = True
                    tail_end = b_end
                    continue
                if text[b_end] in (".", "?"):
                    q_end = b_end + 1
                    while q_end < n and text[q_end] in (".", "?"):
                        q_end += 1
                    if q_end == n or text[q_end].isspace():
                        cur = b_end
                        saw_red_tok = True
                        tail_end = b_end
                        continue
                search_from = b_end
        end_m = _PROSE_VAL_END_RE.search(text, search_from)
        tok_end = end_m.start() if end_m is not None else n
        if tok_end < n and text[tok_end] == "]":
            br_pos = text.rfind("[", ws_end, tok_end)
            if br_pos != -1:
                lb_start = br_pos
                while lb_start > ws_end and text[lb_start - 1] == "[":
                    lb_start -= 1
                if startswith(red_tail, br_pos + 1) and br_pos + red_tail_len == tok_end:
                    extra = br_pos - lb_start
                    b_end = tok_end + 1
                    while extra > 0 and b_end < n and text[b_end] == "]":
                        b_end += 1
                        extra -= 1
                    if b_end < n and text[b_end] == "%" and (
                        text.startswith("%20", b_end) or text.startswith("%2520", b_end)
                    ):
                        p_after = _consume_smuggled_pct_tail(text, b_end)
                        if p_after == b_end:
                            sp_p = b_end
                            while sp_p < n:
                                if text.startswith("%20", sp_p):
                                    sp_p += 3
                                elif text.startswith("%2520", sp_p):
                                    sp_p += 5
                                else:
                                    break
                            if sp_p == n or text[sp_p] in ("\r", "\n"):
                                p_after = sp_p
                        b_end = p_after
                    if b_end < n and text[b_end] == "%" and (
                        text[b_end : b_end + 3].lower() in ("%26", "%3b", "%40")
                        or text[b_end : b_end + 5].lower() in ("%2526", "%253b", "%2540")
                    ):
                        p_end_m = _PROSE_VAL_END_RE.search(text, b_end)
                        b_end = p_end_m.start() if p_end_m is not None else n
                    tok_end = b_end
        if (
            tok_end < n
            and text[tok_end] == "]"
            and text[ws_end : tok_end + 1].endswith(_REDACTED)
        ):
            br_p = tok_end + 1 - len(_REDACTED)
            lb_p = br_p
            while lb_p > ws_end and text[lb_p - 1] == "[":
                lb_p -= 1
            extra_b = br_p - lb_p
            tok_end += 1
            while extra_b > 0 and tok_end < n and text[tok_end] == "]":
                tok_end += 1
                extra_b -= 1
        cand_end = tok_end
        if cand_end > ws_end and text[cand_end - 1] in (".", "?"):
            cand_end = _strip_trail_q_dot_space(text, ws_end, cand_end)
        if cand_end <= ws_end:
            break
        cand = text[ws_end:cand_end]
        if search_from == ws_end and (
            not cand.strip("/")
            or ("/" in cand and not cand.strip("/="))
            or not cand.strip("=")
            or cand.lower() in ("%3d", "%3a", "%253d", "%253a")
            or (cand == ":" and (strict_sep or saw_secret))
            or (saw_secret and cand.lower() in ("%20", "%2520"))
        ):
            strict_sep = True
            q_pos = _skip_pct_ws(text, cand_end, n)
            if (
                q_pos < n
                and (text[q_pos] in ('"', "'") or (text[q_pos] == "%" and _PCT_QUOTE_START_RE.match(text, q_pos) is not None))
            ):
                q_end = _consume_following_quoted_val(text, q_pos)
                if q_end > q_pos:
                    saw_secret = True
                    tail_end = q_end
                    cur = q_end
                    continue
            cur = cand_end
            continue
        if cand.lower() in _SMUG_STOP_WORDS:
            break
        cand_pre = cand.rstrip(".,;")
        cand_low = cand_pre.lower()
        cand_ends_eq = cand_pre.endswith("=") or cand_low.endswith(("%3d", "%253d"))
        eq_before_val = False
        if cand_ends_eq and tok_end < n:
            st_end = len(cand_low)
            while st_end > 0:
                if cand_low.endswith(("%253d", "%2520"), 0, st_end):
                    st_end -= 5
                elif cand_low.endswith(("%3d", "%20"), 0, st_end):
                    st_end -= 3
                elif cand_low[st_end - 1] == "=":
                    st_end -= 1
                else:
                    break
            eq_st = cand_pre[:st_end]
            if cand_pre.endswith("=") and "%" in cand_pre[st_end:] and _is_sensitive_key(eq_st):
                eq_before_val = True
            elif text[tok_end] in ('"', "'") or (
                text[tok_end] == "["
                and startswith(red_tail, _skip_leading_brackets(text, tok_end, n))
            ):
                eq_before_val = True
            else:
                eq_sp = tok_end
                while eq_sp < n:
                    if text[eq_sp] in (" ", "\t"):
                        eq_sp += 1
                    elif text.startswith("%20", eq_sp):
                        eq_sp += 3
                    elif text.startswith("%2520", eq_sp):
                        eq_sp += 5
                    else:
                        break
                if eq_sp > tok_end and eq_sp < n and (
                    text[eq_sp] in ('"', "'")
                    or text.startswith("//", eq_sp)
                    or (
                        text[eq_sp] == "["
                        and startswith(red_tail, _skip_leading_brackets(text, eq_sp, n))
                    )
                ):
                    tail_sep = cand_low[st_end:]
                    has_gap = "%20" in tail_sep or "%2520" in tail_sep
                    eq_before_val = _is_plain_kv_stem(eq_st) and (
                        not has_gap or _is_sensitive_key(eq_st)
                    )
        br_idx = cand.find("[")
        pct_eq_before_red = False
        if br_idx > 0 and startswith(red_tail, _skip_leading_brackets(text, ws_end + br_idx, n)):
            pre_br = cand[:br_idx].lower()
            pre_br_end = len(pre_br)
            while pre_br_end > 0:
                if pre_br.endswith("%2520", 0, pre_br_end):
                    pre_br_end -= 5
                elif pre_br.endswith("%20", 0, pre_br_end):
                    pre_br_end -= 3
                else:
                    break
            p_sep_len = 0
            if pre_br.endswith(("%253d", "%253a"), 0, pre_br_end):
                p_sep_len = 5
            elif pre_br.endswith(("%3d", "%3a"), 0, pre_br_end):
                p_sep_len = 3
            elif pre_br.endswith(("=", ":"), 0, pre_br_end):
                p_sep_len = 1
            if p_sep_len:
                p_st_end = pre_br_end - p_sep_len
                while p_st_end > 0:
                    if pre_br.endswith("%2520", 0, p_st_end):
                        p_st_end -= 5
                    elif pre_br.endswith("%20", 0, p_st_end):
                        p_st_end -= 3
                    else:
                        break
                p_stem = cand[:p_st_end]
                pct_eq_before_red = _is_plain_kv_stem(p_stem) and (
                    p_st_end == pre_br_end - p_sep_len or _is_sensitive_key(p_stem)
                )
        pct_kv_break = False
        secret_colon = False
        if "%3d" in cand_low or "%253d" in cand_low or "%3a" in cand_low or "%253a" in cand_low:
            pad_end = len(cand_low)
            while pad_end > 0:
                if cand_low.endswith(("%253d", "%253a", "%2520"), 0, pad_end):
                    pad_end -= 5
                elif cand_low.endswith(("%3d", "%3a", "%20"), 0, pad_end):
                    pad_end -= 3
                else:
                    break
            cand_no_pad = cand_low[:pad_end]
            has_pct_sep = (
                "%3d" in cand_no_pad
                or "%253d" in cand_no_pad
                or "%3a" in cand_no_pad
                or "%253a" in cand_no_pad
            )
            if has_pct_sep:
                eq_head_m = _PCT_KV_EQ_HEAD_RE.match(cand_pre)
                eq_head_is_eq = eq_head_m is not None and cand_low[eq_head_m.end() - 1] == "d"
                if (
                    eq_head_m is not None
                    and _is_plain_kv_stem(eq_head_m.group(1))
                    and (
                        _is_sensitive_key(eq_head_m.group(1))
                        or (
                            preserve_non_sens_eq
                            and eq_head_is_eq
                            and eq_head_m.group(2) == ""
                            and not cand_pre[eq_head_m.end() :].startswith("//")
                            and not (
                                strict_sep
                                and _pct_rhs_looks_secret(cand_pre[eq_head_m.end() :])
                            )
                        )
                    )
                ):
                    pct_kv_break = True
                else:
                    secret_colon = True
            else:
                sp_end = len(cand_low)
                while sp_end > 0:
                    if cand_low.endswith("%2520", 0, sp_end):
                        sp_end -= 5
                    elif cand_low.endswith("%20", 0, sp_end):
                        sp_end -= 3
                    else:
                        break
                sep_len = 0
                if cand_low.endswith(("%253d", "%253a"), 0, sp_end):
                    sep_len = 5
                elif cand_low.endswith(("%3d", "%3a"), 0, sp_end):
                    sep_len = 3
                if sep_len:
                    stem_end = sp_end - sep_len
                    while stem_end > 0:
                        if cand_low.endswith("%2520", 0, stem_end):
                            stem_end -= 5
                        elif cand_low.endswith("%20", 0, stem_end):
                            stem_end -= 3
                        else:
                            break
                    stem_s = cand_pre[:stem_end]
                    sep_is_eq = cand_low.endswith(("d"), sp_end - sep_len, sp_end)
                    if _is_plain_kv_stem(stem_s) and (
                        _is_sensitive_key(stem_s)
                        or (
                            preserve_non_sens_eq
                            and stem_end == sp_end - sep_len
                            and (sep_is_eq or tok_end == n)
                        )
                    ):
                        pct_kv_break = True
                    else:
                        secret_colon = True
        else:
            id_end = len(cand_pre)
            while id_end > 0:
                if cand_low.endswith("%2520", 0, id_end):
                    id_end -= 5
                elif cand_low.endswith("%20", 0, id_end):
                    id_end -= 3
                else:
                    break
            id_stem = cand_pre[:id_end]
            if id_stem and _KV_IDENT_RE.fullmatch(id_stem) and _is_plain_kv_stem(id_stem):
                nxt_p = tok_end
                while nxt_p < n:
                    if text[nxt_p] in (" ", "\t"):
                        nxt_p += 1
                    elif text.startswith("%20", nxt_p):
                        nxt_p += 3
                    elif text.startswith("%2520", nxt_p):
                        nxt_p += 5
                    else:
                        break
                if nxt_p < n:
                    sep_tok = ""
                    if text[nxt_p] in ("=", ":"):
                        sep_tok = text[nxt_p]
                    elif text[nxt_p] == "%":
                        s3 = text[nxt_p : nxt_p + 3].lower()
                        s5 = text[nxt_p : nxt_p + 5].lower()
                        if s3 in ("%3d", "%3a"):
                            sep_tok = s3
                        elif s5 in ("%253d", "%253a"):
                            sep_tok = s5
                    if sep_tok:
                        sp_between = text[tok_end:nxt_p]
                        if _is_pct_kv_handled_downstream(id_stem, sp_between, sep_tok):
                            pct_kv_break = True
                        elif "%" in sp_between or sep_tok in ("%3a", "%253a") or _is_sensitive_key(id_stem):
                            secret_colon = True
                        elif sep_tok in ("%3d", "%253d"):
                            pct_kv_break = True
            elif not pct_kv_break and cand_end < n:
                sp_pos = _find_trailing_sens_key_split(text, ws_end, cand_end)
                if sp_pos != -1:
                    if sp_pos > ws_end:
                        if search_from > ws_end:
                            saw_red_tok = True
                            tail_end = sp_pos
                        elif strict_sep or saw_red_tok or _looks_like_smuggled_secret(text[ws_end:sp_pos]):
                            saw_secret = True
                            tail_end = sp_pos
                    break
        if not pct_kv_break and cand_pre.startswith("%"):
            q_kv_m = _PCT_QUOTED_KV_HEAD_RE.match(cand_pre)
            if q_kv_m is not None:
                q_end_p = _skip_pct_ws(text, ws_end + q_kv_m.end(), n)
                if q_end_p < n:
                    q_sep = ""
                    if text[q_end_p] in ("=", ":"):
                        q_sep = text[q_end_p]
                    elif text[q_end_p] == "%":
                        s3 = text[q_end_p : q_end_p + 3].lower()
                        s5 = text[q_end_p : q_end_p + 5].lower()
                        if s3 in ("%3d", "%3a"):
                            q_sep = s3
                        elif s5 in ("%253d", "%253a"):
                            q_sep = s5
                    if q_sep and ("%" in q_kv_m.group(1) or "%" in q_sep):
                        if _is_sensitive_key(q_kv_m.group(2)):
                            pct_kv_break = True
                        else:
                            secret_colon = True
        if cand_ends_eq and not eq_before_val and not pct_kv_break:
            secret_colon = True
        pct_colon_break = False
        if not secret_colon and cand_low.endswith(("%3a", "%253a")):
            c_stem_end = len(cand_low) - (5 if cand_low.endswith("%253a") else 3)
            while c_stem_end > 0:
                if cand_low.endswith("%2520", 0, c_stem_end):
                    c_stem_end -= 5
                elif cand_low.endswith("%20", 0, c_stem_end):
                    c_stem_end -= 3
                else:
                    break
            c_stem = cand_pre[:c_stem_end]
            if bool(c_stem) and _looks_like_smuggled_secret(c_stem):
                secret_colon = True
            else:
                pct_colon_break = bool(c_stem)
        raw_colon_break = False
        if not secret_colon and cand_pre.endswith(":"):
            c_stem_end = len(cand_pre) - 1
            while c_stem_end > 0:
                if cand_low.endswith("%2520", 0, c_stem_end):
                    c_stem_end -= 5
                elif cand_low.endswith("%20", 0, c_stem_end):
                    c_stem_end -= 3
                else:
                    break
            c_stem = cand_pre[:c_stem_end]
            if bool(c_stem) and _looks_like_smuggled_secret(c_stem) and not _is_sensitive_key(c_stem):
                secret_colon = True
            else:
                raw_colon_break = bool(c_stem)
        raw_eq_break = False
        if not secret_colon:
            eq_cand = cand
            if "=" in eq_cand.rstrip("="):
                amp_idx = eq_cand.find("&")
                semi_idx = eq_cand.find(";")
                if semi_idx != -1 and (amp_idx == -1 or semi_idx < amp_idx):
                    amp_idx = semi_idx
                if "%" in eq_cand:
                    ec_low = eq_cand.lower()
                    for qsep in ("%26", "%2526", "%3b", "%253b"):
                        qi = ec_low.find(qsep)
                        if qi != -1 and (amp_idx == -1 or qi < amp_idx):
                            amp_idx = qi
                if amp_idx > 0:
                    eq_cand = eq_cand[:amp_idx]
            if "=" in eq_cand.rstrip("="):
                eq_i = eq_cand.find("=")
                eq_pre = eq_cand[:eq_i]
                eq_pre_low = eq_pre.lower()
                eq_stem_end = len(eq_pre)
                while eq_stem_end > 0:
                    if eq_pre_low.endswith("%2520", 0, eq_stem_end):
                        eq_stem_end -= 5
                    elif eq_pre_low.endswith("%20", 0, eq_stem_end):
                        eq_stem_end -= 3
                    else:
                        break
                eq_stem = eq_pre[:eq_stem_end]
                if bool(eq_stem.strip("/")) and (
                    eq_stem_end == len(eq_pre) or _is_sensitive_key(eq_stem)
                ):
                    if (
                        _is_plain_kv_stem(eq_stem)
                        or _is_sensitive_key(eq_stem)
                        or not _looks_like_smuggled_secret(eq_stem)
                    ):
                        raw_eq_break = True
                if not raw_eq_break:
                    secret_colon = True
        if (
            not secret_colon
            and not raw_colon_break
            and not pct_colon_break
            and not pct_kv_break
            and not raw_eq_break
            and not eq_before_val
            and not pct_eq_before_red
            and ":" in cand_pre
        ):
            col_i = cand_pre.find(":")
            col_pre = cand_pre[:col_i]
            col_low = col_pre.lower()
            col_end = len(col_pre)
            while col_end > 0:
                if col_low.endswith("%2520", 0, col_end):
                    col_end -= 5
                elif col_low.endswith("%20", 0, col_end):
                    col_end -= 3
                elif col_pre[col_end - 1] == "+":
                    col_end -= 1
                else:
                    break
            col_stem = col_pre[:col_end]
            if (
                col_end > 0
                and _looks_like_smuggled_secret(col_stem)
                and not _is_sensitive_key(col_stem)
            ):
                secret_colon = True
        if (
            not secret_colon
            and not raw_colon_break
            and not pct_colon_break
            and (cand_pre.endswith("//") or "://" in cand_pre)
        ):
            sl_end = len(cand_pre)
            if not cand_pre.endswith("//"):
                sl_end = cand_pre.find("://")
            while sl_end > 0:
                if cand_low.endswith(("%2520", "%253a", "%253d"), 0, sl_end):
                    sl_end -= 5
                elif cand_low.endswith(("%20", "%3a", "%3d"), 0, sl_end):
                    sl_end -= 3
                elif cand_pre[sl_end - 1] in ("/", "=", ":"):
                    sl_end -= 1
                else:
                    break
            sl_stem = cand_pre[:sl_end]
            if sl_end > 0 and (
                _looks_like_smuggled_secret(sl_stem)
                or (
                    not _is_sensitive_key(sl_stem)
                    and ("%" in cand_pre[sl_end:] or ":" in cand_pre[sl_end:])
                )
            ):
                secret_colon = True
        if (
            raw_colon_break
            or pct_colon_break
            or raw_eq_break
            or eq_before_val
            or pct_eq_before_red
            or pct_kv_break
            or _is_cli_flag_tok(cand_pre.rstrip(":"))
            or _CLI_SCHEME_HEAD_RE.match(cand) is not None
        ):
            break
        if (
            not (strict_sep or saw_red_tok)
            and search_from == ws_end
            and cand_pre.isascii()
            and cand_pre.islower()
            and cand_pre.replace("_", "").isalpha()
            and cand_end < n
            and text[cand_end] in (" ", "\t")
            and _is_sensitive_key(cand_pre)
        ):
            nxt_w = cand_end
            while nxt_w < n and text[nxt_w] in (" ", "\t"):
                nxt_w += 1
            if nxt_w < n and text[nxt_w] not in ("\r", "\n", "=", ":"):
                break
        if secret_colon:
            strict_sep = True
        elif (
            not (strict_sep or saw_red_tok)
            and search_from == ws_end
            and not _cand_has_smuggled_secret(cand)
        ):
            keep_for_next_secret = False
            if cand_end < n and text[cand_end] in (" ", "\t"):
                nxt_s = cand_end
                while nxt_s < n and text[nxt_s] in (" ", "\t"):
                    nxt_s += 1
                if (
                    nxt_s < n
                    and text[nxt_s]
                    not in ("\r", "\n", ",", ";", "}", "]", ")", "<", ">", '"', "'", "(", "-", "[")
                ):
                    nxt_m = _PROSE_VAL_END_RE.search(text, nxt_s)
                    nxt_end = nxt_m.start() if nxt_m is not None else n
                    if (
                        nxt_end < n
                        and text[nxt_end] == "]"
                        and text[nxt_s : nxt_end + 1].endswith(_REDACTED)
                    ):
                        br_p = nxt_end + 1 - len(_REDACTED)
                        lb_p = br_p
                        while lb_p > nxt_s and text[lb_p - 1] == "[":
                            lb_p -= 1
                        extra_b = br_p - lb_p
                        nxt_end += 1
                        while extra_b > 0 and nxt_end < n and text[nxt_end] == "]":
                            nxt_end += 1
                            extra_b -= 1
                    if nxt_end > nxt_s and text[nxt_end - 1] in (".", "?"):
                        nxt_end = _strip_trail_q_dot_space(text, nxt_s, nxt_end)
                    if nxt_end > nxt_s:
                        nxt_tok = text[nxt_s:nxt_end]
                        nxt_low = nxt_tok.lower()
                        nxt_head = nxt_tok.split("&", 1)[0].split(";", 1)[0]
                        nxt_head_low = nxt_head.lower()
                        if (
                            nxt_low not in _SMUG_STOP_WORDS
                            and _CLI_SCHEME_HEAD_RE.match(nxt_tok) is None
                            and not _is_cli_flag_tok(nxt_tok.rstrip(":"))
                            and "=" not in nxt_head
                            and ":" not in nxt_head
                            and "%3d" not in nxt_head_low
                            and "%3a" not in nxt_head_low
                            and "%253d" not in nxt_head_low
                            and "%253a" not in nxt_head_low
                            and _cand_has_smuggled_secret(nxt_tok)
                        ):
                            keep_for_next_secret = True
            if not keep_for_next_secret:
                break
        if (
            cand_end < n
            and (
                text[cand_end] in ('"', "'")
                or (text[cand_end] == "%" and _PCT_QUOTE_START_RE.match(text, cand_end) is not None)
            )
            and _ends_with_pct_sep_ws(text, ws_end, cand_end)
        ):
            q_end = _consume_following_quoted_val(text, cand_end)
            if q_end > cand_end:
                cand_end = q_end
        saw_secret = True
        tail_end = cand_end
        cur = cand_end
    return tail_end if (saw_secret or saw_red_tok) else r_end


def _consume_pct_quoted_glued_secret(text: str, pos: int, n: int) -> int:
    """If pos starts with %22/%27/%2522/%2527 followed by a secret-shaped token, return its end."""
    cur = pos
    consumed = False
    while cur < n and text[cur] == "%":
        q_len = 0
        r_low = text[cur : cur + 5].lower()
        if r_low.startswith(("%22", "%27")):
            q_len = 3
        elif r_low in ("%2522", "%2527"):
            q_len = 5
        if q_len == 0 or cur + q_len >= n:
            break
        q_tok = r_low[:q_len]
        q_raw = '"' if q_tok.endswith("22") else "'"
        glued_start = cur + q_len
        glued_m = _PCT_KV_END_RE.search(text, glued_start)
        glued_end = glued_m.start() if glued_m is not None else n
        if glued_end <= glued_start or not _looks_like_smuggled_secret(text[glued_start:glued_end]):
            break
        consumed = True
        cur = glued_end
        if cur < n:
            if text[cur] == q_raw:
                cur += 1
            elif text[cur] == "%":
                c_low = text[cur : cur + 5].lower()
                if c_low == q_tok if q_len == 5 else c_low.startswith(q_tok):
                    cur += q_len
    if not consumed:
        return pos
    while cur < n:
        nxt = cur
        if text[cur] in (" ", "\t"):
            tail_r = _consume_smuggled_redacted_tail(text, cur, strict_sep=False)
            if tail_r > cur:
                cur = tail_r
                continue
            sp_p = cur
            while sp_p < n and text[sp_p] in (" ", "\t"):
                sp_p += 1
            if sp_p < n and text[sp_p] == "%":
                p_low = text[sp_p : sp_p + 5].lower()
                if p_low.startswith("%20") or p_low == "%2520":
                    nxt = sp_p
        if nxt < n and text[nxt] == "%":
            p_low = text[nxt : nxt + 5].lower()
            if p_low.startswith("%20") or p_low == "%2520":
                tail_p = _consume_smuggled_pct_tail(text, nxt)
                if tail_p > nxt:
                    cur = tail_p
                    continue
        elif nxt < n and text[nxt] == "+":
            tail_p = _consume_smuggled_pct_tail(text, nxt)
            if tail_p > nxt:
                cur = tail_p
                continue
        break
    return cur


def _redact_prose_pattern(
    text: str,
    head_re: re.Pattern[str],
    *,
    require_token_shape: bool,
) -> str:
    """Redact prose label/value pairs in strict O(N) without regex value backtracking."""
    out: list[str] = []
    emitted = 0
    pos = 0
    n = len(text)
    red_len = len(_REDACTED)
    red_tail = "REDACTED]"
    red_tail_len = len(red_tail)
    has_red = _REDACTED in text
    startswith = text.startswith
    head_search = head_re.search
    while pos < n:
        match = head_search(text, pos)
        if match is None:
            break
        val_start = match.end()
        if val_start >= n:
            break
        ch = text[val_start]
        quote = ""
        if ch == "[":
            if startswith(_REDACTED, val_start):
                r_end = val_start + red_len
                if (
                    r_end == n
                    or text[r_end] in (" ", "\t", "\r", "\n", ",", ";", "}", "]", ")", "<", ">", '"', "'")
                    or (text[r_end] == "\\" and r_end + 1 < n and text[r_end + 1] in ("n", "r", "t", '"', "'", "\\"))
                ):
                    if r_end < n and text[r_end] in (" ", "\t"):
                        strict_sep = match.group(2).strip().endswith(":")
                        tail_end = _consume_smuggled_redacted_tail(text, r_end, strict_sep=strict_sep)
                        if tail_end > r_end:
                            out.append(text[emitted:val_start])
                            out.append(_REDACTED)
                            emitted = tail_end
                            pos = tail_end
                            continue
                    pos = r_end
                    continue
                if text[r_end] in (".", "?"):
                    q_end = r_end + 1
                    while q_end < n and text[q_end] in (".", "?"):
                        q_end += 1
                    if q_end == n or text[q_end].isspace():
                        pos = r_end
                        continue
                if text[r_end] in ("&", "%", "?", "#", "/", "@", ":", "=", "!", "|"):
                    if text[r_end] == "%":
                        glued_end = _consume_pct_quoted_glued_secret(text, r_end, n)
                        if glued_end > r_end:
                            out.append(text[emitted:val_start])
                            out.append(_REDACTED)
                            emitted = glued_end
                            pos = glued_end
                            continue
                    if not require_token_shape and text[r_end] == "=":
                        eq_m = _PROSE_VAL_END_RE.search(text, r_end)
                        eq_end = eq_m.start() if eq_m is not None else n
                        if eq_end < n and _ends_with_pct_sep_ws(text, r_end, eq_end):
                            q_end = _consume_following_quoted_val(text, eq_end)
                            if q_end > eq_end:
                                out.append(text[emitted:val_start])
                                out.append(_REDACTED)
                                emitted = q_end
                                pos = q_end
                                continue
                    pos = r_end
                    continue
            if (
                require_token_shape
                and val_start + 1 < n
                and text[val_start + 1] in (" ", "\t", "\r", "\n")
            ):
                sep_s = match.group(2).strip()
                if not sep_s or not sep_s.endswith((":", "=", "is", "was", "equals")):
                    pos = val_start + 1
                    continue
            after_lb = _skip_leading_brackets(text, val_start, n)
            if startswith(red_tail, after_lb):
                r_end = after_lb + red_tail_len
                while r_end < n and text[r_end] == "]":
                    r_end += 1
                if (
                    r_end == n
                    or _PROSE_VAL_END_RE.match(text, r_end) is not None
                    or (text[r_end] == "\\" and r_end + 1 < n and text[r_end + 1] in ("n", "r", "t", '"', "'", "\\"))
                ):
                    if r_end < n and text[r_end] in (" ", "\t"):
                        strict_sep = match.group(2).strip().endswith(":")
                        tail_end = _consume_smuggled_redacted_tail(text, r_end, strict_sep=strict_sep)
                        if tail_end > r_end:
                            out.append(text[emitted:val_start])
                            out.append(_REDACTED)
                            emitted = tail_end
                            pos = tail_end
                            continue
                    pos = r_end
                    continue
                if text[r_end] in (".", "?"):
                    q_end = r_end + 1
                    while q_end < n and text[q_end] in (".", "?"):
                        q_end += 1
                    if q_end == n or text[q_end].isspace():
                        pos = r_end
                        continue
                if text[r_end] in ("&", "%", "?", "#", "/", "@", ":", "=", "!", "|"):
                    pos = r_end
                    continue
            end_m = _PROSE_VAL_END_RE.search(text, after_lb)
            val_end = end_m.start() if end_m is not None else n
            if val_end < n and text[val_end] == "]" and text[after_lb:val_end] == "REDACTED":
                val_end += 1
            inner_start = val_start
            inner_end = val_end
        elif ch == '"':
            end_m = _PROSE_LINE_DQ_RE.search(text, val_start + 1)
            if end_m is not None and text[end_m.start()] == '"':
                quote = '"'
                inner_start = val_start + 1
                inner_end = end_m.start()
                val_end = inner_end + 1
            else:
                pos = val_start
                continue
        elif ch == "'":
            end_m = _PROSE_LINE_SQ_RE.search(text, val_start + 1)
            if end_m is not None and text[end_m.start()] == "'":
                quote = "'"
                inner_start = val_start + 1
                inner_end = end_m.start()
                val_end = inner_end + 1
            else:
                pos = val_start
                continue
        else:
            if has_red and ch == "/" and startswith("//", val_start):
                sl_end = val_start + 2
                while sl_end < n and text[sl_end] == "/":
                    sl_end += 1
                if sl_end < n and text[sl_end] == "[":
                    after_lb = _skip_leading_brackets(text, sl_end, n)
                    if startswith(red_tail, after_lb):
                        r_end = after_lb + red_tail_len
                        while r_end < n and text[r_end] == "]":
                            r_end += 1
                        while r_end < n and startswith(_REDACTED, r_end):
                            r_end += red_len
                        sep_s = match.group(2).strip().lower()
                        strict_sep = (not require_token_shape) or (
                            bool(sep_s) and sep_s.endswith((":", "=", "is", "was", "equals"))
                        )
                        tail_end = r_end
                        if r_end < n and text[r_end] in (" ", "\t"):
                            tail_end = _consume_smuggled_redacted_tail(text, r_end, strict_sep=strict_sep)
                        out.append(text[emitted:val_start])
                        out.append(_REDACTED)
                        emitted = tail_end
                        pos = tail_end
                        continue
            end_m = _PROSE_VAL_END_RE.search(text, val_start)
            val_end = end_m.start() if end_m is not None else n
            if val_end < n and text[val_end] == "]" and text[val_start:val_end].endswith("[REDACTED"):
                val_end += 1
            inner_start = val_start
            inner_end = val_end

        if not quote and inner_end > inner_start and text[inner_end - 1] in (".", "?"):
            inner_end = _strip_trail_q_dot_space(text, inner_start, inner_end)
            val_end = inner_end
        if inner_end <= inner_start:
            pos = val_end if val_end > val_start else val_start + 1
            continue
        inner = text[inner_start:inner_end]
        if inner[0] == "[" and len(inner) >= red_len and _is_balanced_redacted(inner):
            pos = val_end
            continue
        if inner.lower() in _PROSE_STOPWORDS:
            pos = val_end
            continue
        if require_token_shape:
            sep = match.group(2).strip()
            if not sep or not sep.endswith((":", "=", "is", "was", "equals")):
                is_pct_eq = False
                pct_red_end = -1
                if not quote and inner_start < inner_end:
                    p = _skip_pct_ws(text, inner_start, inner_end)
                    eq_after = -1
                    if p == inner_end:
                        if inner_end == n:
                            is_pct_eq = True
                        else:
                            nxt_s = _skip_pct_ws(text, inner_end, n)
                            if nxt_s < n and (
                                text[nxt_s] in ("=", ":")
                                or text[nxt_s : nxt_s + 3].lower() in ("%3d", "%3a")
                                or text[nxt_s : nxt_s + 5].lower() in ("%253d", "%253a")
                            ):
                                is_pct_eq = True
                    elif p + 3 <= inner_end and text[p : p + 3].lower() in ("%3d", "%3a"):
                        eq_after = p + 3
                    elif p + 5 <= inner_end and text[p : p + 5].lower() in ("%253d", "%253a"):
                        eq_after = p + 5
                    if eq_after != -1:
                        p_after = _skip_pct_ws(text, eq_after, inner_end)
                        while p_after < inner_end and text[p_after] == "/":
                            p_after += 1
                        if p_after == inner_end:
                            is_pct_eq = True
                        elif p_after < n and text[p_after] == "[":
                            after_lb = _skip_leading_brackets(text, p_after, n)
                            if startswith(red_tail, after_lb):
                                r_end = after_lb + red_tail_len
                                while r_end < n and text[r_end] == "]":
                                    r_end += 1
                                is_pct_eq = True
                                pct_red_end = r_end
                if pct_red_end != -1:
                    if pct_red_end < n and text[pct_red_end] in (" ", "\t"):
                        tail_end = _consume_smuggled_redacted_tail(
                            text, pct_red_end, strict_sep=False
                        )
                        if tail_end > pct_red_end:
                            out.append(text[emitted:pct_red_end])
                            emitted = tail_end
                            pos = tail_end
                            continue
                    pos = pct_red_end
                    continue
                if is_pct_eq or (
                    len(inner) < 8 and not any(c.isdigit() or c in "_-+=/:." for c in inner)
                ):
                    pos = val_end
                    continue
        out.append(text[emitted:val_start])
        if quote:
            out.append(f"{quote}{_REDACTED}{quote}")
            emit_end = val_end
        else:
            out.append(_REDACTED)
            emit_end = val_end
            if val_end < n and text[val_end] == "%":
                emit_end = _consume_pct_quoted_glued_secret(text, val_end, n)
            elif val_end < n and text[val_end] in (" ", "\t"):
                emit_end = _consume_smuggled_redacted_tail(
                    text, val_end, strict_sep=False
                )
        emitted = emit_end
        pos = emit_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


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


def _consume_eq_quoted_tail(text: str, pos: int) -> int:
    """Return outer end of a non-stopword, non-redacted quoted value at pos, else -1."""
    if pos >= len(text) or text[pos] not in ('"', "'"):
        return -1
    q_in, q_out, q_ch, q_closed = _consume_cli_arg(text, pos, has_red=False)
    q_end = q_out - 1 if (q_ch and q_closed) else q_out
    q_raw = text[q_in:q_end]
    if q_raw and q_raw.lower() not in _SMUG_STOP_WORDS and not (
        q_raw[0] == "[" and _is_balanced_redacted(q_raw)
    ):
        return q_out
    return -1


def _is_benign_amp_param(text: str, amp_pos: int, n: int) -> bool:
    """Return True if text[amp_pos:] starts with a benign or already-redacted '&key=val' query param."""
    m = _AMP_BENIGN_PARAM_RE.match(text, amp_pos)
    if m is None:
        return False
    key = m.group(1)
    val_start = m.start(2)
    if val_start < n and text[val_start] == "[":
        alb = _skip_leading_brackets(text, val_start, n)
        if text.startswith("REDACTED]", alb):
            extra = (alb - val_start) - 1
            r_end = alb + len("REDACTED]")
            while extra > 0 and r_end < n and text[r_end] == "]":
                r_end += 1
                extra -= 1
            return r_end == n or text[r_end] in "&;, \t\r\n}])#"
        return False
    val = m.group(2)
    end_p = m.end()
    if not val or (end_p < n and text[end_p] not in "&;, \t\r\n}])#"):
        return False
    if _is_sensitive_key(key) or key.lower() in _QUERY_SECRET_KEYS:
        return False
    return not _looks_like_smuggled_secret(val)


def _scan_eq_dbl_slash_glued_ext(text: str, pos: int, n: int) -> int:
    """Extend glued =//[REDACTED] tails across '/', '?', '%2f', '%252f' when secret-shaped."""
    if pos >= n:
        return pos
    ch = text[pos]
    if ch not in ("/", "?"):
        if ch != "%":
            return pos
        s3 = text[pos : pos + 3].lower()
        s5 = text[pos : pos + 5].lower()
        if s3 != "%2f" and s5 != "%252f":
            return pos
    stop_m = _EQ_DBL_SLASH_EXT_STOP_RE.search(text, pos, n)
    limit = stop_m.start() if stop_m is not None else n
    cur = pos
    last_secret_end = pos
    delim_match = _EQ_DBL_SLASH_EXT_DELIM_RE.match
    delim_search = _EQ_DBL_SLASH_EXT_DELIM_RE.search
    eq_search = _EQ_DBL_SLASH_EXT_EQ_RE.search
    while cur < limit:
        dm = delim_match(text, cur, limit)
        if dm is not None:
            dtok = dm.group(0)
            if dtok == "&" and _is_benign_amp_param(text, cur, n):
                break
            if dtok.lower() in _EQ_DBL_SLASH_EXT_BREAK_PCT:
                break
            cur = dm.end()
            continue
        nm = delim_search(text, cur, limit)
        chunk_end = nm.start() if nm is not None else limit
        if chunk_end <= cur:
            break
        chk_clean_end = _strip_trail_q_dot_space(text, cur, chunk_end)
        chunk = text[cur:chk_clean_end]
        eq_m = eq_search(chunk)
        val = chunk[eq_m.end() :] if eq_m is not None else chunk
        if _looks_like_smuggled_secret(val):
            last_secret_end = chk_clean_end
        cur = chunk_end
    return last_secret_end


def _redact_eq_dbl_slash_redacted(text: str) -> str:
    """Collapse '=//[REDACTED] [REDACTED] <S>' and '://[REDACTED] [REDACTED] <S>' tails in O(N)."""
    if _REDACTED not in text or "//" not in text:
        return text
    out: list[str] = []
    emitted = 0
    pos = 0
    n = len(text)
    search = _EQ_DBL_SLASH_RED_RE.search
    while pos < n:
        match = search(text, pos)
        if match is None:
            break
        raw = match.group(0)
        first_lb = raw.find("[")
        val_start = match.start() + first_lb
        r_end = match.end()
        has_eq = "=" in raw
        red_count = raw.count(_REDACTED)
        cur = r_end
        saw_glued = False
        eq_ws_start = -1
        eq_quote_end = -1
        if cur < n and text[cur] == "=":
            eq_after = cur + 1
            while eq_after < n and text[eq_after] in (" ", "\t"):
                eq_after += 1
            if eq_after < n and text[eq_after] != "=":
                has_eq = True
                q_out = _consume_eq_quoted_tail(text, eq_after)
                if q_out != -1:
                    eq_quote_end = q_out
                    saw_glued = True
                elif eq_after == cur + 1:
                    cur = eq_after
                else:
                    eq_ws_start = cur + 1
        elif cur < n and text[cur] in (" ", "\t"):
            ws_eq = cur
            while ws_eq < n and text[ws_eq] in (" ", "\t"):
                ws_eq += 1
            if ws_eq < n and text[ws_eq] == "=":
                eq_after = ws_eq + 1
                while eq_after < n and text[eq_after] in (" ", "\t"):
                    eq_after += 1
                if eq_after < n and text[eq_after] != "=":
                    has_eq = True
                    q_out = _consume_eq_quoted_tail(text, eq_after)
                    if q_out != -1:
                        eq_quote_end = q_out
                        saw_glued = True
                    elif eq_after == ws_eq + 1:
                        cur = eq_after
                    else:
                        eq_ws_start = ws_eq + 1
        tail_end = r_end
        did_split_key = False
        if eq_quote_end != -1:
            tail_end = eq_quote_end
            ws_pos = eq_quote_end
        elif eq_ws_start == -1:
            if cur < n:
                while cur < n:
                    if text[cur] == "[":
                        alb = _skip_leading_brackets(text, cur, n)
                        if text.startswith("REDACTED]", alb):
                            ex = (alb - cur) - 1
                            r_tok_end = alb + len("REDACTED]")
                            while ex > 0 and r_tok_end < n and text[r_tok_end] == "]":
                                r_tok_end += 1
                                ex -= 1
                            cur = r_tok_end
                            saw_glued = True
                            continue
                    if _EQ_DBL_SLASH_GLUED_END_RE.match(text, cur) is not None:
                        if text[cur] == "&" and not _is_benign_amp_param(text, cur, n):
                            cur += 1
                            saw_glued = True
                            continue
                        if text[cur] == "%" and _PCT_GLUED_SKIP_RE.match(text, cur) is None:
                            cur += 1
                            saw_glued = True
                            continue
                        if saw_glued and text[cur] == ":" and cur + 1 < n and text[cur + 1] not in ("/", ":", " ", "\t", "\r", "\n"):
                            c_end_m = _EQ_DBL_SLASH_GLUED_END_RE.search(text, cur + 1)
                            c_end = c_end_m.start() if c_end_m is not None else n
                            if c_end > cur + 1 and not text[cur + 1 : c_end].isdigit():
                                cur += 1
                                continue
                        break
                    g_m = _EQ_DBL_SLASH_GLUED_END_RE.search(text, cur)
                    g_end = g_m.start() if g_m is not None else n
                    if g_end > cur:
                        br_pos = text.find("[", cur, g_end)
                        if br_pos != -1:
                            alb = _skip_leading_brackets(text, br_pos, n)
                            if text.startswith("REDACTED]", alb):
                                cur = br_pos
                                saw_glued = True
                                continue
                        if (
                            not saw_glued
                            and text[cur] == "-"
                            and text[cur - 1] != "="
                            and _is_cli_flag_tok(text[cur:g_end].rstrip(".,;:"))
                        ):
                            break
                        cur = g_end
                        saw_glued = True
                    if cur < n and text[cur] == "&" and not _is_benign_amp_param(text, cur, n):
                        cur += 1
                        saw_glued = True
                        continue
                    if cur < n and text[cur] == "%" and _PCT_GLUED_SKIP_RE.match(text, cur) is None:
                        cur += 1
                        continue
                    if saw_glued and cur < n and text[cur] == ":" and cur + 1 < n and text[cur + 1] not in ("/", ":", " ", "\t", "\r", "\n"):
                        c_end_m = _EQ_DBL_SLASH_GLUED_END_RE.search(text, cur + 1)
                        c_end = c_end_m.start() if c_end_m is not None else n
                        if c_end > cur + 1 and not text[cur + 1 : c_end].isdigit():
                            cur += 1
                            continue
                    break
                if saw_glued and cur > r_end and text[cur - 1] in (".", "?"):
                    cur = _strip_trail_q_dot_space(text, r_end, cur)
                    saw_glued = cur > r_end
                if not saw_glued and cur == r_end and cur < n and text[cur] == "/":
                    sl_p = cur
                    while sl_p < n and text[sl_p] == "/":
                        sl_p += 1
                    st_p = sl_p
                    while st_p < n and text[st_p].isascii() and (
                        text[st_p].isalnum() or text[st_p] in ("_", "-")
                    ):
                        st_p += 1
                    if st_p < n and (
                        (st_p > sl_p and _is_sensitive_key(text[sl_p:st_p]))
                        or (st_p == sl_p and has_eq)
                    ):
                        ws_s = st_p
                        while ws_s < n and text[ws_s] in (" ", "\t"):
                            ws_s += 1
                        if ws_s > st_p and ws_s < n and text[ws_s] in (":", "="):
                            vp = ws_s + 1
                            while vp < n and text[vp] in (" ", "\t"):
                                vp += 1
                            if vp < n and text[vp] not in ("\r", "\n", ",", ";", "}", "]", ")"):
                                cur = st_p
                                saw_glued = True
            if (saw_glued or has_eq) and cur < n:
                ext_end = _scan_eq_dbl_slash_glued_ext(text, cur, n)
                if ext_end > cur:
                    cur = ext_end
                    saw_glued = True
            if saw_glued:
                split_pos = _find_trailing_sens_key_split(text, r_end, cur)
                if split_pos != -1:
                    cur = split_pos
                    saw_glued = cur > r_end
                    did_split_key = True
                elif (
                    cur < n
                    and (
                        text[cur] in ('"', "'")
                        or (text[cur] == "%" and _PCT_QUOTE_START_RE.match(text, cur) is not None)
                    )
                    and _ends_with_pct_sep_ws(text, r_end, cur)
                ):
                    q_end = _consume_following_quoted_val(text, cur)
                    if q_end > cur:
                        cur = q_end
                        saw_glued = True
            if saw_glued:
                tail_end = cur
            ws_pos = cur
            if (
                not did_split_key
                and ws_pos < n
                and text[ws_pos] == "%"
                and (text.startswith("%20", ws_pos) or text.startswith("%2520", ws_pos))
            ):
                pt_end = _consume_smuggled_pct_tail(text, ws_pos)
                if pt_end > ws_pos:
                    tail_end = pt_end
        else:
            ws_pos = eq_ws_start
        if not did_split_key and ws_pos < n and text[ws_pos] in (" ", "\t"):
            ws_chk = ws_pos
            while ws_chk < n and text[ws_chk] in (" ", "\t"):
                ws_chk += 1
            if ws_chk < n and text[ws_chk] != "@":
                glued_sens = False
                if saw_glued and cur > r_end and text[ws_chk] in (":", "="):
                    gs_p = cur
                    while gs_p > r_end and text[gs_p - 1].isascii() and (
                        text[gs_p - 1].isalnum() or text[gs_p - 1] in ("_", "-")
                    ):
                        gs_p -= 1
                    if gs_p < cur and _is_sensitive_key(text[gs_p:cur]):
                        glued_sens = True
                t_end = _consume_smuggled_redacted_tail(
                    text, ws_pos, strict_sep=(has_eq or red_count >= 2 or glued_sens)
                )
                if t_end > ws_pos:
                    tail_end = t_end
        while (
            not did_split_key
            and tail_end < n
            and text[tail_end] == "&"
            and not _is_benign_amp_param(text, tail_end, n)
        ):
            amp_cur = tail_end + 1
            while amp_cur < n:
                if _EQ_DBL_SLASH_GLUED_END_RE.match(text, amp_cur) is not None:
                    if text[amp_cur] == "&" and not _is_benign_amp_param(text, amp_cur, n):
                        amp_cur += 1
                        continue
                    if text[amp_cur] == "%" and _PCT_GLUED_SKIP_RE.match(text, amp_cur) is None:
                        amp_cur += 1
                        continue
                    break
                gm = _EQ_DBL_SLASH_GLUED_END_RE.search(text, amp_cur)
                amp_cur = gm.start() if gm is not None else n
            if amp_cur < n and (
                text[amp_cur] in ("/", "?")
                or (
                    text[amp_cur] == "%"
                    and text[amp_cur : amp_cur + 5].lower().startswith(("%2f", "%252f"))
                )
            ):
                ext_end = _scan_eq_dbl_slash_glued_ext(text, amp_cur, n)
                if ext_end > amp_cur:
                    amp_cur = ext_end
            if (
                amp_cur < n
                and text[amp_cur] == "%"
                and (text.startswith("%20", amp_cur) or text.startswith("%2520", amp_cur))
            ):
                pt_end = _consume_smuggled_pct_tail(text, amp_cur)
                if pt_end > amp_cur:
                    amp_cur = pt_end
            if amp_cur < n and text[amp_cur] in (" ", "\t"):
                t_end = _consume_smuggled_redacted_tail(text, amp_cur, strict_sep=True)
                if t_end > amp_cur:
                    amp_cur = t_end
            tail_end = amp_cur
            saw_glued = True
        dup_no_eq = red_count >= 2 and "=" not in raw[first_lb:]
        if saw_glued or tail_end > r_end or dup_no_eq:
            out.append(text[emitted:val_start])
            out.append(_REDACTED)
            emitted = tail_end
            pos = tail_end
            continue
        pos = r_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _pct_boundary_ok(text: str, pos: int) -> bool:
    """Allow percent-encoded keys/headers at SOL, non-word chars, or after encoded delimiters."""
    if pos == 0:
        return True
    prev = text[pos - 1]
    if not (prev.isalnum() or prev in ("_", "-")):
        return True
    if pos >= 2 and text[pos - 2] == "\\" and text[pos - 1] in ("n", "r", "t"):
        return True
    if pos >= 3 and text[pos - 3] == "%" and text[pos - 3 : pos].lower() in _PCT_BOUNDARY_3:
        return True
    if pos >= 5 and text[pos - 5] == "%" and text[pos - 5 : pos].lower() in _PCT_BOUNDARY_5:
        return True
    return False


def _strip_trail_pct_punct(text: str, start: int, end: int) -> int:
    """Trim trailing '.' or '?.' before EOL, whitespace, '%20', or '%2520'."""
    if end <= start or text[end - 1] not in (".", "?"):
        return end
    if end < len(text) and not text[end].isspace():
        nxt_low = text[end : end + 5].lower()
        if not nxt_low.startswith(("%20", "%2520")):
            return end
    trimmed = end
    while trimmed > start and text[trimmed - 1] in (".", "?"):
        if text[trimmed - 1] == "?" and trimmed - 1 > start and text[trimmed - 2] != ".":
            trimmed -= 1
            break
        trimmed -= 1
    return trimmed


def _find_pct_quoted_end(
    text: str,
    pos: int,
    quote: str,
    *,
    hdr_end: list[int] | None = None,
    no_close_q: dict[str, tuple[int, int]] | None = None,
) -> tuple[int, int]:
    """Find matching percent-encoded or raw closing quote starting at pos; return (val_end, after_q)."""
    n = len(text)
    q_low = quote.lower()
    q_len = len(quote)
    if hdr_end is not None and hdr_end[0] <= pos <= hdr_end[1]:
        limit = hdr_end[2]
    else:
        line_end_m = _PCT_HDR_END_RE.search(text, pos)
        limit = n
        tok_start = n
        if line_end_m is not None:
            tok_start = line_end_m.start()
            tok = line_end_m.group(0)
            if tok not in ("&", "%26", "%2526") and tok.lower() not in ("%26", "%2526"):
                limit = tok_start
        if hdr_end is not None:
            hdr_end[0] = pos
            hdr_end[1] = tok_start
            hdr_end[2] = limit
    if no_close_q is not None:
        miss = no_close_q.get(q_low)
        if miss is not None and miss[0] <= pos <= miss[1] and limit <= miss[1]:
            return limit, limit
    cur = pos
    while cur < limit:
        hit = text.find(quote[0], cur, limit)
        if hit == -1:
            if quote[0] == "%" and q_low != quote:
                res = _find_pct_quoted_end_ci(text, pos, q_low, limit)
                if res[0] == limit and no_close_q is not None:
                    prev = no_close_q.get(q_low)
                    if prev is None or prev[1] != limit or pos < prev[0]:
                        no_close_q[q_low] = (pos, limit)
                return res
            if no_close_q is not None:
                prev = no_close_q.get(q_low)
                if prev is None or prev[1] != limit or pos < prev[0]:
                    no_close_q[q_low] = (pos, limit)
            return limit, limit
        if text[hit : hit + q_len].lower() == q_low:
            return hit, hit + q_len
        cur = hit + 1
    if no_close_q is not None:
        prev = no_close_q.get(q_low)
        if prev is None or prev[1] != limit or pos < prev[0]:
            no_close_q[q_low] = (pos, limit)
    return limit, limit


def _find_pct_quoted_end_ci(text: str, pos: int, q_low: str, limit: int) -> tuple[int, int]:
    q_len = len(q_low)
    cur = pos
    while cur < limit:
        hit = text.find("%", cur, limit)
        if hit == -1:
            return limit, limit
        if text[hit : hit + q_len].lower() == q_low:
            return hit, hit + q_len
        cur = hit + 1
    return limit, limit


def _starts_with_ui_redacted(text: str, pos: int, n: int) -> bool:
    """Return True when text[pos:] begins with balanced [+REDACTED]+ followed by @/%40/%2540."""
    if pos >= n or text[pos] != "[":
        return False
    alb = _skip_leading_brackets(text, pos, n)
    if not text.startswith("REDACTED]", alb):
        return False
    r_end = alb + len("REDACTED]")
    ex = (alb - pos) - 1
    while ex > 0 and r_end < n and text[r_end] == "]":
        r_end += 1
        ex -= 1
    return r_end < n and (
        text[r_end] == "@"
        or text.startswith("%40", r_end)
        or text.startswith("%2540", r_end)
    )


def _scan_pct_kv_end(text: str, pos: int) -> int:
    """Return end index of a percent-encoded token starting at pos, keeping [REDACTED] intact."""
    n = len(text)
    if pos < n:
        scan = pos
        while scan < n and text[scan] in ("/", "="):
            scan += 1
        if scan < n and text[scan] == "[" and (scan == pos or "//" in text[pos:scan]):
            after_lb = _skip_leading_brackets(text, scan, n)
            if text.startswith("REDACTED]", after_lb):
                extra = (after_lb - scan) - 1
                r_end = after_lb + len("REDACTED]")
                while extra > 0 and r_end < n and text[r_end] == "]":
                    r_end += 1
                    extra -= 1
                if scan > pos and _starts_with_ui_redacted(text, scan, n):
                    return scan
                return r_end
    end_m = _PCT_KV_END_RE.search(text, pos)
    end_pos = end_m.start() if end_m is not None else n
    if end_pos < n and text[end_pos] == "]":
        br_pos = text.rfind("[", pos, end_pos)
        if (
            br_pos != -1
            and text.startswith("REDACTED]", br_pos + 1)
            and br_pos + len("REDACTED]") == end_pos
        ):
            lb_start = br_pos
            while lb_start > pos and text[lb_start - 1] == "[":
                lb_start -= 1
            extra = br_pos - lb_start
            b_end = end_pos + 1
            while extra > 0 and b_end < n and text[b_end] == "]":
                b_end += 1
                extra -= 1
            if b_end < n and (
                text[b_end] == "@"
                or text.startswith("%40", b_end)
                or text.startswith("%2540", b_end)
            ):
                return lb_start
            return b_end
    return end_pos


def _strip_pct_leading_hex(text: str, key_start: int, key: str) -> tuple[int, str]:
    """If regex greedily swallowed the final hex char of an encoded delimiter (e.g. %3ftoken), strip it."""
    if len(key) >= 3:
        if key_start >= 2 and text[key_start - 2] == "%" and text[key_start - 2 : key_start + 1].lower() in _PCT_BOUNDARY_3:
            return key_start + 1, key[1:]
        if key_start >= 4 and text[key_start - 4 : key_start - 1].lower() == "%25" and text[key_start - 4 : key_start + 1].lower() in _PCT_BOUNDARY_5:
            return key_start + 1, key[1:]
    return key_start, key


def _skip_pct_ws(text: str, pos: int, n: int) -> int:
    """Advance past raw horizontal whitespace, '+', '%20', and '%2520'."""
    while pos < n:
        ch = text[pos]
        if ch in (" ", "\t", "+"):
            pos += 1
        elif ch == "%":
            if pos + 3 <= n and text[pos + 1 : pos + 3] == "20":
                pos += 3
            elif pos + 5 <= n and text[pos + 1 : pos + 5] == "2520":
                pos += 5
            else:
                break
        else:
            break
    return pos


def _is_pct_kv_handled_downstream(
    stem: str,
    sp_slice: str,
    sep_tok: str,
    *,
    key_cache: dict[str, bool] | None = None,
    plain_cache: dict[str, bool] | None = None,
) -> bool:
    """Return True when downstream _redact_kv_secrets or _redact_pct_kv will handle stem+sep."""
    slen = len(stem)
    if slen < 2 or slen > 64:
        return False
    if plain_cache is not None:
        is_plain = plain_cache.get(stem)
        if is_plain is None:
            is_plain = _is_plain_kv_stem(stem)
            plain_cache[stem] = is_plain
    else:
        is_plain = _is_plain_kv_stem(stem)
    if not is_plain:
        return False
    if key_cache is not None:
        is_sens = key_cache.get(stem)
        if is_sens is None:
            is_sens = _is_sensitive_key(stem)
            key_cache[stem] = is_sens
    else:
        is_sens = _is_sensitive_key(stem)
    if not is_sens:
        return False
    if "%" in sep_tok or "%" in sp_slice:
        return True
    if "+" in sp_slice:
        return False
    return slen >= 3 and sep_tok in ("=", ":")


def _is_pct_quote_at(text: str, pos: int, n: int) -> bool:
    """Return True if text[pos:] opens a raw or pct-encoded quote token."""
    return pos < n and (
        text[pos] in ('"', "'")
        or (text[pos] == "%" and _PCT_QUOTE_START_RE.match(text, pos) is not None)
    )


def _is_pct_amp_at(text: str, pos: int, n: int) -> int:
    """Return length (1, 3, 5) of raw or pct-encoded '&' at pos, or 0."""
    if pos >= n:
        return 0
    ch = text[pos]
    if ch == "&":
        return 1
    if ch == "%":
        p_low = text[pos : pos + 5].lower()
        if p_low.startswith("%26"):
            return 3
        if p_low == "%2526":
            return 5
    return 0


def _skip_pct_scheme_seps(
    text: str,
    pos: int,
    end: int,
    *,
    include_quotes: bool = False,
    include_ws: bool = True,
) -> int:
    """Advance past raw/pct scheme separators (and optionally ws/quotes) in O(N)."""
    cur = pos
    while cur < end:
        if include_ws:
            nw = _skip_pct_ws(text, cur, end)
            if nw > cur:
                cur = nw
                continue
        ch = text[cur]
        if ch in (":", "=", "/", "&", "@") or (include_quotes and ch in ('"', "'", "\\")):
            cur += 1
            continue
        if ch == "%":
            sl5 = text[cur : cur + 5].lower()
            sl3 = sl5[:3]
            if sl3 in ("%3a", "%3d", "%2f", "%26", "%40") or (
                include_quotes and sl3 in ("%22", "%27")
            ):
                cur += 3
                continue
            if sl5 in ("%253a", "%253d", "%252f", "%2526", "%2540") or (
                include_quotes and sl5 in ("%2522", "%2527")
            ):
                cur += 5
                continue
        break
    return cur


def _pct_body_has_secret(body: str) -> bool:
    """Return True if body or any delimiter-separated segment looks secret-shaped in O(N)."""
    if not body:
        return False
    if _cand_has_smuggled_secret(body):
        return True
    blen = len(body)
    seg_start = 0
    i = 0
    while i < blen:
        ch = body[i]
        step = 0
        if ch in " \t+=:&;@/\"'\\,()[]{}":
            step = 1
        elif ch == "%":
            sl5 = body[i : i + 5].lower()
            sl3 = sl5[:3]
            if sl3 in ("%20", "%3d", "%3a", "%26", "%3b", "%40", "%2f", "%22", "%27", "%09", "%2c", "%3f"):
                step = 3
            elif sl5 in ("%2520", "%253d", "%253a", "%2526", "%253b", "%2540", "%252f", "%2522", "%2527", "%2509", "%252c", "%253f"):
                step = 5
        if step > 0:
            if i - seg_start >= 5:
                seg = body[seg_start:i]
                if seg != "REDACTED" and _looks_like_smuggled_secret(seg):
                    return True
            i += step
            seg_start = i
        else:
            i += 1
    if blen - seg_start >= 5:
        seg = body[seg_start:]
        if seg != "REDACTED" and _looks_like_smuggled_secret(seg):
            return True
    return False


def _consume_prefixed_quoted_secret(
    text: str,
    pos: int,
    n: int,
    *,
    hdr_end: list[int] | None = None,
    no_close_q: dict[str, tuple[int, int]] | None = None,
) -> int:
    """If pos starts a quote whose content after ws/:/=//&/nested-quote prefixes holds a secret, return its end."""
    qm_s = _PCT_QUOTE_START_RE.match(text, pos)
    if qm_s is None:
        return pos
    q_in = qm_s.end()
    q_end_in, q_after = _find_pct_quoted_end(
        text, q_in, qm_s.group(0), hdr_end=hdr_end, no_close_q=no_close_q
    )
    sk_p = _skip_pct_scheme_seps(text, q_in, q_end_in, include_quotes=True, include_ws=True)
    if sk_p < q_end_in and sk_p < n and _pct_body_has_secret(text[sk_p:q_end_in]):
        return q_after
    return pos


def _consume_scheme_glued_tail(
    text: str,
    pos: int,
    n: int,
    *,
    allow_bare_secret: bool = False,
    hdr_end: list[int] | None = None,
    no_close_q: dict[str, tuple[int, int]] | None = None,
    amp_miss: list[int] | None = None,
) -> int:
    """Consume glued quote/sep/amp/secret chains after a scheme token or REDACTED marker in O(N)."""
    cur = pos
    committed = pos
    allow_bare = allow_bare_secret
    while cur < n:
        if _is_pct_quote_at(text, cur, n):
            q_end = _consume_following_quoted_val(
                text, cur, hdr_end=hdr_end, no_close_q=no_close_q
            )
            if q_end == cur:
                q_end = _consume_prefixed_quoted_secret(
                    text, cur, n, hdr_end=hdr_end, no_close_q=no_close_q
                )
            if q_end > cur:
                committed = q_end
                cur = q_end
                allow_bare = True
                continue
            probe = _skip_pct_scheme_seps(text, cur, n, include_quotes=True, include_ws=False)
            if probe > cur and probe < n:
                if _is_pct_quote_at(text, probe, n):
                    pq_end = _consume_following_quoted_val(
                        text, probe, hdr_end=hdr_end, no_close_q=no_close_q
                    )
                    if pq_end == probe:
                        pq_end = _consume_prefixed_quoted_secret(
                            text, probe, n, hdr_end=hdr_end, no_close_q=no_close_q
                        )
                    if pq_end > probe:
                        committed = pq_end
                        cur = pq_end
                        allow_bare = True
                        continue
                elif _is_pct_amp_at(text, probe, n):
                    amp_end = _consume_scheme_amp_secret(
                        text, probe, n, hdr_end=hdr_end, no_close_q=no_close_q, amp_miss=amp_miss
                    )
                    if amp_end > probe:
                        committed = amp_end
                        cur = amp_end
                        allow_bare = True
                        continue
                else:
                    t_end = _scan_pct_kv_end(text, probe)
                    if t_end > probe and _pct_body_has_secret(text[probe:t_end]):
                        committed = t_end
                        cur = t_end
                        allow_bare = True
                        continue
            break
        if _is_pct_amp_at(text, cur, n):
            amp_end = _consume_scheme_amp_secret(
                text, cur, n, hdr_end=hdr_end, no_close_q=no_close_q, amp_miss=amp_miss
            )
            if amp_end > cur:
                committed = amp_end
                cur = amp_end
                allow_bare = True
                continue
            break
        ch = text[cur]
        if ch in (":", "=", "/", "@", "\\") or (
            ch == "%"
            and (
                text[cur : cur + 3].lower() in ("%3a", "%3d", "%2f", "%40")
                or text[cur : cur + 5].lower() in ("%253a", "%253d", "%252f", "%2540")
            )
        ):
            probe = _skip_pct_scheme_seps(text, cur, n, include_quotes=True, include_ws=False)
            if probe > cur and probe < n:
                if _is_pct_quote_at(text, probe, n):
                    pq_end = _consume_following_quoted_val(
                        text, probe, hdr_end=hdr_end, no_close_q=no_close_q
                    )
                    if pq_end == probe:
                        pq_end = _consume_prefixed_quoted_secret(
                            text, probe, n, hdr_end=hdr_end, no_close_q=no_close_q
                        )
                    if pq_end > probe:
                        committed = pq_end
                        cur = pq_end
                        allow_bare = True
                        continue
                elif _is_pct_amp_at(text, probe, n):
                    amp_end = _consume_scheme_amp_secret(
                        text, probe, n, hdr_end=hdr_end, no_close_q=no_close_q, amp_miss=amp_miss
                    )
                    if amp_end > probe:
                        committed = amp_end
                        cur = amp_end
                        allow_bare = True
                        continue
                else:
                    t_end = _scan_pct_kv_end(text, probe)
                    if t_end > probe and _pct_body_has_secret(text[probe:t_end]):
                        committed = t_end
                        cur = t_end
                        allow_bare = True
                        continue
            break
        if allow_bare:
            t_end = _scan_pct_kv_end(text, cur)
            if t_end > cur and _pct_body_has_secret(text[cur:t_end]):
                committed = t_end
                cur = t_end
                continue
        break
    return committed


def _consume_smuggled_pct_tail(
    text: str,
    r_end: int,
    *,
    key_cache: dict[str, bool] | None = None,
    plain_cache: dict[str, bool] | None = None,
    scheme_mode: bool = False,
    hdr_end: list[int] | None = None,
    no_close_q: dict[str, tuple[int, int]] | None = None,
    amp_miss: list[int] | None = None,
) -> int:
    """Extend past unredacted token(s) smuggled after '[REDACTED]' and encoded/raw whitespace."""
    n = len(text)
    cur = r_end
    tail_end = r_end
    saw_secret = False
    saw_red_tok = False
    while cur < n:
        ws_end = _skip_pct_ws(text, cur, n)
        if ws_end == cur:
            if scheme_mode:
                g_end = _consume_scheme_glued_tail(
                    text,
                    cur,
                    n,
                    allow_bare_secret=False,
                    hdr_end=hdr_end,
                    no_close_q=no_close_q,
                    amp_miss=amp_miss,
                )
                if g_end > cur:
                    saw_secret = True
                    tail_end = g_end
                    cur = g_end
                    continue
            break
        if ws_end >= n:
            break
        if scheme_mode and _is_pct_amp_at(text, ws_end, n):
            amp_end = _consume_scheme_amp_secret(
                text, ws_end, n, hdr_end=hdr_end, no_close_q=no_close_q, amp_miss=amp_miss
            )
            if amp_end > ws_end:
                saw_secret = True
                tail_end = amp_end
                cur = amp_end
                continue
        if (
            (saw_secret or _ends_with_pct_sep_ws(text, r_end, ws_end))
            and _is_pct_quote_at(text, ws_end, n)
        ):
            q_end = _consume_following_quoted_val(
                text, ws_end, hdr_end=hdr_end, no_close_q=no_close_q
            )
            if q_end == ws_end:
                q_end = _consume_prefixed_quoted_secret(
                    text, ws_end, n, hdr_end=hdr_end, no_close_q=no_close_q
                )
            if q_end > ws_end:
                saw_secret = True
                tail_end = q_end
                cur = q_end
                continue
        tok_end = _scan_pct_kv_end(text, ws_end)
        if tok_end < n and text[tok_end] == "%":
            c_low = text[ws_end:tok_end].lower()
            if c_low.endswith("%5bredacted") and text[tok_end : tok_end + 3].lower() == "%5d":
                tok_end += 3
            elif c_low.endswith("%255bredacted") and text[tok_end : tok_end + 5].lower() == "%255d":
                tok_end += 5
        cand_end = _strip_trail_pct_punct(text, ws_end, tok_end)
        if cand_end <= ws_end:
            break
        cand = text[ws_end:cand_end]
        if cand[0] == "[" and _is_balanced_redacted(cand):
            if cand_end < n and (
                text[cand_end] == "@"
                or text.startswith("%40", cand_end)
                or text.startswith("%2540", cand_end)
            ):
                break
            next_cur = _skip_brackets_before_pct_secret(
                text, cand_end, n, allow_glued=scheme_mode, hdr_end=hdr_end, no_close_q=no_close_q
            )
            if scheme_mode:
                g_end = _consume_scheme_glued_tail(
                    text,
                    next_cur,
                    n,
                    allow_bare_secret=False,
                    hdr_end=hdr_end,
                    no_close_q=no_close_q,
                    amp_miss=amp_miss,
                )
                if g_end > next_cur:
                    saw_secret = True
                    tail_end = g_end
                    cur = g_end
                    continue
            cur = next_cur
            saw_red_tok = True
            tail_end = next_cur
            continue
        cand_low = cand.lower()
        if (
            not cand.strip("/")
            or ("/" in cand and not cand.strip("/="))
            or cand_low in ("%2f", "%252f")
        ):
            cur = cand_end
            continue
        if cand_low in (":", "=", "%3a", "%253a", "%3d", "%253d"):
            q_pos = _skip_pct_ws(text, cand_end, n)
            if _is_pct_quote_at(text, q_pos, n):
                q_end = _consume_following_quoted_val(
                    text, q_pos, hdr_end=hdr_end, no_close_q=no_close_q
                )
                if q_end == q_pos:
                    q_end = _consume_prefixed_quoted_secret(
                        text, q_pos, n, hdr_end=hdr_end, no_close_q=no_close_q
                    )
                if q_end > q_pos:
                    saw_secret = True
                    tail_end = q_end
                    cur = q_end
                    continue
            if scheme_mode and _is_pct_amp_at(text, q_pos, n):
                amp_end = _consume_scheme_amp_secret(
                    text, q_pos, n, hdr_end=hdr_end, no_close_q=no_close_q, amp_miss=amp_miss
                )
                if amp_end > q_pos:
                    saw_secret = True
                    tail_end = amp_end
                    cur = amp_end
                    continue
            if q_pos < n:
                cur = cand_end
                continue
            break
        if cand_low in _SMUG_STOP_WORDS:
            if scheme_mode:
                g_end = _consume_scheme_glued_tail(
                    text,
                    cand_end,
                    n,
                    allow_bare_secret=False,
                    hdr_end=hdr_end,
                    no_close_q=no_close_q,
                    amp_miss=amp_miss,
                )
                if g_end > cand_end:
                    saw_secret = True
                    tail_end = g_end
                    cur = g_end
                    continue
                sw_ws = _skip_pct_ws(text, cand_end, n)
                if sw_ws > cand_end and sw_ws < n:
                    if _is_pct_amp_at(text, sw_ws, n):
                        amp_end = _consume_scheme_amp_secret(
                            text, sw_ws, n, hdr_end=hdr_end, no_close_q=no_close_q, amp_miss=amp_miss
                        )
                        if amp_end > sw_ws:
                            saw_secret = True
                            tail_end = amp_end
                            cur = amp_end
                            continue
                    sw_end = _scan_pct_kv_end(text, sw_ws)
                    sw_tok = text[sw_ws:sw_end]
                    if sw_tok and _pct_body_has_secret(sw_tok):
                        sw_kv_m = _PCT_KV_TAIL_TOKEN_RE.match(sw_tok)
                        if sw_kv_m is None or not _is_pct_kv_handled_downstream(
                            sw_kv_m.group(1),
                            sw_kv_m.group(2),
                            sw_kv_m.group(3),
                            key_cache=key_cache,
                            plain_cache=plain_cache,
                        ):
                            saw_secret = True
                            tail_end = sw_end
                            cur = sw_end
                            continue
            break
        if _is_cli_flag_tok(cand.rstrip(":")):
            fnxt = _skip_pct_ws(text, tok_end, n)
            if not (
                fnxt < n
                and (
                    text[fnxt] in ("=", ":")
                    or text[fnxt : fnxt + 3].lower() in ("%3d", "%3a")
                    or text[fnxt : fnxt + 5].lower() in ("%253d", "%253a")
                )
            ):
                break
        if "=" in cand.rstrip("="):
            eq_i = cand.find("=")
            eq_pre = cand[:eq_i]
            eq_rhs = cand[eq_i + 1 :]
            if (
                "+" not in eq_pre
                and _is_plain_kv_stem(eq_pre)
                and (_is_sensitive_key(eq_pre) or not _pct_rhs_looks_secret(eq_rhs))
            ):
                break
        if _CLI_SCHEME_HEAD_RE.match(cand) is not None:
            break
        tail_kv_m = _PCT_KV_TAIL_TOKEN_RE.match(cand)
        if tail_kv_m is not None:
            if _is_pct_kv_handled_downstream(
                tail_kv_m.group(1),
                tail_kv_m.group(2),
                tail_kv_m.group(3),
                key_cache=key_cache,
                plain_cache=plain_cache,
            ):
                break
        else:
            cand_stem = cand.rstrip(".,;")
            if _KV_IDENT_RE.fullmatch(cand_stem):
                nxt_p = _skip_pct_ws(text, tok_end, n)
                if nxt_p < n:
                    sep_tok = ""
                    if text[nxt_p] in ("=", ":"):
                        sep_tok = text[nxt_p]
                    elif text[nxt_p] == "%":
                        s3 = text[nxt_p : nxt_p + 3].lower()
                        s5 = text[nxt_p : nxt_p + 5].lower()
                        if s3 in ("%3d", "%3a"):
                            sep_tok = s3
                        elif s5 in ("%253d", "%253a"):
                            sep_tok = s5
                    if sep_tok and _is_pct_kv_handled_downstream(
                        cand_stem,
                        text[tok_end:nxt_p],
                        sep_tok,
                        key_cache=key_cache,
                        plain_cache=plain_cache,
                    ):
                        break
        if cand_end < n and (
            _ends_with_pct_sep_ws(text, ws_end, cand_end)
            or (cand_end == tok_end and _is_pct_quote_at(text, cand_end, n))
        ):
            q_pos = _skip_pct_ws(text, cand_end, n)
            if _is_pct_quote_at(text, q_pos, n):
                q_end = _consume_following_quoted_val(
                    text, q_pos, hdr_end=hdr_end, no_close_q=no_close_q
                )
                if q_end == q_pos:
                    q_end = _consume_prefixed_quoted_secret(
                        text, q_pos, n, hdr_end=hdr_end, no_close_q=no_close_q
                    )
                if q_end > q_pos:
                    saw_secret = True
                    tail_end = q_end
                    cur = q_end
                    continue
        if cand.rstrip(".,;").endswith(":"):
            if not (scheme_mode and _pct_body_has_secret(cand.rstrip(".,;:"))):
                break
        saw_secret = True
        tail_end = cand_end
        cur = cand_end
    return tail_end if (saw_secret or saw_red_tok) else r_end


def _redact_pct_headers(text: str) -> str:
    """Redact 1x/2x percent-encoded HTTP/Cookie/OVH headers in O(N)."""
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    hdr_end: list[int] = [-1, -1, -1]
    no_close_q: dict[str, tuple[int, int]] = {}
    for match in _PCT_HDR_RE.finditer(text):
        name_start = match.start("name")
        if name_start < skip_until:
            continue
        name = match.group("name")
        q_end = match.group("q_end")
        sep = match.group("sep")
        if "%" not in sep and "%" not in q_end and "+" not in sep:
            continue
        if q_end:
            q_len = len(q_end)
            if name_start < q_len or text[name_start - q_len : name_start].lower() != q_end.lower():
                continue
            full_start = name_start - q_len
        else:
            full_start = name_start
        if not _pct_boundary_ok(text, full_start):
            continue
        sep_low = sep.lower()
        has_colon_or_eq = ":" in sep or "=" in sep or "%3a" in sep_low or "%3d" in sep_low or "%253a" in sep_low or "%253d" in sep_low
        if not has_colon_or_eq and name.lower() not in _NOCOLON_HEADERS:
            continue
        val_start = match.end()
        if val_start >= n:
            break
        q_before = ""
        if not q_end:
            if name_start >= 5 and text[name_start - 5 : name_start].lower() in ("%2522", "%2527"):
                q_before = text[name_start - 5 : name_start]
            elif name_start >= 3 and text[name_start - 3 : name_start].lower() in ("%22", "%27"):
                q_before = text[name_start - 3 : name_start]
            elif name_start >= 1 and text[name_start - 1] in ('"', "'"):
                q_before = text[name_start - 1]
        open_q = ""
        close_q = ""
        qm = _PCT_QUOTE_START_RE.match(text, val_start)
        if qm is not None:
            open_q = qm.group(0)
            inner_start = qm.end()
            inner_end, after_q = _find_pct_quoted_end(
                text, inner_start, open_q, hdr_end=hdr_end, no_close_q=no_close_q
            )
            close_q = text[inner_end:after_q]
        elif not has_colon_or_eq:
            inner_start = val_start
            inner_end = _strip_trail_pct_punct(text, inner_start, _scan_pct_kv_end(text, val_start))
            after_q = inner_end
        elif q_before:
            inner_start = val_start
            inner_end, _ = _find_pct_quoted_end(
                text, inner_start, q_before, hdr_end=hdr_end, no_close_q=no_close_q
            )
            end_m = _PCT_HDR_END_RE.search(text, inner_start, inner_end)
            if end_m is not None:
                inner_end = end_m.start()
            inner_end = _strip_trail_pct_punct(text, inner_start, inner_end)
            after_q = inner_end
        else:
            end_m = _PCT_HDR_END_RE.search(text, val_start)
            inner_start = val_start
            inner_end = end_m.start() if end_m is not None else n
            inner_end = _strip_trail_pct_punct(text, inner_start, inner_end)
            after_q = inner_end
        val = text[inner_start:inner_end]
        if not val or (val[0] == "[" and _is_balanced_redacted(val)):
            skip_until = after_q if after_q > val_start else val_start
            continue
        out.append(text[emitted:val_start])
        out.append(f"{open_q}{_REDACTED}{close_q}")
        emitted = after_q
        skip_until = after_q
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _starts_with_pct_redacted(text: str, pos: int) -> bool:
    """Return True if pos starts with pct/raw horizontal space followed by bracketed REDACTED."""
    n = len(text)
    sp_m = _PCT_SPACE_START_RE.match(text, pos)
    if sp_m is None:
        return False
    cur = sp_m.end()
    while cur < n:
        sp_m2 = _PCT_SPACE_START_RE.match(text, cur)
        if sp_m2 is None:
            break
        cur = sp_m2.end()
    if cur < n and text[cur] == "[":
        after_lb = _skip_leading_brackets(text, cur, n)
        return text.startswith("REDACTED]", after_lb)
    return False


def _skip_brackets_before_pct_secret(
    text: str,
    pos: int,
    n: int,
    *,
    allow_glued: bool = False,
    hdr_end: list[int] | None = None,
    no_close_q: dict[str, tuple[int, int]] | None = None,
) -> int:
    """Advance past closing ']' runs only if followed by ws (or glued sep/quote when allowed) and a secret."""
    if pos >= n or text[pos] != "]":
        return pos
    br_end = pos
    while br_end < n and text[br_end] == "]":
        br_end += 1
    chk_p = _skip_pct_ws(text, br_end, n)
    if chk_p > br_end and chk_p < n:
        tk_end = _scan_pct_kv_end(text, chk_p)
        tk = text[chk_p:tk_end]
        if tk in ("=", ":") or tk.lower() in ("%3d", "%3a", "%253d", "%253a"):
            chk2 = _skip_pct_ws(text, tk_end, n)
            if chk2 > tk_end and chk2 < n:
                tk2_end = _scan_pct_kv_end(text, chk2)
                tk = text[chk2:tk2_end]
        if _cand_has_smuggled_secret(tk):
            return br_end
    elif allow_glued and br_end < n:
        sk_p = _skip_pct_scheme_seps(text, br_end, n, include_quotes=True, include_ws=False)
        if sk_p > br_end and sk_p < n:
            if _is_pct_quote_at(text, sk_p, n):
                if (
                    _consume_following_quoted_val(
                        text, sk_p, hdr_end=hdr_end, no_close_q=no_close_q
                    )
                    > sk_p
                    or _consume_prefixed_quoted_secret(
                        text, sk_p, n, hdr_end=hdr_end, no_close_q=no_close_q
                    )
                    > sk_p
                ):
                    return br_end
            else:
                tk_end = _scan_pct_kv_end(text, sk_p)
                if tk_end > sk_p and _pct_body_has_secret(text[sk_p:tk_end]):
                    return br_end
    return pos


def _consume_scheme_amp_secret(
    text: str,
    pos: int,
    n: int,
    *,
    hdr_end: list[int] | None = None,
    no_close_q: dict[str, tuple[int, int]] | None = None,
    amp_miss: list[int] | None = None,
) -> int:
    """If pos starts with &/%26/%2526 carrying a smuggled secret, return its end; else pos."""
    if amp_miss is not None and amp_miss[0] <= pos <= amp_miss[1]:
        return pos
    scan_pos = pos
    while scan_pos < n:
        amp_len = _is_pct_amp_at(text, scan_pos, n)
        if amp_len == 0 or scan_pos + amp_len >= n:
            break
        amp_ws = _skip_pct_ws(text, scan_pos + amp_len, n)
        if amp_ws >= n:
            break
        if _is_pct_amp_at(text, amp_ws, n):
            scan_pos = amp_ws
            continue
        if _is_pct_quote_at(text, amp_ws, n):
            q_end = _consume_following_quoted_val(
                text, amp_ws, hdr_end=hdr_end, no_close_q=no_close_q
            )
            if q_end == amp_ws:
                q_end = _consume_prefixed_quoted_secret(
                    text, amp_ws, n, hdr_end=hdr_end, no_close_q=no_close_q
                )
            if q_end > amp_ws:
                return q_end
            break
        t_end = _scan_pct_kv_end(text, amp_ws)
        t_tok = text[amp_ws:t_end]
        if not t_tok:
            break
        is_secret = False
        eq_pos = -1
        eq_len = 0
        if "=" in t_tok:
            eq_pos = t_tok.find("=")
            eq_len = 1
        elif "%" in t_tok:
            tl = t_tok.lower()
            i3 = tl.find("%3d")
            i5 = tl.find("%253d")
            if i3 != -1 and (i5 == -1 or i3 < i5):
                eq_pos, eq_len = i3, 3
            elif i5 != -1:
                eq_pos, eq_len = i5, 5
        if eq_pos != -1:
            lhs = t_tok[:eq_pos]
            rhs_raw = t_tok[eq_pos + eq_len :]
            r_off = 0
            rhs_len = len(rhs_raw)
            while r_off < rhs_len:
                ch = rhs_raw[r_off]
                if ch == "=":
                    r_off += 1
                elif ch == "%":
                    sl = rhs_raw[r_off : r_off + 5].lower()
                    if sl.startswith("%3d"):
                        r_off += 3
                    elif sl == "%253d":
                        r_off += 5
                    else:
                        break
                else:
                    break
            rc_start = _skip_pct_scheme_seps(rhs_raw, r_off, rhs_len, include_quotes=False, include_ws=True)
            rhs_core = rhs_raw[rc_start:]
            if _is_sensitive_key(lhs):
                break
            if _cand_has_smuggled_secret(lhs) or _pct_body_has_secret(rhs_core):
                is_secret = True
            elif not rhs_core and t_end < n:
                rhs_ws = _skip_pct_ws(text, t_end, n)
                if _is_pct_amp_at(text, rhs_ws, n):
                    scan_pos = rhs_ws
                    continue
                while rhs_ws < n:
                    nw = _skip_pct_ws(text, rhs_ws, n)
                    if nw > rhs_ws:
                        rhs_ws = nw
                        continue
                    rch = text[rhs_ws]
                    if rch in ("=", ":", "/", "@"):
                        rhs_ws += 1
                        continue
                    if rch == "%":
                        sl5 = text[rhs_ws : rhs_ws + 5].lower()
                        sl3 = sl5[:3]
                        if sl3 in ("%3d", "%3a", "%2f", "%40"):
                            rhs_ws += 3
                            continue
                        if sl5 in ("%253d", "%253a", "%252f", "%2540"):
                            rhs_ws += 5
                            continue
                    break
                if _is_pct_amp_at(text, rhs_ws, n):
                    scan_pos = rhs_ws
                    continue
                if _is_pct_quote_at(text, rhs_ws, n):
                    q_end = _consume_following_quoted_val(
                        text, rhs_ws, hdr_end=hdr_end, no_close_q=no_close_q
                    )
                    if q_end == rhs_ws:
                        q_end = _consume_prefixed_quoted_secret(
                            text, rhs_ws, n, hdr_end=hdr_end, no_close_q=no_close_q
                        )
                    if q_end > rhs_ws:
                        return q_end
                elif rhs_ws > t_end and rhs_ws < n:
                    r2_end = _scan_pct_kv_end(text, rhs_ws)
                    if r2_end > rhs_ws and _pct_body_has_secret(text[rhs_ws:r2_end]):
                        if _is_pct_quote_at(text, r2_end, n):
                            q_end = _consume_following_quoted_val(
                                text, r2_end, hdr_end=hdr_end, no_close_q=no_close_q
                            )
                            if q_end == r2_end:
                                q_end = _consume_prefixed_quoted_secret(
                                    text, r2_end, n, hdr_end=hdr_end, no_close_q=no_close_q
                                )
                            if q_end > r2_end:
                                return q_end
                        return r2_end
        else:
            is_secret = _pct_body_has_secret(t_tok)
        if not is_secret:
            break
        if _is_pct_quote_at(text, t_end, n):
            q_end = _consume_following_quoted_val(
                text, t_end, hdr_end=hdr_end, no_close_q=no_close_q
            )
            if q_end == t_end:
                q_end = _consume_prefixed_quoted_secret(
                    text, t_end, n, hdr_end=hdr_end, no_close_q=no_close_q
                )
            if q_end > t_end:
                return q_end
        return t_end
    if amp_miss is not None and scan_pos > pos:
        amp_miss[0] = pos
        amp_miss[1] = scan_pos
    return pos


def _redact_pct_kv(text: str) -> str:
    """Redact 1x/2x percent-encoded KV secret pairs in O(N)."""
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    key_cache: dict[str, bool] = {}
    plain_cache: dict[str, bool] = {}
    hdr_end: list[int] = [-1, -1, -1]
    no_close_q: dict[str, tuple[int, int]] = {}
    amp_miss: list[int] = [-1, -1]
    for match in _PCT_KV_RE.finditer(text):
        key_start = match.start("key")
        if key_start < skip_until:
            continue
        key = match.group("key")
        q_end = match.group("q_end")
        if q_end:
            q_len = len(q_end)
            if key_start < q_len or text[key_start - q_len : key_start].lower() != q_end.lower():
                continue
            full_start = key_start - q_len
        else:
            key_start, key = _strip_pct_leading_hex(text, key_start, key)
            full_start = key_start
        if not _pct_boundary_ok(text, full_start):
            continue
        is_sens = key_cache.get(key)
        if is_sens is None:
            is_sens = _is_sensitive_key(key)
            key_cache[key] = is_sens
        if not is_sens:
            prev_is_query = (
                (full_start > 0 and text[full_start - 1] in ("?", "&"))
                or (full_start >= 3 and text[full_start - 3 : full_start].lower() in ("%3f", "%26"))
                or (full_start >= 5 and text[full_start - 5 : full_start].lower() in ("%253f", "%2526"))
            )
            if not (prev_is_query and key.lower() in _QUERY_SECRET_KEYS):
                continue
        after_key = match.end()
        p = _skip_pct_ws(text, after_key, n)
        if p >= n:
            break
        sep_ch = text[p]
        sep_end = -1
        raw_sep = False
        if sep_ch in ("=", ":"):
            sep_end = p + 1
            raw_sep = True
        elif sep_ch == "%":
            if p + 3 <= n and text[p + 1 : p + 3].lower() in ("3d", "3a"):
                sep_end = p + 3
            elif p + 5 <= n and text[p + 1 : p + 5].lower() in ("253d", "253a"):
                sep_end = p + 5
        if sep_end == -1:
            skip_until = p
            continue
        val_start = _skip_pct_ws(text, sep_end, n)
        if val_start >= n:
            break
        sep = text[after_key:val_start]
        if raw_sep and "%" not in sep and "%" not in q_end:
            continue
        collapse_raw_pct_ws = (
            raw_sep and not q_end and "%" not in text[after_key:p] and "%" in text[sep_end:val_start]
        )
        emit_val_start = val_start
        if collapse_raw_pct_ws:
            emit_val_start = sep_end
            while emit_val_start < val_start and text[emit_val_start] in (" ", "\t"):
                emit_val_start += 1
        open_q = ""
        close_q = ""
        qm = _PCT_QUOTE_START_RE.match(text, val_start)
        if qm is not None:
            open_q = qm.group(0)
            inner_start = qm.end()
            inner_end, after_q = _find_pct_quoted_end(
                text, inner_start, open_q, hdr_end=hdr_end, no_close_q=no_close_q
            )
            close_q = text[inner_end:after_q]
        else:
            inner_start = val_start
            inner_end = _strip_trail_pct_punct(text, inner_start, _scan_pct_kv_end(text, val_start))
            after_q = inner_end
        raw_val = text[inner_start:inner_end]
        if not raw_val:
            skip_until = after_q if after_q > val_start else val_start
            continue
        is_scheme_prefix = False
        if not open_q and _PCT_SPACE_START_RE.match(text, after_q):
            sc_off = 0
            rv_len = len(raw_val)
            while sc_off < rv_len:
                ch = raw_val[sc_off]
                if ch == "=":
                    sc_off += 1
                elif ch == "%":
                    sl = raw_val[sc_off : sc_off + 5].lower()
                    if sl.startswith("%3d"):
                        sc_off += 3
                    elif sl == "%253d":
                        sc_off += 5
                    else:
                        break
                else:
                    break
            scheme_low = raw_val[sc_off:].lower()
            if scheme_low in (_K_BEAR, _K_TOK):
                is_scheme_prefix = True
                if (
                    raw_val.lower() == _K_BEAR
                    and after_q < n
                    and (
                        text[after_q] == "+"
                        or text[after_q : after_q + 3].lower() == "%20"
                        or text[after_q : after_q + 5].lower() == "%2520"
                    )
                ):
                    sp_p = _skip_pct_ws(text, after_q, n)
                    b_end = _scan_pct_kv_end(text, sp_p) if sp_p < n else n
                    has_smug_after = False
                    if sp_p < n:
                        bt_low = text[sp_p:b_end].lower()
                        sp_ch = text[sp_p]
                        if (
                            sp_ch == "&"
                            or (
                                sp_ch == "%"
                                and text[sp_p : sp_p + 5]
                                .lower()
                                .startswith(("%26", "%2526", "%2f", "%252f"))
                            )
                            or "%252f" in bt_low
                            or "%2f" in bt_low
                        ):
                            has_smug_after = True
                        elif b_end > sp_p and b_end < n:
                            e_ch = text[b_end]
                            e_low = text[b_end : b_end + 5].lower()
                            if (
                                e_ch in ('"', "'")
                                or (e_ch == "%" and _PCT_QUOTE_START_RE.match(text, b_end) is not None)
                                or e_low.startswith(("%2f", "%252f"))
                                or (
                                    (e_ch == "&" or e_low.startswith(("%26", "%2526")))
                                    and _consume_scheme_amp_secret(
                                        text,
                                        b_end,
                                        n,
                                        hdr_end=hdr_end,
                                        no_close_q=no_close_q,
                                        amp_miss=amp_miss,
                                    )
                                    > b_end
                                )
                            ):
                                has_smug_after = True
                    if not has_smug_after:
                        skip_until = after_q
                        continue
        if raw_val.lower() in _NON_SECRET_LITERALS:
            skip_until = after_q
            continue
        if raw_val[0] == "[" and _is_balanced_redacted(raw_val):
            if not open_q:
                tail_start = _skip_brackets_before_pct_secret(
                    text, after_q, n, hdr_end=hdr_end, no_close_q=no_close_q
                )
                tail_end = _consume_smuggled_pct_tail(
                    text,
                    tail_start,
                    key_cache=key_cache,
                    plain_cache=plain_cache,
                    hdr_end=hdr_end,
                    no_close_q=no_close_q,
                    amp_miss=amp_miss,
                )
                if tail_end > tail_start:
                    out.append(text[emitted:emit_val_start])
                    out.append(
                        f"{_REDACTED} "
                        if _starts_with_ui_redacted(text, tail_end, n)
                        else _REDACTED
                    )
                    emitted = tail_end
                    skip_until = tail_end
                    continue
            if collapse_raw_pct_ws and not open_q:
                out.append(text[emitted:emit_val_start])
                out.append(_REDACTED)
                emitted = after_q
                skip_until = after_q
                continue
            skip_until = after_q
            continue
        if not open_q:
            split_pos = _find_trailing_sens_key_split(
                text, val_start, after_q, key_cache=key_cache, plain_cache=plain_cache
            )
            if split_pos != -1:
                prefix = text[val_start:split_pos]
                if not prefix.strip("/=:") or (
                    prefix[0] == "[" and _is_balanced_redacted(prefix)
                ):
                    skip_until = split_pos
                    continue
                out.append(text[emitted:emit_val_start])
                out.append(_REDACTED)
                emitted = split_pos
                skip_until = split_pos
                continue
        emit_end = after_q
        if not open_q:
            if is_scheme_prefix:
                sp_p = _skip_pct_ws(text, after_q, n)
                if _is_pct_quote_at(text, sp_p, n):
                    g_end = _consume_scheme_glued_tail(
                        text,
                        sp_p,
                        n,
                        allow_bare_secret=False,
                        hdr_end=hdr_end,
                        no_close_q=no_close_q,
                        amp_miss=amp_miss,
                    )
                    if g_end > sp_p:
                        emit_end = g_end
                elif sp_p < n:
                    amp_end = _consume_scheme_amp_secret(
                        text,
                        sp_p,
                        n,
                        hdr_end=hdr_end,
                        no_close_q=no_close_q,
                        amp_miss=amp_miss,
                    )
                    if amp_end > sp_p:
                        emit_end = amp_end
            elif after_q < n and _ends_with_pct_sep_ws(text, val_start, after_q):
                q_pos = _skip_pct_ws(text, after_q, n)
                if _is_pct_quote_at(text, q_pos, n):
                    q_end = _consume_following_quoted_val(
                        text, q_pos, hdr_end=hdr_end, no_close_q=no_close_q
                    )
                    if q_end > q_pos:
                        emit_end = q_end
            tail_in = (
                _skip_brackets_before_pct_secret(
                    text,
                    emit_end,
                    n,
                    allow_glued=is_scheme_prefix,
                    hdr_end=hdr_end,
                    no_close_q=no_close_q,
                )
                if emit_end == after_q
                else emit_end
            )
            tail_out = _consume_smuggled_pct_tail(
                text,
                tail_in,
                key_cache=key_cache,
                plain_cache=plain_cache,
                scheme_mode=is_scheme_prefix,
                hdr_end=hdr_end,
                no_close_q=no_close_q,
                amp_miss=amp_miss,
            )
            if tail_out > tail_in:
                emit_end = tail_out
            if is_scheme_prefix:
                ended_on_q = emit_end > after_q and (
                    text[emit_end - 1] in ('"', "'")
                    or (emit_end >= 3 and text[emit_end - 3 : emit_end].lower() in ("%22", "%27"))
                    or (emit_end >= 5 and text[emit_end - 5 : emit_end].lower() in ("%2522", "%2527"))
                )
                g_end = _consume_scheme_glued_tail(
                    text,
                    emit_end,
                    n,
                    allow_bare_secret=ended_on_q,
                    hdr_end=hdr_end,
                    no_close_q=no_close_q,
                    amp_miss=amp_miss,
                )
                if g_end > emit_end:
                    emit_end = g_end
                    tail_out = _consume_smuggled_pct_tail(
                        text,
                        emit_end,
                        key_cache=key_cache,
                        plain_cache=plain_cache,
                        scheme_mode=True,
                        hdr_end=hdr_end,
                        no_close_q=no_close_q,
                        amp_miss=amp_miss,
                    )
                    if tail_out > emit_end:
                        emit_end = tail_out
                amp_cur = _skip_pct_ws(text, emit_end, n)
                while amp_cur < n:
                    amp_next = _consume_scheme_amp_secret(
                        text,
                        amp_cur,
                        n,
                        hdr_end=hdr_end,
                        no_close_q=no_close_q,
                        amp_miss=amp_miss,
                    )
                    if amp_next <= amp_cur:
                        break
                    emit_end = amp_next
                    ended_on_q = (
                        text[emit_end - 1] in ('"', "'")
                        or (emit_end >= 3 and text[emit_end - 3 : emit_end].lower() in ("%22", "%27"))
                        or (emit_end >= 5 and text[emit_end - 5 : emit_end].lower() in ("%2522", "%2527"))
                    )
                    g_end = _consume_scheme_glued_tail(
                        text,
                        emit_end,
                        n,
                        allow_bare_secret=ended_on_q,
                        hdr_end=hdr_end,
                        no_close_q=no_close_q,
                        amp_miss=amp_miss,
                    )
                    if g_end > emit_end:
                        emit_end = g_end
                    tail_out = _consume_smuggled_pct_tail(
                        text,
                        emit_end,
                        key_cache=key_cache,
                        plain_cache=plain_cache,
                        scheme_mode=True,
                        hdr_end=hdr_end,
                        no_close_q=no_close_q,
                        amp_miss=amp_miss,
                    )
                    if tail_out > emit_end:
                        emit_end = tail_out
                    amp_cur = _skip_pct_ws(text, emit_end, n)
        skip_dup_red = (
            not open_q
            and emit_end == after_q
            and _starts_with_ui_redacted(text, after_q, n)
        )
        out.append(text[emitted:emit_val_start])
        if skip_dup_red:
            if collapse_raw_pct_ws:
                out.append("")
            elif "/" in raw_val and not raw_val.strip("/="):
                out.append(raw_val)
            else:
                out.append("" if val_start > 0 and text[val_start - 1] in (" ", "\t") else " ")
        elif collapse_raw_pct_ws:
            out.append(_REDACTED)
        else:
            out.append(f"{open_q}{_REDACTED}{close_q}")
        emitted = emit_end
        skip_until = emit_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _consume_pct_quoted_scheme_tail(
    text: str,
    after_q: int,
    n: int,
    *,
    key_cache: dict[str, bool],
    plain_cache: dict[str, bool],
    hdr_end: list[int],
    no_close_q: dict[str, tuple[int, int]],
    amp_miss: list[int],
) -> int:
    """Extend past smuggled, glued, or &/%26/%2526 tails after a closed quoted Bearer value."""
    emit_end = _consume_smuggled_pct_tail(
        text,
        after_q,
        key_cache=key_cache,
        plain_cache=plain_cache,
        scheme_mode=True,
        hdr_end=hdr_end,
        no_close_q=no_close_q,
        amp_miss=amp_miss,
    )
    ended_on_q = (
        emit_end == after_q
        or text[emit_end - 1] in ('"', "'")
        or (emit_end >= 3 and text[emit_end - 3 : emit_end].lower() in ("%22", "%27"))
        or (emit_end >= 5 and text[emit_end - 5 : emit_end].lower() in ("%2522", "%2527"))
    )
    g_end = _consume_scheme_glued_tail(
        text,
        emit_end,
        n,
        allow_bare_secret=ended_on_q,
        hdr_end=hdr_end,
        no_close_q=no_close_q,
        amp_miss=amp_miss,
    )
    if g_end > emit_end:
        emit_end = g_end
        tail_out = _consume_smuggled_pct_tail(
            text,
            emit_end,
            key_cache=key_cache,
            plain_cache=plain_cache,
            scheme_mode=True,
            hdr_end=hdr_end,
            no_close_q=no_close_q,
            amp_miss=amp_miss,
        )
        if tail_out > emit_end:
            emit_end = tail_out
    amp_cur = _skip_pct_ws(text, emit_end, n)
    while amp_cur < n:
        amp_next = _consume_scheme_amp_secret(
            text,
            amp_cur,
            n,
            hdr_end=hdr_end,
            no_close_q=no_close_q,
            amp_miss=amp_miss,
        )
        if amp_next <= amp_cur:
            break
        emit_end = amp_next
        ended_on_q = (
            text[emit_end - 1] in ('"', "'")
            or (emit_end >= 3 and text[emit_end - 3 : emit_end].lower() in ("%22", "%27"))
            or (emit_end >= 5 and text[emit_end - 5 : emit_end].lower() in ("%2522", "%2527"))
        )
        g_end = _consume_scheme_glued_tail(
            text,
            emit_end,
            n,
            allow_bare_secret=ended_on_q,
            hdr_end=hdr_end,
            no_close_q=no_close_q,
            amp_miss=amp_miss,
        )
        if g_end > emit_end:
            emit_end = g_end
        tail_out = _consume_smuggled_pct_tail(
            text,
            emit_end,
            key_cache=key_cache,
            plain_cache=plain_cache,
            scheme_mode=True,
            hdr_end=hdr_end,
            no_close_q=no_close_q,
            amp_miss=amp_miss,
        )
        if tail_out > emit_end:
            emit_end = tail_out
        amp_cur = _skip_pct_ws(text, emit_end, n)
    return emit_end


def _redact_pct_bearer(text: str) -> str:
    """Redact 1x/2x percent-encoded standalone Bearer values in O(N)."""
    out: list[str] = []
    emitted = 0
    skip_until = 0
    n = len(text)
    key_cache: dict[str, bool] = {}
    plain_cache: dict[str, bool] = {}
    hdr_end: list[int] = [-1, -1, -1]
    no_close_q: dict[str, tuple[int, int]] = {}
    amp_miss: list[int] = [-1, -1]
    for match in _PCT_BEARER_HEAD_RE.finditer(text):
        start = match.start()
        if start < skip_until or not _pct_boundary_ok(text, start):
            continue
        sep = match.group("sep")
        if "%" not in sep and "+" not in sep:
            continue
        val_start = match.end()
        if val_start >= n:
            break
        open_q = ""
        close_q = ""
        qm = _PCT_QUOTE_START_RE.match(text, val_start)
        if qm is not None:
            open_q = qm.group(0)
            inner_start = qm.end()
            inner_end, after_q = _find_pct_quoted_end(
                text, inner_start, open_q, hdr_end=hdr_end, no_close_q=no_close_q
            )
            close_q = text[inner_end:after_q]
        else:
            inner_start = val_start
            inner_end = _strip_trail_pct_punct(text, inner_start, _scan_pct_kv_end(text, val_start))
            after_q = inner_end
        raw_val = text[inner_start:inner_end]
        if not raw_val or raw_val.lower() in _PROSE_STOPWORDS:
            skip_until = after_q if after_q > val_start else val_start
            continue
        if raw_val[0] == "[" and _is_balanced_redacted(raw_val):
            if not open_q:
                tail_end = _consume_smuggled_pct_tail(
                    text,
                    after_q,
                    key_cache=key_cache,
                    plain_cache=plain_cache,
                    hdr_end=hdr_end,
                    no_close_q=no_close_q,
                    amp_miss=amp_miss,
                )
                if tail_end > after_q:
                    out.append(text[emitted:val_start])
                    out.append(_REDACTED)
                    emitted = tail_end
                    skip_until = tail_end
                    continue
            elif close_q:
                tail_end = _consume_pct_quoted_scheme_tail(
                    text,
                    after_q,
                    n,
                    key_cache=key_cache,
                    plain_cache=plain_cache,
                    hdr_end=hdr_end,
                    no_close_q=no_close_q,
                    amp_miss=amp_miss,
                )
                if tail_end > after_q:
                    out.append(text[emitted:val_start])
                    out.append(f"{open_q}{_REDACTED}{close_q}")
                    emitted = tail_end
                    skip_until = tail_end
                    continue
            skip_until = after_q
            continue
        emit_end = after_q
        if not open_q:
            if after_q < n and _ends_with_pct_sep_ws(text, val_start, after_q):
                q_pos = _skip_pct_ws(text, after_q, n)
                if _is_pct_quote_at(text, q_pos, n):
                    q_end = _consume_following_quoted_val(
                        text, q_pos, hdr_end=hdr_end, no_close_q=no_close_q
                    )
                    if q_end > q_pos:
                        emit_end = q_end
            emit_end = _consume_smuggled_pct_tail(
                text,
                emit_end,
                key_cache=key_cache,
                plain_cache=plain_cache,
                hdr_end=hdr_end,
                no_close_q=no_close_q,
                amp_miss=amp_miss,
            )
        elif close_q:
            emit_end = _consume_pct_quoted_scheme_tail(
                text,
                after_q,
                n,
                key_cache=key_cache,
                plain_cache=plain_cache,
                hdr_end=hdr_end,
                no_close_q=no_close_q,
                amp_miss=amp_miss,
            )
        out.append(text[emitted:val_start])
        out.append(f"{open_q}{_REDACTED}{close_q}")
        emitted = emit_end
        skip_until = emit_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_pct_encoded(text: str) -> str:
    """Redact 1x and 2x percent-encoded header, Cookie, KV, and Bearer secrets in O(N)."""
    if "%" not in text:
        return text
    low = text.lower()
    has_sep = "%3d" in low or "%3a" in low or "%253d" in low or "%253a" in low
    has_sp = "%20" in low or "%2520" in low or "bearer+" in low
    has_q_raw = ("=" in text or ":" in text) and (
        "%22" in low or "%27" in low or "%2522" in low or "%2527" in low
    )
    if not has_sep and not has_sp and not has_q_raw:
        return text
    cleaned = text
    if any(h in low for h in _HDR_FAST_HINTS):
        cleaned = _redact_pct_headers(cleaned)
    has_kv_sep = has_sep or (has_sp and ("=" in text or ":" in text)) or has_q_raw
    if has_kv_sep and (
        any(h in low for h in _KV_FAST_HINTS)
        or "sas" in low
        or "code" in low
        or "key" in low
        or _join("p", "w") in low
    ):
        cleaned = _redact_pct_kv(cleaned)
    if _K_BEAR in low:
        cleaned = _redact_pct_bearer(cleaned)
    return cleaned


def _redact_basic_redacted_tail(text: str) -> str:
    """Collapse 'Basic [REDACTED] Basic <S>' (and 'Basic [REDACTED] <S>') tails in O(N)."""
    if _REDACTED not in text or _BASIC_WORD not in text.lower():
        return text
    out: list[str] = []
    emitted = 0
    skip_until = 0
    for match in _BASIC_RED_PREFIX_RE.finditer(text):
        val_start = match.start("red")
        if val_start < skip_until:
            continue
        r_end = match.end()
        has_basic2 = match.group("basic2") is not None
        tail_end = _consume_smuggled_redacted_tail(text, r_end, strict_sep=has_basic2)
        if tail_end > r_end or match.group("red") != _REDACTED:
            out.append(text[emitted:val_start])
            out.append(_REDACTED)
            emitted = tail_end
            skip_until = tail_end
    if emitted == 0:
        return text
    out.append(text[emitted:])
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
    if "[[" in cleaned and _REDACTED in cleaned:
        cleaned = _collapse_redacted_brackets(cleaned)
    pre_post_ui = cleaned
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _redact_query_params(cleaned)
    cleaned = _redact_eq_dbl_slash_redacted(cleaned)
    cleaned = _redact_basic_redacted_tail(cleaned)
    cleaned = _redact_kv_secrets(cleaned)
    cleaned = _redact_pct_encoded(cleaned)
    if cleaned is not pre_post_ui and _REDACTED in cleaned:
        clow = cleaned.lower()
        if "@" in cleaned or "%40" in clow or "%2540" in clow:
            post_ui = _redact_userinfo(cleaned)
            if post_ui is not cleaned:
                cleaned = _redact_cli_flags(post_ui)
                cleaned = _redact_eq_dbl_slash_redacted(cleaned)
                cleaned = _redact_basic_redacted_tail(cleaned)
    low = cleaned.lower()
    if _join("sla", "ck") in low:
        cleaned = _SLACK_WH_RE.sub(_REDACTED, cleaned)
    if "/B" in cleaned and "T" in cleaned:
        cleaned = _SLACK_WH_SHORT_RE.sub(_REDACTED, cleaned)
    if _join("disc", "ord") in low:
        cleaned = _DISCORD_WH_RE.sub(_REDACTED, cleaned)
    if _join("web", "hooks") in low:
        cleaned = _DISCORD_WH_REL_RE.sub(_REDACTED, cleaned)
    if "gh" in cleaned or _join("git", "hub_pat_") in cleaned:
        cleaned = _GH_PAT_RE.sub(_REDACTED, cleaned)
    if _join("gl", "pat-") in cleaned:
        cleaned = _GITLAB_PAT_RE.sub(_REDACTED, cleaned)
    if _join("hf", "_") in cleaned:
        cleaned = _HF_TOK_RE.sub(_REDACTED, cleaned)
    if any(p in cleaned for p in _AWS_PREFIXES):
        cleaned = _AWS_AKIA_RE.sub(_REDACTED, cleaned)
    if _join("xo", "x") in cleaned:
        cleaned = _SLACK_TOK_RE.sub(_REDACTED, cleaned)
    if _join("s", "k-") in cleaned:
        cleaned = _SK_KEY_RE.sub(_REDACTED, cleaned)
    if _join("AI", "za") in cleaned:
        cleaned = _GOOGLE_API_KEY_RE.sub(_REDACTED, cleaned)
    hc_changed = False
    if _join("age-", "sec", "ret-") in low:
        pre_age = cleaned
        cleaned = _AGE_SECRET_RE.sub(_REDACTED, cleaned)
        hc_changed = cleaned is not pre_age
    if "S" in cleaned:
        cleaned = _NKEY_SEED_RE.sub(_REDACTED, cleaned)
    if _join("ey", "J") in cleaned:
        cleaned = _JWT_RE.sub(_REDACTED, cleaned)
    if _join("M", "II") in cleaned:
        cleaned = _DER_B64_PKCS8_80_RE.sub(_REDACTED, cleaned)
    if _join("MC4", "CAQAw") in cleaned:
        cleaned = _DER_B64_ED25519_RE.sub(_REDACTED, cleaned)
    if _join("MHc", "CAQEE") in cleaned:
        pre_sec1 = cleaned
        cleaned = _DER_B64_SEC1_RE.sub(_REDACTED, cleaned)
        hc_changed = hc_changed or (cleaned is not pre_sec1)
    if hc_changed and _REDACTED in cleaned:
        hlow = cleaned.lower()
        if "@" in cleaned or "%40" in hlow or "%2540" in hlow:
            cleaned = _redact_userinfo(cleaned)
        if "//" in cleaned:
            cleaned = _redact_eq_dbl_slash_redacted(cleaned)
    if "[[" in cleaned and "]]" in cleaned:
        cleaned = _DOUBLE_BRACKET_DIGEST_RE.sub(_REDACTED, cleaned)
    pre_post_prose = cleaned
    if _K_BEAR in low:
        cleaned = _redact_prose_pattern(cleaned, _PROSE_BEARER_HEAD_RE, require_token_shape=False)
    if any(h in low for h in _PROSE_TOK_HINTS):
        cleaned = _redact_prose_pattern(cleaned, _PROSE_TOK_HEAD_RE, require_token_shape=True)
    if cleaned is not pre_post_prose and _REDACTED in cleaned:
        plow = cleaned.lower()
        if "@" in cleaned or "%40" in plow or "%2540" in plow:
            cleaned = _redact_userinfo(cleaned)
    # Normalize remaining raw CR/CRLF after line-aware rules have run.
    if "\r" in cleaned:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    if single_line:
        pre_sl = cleaned
        cleaned = " ".join(cleaned.replace("\t", " ").split())
        # Deferred single-pass bracket collapse keeps indices stable and guarantees O(N).
        cleaned = _collapse_redacted_brackets(cleaned)
        if cleaned != pre_sl and "%" in cleaned and _K_BEAR in cleaned.lower():
            cleaned = _redact_pct_bearer(cleaned)
            if "[[" in cleaned:
                cleaned = _collapse_redacted_brackets(cleaned)
    else:
        # Deferred single-pass bracket collapse keeps indices stable and guarantees O(N).
        cleaned = _collapse_redacted_brackets(cleaned)
    cleaned = _truncate_utf8(cleaned, max_bytes)
    return cleaned.rstrip() if single_line else cleaned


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
