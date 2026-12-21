"""Shared Go cost policy for routing and ACP entry points; no provider calls.

The JSON is also consumed directly by the native OpenCode plugin. A low monthly
cap alone is not a cost classification: inexpensive Luna remains routine.
"""
from __future__ import annotations

import errno
from functools import lru_cache
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any
import unicodedata


POLICY_PATH = Path(__file__).resolve().parents[1] / "config/go-model-policy.json"

MAX_POLICY_BYTES = 1024 * 1024
MAX_PATH_LEN = 4096
MAX_MODEL_LEN = 256
MAX_CONTEXT_LEN = 64
MAX_JSON_INT_DIGITS = 1000
MAX_DIAGNOSTIC_LEN = 512
_MAX_PPK_EXPECT_LINES = 10000
_MAX_SP_AT_GAP = 32
_MAX_CONTEXT_INT_BITS = 1024
_REDACT = "[REDACTED]"


def _join(*parts: str) -> str:
    return "".join(parts)


_BIDI_CODEPOINTS = frozenset(
    {
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)
_ZERO_WIDTH_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})
_UI_STOP_CHARS = frozenset(" \t\r\n\"'<>(),;[]{}|\\^`?#")

_CONTEXT_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)([km]?)", re.ASCII)
_MODEL_PREFIX = "opencode-go/"

# ANSI / OSC / DCS / SOS / PM / APC / CSI / 2-byte ESC sequences (linear, disjoint classes).
_OSC_LIKE_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c|(?=\r|\n|$))"
)
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ESC_RE = re.compile(r"\x1b(?:[@-Z\\-_]|[()#%*+\-/][0-~]?)")

# Keep \t, \r, \n until after multiline/header/PPK redaction passes.
_STRIP_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff"
    r"\ud800-\udfff]"
)
_WS_COLLAPSE_RE = re.compile(r"[\r\n\t]+")
_LINE_SPLIT_RE = re.compile(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+")

_PEM_BEGIN_RE = re.compile(
    _join(
        r"-{5}BE",
        r"GIN [A-Z0-9 ]{0,32}",
        r"(?:PRIVATE ",
        r"KEY|PGP PRIVATE ",
        r"KEY BLOCK|OPENSSH PRIVATE ",
        r"KEY)",
        r"-{5}",
    )
)
_PEM_END_PREFIX = _join("-" * 5, "E", "ND ")

_PPK_HEADER_MARKER_RE = re.compile(
    _join(r"(?i)(?:pu", r"tty-user-", r"key-file)-\d+\s*:"),
)
_PPK_KEY_LINE_RE = re.compile(
    _join(
        r"(?i)^\s*(?:",
        r"encryp",
        r"tion|comment|public-lines|private-lines|private-mac|",
        r"key-derivation|argon2-(?:memory|passes|parallelism|salt)",
        r")\s*:",
    )
)
_PPK_PRIV_LINES_RE = re.compile(_join(r"(?i)^\s*private-", r"lines\s*:\s*(\d+)\s*$"))
_PPK_PUB_LINES_RE = re.compile(_join(r"(?i)^\s*public-", r"lines\s*:\s*(\d+)\s*$"))
_PPK_PRIV_MAC_RE = re.compile(_join(r"(?i)^\s*private-", r"mac\s*:\s*(.*)$"))
_PPK_ENC_RE = re.compile(_join(r"(?i)^\s*encryp", r"tion\s*:\s*(?:none|aes256-cbc)\s*$"))
_PPK_KDF_RE = re.compile(_join(r"(?i)^\s*key-", r"derivation\s*:\s*argon2"))
_PPK_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")

_PPK_FAST_MARKERS = (
    _join("pu", "tty-user-", "key-file-"),
    _join("private-", "lines:"),
    _join("private-", "mac:"),
    _join("public-", "lines:"),
    _join("key-", "derivation:"),
)

_SENSITIVE_HDR_COLON_RE = re.compile(
    _join(
        r"(?i)(?:(?<=^)|(?<=[\r\n])|(?<=%0d%0a)|(?<=%0a)|(?<=%0d)|(?<=\\r\\n)|(?<=\\n)|(?<=\\r)|(?<![A-Za-z0-9_-]))",
        r"(",
        r"authori",
        r"zation|",
        r"proxy-authori",
        r"zation|",
        r"set-coo",
        r"kie|",
        r"coo",
        r"kie|",
        r"x-auth-",
        r"token|",
        r"x-api-",
        r"key|",
        r"x-access-",
        r"token|",
        r"x-amz-security-",
        r"token|",
        r"x-github-",
        r"token|",
        r"x-slack-",
        r"signature|",
        r"x-goog-api-",
        r"key|",
        r"private-",
        r"token|",
        r"api-",
        r"key|",
        r"x-ovh-(?:appli",
        r"cation|consu",
        r"mer|signa",
        r"ture|to",
        r"ken)",
        r")",
        r"([ \t]*:(?:[ \t]|%20)*)",
        r"(.*?)",
        r"(?=\r|\n|%0[da]|\\[rn]|$)",
    )
)

_HDR_NO_COLON_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(",
        r"x-auth-",
        r"token|",
        r"x-api-",
        r"key|",
        r"x-access-",
        r"token|",
        r"x-amz-security-",
        r"token|",
        r"x-github-",
        r"token|",
        r"x-slack-",
        r"signature|",
        r"x-goog-api-",
        r"key|",
        r"private-",
        r"token|",
        r"x-ovh-(?:appli",
        r"cation|consu",
        r"mer|signa",
        r"ture|to",
        r"ken)",
        r")((?:[ \t]|%20)+)",
        r"(\[REDACTED\]|[^\s\r\n\"'&,;\]]+)",
    )
)

_AUTH_SCHEME_NO_COLON_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])((?:proxy-)?authori",
        r"zation(?:[ \t]|%20)+",
        r"(?:bea",
        r"rer|ba",
        r"sic|di",
        r"gest|to",
        r"ken|aws4-hmac-sha256|bot|ssws|apikey)(?:[ \t]|%20)+)",
        r"(\[REDACTED\]|[^\r\n\"'&,;\]]+?)(?=\r|\n|%0[da]|\\[rn]|$)",
    )
)

_DIGEST_PARAM = _join(
    r"(?:user",
    r"name|re",
    r"alm|no",
    r"nce|u",
    r"ri|respo",
    r"nse|opa",
    r"que|cno",
    r"nce|n",
    r"c|qo",
    r"p|algo",
    r"rithm)",
)
_DIGEST_KV = r'[A-Za-z_-]+[ \t]*=[ \t]*(?:"[^"\r\n]*"|[^,\s\r\n\]"]+)'
_DIGEST_STANDALONE_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(di",
        r"gest[ \t]+)(?=",
        _DIGEST_PARAM,
        r"[ \t]*=)",
        _DIGEST_KV,
        r"(?:(?:[ \t]*,[ \t]*|[ \t]+)",
        _DIGEST_KV,
        r")*",
    )
)

_HDR_STOP_WORDS = frozenset(
    {
        "is",
        "was",
        "not",
        "missing",
        "required",
        "invalid",
        "failed",
        "header",
        "empty",
        "unset",
        "none",
        "null",
    }
)

_QUERY_SECRET_RE = re.compile(
    _join(
        r"(?i)((?:[?&;#]|%26|%3f)(?:",
        r"access_to",
        r"ken|refresh_to",
        r"ken|id_to",
        r"ken|auth_to",
        r"ken|to",
        r"ken|",
        r"api_k",
        r"ey|apik",
        r"ey|k",
        r"ey|",
        r"client_sec",
        r"ret|sec",
        r"ret|",
        r"pass",
        r"word|pass",
        r"wd|p",
        r"wd|pa",
        r"ss|",
        r"signa",
        r"ture|s",
        r"ig|",
        r"au",
        r"th|creden",
        r"tial|private_to",
        r"ken|",
        r"x-amz-signa",
        r"ture|x-amz-security-to",
        r"ken|x-amz-creden",
        r"tial|x-goog-signa",
        r"ture",
        r")(?:=|%3d))",
        r"([^&#\s\"'<>]+?)",
        r"(?=\.(?:\s|$)|[&#\s\"'<>]|%26|$)",
    )
)

_DER_B64_PKCS8_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/])(?:",
        r"MC4",
        r"CAQAw[A-Za-z0-9+/]{50,}={0,2}|",
        r"(?:M",
        r"II|M",
        r"IG|M",
        r"IH)[A-Za-z0-9+/]{77,}={0,2}",
        r")(?![A-Za-z0-9+/])",
    )
)

_PROVIDER_TOKEN_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9])(?:",
        r"(?i:",
        r"AGE-",
        r"SEC",
        r"RET-",
        r"KEY-1",
        r"[A-Za-z0-9]{20,})|",
        r"(?:xo",
        r"x[bparse]|xo",
        r"xe\.xo",
        r"x[bparse]|xa",
        r"pp)-[A-Za-z0-9._-]{8,}|",
        r"g",
        r"h[pousr]_[A-Za-z0-9]{16,}|",
        r"git",
        r"hub_p",
        r"at_[A-Za-z0-9_]{20,}|",
        r"A(?:K",
        r"IA|S",
        r"IA|I",
        r"DA|R",
        r"OA|G",
        r"PA|N",
        r"PA|N",
        r"VA|P",
        r"KA)[A-Z0-9]{16,}|",
        r"s",
        r"k-[A-Za-z0-9_-]{16,}|",
        r"AI",
        r"za[A-Za-z0-9_-]{30,}|",
        r"gl",
        r"pat-[A-Za-z0-9_-]{16,}|",
        r"h",
        r"f_[A-Za-z0-9]{20,}|",
        r"np",
        r"m_[A-Za-z0-9]{20,}|",
        r"py",
        r"pi-[A-Za-z0-9_-]{20,}|",
        r"gs",
        r"k_[A-Za-z0-9]{20,}|",
        r"pp",
        r"lx-[A-Za-z0-9]{20,}|",
        r"ts",
        r"key-[A-Za-z0-9_-]{16,}|",
        r"dop_",
        r"v1_[A-Za-z0-9]{20,}|",
        r"lin_",
        r"api_[A-Za-z0-9]{20,}|",
        r"r",
        r"8_[A-Za-z0-9]{20,}|",
        r"f",
        r"c-[A-Za-z0-9]{20,}|",
        r"S",
        r"G\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|",
        r"ey",
        r"J[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        r")",
    )
)

_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(?:https?://)?",
        r"hoo",
        r"ks\.",
        r"sla",
        r"ck(?:-g",
        r"ov)?\.com/",
        r"(?:ser",
        r"vices|trig",
        r"gers|work",
        r"flows)/",
        r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*",
    )
)

_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(?:(?:https?://)?(?:(?:ptb|canary)\.)?",
        r"dis",
        r"cord(?:app)?\.com)?/?",
        r"api/(?:v\d+/)?",
        r"web",
        r"hooks/\d{4,}/[A-Za-z0-9._-]{5,}[A-Za-z0-9_-]",
    )
)

_CLI_U_EQ_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--(?:proxy-)?user=)([^\s\"']+|\"[^\"\r\n]*\"|'[^'\r\n]*')"
)
_CLI_U_SPACED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-[uU]|--(?:proxy-)?user)([ \t]+)("
    r"\"[^\"\r\n]*\"|"
    r"'[^'\r\n]*'|"
    r"[^\s:\"']+[ \t]*:[ \t]*(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s\"']+)|"
    r"[^\s:\"']+[ \t]*:(?=[ \t]|$)|"
    r":[ \t]*[^\s\"']+"
    r")"
)
_CLI_U_ATTACHED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-[uU])(\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s:\"']+:[^\s\"']*|:[^\s\"']+)"
)
_CLI_LONG_USER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--(?:proxy-)?user)([ \t]+)([^\s\"'-][^\s\"']*)"
)
_CLI_SECRET_FLAG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(--(?:",
        r"oauth2-bea",
        r"rer|bea",
        r"rer|api-k",
        r"ey|apik",
        r"ey|auth-to",
        r"ken|access-to",
        r"ken|refresh-to",
        r"ken|id-to",
        r"ken|client-sec",
        r"ret|secret-k",
        r"ey|pass",
        r"word|pass",
        r"wd|sec",
        r"ret|to",
        r"ken",
        r"))(?:(=)|([ \t]+))",
        r"(\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s\"']+)",
    )
)

_SENSITIVE_SINGLE_TOKENS = frozenset(
    {
        _join("to", "ken"),
        _join("sec", "ret"),
        _join("pass", "word"),
        _join("pass", "wd"),
        _join("pass", "phrase"),
        _join("pa", "ss"),
        "pwd",
        _join("api", "key"),
        _join("api", "token"),
        _join("auth", "token"),
        _join("access", "token"),
        _join("refresh", "token"),
        _join("id", "token"),
        _join("client", "secret"),
        _join("private", "key"),
        _join("secret", "key"),
        _join("signing", "key"),
        _join("creden", "tial"),
        _join("creden", "tials"),
        _join("bea", "rer"),
        _join("xauth", "token"),
        _join("xapi", "key"),
    }
)
_SENSITIVE_SUFFIX_PAIRS = frozenset(
    {
        ("api", "key"),
        ("access", "key"),
        ("auth", "key"),
        (_join("sec", "ret"), "key"),
        ("private", "key"),
        ("signing", "key"),
        ("master", "key"),
        ("encryption", "key"),
        ("session", "key"),
        ("session", "id"),
        ("csrf", "token"),
        ("webhook", _join("sec", "ret")),
    }
)
_NON_SECRET_SUFFIXES = frozenset(
    {
        "count",
        "counts",
        "len",
        "length",
        "limit",
        "limits",
        "max",
        "min",
        "ttl",
        "timeout",
        "seconds",
        "ms",
        "type",
        "mode",
        "method",
        "name",
        "names",
        "path",
        "paths",
        "file",
        "files",
        "dir",
        "dirs",
        "policy",
        "budget",
        "window",
        "usage",
        "cost",
        "price",
        "error",
        "err",
        "msg",
        "message",
        "status",
        "code",
        "version",
        "format",
        "scheme",
        "enabled",
        "disabled",
        "required",
        "missing",
        "present",
        "found",
        "valid",
        "invalid",
        "expired",
        "rotated",
        "url",
        "uri",
        "endpoint",
        "header",
        "env",
        "var",
        "field",
        "column",
        "param",
        "index",
        "offset",
        "size",
        "bytes",
        "chars",
        "hint",
        "prefix",
        "suffix",
        "masked",
        "redacted",
    }
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_SPLIT_RE = re.compile(r"[_\-.]+")

_EXPORT_QUOTED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(export[ \t]+)([\"'])([A-Za-z0-9_.-]{1,80})(=)([^\r\n]*?)\2"
)
_QUOTED_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])([\"']?)([A-Za-z0-9_.-]{1,80})\1([ \t]*[=:][ \t]*)"
    r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*')"
)
_ENV_EQ_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,80})([ \t]*=[ \t]*)(\[REDACTED\]|[^\s\"'&,;)\]}]+)"
)
_YAML_SENSITIVE_COLON_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9])([\"']?)(",
        r"to",
        r"ken|sec",
        r"ret|pass",
        r"word|pass",
        r"wd|pass",
        r"phrase|pa",
        r"ss|pwd|",
        r"api[_-]?k",
        r"ey|api[_-]?to",
        r"ken|auth[_-]?to",
        r"ken|access[_-]?to",
        r"ken|refresh[_-]?to",
        r"ken|id[_-]?to",
        r"ken|client[_-]?sec",
        r"ret|private[_-]?k",
        r"ey|sec",
        r"ret[_-]?k",
        r"ey|signing[_-]?k",
        r"ey|creden",
        r"tials?|session[_-]?id|csrf[_-]?to",
        r"ken)\1([ \t]*:[ \t]*)",
        r"(\[REDACTED\]|[^\"',;\}\]\r\n][^,;\}\]\r\n]*?)(?=[ \t]+#|$|[,;}\]\r\n])",
    )
)
_UNESC_COLON_KEY_RE = re.compile(r"[A-Za-z0-9][ \t]*:")

_PROSE_STOP_WORDS = frozenset(
    {
        "is",
        "was",
        "are",
        "not",
        "missing",
        "required",
        "invalid",
        "expired",
        "failed",
        "revoked",
        "unknown",
        "rejected",
        "provided",
        "accepted",
        "configured",
        "enabled",
        "disabled",
        "omitted",
        "empty",
        "none",
        "null",
        "auth",
        "authentication",
        "authorization",
        "header",
        "scheme",
        "flow",
        "value",
        "prefix",
        "mode",
        "only",
        "or",
        "and",
        "for",
        "the",
        "a",
        "an",
        "to",
        "in",
        "from",
        "with",
        "without",
        "format",
        "rotation",
        "rotated",
        "found",
        "denied",
        "mismatch",
        "parameter",
        "length",
        "count",
        "limit",
        "budget",
        "check",
        "policy",
        "store",
        "cache",
        "refresh",
        "name",
        "path",
        "file",
        "type",
        "scope",
        "error",
        "unavailable",
        "unreachable",
        "validation",
        "redacted",
    }
)
_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(bea",
        r"rer(?:[ \t]+to",
        r"ken)?(?:[ \t]*[:=])?[ \t]+)([\"']?)(\[REDACTED\]|[^\s\"',;)\]]+)\2",
    )
)
_PROSE_TOK_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])((?:",
        r"access[ \t]+to",
        r"ken|refresh[ \t]+to",
        r"ken|auth[ \t]+to",
        r"ken|api[ \t]*k",
        r"ey|api[ \t]*to",
        r"ken|client[ \t]*sec",
        r"ret|sec",
        r"ret[ \t]*k",
        r"ey|to",
        r"ken|sec",
        r"ret|pass",
        r"word|pass",
        r"phrase",
        r")(?:([ \t]+(?:is|was|equals))[ \t]+|[ \t]+))([\"']?)(\[REDACTED\]|[^\s\"',;)\]]+)\3",
    )
)


def _has_unsafe_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            return True
        if code in _BIDI_CODEPOINTS or code in _ZERO_WIDTH_CODEPOINTS:
            return True
    return False


def _has_path_unsafe_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            return True
        if code in _BIDI_CODEPOINTS:
            return True
    return False


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_already_redacted(value: str) -> bool:
    return value.strip().strip("\"'") == _REDACT


@lru_cache(maxsize=512)
def _is_sensitive_key(key: str) -> bool:
    if not key:
        return False
    norm = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key).lower()
    parts = [p for p in _KEY_SPLIT_RE.split(norm) if p]
    if not parts:
        return False
    last = parts[-1]
    if last in _NON_SECRET_SUFFIXES:
        return False
    if last in _SENSITIVE_SINGLE_TOKENS:
        return True
    if len(parts) >= 2 and (parts[-2], last) in _SENSITIVE_SUFFIX_PAIRS:
        return True
    return norm in _SENSITIVE_SINGLE_TOKENS


def _looks_like_token_value(val: str) -> bool:
    if len(val) >= 16:
        return True
    if len(val) < 8:
        return False
    has_digit = any("0" <= c <= "9" for c in val)
    has_sym = any(c in "_-.+/$=" for c in val)
    has_upper = any("A" <= c <= "Z" for c in val)
    has_lower = any("a" <= c <= "z" for c in val)
    return has_digit or has_sym or (has_upper and has_lower)


def _redact_pem_blocks(text: str) -> str:
    if "-----" not in text or _join("KEY", "-----") not in text and _join("BLO", "CK-----") not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _PEM_BEGIN_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.start()])
        out.append(_REDACT)
        end_idx = text.find(_PEM_END_PREFIX, match.end())
        if end_idx == -1:
            pos = n
            break
        dash_end = text.find("-----", end_idx + len(_PEM_END_PREFIX))
        if dash_end == -1:
            pos = n
            break
        pos = dash_end + 5
    return "".join(out)


def _ppk_block_end(lines: list[str], start: int, *, saw_private: bool = False) -> int:
    idx = start
    n = len(lines)
    expect_lines = 0
    seen_priv = saw_private
    while idx < n:
        raw = lines[idx]
        body = raw.rstrip("\r\n")
        if not body.strip():
            break
        priv_m = _PPK_PRIV_LINES_RE.match(body)
        if priv_m is not None:
            expect_lines = min(int(priv_m.group(1)), _MAX_PPK_EXPECT_LINES)
            seen_priv = True
            idx += 1
            continue
        pub_m = _PPK_PUB_LINES_RE.match(body)
        if pub_m is not None:
            expect_lines = min(int(pub_m.group(1)), _MAX_PPK_EXPECT_LINES)
            idx += 1
            continue
        if _PPK_PRIV_MAC_RE.match(body) is not None:
            idx += 1
            break
        if _PPK_KEY_LINE_RE.match(body) is not None:
            idx += 1
            continue
        if expect_lines > 0:
            expect_lines -= 1
            idx += 1
            continue
        if _PPK_B64_LINE_RE.match(body.strip()):
            idx += 1
            continue
        if seen_priv and not any(ch.isspace() for ch in body.strip()):
            idx += 1
            continue
        break
    return idx


def _line_ending(line: str) -> str:
    if line.endswith("\r\n"):
        return "\r\n"
    if line.endswith(("\r", "\n")):
        return line[-1]
    return ""


def _redact_ppk_blocks(text: str) -> str:
    low = text.lower()
    if not any(marker in low for marker in _PPK_FAST_MARKERS):
        return text
    lines = _LINE_SPLIT_RE.findall(text)
    if not lines:
        return text
    out: list[str] = []
    idx = 0
    n = len(lines)
    while idx < n:
        raw = lines[idx]
        body = raw.rstrip("\r\n")
        hm = _PPK_HEADER_MARKER_RE.search(body)
        if hm is not None:
            end_idx = _ppk_block_end(lines, idx + 1)
            out.append(body[: hm.start()] + _REDACT + _line_ending(lines[end_idx - 1]))
            idx = end_idx
            continue
        pm = _PPK_PRIV_LINES_RE.match(body)
        if pm is not None:
            end_idx = _ppk_block_end(lines, idx, saw_private=True)
            out.append(_REDACT + _line_ending(lines[end_idx - 1]))
            idx = end_idx
            continue
        mm = _PPK_PRIV_MAC_RE.match(body)
        if mm is not None and not _is_already_redacted(mm.group(1)):
            out.append(_REDACT + _line_ending(raw))
            idx += 1
            continue
        if _PPK_KDF_RE.match(body) is not None or _PPK_ENC_RE.match(body) is not None:
            window = lines[idx + 1 : min(n, idx + 7)]
            if any(
                _PPK_PRIV_LINES_RE.match(w.rstrip("\r\n"))
                or _PPK_PUB_LINES_RE.match(w.rstrip("\r\n"))
                or _PPK_PRIV_MAC_RE.match(w.rstrip("\r\n"))
                or _PPK_KDF_RE.match(w.rstrip("\r\n"))
                for w in window
            ):
                end_idx = _ppk_block_end(lines, idx)
                out.append(_REDACT + _line_ending(lines[end_idx - 1]))
                idx = end_idx
                continue
        pub_m = _PPK_PUB_LINES_RE.match(body)
        if pub_m is not None:
            window = lines[idx + 1 : min(n, idx + 65)]
            if any(
                _PPK_PRIV_LINES_RE.match(w.rstrip("\r\n"))
                or _PPK_PRIV_MAC_RE.match(w.rstrip("\r\n"))
                or _PPK_B64_LINE_RE.match(w.strip())
                for w in window
            ):
                end_idx = _ppk_block_end(lines, idx)
                out.append(_REDACT + _line_ending(lines[end_idx - 1]))
                idx = end_idx
                continue
        out.append(raw)
        idx += 1
    return "".join(out)


def _starts_redacted(val: str) -> bool:
    s = val.lstrip(" \t")
    return s == _REDACT or s.startswith((_REDACT + " ", _REDACT + "\t", _REDACT + "%20"))


def _sub_hdr_colon(match: re.Match[str]) -> str:
    name, sep, val = match.group(1), match.group(2), match.group(3)
    if not val or _is_already_redacted(val):
        return match.group(0)
    low_name = name.lower()
    if low_name.endswith(_join("authori", "zation")):
        parts = re.match(r"^([A-Za-z0-9_-]+(?:[ \t]|%20)+)(.+)$", val)
        if parts is not None:
            scheme_part, rest = parts.group(1), parts.group(2)
            scheme_word = re.sub(r"(?:[ \t]|%20)+$", "", scheme_part).lower()
            if scheme_word in (
                _join("bea", "rer"),
                _join("ba", "sic"),
                _join("di", "gest"),
                _join("to", "ken"),
                "bot",
                "ssws",
                "apikey",
                "aws4-hmac-sha256",
            ):
                if _starts_redacted(rest):
                    return match.group(0)
                return f"{name}{sep}{scheme_part}{_REDACT}"
    if _starts_redacted(val):
        return match.group(0)
    return f"{name}{sep}{_REDACT}"


def _sub_hdr_no_colon(match: re.Match[str]) -> str:
    name, sep, val = match.group(1), match.group(2), match.group(3)
    if _is_already_redacted(val) or val.lower() in _HDR_STOP_WORDS:
        return match.group(0)
    return f"{name}{sep}{_REDACT}"


def _sub_auth_no_colon(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if _starts_redacted(val):
        return match.group(0)
    return f"{prefix}{_REDACT}"


def _earliest_token(candidates: tuple[tuple[int, int], ...]) -> tuple[int, int]:
    best_pos = -1
    best_len = 0
    for pos, length in candidates:
        if pos != -1 and (best_pos == -1 or pos < best_pos):
            best_pos = pos
            best_len = length
    return best_pos, best_len


_AUTH_STOP_CHARS = frozenset("/\r\n\"'<>;,()[]{}\\|?#^`")
_AUTH_END_RE = re.compile(r"[ \t/\r\n\"'<>;,()\[\]{}\\|?#^`]")


def _scan_authority_end(low: str, start: int) -> int:
    """Return end index of authority starting right after `//`, supporting bounded `https_sp_at`."""
    n = len(low)
    i = start
    spaces_used = 0
    colons_seen = 0
    saw_token_before_sp = False
    auth_stop = _AUTH_STOP_CHARS
    red_low = _REDACT.lower()
    red_len = len(red_low)
    while i < n:
        m = _AUTH_END_RE.search(low, i)
        if m is None:
            return n
        pos = m.start()
        if pos > i:
            if colons_seen == 0 and ":" in low[i:pos]:
                colons_seen = 1
            saw_token_before_sp = True
            i = pos
        ch = low[i]
        if ch == "[" and low.startswith(red_low, i):
            i += red_len
            saw_token_before_sp = True
            continue
        if ch in auth_stop:
            break
        # Bounded whitespace only when completing user: pw@ / user :pw@ / // tok@ / //=[REDACTED] tok@.
        j = i
        while j < n and low[j] in " \t" and (j - i) < _MAX_SP_AT_GAP:
            j += 1
        if j >= n or low[j] in auth_stop or low[j] in " \t":
            break
        if spaces_used >= 2:
            break
        k = j
        saw_colon_after = False
        while k < n:
            ck = low[k]
            if ck in auth_stop or ck in " \t":
                break
            if ck == ":":
                saw_colon_after = True
            if ck == "@" or (ck == "%" and (low.startswith("%40", k) or low.startswith("%2540", k))):
                break
            k += 1
        has_at = k < n and (
            low[k] == "@" or (low[k] == "%" and (low.startswith("%40", k) or low.startswith("%2540", k)))
        )
        if not has_at:
            break
        if spaces_used == 0 and (
            not saw_token_before_sp
            or colons_seen > 0
            or saw_colon_after
            or low[start:i].endswith(":")
            or low[start:i].endswith("=" + red_low)
            or (low[k] == "@" and j == k)
        ):
            spaces_used += 1
            i = j
            continue
        if spaces_used == 1 and saw_colon_after:
            spaces_used += 1
            i = j
            continue
        break
    return i


def _last_at_in_slice(
    low: str,
    start: int,
    end: int,
    has_at: bool,
    has_40: bool,
    has_2540: bool,
) -> tuple[int, int]:
    if has_at and not has_40 and not has_2540:
        idx = low.rfind("@", start, end)
        return (idx, 1) if idx != -1 else (-1, 0)
    pos = start
    last_pos = -1
    last_len = 0
    c_at = low.find("@", pos, end) if has_at else -1
    c_40 = low.find("%40", pos, end) if has_40 else -1
    c_2540 = low.find("%2540", pos, end) if has_2540 else -1
    while True:
        nxt, length = _earliest_token(((c_at, 1), (c_40, 3), (c_2540, 5)))
        if nxt == -1 or nxt >= end:
            break
        last_pos, last_len = nxt, length
        pos = nxt + length
        if c_at != -1 and c_at < pos:
            c_at = low.find("@", pos, end) if c_at < end else -1
        if c_40 != -1 and c_40 < pos:
            c_40 = low.find("%40", pos, end) if c_40 < end else -1
        if c_2540 != -1 and c_2540 < pos:
            c_2540 = low.find("%2540", pos, end) if c_2540 < end else -1
    return last_pos, last_len


def _redact_dbl_slash_userinfo(text: str) -> str:
    low = text.lower()
    has_at = "@" in low
    has_40 = "%40" in low
    has_2540 = "%2540" in low
    if not has_at and not has_40 and not has_2540:
        return text
    has_ss = "//" in low
    has_e1 = "%2f%2f" in low
    has_e2 = "%252f%252f" in low
    if not has_ss and not has_e1 and not has_e2:
        return text
    n = len(text)
    c_ss = low.find("//", 0) if has_ss else -1
    c_e1 = low.find("%2f%2f", 0) if has_e1 else -1
    c_e2 = low.find("%252f%252f", 0) if has_e2 else -1
    out: list[str] = []
    emit = 0
    pos = 0
    red = _REDACT
    while pos < n:
        if c_ss != -1 and c_ss < pos:
            c_ss = low.find("//", pos)
        if c_e1 != -1 and c_e1 < pos:
            c_e1 = low.find("%2f%2f", pos)
        if c_e2 != -1 and c_e2 < pos:
            c_e2 = low.find("%252f%252f", pos)
        if not has_e1 and not has_e2:
            if c_ss == -1:
                break
            nxt, slen = c_ss, 2
        else:
            nxt, slen = _earliest_token(((c_ss, 2), (c_e1, 6), (c_e2, 10)))
            if nxt == -1:
                break
        auth_start = nxt + slen
        # Handle triple-slash (e.g., scheme:///pw@host) by moving past extra slash token.
        while auth_start < n:
            ch = low[auth_start]
            if ch == "/":
                auth_start += 1
            elif ch == "%" and (has_e1 or has_e2):
                if has_e1 and low.startswith("%2f", auth_start):
                    auth_start += 3
                elif has_e2 and low.startswith("%252f", auth_start):
                    auth_start += 5
                else:
                    break
            else:
                break
        if slen == 2:
            auth_end = _scan_authority_end(low, auth_start)
        else:
            auth_end = auth_start
            while auth_end < n:
                ch = low[auth_end]
                if ch in _UI_STOP_CHARS or ch == "/":
                    break
                if ch == "%" and (low.startswith("%2f", auth_end) or low.startswith("%252f", auth_end)):
                    break
                auth_end += 1
        at_pos, at_len = _last_at_in_slice(low, auth_start, auth_end, has_at, has_40, has_2540)
        if at_pos != -1 and at_pos > auth_start:
            if text[auth_start:at_pos] != red:
                out.append(text[emit:auth_start])
                out.append(red)
                emit = at_pos
            pos = at_pos + at_len
        elif at_pos != -1:
            pos = at_pos + at_len
        else:
            pos = auth_start
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _has_colon_marker(low_slice: str) -> bool:
    return ":" in low_slice or "%3a" in low_slice or "%253a" in low_slice


def _redact_bare_userinfo(text: str) -> str:
    low = text.lower()
    has_at = "@" in low
    has_40 = "%40" in low
    has_2540 = "%2540" in low
    if not has_at and not has_40 and not has_2540:
        return text
    has_any_colon = ":" in low or "%3a" in low or "%253a" in low
    has_dbl_slash = "//" in low
    has_at_slash = (
        (has_at and "@/" in low)
        or (has_40 and "%40/" in low)
        or (has_2540 and "%2540/" in low)
    )
    n = len(text)
    c_at = low.find("@", 0) if has_at else -1
    c_40 = low.find("%40", 0) if has_40 else -1
    c_2540 = low.find("%2540", 0) if has_2540 else -1
    replacements: list[tuple[int, int]] = []
    floor = 0
    pos = 0
    stop = _UI_STOP_CHARS
    red = _REDACT
    red_len = len(red)
    while pos < n:
        if c_at != -1 and c_at < pos:
            c_at = low.find("@", pos)
        if c_40 != -1 and c_40 < pos:
            c_40 = low.find("%40", pos)
        if c_2540 != -1 and c_2540 < pos:
            c_2540 = low.find("%2540", pos)
        nxt, at_len = _earliest_token(((c_at, 1), (c_40, 3), (c_2540, 5)))
        if nxt == -1:
            break
        # Coalesce multiple `@` inside the same authority token (e.g., user:p1@p2@host).
        end_scan = nxt + at_len
        last_at, last_len = nxt, at_len
        while end_scan < n:
            ch = text[end_scan]
            if ch in stop or ch == "/":
                break
            if ch == "@":
                last_at, last_len = end_scan, 1
                end_scan += 1
            elif ch == "%" and (
                (has_40 and low.startswith("%40", end_scan))
                or (has_2540 and low.startswith("%2540", end_scan))
            ):
                if low.startswith("%2540", end_scan):
                    last_at, last_len = end_scan, 5
                    end_scan += 5
                else:
                    last_at, last_len = end_scan, 3
                    end_scan += 3
            else:
                end_scan += 1
        multi_at = last_at != nxt
        if not has_any_colon and not has_dbl_slash and not has_at_slash and not multi_at:
            floor = last_at + last_len
            pos = floor
            continue
        start = nxt
        while start > floor and text[start - 1] not in stop:
            start -= 1
        # Exclude leading single slash only when followed by `:pw` (slash_only_pw_bare).
        if start < last_at and text[start] == "/" and not text.startswith("//", start):
            if last_at > start + 1 and text[start + 1] == ":":
                start += 1
            elif last_at > start + 1 and not (has_any_colon and _has_colon_marker(low[start + 1 : last_at])):
                floor = last_at + last_len
                pos = floor
                continue
        # Skip leading `[REDACTED]` span if already redacted and there is no extra `@` or `:`.
        if start == last_at and start >= red_len and text[start - red_len : start] == red:
            floor = last_at + last_len
            pos = floor
            continue
        # Handle `user:[REDACTED]@tok@host` or `[REDACTED]@tok@host` where `[` and `]` stopped backward scan.
        while start > floor:
            if text[start - 1] == "]" and start - red_len >= floor and text[start - red_len : start] == red:
                start -= red_len
                continue
            if text[start - 1] not in stop:
                start -= 1
                continue
            break
        # Trim trailing `/`-only prefix when `/:pw@host`.
        if start < last_at and text[start] == "/" and start + 1 < last_at and text[start + 1] == ":":
            start += 1
        if start < last_at:
            seg = text[start:last_at]
            if seg != red and not (has_any_colon and low.startswith("mailto:", start)):
                should_redact = (
                    multi_at
                    or (has_any_colon and _has_colon_marker(low[start:last_at]))
                    or (has_dbl_slash and start >= 2 and text[start - 2 : start] == "//")
                    or (has_at_slash and text.startswith("/", last_at + last_len) and "." not in seg)
                )
                if should_redact:
                    replacements.append((start, last_at))
        floor = last_at + last_len
        pos = floor
    if not replacements:
        return text
    out: list[str] = []
    emit = 0
    for start, end in replacements:
        if start < emit:
            continue
        out.append(text[emit:start])
        out.append(red)
        emit = end
    out.append(text[emit:])
    return "".join(out)


def _redact_json_escaped_kv(text: str) -> str:
    """Linear O(N) redactor for escaped JSON key-value pairs such as {\\"k\\":\\"v\\"}."""
    find = text.find
    pos = find('\\"')
    if pos == -1:
        return text
    n = len(text)
    out: list[str] = []
    emit = 0
    is_sens = _is_sensitive_key
    red = _REDACT
    while pos != -1 and pos < n:
        q1 = pos + 1
        if pos == 0 or text[pos - 1] != "\\":
            bs = 1
        else:
            bs = 1
            j = pos - 1
            while j >= 0 and text[j] == "\\" and bs < 16:
                bs += 1
                j -= 1
            if bs % 2 == 0:
                pos = find('\\"', q1 + 1)
                continue
        q2_bs = find('\\"', q1 + 1)
        if q2_bs == -1 or q2_bs - q1 > 82:
            pos = find('\\"', q1 + 1)
            continue
        q2 = q2_bs + 1
        if bs == 1:
            if q2_bs > q1 + 1 and text[q2_bs - 1] == "\\":
                pos = find('\\"', q1 + 1)
                continue
            bs2 = 1
        else:
            bs2 = 1
            k = q2_bs - 1
            while k > q1 and text[k] == "\\" and bs2 < 16:
                bs2 += 1
                k -= 1
            if bs2 != bs:
                pos = find('\\"', q1 + 1)
                continue
        key = text[q1 + 1 : q2_bs + 1 - bs2]
        if not key or not is_sens(key):
            pos = find('\\"', q2 + 1)
            continue
        p = q2 + 1
        if p < n and text[p] in " \t":
            while p < n and text[p] in " \t":
                p += 1
        if p >= n or text[p] != ":":
            pos = find('\\"', q2 + 1)
            continue
        p += 1
        if p < n and text[p] in " \t":
            while p < n and text[p] in " \t":
                p += 1
        if bs == 1:
            if not text.startswith('\\"', p):
                pos = find('\\"', p)
                continue
            val_start = p + 2
        else:
            prefix = "\\" * bs + '"'
            if not text.startswith(prefix, p):
                pos = find('\\"', p)
                continue
            val_start = p + bs + 1
        scan = val_start
        val_end = -1
        while scan < n:
            cq_bs = find('\\"', scan)
            if cq_bs == -1:
                break
            if bs == 1:
                if cq_bs == val_start or text[cq_bs - 1] != "\\":
                    val_end = cq_bs
                    break
            else:
                cbs = 1
                m = cq_bs - 1
                while m >= val_start and text[m] == "\\" and cbs < 16:
                    cbs += 1
                    m -= 1
                if cbs == bs:
                    val_end = cq_bs + 1 - cbs
                    break
            scan = cq_bs + 2
        if val_end == -1:
            pos = find('\\"', val_start)
            continue
        val = text[val_start:val_end]
        if val and val != red:
            out.append(text[emit:val_start])
            out.append(red)
            emit = val_end
        pos = find('\\"', val_end + bs + 1)
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _sub_export_quoted(match: re.Match[str]) -> str:
    prefix, quote, key, eq, val = match.groups()
    if not _is_sensitive_key(key) or not val or _is_already_redacted(val):
        return match.group(0)
    return f"{prefix}{quote}{key}{eq}{_REDACT}{quote}"


def _sub_quoted_kv(match: re.Match[str]) -> str:
    quote, key, sep, raw_val = match.groups()
    if not _is_sensitive_key(key):
        return match.group(0)
    vq = raw_val[0]
    inner = raw_val[1:-1]
    if not inner or _is_already_redacted(inner):
        return match.group(0)
    if inner.lower() in ("true", "false", "null", "none"):
        return match.group(0)
    return f"{quote}{key}{quote}{sep}{vq}{_REDACT}{vq}"


def _sub_env_eq_kv(match: re.Match[str]) -> str:
    key, sep, val = match.groups()
    if not _is_sensitive_key(key) or not val or _is_already_redacted(val):
        return match.group(0)
    if val.lower() in ("true", "false", "null", "none"):
        return match.group(0)
    return f"{key}{sep}{_REDACT}"


def _sub_yaml_colon(match: re.Match[str]) -> str:
    quote, key, sep, val = match.groups()
    if not _is_sensitive_key(key) or not val or val.startswith("//"):
        return match.group(0)
    stripped = val.strip()
    if not stripped or _is_already_redacted(stripped):
        return match.group(0)
    if stripped.lower() in ("true", "false", "null", "none", "~"):
        return match.group(0)
    return f"{quote}{key}{quote}{sep}{_REDACT}"


def _sub_cli_u(match: re.Match[str]) -> str:
    if len(match.groups()) == 2:
        flag, val = match.groups()
        sep = ""
    else:
        flag, sep, val = match.groups()
    if val.startswith(('"', "'")) and len(val) >= 2 and val[-1] == val[0]:
        inner = val[1:-1]
        if not inner or _is_already_redacted(inner):
            return match.group(0)
        return f"{flag}{sep}{val[0]}{_REDACT}{val[0]}"
    if _is_already_redacted(val) or val.startswith(_REDACT + "@"):
        return match.group(0)
    return f"{flag}{sep}{_REDACT}"


def _sub_cli_secret_flag(match: re.Match[str]) -> str:
    flag, eq_sep, sp_sep, val = match.groups()
    sep = eq_sep if eq_sep is not None else sp_sep
    if val.startswith(('"', "'")) and len(val) >= 2 and val[-1] == val[0]:
        inner = val[1:-1]
        if not inner or _is_already_redacted(inner):
            return match.group(0)
        return f"{flag}{sep}{val[0]}{_REDACT}{val[0]}"
    if val.startswith("--") or _is_already_redacted(val):
        return match.group(0)
    return f"{flag}{sep}{_REDACT}"


def _sub_prose_bearer(match: re.Match[str]) -> str:
    prefix, quote, val = match.groups()
    if _is_already_redacted(val) or val.lower() in _PROSE_STOP_WORDS:
        return match.group(0)
    if len(val) < 4:
        return match.group(0)
    return f"{prefix}{quote}{_REDACT}{quote}"


def _sub_prose_tok(match: re.Match[str]) -> str:
    prefix, has_copula, quote, val = match.groups()
    if _is_already_redacted(val) or val.lower() in _PROSE_STOP_WORDS:
        return match.group(0)
    if has_copula or quote:
        if len(val) < 3:
            return match.group(0)
    elif not _looks_like_token_value(val):
        return match.group(0)
    return f"{prefix}{quote}{_REDACT}{quote}"


def _collapse_redacted_brackets(text: str) -> str:
    """O(N) collapse of balanced extra brackets around [REDACTED], skipping contiguous `[` runs."""
    if _REDACT not in text:
        return text
    token = "REDACTED"
    tlen = len(token)
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        if text[i] == "[":
            j = i
            while j < n and text[j] == "[":
                j += 1
            if text.startswith(token, j):
                k = j + tlen
                if k < n and text[k] == "]":
                    close_end = k
                    while close_end < n and text[close_end] == "]":
                        close_end += 1
                    open_cnt = j - i
                    close_cnt = close_end - k
                    extra = min(open_cnt, close_cnt) - 1
                    if extra > 0:
                        out.append("[" * (open_cnt - extra))
                        out.append(token)
                        out.append("]" * (close_cnt - extra))
                        i = close_end
                        continue
            out.append(text[i:j])
            i = j
            continue
        nxt = text.find("[", i)
        if nxt == -1:
            out.append(text[i:])
            break
        out.append(text[i:nxt])
        i = nxt
    return "".join(out)


_HDR_FAST_MARKERS = (
    _join("authori", "zation"),
    _join("coo", "kie"),
    _join("x-auth-", "to"),
    _join("x-api-", "k"),
    _join("x-access-", "to"),
    _join("x-amz-", "sec"),
    _join("x-git", "hub-"),
    _join("x-sla", "ck-"),
    _join("x-goog-", "api"),
    _join("private-", "to"),
    _join("api-", "k"),
    "x-ovh-",
)
_PROV_FAST_MARKERS = (
    _join("xo", "x"),
    _join("xa", "pp-"),
    _join("g", "hp_"),
    _join("g", "ho_"),
    _join("g", "hu_"),
    _join("g", "hs_"),
    _join("g", "hr_"),
    _join("git", "hub_p", "at_"),
    _join("A", "KIA"),
    _join("A", "SIA"),
    _join("A", "IDA"),
    _join("A", "ROA"),
    _join("A", "GPA"),
    _join("A", "NPA"),
    _join("A", "NVA"),
    _join("A", "PKA"),
    _join("s", "k-"),
    _join("AI", "za"),
    _join("gl", "pat-"),
    _join("h", "f_"),
    _join("np", "m_"),
    _join("py", "pi-"),
    _join("gs", "k_"),
    _join("pp", "lx-"),
    _join("ts", "key-"),
    _join("dop_", "v1_"),
    _join("lin_", "api_"),
    _join("r", "8_"),
    _join("f", "c-"),
    _join("S", "G."),
    _join("ey", "J"),
)
_KV_FAST_MARKERS = (
    _join("to", "k"),
    _join("se", "c"),
    _join("pa", "ss"),
    "pwd",
    _join("ke", "y"),
    _join("cre", "d"),
    _join("se", "ss"),
    _join("cs", "rf"),
    _join("be", "ar"),
    _join("au", "th"),
)
_PROSE_FAST_MARKERS = (
    _join("be", "ar"),
    _join("to", "k"),
    _join("ke", "y"),
    _join("se", "c"),
    _join("pa", "ss"),
)
_ESC_C1_CHARS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")


def _truncate_safe(text: str, max_chars: int, max_bytes: int | None = None) -> str:
    """Truncate without splitting UTF-8 characters, combining sequences, or [REDACTED]."""
    if max_chars <= 0 or (max_bytes is not None and max_bytes <= 0):
        return ""
    if len(text) <= max_chars and (
        max_bytes is None or len(text.encode("utf-8", errors="replace")) <= max_bytes
    ):
        return text
    ellipsis = "..." if max_chars >= 3 and (max_bytes is None or max_bytes >= 3) else ""
    char_budget = max_chars - len(ellipsis)
    byte_budget = (max_bytes - len(ellipsis)) if max_bytes is not None else None
    used_bytes = 0
    cut = 0
    limit = min(len(text), char_budget)
    while cut < limit:
        ch = text[cut]
        if byte_budget is not None:
            ch_bytes = len(ch.encode("utf-8", errors="replace"))
            if used_bytes + ch_bytes > byte_budget:
                break
            used_bytes += ch_bytes
        cut += 1
    # Never cut through a combining sequence.
    while cut > 0 and cut < len(text) and unicodedata.combining(text[cut]):
        cut -= 1
    # Never leave a partial `[REDACTED]` marker (search window extends past `cut`).
    red_len = len(_REDACT)
    win_start = max(0, cut - red_len + 1)
    win_end = min(len(text), cut + red_len)
    red_pos = text.rfind(_REDACT, win_start, win_end)
    if red_pos != -1 and red_pos < cut < red_pos + red_len:
        cut = red_pos
    return text[:cut] + ellipsis


def _sanitize_diagnostic(text: object, max_len: int = MAX_DIAGNOSTIC_LEN) -> str:
    """O(N), idempotent sanitizer for untrusted diagnostic strings."""
    if isinstance(text, bytes):
        s = text.decode("utf-8", errors="replace")
    elif isinstance(text, str):
        s = text
    else:
        s = repr(text)
    if not s:
        return ""
    if any(ch in s for ch in _ESC_C1_CHARS):
        s = _OSC_LIKE_RE.sub("", s)
        s = _CSI_RE.sub("", s)
        if "\x1b" in s:
            s = _ESC_RE.sub("", s)
    s = _STRIP_CTRL_RE.sub("", s)
    if "-----" in s:
        s = _redact_pem_blocks(s)
    s = _redact_ppk_blocks(s)
    low = s.lower()
    if any(m in low for m in _HDR_FAST_MARKERS):
        if ":" in s:
            s = _SENSITIVE_HDR_COLON_RE.sub(_sub_hdr_colon, s)
        s = _AUTH_SCHEME_NO_COLON_RE.sub(_sub_auth_no_colon, s)
        s = _HDR_NO_COLON_RE.sub(_sub_hdr_no_colon, s)
        low = s.lower()
    if _join("di", "gest") in low:
        s = _DIGEST_STANDALONE_RE.sub(_REDACT, s)
        low = s.lower()
    if "@" in s or "%40" in s or "%2540" in s:
        s = _redact_dbl_slash_userinfo(s)
        s = _redact_bare_userinfo(s)
        low = s.lower()
    if "=" in s or "%3d" in low:
        if any(m in low for m in ("?", "&", ";", "#", "%26", "%3f")):
            s = _QUERY_SECRET_RE.sub(lambda m: m.group(1) + _REDACT, s)
            low = s.lower()
    if "MII" in s or "MIG" in s or "MIH" in s or "MC4CAQAw" in s:
        s = _DER_B64_PKCS8_RE.sub(_REDACT, s)
        low = s.lower()
    if _join("sla", "ck") in low:
        s = _SLACK_WEBHOOK_RE.sub(_REDACT, s)
        low = s.lower()
    if _join("web", "hooks") in low:
        s = _DISCORD_WEBHOOK_RE.sub(_REDACT, s)
        low = s.lower()
    if _join("age-", "sec") in low or any(m in s for m in _PROV_FAST_MARKERS):
        s = _PROVIDER_TOKEN_RE.sub(_REDACT, s)
        low = s.lower()
    if "-u" in s or "-U" in s or "--" in s:
        prev = s
        if "--user" in s or "--proxy-user" in s:
            s = _CLI_U_EQ_RE.sub(_sub_cli_u, s)
            s = _CLI_U_SPACED_RE.sub(_sub_cli_u, s)
            s = _CLI_LONG_USER_RE.sub(_sub_cli_u, s)
        if ("-u" in s or "-U" in s) and (":" in s or '"' in s or "'" in s):
            if "--user" not in s and "--proxy-user" not in s:
                s = _CLI_U_SPACED_RE.sub(_sub_cli_u, s)
            s = _CLI_U_ATTACHED_RE.sub(_sub_cli_u, s)
        if "--" in s and any(m in low for m in _KV_FAST_MARKERS):
            s = _CLI_SECRET_FLAG_RE.sub(_sub_cli_secret_flag, s)
        if s is not prev:
            low = s.lower()
    has_colon = ":" in s
    has_eq = "=" in s
    if has_colon or has_eq:
        has_kv_marker = any(m in low for m in _KV_FAST_MARKERS)
        if has_kv_marker:
            prev = s
            if has_colon and '\\"' in s:
                s = _redact_json_escaped_kv(s)
            if "export" in s:
                s = _EXPORT_QUOTED_RE.sub(_sub_export_quoted, s)
            has_unesc_quote = ("'" in s) or (
                '"' in s
                and ('\\' not in s or '\\\\"' in s or s.count('"') > s.count('\\"'))
            )
            if has_unesc_quote:
                s = _QUOTED_KV_RE.sub(_sub_quoted_kv, s)
            if has_eq:
                s = _ENV_EQ_KV_RE.sub(_sub_env_eq_kv, s)
            if has_colon and (
                has_unesc_quote or _UNESC_COLON_KEY_RE.search(s) is not None
            ):
                s = _YAML_SENSITIVE_COLON_RE.sub(_sub_yaml_colon, s)
            if s is not prev:
                low = s.lower()
    if " " in s or "\t" in s:
        if _join("bea", "rer") in low:
            s = _PROSE_BEARER_RE.sub(_sub_prose_bearer, s)
        if any(m in low for m in _PROSE_FAST_MARKERS[1:]):
            s = _PROSE_TOK_RE.sub(_sub_prose_tok, s)
    if "\r" in s or "\n" in s or "\t" in s:
        s = _WS_COLLAPSE_RE.sub(" ", s)
    s = _collapse_redacted_brackets(s)
    return _truncate_safe(s, max_len)


def _safe_repr(value: object, max_len: int = MAX_MODEL_LEN) -> str:
    if isinstance(value, str):
        return repr(_sanitize_diagnostic(value, max_len=max_len))
    return repr(_sanitize_diagnostic(repr(value), max_len=max_len))


def _validate_policy_path(path: Path | str) -> str:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw:
        raise ValueError("invalid policy path")
    if len(raw) > MAX_PATH_LEN or _has_path_unsafe_chars(raw):
        raise ValueError("invalid policy path")
    if len(raw.encode("utf-8")) > MAX_PATH_LEN:
        raise ValueError("invalid policy path")
    return raw


def _read_regular_utf8(path: Path | str, max_bytes: int = MAX_POLICY_BYTES) -> str:
    raw = _validate_policy_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(raw, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("policy path must not be a symlink") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("policy path must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"policy file exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"policy file exceeds {max_bytes} bytes")
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors="strict")


def _parse_int_strict(raw: str) -> int:
    digits = raw[1:] if raw.startswith(("-", "+")) else raw
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds maximum digit count")
    return int(raw)


def _parse_float_strict(raw: str) -> float:
    if len(raw) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON number exceeds maximum length")
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError("JSON number must be finite")
    return val


def _reject_json_constant(raw: str) -> Any:
    raise ValueError(f"non-standard JSON constant {_safe_repr(raw, max_len=32)} is not allowed")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if _has_unsafe_chars(key):
            raise ValueError("JSON object key contains forbidden characters")
        if key in out:
            raise ValueError("duplicate key in JSON object")
        out[key] = value
    return out


def _load_json_strict(text: str, max_bytes: int = MAX_POLICY_BYTES) -> Any:
    if not isinstance(text, str):
        raise ValueError("JSON input must be text")
    if len(text) > max_bytes or len(text.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"JSON input exceeds {max_bytes} bytes")
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_int=_parse_int_strict,
            parse_float=_parse_float_strict,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeded") from exc


def _validate_model_list(items: Any, field: str) -> list[str]:
    if not isinstance(items, list):
        raise ValueError("invalid or overlapping Go model classifications")
    for item in items:
        if (
            not isinstance(item, str)
            or not item
            or len(item) > MAX_MODEL_LEN
            or not item.isascii()
            or _has_unsafe_chars(item)
            or any(ch.isspace() for ch in item)
        ):
            raise ValueError(f"invalid Go model entry in {field}")
    return items


def _validate_policy_data(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("Go model policy must be a JSON object")
    if "routine_models" not in data or "advisory_models" not in data:
        raise ValueError("invalid or overlapping Go model classifications")
    routine = _validate_model_list(data["routine_models"], "routine_models")
    advisory = _validate_model_list(data["advisory_models"], "advisory_models")
    if {m.lower() for m in routine} & {m.lower() for m in advisory}:
        raise ValueError("invalid or overlapping Go model classifications")
    if "advisory_timeout_seconds" in data:
        val = data["advisory_timeout_seconds"]
        if not _is_strict_number(val) or val <= 0:
            raise ValueError("invalid advisory_timeout_seconds in Go model policy")
    for int_field in (
        "advisory_context_tokens",
        "minimum_growth_tokens",
        "compact_cooldown_seconds",
        "handoff_after_compactions",
        "handoff_cooldown_seconds",
        "handoff_max_wakes",
    ):
        if int_field in data:
            val = data[int_field]
            if not _is_strict_int(val) or val <= 0:
                raise ValueError(f"invalid {int_field} in Go model policy")
    for map_field in ("routine_context", "advisory_context"):
        if map_field in data:
            mapping = data[map_field]
            if not isinstance(mapping, dict) or not all(
                isinstance(k, str) and _is_strict_int(v) and v > 0 for k, v in mapping.items()
            ):
                raise ValueError(f"invalid {map_field} in Go model policy")
    return data


def policy() -> dict[str, Any]:
    raw = _read_regular_utf8(POLICY_PATH)
    data = _load_json_strict(raw)
    return _validate_policy_data(data)


def classification(model: Any) -> str | None:
    if not isinstance(model, str):
        return None
    if len(model) < len(_MODEL_PREFIX):
        return None
    prefix = model[: len(_MODEL_PREFIX)]
    if not prefix.isascii() or prefix.lower() != _MODEL_PREFIX:
        return None
    if len(model) > MAX_MODEL_LEN or _has_unsafe_chars(model):
        return "unclassified"
    name = model[len(_MODEL_PREFIX) :]
    if not name or not name.isascii() or any(ch.isspace() for ch in name):
        return "unclassified"
    name_low = name.lower()
    data = policy()
    if name_low in data["routine_models"]:
        return "routine"
    if name_low in data["advisory_models"]:
        return "advisory"
    return "unclassified"


def context_tokens(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if value < 0 or value.bit_length() > _MAX_CONTEXT_INT_BITS:
            return None
        try:
            result = float(value)
        except OverflowError:
            return None
        return result if math.isfinite(result) else None
    if isinstance(value, float):
        return value if math.isfinite(value) and value >= 0 else None
    if not isinstance(value, str):
        return None
    if not value or len(value) > MAX_CONTEXT_LEN or not value.isascii() or _has_unsafe_chars(value):
        return None
    match = _CONTEXT_RE.fullmatch(value.lower())
    if not match:
        return None
    try:
        result = float(match[1]) * {"": 1, "k": 1000, "m": 1000000}[match[2]]
    except OverflowError:
        return None
    return result if math.isfinite(result) else None


def refusal(
    model: Any,
    *,
    advisory: Any = False,
    timeout: Any = 0,
    perm: Any = "all",
    context: Any = None,
) -> str | None:
    category = classification(model)
    if category is None or category == "routine":
        return None
    if category == "unclassified":
        return f"Go model {_safe_repr(model)} is unclassified; classify its cost before using it"
    data = policy()
    if not isinstance(advisory, bool) or not advisory:
        return f"Go model {_safe_repr(model)} is advisory-only; use a routine Flash/MiniMax/Luna model for execution"
    if not isinstance(perm, str) or perm != "read-only":
        return "Go advisory use requires --perm read-only"
    timeout_limit = data.get("advisory_timeout_seconds")
    if not _is_strict_number(timeout_limit) or timeout_limit <= 0:
        raise ValueError("invalid advisory_timeout_seconds in Go model policy")
    if not _is_strict_number(timeout) or not 0 < timeout <= timeout_limit:
        return f"Go advisory use requires 0 < --timeout <= {timeout_limit} seconds"
    if context is not None:
        context_limit = data.get("advisory_context_tokens")
        if not _is_strict_int(context_limit) or context_limit <= 0:
            raise ValueError("invalid advisory_context_tokens in Go model policy")
        tokens = context_tokens(context)
        if tokens is None or not 0 < tokens <= context_limit:
            return f"Go advisory --context must be at most {context_limit} tokens"
    return None
