#!/usr/bin/env python3
"""Choose the default title for the first agent's Paseo window.

The plugin supplies cwd, first-agent and background status, the raw title and
its source, and the agent's labels. Repository windows need no topic text.
A watcher in the home directory uses WATCH all and requests pinning.
"""
from __future__ import annotations

import io
import json
import math
import os
from pathlib import Path
import pwd
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
import unicodedata

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import ade_ws_names as names  # noqa: E402

PLACEMENT_KINDS = {
    "lead": "LEAD",
    "main": "LEAD",
    "worker": "WORKER",
    "workers": "WORKER",
    "other": "OTHER",
    "user": "OTHER",
}

MAX_INPUT_BYTES = 1_048_576
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10_000
MAX_GIT_OUTPUT_BYTES = 65_536
GIT_TIMEOUT_S = 10.0
MAX_DIAG_CHARS = 300
_REDACTED = "[REDACTED]"


def _join(*parts: str) -> str:
    return "".join(parts)


_UNSAFE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_WATCH_TAB_RE = re.compile(r"WATCH all(?: \([^()]+\))?")
_SAFE_ENV_KEYS = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
)
_LABEL_TEXT_KEYS = ("ade.box", "ade.placement", "ade.lead", "ade.repo", "ade.role", "slice")
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

_PEM_BEGIN = _join("-----", "BEGIN")
_PEM_END = _join("-----", "END")

_HEADER_NEEDLES = (
    "proxy-authorization",
    "authorization",
    "set-cookie",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-secret-token",
    "x-csrf-token",
    "x-xsrf-token",
    "api-key",
    "api_key",
    "apikey",
    "access_token",
    "access-token",
    "refresh_token",
    "refresh-token",
    "id_token",
    "id-token",
    "auth_token",
    "auth-token",
    "client_secret",
    "client-secret",
    "private_key",
    "private-key",
    "password",
    "passwd",
    "secret_key",
    "secret-key",
    "secret",
)
_SCHEME_NEEDLES = ("bearer", "basic", "digest", "hawk")
_AUTH_NEEDLES = _HEADER_NEEDLES + _SCHEME_NEEDLES

_SECRET_KEYS = frozenset({
    "access_key",
    "access-key",
    "access_token",
    "access-token",
    "api_key",
    "api-key",
    "apikey",
    "auth",
    "auth_token",
    "auth-token",
    "authorization",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "bearer",
    "client_secret",
    "client-secret",
    "cookie",
    "credential",
    "credentials",
    "csrf",
    "csrf_token",
    "csrf-token",
    "hmac",
    "id_token",
    "id-token",
    "jsessionid",
    "jwt",
    "key",
    "oauth_token",
    "oauth-token",
    "pass",
    "passwd",
    "passphrase",
    "password",
    "pat",
    "phpsessid",
    "private_key",
    "private-key",
    "proxy_authorization",
    "proxy-authorization",
    "pwd",
    "refresh_token",
    "refresh-token",
    "secret",
    "secret_key",
    "secret-key",
    "session",
    "session_id",
    "session-id",
    "sessionid",
    "set_cookie",
    "set-cookie",
    "sig",
    "signature",
    "signing_key",
    "signing-key",
    "token",
    "webhook_secret",
    "webhook-secret",
    "x_amz_credential",
    "x-amz-credential",
    "x_amz_security_token",
    "x-amz-security-token",
    "x_amz_signature",
    "x-amz-signature",
    "x_api_key",
    "x-api-key",
    "x_auth_token",
    "x-auth-token",
    "x_goog_credential",
    "x-goog-credential",
    "x_goog_signature",
    "x-goog-signature",
    "xsrf",
    "xsrf_token",
    "xsrf-token",
})
_MATRIX_SLASH_STOP_KEYS = frozenset({"jsessionid", "phpsessid"})

_SLACK_HOOK_PREFIXES = (
    _join("hooks.", "slack.", "com/", "services/"),
    _join("hooks.", "slack.", "com/", "workflows/"),
    _join("hooks.", "slack-gov.", "com/", "services/"),
)

_TOKEN_PREFIX_RULES: tuple[tuple[str, str, int, int, bool, bool], ...] = (
    # (prefix, allowed_charset, min_tail, max_tail_or_0, require_left_wb, require_right_wb)
    (_join("github", "_pat_"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", 4, 0, True, False),
    (_join("gh", "p_"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", 4, 0, True, False),
    (_join("gh", "o_"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", 4, 0, True, False),
    (_join("gh", "u_"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", 4, 0, True, False),
    (_join("gh", "s_"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", 4, 0, True, False),
    (_join("gh", "r_"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", 4, 0, True, False),
    (_join("xo", "xb-"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-", 4, 0, True, False),
    (_join("xo", "xp-"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-", 4, 0, True, False),
    (_join("xo", "xa-"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-", 4, 0, True, False),
    (_join("xo", "xr-"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-", 4, 0, True, False),
    (_join("xo", "xs-"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-", 4, 0, True, False),
    (_join("AK", "IA"), "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 16, 16, True, True),
    (_join("AS", "IA"), "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 16, 16, True, True),
    (_join("sk", "-ant-"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-", 4, 0, True, False),
    (_join("sk", "-proj-"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-", 4, 0, True, False),
    (_join("sk", "-"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-", 16, 0, True, False),
    (_join("AI", "za"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-", 20, 0, True, False),
    (_join("MI", "IE"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-", 24, 0, True, False),
)
_JWT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_TOKEN_CHARSETS = {rule[0]: frozenset(rule[1]) for rule in _TOKEN_PREFIX_RULES}
_BRACKET_TOK_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~+/=-")
_RED_GLUED_OK = frozenset(" \t\n;,.)]}>\"'&@/:")
_URI_HARD_STOPS = frozenset(" \t\n\"'\\<>`?#)]},;")
_AUTH_VAL_DELIMS = frozenset(";,)]}>\"'\n")
_KV_STOP_CHARS = frozenset(" \t\n?&;#\"'\\()[]{},<>`/:")
_KV_VAL_STOP_CHARS = frozenset(" \t\n&;#,<>`\"'\\(){}")
_HOOK_STOP_CHARS = frozenset(" \t\n\"'?#&;)]},<>`")
_AT_SLASH_STOP_CHARS = frozenset(" \t\n\"'\\<>`?#&;()[]{},")
_PCT_DELIMS = frozenset({"%23", "%3f", "%26", "%3b", "%2f", "%3a", "%20", "%22", "%27"})
_PCT2_DELIMS = frozenset({"%2523", "%253f", "%2526", "%253b", "%252f", "%253a", "%2520", "%2522", "%2527"})
_PCT_VAL_DELIMS = frozenset({"%26", "%3b", "%20", "%22", "%27"})
_PCT2_VAL_DELIMS = frozenset({"%2526", "%253b", "%2520", "%2522", "%2527"})
_HEX_CHARS = frozenset("0123456789abcdef")
_KV_OPS = ("=", "%3d", "%253d")


def _has_unsafe_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            return True
        if code > 0x7E and unicodedata.category(ch) in _UNSAFE_CATS:
            return True
    return False


_ASCII_BAD_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")


def _strip_controls(text: str) -> str:
    """Strip ANSI/C1/Cc/Cf/Cs controls and normalize CR/CR-LF/Zl/Zp to LF in O(N)."""
    if text.isascii() and _ASCII_BAD_RE.search(text) is None:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\x1b":
            i += 1
            if i < n:
                nxt = text[i]
                if nxt == "[":
                    i += 1
                    while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                        i += 1
                    while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                        i += 1
                    if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                        i += 1
                elif nxt in "]PX^_":
                    i += 1
                    while i < n:
                        c = text[i]
                        if c == "\x07" or c == "\x9c":
                            i += 1
                            break
                        if c == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                            i += 2
                            break
                        if c in "\r\n":
                            break
                        i += 1
                elif 0x20 <= ord(nxt) <= 0x2F:
                    while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                        i += 1
                    if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                        i += 1
                elif 0x40 <= ord(nxt) <= 0x7E:
                    i += 1
            out.append(" ")
            continue
        if ch == "\x9b":
            i += 1
            while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            out.append(" ")
            continue
        if ch in "\x9d\x90\x98\x9e\x9f":
            i += 1
            while i < n:
                c = text[i]
                if c == "\x07" or c == "\x9c":
                    i += 1
                    break
                if c == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                if c in "\r\n":
                    break
                i += 1
            out.append(" ")
            continue
        if ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            out.append("\n")
            continue
        if ch == "\n":
            out.append("\n")
            i += 1
            continue
        if code < 0x20 or 0x7F <= code <= 0x9F:
            out.append(" ")
            i += 1
            continue
        if code > 0x7E:
            cat = unicodedata.category(ch)
            if cat in ("Zl", "Zp"):
                out.append("\n")
                i += 1
                continue
            if cat in ("Cc", "Cf", "Cs"):
                out.append(" ")
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _redact_pem(text: str) -> str:
    """Redact PEM-armored blocks (and truncated headers) in strict O(N) time."""
    n = len(text)
    next_begin = text.find(_PEM_BEGIN, 0)
    if next_begin == -1:
        return text
    out: list[str] = []
    pos = 0
    next_end = -1
    end_searched = False
    while next_begin != -1:
        out.append(text[pos:next_begin])
        limit = min(n, next_begin + 120)
        nl = text.find("\n", next_begin, limit)
        hdr_lim = nl if nl != -1 else limit
        hdr_close = text.find("-----", next_begin + len(_PEM_BEGIN), hdr_lim)
        if hdr_close == -1:
            out.append(_REDACTED)
            pos = n
            break
        search_from = hdr_close + 5
        if not end_searched or (next_end != -1 and next_end < search_from):
            next_end = text.find(_PEM_END, search_from)
            end_searched = True
        if next_end == -1:
            out.append(_REDACTED)
            pos = n
            break
        end_lim = min(n, next_end + 120)
        end_nl = text.find("\n", next_end, end_lim)
        end_hdr_lim = end_nl if end_nl != -1 else end_lim
        end_close = text.find("-----", next_end + len(_PEM_END), end_hdr_lim)
        out.append(_REDACTED)
        if end_close != -1:
            pos = end_close + 5
        else:
            pos = end_nl if end_nl != -1 else n
        next_begin = text.find(_PEM_BEGIN, pos) if pos < n else -1
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _is_alnum_ascii_or_uni(ch: str) -> bool:
    return ch.isalnum()


def _skip_hws(text: str, idx: int, n: int) -> int:
    while idx < n and text[idx] in " \t":
        idx += 1
    return idx


def _match_open_quote(text: str, idx: int, n: int) -> tuple[str, int] | None:
    if idx < n and text[idx] in "\"'":
        return text[idx], idx + 1
    if idx + 1 < n and text[idx] == "\\" and text[idx + 1] in "\"'":
        return text[idx:idx + 2], idx + 2
    return None


def _scan_quoted_end(text: str, start: int, n: int, quote: str) -> int:
    """Return index right after closing `quote` (`\"`, `'`, `\\\"`, `\\'`), or `n`."""
    q_char = quote[-1]
    escaped_mode = len(quote) == 2
    i = start
    while i < n:
        c = text[i]
        if c == "\n":
            return i
        if c == "\\":
            bs_start = i
            while i < n and text[i] == "\\":
                i += 1
            bs_count = i - bs_start
            if i < n and text[i] == q_char:
                if escaped_mode:
                    if bs_count == 1:
                        return i + 1
                    i += 1
                    continue
                if bs_count % 2 == 0:
                    return i + 1
                i += 1
                continue
            continue
        if not escaped_mode and c == q_char:
            return i + 1
        i += 1
    return n


def _is_exact_redacted_at(text: str, idx: int, n: int) -> bool:
    return text.startswith(_REDACTED, idx) and (
        idx + len(_REDACTED) >= n or text[idx + len(_REDACTED)] in _AUTH_VAL_DELIMS
    )


def _find_line_end_with_fold(text: str, start: int, n: int, next_nl: int) -> tuple[int, int]:
    """Return (end_index, updated_next_nl) consuming RFC 7230 folded continuation lines."""
    cur_nl = next_nl
    search = start
    while True:
        if cur_nl != -1 and cur_nl < search:
            cur_nl = text.find("\n", search)
        if cur_nl == -1:
            return n, -1
        if cur_nl + 1 < n and text[cur_nl + 1] in " \t":
            search = cur_nl + 1
            continue
        return cur_nl, cur_nl


def _consume_param_scheme(text: str, start: int, n: int) -> tuple[int, bool]:
    """Consume Digest/Hawk parameter lists in O(N); return (end_idx, stopped_at_nl)."""
    i = start
    while i < n:
        i = _skip_hws(text, i, n)
        if i >= n or text[i] == "\n":
            return i, (i < n and text[i] == "\n")
        if text[i] in ";)]}>":
            return i, False
        if text[i] == ",":
            i += 1
            continue
        q_open = _match_open_quote(text, i, n)
        if q_open is not None:
            q, body_start = q_open
            i = _scan_quoted_end(text, body_start, n, q)
            continue
        # Scan bare token or key=value parameter.
        while i < n and text[i] not in " \t\n,;)]}>=\"'\\":
            i += 1
        if i < n and text[i] == "=":
            i += 1
            q_open = _match_open_quote(text, i, n)
            if q_open is not None:
                q, body_start = q_open
                i = _scan_quoted_end(text, body_start, n, q)
            else:
                while i < n and text[i] not in " \t\n,;)]}>":
                    i += 1
    return i, False


def _redact_headers_and_auth(text: str) -> str:
    """Redact HTTP auth/cookie/key headers and Bearer/Basic/Digest/Hawk values in O(N)."""
    n = len(text)
    if n == 0:
        return text
    low = text.translate(_ASCII_LOWER)
    offsets = {needle: low.find(needle, 0) for needle in _AUTH_NEEDLES}
    if all(v == -1 for v in offsets.values()):
        return text

    out: list[str] = []
    pos = 0
    next_nl = text.find("\n", 0)
    last_non_ws = n - 1
    while last_non_ws >= 0 and text[last_non_ws] in " \t\n":
        last_non_ws -= 1
    header_set = set(_HEADER_NEEDLES)

    while pos < n:
        best_idx = -1
        best_needle = ""
        for needle in _AUTH_NEEDLES:
            idx = offsets[needle]
            if idx != -1 and idx < pos:
                idx = low.find(needle, pos)
                offsets[needle] = idx
            if idx != -1 and (best_idx == -1 or idx < best_idx or (idx == best_idx and len(needle) > len(best_needle))):
                best_idx = idx
                best_needle = needle
        if best_idx == -1:
            break

        end_name = best_idx + len(best_needle)
        if best_idx > 0 and _is_alnum_ascii_or_uni(low[best_idx - 1]):
            offsets[best_needle] = low.find(best_needle, best_idx + 1)
            continue

        if best_needle in header_set:
            j = end_name
            close_q = _match_open_quote(text, j, n)
            if close_q is not None:
                _, j = close_q
            j = _skip_hws(text, j, n)
            if j >= n or text[j] != ":":
                offsets[best_needle] = low.find(best_needle, best_idx + 1)
                continue
            j = _skip_hws(text, j + 1, n)
            out.append(text[pos:j])
            if j >= n or text[j] == "\n":
                pos = j
                continue
            q_open = _match_open_quote(text, j, n)
            if q_open is not None:
                q, body_start = q_open
                q_end = _scan_quoted_end(text, body_start, n, q)
                after = _skip_hws(text, q_end, n)
                if after < n and text[after] not in ",}];\n":
                    # Trailing unquoted text after a quoted auth value: consume the line.
                    line_end, next_nl = _find_line_end_with_fold(text, after, n, next_nl)
                    out.append(_REDACTED)
                    if line_end < n and text[line_end] == "\n" and line_end + 1 <= last_non_ws:
                        out.append(";")
                    pos = line_end
                else:
                    closed = text[q_end - len(q):q_end] == q if q_end >= body_start + len(q) else False
                    out.append(q)
                    out.append(_REDACTED)
                    if closed:
                        out.append(q)
                    pos = q_end
                continue
            line_end, next_nl = _find_line_end_with_fold(text, j, n, next_nl)
            if _is_exact_redacted_at(text, j, line_end):
                end_red = j + len(_REDACTED)
                after = _skip_hws(text, end_red, line_end)
                if after >= line_end:
                    out.append(_REDACTED)
                    if line_end < n and text[line_end] == "\n" and line_end + 1 <= last_non_ws:
                        out.append(";")
                    pos = line_end
                    continue
                if text[after] in ";,}])":
                    out.append(_REDACTED)
                    pos = end_red
                    continue
            out.append(_REDACTED)
            if line_end < n and text[line_end] == "\n" and line_end + 1 <= last_non_ws:
                out.append(";")
            pos = line_end
            continue

        # Standalone auth scheme: bearer / basic / digest / hawk
        if best_idx > 0 and low[best_idx - 1] == "_":
            offsets[best_needle] = low.find(best_needle, best_idx + 1)
            continue
        if end_name >= n or text[end_name] not in " \t:":
            offsets[best_needle] = low.find(best_needle, best_idx + 1)
            continue
        sep_idx = end_name
        if text[sep_idx] == ":":
            sep_idx += 1
        j = _skip_hws(text, sep_idx, n)
        if j >= n or text[j] == "\n" or text[j] in ";,)]}>":
            offsets[best_needle] = low.find(best_needle, best_idx + 1)
            continue
        out.append(text[pos:j])
        if _is_exact_redacted_at(text, j, n):
            end_red = j + len(_REDACTED)
            out.append(_REDACTED)
            if end_red < n and text[end_red] == "\n" and end_red + 1 <= last_non_ws:
                out.append(";")
            pos = end_red
            continue
        if best_needle in ("digest", "hawk"):
            end_val, stopped_nl = _consume_param_scheme(text, j, n)
            out.append(_REDACTED)
            if stopped_nl and end_val + 1 <= last_non_ws:
                out.append(";")
            pos = end_val
            continue
        # Bearer / Basic: consume until a clear delimiter so smuggled trailing tokens are caught.
        q_open = _match_open_quote(text, j, n)
        if q_open is not None:
            q, body_start = q_open
            q_end = _scan_quoted_end(text, body_start, n, q)
            after = _skip_hws(text, q_end, n)
            if after < n and text[after] not in ",}];)\n":
                end_val = after
                rel_br = 0
                while end_val < n:
                    ch = text[end_val]
                    if ch == "[":
                        rel_br += 1
                    elif ch == "]":
                        if rel_br > 0:
                            rel_br -= 1
                        else:
                            break
                    elif ch in _AUTH_VAL_DELIMS:
                        break
                    end_val += 1
                out.append(_REDACTED)
                if end_val < n and text[end_val] == "\n" and end_val + 1 <= last_non_ws:
                    out.append(";")
                pos = end_val
            else:
                closed = text[q_end - len(q):q_end] == q if q_end >= body_start + len(q) else False
                out.append(q)
                out.append(_REDACTED)
                if closed:
                    out.append(q)
                pos = q_end
            continue
        end_val = j
        rel_br = 0
        while end_val < n:
            ch = text[end_val]
            if ch == "[":
                rel_br += 1
            elif ch == "]":
                if rel_br > 0:
                    rel_br -= 1
                else:
                    break
            elif ch in _AUTH_VAL_DELIMS:
                break
            end_val += 1
        out.append(_REDACTED)
        if end_val < n and text[end_val] == "\n" and end_val + 1 <= last_non_ws:
            out.append(";")
        pos = end_val

    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _should_redact_uri_auth(text: str, auth_start: int, last_at: int) -> bool:
    if last_at <= auth_start:
        return False
    first_slash = text.find("/", auth_start, last_at)
    if first_slash == -1:
        return True
    if first_slash == auth_start:
        return True
    prefix = text[auth_start:first_slash]
    if _REDACTED in prefix:
        return True
    if ":" in prefix:
        right = prefix.split(":", 1)[1]
        if not right.isdigit() or text[first_slash:first_slash + 2] == "/@":
            return True
    if text[last_at:last_at + 2] == "@/":
        return True
    if text[first_slash:first_slash + 2] == "/@":
        if text.find("@", first_slash + 2, last_at + 1) != -1 or "." not in prefix:
            return True
    return False


def _redact_uris(text: str) -> str:
    """Redact URI userinfo, `//` authority creds, `=//` creds, and bare `@/` in O(N)."""
    n = len(text)
    next_scheme = text.find("://", 0)
    next_dbl = text.find("//", 0)
    if next_scheme != -1 or next_dbl != -1:
        out: list[str] = []
        pos = 0
        while pos < n:
            if next_scheme != -1 and next_scheme < pos:
                next_scheme = text.find("://", pos)
            if next_dbl != -1 and next_dbl < pos:
                next_dbl = text.find("//", pos)
            if next_scheme == -1 and next_dbl == -1:
                break
            use_scheme = next_scheme != -1 and (next_dbl == -1 or next_scheme <= next_dbl)
            if use_scheme:
                marker_idx = next_scheme
                auth_start = marker_idx + 3
            else:
                marker_idx = next_dbl
                if marker_idx > 0 and text[marker_idx - 1] == ":":
                    next_dbl = text.find("//", marker_idx + 2)
                    continue
                if marker_idx > 0 and text[marker_idx - 1] not in "= \t\n\"'(&?;,{[(<>/":
                    next_dbl = text.find("//", marker_idx + 2)
                    continue
                auth_start = marker_idx + 2
            if next_scheme != -1 and next_scheme < auth_start:
                next_scheme = text.find("://", auth_start)
            hard_end = auth_start
            limit = next_scheme if next_scheme != -1 else n
            rel_br = 0
            while hard_end < limit:
                ch = text[hard_end]
                if ch == "[":
                    rel_br += 1
                elif ch == "]":
                    if rel_br > 0:
                        rel_br -= 1
                    else:
                        break
                elif ch in _URI_HARD_STOPS:
                    break
                hard_end += 1
            last_at = text.rfind("@", auth_start, hard_end)
            if last_at != -1 and _should_redact_uri_auth(text, auth_start, last_at):
                out.append(text[pos:auth_start])
                out.append(_REDACTED)
                pos = last_at
            else:
                out.append(text[pos:hard_end])
                pos = hard_end
            if next_dbl != -1 and next_dbl < pos:
                next_dbl = text.find("//", pos)
        if pos < n:
            out.append(text[pos:])
        text = "".join(out)

    # Sub-pass: bare `@/` without a `://` or `//` prefix.
    n = len(text)
    at_slash = text.find("@/", 0)
    if at_slash == -1:
        return text
    out = []
    pos = 0
    while at_slash != -1:
        start = at_slash
        while start > pos:
            c = text[start - 1]
            if c in _AT_SLASH_STOP_CHARS:
                break
            if c == "/" and start - 2 >= pos and text[start - 2] == "/":
                break
            if c == ":" and start >= pos + 3 and text[start - 3:start] == "://":
                break
            start -= 1
        if start < at_slash:
            out.append(text[pos:start])
            out.append(_REDACTED)
            pos = at_slash
        else:
            out.append(text[pos:at_slash + 2])
            pos = at_slash + 2
        at_slash = text.find("@/", pos) if pos < n else -1
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _pct_decode_layer(text: str) -> str:
    if "%" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "%" and i + 2 < n and text[i + 1] in _HEX_CHARS and text[i + 2] in _HEX_CHARS:
            val = int(text[i + 1:i + 3], 16)
            if 0x20 <= val <= 0x7E:
                out.append(chr(val).lower())
            else:
                out.append(text[i:i + 3])
            i += 3
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _normalize_kv_key(low_slice: str) -> str:
    if "%" not in low_slice:
        return low_slice
    once = _pct_decode_layer(low_slice)
    return _pct_decode_layer(once)


def _is_pct_delim_ending_at(low: str, end: int, floor: int, val_only: bool = False) -> bool:
    s3 = _PCT_VAL_DELIMS if val_only else _PCT_DELIMS
    s5 = _PCT2_VAL_DELIMS if val_only else _PCT2_DELIMS
    if end - 3 >= floor and low[end - 3:end] in s3:
        return True
    if end - 5 >= floor and low[end - 5:end] in s5:
        return True
    return False


def _is_pct_delim_starting_at(low: str, idx: int, n: int) -> bool:
    if idx + 3 <= n and low[idx:idx + 3] in _PCT_VAL_DELIMS:
        return True
    if idx + 5 <= n and low[idx:idx + 5] in _PCT2_VAL_DELIMS:
        return True
    return False


def _redact_kv_and_matrix(text: str) -> str:
    """Redact query/kv/matrix/percent-encoded secret parameters in strict O(N)."""
    n = len(text)
    if n == 0:
        return text
    low = text.translate(_ASCII_LOWER)
    offsets = {op: low.find(op, 0) for op in _KV_OPS}
    if all(v == -1 for v in offsets.values()):
        return text

    out: list[str] = []
    emit_pos = 0
    scan_pos = 0
    floor = 0
    outer_depth = 0
    depth_cursor = 0

    while scan_pos < n:
        best_idx = -1
        best_op = ""
        for op in _KV_OPS:
            idx = offsets[op]
            if idx != -1 and idx < scan_pos:
                idx = low.find(op, scan_pos)
                offsets[op] = idx
            if idx != -1 and (best_idx == -1 or idx < best_idx or (idx == best_idx and len(op) > len(best_op))):
                best_idx = idx
                best_op = op
        if best_idx == -1:
            break

        # Advance incremental outer bracket depth up to best_idx.
        while depth_cursor < best_idx:
            ch = text[depth_cursor]
            if ch == "[":
                outer_depth += 1
            elif ch == "]" and outer_depth > 0:
                outer_depth -= 1
            depth_cursor += 1

        op_end = best_idx + len(best_op)
        k_start = best_idx
        while k_start > floor:
            if text[k_start - 1] in _KV_STOP_CHARS:
                break
            if _is_pct_delim_ending_at(low, k_start, floor):
                break
            k_start -= 1
        key_norm = _normalize_kv_key(low[k_start:best_idx])
        if key_norm not in _SECRET_KEYS:
            floor = op_end
            scan_pos = op_end
            continue

        out.append(text[emit_pos:op_end])
        val_start = op_end
        if val_start >= n or text[val_start] in _KV_VAL_STOP_CHARS or _is_pct_delim_starting_at(low, val_start, n):
            floor = val_start
            scan_pos = val_start
            emit_pos = val_start
            depth_cursor = val_start
            continue

        q_open = _match_open_quote(text, val_start, n)
        if q_open is not None:
            q, body_start = q_open
            q_end = _scan_quoted_end(text, body_start, n, q)
            closed = text[q_end - len(q):q_end] == q if q_end >= body_start + len(q) else False
            out.append(q)
            out.append(_REDACTED)
            if closed:
                out.append(q)
            floor = q_end
            scan_pos = q_end
            emit_pos = q_end
            depth_cursor = q_end
            continue

        rel_depth = 0
        j = val_start
        stop_slash = key_norm in _MATRIX_SLASH_STOP_KEYS
        while j < n:
            ch = text[j]
            if ch == "\n":
                break
            if ch == "[":
                rel_depth += 1
                j += 1
                continue
            if ch == "]":
                if rel_depth > 0:
                    rel_depth -= 1
                    j += 1
                    continue
                if outer_depth > 0:
                    break
                j += 1
                continue
            if rel_depth == 0:
                if ch in _KV_VAL_STOP_CHARS or (stop_slash and ch == "/"):
                    break
                if _is_pct_delim_starting_at(low, j, n):
                    break
            elif ch in "&;":
                break
            j += 1
        if j > val_start:
            out.append(_REDACTED)
        floor = j
        scan_pos = j
        emit_pos = j
        depth_cursor = j

    if emit_pos < n:
        out.append(text[emit_pos:])
    return "".join(out)


def _redact_slack_and_tokens(text: str) -> str:
    """Redact Slack webhook URLs, known token prefixes, and JWTs in strict O(N)."""
    n = len(text)
    if n == 0:
        return text
    low = text.translate(_ASCII_LOWER)
    offsets = {p: low.find(p, 0) for p in _SLACK_HOOK_PREFIXES}
    if any(v != -1 for v in offsets.values()):
        out: list[str] = []
        pos = 0
        while pos < n:
            best_idx = -1
            best_p = ""
            for p in _SLACK_HOOK_PREFIXES:
                idx = offsets[p]
                if idx != -1 and idx < pos:
                    idx = low.find(p, pos)
                    offsets[p] = idx
                if idx != -1 and (best_idx == -1 or idx < best_idx):
                    best_idx = idx
                    best_p = p
            if best_idx == -1:
                break
            tail_start = best_idx + len(best_p)
            if text.startswith(_REDACTED, tail_start):
                end_r = tail_start + len(_REDACTED)
                if end_r >= n or text[end_r] in _HOOK_STOP_CHARS:
                    out.append(text[pos:end_r])
                    pos = end_r
                    continue
                j = end_r
                while j < n and text[j] not in _HOOK_STOP_CHARS:
                    j += 1
                out.append(text[pos:tail_start])
                out.append(_REDACTED)
                pos = j
                continue
            j = tail_start
            while j < n and text[j] not in _HOOK_STOP_CHARS:
                j += 1
            if j > tail_start:
                out.append(text[pos:tail_start])
                out.append(_REDACTED)
                pos = j
            else:
                out.append(text[pos:tail_start])
                pos = tail_start
        if pos < n:
            out.append(text[pos:])
        text = "".join(out)

    # Known token prefixes
    n = len(text)
    t_offsets = {rule[0]: text.find(rule[0], 0) for rule in _TOKEN_PREFIX_RULES}
    jwt_off = text.find("eyJ", 0)
    if jwt_off == -1 and all(v == -1 for v in t_offsets.values()):
        return text

    out = []
    pos = 0
    while pos < n:
        best_idx = -1
        best_kind = ""
        best_rule: tuple[str, str, int, int, bool, bool] | None = None
        if jwt_off != -1 and jwt_off < pos:
            jwt_off = text.find("eyJ", pos)
        if jwt_off != -1:
            best_idx = jwt_off
            best_kind = "jwt"
        for rule in _TOKEN_PREFIX_RULES:
            pref = rule[0]
            idx = t_offsets[pref]
            if idx != -1 and idx < pos:
                idx = text.find(pref, pos)
                t_offsets[pref] = idx
            if idx != -1 and (best_idx == -1 or idx < best_idx or (idx == best_idx and len(pref) > (len(best_rule[0]) if best_rule else 0))):
                best_idx = idx
                best_kind = "prefix"
                best_rule = rule
        if best_idx == -1:
            break

        if best_kind == "jwt":
            if best_idx > 0 and text[best_idx - 1].isalnum():
                jwt_off = text.find("eyJ", best_idx + 1)
                continue
            i = best_idx + 3
            while i < n and text[i] in _JWT_CHARS:
                i += 1
            if i > best_idx + 3 and i + 4 <= n and text[i] == "." and text[i + 1:i + 3] == "ey" and text[i + 3] in "IJ":
                j = i + 4
                while j < n and text[j] in _JWT_CHARS:
                    j += 1
                if j > i + 4 and j < n and text[j] == ".":
                    k = j + 1
                    while k < n and text[k] in _JWT_CHARS:
                        k += 1
                    out.append(text[pos:best_idx])
                    out.append(_REDACTED)
                    pos = k
                    continue
            jwt_off = text.find("eyJ", best_idx + 1)
            continue

        if best_rule is None:
            break
        pref, _cs, min_tail, max_tail, left_wb, right_wb = best_rule
        if left_wb and best_idx > 0 and (text[best_idx - 1].isalnum() or text[best_idx - 1] == "_"):
            t_offsets[pref] = text.find(pref, best_idx + 1)
            continue
        allowed = _TOKEN_CHARSETS[pref]
        tail_start = best_idx + len(pref)
        j = tail_start
        cap = tail_start + max_tail if max_tail > 0 else n
        while j < n and j < cap and text[j] in allowed:
            j += 1
        tail_len = j - tail_start
        if tail_len < min_tail:
            t_offsets[pref] = text.find(pref, best_idx + 1)
            continue
        if right_wb and j < n and (text[j].isalnum() or text[j] == "_"):
            t_offsets[pref] = text.find(pref, best_idx + 1)
            continue
        out.append(text[pos:best_idx])
        out.append(_REDACTED)
        pos = j
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _redact_dbl_brackets_and_glued(text: str) -> str:
    """Redact `[[...]]` smuggling/tokens and `[REDACTED]` with glued payloads in O(N)."""
    if "[" not in text:
        return text
    n = len(text)
    intervals: list[tuple[int, int]] = []
    stack: list[int] = []
    i = 0
    while i < n:
        ch = text[i]
        if ch == "[":
            if text.startswith(_REDACTED, i):
                end_r = i + len(_REDACTED)
                # Glued payload directly after `[REDACTED]` (e.g. `[REDACTED]secret`, `[REDACTED][secret]`, `[REDACTED]]secret`).
                esc_quote_after = (
                    end_r + 1 < n
                    and text[end_r] == "\\"
                    and text[end_r + 1] in "\"'"
                )
                unmatched_close_glued = (
                    end_r < n
                    and text[end_r] == "]"
                    and not stack
                    and end_r + 1 < n
                    and text[end_r + 1] not in _RED_GLUED_OK
                    and not (
                        end_r + 2 < n
                        and text[end_r + 1] == "\\"
                        and text[end_r + 2] in "\"'"
                    )
                )
                if (end_r < n and text[end_r] not in _RED_GLUED_OK and not esc_quote_after) or unmatched_close_glued:
                    j = end_r + 1 if unmatched_close_glued else end_r
                    while j < n and text[j] not in " \t\n;,.)}>\"'&@/:":
                        if text[j] == "]":
                            if stack:
                                break
                        j += 1
                    if j > end_r:
                        intervals.append((i, j))
                        i = j
                        continue
                # Outer `[` immediately wrapping `[REDACTED]` (with optional extra content or glued tail).
                if stack and stack[-1] == i - 1:
                    outer = stack[-1]
                    j = end_r
                    inner_depth = 1
                    while j < n and inner_depth > 0 and text[j] != "\n":
                        if text[j] == "[":
                            inner_depth += 1
                        elif text[j] == "]":
                            inner_depth -= 1
                        j += 1
                    if inner_depth == 0:
                        close_idx = j - 1
                        end_span = close_idx + 1
                        while end_span < n and text[end_span] not in _RED_GLUED_OK:
                            end_span += 1
                        intervals.append((outer, end_span))
                        stack.pop()
                        i = end_span
                        continue
                i = end_r
                continue
            stack.append(i)
            i += 1
            continue
        if ch == "]" and stack:
            open_idx = stack.pop()
            if stack and stack[-1] == open_idx - 1 and i + 1 < n and text[i + 1] == "]":
                outer = stack.pop()
                inner = text[open_idx + 1:i]
                end_span = i + 2
                glued = end_span < n and text[end_span] not in _RED_GLUED_OK
                is_tok = (
                    len(inner) >= 8
                    and not inner.isdigit()
                    and all(c in _BRACKET_TOK_CHARS for c in inner)
                )
                if _REDACTED in inner or is_tok:
                    if glued:
                        while end_span < n and text[end_span] not in _RED_GLUED_OK:
                            end_span += 1
                    intervals.append((outer, end_span))
                    i = end_span
                    continue
                i += 2
                continue
        i += 1

    if not intervals:
        return text
    intervals.sort()
    out: list[str] = []
    pos = 0
    for start, end in intervals:
        if start < pos:
            continue
        out.append(text[pos:start])
        out.append(_REDACTED)
        pos = end
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _sanitize_diag(raw: object, limit: int | None = MAX_DIAG_CHARS) -> str:
    """Linear-time idempotent diagnostic sanitizer (controls/ANSI/PEM/auth/URI/kv/tokens)."""
    if type(raw) is not str:
        return ""
    if not raw:
        return ""
    text = _strip_controls(raw)
    text = _redact_pem(text)
    text = _redact_headers_and_auth(text)
    text = _redact_uris(text)
    text = _redact_kv_and_matrix(text)
    text = _redact_slack_and_tokens(text)
    text = _redact_dbl_brackets_and_glued(text)
    cleaned = " ".join(text.split())
    if limit is not None and len(cleaned) > limit:
        if limit <= 3:
            return cleaned[:limit]
        cut = cleaned[:limit - 3]
        last_br = cut.rfind("[", max(0, len(cut) - len(_REDACTED)))
        if last_br != -1 and "]" not in cut[last_br:] and _REDACTED.startswith(cut[last_br:]):
            cut = cut[:last_br]
        cleaned = cut.rstrip() + "..."
    return cleaned


def _check_json_limits(
    text: str,
    *,
    max_bytes: int = MAX_INPUT_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> None:
    """Iterative O(N) pre-parse gate enforcing byte, nesting depth, and node bounds."""
    if type(text) is not str:
        raise ValueError("input must be text")
    if len(text) > max_bytes:
        raise ValueError(f"input exceeds {max_bytes} bytes")
    try:
        raw_len = len(text.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise ValueError("input is not valid UTF-8") from exc
    if raw_len > max_bytes:
        raise ValueError(f"input exceeds {max_bytes} bytes")

    i = 0
    n = len(text)
    depth = 0
    nodes = 0
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds {max_nodes}")
            i += 1
            continue
        if ch in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("malformed JSON structure")
            i += 1
            continue
        if ch in ":,":
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds {max_nodes}")
            i += 1
            while True:
                q = text.find('"', i)
                if q == -1:
                    raise ValueError("unterminated JSON string")
                bs = q - 1
                while bs >= i and text[bs] == "\\":
                    bs -= 1
                i = q + 1
                if (q - 1 - bs) % 2 == 0:
                    break
            continue
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"JSON node count exceeds {max_nodes}")
        start = i
        while i < n and text[i] not in " \t\r\n{}[],:\"":
            i += 1
        if i == start:
            raise ValueError("malformed JSON token")
    if depth != 0:
        raise ValueError("unterminated JSON container")


def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {_sanitize_diag(key, limit=80)!r}")
        out[key] = value
    return out


def _reject_nonfinite(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {_sanitize_diag(token, limit=40)!r}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float: {_sanitize_diag(token, limit=40)!r}")
    return val


def _parse_json_strict(
    text: str,
    *,
    max_bytes: int = MAX_INPUT_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> object:
    _check_json_limits(text, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
        )
    except RecursionError as exc:
        raise ValueError(f"JSON nesting depth exceeds {max_depth}") from exc


def _read_bounded_stdin(stream: object | None = None, *, max_bytes: int = MAX_INPUT_BYTES) -> str:
    """Read bounded strict-UTF-8 input from stdin (binary buffer when available)."""
    target = sys.stdin if stream is None else stream
    try:
        fileno_fn = getattr(target, "fileno", None)
        fd = fileno_fn() if callable(fileno_fn) else None
    except (AttributeError, io.UnsupportedOperation, ValueError):
        fd = None
    if type(fd) is int and fd >= 0:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode) or stat.S_ISBLK(st.st_mode):
            raise ValueError("stdin must not be a directory or block device")
        if stat.S_ISREG(st.st_mode) and st.st_size > max_bytes:
            raise ValueError(f"stdin exceeds {max_bytes} bytes")

    buf = getattr(target, "buffer", None)
    if buf is None and isinstance(target, (io.RawIOBase, io.BufferedIOBase)):
        buf = target
    if buf is not None:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = buf.read(min(65536, max_bytes - total + 1))
            if not chunk:
                break
            if not isinstance(chunk, (bytes, bytearray)):
                raise ValueError("stdin buffer returned non-bytes")
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"stdin exceeds {max_bytes} bytes")
            chunks.append(bytes(chunk))
        try:
            return b"".join(chunks).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("stdin is not valid UTF-8") from exc

    read_fn = getattr(target, "read", None)
    if not callable(read_fn):
        raise ValueError("stdin is not readable")
    text_chunks: list[str] = []
    total_chars = 0
    while True:
        chunk_s = read_fn(min(65536, max_bytes - total_chars + 1))
        if not chunk_s:
            break
        if type(chunk_s) is not str:
            raise ValueError("stdin returned non-text")
        total_chars += len(chunk_s)
        if total_chars > max_bytes:
            raise ValueError(f"stdin exceeds {max_bytes} bytes")
        text_chunks.append(chunk_s)
    text = "".join(text_chunks)
    try:
        raw_len = len(text.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise ValueError("stdin is not valid UTF-8") from exc
    if raw_len > max_bytes:
        raise ValueError(f"stdin exceeds {max_bytes} bytes")
    return text


def _validated_home() -> str:
    if "HOME" in os.environ:
        home = os.environ["HOME"]
        if type(home) is not str or not home or not os.path.isabs(home) or _has_unsafe_chars(home):
            raise ValueError("HOME must be a non-empty absolute path without control characters")
        return home
    try:
        pw_home = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError as exc:
        raise ValueError("cannot resolve account home directory") from exc
    if type(pw_home) is not str or not pw_home or not os.path.isabs(pw_home) or _has_unsafe_chars(pw_home):
        raise ValueError("account home directory must be a non-empty absolute path without control characters")
    return pw_home


def _is_home(cwd: str, home: str) -> bool:
    if cwd == "~":
        expanded = home
    elif cwd.startswith("~/"):
        expanded = os.path.join(home, cwd[2:])
    elif cwd.startswith("~"):
        expanded = os.path.expanduser(cwd)
    else:
        expanded = cwd
    return os.path.realpath(expanded) == os.path.realpath(home)


def _sanitized_git_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if type(val) is not str or not val or _has_unsafe_chars(val):
            continue
        if key == "PATH":
            parts = [p for p in val.split(os.pathsep) if p and os.path.isabs(p)]
            if parts:
                env[key] = os.pathsep.join(parts)
            continue
        if key in ("HOME", "TMPDIR", "TEMP", "TMP") and not os.path.isabs(val):
            continue
        env[key] = val
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def _terminate_proc_group(proc: subprocess.Popen[bytes]) -> None:
    pid = proc.pid
    if type(pid) is int and pid > 1:
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            pass
    try:
        proc.wait(timeout=0.5)
        return
    except subprocess.TimeoutExpired:
        pass
    if type(pid) is int and pid > 1:
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        proc.wait(timeout=1.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_git_common_dir(
    path: str,
    *,
    timeout_s: float = GIT_TIMEOUT_S,
    max_bytes: int = MAX_GIT_OUTPUT_BYTES,
) -> str:
    """Run `git -C path rev-parse --path-format=absolute --git-common-dir` safely."""
    if not os.path.isdir(path):
        return ""
    env = _sanitized_git_env()
    raw_path = env.get("PATH")
    git_bin = shutil.which("git", path=raw_path) if raw_path else None
    if not git_bin:
        return ""
    argv = [git_bin, "-C", path, "rev-parse", "--path-format=absolute", "--git-common-dir"]
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=env,
            close_fds=True,
            start_new_session=True,
        )
    except OSError:
        return ""

    deadline = time.monotonic() + timeout_s
    sel = selectors.DefaultSelector()
    out_buf = bytearray()
    err_seen = 0
    overflow = False
    timed_out = False
    rc: int | None = None
    try:
        for name, pipe in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            if pipe is not None:
                os.set_blocking(pipe.fileno(), False)
                sel.register(pipe, selectors.EVENT_READ, data=name)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.2))
            for key, _ in events:
                stream = key.fileobj
                fd = key.fd
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(stream)
                    continue
                if not chunk:
                    sel.unregister(stream)
                    continue
                if key.data == "stdout":
                    if len(out_buf) + len(chunk) > max_bytes:
                        overflow = True
                        break
                    out_buf.extend(chunk)
                else:
                    err_seen += len(chunk)
                    if err_seen > max_bytes:
                        overflow = True
                        break
            if overflow:
                break
        if timed_out or overflow:
            _terminate_proc_group(proc)
            return ""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _terminate_proc_group(proc)
            return ""
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _terminate_proc_group(proc)
            return ""
    finally:
        sel.close()
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        if proc.poll() is None:
            _terminate_proc_group(proc)

    if rc != 0:
        return ""
    try:
        common_str = bytes(out_buf).decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError:
        return ""
    if not common_str or _has_unsafe_chars(common_str):
        return ""
    return common_str


def _repo_of(cwd: str) -> str:
    path = os.path.realpath(cwd)
    common_str = _run_git_common_dir(path)
    if common_str:
        common = Path(common_str)
        name = common.parent.name if common.name == ".git" else re.sub(r"\.git$", "", common.name)
        if name:
            return name
    return Path(path).name


def skip(reason: str, retry: bool = False) -> dict:
    """`retry` true = a later event may succeed (the agent has no title yet); false = this window will never be named from here."""
    clean_reason = _sanitize_diag(reason) if type(reason) is str else "skipped"
    return {"action": "skip", "reason": clean_reason, "retry": retry is True}


def kind_for(agent: dict) -> str:
    """Decide LEAD/WORKER/OTHER strictly from structured agent metadata (never from display titles).

    Priority: `ade.box` label -> `ade.placement` label -> `parentAgentId` or `ade.lead` label -> LEAD.
    """
    if type(agent) is not dict:
        return "LEAD"
    raw_labels = agent.get("labels")
    labels = raw_labels if type(raw_labels) is dict else {}
    raw_box = labels.get("ade.box")
    if type(raw_box) is str and not _has_unsafe_chars(raw_box):
        box = raw_box.strip().upper()
        if box in names.BOX_OF:
            return names.BOX_OF[box]
    raw_placement = labels.get("ade.placement")
    if type(raw_placement) is str and not _has_unsafe_chars(raw_placement):
        placement = PLACEMENT_KINDS.get(raw_placement.strip().lower())
        if placement:
            return placement
    parent_id = agent.get("parentAgentId")
    raw_lead = labels.get("ade.lead")
    if (type(parent_id) is str and not _has_unsafe_chars(parent_id) and parent_id.strip()) or (
        type(raw_lead) is str and not _has_unsafe_chars(raw_lead) and raw_lead.strip()
    ):
        return "WORKER"
    return "LEAD"


def repo_for_agent(agent: dict, cwd: str) -> str:
    """Prefer structured `ade.repo` label when valid, else inspect git/cwd via bounded `git`."""
    if type(cwd) is not str or not cwd.strip() or _has_unsafe_chars(cwd):
        raise ValueError("invalid cwd")
    raw_labels = agent.get("labels") if type(agent) is dict else None
    labels = raw_labels if type(raw_labels) is dict else {}
    raw_repo = labels.get("ade.repo")
    if type(raw_repo) is str and not _has_unsafe_chars(raw_repo) and names.REPO_RE.fullmatch(raw_repo.strip()):
        return raw_repo.strip()
    return _repo_of(cwd)


def decide(info: dict) -> dict:
    if type(info) is not dict:
        return skip("input is not an object")
    background = info.get("background")
    if background is not None and type(background) is not bool:
        return skip("background is neither null nor a boolean")
    if background is True:
        return skip("background window or agent")
    if info.get("firstAgent") is not True:
        return skip("not the window's first agent", retry=True)
    cwd = info.get("cwd")
    if type(cwd) is not str or not cwd.strip():
        return skip("no cwd")
    if _has_unsafe_chars(cwd):
        return skip("cwd contains unsupported control characters")

    raw_agent = info.get("agent")
    if raw_agent is not None and type(raw_agent) is not dict:
        return skip("agent is neither null nor an object")
    agent = raw_agent if type(raw_agent) is dict else {}

    raw_labels = agent.get("labels")
    if raw_labels is not None and type(raw_labels) is not dict:
        return skip("agent.labels is neither null nor an object")
    labels = raw_labels if type(raw_labels) is dict else {}

    parent_id = agent.get("parentAgentId")
    if parent_id is not None and (type(parent_id) is not str or _has_unsafe_chars(parent_id)):
        return skip("parentAgentId is invalid")
    for label_key in _LABEL_TEXT_KEYS:
        if label_key in labels and labels[label_key] is not None:
            lval = labels[label_key]
            if type(lval) is not str or _has_unsafe_chars(lval):
                return skip(f"{label_key} label is invalid")

    title_source = info.get("titleSource")
    if title_source is not None and (type(title_source) is not str or _has_unsafe_chars(title_source)):
        return skip("titleSource is invalid")

    window_title = info.get("windowTitle")
    if window_title is not None and type(window_title) is not str:
        return skip("windowTitle is neither null nor a string")
    if window_title is not None and _has_unsafe_chars(window_title):
        return skip("windowTitle contains unsupported control characters")

    try:
        home = _validated_home()
    except ValueError as exc:
        return skip(str(exc))

    at_home = _is_home(cwd, home)
    title = agent.get("title")
    watch_tab = type(title) is str and not _has_unsafe_chars(title) and bool(_WATCH_TAB_RE.fullmatch(title))
    raw_role = labels.get("ade.role")
    watch = (type(raw_role) is str and names.is_watcher_role(raw_role)) or watch_tab
    if watch and not at_home:
        return skip("watcher workspace must use the home directory")
    if at_home and not watch:
        return skip("home is reserved for watcher and operator workspaces")
    if title_source == "user" or (window_title and window_title.strip()):
        decision = skip("window already has a title (named on purpose)")
        if watch:
            decision["pin"] = True
        return decision
    if watch:
        return {"action": "rename", "name": names.WATCH_NAME, "kind": "WATCH", "pin": True}
    if labels.get("slice") and labels.get("ade.lead"):
        return skip("a bin/ade-worker-run launch (slice + ade.lead labels): it names its own window")
    try:
        repo = repo_for_agent(agent, cwd)
    except ValueError as exc:
        return skip(str(exc))
    if type(repo) is not str or _has_unsafe_chars(repo):
        return skip("repo name contains unsupported control characters")
    kind = kind_for(agent)
    try:
        name = names.build(kind, repo)
    except ValueError as e:
        return skip(str(e))
    return {"action": "rename", "name": name, "kind": kind, "repo": repo}


def main() -> int:
    try:
        raw = _read_bounded_stdin()
        info = _parse_json_strict(raw)
    except (OSError, ValueError) as e:
        print(f"ade_ws_autoname: unreadable input: {_sanitize_diag(str(e))}", file=sys.stderr)
        return 2
    json.dump(decide(info), sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
