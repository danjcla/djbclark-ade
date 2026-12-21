#!/usr/bin/env python3
"""normalize_export.py — offline web-AI export → S1-shaped event JSONL (spike).

Design: docs/ingest-web-ai.md. No network, no S1/CAS writes, no credential reads.
Reads one local JSON export (synthetic fixture or operator-supplied dump) and
writes one JSON object per message to an opaque output file. Stdout carries
only a metadata summary (counts/paths) so agent tool transcripts never see
raw export text by default (threat-model: agents are prompt-injectable).

Exit 0 success, 2 usage / unreadable / invalid input.
"""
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
import tempfile
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any, Iterator, NoReturn

PRODUCERS = (
    "gemini-web",
    "grok-web",
    "chatgpt-web",
    "claude-web",
    "vesti",
    "unknown-web",
)

# Bound the input read (32 MiB + 1 probe byte) so a huge dump fails closed
# rather than allocating the whole file first.
MAX_INPUT_BYTES = 32 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 500_000
MAX_JSON_INT_DIGITS = 64
MAX_JSON_FRAC_DIGITS = 256
MAX_JSON_EXP_DIGITS = 10
MAX_JSON_EXP_ABS = 350
MAX_DIAG_LEN = 4096
MAX_ID_LEN = 512
MAX_TITLE_LEN = 4096
MAX_TS_LEN = 128

SUMMARY_SCHEMA = "ade.web-ai.normalize.summary.v0"
EVENT_SCHEMA = "ade.web-ai.event.v0"

_REDACTED = "[REDACTED]"


def _cat(*parts: str) -> str:
    return "".join(parts)


# ---------------------------------------------------------------------------
# Strict control-character and type validation helpers
# ---------------------------------------------------------------------------

# Rejects ALL ASCII C0 (including \x00, \t, \n, \r, \x1b), DEL (\x7f), and C1 (\x80-\x9f).
_STRICT_FORBIDDEN_ASCII_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_FORBIDDEN_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _has_forbidden_control(text: str) -> bool:
    """Return True if ``text`` contains NUL, ANSI/C1, or any Cc/Cf/Cs/Zl/Zp char."""
    if _STRICT_FORBIDDEN_ASCII_RE.search(text) is not None:
        return True
    if text.isascii():
        return False
    for ch in text:
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATS:
            return True
    return False


def _has_nul_or_surrogate(text: str) -> bool:
    if "\x00" in text:
        return True
    if text.isascii():
        return False
    return _SURROGATE_RE.search(text) is not None


# ---------------------------------------------------------------------------
# O(N) idempotent diagnostic sanitizer
# ---------------------------------------------------------------------------

# ECMA-48 / ANSI / C1 escape sequences (stripped before bare controls; keeps \n and \t).
_ANSI_ESC_RE = re.compile(
    r"(?:"
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x1b[PX\^_][^\x1b\x9c]*(?:\x1b\\|\x9c|$)"
    r"|[\x90\x98\x9e\x9f][^\x1b\x9c]*(?:\x1b\\|\x9c|$)"
    r"|\x1b[()][0-9A-Za-z]"
    r"|\x1b[=>78DEHMNc]"
    r")"
)
_DIAG_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_DBL_BRACKET_RED_RE = re.compile(r"\[+REDACTED\]+")

# PEM and PuTTY PPK scanners (linear, {0,64} label width to cover PKCS#8).
_PEM_BEGIN_MARKER = _cat("-----", "BEGIN ")
_PEM_HEADER_RE = re.compile(
    _cat(
        r"-----BEGIN [A-Z0-9 _-]{0,64}(?:PRI",
        r"VATE KEY|PGP PRI",
        r"VATE KEY BLOCK|SSH2 ENCRYPTED PRI",
        r"VATE KEY)[A-Z0-9 _-]{0,32}-----",
    )
)
_PEM_END_RE = re.compile(
    _cat(
        r"-----END [A-Z0-9 _-]{0,64}(?:PRI",
        r"VATE KEY|PGP PRI",
        r"VATE KEY BLOCK|SSH2 ENCRYPTED PRI",
        r"VATE KEY)[A-Z0-9 _-]{0,32}-----",
    )
)
_PEM_META_LINE_RE = re.compile(
    r"^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset):[^\n]*$"
)
_PEM_BODY_LINE_RE = re.compile(r"^(?:[A-Za-z0-9+/=_-]{4,}|=[A-Za-z0-9+/]{4})$")

_PUTTY_MARKER = _cat("PuTTY-", "User-Key-", "File-")
_PUTTY_HEADER_RE = re.compile(_cat(r"PuTTY-", r"User-Key-", r"File-\d+:[^\n]*"))
_PUTTY_META_LINE_RE = re.compile(
    r"^(?:Encryption|Comment|Public-Lines|Private-Lines|Private-MAC|Private-Hash|"
    r"Key-Derivation|Argon2-Memory|Argon2-Passes|Argon2-Parallelism|Argon2-Salt):[^\n]*$"
)

# HTTP headers (incl. multi-space "API  Key:", quoted -H "...", obs-fold, CRLF, JSON-escaped).
_HTTP_HEADER_SET = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-goog-api-key",
    "x-goog-signature",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-secret-key",
    "x-session-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-vault-token",
    "x-github-token",
    "x-gitlab-token",
    "x-slack-signature",
    "x-hub-signature",
    "x-hub-signature-256",
    "x-functions-key",
    "x-supabase-api-key",
    "x-token",
    "ocp-apim-subscription-key",
    "anthropic-api-key",
    "openai-api-key",
    "api-key",
    "api-token",
    "api-secret",
    "secret-key",
    "secret-token",
    "access-key",
    "access-token",
    "private-key",
    "private-token",
    "auth-key",
    "auth-token",
    "session-key",
    "session-token",
    "csrf-token",
    "client-secret",
    "client-key",
})
_HTTP_HEADER_NAMES = (
    r"(?:proxy-)?authorization"
    r"|(?:set-)?cookie"
    r"|x-goog-(?:api-key|signature)"
    r"|x-amz-(?:signature|security-token|credential)"
    r"|x-(?:api|auth|access|secret|session|csrf|xsrf|vault|github|gitlab|slack|hub|functions|supabase)[ -](?:key|token|secret|signature(?:-256)?)"
    r"|x-token"
    r"|ocp-apim-subscription-key"
    r"|(?:anthropic|openai)-api-key"
    r"|(?:api|secret|access|private|auth|session|csrf|client)[ \t-]+(?:key|token|secret)"
    r"|api-key"
    r"|private-token"
)
_CLI_HEADER_QUOTED_RE = re.compile(
    r"""((?:^|[\s;|&(])(?:-H|--header)(?:[ \t]+|=)(["']))("""
    + _HTTP_HEADER_NAMES
    + r""")([ \t]*:[ \t]*)([^\n"']*)(\2)""",
    re.IGNORECASE,
)
_HTTP_HEADER_LAST_CHARS = frozenset("neyt6lNEYT6L")
_HTTP_HEADER_NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 \t-")
_HTTP_WS_NORM_RE = re.compile(r"[ \t]+")
_HTTP_HEADER_VAL_UNQUOTED_RE = re.compile(r"(?:[^\n\\]+|\\(?![rn]))*")
_HTTP_HEADER_VAL_DQUOTE_RE = re.compile(r'(?:[^\n\\"]+|\\(?![rn"\\]))*')
_HTTP_HEADER_VAL_SQUOTE_RE = re.compile(r"[^\n']*")
_HTTP_HEADER_VAL_ESCAPED_RE = re.compile(r'(?:[^\n\\"]+|\\(?![rn"]))*')
_HTTP_OBSFOLD_LINE_RE = re.compile(r"\n[ \t]+[^\n]+")

# JSON & YAML secret keys.
_SECRET_KEY_PAT = (
    r"(?:api|access|refresh|id|auth|bearer|session|csrf|xsrf|private|oauth|github|gitlab|bot|slack|discord|vault|personal[_-]access)[_-]token"
    r"|(?:api|access|private|signing|encryption|master|auth|service|consumer|subscription|license|secret|aws[_-]secret[_-]access|aws[_-]access|x[_-]goog[_-]api|x[_-]api)[_-]key(?:[_-]id)?"
    r"|(?:client|app|signing|webhook|jwt|session|shared|consumer)[_-]secret"
    r"|apikey|password|passwd|pwd|passphrase|secret|token|authorization|proxy[_-]authorization"
    r"|cookie|set[_-]cookie|credential|credentials|otp|totp|auth[_-]code|hmac|signature"
    r"|x[_-]goog[_-]sig(?:nature)?|x[_-]amz[_-]signature|x[_-]amz[_-]security[_-]token"
    r"|jsessionid|session[_-]?id|phpsessid"
)
_JSON_SECRET_KEY_RE = re.compile(
    r'(\\?")(' + _SECRET_KEY_PAT + r')\1([ \t]*:[ \t]*)(\1)',
    re.IGNORECASE,
)
_JSON_RAW_STR_RE = re.compile(r'(?:[^"\\\n]+|\\.)*')
_JSON_ESC_STR_RE = re.compile(r'(?:[^\\"\n]+|\\\\\\\\|\\\\\\"|\\\\[^\\"\n]|\\[^\\"\n])*')
_YAML_SECRET_LINE_RE = re.compile(
    r"""^([ \t]*(?:-[ \t]+)?)(["']?)("""
    + _SECRET_KEY_PAT
    + r""")(\2)([ \t]*:[ \t]*)(.*)$""",
    re.IGNORECASE,
)
_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>](?:[+-]?\d?|\d?[+-]?)[ \t]*(?:#.*)?$")

# CLI flags with monotonic O(N) command-head tracking.
_CLI_LONG_ALWAYS_SECRET = frozenset({
    "--token",
    "--access-token",
    "--auth-token",
    "--refresh-token",
    "--api-token",
    "--bearer",
    "--oauth2-bearer",
    "--api-key",
    "--apikey",
    "--secret",
    "--secret-key",
    "--client-secret",
    "--signing-key",
    "--private-key",
    "--password",
    "--passwd",
    "--passphrase",
    "--proxy-password",
    "--http-password",
    "--ftp-password",
    "--proxy-user",
    "--proxy-auth",
})
_CLI_ALL_TRACKED_FLAGS = _CLI_LONG_ALWAYS_SECRET | frozenset({"--user", "-u"})
_CLI_CRED_COMMANDS = frozenset({
    "curl",
    "wget",
    "psql",
    "mysql",
    "mariadb",
    "mongosh",
    "mongo",
    "redis-cli",
    "ftp",
    "lftp",
    "http",
    "https",
    "xh",
    "gh",
    "docker",
    "podman",
    "skopeo",
    "helm",
    "svn",
    "p4",
    "smbclient",
    "rpcclient",
    "ncftp",
    "aria2c",
})
_CLI_SAFE_U_COMMANDS = frozenset({
    "python",
    "python2",
    "python3",
    "pypy",
    "pypy3",
    "git",
    "diff",
    "sort",
    "uniq",
    "rm",
    "cp",
    "mv",
    "ls",
    "id",
    "ps",
    "date",
    "pytest",
    "uv",
    "tar",
    "zip",
    "unzip",
    "grep",
    "rg",
    "sed",
    "awk",
    "chown",
    "chmod",
})
_CLI_SAFE_USER_COMMANDS = frozenset({
    "adb",
    "sudo",
    "su",
    "docker",
    "podman",
    "systemctl",
    "pip",
    "pip3",
    "useradd",
    "usermod",
    "chown",
    "ps",
    "pkill",
    "pgrep",
})
_CLI_WRAPPERS = frozenset({
    "env",
    "sudo",
    "command",
    "time",
    "nice",
    "nohup",
    "timeout",
    "xargs",
    "exec",
})
_CLI_SEP_CHARS = frozenset("\n;|&`()")
_CLI_SEP_SPLIT_RE = re.compile(r"(\n|&&|\|\||[;|&`()])")
_CLI_LEAD_CHARS = frozenset(" \t\n;|&`(")
_CLI_VAL_PAT = r"""(?:"(?:[^"\\\n]+|\\.)*"|'(?:[^'\n])*'|(?:\[REDACTED\]|[^\s;|&`()"']+)+)"""
# Starts with literal '-' so Python's C regex engine jumps directly via memchr('-').
_CLI_FLAG_SUB_RE = re.compile(
    r"(-(?:-[A-Za-z][A-Za-z0-9-]{2,20}|[uU]))"
    r"(?:(=)(" + _CLI_VAL_PAT + r")"
    r"|([ \t]+)(" + _CLI_VAL_PAT + r")"
    r"|([^\s;|&`()]+))?"
)
_CLI_FAST_CRED_U_RE = re.compile(r"(^|[\s;|&(`])(-[uU])([ \t]+|=)[^\s;|&`()\"']+")
_CLI_FAST_CRED_U_ATT_RE = re.compile(r"(^|[\s;|&(`])(-[uU])[^\s;|&`()\"'=:]+:(?!//)[^\s;|&`()\"']*")
_CLI_WS_RE = re.compile(r"[ \t]+")
_CLI_WORD_RE = re.compile(r"""[^\s;|&`()'"]+""")
_CLI_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_CLI_PYTHON_NAME_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")

# URI userinfo scanners (raw/backslash/proto-rel/=//, 1x pct-encoded, 2x pct-encoded, bare cred-at-host).
_URI_DBL_SLASH_PREV = frozenset(":= \t\n\"'([{")
_URI_RAW_BSLASH_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,15}:\\\\?/\\\\?/")
_URI_RAW_AUTH_RE = re.compile(r'(?:[^\s"\'<>(){},;?#/\\]+|\\[^/])*')
_URI_RAW_NONDELIM_RE = re.compile(r'[^\s"\'<>(){},;?#\\]*')
_URI_SLASHES_RE = re.compile(r"/+")
_URI_ENC1_PREFIX_RE = re.compile(
    r"(?:[A-Za-z][A-Za-z0-9+.-]{1,15}(?:%3[Aa]%2[Ff]%2[Ff]|://)|%2[Ff]%2[Ff])"
)
_URI_ENC1_AUTH_RE = re.compile(
    r'(?:[^\s"\'<>(){},;?#/\\&=%]+|%(?!(?:2[Ff]|3[Ff]|23|26|20|0[AaDd9])))*'
)
_URI_ENC1_SLASHES_RE = re.compile(r"(?:%2[Ff]|/)+")
_URI_ENC2_PREFIX_RE = re.compile(
    r"(?:[A-Za-z][A-Za-z0-9+.-]{1,15}%253[Aa]%252[Ff]%252[Ff]|%252[Ff]%252[Ff])"
)
_URI_ENC2_AUTH_RE = re.compile(
    r'(?:[^\s"\'<>(){},;?#/\\&=%]+|%(?!(?:25(?:2[Ff]|3[Ff]|23|26|20|0[AaDd9])|2[Ff]|3[Ff]|23|26|20|0[AaDd9])))*'
)
_URI_ENC2_SLASHES_RE = re.compile(r"(?:%252[Ff]|%2[Ff]|/)+")
_BARE_SPAN_DELIMS = frozenset(" \t\n\r\"'<>(){},;")
_BARE_EXCLUDED_SCHEMES = frozenset({"mailto", "xmpp", "sip", "sips", "acct"})

# Standalone HTTP auth schemes (ZERO .* patterns; preserves trailing prose idempotently).
_BEARER_LIT = _cat("Bear", "er")
_BASIC_LIT = _cat("Bas", "ic")
_AWS4_LIT = _cat("AWS4", "-HMAC-", "SHA256")
_AUTH_TOKEN_RE = re.compile(
    _cat(
        r"\b(Bear",
        r"er|Bas",
        r"ic)([ \t]+)(?:",
        r'"([^"\n]*)"',
        r"|'([^'\n]*)'",
        r"|((?:\[REDACTED\]|[A-Za-z0-9_~+/=-]+|\.(?=[A-Za-z0-9_~+/=-]))+)",
        r")",
    )
)
_AUTH_KV_SCHEME_RE = re.compile(
    _cat(
        r"\b(Digest|Hawk|AWS4",
        r"-HMAC-",
        r"SHA256)([ \t]+)(?:(?:\[REDACTED\]|[A-Za-z0-9_-]+=(?:\"[^\"\n]{0,256}\"|[^\s,\"'\n]{1,256}))(?:,[ \t]*)?)+",
    )
)

# Query / matrix / fragment / bare params (C-speed str.find("=") + O(1) frozenset lookup).
_BARE_PARAM_NAMES = frozenset({
    "api_token", "api-token", "access_token", "access-token", "refresh_token", "refresh-token",
    "id_token", "id-token", "auth_token", "auth-token", "bearer_token", "bearer-token",
    "session_token", "session-token", "csrf_token", "csrf-token", "xsrf_token", "xsrf-token",
    "private_token", "private-token", "oauth_token", "oauth-token",
    "api_key", "api-key", "access_key", "access-key", "private_key", "private-key",
    "signing_key", "signing-key", "encryption_key", "encryption-key", "auth_key", "auth-key",
    "secret_key", "secret-key", "x_goog_api_key", "x-goog-api-key", "x_api_key", "x-api-key",
    "client_secret", "client-secret", "app_secret", "app-secret", "signing_secret", "signing-secret",
    "webhook_secret", "webhook-secret", "jwt_secret", "jwt-secret", "session_secret", "session-secret",
    "shared_secret", "shared-secret",
    "apikey", "password", "passwd", "pwd", "passphrase", "secret", "token", "key", "authorization",
    "jsessionid", "session_id", "session-id", "sessionid", "sid", "phpsessid", "cookie",
    "otp", "totp", "auth_code", "auth-code", "oauth_code", "oauth-code",
    "authorization_code", "authorization-code", "hmac",
    "x_goog_sig", "x-goog-sig", "x_goog_signature", "x-goog-signature",
    "x_amz_signature", "x-amz-signature", "x_amz_security_token", "x-amz-security-token",
    "x_amz_credential", "x-amz-credential",
    "sig", "signature", "next", "credential", "credentials",
})
_DELIM_ONLY_PARAM_NAMES = frozenset({"code"})
_SPACED_PARAM_NAMES = frozenset({
    "api_token", "api-token", "access_token", "access-token", "refresh_token", "refresh-token",
    "id_token", "id-token", "auth_token", "auth-token", "bearer_token", "bearer-token",
    "session_token", "session-token", "private_token", "private-token", "oauth_token", "oauth-token",
    "api_key", "api-key", "access_key", "access-key", "private_key", "private-key",
    "signing_key", "signing-key", "secret_key", "secret-key",
    "client_secret", "client-secret", "app_secret", "app-secret", "signing_secret", "signing-secret",
    "webhook_secret", "webhook-secret", "jwt_secret", "jwt-secret",
    "apikey", "password", "passwd", "passphrase", "secret", "token", "authorization",
    "auth_code", "auth-code", "x_goog_sig", "x-goog-sig",
})
_PARAM_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_PARAM_DELIMS = frozenset("?&;#")
_PARAM_BOUNDARY_PREV = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
_PARAM_VAL_RE = re.compile(
    _cat(
        r'(?:"[^"\n]*"|\'[^\'\n]*\'',
        r'|(?:(?:Bear', r'er|Bas', r'ic)[ \t]+)?(?:\[REDACTED\]|[^\s&;#"\'<>()\[\]{},]+)+)',
    )
)

# Webhooks, JWTs, DER PKCS#8 base64 (incl. after '='), and vendor token prefixes.
_SLACK_WEBHOOK_RE = re.compile(
    _cat(r"(https://hooks", r"\.slack\.com/(?:services|workflows|triggers)/)[A-Za-z0-9/_-]{10,}")
)
_DISCORD_WEBHOOK_RE = re.compile(
    _cat(
        r"(https://(?:(?:ptb|canary)\.)?(?:discord",
        r"\.com|discordapp\.com)/api/(?:v\d+/)?web",
        r"hooks/)\d{15,22}/[A-Za-z0-9._-]{20,}",
    )
)
_DER_B64_RE = re.compile(
    _cat(
        r"(?<![A-Za-z0-9+/_-])(?:",
        r"MI",
        r"[ICDEFGHIJK][A-Za-z0-9+/_-]{36,}={0,2}|",
        r"MHc",
        r"CAQEE[A-Za-z0-9+/_-]{30,}={0,2}|",
        r"MC4",
        r"CAQAw[A-Za-z0-9+/_-]{30,}={0,2}|",
        r"MI",
        r"G[A-Za-z0-9+/_-]{36,}={0,2}",
        r")(?![A-Za-z0-9+/_-])",
    )
)
_JWT_RE = re.compile(
    _cat(
        r"\bey",
        r"J[A-Za-z0-9_-]{8,}\.ey",
        r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
    )
)
_TOKEN_UNDERSCORE_RE = re.compile(
    _cat(
        r"\b(?:",
        r"gh", r"[pousr]_[A-Za-z0-9]{20,}",
        r"|github", r"_pat_[A-Za-z0-9_]{22,}",
        r"|hf_[A-Za-z0-9]{20,}",
        r"|npm_[A-Za-z0-9]{20,}",
        r"|dop_v1_[a-f0-9]{32,}",
        r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}",
        r")\b",
    )
)
_TOKEN_HYPHEN_NEEDLES = (
    _cat("py", "pi-"),
    "gl",
    _cat("xo", "x"),
    _cat("xa", "pp-"),
    "AGE-",
    "sq0",
    _cat("s", "k-"),
)
_TOKEN_HYPHEN_RE = re.compile(
    _cat(
        r"\b(?:",
        r"py", r"pi-[A-Za-z0-9_-]{16,}",
        r"|gl(?:pat|ptt|o|rt|dct|ft|imt|agent)-[A-Za-z0-9_-]{16,}",
        r"|xo", r"x[abprsec]-[A-Za-z0-9-]{10,}",
        r"|xa", r"pp-\d-[A-Za-z0-9-]{10,}",
        r"|AGE-SECRET-KEY-1[A-Z0-9]{30,}",
        r"|sq0(?:atp|csp)-[A-Za-z0-9_-]{20,}",
        r"|s", r"k-(?:ant-|proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{16,}",
        r")\b",
    )
)
_TOKEN_AWS_NEEDLES = (
    _cat("A", "KIA"),
    _cat("A", "SIA"),
    _cat("A", "IDA"),
    _cat("A", "ROA"),
    _cat("A", "NPA"),
    _cat("A", "NVA"),
    _cat("A", "BIA"),
    _cat("A", "CCA"),
)
_TOKEN_AWS_RE = re.compile(
    _cat(r"\bA(?:KIA|SIA|IDA|ROA|NPA|NVA|BIA|CCA)[A-Z0-9]{16}\b")
)
_TOKEN_GOOGLE_RE = re.compile(
    _cat(r"\b(?:AI", r"za[0-9A-Za-z_-]{30,}|ya", r"29\.[0-9A-Za-z._-]{20,})\b")
)
_TOKEN_DAPI_RE = re.compile(r"\bdapi[a-f0-9]{32}\b")
_DOT_TOKEN_PREFIX_RE = re.compile(
    _cat(
        r"\b(?:",
        r"S", r"G\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
        r"|[MNO][A-Za-z0-9_-]{17,32}\.[A-Za-z0-9_-]{5,8}\.[A-Za-z0-9_-]{24,48}",
        r"|mfa\.[A-Za-z0-9_-]{20,}",
        r"|hvs\.[A-Za-z0-9_-]{20,}",
        r")\b",
    )
)
_TOKEN_PREV_BLOCK = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_TOKEN_HYPHEN_PREV_BLOCK = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
_DOT_PREV_BLOCK = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")


def _strip_ansi_and_controls(text: str) -> str:
    if "\r" in text:
        text = text.replace("\r\n", "\n")
    if "\x1b" in text or "\x9b" in text or "\x9d" in text or "\x90" in text or "\x98" in text or "\x9e" in text or "\x9f" in text:
        text = _ANSI_ESC_RE.sub("", text)
    text = _DIAG_ASCII_CTRL_RE.sub("", text)
    if text.isascii():
        return text
    out: list[str] = []
    for ch in text:
        if ch in ("\n", "\t"):
            out.append(ch)
        elif unicodedata.category(ch) not in _FORBIDDEN_UNICODE_CATS:
            out.append(ch)
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN_MARKER not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find(_PEM_BEGIN_MARKER, pos)
        if idx == -1:
            break
        m = _PEM_HEADER_RE.match(text, idx)
        if m is None:
            out.append(text[pos : idx + len(_PEM_BEGIN_MARKER)])
            pos = idx + len(_PEM_BEGIN_MARKER)
            continue
        out.append(text[pos:idx])
        cur = m.end()
        if cur + 1 < n and text[cur] == "\\" and text[cur + 1] == "n":
            sep = "\\n"
        else:
            sep = "\n"
        sep_len = len(sep)
        while cur < n:
            if text.startswith(sep, cur):
                cur += sep_len
            elif sep == "\n" and text[cur] in " \t":
                cur += 1
                continue
            next_sep = text.find(sep, cur)
            line_end = n if next_sep == -1 else next_sep
            line = text[cur:line_end].strip()
            if _PEM_END_RE.search(line) is not None:
                raw_line = text[cur:line_end]
                raw_end_m = _PEM_END_RE.search(raw_line)
                cur = cur + (raw_end_m.end() if raw_end_m is not None else len(raw_line))
                break
            if line == "":
                if next_sep == -1:
                    break
                look_start = next_sep + sep_len
                look_end = text.find(sep, look_start)
                look_line = text[look_start : (n if look_end == -1 else look_end)].strip()
                if _PEM_BODY_LINE_RE.match(look_line) or _PEM_END_RE.search(look_line):
                    cur = line_end
                    continue
                break
            if _PEM_META_LINE_RE.match(line) or _PEM_BODY_LINE_RE.match(line):
                cur = line_end
                if next_sep == -1:
                    break
                continue
            break
        out.append(_REDACTED)
        pos = cur
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _redact_putty_ppk(text: str) -> str:
    if _PUTTY_MARKER not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find(_PUTTY_MARKER, pos)
        if idx == -1:
            break
        m = _PUTTY_HEADER_RE.match(text, idx)
        if m is None:
            out.append(text[pos : idx + len(_PUTTY_MARKER)])
            pos = idx + len(_PUTTY_MARKER)
            continue
        out.append(text[pos:idx])
        cur = m.end()
        escaped_nl = text.find("\\n", idx, cur)
        if escaped_nl != -1:
            sep = "\\n"
            cur = escaped_nl
        else:
            sep = "\n"
        sep_len = len(sep)
        while cur < n and text.startswith(sep, cur):
            line_start = cur + sep_len
            next_sep = text.find(sep, line_start)
            line_end = n if next_sep == -1 else next_sep
            line = text[line_start:line_end].strip()
            if _PUTTY_META_LINE_RE.match(line) or _PEM_BODY_LINE_RE.match(line):
                cur = line_end
                continue
            break
        out.append(_REDACTED)
        pos = cur
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _redact_http_headers(text: str) -> str:
    if ":" not in text:
        return text
    if "-H" in text or "--header" in text or "-h" in text:
        text = _CLI_HEADER_QUOTED_RE.sub(
            lambda m: f"{m.group(1)}{m.group(3)}{m.group(4)}{_REDACTED}{m.group(6)}",
            text,
        )
    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        col = text.find(":", scan_pos)
        if col == -1:
            break
        if col + 2 <= n and text[col + 1 : col + 3] == "//":
            scan_pos = col + 3
            continue
        # Walk left past optional spaces before ':'.
        name_end = col
        while name_end > pos and text[name_end - 1] in (" ", "\t"):
            name_end -= 1
        if name_end <= pos or text[name_end - 1] not in _HTTP_HEADER_LAST_CHARS:
            scan_pos = col + 1
            continue
        # Walk left at most 36 chars to gather candidate header name.
        min_start = max(pos, name_end - 36)
        name_start = name_end
        while name_start > min_start and text[name_start - 1] in _HTTP_HEADER_NAME_CHARS:
            name_start -= 1
        while name_start < name_end and text[name_start] in (" ", "\t"):
            name_start += 1
        if name_end - name_start < 6:
            scan_pos = col + 1
            continue
        raw_name = text[name_start:name_end]
        # Handle optional leading prefix words separated by spaces (e.g. "err API  Key").
        norm_name = _HTTP_WS_NORM_RE.sub("-", raw_name.lower())
        if norm_name not in _HTTP_HEADER_SET:
            # Try trimming leading words before last 1-2 tokens (e.g. `foo Authorization` or `foo API  Key`).
            found_start = -1
            if " " in raw_name or "\t" in raw_name:
                # Check tail after last whitespace, or last 2 tokens for multi-space header names.
                tail_idx = max(raw_name.rfind(" "), raw_name.rfind("\t"))
                cand1 = raw_name[tail_idx + 1 :]
                if len(cand1) >= 6 and cand1.lower() in _HTTP_HEADER_SET:
                    found_start = name_start + tail_idx + 1
                    norm_name = cand1.lower()
                else:
                    # Back up over the whitespace run and one more word for `API  Key` / `Secret Key`.
                    ws_start = tail_idx
                    while ws_start > 0 and raw_name[ws_start - 1] in (" ", "\t"):
                        ws_start -= 1
                    prev_ws = max(raw_name.rfind(" ", 0, ws_start), raw_name.rfind("\t", 0, ws_start))
                    cand2 = raw_name[prev_ws + 1 :]
                    norm2 = _HTTP_WS_NORM_RE.sub("-", cand2.lower())
                    if norm2 in _HTTP_HEADER_SET:
                        found_start = name_start + prev_ws + 1
                        norm_name = norm2
            if found_start == -1:
                scan_pos = col + 1
                continue
            name_start = found_start
        start = name_start
        is_escaped_quote = start >= 2 and text[start - 2 : start] == '\\"'
        is_escaped_nl = start >= 2 and text[start - 2 : start] in ("\\n", "\\r")
        if start > 0:
            prev = text[start - 1]
            if prev not in ("\n", "\t", " ", '"', "'", ";") and not is_escaped_nl:
                scan_pos = col + 1
                continue
        val_start = col + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        if text.startswith("//", val_start):
            scan_pos = val_start + 2
            continue
        if is_escaped_quote or is_escaped_nl:
            val_re = _HTTP_HEADER_VAL_ESCAPED_RE
            allow_obsfold = False
        elif start > 0 and text[start - 1] == '"':
            val_re = _HTTP_HEADER_VAL_DQUOTE_RE
            allow_obsfold = False
        elif start > 0 and text[start - 1] == "'":
            val_re = _HTTP_HEADER_VAL_SQUOTE_RE
            allow_obsfold = False
        else:
            val_re = _HTTP_HEADER_VAL_UNQUOTED_RE
            allow_obsfold = True
        vm = val_re.match(text, val_start)
        val_end = val_start if vm is None else vm.end()
        if allow_obsfold and (val_end == n or text[val_end] == "\n"):
            while val_end < n:
                fm = _HTTP_OBSFOLD_LINE_RE.match(text, val_end)
                if fm is None:
                    break
                val_end = fm.end()
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = val_end
        scan_pos = val_end
    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _redact_json_secrets(text: str) -> str:
    if '"' not in text or ":" not in text:
        return text
    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        m = _JSON_SECRET_KEY_RE.search(text, scan_pos)
        if m is None:
            break
        quote = m.group(1)
        val_start = m.end()
        if quote == '"':
            vm = _JSON_RAW_STR_RE.match(text, val_start)
            val_end = val_start if vm is None else vm.end()
            if val_end < n and text[val_end] == '"':
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                out.append('"')
                pos = val_end + 1
                scan_pos = pos
                continue
        else:
            vm = _JSON_ESC_STR_RE.match(text, val_start)
            val_end = val_start if vm is None else vm.end()
            if val_end + 1 < n and text[val_end : val_end + 2] == '\\"':
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                out.append('\\"')
                pos = val_end + 2
                scan_pos = pos
                continue
        scan_pos = val_start
    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _redact_yaml_secrets(text: str) -> str:
    if ":" not in text:
        return text
    lines = text.split("\n")
    out_lines: list[str] = []
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        m = _YAML_SECRET_LINE_RE.match(line)
        if m is None:
            out_lines.append(line)
            i += 1
            continue
        prefix, quote, key, end_q, sep, val = m.groups()
        val_stripped = val.strip()
        if not val_stripped or val_stripped.startswith("//"):
            out_lines.append(line)
            i += 1
            continue
        if _YAML_BLOCK_SCALAR_RE.match(val_stripped):
            key_indent = len(prefix.replace("\t", "  "))
            out_lines.append(f"{prefix}{quote}{key}{end_q}: {_REDACTED}")
            i += 1
            trailing_blanks: list[str] = []
            while i < total:
                nxt = lines[i]
                if not nxt.strip():
                    trailing_blanks.append(nxt)
                    i += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" \t"))
                if nxt_indent > key_indent:
                    trailing_blanks.clear()
                    i += 1
                    continue
                break
            out_lines.extend(trailing_blanks)
            continue
        if val_stripped.startswith("{") or (val_stripped.startswith("[") and not val_stripped.startswith(_REDACTED)):
            out_lines.append(line)
            i += 1
            continue
        if (val_stripped.startswith('"') and val_stripped.endswith('"') and len(val_stripped) >= 2) or (
            val_stripped.startswith("'") and val_stripped.endswith("'") and len(val_stripped) >= 2
        ):
            q = val_stripped[0]
            out_lines.append(f"{prefix}{quote}{key}{end_q}{sep}{q}{_REDACTED}{q}")
        else:
            out_lines.append(f"{prefix}{quote}{key}{end_q}{sep}{_REDACTED}")
        i += 1
    return "\n".join(out_lines)


def _extract_cmd_head(text: str, start: int, end: int) -> str:
    """Scan forward from a command start to find the real command basename in O(words_skipped)."""
    pos = start
    while pos < end:
        wm = _CLI_WS_RE.match(text, pos)
        if wm is not None:
            pos = wm.end()
        if pos >= end:
            return ""
        tm = _CLI_WORD_RE.match(text, pos)
        if tm is None:
            return ""
        word = tm.group(0)
        pos = tm.end()
        if _CLI_ENV_ASSIGN_RE.match(word):
            continue
        base = word.rsplit("/", 1)[-1].lower()
        if base in _CLI_WRAPPERS:
            while pos < end:
                wm2 = _CLI_WS_RE.match(text, pos)
                if wm2 is not None:
                    pos = wm2.end()
                if pos >= end:
                    return ""
                tm2 = _CLI_WORD_RE.match(text, pos)
                if tm2 is None:
                    return ""
                w2 = tm2.group(0)
                if w2.startswith("-") or _CLI_ENV_ASSIGN_RE.match(w2) or (base == "timeout" and w2[0].isdigit()):
                    pos = tm2.end()
                    continue
                break
            continue
        return base
    return ""


def _is_python_cmd(cmd_head: str) -> bool:
    return cmd_head in _CLI_SAFE_U_COMMANDS or _CLI_PYTHON_NAME_RE.match(cmd_head) is not None


def _redact_cli_chunk(chunk: str) -> str:
    if "-" not in chunk:
        return chunk
    cmd_head = _extract_cmd_head(chunk, 0, len(chunk))
    is_cred_cmd = cmd_head in _CLI_CRED_COMMANDS
    if not is_cred_cmd and "--" not in chunk and ":" not in chunk:
        return chunk
    if is_cred_cmd and "--" not in chunk and '"' not in chunk and "'" not in chunk:
        chunk = _CLI_FAST_CRED_U_RE.sub(rf"\1\2\3{_REDACTED}", chunk)
        if ":" in chunk:
            chunk = _CLI_FAST_CRED_U_ATT_RE.sub(rf"\1\2{_REDACTED}", chunk)
        return chunk
    is_safe_u = _is_python_cmd(cmd_head)
    is_safe_user = cmd_head in _CLI_SAFE_USER_COMMANDS

    def _repl(m: re.Match[str]) -> str:
        start = m.start()
        if start > 0 and chunk[start - 1] not in _CLI_LEAD_CHARS:
            return m.group(0)
        flag, eq, eqval, ws, wsval, att = m.groups()
        flag_low = flag.lower()
        if flag_low not in _CLI_ALL_TRACKED_FLAGS:
            return m.group(0)
        if att is not None:
            if (
                flag_low == "-u"
                and ":" in att
                and "://" not in att
                and "=" not in att.split(":", 1)[0]
                and not is_safe_u
            ):
                return f"{flag}{_REDACTED}"
            return m.group(0)
        if eqval is not None:
            sep = eq
            val = eqval
            is_eq = True
        elif wsval is not None:
            sep = ws
            val = wsval
            is_eq = False
        else:
            return m.group(0)
        if flag_low in _CLI_LONG_ALWAYS_SECRET or (is_cred_cmd and flag_low in ("-u", "--user")):
            should_redact = True
        else:
            unquoted = val[1:-1] if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'") else val
            if flag_low == "--user":
                should_redact = not is_safe_user and ":" in unquoted and not unquoted.replace(":", "").isdigit()
            else:
                should_redact = not is_safe_u and ":" in unquoted and (is_eq or "://" not in unquoted)
        if not should_redact:
            return m.group(0)
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            return f"{flag}{sep}{val[0]}{_REDACTED}{val[0]}"
        return f"{flag}{sep}{_REDACTED}"

    return _CLI_FLAG_SUB_RE.sub(_repl, chunk)


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    if not any(ch in text for ch in _CLI_SEP_CHARS):
        return _redact_cli_chunk(text)
    parts = _CLI_SEP_SPLIT_RE.split(text)
    for idx in range(0, len(parts), 2):
        parts[idx] = _redact_cli_chunk(parts[idx])
    return "".join(parts)


_URI_AUTH_REV_STOP = frozenset(" \t\n\r\"'<>(){},;?#/\\")


def _find_uri_auth_start_before_at(text: str, at_pos: int, floor: int) -> int:
    """Walk left from ``at_pos`` (bounded by ``floor``) to find a valid ``//`` authority start, or -1."""
    i = at_pos
    while i > floor:
        ch = text[i - 1]
        if ch not in _URI_AUTH_REV_STOP:
            i -= 1
            continue
        if ch == "\\" and i - 2 >= floor and text[i - 2] != "/":
            # Escaped char inside authority (e.g. \: or \@).
            i -= 1
            continue
        if ch == "/":
            # Check for `//` delimiter preceded by valid URI prefix char (or start).
            if i - 2 >= floor and text[i - 2] == "/":
                dbl = i - 2
                if dbl == 0 or text[dbl - 1] in _URI_DBL_SLASH_PREV:
                    # Distinguish slash-only password (only '/' between ':' and '@')
                    # from an actual scheme separator.
                    if i == at_pos and dbl > floor and text[dbl - 1] == ":":
                        k = dbl - 1
                        while k > floor and text[k - 1] not in _URI_AUTH_REV_STOP:
                            k -= 1
                        if k - 2 >= floor and text[k - 2 : k] == "//" and (k - 2 == 0 or text[k - 3] in _URI_DBL_SLASH_PREV):
                            return k
                    return i
            # Skip slash-only password or [REDACTED]/ smuggling.
            s = i
            while s > floor and text[s - 1] == "/":
                s -= 1
            if s > floor and text[s - 1] == ":":
                i = s - 1
                continue
            if s - len(_REDACTED) >= floor and text[s - len(_REDACTED) : s] == _REDACTED:
                i = s - len(_REDACTED)
                continue
            if s - len(_REDACTED) - 1 >= floor and text[s - len(_REDACTED) - 1 : s] == f"{_REDACTED}@":
                i = s - len(_REDACTED) - 1
                continue
            return -1
        return -1
    return -1


def _redact_uri_raw(text: str) -> str:
    """Pass U1: raw, backslash-escaped, proto-rel, and =// URI userinfo (strict O(N))."""
    next_at = text.find("@")
    has_raw = "//" in text
    has_bslash = r"\/" in text
    if next_at == -1 or (not has_raw and not has_bslash):
        return text

    # Handle rare JSON-escaped `:\/\/` / `:\\/\\/` URIs first if present.
    if has_bslash:
        out_bs: list[str] = []
        pos_bs = 0
        scan_bs = 0
        n_bs = len(text)
        at_bs = next_at
        while scan_bs < n_bs:
            m_bs = _URI_RAW_BSLASH_PREFIX_RE.search(text, scan_bs)
            if m_bs is None:
                break
            a_start = m_bs.end()
            if at_bs < a_start:
                at_bs = text.find("@", a_start)
                if at_bs == -1:
                    break
            am_bs = _URI_RAW_AUTH_RE.match(text, a_start)
            a_stop = a_start if am_bs is None else am_bs.end()
            if at_bs < a_stop:
                auth_bs = text[a_start:a_stop]
                la = auth_bs.rfind("@")
                if la != -1:
                    cut = la - 1 if la > 0 and auth_bs[la - 1] == "\\" else la
                    out_bs.append(text[pos_bs:a_start])
                    out_bs.append(_REDACTED)
                    pos_bs = a_start + cut
            scan_bs = a_stop if a_stop > a_start else a_start + 1
        if out_bs:
            if pos_bs < n_bs:
                out_bs.append(text[pos_bs:])
            text = "".join(out_bs)
            if not has_raw:
                return text
            next_at = text.find("@")
            if next_at == -1:
                return text
        elif not has_raw:
            return text

    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        if next_at < scan_pos:
            next_at = text.find("@", scan_pos)
            if next_at == -1:
                break
        auth_start = _find_uri_auth_start_before_at(text, next_at, scan_pos)
        if auth_start == -1:
            scan_pos = next_at + 1
            continue
        am = _URI_RAW_AUTH_RE.match(text, auth_start)
        stop = auth_start if am is None else am.end()
        if stop <= next_at:
            # Extend past slash-only password or [REDACTED]/...@ already validated to reach next_at.
            am_tail = _URI_RAW_AUTH_RE.match(text, next_at)
            stop = next_at + 1 if am_tail is None else max(next_at + 1, am_tail.end())
        while stop < n and text[stop] == "/":
            prefix_seg = text[auth_start:stop]
            if prefix_seg.endswith(":") or prefix_seg == _REDACTED or prefix_seg.endswith(_REDACTED):
                sm = _URI_SLASHES_RE.match(text, stop)
                after_slashes = stop if sm is None else sm.end()
                if after_slashes < n and text[after_slashes] == "@":
                    am2 = _URI_RAW_AUTH_RE.match(text, after_slashes)
                    stop = after_slashes if am2 is None else am2.end()
                    continue
            if prefix_seg == _REDACTED or prefix_seg == f"{_REDACTED}@":
                nm = _URI_RAW_NONDELIM_RE.match(text, stop)
                cand_end = stop if nm is None else nm.end()
                if text.find("@", stop, cand_end) != -1:
                    stop = cand_end
                    break
            break
        auth = text[auth_start:stop]
        last_at = auth.rfind("@")
        if last_at != -1:
            cut = last_at - 1 if last_at > 0 and auth[last_at - 1] == "\\" else last_at
            at_pos = auth_start + cut
            out.append(text[pos:auth_start])
            out.append(_REDACTED)
            pos = at_pos
        scan_pos = stop if stop > next_at else next_at + 1
    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _redact_uri_encoded(
    text: str,
    prefix_re: re.Pattern[str],
    auth_re: re.Pattern[str],
    at_needles: tuple[str, ...],
    slashes_re: re.Pattern[str],
) -> str:
    """Monotonic O(N) scanner for 1x and 2x percent-encoded URI userinfo."""
    if "%" not in text:
        return text
    next_hits = [text.find(nd) for nd in at_needles]
    if all(h == -1 for h in next_hits):
        return text
    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        m = prefix_re.search(text, scan_pos)
        if m is None:
            break
        auth_start = m.end()
        min_hit = n
        for k, nd in enumerate(at_needles):
            h = next_hits[k]
            if h != -1 and h < auth_start:
                h = text.find(nd, auth_start)
                next_hits[k] = h
            if h != -1 and h < min_hit:
                min_hit = h
        if min_hit == n:
            break
        am = auth_re.match(text, auth_start)
        stop = auth_start if am is None else am.end()
        # Handle encoded slash-only password and [REDACTED]/@ smuggling in O(1) lookahead.
        while stop < n:
            sm = slashes_re.match(text, stop)
            if sm is None:
                break
            prefix_seg = text[auth_start:stop]
            prefix_low = prefix_seg.lower()
            if (
                prefix_seg.endswith(":")
                or prefix_low.endswith("%3a")
                or prefix_low.endswith("%253a")
                or prefix_seg == _REDACTED
                or prefix_seg.endswith(_REDACTED)
            ):
                after_slashes = sm.end()
                if any(text.startswith(nd, after_slashes) for nd in at_needles):
                    am2 = auth_re.match(text, after_slashes)
                    stop = after_slashes if am2 is None else am2.end()
                    continue
            break
        if min_hit < stop:
            auth = text[auth_start:stop]
            last_at = -1
            for nd in at_needles:
                idx = auth.rfind(nd)
                if idx > last_at:
                    last_at = idx
            if last_at != -1:
                out.append(text[pos:auth_start])
                out.append(_REDACTED)
                pos = auth_start + last_at
        scan_pos = stop if stop > auth_start else auth_start + 1
    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _redact_bare_userinfo(text: str) -> str:
    """Pass U4: bare credential-at-host (including empty-host slash and [REDACTED]), strict O(N)."""
    if "@" not in text and "%40" not in text:
        return text
    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        i_raw = text.find("@", scan_pos)
        i_pct = text.find("%40", scan_pos)
        if i_raw == -1 and i_pct == -1:
            break
        if i_raw != -1 and (i_pct == -1 or i_raw < i_pct):
            hit = i_raw
        else:
            hit = i_pct
        span_start = hit
        while span_start > pos and text[span_start - 1] not in _BARE_SPAN_DELIMS:
            span_start -= 1
        span_end = hit + 1
        while span_end < n and text[span_end] not in _BARE_SPAN_DELIMS:
            span_end += 1
        span = text[span_start:span_end]
        if "://" in span or "%2f%2f" in span.lower() or "//" in span:
            scan_pos = span_end
            continue
        r_raw = span.rfind("@")
        r_pct = span.rfind("%40")
        if r_raw >= r_pct:
            at_idx = r_raw
            at_len = 1
        else:
            at_idx = r_pct
            at_len = 3
        lhs = span[:at_idx]
        rhs = span[at_idx + at_len :]
        # Must have non-empty user/secret pair before at-sign and valid host, '/', or [REDACTED] after.
        colon_idx = lhs.find(":")
        rhs_ok = bool(rhs) and (
            rhs[0].isalnum() or rhs[0] in "._/-" or rhs.startswith(_REDACTED)
        )
        if colon_idx > 0 and colon_idx < len(lhs) - 1 and rhs_ok:
            user_part = lhs[:colon_idx]
            if user_part.lower() not in _BARE_EXCLUDED_SCHEMES:
                out.append(text[pos:span_start])
                out.append(_REDACTED)
                pos = span_start + at_idx
        scan_pos = span_end
    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _redact_auth_schemes(text: str) -> str:
    if _BEARER_LIT in text or _BASIC_LIT in text:
        def _sub_tok(m: re.Match[str]) -> str:
            scheme, ws = m.group(1), m.group(2)
            if m.group(3) is not None:
                return f'{scheme}{ws}"{_REDACTED}"'
            if m.group(4) is not None:
                return f"{scheme}{ws}'{_REDACTED}'"
            return f"{scheme}{ws}{_REDACTED}"

        text = _AUTH_TOKEN_RE.sub(_sub_tok, text)
    if "Digest" in text or "Hawk" in text or _AWS4_LIT in text:
        text = _AUTH_KV_SCHEME_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", text)
    return text


def _redact_params(text: str) -> str:
    if "=" not in text:
        return text
    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        eq = text.find("=", scan_pos)
        if eq == -1:
            break
        # Check optional whitespace around '='.
        key_end = eq
        while key_end > pos and text[key_end - 1] in (" ", "\t"):
            key_end -= 1
        val_start = eq + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        has_spaces = (key_end < eq) or (val_start > eq + 1)
        min_start = max(pos, key_end - 36)
        key_start = key_end
        while key_start > min_start and text[key_start - 1] in _PARAM_KEY_CHARS:
            key_start -= 1
        key_len = key_end - key_start
        if key_len < 3:
            scan_pos = val_start
            continue
        key_low = text[key_start:key_end].lower()
        delim = text[key_start - 1] if key_start > 0 and text[key_start - 1] in _PARAM_DELIMS else None
        if has_spaces:
            if delim is not None or key_low not in _SPACED_PARAM_NAMES:
                scan_pos = val_start
                continue
            if key_start > 0 and text[key_start - 1] in _PARAM_BOUNDARY_PREV:
                scan_pos = val_start
                continue
        elif delim is not None:
            if key_low not in _BARE_PARAM_NAMES and key_low not in _DELIM_ONLY_PARAM_NAMES:
                scan_pos = val_start
                continue
        else:
            if key_low not in _BARE_PARAM_NAMES:
                scan_pos = val_start
                continue
            if key_start > 0 and text[key_start - 1] in _PARAM_BOUNDARY_PREV:
                scan_pos = val_start
                continue
        vm = _PARAM_VAL_RE.match(text, val_start)
        if vm is None:
            scan_pos = val_start
            continue
        val = vm.group(0)
        out.append(text[pos:val_start])
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            out.append(f"{val[0]}{_REDACTED}{val[0]}")
        else:
            out.append(_REDACTED)
        pos = vm.end()
        scan_pos = pos
    if pos < n:
        out.append(text[pos:])
    return "".join(out) if out else text


def _sub_guarded(
    text: str,
    pattern: re.Pattern[str],
    prev_block: frozenset[str],
) -> str:
    def _repl(m: re.Match[str]) -> str:
        s = m.start()
        if s > 0 and text[s - 1] in prev_block:
            return m.group(0)
        e = m.end()
        if e < len(text) and text[e] in _TOKEN_PREV_BLOCK:
            return m.group(0)
        return _REDACTED

    return pattern.sub(_repl, text)


def _redact_tokens_and_webhooks(text: str) -> str:
    if "hooks." in text or "webhooks/" in text:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "ey" in text:
        text = _sub_guarded(text, _JWT_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "MI" in text or "MHc" in text or "MC4" in text:
        text = _DER_B64_RE.sub(_REDACTED, text)
    if "_" in text:
        text = _sub_guarded(text, _TOKEN_UNDERSCORE_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "-" in text and any(nd in text for nd in _TOKEN_HYPHEN_NEEDLES):
        text = _sub_guarded(text, _TOKEN_HYPHEN_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "A" in text and any(nd in text for nd in _TOKEN_AWS_NEEDLES):
        text = _sub_guarded(text, _TOKEN_AWS_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "AI" in text or "ya29." in text:
        text = _sub_guarded(text, _TOKEN_GOOGLE_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "dapi" in text:
        text = _sub_guarded(text, _TOKEN_DAPI_RE, _TOKEN_HYPHEN_PREV_BLOCK)
    if "." in text:
        text = _sub_guarded(text, _DOT_TOKEN_PREFIX_RE, _DOT_PREV_BLOCK)
    return text


def _sanitize_diag(text: str) -> str:
    """O(N) idempotent sanitizer for CLI/error diagnostics (never used on stdout summary)."""
    if type(text) is not str:
        text = str(text)
    if not text:
        return ""
    # 1. Strip ANSI/C1/controls (preserving \n and \t for header/YAML folding).
    text = _strip_ansi_and_controls(text)
    # 2. Collapse [[REDACTED]] bracket smuggling BEFORE param/auth/URI redaction.
    if ("[[" in text or "]]" in text) and "REDACTED" in text:
        text = _DBL_BRACKET_RED_RE.sub(_REDACTED, text)
    # 3. Cryptographic key blocks (PEM full/truncated/PGP, PuTTY PPK).
    text = _redact_pem_blocks(text)
    text = _redact_putty_ppk(text)
    # 4. HTTP headers (quoted -H, obs-fold, multiline, CRLF, JSON-escaped, multi-space).
    text = _redact_http_headers(text)
    # 5. JSON & YAML secrets (including JSON-escaped strings and YAML block scalars).
    text = _redact_json_secrets(text)
    text = _redact_yaml_secrets(text)
    # 6. CLI flags with monotonic O(N) command-head tracking.
    text = _redact_cli_flags(text)
    # 7. URI userinfo (raw/backslash/proto-rel/=//, 1x pct, 2x pct) and bare cred-at-host.
    text = _redact_uri_raw(text)
    text = _redact_uri_encoded(text, _URI_ENC1_PREFIX_RE, _URI_ENC1_AUTH_RE, ("@", "%40"), _URI_ENC1_SLASHES_RE)
    text = _redact_uri_encoded(text, _URI_ENC2_PREFIX_RE, _URI_ENC2_AUTH_RE, ("@", "%40", "%2540"), _URI_ENC2_SLASHES_RE)
    text = _redact_bare_userinfo(text)
    # 8. Standalone HTTP auth schemes (preserves trailing prose idempotently).
    text = _redact_auth_schemes(text)
    # 9. Query / matrix / fragment / bare params.
    text = _redact_params(text)
    # 10. Webhooks, JWTs, DER PKCS#8 base64, and vendor token prefixes.
    text = _redact_tokens_and_webhooks(text)
    # 11. Final bracket-smuggling collapse.
    if ("[[" in text or "]]" in text) and "REDACTED" in text:
        text = _DBL_BRACKET_RED_RE.sub(_REDACTED, text)
    return text


def _die(msg: str, code: int = 2) -> NoReturn:
    safe = _sanitize_diag(msg)
    if len(safe) > MAX_DIAG_LEN:
        safe = safe[:MAX_DIAG_LEN] + "..."
    print(f"normalize_export: {safe}", file=sys.stderr)
    raise SystemExit(code)


class _SanitizingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that routes usage diagnostics through ``_die`` / ``_sanitize_diag``."""

    def error(self, message: str) -> NoReturn:
        _die(message, code=2)


# ---------------------------------------------------------------------------
# Safe filesystem path validation, bounded dir_fd read, and atomic write
# ---------------------------------------------------------------------------

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_OPEN_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC

_DIR_FSYNC_IGNORABLE_ERRNOS = frozenset({
    errno.EINVAL,
    errno.EROFS,
    errno.EBADF,
    errno.ENOTSUP,
    errno.EOPNOTSUPP,
})


def _validate_fs_path(path: Any, *, label: str = "path") -> tuple[bool, tuple[str, ...], str, str]:
    """Validate a filesystem file path: reject non-path/control/`..` segments; accept `a..b`."""
    if type(path) is str:
        raw = path
    elif isinstance(path, Path):
        raw = os.fspath(path)
        if type(raw) is not str:
            _die(f"invalid {label}: non-string path")
    else:
        _die(f"invalid {label}: expected str or Path")
    if not raw or raw.endswith("/"):
        _die(f"invalid {label}: empty or directory path")
    if _has_forbidden_control(raw):
        _die(f"invalid {label}: forbidden control characters")
    raw_parts = raw.split("/")
    for seg in raw_parts:
        if seg == "..":
            _die(f"invalid {label}: parent traversal segment '..' is not allowed")
    is_abs = raw.startswith("/")
    clean_parts = [seg for seg in raw_parts if seg and seg != "."]
    if not clean_parts:
        _die(f"invalid {label}: missing filename")
    leaf = clean_parts[-1]
    if leaf in ("", ".", ".."):
        _die(f"invalid {label}: unsafe leaf name")
    return is_abs, tuple(clean_parts[:-1]), leaf, raw


def _open_darwin_root_alias(root_fd: int, part: str) -> int:
    """Strictly verify macOS root symlink alias (/var, /tmp, /etc -> private/<part>)."""
    lst = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise OSError(errno.ELOOP, f"untrusted symlink component: {part}")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, f"unexpected symlink target for /{part}")
    priv_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=root_fd)
    try:
        pst = os.fstat(priv_fd)
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != 0:
            raise OSError(errno.ELOOP, "untrusted /private directory")
        return os.open(part, _DIR_OPEN_FLAGS, dir_fd=priv_fd)
    finally:
        os.close(priv_fd)


def _open_parent_dir_fd(is_abs: bool, parent_parts: tuple[str, ...]) -> int:
    """Traverse parent directories component-by-component with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC."""
    anchor = "/" if is_abs else "."
    cur_fd = os.open(anchor, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    try:
        for idx, part in enumerate(parent_parts):
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if (
                    exc.errno in (errno.ELOOP, errno.ENOTDIR)
                    and is_abs
                    and idx == 0
                    and sys.platform == "darwin"
                    and part in ("var", "tmp", "etc")
                ):
                    next_fd = _open_darwin_root_alias(cur_fd, part)
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
            if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
                raise OSError(errno.ENOTDIR, f"not a directory: {part}")
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _check_output_leaf_safe(dir_fd: int, leaf: str) -> None:
    """Refuse existing symlink, special file, directory, or hardlinked output targets."""
    try:
        lst = os.lstat(leaf, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(lst.st_mode):
        raise OSError(errno.ELOOP, "refusing symlink output target")
    if not stat.S_ISREG(lst.st_mode):
        raise OSError(errno.EINVAL, "refusing non-regular output target")
    if lst.st_nlink != 1:
        raise OSError(errno.EMLINK, "refusing hardlinked output target")


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write bytes via mkstemp + fchmod(0o600) + fsync + dir_fd replace + dir fsync."""
    if type(data) is not bytes:
        raise TypeError("output payload must be bytes")
    is_abs, parent_parts, leaf, _raw = _validate_fs_path(path, label="output path")
    if is_abs:
        parent_str = "/" + "/".join(parent_parts)
    else:
        parent_str = "/".join(parent_parts) if parent_parts else "."

    dir_fd = _open_parent_dir_fd(is_abs, parent_parts)
    tmp_fd = -1
    tmp_name: str | None = None
    verified_in_dir_fd = False
    replaced = False
    try:
        _check_output_leaf_safe(dir_fd, leaf)
        prefix = f".{leaf[:32]}."
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=parent_str)
        tmp_name = os.path.basename(tmp_path)

        fd_st = os.fstat(tmp_fd)
        entry_st = os.lstat(tmp_name, dir_fd=dir_fd)
        if (
            not stat.S_ISREG(fd_st.st_mode)
            or fd_st.st_nlink != 1
            or (fd_st.st_dev, fd_st.st_ino) != (entry_st.st_dev, entry_st.st_ino)
        ):
            raise OSError(errno.EXDEV, "temporary file parent directory changed")
        verified_in_dir_fd = True

        os.fchmod(tmp_fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write")
            written += n
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1

        _check_output_leaf_safe(dir_fd, leaf)
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True

        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in _DIR_FSYNC_IGNORABLE_ERRNOS:
                raise
    finally:
        if tmp_fd >= 0:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if verified_in_dir_fd and not replaced and tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def read_bounded(path: Path, *, limit: int = MAX_INPUT_BYTES) -> bytes:
    """Read at most ``limit`` bytes from a regular singly-linked non-symlink file."""
    if type(limit) is not int or limit < 1 or limit > MAX_INPUT_BYTES:
        _die(f"invalid read limit: {limit!r}")
    is_abs, parent_parts, leaf, raw = _validate_fs_path(path, label="input path")
    dir_fd = -1
    fd = -1
    try:
        dir_fd = _open_parent_dir_fd(is_abs, parent_parts)
        fd = os.open(leaf, _FILE_READ_FLAGS, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            _die(f"input is not a regular file: {raw}")
        if st.st_nlink != 1:
            _die(f"refusing hardlinked input file: {raw}")
        if st.st_size > limit:
            _die(f"input larger than {limit} bytes; refuse")
        chunks: list[bytes] = []
        total = 0
        cap = limit + 1
        while total < cap:
            chunk = os.read(fd, min(65536, cap - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            _die(f"input larger than {limit} bytes; refuse")
        return b"".join(chunks)
    except OSError as exc:
        _die(f"cannot read {raw}: {exc.__class__.__name__}")
    finally:
        if fd >= 0:
            os.close(fd)
        if dir_fd >= 0:
            os.close(dir_fd)
    return b""


# ---------------------------------------------------------------------------
# Strict iterative O(N) RFC 8259 JSON pre-scanner and parser
# ---------------------------------------------------------------------------

_JSON_WS_RE = re.compile(r"[ \t\n\r]*")
_JSON_STR_CHUNK_RE = re.compile('[^"\\\\\\x00-\\x1f\ud800-\udfff]*')
_JSON_HEX4_RE = re.compile(r"[0-9A-Fa-f]{4}")
_JSON_DIGITS_RE = re.compile(r"[0-9]+")
_JSON_SIMPLE_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}

_STATE_EXPECT_VALUE = 0
_STATE_AFTER_VALUE = 1
_STATE_EXPECT_KEY_OR_END = 2
_STATE_EXPECT_KEY = 3
_STATE_EXPECT_VALUE_OR_END = 4


def _scan_json_string(text: str, pos: int, *, decode: bool) -> tuple[str | None, int]:
    """Scan one RFC 8259 JSON string starting at opening ``"``; reject raw controls & lone surrogates."""
    n = len(text)
    i = pos + 1
    parts: list[str] | None = [] if decode else None
    while i < n:
        cm = _JSON_STR_CHUNK_RE.match(text, i)
        if cm is not None and cm.end() > i:
            if parts is not None:
                parts.append(text[i : cm.end()])
            i = cm.end()
        if i >= n:
            raise ValueError("unterminated JSON string")
        ch = text[i]
        if ch == '"':
            return ("".join(parts) if parts is not None else None), i + 1
        if ch == "\\":
            i += 1
            if i >= n:
                raise ValueError("unterminated JSON escape")
            esc = text[i]
            mapped = _JSON_SIMPLE_ESCAPES.get(esc)
            if mapped is not None:
                if parts is not None:
                    parts.append(mapped)
                i += 1
                continue
            if esc == "u":
                hm = _JSON_HEX4_RE.match(text, i + 1)
                if hm is None:
                    raise ValueError("invalid JSON unicode escape")
                code = int(hm.group(0), 16)
                i += 5
                if 0xD800 <= code <= 0xDBFF:
                    if not (i + 5 < n and text[i] == "\\" and text[i + 1] == "u"):
                        raise ValueError("lone high UTF-16 surrogate in JSON string")
                    lm = _JSON_HEX4_RE.match(text, i + 2)
                    if lm is None:
                        raise ValueError("invalid JSON low surrogate escape")
                    low = int(lm.group(0), 16)
                    if not (0xDC00 <= low <= 0xDFFF):
                        raise ValueError("lone high UTF-16 surrogate in JSON string")
                    scalar = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                    if parts is not None:
                        parts.append(chr(scalar))
                    i += 6
                    continue
                if 0xDC00 <= code <= 0xDFFF:
                    raise ValueError("lone low UTF-16 surrogate in JSON string")
                if parts is not None:
                    parts.append(chr(code))
                continue
            raise ValueError("invalid JSON escape sequence")
        cp = ord(ch)
        if cp < 0x20:
            raise ValueError("unescaped control character in JSON string")
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError("raw lone UTF-16 surrogate in JSON string")
        raise ValueError("unexpected character in JSON string")
    raise ValueError("unterminated JSON string")


def _scan_json_number(
    text: str,
    pos: int,
    *,
    max_int_digits: int,
    max_frac_digits: int,
    max_exp_digits: int,
) -> int:
    """Scan one RFC 8259 JSON number strictly with digit/exponent/finiteness bounds."""
    n = len(text)
    start = pos
    i = pos
    if i < n and text[i] == "-":
        i += 1
    if i >= n:
        raise ValueError("invalid JSON number")
    if text[i] == "0":
        i += 1
        if i < n and "0" <= text[i] <= "9":
            raise ValueError("leading zero in JSON number")
    elif "1" <= text[i] <= "9":
        dm = _JSON_DIGITS_RE.match(text, i)
        if dm is None:
            raise ValueError("invalid JSON number")
        int_digits = dm.end() - i
        if int_digits > max_int_digits:
            raise ValueError(f"JSON integer exceeds {max_int_digits} digits")
        i = dm.end()
    else:
        raise ValueError("invalid JSON number")

    is_float = False
    if i < n and text[i] == ".":
        is_float = True
        i += 1
        fm = _JSON_DIGITS_RE.match(text, i)
        if fm is None:
            raise ValueError("missing fraction digits in JSON number")
        if fm.end() - i > max_frac_digits:
            raise ValueError(f"JSON fraction exceeds {max_frac_digits} digits")
        i = fm.end()

    if i < n and text[i] in ("e", "E"):
        is_float = True
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        em = _JSON_DIGITS_RE.match(text, i)
        if em is None:
            raise ValueError("missing exponent digits in JSON number")
        exp_str = em.group(0)
        if len(exp_str) > max_exp_digits:
            raise ValueError(f"JSON exponent exceeds {max_exp_digits} digits")
        if int(exp_str) > MAX_JSON_EXP_ABS:
            raise ValueError("JSON exponent out of finite range")
        i = em.end()

    if is_float:
        val = float(text[start:i])
        if not math.isfinite(val):
            raise ValueError("non-finite JSON float")
    return i


def _prescan_json_strict(
    text: str,
    *,
    max_bytes: int = MAX_INPUT_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_int_digits: int = MAX_JSON_INT_DIGITS,
    max_frac_digits: int = MAX_JSON_FRAC_DIGITS,
    max_exp_digits: int = MAX_JSON_EXP_DIGITS,
) -> None:
    """Iterative O(N) RFC 8259 validator run before ``json.loads``."""
    if type(text) is not str:
        raise ValueError("JSON input must be str")
    if len(text) > max_bytes:
        raise ValueError(f"JSON input larger than {max_bytes} bytes")
    if not text.isascii():
        if _SURROGATE_RE.search(text) is not None:
            raise ValueError("raw lone UTF-16 surrogate in JSON")
        if len(text.encode("utf-8")) > max_bytes:
            raise ValueError(f"JSON input larger than {max_bytes} bytes")

    n = len(text)
    ws0 = _JSON_WS_RE.match(text, 0)
    pos = 0 if ws0 is None else ws0.end()
    if pos >= n:
        raise ValueError("empty JSON input")

    # Stack frames: None for array, set[str] for object (tracks duplicate keys).
    stack: list[set[str] | None] = []
    state = _STATE_EXPECT_VALUE
    nodes = 0

    while True:
        ws = _JSON_WS_RE.match(text, pos)
        if ws is not None:
            pos = ws.end()

        if state == _STATE_EXPECT_VALUE or state == _STATE_EXPECT_VALUE_OR_END:
            if pos >= n:
                raise ValueError("unexpected end of JSON input")
            ch = text[pos]
            if state == _STATE_EXPECT_VALUE_OR_END and ch == "]":
                stack.pop()
                pos += 1
                state = _STATE_AFTER_VALUE
                continue
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds {max_nodes}")
            if ch == "{":
                if len(stack) >= max_depth:
                    raise ValueError(f"JSON nesting depth exceeds {max_depth}")
                stack.append(set())
                pos += 1
                state = _STATE_EXPECT_KEY_OR_END
                continue
            if ch == "[":
                if len(stack) >= max_depth:
                    raise ValueError(f"JSON nesting depth exceeds {max_depth}")
                stack.append(None)
                pos += 1
                state = _STATE_EXPECT_VALUE_OR_END
                continue
            if ch == '"':
                _, pos = _scan_json_string(text, pos, decode=False)
                state = _STATE_AFTER_VALUE
                continue
            if ch == "-" or ("0" <= ch <= "9"):
                pos = _scan_json_number(
                    text,
                    pos,
                    max_int_digits=max_int_digits,
                    max_frac_digits=max_frac_digits,
                    max_exp_digits=max_exp_digits,
                )
                state = _STATE_AFTER_VALUE
                continue
            if ch == "t" and text.startswith("true", pos):
                pos += 4
                state = _STATE_AFTER_VALUE
                continue
            if ch == "f" and text.startswith("false", pos):
                pos += 5
                state = _STATE_AFTER_VALUE
                continue
            if ch == "n" and text.startswith("null", pos):
                pos += 4
                state = _STATE_AFTER_VALUE
                continue
            raise ValueError(f"unexpected JSON token at offset {pos}")

        if state == _STATE_EXPECT_KEY_OR_END or state == _STATE_EXPECT_KEY:
            if pos >= n:
                raise ValueError("unterminated JSON object")
            ch = text[pos]
            if state == _STATE_EXPECT_KEY_OR_END and ch == "}":
                stack.pop()
                pos += 1
                state = _STATE_AFTER_VALUE
                continue
            if ch != '"':
                raise ValueError(f"expected JSON object key at offset {pos}")
            key, pos = _scan_json_string(text, pos, decode=True)
            seen = stack[-1]
            if seen is None or key is None:
                raise ValueError("internal JSON object state mismatch")
            if key in seen:
                raise ValueError("duplicate JSON object key")
            seen.add(key)
            ws2 = _JSON_WS_RE.match(text, pos)
            if ws2 is not None:
                pos = ws2.end()
            if pos >= n or text[pos] != ":":
                raise ValueError(f"expected ':' after JSON object key at offset {pos}")
            pos += 1
            state = _STATE_EXPECT_VALUE
            continue

        # _STATE_AFTER_VALUE
        if not stack:
            if pos != n:
                raise ValueError(f"trailing data after JSON value at offset {pos}")
            return
        if pos >= n:
            raise ValueError("unterminated JSON container")
        ch = text[pos]
        top = stack[-1]
        if top is None:
            if ch == ",":
                pos += 1
                state = _STATE_EXPECT_VALUE
                continue
            if ch == "]":
                stack.pop()
                pos += 1
                continue
            raise ValueError(f"expected ',' or ']' in JSON array at offset {pos}")
        if ch == ",":
            pos += 1
            state = _STATE_EXPECT_KEY
            continue
        if ch == "}":
            stack.pop()
            pos += 1
            continue
        raise ValueError(f"expected ',' or '}}' in JSON object at offset {pos}")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _strict_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate JSON object key")
        obj[k] = v
    return obj


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _parse_json_strict(
    data: bytes,
    *,
    max_bytes: int = MAX_INPUT_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    """Decode strict UTF-8, run iterative O(N) RFC 8259 pre-scan, then parse via ``json.loads``."""
    if type(data) is not bytes:
        raise ValueError("JSON payload must be bytes")
    if len(data) > max_bytes:
        raise ValueError(f"input larger than {max_bytes} bytes")
    text = data.decode("utf-8", errors="strict")
    _prescan_json_strict(
        text,
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_nodes=max_nodes,
    )
    return json.loads(
        text,
        object_pairs_hook=_strict_object_pairs,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
    )


# ---------------------------------------------------------------------------
# Export normalization and metadata summary
# ---------------------------------------------------------------------------


def _validate_producer(producer: Any) -> str:
    if type(producer) is not str or _has_forbidden_control(producer) or producer not in PRODUCERS:
        _die(f"invalid producer: {producer!r}")
    return producer


def _validate_source_path(value: Any, *, label: str = "source_path") -> str:
    if type(value) is not str or not value or _has_forbidden_control(value):
        _die(f"invalid {label}")
    if ".." in value.split("/"):
        _die(f"invalid {label}: parent traversal segment '..' is not allowed")
    return value


def _validate_meta_str(value: str, *, label: str, max_len: int) -> str:
    if _has_forbidden_control(value):
        _die(f"invalid {label}: forbidden control characters")
    if len(value) > max_len:
        _die(f"invalid {label}: exceeds {max_len} characters")
    return value


def _extract_timestamp(mapping: dict[str, Any], keys: tuple[str, ...], *, label: str) -> str | None:
    for key in keys:
        val = mapping.get(key)
        if val is None or val == "":
            continue
        if type(val) is bool:
            _die(f"invalid {label}: boolean not allowed")
        if type(val) is str:
            return _validate_meta_str(val, label=label, max_len=MAX_TS_LEN)
        if type(val) is int:
            s = str(val)
            return _validate_meta_str(s, label=label, max_len=MAX_TS_LEN)
        if type(val) is float:
            if not math.isfinite(val):
                _die(f"invalid {label}: non-finite float")
            s = str(val)
            return _validate_meta_str(s, label=label, max_len=MAX_TS_LEN)
        _die(f"invalid {label}: expected str, int, or finite float")
    return None


def default_output_path(input_path: Path) -> Path:
    """Opaque JSONL beside the export: ``foo.json`` → ``foo.events.jsonl``."""
    _is_abs, _parents, _leaf, raw = _validate_fs_path(input_path, label="input path")
    p = input_path if isinstance(input_path, Path) else Path(raw)
    if p.suffix.lower() == ".json":
        return p.with_name(p.stem + ".events.jsonl")
    return p.with_name(p.name + ".events.jsonl")


def summarize_events(
    events: list[dict[str, Any]],
    *,
    producer: str,
    input_path: str,
    output_path: str,
) -> dict[str, Any]:
    """Metadata-only summary safe for agent tool transcripts (no message text)."""
    if type(events) is not list:
        _die("events must be a list")
    valid_producer = _validate_producer(producer)
    valid_input = _validate_source_path(input_path, label="input_path")
    valid_output = _validate_source_path(output_path, label="output_path")
    roles: Counter[str] = Counter()
    conv_ids: set[str] = set()
    for ev in events:
        if type(ev) is not dict:
            _die("event entry must be a dict")
        raw_role = ev.get("role")
        role = raw_role if type(raw_role) is str and raw_role else "unknown"
        if _has_forbidden_control(role):
            _die("invalid event role: forbidden control characters")
        roles[role] += 1
        raw_cid = ev.get("conversation_id")
        if type(raw_cid) is str and raw_cid:
            if _has_forbidden_control(raw_cid):
                _die("invalid conversation_id: forbidden control characters")
            conv_ids.add(raw_cid)
    return {
        "schema": SUMMARY_SCHEMA,
        "producer": valid_producer,
        "input": valid_input,
        "output": valid_output,
        "event_count": len(events),
        "conversation_count": len(conv_ids),
        "roles": dict(sorted(roles.items())),
    }


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="strict")).hexdigest()


def _stable_id(*parts: str) -> str:
    raw = "\0".join(parts)
    return hashlib.sha256(raw.encode("utf-8", errors="strict")).hexdigest()[:32]


def _message_text(msg: dict[str, Any]) -> str:
    for key in ("text", "content", "body", "message"):
        val = msg.get(key)
        if type(val) is str:
            if _has_nul_or_surrogate(val):
                _die("invalid message text: NUL or lone surrogate")
            return val
        if type(val) is list:
            # OpenAI-ish content parts: [{"type":"text","text":"..."}]
            bits: list[str] = []
            for part in val:
                if type(part) is str:
                    if _has_nul_or_surrogate(part):
                        _die("invalid message text: NUL or lone surrogate")
                    bits.append(part)
                elif type(part) is dict:
                    t = part.get("text")
                    if type(t) is str:
                        if _has_nul_or_surrogate(t):
                            _die("invalid message text: NUL or lone surrogate")
                        bits.append(t)
            if bits:
                return "\n".join(bits)
    return ""


def _role(msg: dict[str, Any]) -> str:
    role: Any = None
    for key in ("role", "author", "sender"):
        candidate = msg.get(key)
        if candidate is not None and candidate != "":
            role = candidate
            break
    if type(role) is dict:
        nested = role.get("role")
        if nested is None or nested == "":
            nested = role.get("name")
        role = nested
    if type(role) is not str or _has_forbidden_control(role) or not role.strip():
        return "unknown"
    norm = role.strip().lower()
    if norm in ("user", "human", "prompter"):
        return "user"
    if norm in ("assistant", "model", "bot", "ai"):
        return "assistant"
    if norm == "system":
        return "system"
    if norm in ("tool", "function"):
        return "tool"
    return "unknown"


def _conversation_fingerprint(messages: list[Any]) -> str:
    """Content fingerprint so untitled/id-less conversations do not collide.

    Hashes role + text for each dict turn (in order). Non-dict items contribute
    an empty slot so index alignment stays stable across sparse lists.
    """
    parts: list[str] = []
    for raw in messages:
        if type(raw) is not dict:
            parts.append("")
            continue
        parts.append(f"{_role(raw)}\0{_message_text(raw)}")
    return _sha256_text("\0".join(parts))


def iter_conversations(doc: Any) -> Iterator[dict[str, Any]]:
    """Accept a few export shapes without network schema fetches."""
    if type(doc) is list:
        for item in doc:
            if type(item) is dict:
                yield item
        return
    if type(doc) is not dict:
        _die("export root must be a JSON object or array of conversations")
    for key in ("conversations", "chats", "threads", "items"):
        block = doc.get(key)
        if type(block) is list:
            for item in block:
                if type(item) is dict:
                    yield item
            return
    # Single conversation document
    if any(k in doc for k in ("messages", "turns", "id", "title")):
        yield doc
        return
    _die("no conversations[] / messages found in export")


def _extract_id(mapping: dict[str, Any], keys: tuple[str, ...], *, label: str) -> str | None:
    for key in keys:
        val = mapping.get(key)
        if val is None or val == "":
            continue
        if type(val) is str:
            _validate_meta_str(val, label=label, max_len=MAX_ID_LEN)
            if val.strip():
                return val
            return None
        return None
    return None


def normalize_conversation(
    conv: dict[str, Any],
    *,
    producer: str,
    source_path: str,
    ordinal: int = 0,
) -> list[dict[str, Any]]:
    if type(conv) is not dict:
        _die("conversation entry must be a JSON object")
    valid_producer = _validate_producer(producer)
    valid_source = _validate_source_path(source_path, label="source_path")
    if type(ordinal) is not int or ordinal < 0:
        _die("ordinal must be a non-negative integer")

    raw_title = conv.get("title")
    if raw_title is None or raw_title == "":
        raw_title = conv.get("name")
    if type(raw_title) is str and raw_title != "":
        title = _validate_meta_str(raw_title, label="conversation title", max_len=MAX_TITLE_LEN)
    else:
        title = ""

    started = _extract_timestamp(
        conv,
        ("created_at", "started_at", "create_time"),
        label="conversation timestamp",
    )

    messages: list[Any] | None = None
    for key in ("messages", "turns", "items"):
        candidate = conv.get(key)
        if type(candidate) is list:
            messages = candidate
            break
    if messages is None:
        return []

    # Resolve identity before emitting events. When the export omits id/title/
    # timestamp, include the stable export ordinal and a content fingerprint so
    # sibling conversations in the same file do not share one conversation_id
    # (and therefore collide on message_id = "{conv_id}:{idx}" at the sink).
    conv_id = _extract_id(
        conv,
        ("id", "conversation_id", "uuid"),
        label="conversation_id",
    )
    if conv_id is None:
        fingerprint = _conversation_fingerprint(messages)
        conv_id = _stable_id(
            valid_producer,
            title,
            started or "",
            valid_source,
            str(ordinal),
            fingerprint,
        )

    events: list[dict[str, Any]] = []
    for idx, raw in enumerate(messages):
        if type(raw) is not dict:
            continue
        text = _message_text(raw)
        msg_id = _extract_id(
            raw,
            ("id", "message_id", "uuid"),
            label="message_id",
        )
        if msg_id is None:
            msg_id = f"{conv_id}:{idx}"
        ts = _extract_timestamp(
            raw,
            ("ts", "timestamp", "created_at", "create_time"),
            label="message timestamp",
        )
        event: dict[str, Any] = {
            "schema": EVENT_SCHEMA,
            "producer": valid_producer,
            "conversation_id": conv_id,
            "message_id": msg_id,
            "role": _role(raw),
            "text": text,
            "source_path": valid_source,
            "content_sha256": _sha256_text(text),
        }
        if ts:
            event["ts"] = ts
        if title:
            event["conversation_title"] = title
        events.append(event)
    return events


def normalize_document(
    doc: Any,
    *,
    producer: str,
    source_path: str,
) -> list[dict[str, Any]]:
    valid_producer = _validate_producer(producer)
    valid_source = _validate_source_path(source_path, label="source_path")
    out: list[dict[str, Any]] = []
    for ordinal, conv in enumerate(iter_conversations(doc)):
        out.extend(
            normalize_conversation(
                conv,
                producer=valid_producer,
                source_path=valid_source,
                ordinal=ordinal,
            )
        )
    return out


def main(argv: list[str] | None = None) -> int:
    p = _SanitizingArgumentParser(
        description="Normalize a local web-AI export JSON into S1-shaped event JSONL "
        "(no network; docs/ingest-web-ai.md). Events always land in an opaque file; "
        "stdout is a metadata summary only (no message text)."
    )
    p.add_argument("--input", "-i", required=True, help="Path to a local export JSON file")
    p.add_argument(
        "--producer",
        "-p",
        default="unknown-web",
        choices=PRODUCERS,
        help="Producer id for the envelope (default: unknown-web)",
    )
    p.add_argument(
        "--output",
        "-o",
        help=(
            "Opaque JSONL path for events (default: <input-stem>.events.jsonl beside "
            "the export). Parent dirs must already exist. Never dumps event text to stdout."
        ),
    )
    args = p.parse_args(argv)

    _in_abs, _in_parents, _in_leaf, in_raw = _validate_fs_path(args.input, label="input path")
    path = Path(in_raw)
    data = read_bounded(path)
    try:
        doc = _parse_json_strict(data)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        _die(f"invalid JSON in {in_raw}: {exc}")

    events = normalize_document(doc, producer=args.producer, source_path=in_raw)
    lines = [json.dumps(ev, ensure_ascii=False, sort_keys=True, allow_nan=False) for ev in events]
    body = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8", errors="strict")

    if args.output is not None:
        _out_abs, _out_parents, _out_leaf, out_raw = _validate_fs_path(args.output, label="output path")
        out = Path(out_raw)
    else:
        out = default_output_path(path)
        out_raw = os.fspath(out)

    try:
        _atomic_write_bytes(out, body)
    except OSError as exc:
        _die(f"cannot write {out_raw}: {exc.__class__.__name__}")

    summary = summarize_events(
        events,
        producer=args.producer,
        input_path=in_raw,
        output_path=out_raw,
    )
    # One JSON object on stdout — counts/paths only; no export text for agents.
    sys.stdout.write(json.dumps(summary, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
