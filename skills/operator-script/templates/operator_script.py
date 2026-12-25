#!/usr/bin/env python3
"""Starter template for deterministic, operator-runnable Python scripts (skills/operator-script).

Copy this file into your repository, rename it, and customize:
  1. SCRIPT_NAME, DEFAULT_REASON, and your preflight checks (`preflight_checks`).
  2. The deterministic work step (`execute`).
  3. The post-flight measurement step (`measure`) — always measure real runtime properties
     (expiry, file mode, live probe) rather than assuming exit 0 implies durability.

Secret invariant: secrets move `vault -> process memory -> vault` via `sudo-secretspec get`
(captured stdout, never echoed) and `sudo-secretspec set` (stdin only, never argv/file/log).

Exit codes:
  0    ok (preflight, execute, and post-flight measurement passed)
  2    usage or invalid input argument/file
  3    preflight failed (named cause + exact fix line printed)
  4    operator cancelled, denied, or timed out
  5    external operation or protocol exchange failed
  6    storing credential or persisting state failed
  7    post-flight verification / measurement failed
  130  interrupted by operator (SIGINT / KeyboardInterrupt)
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import math
import os
import re
import secrets
import selectors
import shutil
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, NoReturn, Sequence


def _load_toml_module() -> Any:
    for mod_name in ("tomllib", "tomli"):
        try:
            return importlib.import_module(mod_name)
        except ModuleNotFoundError:
            continue
    return None


tomllib: Any = _load_toml_module()

SCRIPT_NAME = "operator-script-template"
DEFAULT_REASON = f"{SCRIPT_NAME}: operator-run workflow"
DEFAULT_TIMEOUT_SEC = 45
MAX_TIMEOUT_SEC = 600
MAX_READ_BYTES = 1024 * 1024
MAX_BROKER_STDOUT_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10_000
_READ_CHUNK_BYTES = 65_536

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_PREFLIGHT = 3
EXIT_CANCELLED = 4
EXIT_OPERATION = 5
EXIT_STORE = 6
EXIT_VERIFY = 7
EXIT_SIGINT = 130

_REDACTED = "[REDACTED]"
_SECRET_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")
_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_INVISIBLE_BIDI_RE = re.compile(
    "["
    "\u00ad"
    "\u034f"
    "\u0600-\u0605"
    "\u061c"
    "\u06dd"
    "\u070f"
    "\u0890-\u0891"
    "\u08e2"
    "\u115f-\u1160"
    "\u17b4-\u17b5"
    "\u180b-\u180f"
    "\u200b-\u200f"
    "\u202a-\u202e"
    "\u2060-\u206f"
    "\u3164"
    "\ud800-\udfff"
    "\ufe00-\ufe0f"
    "\ufeff"
    "\uffa0"
    "\ufff9-\ufffb"
    "\U000110bd"
    "\U000110cd"
    "\U00013430-\U0001343f"
    "\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a"
    "\U000e0000-\U000e007f"
    "\U000e0100-\U000e01ef"
    "]+"
)
_ISO_SHIFT_RE = re.compile(r"[\x0e\x0f]+")
_ANSI_ISO_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x18\x1a\x1b\x9c]*(?:\x07|\x18|\x1a|\x1b\\|\x9c|$)"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x07\x18\x1a\x1b\x9c]*(?:\x07|\x18|\x1a|\x1b\\|\x9c|$)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[ -/]*[0-~]"
    r"|\x1b"
    r"|\x9c"
)
_CTRL_FINAL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_UNSAFE_PATH_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

_PEM_BEGIN_RE = re.compile(
    r"(?i)-----BEGIN [A-Z0-9 ]{0,48}?(?:PRIVATE KEY|NATS USER JWT)[A-Z0-9 ]{0,32}-----"
)
_PPK_HEADER_RE = re.compile(r"(?i)PuTTY-User-Key-File-[23]:")
_PPK_ESC_NL = r"(?:\\{1,2}r\\{1,2}n|\\{1,2}n|\\{1,2}r|\r?\n)"
_PPK_HEADERLESS_RE = re.compile(
    rf"(?i)Private-Lines:[ \t]*\d+{_PPK_ESC_NL}"
    rf"(?:[A-Za-z0-9+/=]+{_PPK_ESC_NL})*[A-Za-z0-9+/=]*"
    rf"(?:{_PPK_ESC_NL}Private-MAC:[ \t]*[0-9a-fA-F]+)?"
)
_PPK_MAC_ONLY_RE = re.compile(r"(?i)(Private-MAC[ \t]*:[ \t]*)[0-9a-fA-F]{16,}")
_PPK_SALT_RE = re.compile(r"(?i)(Argon2-Salt[ \t]*:[ \t]*)[0-9a-fA-F]{8,}")
_DER_PRIVATE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])"
    r"(?:"
    r"(?:MII|MIG|MIH)[A-Za-z0-9+/_-]{75,}[A-Za-z0-9+/_=-]*"
    r"|M[C-H][A-Za-z0-9+/_-]CAQ(?:Aw|EE)[A-Za-z0-9+/_-]{52,}[A-Za-z0-9+/_=-]*"
    r")"
)

_SLASH_PAT = r"(?:/|%2[fF]|%252[fF])"
_WEBHOOK_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            rf"(?i)(discord(?:app)?\.com{_SLASH_PAT}api(?:{_SLASH_PAT}v\d+)?{_SLASH_PAT}webhooks{_SLASH_PAT})"
            rf"[0-9]{{1,22}}{_SLASH_PAT}[A-Za-z0-9._-]+"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            rf"(?i)(hooks\.slack(?:-[a-z0-9]+)?\.com{_SLASH_PAT}(?:services|workflows|triggers){_SLASH_PAT})"
            rf"[A-Za-z0-9_-]+(?:{_SLASH_PAT}[A-Za-z0-9._-]+){{1,2}}"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(rf"(?i)(\.webhook\.office\.com{_SLASH_PAT}webhookb2{_SLASH_PAT})[A-Za-z0-9@._/%-]+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(hooks\.zapier\.com/hooks/catch/)[0-9]+/[A-Za-z0-9_-]+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(/hooks/)[A-Za-z0-9]{20,}"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(api\.telegram\.org/bot)[0-9]{6,15}:[A-Za-z0-9_-]{20,}"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_])bot[0-9]{6,15}:[A-Za-z0-9_-]{20,}"),
        "bot[REDACTED]",
    ),
)

_URI_ANCHOR_RE = re.compile(
    r"(?i)(?:://|%3a%2f%2f|%253a%252f%252f|(?<==)[ \t]*//)"
)
_AT_SEP_RE = re.compile(r"(?i)(?:%2540|%40|@)")
_EQ_DBL_RED_NO_AT_RE = re.compile(
    r"\[REDACTED\](?:[:/ \t]+\[REDACTED\])+[ \t]+[^\s\"'`<>]+"
)
_CLEAN_HOST_RE = re.compile(
    r"(?i)^(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\]|[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d{1,5})?$"
)
_URI_PCT_SEP_RE = re.compile(r"(?i)(?:%252f|%2f|%2520|%20|%253a|%3a)")
_URI_HARD_END_RE = re.compile(r"[\r\n\"'`<>]")
_URI_HOST_STOP_RE = re.compile(r"(?i)(?:%252f|%2f|[/\s?#])")

_AUTH_HEADER_RE = re.compile(
    r"(?im)\b("
    r"(?:set-)?cookie|(?:proxy-)?authorization|x-api-key|x-auth-token|x-access-token|"
    r"x-session-token|x-csrf-token|x-xsrf-token|private-token|x-gitlab-token|"
    r"x-github-token|x-ovh-consumer|x-ovh-signature|x-ovh-application|"
    r"x-slack-signature|x-hub-signature(?:-256)?|x-webhook-secret|x-secret"
    r")([ \t]*:[ \t]*|(?:%3[aA]|%253[aA])(?:%20|%2520|[ \t]+)*)([^\r\n]+)"
)
_DIGEST_STANDALONE_RE = re.compile(
    r"(?i)\b(digest)([ \t]+|%20|%2520)(?:username|realm|nonce|cnonce|uri|response|opaque|nc|qop|algorithm)=[^\r\n]+"
)
_BASIC_STANDALONE_RE = re.compile(
    r"(?i)\b(basic)([ \t]+|%20|%2520)(?!\[REDACTED\])([A-Za-z0-9+/=%_-]{8,})(?![A-Za-z0-9+/=%_-])"
)
_PROSE_BEARER_WORDS = (
    r"token|tokens|auth|authentication|authorization|header|headers|scheme|credential|"
    r"credentials|value|values|prefix|flow|mode|grant|format|string|missing|required|"
    r"invalid|expired|failed|error|not|is|was|must|should|can|will|may|might|could|"
    r"would|or|and|for|with|in|to|from|only|if|when|as|by|on|at|of|be|been|being|has|"
    r"have|had|no|none|null|empty|unset|absent|blank|omitted|dropped|stripped|redacted|"
    r"masked|hidden|configured|provided|present|supplied|passed|sent|received|expected|"
    r"accepted|supported|enabled|disabled|rejected|denied|malformed|valid|unknown|bad|"
    r"good|new|old|same|different|custom|default|standard|http|oauth|jwt|api|access|"
    r"refresh|id|session|client|server|user|app|bot|service|please|see|use|using|via|"
    r"per|type|based|challenge|realm|scope|scopes|proof|signature"
)
_BEARER_STANDALONE_RE = re.compile(
    r"(?i)\b(bearer)([ \t]+|%20|%2520)"
    r"(?!\[REDACTED\](?:[\s,.;:!?)'\"\]]|$))"
    r"(?!<(?:token|redacted|secret|key|your[-_a-z]+)>)"
    rf"(?!(?:{_PROSE_BEARER_WORDS})(?:[\s,.;:!?)'\"\]]|$))"
    r"((?:\[REDACTED\]|[A-Za-z0-9._~+/=%-])+)"
)

_COMBINED_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-(?:(?:ant|proj|svcacct|admin|None|live|test)-[A-Za-z0-9_-]{16,}|[A-Za-z0-9_-]{20,})"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9+/=_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|GOCSPX-[A-Za-z0-9_-]{20,}"
    r"|ya29\.[A-Za-z0-9._-]{20,}"
    r"|gl(?:pat|dt|rt|oas|soat|ft|cbt|imt|ptt|ffct|agent)-[A-Za-z0-9._-]{16,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Za-z0-9_])"
    r"|x(?:ox[baprs]|app)-[A-Za-z0-9-]{10,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|(?:dop_v1_|doo_v1_|dor_v1_)[A-Za-z0-9]{20,}"
    r"|dapi[0-9a-f]{32}(?![0-9a-f])"
    r"|lin_api_[A-Za-z0-9]{20,}"
    r"|pplx-[A-Za-z0-9]{20,}"
    r"|(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{20,}"
    r"|S[UAONCX][A-Z2-7]{56}(?![A-Z2-7])"
    r"|sbp_[0-9a-f]{20,}"
    r"|tskey-(?:auth|api|client)-[A-Za-z0-9_-]{16,}"
    r"|(?:cfat|cfut)_[A-Za-z0-9_-]{20,}"
    r"|dp\.(?:st|pt)\.[A-Za-z0-9._-]{20,}"
    r"|r8_[A-Za-z0-9]{20,}"
    r"|gsk_[A-Za-z0-9]{20,}"
    r"|xai-[A-Za-z0-9]{20,}"
    r"|shpat_[0-9a-f]{20,}"
    r"|ATATT3xFfGF0[A-Za-z0-9_-]{20,}"
    r"|AC[0-9a-f]{32}(?![0-9a-f])"
    r"|SK[0-9a-f]{32}(?![0-9a-f])"
    r")"
)
_AGE_SECRET_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])AGE-SECRET-KEY-[0-9A-Z]{20,}")
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])ey[IJ][A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")

_CLI_PASSIN_RE = re.compile(r"(?i)(-(?:passin|passout)[ \t]+pass:)[^\s\"'`]+")
_CLI_SSHPASS_RE = re.compile(r"(?i)\b(sshpass\b[^\n]{0,80}?[ \t]-p[ \t]*)(?!--)([^\s\"'`]+)")
_CLI_MYSQL_RE = re.compile(r"(?i)\b((?:mysql|mysqldump|mariadb)\b[^\n]{0,80}?[ \t]-p)([^\s\"'`]+)")
_CLI_REDIS_RE = re.compile(r"(?i)\b(redis-cli\b[^\n]{0,80}?[ \t](?:-a|--pass)[ \t]+)(?!--)([^\s\"'`]+)")
_CLI_USER_PASS_RE = re.compile(
    r"(?<![A-Za-z0-9_-])((?:--?(?:user|proxy-user)|-u)(?:[ \t]*=[ \t]*|[ \t]+))"
    r"([\"']?)[^\s:\"'`]*:[^\s\"'`]+\2"
)

_KV_HINT_RE = re.compile(
    r"(?i)(?:pass|pwd|secret|token|key|pat|sid|cookie|auth|credential|nonce|opaque|consumer|application|webhook|ovh|signature)"
)
_EXACT_KV_KEYS = (
    r"password|passwd|pwd|passphrase|secret|token|access[_-]token|refresh[_-]token|"
    r"id[_-]token|auth[_-]token|session[_-]token|bearer[_-]token|api[_-]token|"
    r"bot[_-]token|oauth[_-]token|csrf[_-]token|xsrf[_-]token|webhook[_-]token|pat|"
    r"api[_-]key|apikey|private[_-]key|client[_-]secret|signing[_-]secret|signing[_-]key|"
    r"encryption[_-]key|master[_-]key|webhook[_-]secret|webhook[_-]url|secret[_-]key|"
    r"secret[_-]access[_-]key|aws[_-]secret[_-]access[_-]key|aws[_-]session[_-]token|"
    r"session[_-]id|sid|cookie|set[_-]cookie|authorization|proxy[_-]authorization|"
    r"credential|credentials|db[_-]password|pgpassword|redis[_-]password|smtp[_-]password|"
    r"proxy[_-]pass|proxy[_-]password|nonce|cnonce|opaque|"
    r"ovh[_-]consumer[_-]key|ovh[_-]application[_-]secret|ovh[_-]application[_-]key|"
    r"ovh[_-]app[_-]secret|ovh[_-]app[_-]key|ovhconsumerkey|ovhapplicationsecret|"
    r"ovhapplicationkey|consumer[_-]key|consumerkey|application[_-]secret|"
    r"applicationsecret|application[_-]key|applicationkey|app[_-]secret|appsecret"
)
_SUFFIX_KV_KEYS = (
    r"(?:token|secret|password|passwd|passphrase|api_key|apikey|"
    r"private_key|client_secret|access_token|refresh_token|consumer_key|"
    r"application_secret|application_key|signing_secret|webhook_secret|webhook_url|"
    r"session_token|auth_token|bot_token)"
)
_SECRET_KV_KEYS = rf"(?:{_EXACT_KV_KEYS}|[A-Za-z0-9_]+_{_SUFFIX_KV_KEYS})"
_UNQUOTED_VAL_ATOM = r"(?:\[REDACTED\]|(?!%26|%2526)[^\s\"'`&,;)\]}])+"

_JSON_ESC_KV_RE = re.compile(
    rf"(?i)((?:\\?[\"'])(?:{_SECRET_KV_KEYS})(?:\\?[\"']))"
    r"([ \t]*:[ \t]*)"
    r"(\\\"(?:[^\"\\]|\\.)*\\\"|\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')"
)
_EQ_KV_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_.-])((?:{_SECRET_KV_KEYS}))"
    r"([ \t]*=[ \t]*|%3[dD]|%253[dD]|\\u003[dD]|\\x3[dD])"
    rf"(\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|{_UNQUOTED_VAL_ATOM})"
)
_PROSE_KV_VALUES = frozenset({
    "missing", "expired", "invalid", "required", "empty", "none", "null", "unset",
    "ok", "failed", "error", "redacted", "not", "is", "was", "too", "must", "cannot",
    "denied", "rejected", "revoked", "present", "absent", "configured", "valid",
    "unknown", "blank", "omitted", "dropped", "stripped", "masked", "hidden",
})
_UNQUOTED_COLON_KV_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_.-])((?:{_SECRET_KV_KEYS}))"
    r"([ \t]*:[ \t]+|%3[aA](?:%20)*|%253[aA](?:%2520)*)"
    rf"({_UNQUOTED_VAL_ATOM})"
)
_CLI_FLAG_NAMES = (
    r"token|access[-_]token|refresh[-_]token|id[-_]token|auth[-_]token|session[-_]token|"
    r"bearer|bearer[-_]token|api[-_]token|bot[-_]token|oauth[-_]token|csrf[-_]token|"
    r"xsrf[-_]token|webhook[-_]token|password|passwd|pwd|pass|passphrase|secret|"
    r"client[-_]secret|api[-_]key|apikey|private[-_]key|signing[-_]secret|signing[-_]key|"
    r"webhook[-_]secret|webhook[-_]url|cookie|set[-_]cookie|authorization|"
    r"proxy[-_]authorization|auth|credential|credentials|consumer[-_]key|"
    r"application[-_]secret|application[-_]key|ovh[-_]consumer[-_]key|"
    r"ovh[-_]application[-_]secret|ovh[-_]application[-_]key|pat|db[-_]password|"
    r"redis[-_]password|smtp[-_]password|proxy[-_]pass|proxy[-_]password|master[-_]key|"
    r"encryption[-_]key|secret[-_]key|secret[-_]access[-_]key|session[-_]id|sid"
)
_CLI_FLAG_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])(--?(?:{_CLI_FLAG_NAMES}))"
    r"([ \t]*=[ \t]*|[ \t]+|[\"'][ \t]*,[ \t]*(?=[\"']))"
    r"(?!--)"
    rf"(\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|{_UNQUOTED_VAL_ATOM})"
)


class StepError(RuntimeError):
    """Structured failure with a deterministic exit code and optional operator fix hint."""

    def __init__(self, code: int, message: str, *, fix: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.fix = fix


@dataclass(frozen=True)
class Measurement:
    """One verified post-flight fact (non-secret) and optional operator warning."""

    label: str
    value: str
    warning: str | None = None


def _redact_pem_blocks(text: str, lower: str) -> str:
    if "-----begin" not in lower:
        return text
    out: list[str] = []
    pos = 0
    while True:
        match = _PEM_BEGIN_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos:match.start()])
        out.append(_REDACTED)
        end_idx = lower.find("-----end ", match.end())
        if end_idx == -1:
            pos = len(text)
            break
        close_idx = text.find("-----", end_idx + 9)
        if close_idx == -1 or close_idx - end_idx > 96:
            pos = len(text)
            break
        pos = close_idx + 5
    return "".join(out)


def _redact_ppk_blocks(text: str, lower: str) -> str:
    if (
        "putty-user-key-file" not in lower
        and "private-lines:" not in lower
        and "private-mac:" not in lower
        and "argon2-salt:" not in lower
    ):
        return text
    if "putty-user-key-file" in lower:
        out: list[str] = []
        pos = 0
        while True:
            match = _PPK_HEADER_RE.search(text, pos)
            if match is None:
                out.append(text[pos:])
                break
            out.append(text[pos:match.start()])
            out.append(_REDACTED)
            mac_idx = lower.find("private-mac:", match.end())
            if mac_idx != -1:
                after_mac = mac_idx + len("private-mac:")
                while after_mac < len(text) and text[after_mac] in " \t":
                    after_mac += 1
                while after_mac < len(text) and text[after_mac] in "0123456789abcdefABCDEF":
                    after_mac += 1
                pos = after_mac
            else:
                stop_idx = text.find('"', match.end())
                pos = len(text) if stop_idx == -1 else stop_idx
        text = "".join(out)
    text = _PPK_HEADERLESS_RE.sub(_REDACTED, text)
    text = _PPK_MAC_ONLY_RE.sub(r"\1[REDACTED]", text)
    text = _PPK_SALT_RE.sub(r"\1[REDACTED]", text)
    return text


def _der_repl(match: re.Match[str]) -> str:
    tok = match.group(0)
    if tok.startswith(("MII", "MIG", "MIH")):
        return _REDACTED if len(tok) >= 80 else tok
    return _REDACTED


def _redact_uri_userinfo(text: str, lower: str) -> str:
    has_pct_scheme = "%3a%2f%2f" in lower or "%253a%252f%252f" in lower
    if "://" not in lower and not has_pct_scheme and "//" not in lower:
        return text
    has_pct_at = "%40" in lower or "%2540" in lower
    has_any_at = "@" in text or has_pct_at
    if not has_any_at and _REDACTED not in text:
        return text

    out: list[str] = []
    cursor = 0
    n = len(text)
    line_end_cache = -1
    next_at_pos = -1
    next_hard_end_pos = -1

    anchor = _URI_ANCHOR_RE.search(text, 0)
    while anchor is not None:
        start = anchor.end()
        if start > line_end_cache:
            nl = text.find("\n", start)
            line_end_cache = n if nl == -1 else nl
            next_at_pos = -1
            next_hard_end_pos = -1

        if next_hard_end_pos < start:
            hard_end_m = _URI_HARD_END_RE.search(text, start, line_end_cache)
            next_hard_end_pos = line_end_cache if hard_end_m is None else hard_end_m.start()
        seg_end = next_hard_end_pos

        next_anchor = _URI_ANCHOR_RE.search(text, start, line_end_cache)
        if next_anchor is not None and next_anchor.start() < seg_end:
            seg_end = next_anchor.start()

        # Handle eq_dbl_slash_red_red_sp even when no '@' appears in the segment.
        if anchor.group(0).lstrip().startswith("//") or anchor.group(0) == "://":
            if text.startswith(_REDACTED, start):
                no_at_m = _EQ_DBL_RED_NO_AT_RE.match(text, start, seg_end)
                if no_at_m is not None:
                    after_no_at = no_at_m.end()
                    if after_no_at >= seg_end or text[after_no_at] in " \t/?#":
                        at_check = (
                            (_AT_SEP_RE.search(text, start, seg_end) is not None)
                            if has_pct_at
                            else (text.find("@", start, seg_end) != -1)
                        ) if has_any_at else False
                        if not at_check:
                            out.append(text[cursor:start])
                            out.append(_REDACTED)
                            cursor = after_no_at
                            while next_anchor is not None and next_anchor.start() < cursor:
                                next_anchor = _URI_ANCHOR_RE.search(text, cursor, line_end_cache)
                            anchor = next_anchor if next_anchor is not None else _URI_ANCHOR_RE.search(text, line_end_cache)
                            continue

        if has_any_at:
            if next_at_pos < start:
                if has_pct_at:
                    at_m = _AT_SEP_RE.search(text, start, line_end_cache)
                    next_at_pos = -1 if at_m is None else at_m.start()
                else:
                    next_at_pos = text.find("@", start, line_end_cache)
            if next_at_pos != -1 and next_at_pos < seg_end:
                scan = start
                last_at_start = -1
                last_at_end = -1
                while scan < seg_end:
                    if has_pct_at:
                        at_m = _AT_SEP_RE.search(text, scan, seg_end)
                        if at_m is None:
                            break
                        candidate_start = at_m.start()
                        candidate_end = at_m.end()
                    else:
                        idx = text.find("@", scan, seg_end)
                        if idx == -1:
                            break
                        candidate_start = idx
                        candidate_end = idx + 1
                    segment = text[scan:candidate_start]

                    stop_m = _URI_HOST_STOP_RE.search(segment)
                    if stop_m is not None:
                        host_part = segment[:stop_m.start()]
                        sep_ch = stop_m.group(0)
                        is_pct_slash = sep_ch.startswith("%")
                        is_pct_scheme = anchor.group(0).startswith("%")
                        is_space = sep_ch.isspace()
                        if (not is_pct_slash or is_pct_scheme) and _CLEAN_HOST_RE.match(host_part):
                            break
                        if is_space and not (
                            host_part.startswith(_REDACTED)
                            or ":" in host_part
                            or _URI_PCT_SEP_RE.search(host_part) is not None
                            or host_part == ""
                        ):
                            break
                    last_at_start = candidate_start
                    last_at_end = candidate_end
                    scan = candidate_end

                if last_at_start != -1:
                    out.append(text[cursor:start])
                    out.append(_REDACTED)
                    out.append("@")
                    cursor = last_at_end
                    while next_anchor is not None and next_anchor.start() < cursor:
                        next_anchor = _URI_ANCHOR_RE.search(text, cursor, line_end_cache)
                    anchor = next_anchor if next_anchor is not None else _URI_ANCHOR_RE.search(text, line_end_cache)
                    continue

        out.append(text[cursor:start])
        cursor = start
        anchor = next_anchor if next_anchor is not None else _URI_ANCHOR_RE.search(text, line_end_cache)

    out.append(text[cursor:])
    return "".join(out)


def _auth_header_repl(match: re.Match[str]) -> str:
    text = match.string
    start = match.start()
    name = match.group(1)
    sep = match.group(2)
    raw_val = match.group(3)
    if start > 0 and text[start - 1] in ('"', "'"):
        quote = text[start - 1]
        i = 0
        while i < len(raw_val):
            ch = raw_val[i]
            if ch == "\\" and i + 1 < len(raw_val):
                i += 2
                continue
            if ch == quote:
                return f"{name}{sep}{_REDACTED}{raw_val[i:]}"
            i += 1
    return f"{name}{sep}{_REDACTED}"


def _json_esc_kv_repl(match: re.Match[str]) -> str:
    key_tok = match.group(1)
    sep = match.group(2)
    val_tok = match.group(3)
    if val_tok.startswith('\\"'):
        return f'{key_tok}{sep}\\"{_REDACTED}\\"'
    if val_tok.startswith('"'):
        return f'{key_tok}{sep}"{_REDACTED}"'
    return f"{key_tok}{sep}'{_REDACTED}'"


def _eq_kv_repl(match: re.Match[str]) -> str:
    key_tok = match.group(1)
    sep = match.group(2)
    val_tok = match.group(3)
    if val_tok.startswith('"'):
        return f'{key_tok}{sep}"{_REDACTED}"'
    if val_tok.startswith("'"):
        return f"{key_tok}{sep}'{_REDACTED}'"
    return f"{key_tok}{sep}{_REDACTED}"


def _unquoted_colon_kv_repl(match: re.Match[str]) -> str:
    key_tok = match.group(1)
    sep = match.group(2)
    val_tok = match.group(3)
    if val_tok.lower().rstrip(".,;:") in _PROSE_KV_VALUES:
        return match.group(0)
    return f"{key_tok}{sep}{_REDACTED}"


def _cli_flag_repl(match: re.Match[str]) -> str:
    flag = match.group(1)
    sep = match.group(2)
    val_tok = match.group(3)
    if val_tok.startswith('"'):
        return f'{flag}{sep}"{_REDACTED}"'
    if val_tok.startswith("'"):
        return f"{flag}{sep}'{_REDACTED}'"
    return f"{flag}{sep}{_REDACTED}"


def sanitize_diagnostic(value: object, *, max_len: int | None = None) -> str:
    """Strip ANSI/ISO-2022/bidi/invisible/control chars and redact secrets in linear O(N) time."""
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)
    if not text:
        return ""

    # 1. Strip invisible/bidi/Cf/variation-selector/lone-surrogate and ISO-2022 SO/SI first
    #    so obfuscation cannot split secret tokens across patterns.
    text = _INVISIBLE_BIDI_RE.sub("", text)
    if "\x0e" in text or "\x0f" in text:
        text = _ISO_SHIFT_RE.sub("", text)
    if (
        "\x1b" in text
        or "\x9b" in text
        or "\x9d" in text
        or "\x90" in text
        or "\x98" in text
        or "\x9e" in text
        or "\x9f" in text
        or "\x9c" in text
    ):
        text = _ANSI_ISO_RE.sub("", text)
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")

    # 2. Redact PEM, PPK (header, headerless, escaped newlines, MAC-only), and DER PKCS#8.
    lower = text.lower()
    prev = text
    text = _redact_pem_blocks(text, lower)
    if text is not prev:
        lower = text.lower()
        prev = text
    text = _redact_ppk_blocks(text, lower)
    if text is not prev:
        lower = text.lower()
        prev = text
    if "M" in text:
        text = _DER_PRIVATE_KEY_RE.sub(_der_repl, text)
        if text is not prev:
            lower = text.lower()
            prev = text

    # 3. Redact webhook URLs (Discord, Slack standard/short/gov, Teams, Zapier, Mattermost, Telegram).
    if (
        "discord" in lower
        or "slack" in lower
        or "webhook.office.com" in lower
        or "zapier.com" in lower
        or "/hooks/" in lower
        or "telegram.org" in lower
        or "bot" in lower
    ):
        for pat, repl in _WEBHOOK_PATTERNS:
            text = pat.sub(repl, text)
        if text is not prev:
            lower = text.lower()
            prev = text

    # 4. Redact URI userinfo including percent-encoded, multi-'@', '/' and '[REDACTED]' smuggling.
    text = _redact_uri_userinfo(text, lower)
    if text is not prev:
        lower = text.lower()
        prev = text

    # 5. Redact HTTP credential headers, Digest, Basic, Bearer, provider tokens, age keys, JWTs, CLI helpers.
    has_kv_hint = _KV_HINT_RE.search(text) is not None
    has_colon = ":" in text or "%3a" in lower or "%253a" in lower
    if has_kv_hint and has_colon:
        text = _AUTH_HEADER_RE.sub(_auth_header_repl, text)
        if text is not prev:
            lower = text.lower()
            prev = text
    if "digest" in lower:
        text = _DIGEST_STANDALONE_RE.sub(r"\1\2[REDACTED]", text)
    if "basic" in lower:
        text = _BASIC_STANDALONE_RE.sub(r"\1\2[REDACTED]", text)
    if "bearer" in lower:
        text = _BEARER_STANDALONE_RE.sub(r"\1\2[REDACTED]", text)
    text = _COMBINED_TOKEN_RE.sub(_REDACTED, text)
    if "age-secret-key-" in lower:
        text = _AGE_SECRET_RE.sub(_REDACTED, text)
    if "ey" in text:
        text = _JWT_RE.sub(_REDACTED, text)
    if "passin" in lower or "passout" in lower:
        text = _CLI_PASSIN_RE.sub(r"\1[REDACTED]", text)
    if "sshpass" in lower:
        text = _CLI_SSHPASS_RE.sub(r"\1[REDACTED]", text)
    if "mysql" in lower or "mariadb" in lower:
        text = _CLI_MYSQL_RE.sub(r"\1[REDACTED]", text)
    if "redis-cli" in lower:
        text = _CLI_REDIS_RE.sub(r"\1[REDACTED]", text)
    if has_colon and ("-u" in lower or "--user" in lower or "--proxy-user" in lower):
        text = _CLI_USER_PASS_RE.sub(r"\1\2[REDACTED]\2", text)

    # 6. Redact structured JSON/escaped-JSON, '=' / percent-encoded '=', unquoted YAML ':', and CLI flags.
    if has_kv_hint:
        if text is not prev:
            lower = text.lower()
            has_colon = ":" in text or "%3a" in lower or "%253a" in lower
        if has_colon and ('"' in text or "'" in text):
            text = _JSON_ESC_KV_RE.sub(_json_esc_kv_repl, text)
        if "=" in text or "%3d" in lower or "%253d" in lower or "\\u003d" in lower or "\\x3d" in lower:
            text = _EQ_KV_RE.sub(_eq_kv_repl, text)
        if has_colon:
            text = _UNQUOTED_COLON_KV_RE.sub(_unquoted_colon_kv_repl, text)
        if "-" in text:
            text = _CLI_FLAG_RE.sub(_cli_flag_repl, text)

    # 7. Eliminate remaining C0/C1/line-separator control chars and trim outer whitespace.
    text = _CTRL_FINAL_RE.sub(" ", text).strip()
    if max_len is not None and max_len >= 0 and len(text) > max_len:
        if max_len >= 3:
            return text[: max_len - 3] + "..."
        return text[:max_len]
    return text


def _has_unsafe_text(value: str) -> bool:
    return (
        _UNSAFE_PATH_RE.search(value) is not None
        or _INVISIBLE_BIDI_RE.search(value) is not None
    )


def _validate_timeout(timeout: object) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise StepError(EXIT_USAGE, "timeout must be a positive number")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0 or val > MAX_TIMEOUT_SEC:
        raise StepError(EXIT_USAGE, f"timeout must be in (0, {MAX_TIMEOUT_SEC}] seconds")
    return val


def _validate_reason(reason: str) -> str:
    if not isinstance(reason, str) or not reason.strip() or reason.startswith("-") or _has_unsafe_text(reason):
        raise StepError(EXIT_USAGE, "invalid --reason string (empty, option-like, or contains control/bidi chars)")
    return reason


def _validate_positive_int(value: object, *, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise StepError(EXIT_USAGE, f"{label} must be a positive integer")
    return value


def validate_path(
    raw: str | os.PathLike[str],
    *,
    label: str = "path",
    allowed_root: str | os.PathLike[str] | None = None,
    reject_dotdot: bool = False,
) -> Path:
    """Validate a filesystem path against control/bidi chars, bad tilde/HOME, and optional root."""
    if not isinstance(raw, (str, os.PathLike)):
        raise StepError(EXIT_USAGE, f"invalid {label}: expected path string")
    raw_str = os.fspath(raw)
    if not isinstance(raw_str, str) or not raw_str:
        raise StepError(EXIT_USAGE, f"invalid {label}: path must be non-empty")
    if _has_unsafe_text(raw_str):
        raise StepError(EXIT_USAGE, f"invalid {label}: path contains control, bidi, or surrogate characters")
    if raw_str.startswith("-"):
        raise StepError(EXIT_USAGE, f"invalid {label}: path must not start with '-'")
    if raw_str == "~" or raw_str.startswith("~/"):
        home = os.environ.get("HOME", "")
        if not home or not os.path.isabs(home) or _has_unsafe_text(home) or not os.path.isdir(home):
            raise StepError(EXIT_USAGE, f"invalid {label}: HOME is unset, invalid, or not an existing directory")
        expanded = home if raw_str == "~" else os.path.join(home, raw_str[2:])
    elif raw_str.startswith("~"):
        raise StepError(EXIT_USAGE, f"invalid {label}: refusing foreign-user tilde expansion")
    else:
        expanded = raw_str
    path = Path(expanded)
    if reject_dotdot and ".." in path.parts:
        raise StepError(EXIT_USAGE, f"invalid {label}: parent traversal ('..') is not allowed")
    if allowed_root is not None:
        root_path = validate_path(allowed_root, label="allowed_root", reject_dotdot=False)
        resolved_root = root_path.resolve(strict=False)
        resolved_target = path.resolve(strict=False)
        if not resolved_target.is_relative_to(resolved_root):
            raise StepError(EXIT_USAGE, f"invalid {label}: path escapes allowed root directory")
    return path


def read_bounded_bytes(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_READ_BYTES,
    require_private: bool = False,
    allowed_root: str | os.PathLike[str] | None = None,
) -> bytes:
    """Read a regular file safely via O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC with strict size bounds."""
    limit = _validate_positive_int(max_bytes, label="max_bytes")
    target = validate_path(path, label="input path", allowed_root=allowed_root, reject_dotdot=False)
    safe_target = sanitize_diagnostic(str(target))
    fd = -1
    err_msg: str | None = None
    data = b""
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(target, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            err_msg = f"refusing non-regular file: {safe_target}"
        elif require_private and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            err_msg = f"refusing file with non-private permissions ({oct(stat.S_IMODE(st.st_mode))}): {safe_target}"
        elif require_private and st.st_uid != os.geteuid():
            err_msg = f"refusing file not owned by current user: {safe_target}"
        elif st.st_size > limit:
            err_msg = f"file exceeds {limit} byte limit: {safe_target}"
        else:
            chunks: list[bytes] = []
            total = 0
            while True:
                to_read = min(_READ_CHUNK_BYTES, limit - total + 1)
                chunk = os.read(fd, to_read)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    err_msg = f"file exceeds {limit} byte limit while reading: {safe_target}"
                    break
                chunks.append(chunk)
            if err_msg is None:
                data = b"".join(chunks)
    except OSError as exc:
        err_msg = f"failed to read {safe_target} ({type(exc).__name__})"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    if err_msg is not None:
        raise StepError(EXIT_PREFLIGHT, err_msg)
    return data


def read_bounded_text(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_READ_BYTES,
    require_private: bool = False,
    allowed_root: str | os.PathLike[str] | None = None,
) -> str:
    """Read a UTF-8 regular file safely with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC and size bounds."""
    raw = read_bounded_bytes(
        path,
        max_bytes=max_bytes,
        require_private=require_private,
        allowed_root=allowed_root,
    )
    decode_failed = False
    text = ""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        decode_failed = True
    if decode_failed:
        raise StepError(EXIT_PREFLIGHT, f"input file is not valid UTF-8: {sanitize_diagnostic(str(path))}")
    return text


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"non-standard JSON constant rejected: {token}")


def _validate_json_shape(obj: Any, *, max_depth: int, max_nodes: int) -> None:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON node count limit exceeded")
        if depth > max_depth:
            raise ValueError("JSON nesting depth limit exceeded")
        if isinstance(current, dict):
            for k, v in current.items():
                if not isinstance(k, str):
                    raise ValueError("JSON object keys must be strings")
                stack.append((v, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))


def parse_json_strict(
    raw_text: str,
    *,
    max_bytes: int = MAX_READ_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    """Parse JSON strictly: reject NaN/Infinity, enforce byte/depth/node limits, detach errors."""
    limit = _validate_positive_int(max_bytes, label="max_bytes")
    depth_limit = _validate_positive_int(max_depth, label="max_depth")
    node_limit = _validate_positive_int(max_nodes, label="max_nodes")
    if not isinstance(raw_text, str):
        raise StepError(EXIT_USAGE, "JSON input must be text")
    enc_err: str | None = None
    byte_len = 0
    try:
        byte_len = len(raw_text.encode("utf-8"))
    except UnicodeEncodeError as exc:
        enc_err = type(exc).__name__
    if enc_err is not None:
        raise StepError(EXIT_USAGE, f"JSON input is not valid UTF-8 ({enc_err})")
    if byte_len > limit:
        raise StepError(EXIT_USAGE, f"JSON input exceeds {limit} byte limit")

    err_kind: str | None = None
    parsed: Any = None
    try:
        parsed = json.loads(raw_text, parse_constant=_reject_json_constant)
        _validate_json_shape(parsed, max_depth=depth_limit, max_nodes=node_limit)
    except (json.JSONDecodeError, ValueError, RecursionError, TypeError) as exc:
        err_kind = type(exc).__name__
    if err_kind is not None:
        raise StepError(EXIT_USAGE, f"invalid JSON payload ({err_kind})")
    return parsed


def load_json_private(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_READ_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    require_private: bool = True,
    expected_type: type[Any] | tuple[type[Any], ...] | None = dict,
    allowed_root: str | os.PathLike[str] | None = None,
) -> Any:
    """Safely read and strictly parse a private JSON file with root-type validation."""
    text = read_bounded_text(
        path,
        max_bytes=max_bytes,
        require_private=require_private,
        allowed_root=allowed_root,
    )
    doc = parse_json_strict(text, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)
    if expected_type is not None and not isinstance(doc, expected_type):
        raise StepError(EXIT_USAGE, f"JSON root has unexpected type ({type(doc).__name__})")
    return doc


def _run_bounded(
    argv: Sequence[str],
    *,
    input_bytes: bytes | None = None,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    max_stdout_bytes: int = MAX_BROKER_STDOUT_BYTES,
    capture_stdout: bool = True,
) -> tuple[int, bytes, str | None]:
    """Run subprocess with DEVNULL stdin (when non-interactive), bounded timeout and stdout cap.

    Returns (returncode, stdout_bytes, err_kind). Never raises with captured bytes attached.
    """
    deadline_sec = _validate_timeout(timeout)
    stdout_limit = _validate_positive_int(max_stdout_bytes, label="max_stdout_bytes")
    if input_bytes is not None and capture_stdout:
        raise StepError(EXIT_USAGE, "internal error: _run_bounded does not mix stdin payload and captured stdout")

    proc: subprocess.Popen[bytes] | None = None
    sel: selectors.BaseSelector | None = None
    stdout_chunks: list[bytes] = []
    stdout_total = 0
    err_kind: str | None = None
    rc = -1

    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL if input_bytes is None else subprocess.PIPE,
            stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if not capture_stdout:
            proc.communicate(input=input_bytes, timeout=deadline_sec)
            rc = proc.returncode
        else:
            stdout_pipe = proc.stdout
            if stdout_pipe is None:
                err_kind = "MissingStdoutPipe"
            else:
                out_fd = stdout_pipe.fileno()
                os.set_blocking(out_fd, False)
                sel = selectors.DefaultSelector()
                sel.register(out_fd, selectors.EVENT_READ)
                deadline = time.monotonic() + deadline_sec
                eof = False
                while not eof:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        err_kind = "TimeoutExpired"
                        break
                    events = sel.select(timeout=remaining)
                    if not events:
                        err_kind = "TimeoutExpired"
                        break
                    try:
                        to_read = min(_READ_CHUNK_BYTES, stdout_limit - stdout_total + 1)
                        chunk = os.read(out_fd, to_read)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        eof = True
                        break
                    stdout_total += len(chunk)
                    if stdout_total > stdout_limit:
                        err_kind = "OutputTooLarge"
                        break
                    stdout_chunks.append(chunk)
                if err_kind is None:
                    remaining = max(0.001, deadline - time.monotonic())
                    rc = proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        err_kind = "TimeoutExpired"
    except OSError as exc:
        err_kind = type(exc).__name__
    finally:
        if sel is not None:
            try:
                sel.close()
            except OSError:
                pass
        if proc is not None:
            if err_kind is not None or proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

    if err_kind is not None:
        return -1, b"", err_kind
    return rc, b"".join(stdout_chunks), None


def say(msg: str) -> None:
    print(msg, flush=True)


def die(code: int, msg: str, *, fix: str | None = None) -> NoReturn:
    print(f"{SCRIPT_NAME}: {sanitize_diagnostic(msg)}", file=sys.stderr, flush=True)
    if fix:
        print(f"  fix: {sanitize_diagnostic(fix)}", file=sys.stderr, flush=True)
    sys.exit(code)


def sha8(value: str) -> str:
    """Return a short non-secret SHA-256 fingerprint prefix (8 lowercase hex chars)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def _validate_secret_name(name: str) -> str:
    if not isinstance(name, str) or not _SECRET_NAME_RE.fullmatch(name):
        got = f"len={len(name)}" if isinstance(name, str) else "non-str"
        raise StepError(EXIT_USAGE, f"invalid secret name (expected [A-Z][A-Z0-9_]{{1,127}}, got {got})")
    return name


def validate_agent_id(agent_id: str) -> str:
    """Accept only canonical lowercase/standard UUID strings; reject options and whitespace."""
    if not isinstance(agent_id, str) or agent_id != agent_id.strip() or agent_id.startswith("-"):
        raise StepError(EXIT_USAGE, f"invalid Paseo agent id: {sanitize_diagnostic(repr(agent_id))}")
    invalid_uuid = False
    parsed: uuid.UUID | None = None
    try:
        parsed = uuid.UUID(agent_id)
    except ValueError:
        invalid_uuid = True
    if invalid_uuid or parsed is None:
        raise StepError(EXIT_USAGE, f"invalid Paseo agent id (not a UUID): {sanitize_diagnostic(repr(agent_id))}")
    if str(parsed) != agent_id.lower():
        raise StepError(EXIT_USAGE, f"non-canonical Paseo agent id: {sanitize_diagnostic(repr(agent_id))}")
    return str(parsed)


def _is_executable_regular_file(candidate: str) -> bool:
    if not candidate or candidate.startswith("-") or _has_unsafe_text(candidate):
        return False
    try:
        st = os.stat(candidate)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and os.access(candidate, os.X_OK)


def ss_cmd(override: str | None = None) -> str:
    """Resolve the trusted sudo-secretspec binary (caller PATH / override is trusted input)."""
    if override is not None:
        override_path = str(validate_path(override, label="secretspec binary"))
        candidates: list[str | None] = [override_path]
    else:
        candidates = [
            shutil.which("sudo-secretspec"),
            "/usr/local/bin/sudo-secretspec",
            "/opt/homebrew/bin/sudo-secretspec",
            "/run/current-system/sw/bin/sudo-secretspec",
        ]
    for candidate in candidates:
        if candidate and _is_executable_regular_file(candidate):
            return candidate
    raise StepError(
        EXIT_PREFLIGHT,
        "sudo-secretspec executable not found",
        fix="install sudo-secretspec or pass --secretspec-bin PATH",
    )


def _strip_single_trailing_newline(raw: bytes) -> bytes:
    """Strip at most one broker framing LF, preserving payload CR and whitespace."""
    if raw.endswith(b"\n"):
        return raw[:-1]
    return raw


def ss_get(
    name: str,
    reason: str,
    *,
    secretspec_bin: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_BROKER_STDOUT_BYTES,
) -> str:
    """Read one declared UTF-8 secret into memory (stdin /dev/null, stderr discarded, never echoed).

    `reason` and `secretspec_bin` are trusted non-secret inputs. Raises detached categorical
    StepError (no chained exception) so captured broker bytes never leak through __cause__/__context__.
    """
    _validate_secret_name(name)
    _validate_reason(reason)
    exe = ss_cmd(secretspec_bin)
    rc, stdout_raw, err_kind = _run_bounded(
        [exe, "get", name, "--reason", reason],
        timeout=timeout,
        max_stdout_bytes=max_bytes,
        capture_stdout=True,
    )
    if err_kind is not None:
        raise StepError(
            EXIT_PREFLIGHT,
            f"failed to read {name} via sudo-secretspec ({err_kind})",
            fix=f"verify sudo-secretspec health and that {name} is declared/set",
        )
    if rc != 0:
        raise StepError(
            EXIT_PREFLIGHT,
            f"sudo-secretspec get {name} exited {rc}",
            fix=f"declare and set {name} via sudo-secretspec add/set before re-running",
        )
    raw = _strip_single_trailing_newline(stdout_raw)
    decode_failed = False
    val = ""
    try:
        val = raw.decode("utf-8")
    except UnicodeDecodeError:
        decode_failed = True
    if decode_failed:
        raise StepError(
            EXIT_PREFLIGHT,
            f"{name} returned non-UTF-8 bytes from sudo-secretspec",
            fix=f"verify {name} is stored as valid UTF-8 text",
        )
    if not val:
        raise StepError(
            EXIT_PREFLIGHT,
            f"{name} is declared but empty in sudo-secretspec",
            fix=f"populate {name} via sudo-secretspec set {name} --reason ...",
        )
    return val


def _parse_declared_names(toml_text: str, profile: str) -> frozenset[str]:
    """Extract exact declared secret names for `profile` using a real TOML parser (fail-closed)."""
    if tomllib is None:
        raise StepError(
            EXIT_PREFLIGHT,
            "cannot parse sudo-secretspec declarations without a real TOML parser (Python 3.11+ tomllib or tomli)",
            fix="run under Python 3.11+ or install tomli (`uv run --with tomli ...`)",
        )
    if not isinstance(toml_text, str):
        raise ValueError("declarations payload must be text")
    if len(toml_text.encode("utf-8")) > MAX_BROKER_STDOUT_BYTES:
        raise ValueError("declarations payload exceeds size limit")
    doc = tomllib.loads(toml_text)
    if not isinstance(doc, dict):
        raise ValueError("declarations root must be a table")
    profiles = doc.get("profiles")
    if profiles is None:
        return frozenset()
    if not isinstance(profiles, dict):
        raise ValueError("declarations 'profiles' must be a table")
    prof_table = profiles.get(profile)
    if prof_table is None:
        return frozenset()
    if not isinstance(prof_table, dict):
        raise ValueError("declarations profile entry must be a table")
    return frozenset(k for k in prof_table.keys() if isinstance(k, str) and _SECRET_NAME_RE.fullmatch(k))


def ss_declared_names(
    reason: str,
    *,
    profile: str = "default",
    secretspec_bin: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_BROKER_STDOUT_BYTES,
) -> frozenset[str]:
    """Return the exact set of declared secret names for `profile` via `export-declarations` (names only).

    Match a declaration, never an error-message phrase: friendly prose changes across CLI
    versions, whereas `export-declarations` is structured data.
    """
    if not isinstance(profile, str) or not _PROFILE_NAME_RE.fullmatch(profile):
        raise StepError(EXIT_USAGE, "invalid sudo-secretspec profile name")
    _validate_reason(reason)
    exe = ss_cmd(secretspec_bin)
    rc, stdout_raw, err_kind = _run_bounded(
        [exe, "export-declarations", "--reason", reason],
        timeout=timeout,
        max_stdout_bytes=max_bytes,
        capture_stdout=True,
    )
    if err_kind is not None:
        raise StepError(
            EXIT_PREFLIGHT,
            f"failed to read vault declarations via sudo-secretspec ({err_kind})",
            fix="verify sudo-secretspec health and broker connectivity",
        )
    if rc != 0:
        raise StepError(
            EXIT_PREFLIGHT,
            f"sudo-secretspec export-declarations exited {rc}",
            fix="verify sudo-secretspec health and declarations store",
        )
    parse_err: str | None = None
    names: frozenset[str] = frozenset()
    try:
        text = stdout_raw.decode("utf-8")
        names = _parse_declared_names(text, profile)
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError) as exc:
        parse_err = type(exc).__name__
    if parse_err is not None:
        raise StepError(
            EXIT_PREFLIGHT,
            f"sudo-secretspec export-declarations returned unreadable TOML ({parse_err})",
            fix="verify sudo-secretspec declarations manifest syntax",
        )
    return names


def ss_assert_declared(
    name: str,
    reason: str,
    *,
    profile: str = "default",
    secretspec_bin: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SEC,
) -> None:
    """Fail preflight (EXIT_PREFLIGHT) if `name` is not an exact declared entry in `profile`.

    Call this for every write target BEFORE spending any one-shot human interaction (e.g. an
    OAuth consent code). Exact set membership avoids both error-phrase drift and substring
    false positives (`MY_NAME` vs `MY_NAME_SUFFIX`).
    """
    _validate_secret_name(name)
    declared = ss_declared_names(reason, profile=profile, secretspec_bin=secretspec_bin, timeout=timeout)
    if name not in declared:
        raise StepError(
            EXIT_PREFLIGHT,
            f"{name} is not declared in sudo-secretspec profile {profile!r}",
            fix=f'sudo-secretspec add {name} --optional --description "..." --reason "..."',
        )


def ss_set(
    name: str,
    value: str,
    reason: str,
    *,
    secretspec_bin: str | None = None,
    dry_run: bool = False,
    timeout: int = DEFAULT_TIMEOUT_SEC,
) -> None:
    """Store one UTF-8 secret via stdin only (never argv, never temp file, never echoed).

    Rejects values with leading/trailing whitespace or embedded NULs because sudo-secretspec's
    piped `set` trims outer whitespace and would otherwise store an altered credential.
    """
    _validate_secret_name(name)
    _validate_reason(reason)
    if not isinstance(value, str) or not value:
        raise StepError(EXIT_STORE, f"refusing to store empty value for {name}")
    if value != value.strip() or "\x00" in value:
        raise StepError(
            EXIT_USAGE,
            f"refusing to store {name}: leading/trailing whitespace or NUL would not round-trip via piped sudo-secretspec set",
        )
    enc_failed = False
    payload = b""
    try:
        payload = value.encode("utf-8")
    except UnicodeEncodeError:
        enc_failed = True
    if enc_failed:
        raise StepError(EXIT_USAGE, f"refusing to store {name}: value is not valid UTF-8")
    if dry_run:
        say(f"  [dry-run] vault: would store {name} ({len(value)} chars, sha8 {sha8(value)})")
        return
    exe = ss_cmd(secretspec_bin)
    rc, _, err_kind = _run_bounded(
        [exe, "set", name, "--reason", reason],
        input_bytes=payload,
        timeout=timeout,
        capture_stdout=False,
    )
    if err_kind is not None:
        raise StepError(
            EXIT_STORE,
            f"storing {name} via sudo-secretspec failed ({err_kind})",
        )
    if rc != 0:
        raise StepError(
            EXIT_STORE,
            f"sudo-secretspec set {name} exited {rc}",
            fix=f"ensure {name} is declared (`sudo-secretspec add {name} --optional ...`) and retry",
        )
    say(f"  vault: stored {name} ({len(value)} chars, sha8 {sha8(value)})")


def atomic_write_private(
    target: Path,
    content: str,
    *,
    mode: int = 0o600,
    dry_run: bool = False,
    allowed_root: str | os.PathLike[str] | None = None,
) -> None:
    """Atomically stage (O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC 0o600), fsync, replace, and fsync parent."""
    if isinstance(mode, bool) or not isinstance(mode, int) or mode <= 0 or (mode & ~0o700) != 0:
        shown = oct(mode) if isinstance(mode, int) and not isinstance(mode, bool) else repr(mode)
        raise StepError(
            EXIT_USAGE,
            f"atomic_write_private requires an owner-only mode (<=0o700), got {shown}",
        )
    validated_target = validate_path(target, label="target path", allowed_root=allowed_root, reject_dotdot=False)
    target_name = validated_target.name
    if not target_name or target_name in (".", ".."):
        raise StepError(EXIT_USAGE, "atomic_write_private target must name a file")
    enc_err: str | None = None
    encoded = b""
    try:
        encoded = content.encode("utf-8")
    except UnicodeEncodeError as exc:
        enc_err = type(exc).__name__
    if enc_err is not None:
        raise StepError(EXIT_STORE, f"atomic write to {sanitize_diagnostic(str(validated_target))} failed ({enc_err})")
    if dry_run:
        say(f"  [dry-run] would write {sanitize_diagnostic(str(validated_target))} ({len(encoded)} bytes, mode {oct(mode)})")
        return

    parent = validated_target.parent
    dir_fd = -1
    fd = -1
    tmp_name: str | None = None
    replaced = False
    err_msg: str | None = None
    safe_target = sanitize_diagnostic(str(validated_target))
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        dir_fd = os.open(parent, dir_flags)
        try:
            existing_st = os.lstat(target_name, dir_fd=dir_fd)
            if stat.S_ISLNK(existing_st.st_mode):
                err_msg = f"refusing to overwrite symlink target {safe_target}"
        except FileNotFoundError:
            pass
        if err_msg is None:
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            for _ in range(16):
                candidate_name = f".{target_name}.{secrets.token_hex(12)}.tmp"
                try:
                    fd = os.open(candidate_name, open_flags, 0o600, dir_fd=dir_fd)
                    tmp_name = candidate_name
                    break
                except FileExistsError:
                    continue
            if tmp_name is None or fd < 0:
                err_msg = f"atomic write to {safe_target} failed (unable to allocate unique temp file)"
            else:
                os.fchmod(fd, mode)
                with os.fdopen(fd, "wb") as fh:
                    fd = -1
                    fh.write(encoded)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                replaced = True
                os.fsync(dir_fd)
    except OSError as exc:
        err_msg = f"atomic write to {safe_target} failed ({type(exc).__name__})"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None and not replaced and dir_fd >= 0:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass
    if err_msg is not None:
        raise StepError(EXIT_STORE, err_msg)


def notify_agent(
    agent_id: str | None,
    message: str,
    *,
    paseo_bin: str | None = None,
    dry_run: bool = False,
    timeout: int = 15,
) -> bool:
    """Send a boring non-secret summary (state, lengths, sha8 only) to the owning Paseo agent."""
    if not agent_id:
        return False
    canonical_id = validate_agent_id(agent_id)
    clean_msg = sanitize_diagnostic(message)
    if not clean_msg or clean_msg.startswith("-"):
        clean_msg = f"{SCRIPT_NAME}: {clean_msg}"
    if dry_run:
        say(f"  [dry-run] notify {canonical_id}: {clean_msg}")
        return True
    if paseo_bin is not None:
        exe = str(validate_path(paseo_bin, label="paseo binary"))
    else:
        exe = shutil.which("paseo") or "/opt/homebrew/bin/paseo"
    if not _is_executable_regular_file(exe):
        say(f"  warning: paseo CLI not found ({sanitize_diagnostic(exe)}); skipped notification to {canonical_id}")
        return False
    rc, _, err_kind = _run_bounded(
        [exe, "send", "--json", "--no-wait", "--", canonical_id, clean_msg],
        timeout=timeout,
        capture_stdout=False,
    )
    if err_kind is not None:
        say(f"  warning: paseo send to {canonical_id} timed out or failed ({err_kind})")
        return False
    # Paseo returns 0 (delivered) or 5 (accepted and queued for delivery).
    if rc not in (0, 5):
        say(f"  warning: paseo send to {canonical_id} exited {rc}")
        return False
    say(f"  notify: queued summary to {canonical_id}")
    return True


def run_preflight(checks: Sequence[tuple[str, Callable[[], None]]]) -> None:
    """Run named preflight checks in order; fail closed with EXIT_PREFLIGHT on the first error."""
    say("[1/3] Preflight")
    if sys.version_info < (3, 9):
        raise StepError(EXIT_PREFLIGHT, f"requires Python 3.9+, found {sys.version.split()[0]}")
    for label, fn in checks:
        fn()
        say(f"  ok: {sanitize_diagnostic(label)}")


def report_measurements(measurements: Sequence[Measurement]) -> None:
    """Print every measured post-flight property and surface warnings loudly."""
    say("[3/3] Post-flight measurement")
    for item in measurements:
        say(f"  measured {sanitize_diagnostic(item.label)}: {sanitize_diagnostic(item.value)}")
        if item.warning:
            say(f"  WARNING ({sanitize_diagnostic(item.label)}): {sanitize_diagnostic(item.warning)}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=SCRIPT_NAME,
        description="Deterministic operator-runnable script template (skills/operator-script).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview side effects without mutating state.")
    parser.add_argument(
        "--notify-agent",
        default=None,
        help="Optional Paseo agent UUID to notify with a non-secret summary on completion.",
    )
    parser.add_argument("--secretspec-bin", default=None, help="Override path to sudo-secretspec binary.")
    parser.add_argument("--paseo-bin", default=None, help="Override path to paseo CLI binary.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        if args.notify_agent is not None:
            validate_agent_id(args.notify_agent)

        # 1. Preflight — replace with your script's concrete prerequisite checks.
        run_preflight(
            [
                ("python-version", lambda: None),
            ]
        )

        # 2. Execute — replace with your idempotent workflow steps.
        say("[2/3] Execute")
        if args.dry_run:
            say("  [dry-run] no-op template execution")
        else:
            say("  ok: template step complete")

        # 3. Measure — never assume exit 0 proves durability; report observed facts.
        measurements = [
            Measurement(label="mode", value="dry-run" if args.dry_run else "live"),
        ]
        report_measurements(measurements)

        summary = f"{SCRIPT_NAME}: ok ({', '.join(f'{m.label}={m.value}' for m in measurements)})"
        notify_agent(args.notify_agent, summary, paseo_bin=args.paseo_bin, dry_run=args.dry_run)
        say(f"VERDICT: {summary}")
        return EXIT_OK
    except StepError as exc:
        die(exc.code, str(exc), fix=exc.fix)
    except KeyboardInterrupt:
        die(EXIT_SIGINT, "cancelled by operator (SIGINT)")


if __name__ == "__main__":
    raise SystemExit(main())
