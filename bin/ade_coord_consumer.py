#!/usr/bin/env python3
"""Managed-consumer hop: retain only this consumer's credential and safe runtime env."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import json
import os
import re
import sys
from typing import NoReturn, TextIO
import unicodedata

ALLOWED_ENV: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "XDG_CONFIG_HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TMPDIR",
        "TMP",
        "TEMP",
        "ADE_NATS_URL",
        "ADE_NATS_TOKEN",
    }
)
TARGET_URL_ENV = "ADE_COORD_TARGET_URL"
NATS_URL_ENV = "ADE_NATS_URL"
NATS_TOKEN_ENV = "ADE_NATS_TOKEN"

REDACTION = "[REDACTED]"
DEFAULT_MAX_DIAG_CHARS = 512

# Terminal escape stripping (linear, disjoint prefixes before generic 2-byte / nF ESC).
_ANSI_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|\Z)"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x1b\x9c]*(?:\x1b\\|\x9c|\Z)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b(?:[ -/]+[0-~]|[@-~0-9=><\\])"
    r"|\x1b"
)

# Line-break control chars normalized to LF before multi-line secret redaction.
_LINEBREAK_RE = re.compile(r"\r\n|\r|[\x0b\x0c\x85\u2028\u2029]")

# Remaining C0/DEL/C1 controls (except \t and \n), Cf (incl. ZWSP, bidi, ALM),
# variation selectors, Unicode tags, Hangul/Mongolian fillers, and lone surrogates.
_UNICODE_CF_ZL_ZP = (
    r"\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2"
    r"\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f"
    r"\ufeff\ufff9-\ufffb"
    r"\U000110bd\U000110cd\U00013430-\U0001343f"
    r"\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    r"\U000e0000-\U000e007f"
)

_CTRL_HIDDEN_RE = re.compile(
    r"[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f"
    + _UNICODE_CF_ZL_ZP
    + r"\u034f\u115f\u1160\u17b4\u17b5\u3164\ufe00-\ufe0f\uffa0"
    r"\ud800-\udfff\U000e0100-\U000e01ef]"
)

_INVALID_ENV_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f" + _UNICODE_CF_ZL_ZP + r"\ud800-\udfff]"
)
_INVALID_SECRET_OR_URL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f" + _UNICODE_CF_ZL_ZP + r"\ud800-\udfff]"
)

# PEM private key blocks (raw or escaped newlines, including truncated blocks).
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
    r"[\s\S]*?"
    r"(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|\Z)"
)

# PuTTY PPK (full header raw or escaped, headerless escaped Private-Lines, and MAC/Hash-only).
_PPK_SEP = r"(?:\\r\\n|\\n|\\r|\n)+"
_PPK_LINE_VAL = r"(?:\\(?![rn])|[^\n\\])*"
_PPK_B64_LINE = r"(?:[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/=]*[0-9+/=][A-Za-z0-9+/=]*)"
_PPK_FIELD = r"(?:Encryption|Comment|Public-Lines|Key-Derivation|Argon2-[A-Za-z]+)"
_PPK_TRAILER_VAL = r"(?:[A-Za-z0-9-]{1,16}:)?(?:[0-9A-Fa-f]{8,}|[A-Za-z0-9+/=]{16,})"
_PPK_FULL_RE = re.compile(
    r"(?i)PuTTY-User-Key-File-\d+:"
    + _PPK_LINE_VAL
    + r"(?:" + _PPK_SEP + _PPK_FIELD + r":" + _PPK_LINE_VAL + r")*"
    + r"(?:" + _PPK_SEP + r"Private-Lines\s*:\s*\d+(?:" + _PPK_SEP + _PPK_B64_LINE + r")+)?"
    + r"(?:" + _PPK_SEP + r"Private-(?:MAC|Hash)\s*:\s*" + _PPK_TRAILER_VAL + r")?"
)
_PPK_HEADERLESS_RE = re.compile(
    r"(?i)Private-Lines\s*:\s*\d+(?:"
    + _PPK_SEP
    + _PPK_B64_LINE
    + r")+(?:"
    + _PPK_SEP
    + r"Private-(?:MAC|Hash)\s*:\s*"
    + _PPK_TRAILER_VAL
    + r")?"
)
_PPK_MAC_ONLY_RE = re.compile(
    r"(?i)Private-(?:MAC|Hash)\s*:\s*" + _PPK_TRAILER_VAL
)

# URI authority helpers (split linearly around @ / %40 / %2540 to guarantee O(N)).
_NON_CRED_SCHEMES: frozenset[str] = frozenset({"mailto", "tel", "urn", "data", "javascript", "about"})
_HOST_PORT_PATH_RE = re.compile(
    r"^(?:localhost|\[[^\]]+\]|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?::\d{1,5})?/"
)
_PCT_BYTE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_RED_SMUG_FIND_RE = re.compile(r"\[REDACTED\]")
_EMAIL_PROSE_CUES: frozenset[str] = frozenset({"contact", "email", "mailto"})
_RAW_DELIMS = frozenset(" \t\n\"'<>=,;()[]{}")
_RAW_CHAIN_BREAK = frozenset(" \t\n\"'<>,;()[]{}")
_ENC1_AT_SPLIT_RE = re.compile(r"(%40)", re.IGNORECASE)
_ENC2_AT_SPLIT_RE = re.compile(r"(%2540)", re.IGNORECASE)
_ENC1_SCHEME_RE = re.compile(r"%3a%2f%2f", re.IGNORECASE)
_ENC2_SCHEME_RE = re.compile(r"%253a%252f%252f", re.IGNORECASE)
_ENC1_DBL_SLASH_RE = re.compile(r"%2f%2f", re.IGNORECASE)
_ENC2_DBL_SLASH_RE = re.compile(r"%252f%252f", re.IGNORECASE)
_ENC_CHAIN_BREAK_RE = re.compile(
    r"\s|[\"'>,<;(){}\[\]]|%(?:25)?(?:20|0[ad]|22|27|26|3b|3c|3e)", re.IGNORECASE
)
_ENC1_DELIM_RE = re.compile(
    r"[\s\"'<>=,;(){}\[\]]|%(?:20|0[ad]|22|27|26|3b|3c|3e|3d|3f)|\+", re.IGNORECASE
)
_ENC2_DELIM_RE = re.compile(
    r"[\s\"'<>=,;(){}\[\]]|%25(?:20|0[ad]|22|27|26|3b|3c|3e|3d|3f)|\+", re.IGNORECASE
)
_ENC1_COLON_RE = re.compile(r"%3a", re.IGNORECASE)
_ENC2_COLON_RE = re.compile(r"%253a", re.IGNORECASE)
_ENC1_SLASH_RE = re.compile(r"%2f", re.IGNORECASE)
_ENC2_SLASH_RE = re.compile(r"%252f", re.IGNORECASE)
_ENC1_RED_SMUG_RE = re.compile(
    r"(?:\[REDACTED\]|%5bREDACTED%5d)(?:(?:%3a|%2f|%20|\+|\s)+(?:\[REDACTED\]|%5bREDACTED%5d))*(?:%3a|%2f|%20|\+|\s)+[^\s\"'<>]+\s*$",
    re.IGNORECASE,
)
_ENC2_RED_SMUG_RE = re.compile(
    r"(?:\[REDACTED\]|%255bREDACTED%255d)(?:(?:%253a|%252f|%2520|\+|\s)+(?:\[REDACTED\]|%255bREDACTED%255d))*(?:%253a|%252f|%2520|\+|\s)+[^\s\"'<>]+\s*$",
    re.IGNORECASE,
)

# Webhook URLs (no leading unbounded subdomain quantifier -> strictly O(N)).
_WH_SEP = r"(?:\\?/|%2[Ff]|%252[Ff])"
_WEBHOOK_RE = re.compile(
    r"(?i)"
    r"(discord(?:app)?\.com" + _WH_SEP + r"api"
    + r"(?:" + _WH_SEP + r"v\d+)?" + _WH_SEP + r"webhooks" + _WH_SEP + r")[0-9]{1,22}" + _WH_SEP + r"[A-Za-z0-9._-]+"
    r"|(hooks\.slack(?:-gov|-edge)?\.com" + _WH_SEP
    + r"(?:services|triggers|workflows)" + _WH_SEP + r")[A-Za-z0-9_-]+" + _WH_SEP + r"[A-Za-z0-9_-]+" + _WH_SEP + r"[A-Za-z0-9_-]+"
    r"|(webhook\.office\.com" + _WH_SEP + r"webhookb2" + _WH_SEP + r")[A-Za-z0-9@._-]+" + _WH_SEP + r"IncomingWebhook" + _WH_SEP + r"[A-Za-z0-9_-]+" + _WH_SEP + r"[A-Za-z0-9_-]+"
    r"|(\bbot)[0-9]{6,15}(?::|%3[Aa]|%253[Aa])[A-Za-z0-9_-]{25,}"
)

# HTTP headers (Authorization, Proxy-Authorization, Cookie, Set-Cookie, vendor/OVH auth headers).
_ENC_WS = r"(?:%2520|%20|%09|\+|[ \t])"
_ENC_COLON = r"(?:%253[Aa]|%3[Aa]|:)"
_ENC_EQ = r"(?:%253[Dd]|%3[Dd]|=)"
_ENC_STOP_LOOKAHEAD = r"(?!%25(?:26|3[Bb]|22|27|0[AaDd])|%(?:26|3[Bb]|22|27|0[AaDd]))"
_ENC_LINE_BODY = r"(?:%(?!25(?:26|0[AaDd])|26|0[AaDd])|[^\n&%])+"
_RAW_VAL_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"',;)\]}<>&\[])+"
_ENC_VAL_ATOM = (
    r"(?:\[REDACTED\]|\[(?!REDACTED\])|(?:" + _ENC_STOP_LOOKAHEAD + r"[^\s\"',;)\]}<>&\[]))+"
)
_AUTH_SCHEMES: frozenset[str] = frozenset(
    {"bearer", "basic", "digest", "token", "ntlm", "negotiate", "ovh", "apikey", "aws4-hmac-sha256"}
)

_COOKIE_JSON_RE = re.compile(
    r"(?i)([\"'](?:set-)?cookie[\"']\s*:\s*[\"'])((?:\\.|[^\"'\\\n])+)([\"'])"
)
_COOKIE_HDR_QUOTED_RE = re.compile(
    r"(?i)(?<=(?P<q>[\"']))"
    r"((?:set-)?cookie" + _ENC_WS + r"*" + _ENC_COLON + _ENC_WS + r"*)"
    r"((?:(?!%(?:25)?(?:26|0[AaDd]))[^\n&\"'])+)"
)
_COOKIE_HDR_RAW_RE = re.compile(
    r"(?i)(^|[\s(\[{<>]|%(?:25)?(?:20|22|27|0[ad]|3f|26))"
    r"((?:set-)?cookie" + _ENC_WS + r"*" + _ENC_COLON + _ENC_WS + r"*)"
    r"((?:%(?!25(?:26|0[AaDd])|26|0[AaDd])|[^\n&%])+)"
)
_AUTH_JSON_RE = re.compile(
    r"(?i)([\"'](?:proxy-)?authorization[\"']\s*:\s*[\"'])"
    r"((?:bearer|basic|digest|token|ntlm|negotiate|ovh|apikey)\s+)?"
    r"((?:\\.|[^\"'\\\n])+)"
    r"([\"'])"
)
_AUTH_DIGEST_HDR_RE = re.compile(
    r"(?i)((?:proxy-)?authorization" + _ENC_WS + r"*" + _ENC_COLON + _ENC_WS + r"*digest" + _ENC_WS + r"+)"
    r"(" + _ENC_LINE_BODY + r")"
)
_AUTH_SCHEME_HDR_RE = re.compile(
    r"(?i)((?:proxy-)?authorization" + _ENC_WS + r"*" + _ENC_COLON + _ENC_WS + r"*"
    r"(?:bearer|basic|token|ntlm|negotiate|ovh|apikey|aws4-hmac-sha256)" + _ENC_WS + r"+)"
    + r"(" + _ENC_VAL_ATOM + r")"
)
_BARE_DIGEST_RE = re.compile(
    r"(?i)\b(digest[ \t]+)(?=(?:username|realm|nonce|uri|qop|nc|cnonce|response|opaque|algorithm)\s*=)"
    r"((?:[A-Za-z0-9_-]+\s*=\s*(?:\"[^\n\"]*\"|'[^\n']*'|[^\s,\n;]+)(?:,\s*|\s+)?)+)"
)
_VENDOR_HDR_RE = re.compile(
    r"(?i)(^|[\s\"'(\[{<>]|%(?:25)?(?:20|22|27|0[ad]|3f|26))"
    r"((?:x-(?:api-key|auth-token|access-token|session-token|csrf-token|secret|"
    r"ovh-consumer|ovh-application|ovh-signature|gitlab-token|hub-signature(?:-256)?|"
    r"slack-signature|amz-security-token)|private-token)"
    + _ENC_WS + r"*" + _ENC_COLON + _ENC_WS + r"*)"
    + r"(" + _ENC_VAL_ATOM + r")"
)

# CLI flags (trailing value safe, never breaks `git push -u origin main`).
_CLI_FLAG_NAMES = (
    r"token|password|passwd|pass|passphrase|secret|api[-_]?key|apikey|"
    r"auth[-_]?token|access[-_]?token|refresh[-_]?token|id[-_]?token|"
    r"session[-_]?token|bearer[-_]?token|csrf[-_]?token|client[-_]?secret|"
    r"webhook[-_]?secret|signing[-_]?secret|private[-_]?key|credential|credentials|"
    r"cred|creds|nkey|seed|bearer|auth|authorization|cookie|set[-_]?cookie|"
    r"(?:ovh[-_])?(?:consumer[-_]?key|application[-_]?key|application[-_]?secret|app[-_]?secret)|"
    r"master[-_]?key|bot[-_]?token|jwt|pat"
)
_CLI_VAL_ATOM = r"(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"',;)\]}\[])+"
_CLI_FLAG_RE = re.compile(
    r"(?i)(--(?:" + _CLI_FLAG_NAMES + r"))"
    r"([= \t]+)"
    r"(\"[^\n\"]*\"|'[^\n']*'|(?!--[A-Za-z]|-[A-Za-z]{1,2}(?:[\s=]|$))" + _CLI_VAL_ATOM + r")"
)
_CLI_USERPASS_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(-[uU]|--(?:proxy-)?user)([= \t]*)"
    r"(\"[^\s\":\n]*:[^\n\"]*\"|'[^\s':\n]*:[^\n']*'"
    r"|(?:\[REDACTED\]|\[(?!REDACTED\])|[^\s\"':,;)\]}\[])*:[^\s\"',;)\]}]+)"
)
_DBL_SLASH_RED_PAIR_RE = re.compile(
    r"(//\[REDACTED\](?:[:/]+\[REDACTED\])+)([ \t]+)([^\s\"',;)\]}]+)"
)

# Key-value secrets (env vars, query params, OVH keys, signatures, JSON fields, enc1/enc2).
_KV_KEY_NAMES = (
    r"ovh_(?:application_key|app_key|application_secret|app_secret|consumer_key|client_secret|token|ak|as|ck)|"
    r"ovh(?:Consumer|Application|App)(?:Key|Secret)|"
    r"consumer(?:[-_]key|Key)|application(?:[-_](?:key|secret)|Key|Secret)|app(?:[-_](?:key|secret)|Key|Secret)|"
    r"x[-_]amz[-_](?:signature|security[-_]token|credential)|"
    r"x[-_]goog[-_](?:signature|credential)|"
    r"awsaccesskeyid|googleaccessid|"
    r"oauth[-_](?:signature|token[-_]secret|token)|"
    r"(?:auth|hmac)[-_]sig|hmac|signature|sig|"
    r"(?:api|access|secret|private|encryption|master|service|signing|webhook|client|session|auth|refresh|id|bearer|csrf|bot|nats)[-_]?"
    r"(?:key|token|secret)|"
    r"apikey|authtoken|accesstoken|refreshtoken|idtoken|clientsecret|privatekey|"
    r"ade_nats_token|nats_token|github_token|gh_token|gitlab_token|hf_token|openai_api_key|"
    r"anthropic_api_key|google_api_key|aws_secret_access_key|aws_session_token|slack_token|discord_token|"
    r"password|passwd|pwd|passphrase|pass|pw|secret|token|tok|nkey|seed|cred|creds|credential|credentials|"
    r"proxy-authorization|authorization|auth|set-cookie|cookie"
)
_KV_FAST_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])([\"']?(?:" + _KV_KEY_NAMES + r")[\"']?[ \t]*[=:][ \t]*)"
    r"(\"[^\n\"]*\"|'[^\n']*'|" + _RAW_VAL_ATOM + r")"
)
_KV_QUOTE_ENC = r"(?:%2522|%22|\\\"|\"|')"
_KV_ENC_RE = re.compile(
    r"(?i)(^|[\s\"'=(,;\[{<>]|%(?:25)?(?:20|22|27|26|3[bf]|0[ad])|\?)"
    r"(" + _KV_QUOTE_ENC + r"?(?:" + _KV_KEY_NAMES + r")" + _KV_QUOTE_ENC + r"?"
    + _ENC_WS + r"*(?:" + _ENC_EQ + r"|" + _ENC_COLON + r")" + _ENC_WS + r"*)"
    r"(\\\"[^\n]*?\\\"|\"[^\n\"]*\"|'[^\n']*'"
    r"|(?:%2522|%22)(?:(?!%2522|%22)[^\n])*(?:%2522|%22)"
    r"|(?:%2527|%27)(?:(?!%2527|%27)[^\n])*(?:%2527|%27)"
    r"|" + _ENC_VAL_ATOM + r")"
)

# Prose stopwords preserved after bare space-separated `Bearer <word>` / `token <word>`.
_PROSE_WORDS: frozenset[str] = frozenset(
    {
        "a", "an", "and", "absent", "accepted", "access", "account", "age", "already",
        "are", "as", "at", "attempt", "attempts", "auth", "authenticated", "authentication",
        "authorization", "available", "bad", "bare", "basic", "be", "bearer", "because",
        "been", "before", "being", "blank", "both", "budget", "but", "by", "cache", "can",
        "cannot", "changed", "check", "checks", "claim", "claims", "client", "complexity",
        "config", "configured", "conflict", "contact", "count", "credential", "credentials",
        "default", "denied", "digest", "disabled", "email", "empty", "enabled", "encoded",
        "encrypted", "entropy", "env", "error", "errors", "exchange", "exp", "expected",
        "expired", "expires", "expiry", "failed", "failure", "field", "file", "flow", "for",
        "format", "found", "from", "grant", "handler", "has", "hash", "have", "header",
        "headers", "http", "https", "id", "in", "incorrect", "invalid", "is", "it", "its",
        "key", "keys", "length", "limit", "limits", "locked", "login", "long", "mail",
        "mailto", "malformed", "manager", "match", "matched", "may", "method", "mismatch",
        "mismatched", "missing", "mode", "must", "name", "needed", "new", "no", "none", "not",
        "null", "of", "ok", "old", "omitted", "on", "only", "optional", "or", "pair", "param",
        "parameter", "pass", "passphrase", "passwd", "password", "path", "plaintext", "policy",
        "pool", "prefix", "present", "prompt", "provided", "pw", "pwd", "quota", "rate", "raw",
        "received", "redacted", "refresh", "rejected", "required", "reset", "revoked",
        "rotate", "rotated", "rotation", "salt", "scheme", "scope", "scopes", "secret", "seen",
        "set", "short", "should", "size", "slot", "state", "status", "store", "string",
        "strong", "succeeded", "success", "supported", "that", "the", "this", "timeout", "to",
        "tok", "token", "tokens", "too", "truncated", "ttl", "type", "unavailable", "unknown",
        "unset", "unsupported", "updated", "usage", "used", "user", "username", "using",
        "valid", "validation", "value", "var", "variable", "vault", "verification", "was",
        "weak", "were", "will", "with", "wrong",
    }
)
_BARE_BEARER_FAST_RE = re.compile(
    r"(?i)\b(bearer[ \t]+)(" + _RAW_VAL_ATOM + r")"
)
_BARE_BEARER_ENC_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(bearer" + _ENC_WS + r"+)(" + _ENC_VAL_ATOM + r")"
)
_BARE_TOKEN_RE = re.compile(
    r"(?i)\b(token[ \t]+)(\[REDACTED\]|[A-Za-z0-9+/=._-]{6,})"
)
_BARE_PROSE_PW_RE = re.compile(
    r"(?i)\b((?:password|passwd|pwd|passphrase|pw|secret)(?:[ \t]+(?:is|was))?[ \t]+"
    r"|pass[ \t]+(?:is|was)[ \t]+)"
    r"(\"[^\n\"]+\"|'[^\n']+'|\[REDACTED\]|[A-Za-z0-9+/=._!@#$%^&*:-]{4,})"
)
_BARE_PROSE_AUTH_RE = re.compile(
    r"(?i)\b((?:authorization|auth)"
    r"(?:[ \t]+(?:failed|rejected|denied|error|invalid|bad|mismatch))?"
    r"(?:[ \t]+(?:is|was|for|with|using))?[ \t]+)"
    r"(\"[^\n\"]+\"|'[^\n']+'|\[REDACTED\]|[A-Za-z0-9+/=._!@#$%^&*:-]{4,})"
)

# Standalone token signatures (OpenAI, Google, GitLab, HF, JWT, age, DER PKCS#8 >=80, etc.).
_JWT_DOT = r"(?:\.|%2[Ee]|%252[Ee])"
_STANDALONE_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-(?:ant|proj|svcacct|admin|or-v1)-[A-Za-z0-9_-]{16,}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|gl(?:pat|oas|dt|rt|cbt|soat|ffct|imt|agent)-[A-Za-z0-9._-]{16,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|xox[bparseco]-[0-9A-Za-z-]{16,}"
    r"|xapp-[0-9A-Za-z-]{16,}"
    r"|(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|S[AUO][A-Z2-7]{50,60}(?![A-Za-z0-9_])"
    r"|do[opr]_v1_[0-9a-f]{32,}"
    r"|SK[0-9a-fA-F]{32}(?![A-Za-z0-9_])"
    r"|(?i:age-secret-key-1)[A-Za-z0-9]{20,}"
    r"|eyJ[A-Za-z0-9_-]{6,}"
    + _JWT_DOT
    + r"[A-Za-z0-9_-]{6,}"
    + _JWT_DOT
    + r"[A-Za-z0-9_-]{6,}"
    + r"(?:"
    + _JWT_DOT
    + r"[A-Za-z0-9_-]{6,}"
    + _JWT_DOT
    + r"[A-Za-z0-9_-]{6,})?"
    + r"|eyJ[A-Za-z0-9_-]{6,}"
    + _JWT_DOT
    + r"eyJ[A-Za-z0-9_-]{6,}"
    + _JWT_DOT
    + r"|(?<![+/])(?:MII|MIG)[A-Za-z0-9+/=_-]{77,}"
    r"|(?<![+/])MC4CAQAw[A-Za-z0-9+/=_-]{40,}"
    r"|3082[0-9a-fA-F]{4}020100(?:30|02)[0-9a-fA-F]{64,}"
    r"|3081[0-9a-fA-F]{2}02010030[0-9a-fA-F]{66,}"
    r")"
)
_BARE_BASIC_RE = re.compile(
    r"(?i)\b(basic[ \t]+)([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=_-])"
)
_WS_COLLAPSE_RE = re.compile(r"\s+")
_TOKEN_PUNCT_HINT_RE = re.compile(r"[0-9_./+=-]")
_POST_RED_AT_SLASH_RE = re.compile(r"^([ \t]*)(?:/|\[REDACTED\]/)[^\s\"'<>,;()\[\]{}]*")


def _has_token_secret_hint(val: str) -> bool:
    if _TOKEN_PUNCT_HINT_RE.search(val) is not None:
        return True
    if val.isupper() or val.islower():
        return False
    return any(c.isupper() for c in val) and any(c.islower() for c in val)


def _last_delim_index(text: str, start: int, delims: frozenset[str]) -> int:
    for idx in range(len(text) - 1, start - 1, -1):
        if text[idx] in delims:
            return idx
    return start - 1


def _has_smuggled_slash_userinfo(userinfo: str) -> bool:
    if REDACTION in userinfo:
        return True
    if _PCT_BYTE_RE.search(userinfo):
        return True
    if not _HOST_PORT_PATH_RE.match(userinfo):
        return True
    return ":" in userinfo.split("/", 1)[1]


def _is_redacted_smuggle_userinfo(userinfo: str) -> bool:
    pos = userinfo.find(REDACTION)
    if pos == -1:
        return False
    prefix = userinfo[:pos]
    if "/" in prefix or any(ch.isspace() for ch in prefix):
        return False
    rest = userinfo[pos:]
    if "\n" in rest or any(ch in rest for ch in "\"'<>,;"):
        return False
    stripped = rest.strip()
    if stripped == REDACTION:
        return False
    tokens = stripped.split()
    if len(tokens) == 1:
        # e.g. `[REDACTED]/secret`, `[REDACTED]:secret`, or `[REDACTED]:[REDACTED]`
        return stripped != REDACTION
    if any(tok.lower().rstrip(":;,.") in _EMAIL_PROSE_CUES for tok in tokens):
        return False
    return True


def _maybe_collapse_scheme_red(cleaned: str, s_pos: int) -> str:
    if s_pos != -1 and REDACTION in cleaned[s_pos + 3 :]:
        after = cleaned[s_pos + 3 :]
        if not any(ch.isspace() for ch in after) and not any(ch in after for ch in "\"'<>"):
            return cleaned[: s_pos + 3] + REDACTION
    return cleaned


def _sanitize_raw_at_segment(seg: str, *, chained: bool) -> str:
    line_start = seg.rfind("\n") + 1
    s_pos = seg.rfind("://", line_start)
    if s_pos != -1:
        userinfo = seg[s_pos + 3 :]
        if userinfo == REDACTION:
            return seg
        if "\n" not in userinfo and not any(ch in userinfo for ch in "\"'<>"):
            if _is_redacted_smuggle_userinfo(userinfo):
                return seg[: s_pos + 3] + REDACTION
            if not any(ch.isspace() for ch in userinfo):
                if chained or "/" not in userinfo or _has_smuggled_slash_userinfo(userinfo):
                    return seg[: s_pos + 3] + REDACTION
        # Fall through after last slash so `https://a.com/user:pass@b.com` still gets caught.
        slash_after = seg.rfind("/")
        if slash_after > s_pos + 2:
            if not (chained or (":" in seg[slash_after + 1 :] and not _HOST_PORT_PATH_RE.match(userinfo))):
                cleaned = _sanitize_bare_at_tail(seg, max(line_start, slash_after + 1), chained=False)
                return _maybe_collapse_scheme_red(cleaned, s_pos)

    d_pos = seg.rfind("//", line_start)
    if d_pos != -1 and (
        d_pos == line_start or seg[d_pos - 1] in _RAW_DELIMS or seg[d_pos - 1] in "&?|"
    ):
        userinfo = seg[d_pos + 2 :]
        if userinfo == REDACTION:
            return seg
        if not any(ch in userinfo for ch in "\"'<>"):
            if _is_redacted_smuggle_userinfo(userinfo):
                return _maybe_collapse_scheme_red(seg[: d_pos + 2] + REDACTION, s_pos)
            if not any(ch.isspace() for ch in userinfo):
                if chained or "/" not in userinfo or _has_smuggled_slash_userinfo(userinfo):
                    return _maybe_collapse_scheme_red(seg[: d_pos + 2] + REDACTION, s_pos)

    return _maybe_collapse_scheme_red(_sanitize_bare_at_tail(seg, line_start, chained=chained), s_pos)


def _sanitize_bare_at_tail(seg: str, floor: int, *, chained: bool) -> str:
    if REDACTION in seg[floor:]:
        tail_floor = floor
        for ch in ("\"", "'", "<", ">", ";", ","):
            pos = seg.rfind(ch, tail_floor)
            if pos != -1:
                tail_floor = pos + 1
        smug = _RED_SMUG_FIND_RE.search(seg, tail_floor)
        if (
            smug is not None
            and (
                smug.start() == floor
                or smug.start() == tail_floor
                or seg[smug.start() - 1] in _RAW_DELIMS
                or seg[smug.start() - 1] in ":/"
            )
            and _is_redacted_smuggle_userinfo(seg[smug.start() :])
        ):
            return seg[: smug.start()] + REDACTION

    delim = _last_delim_index(seg, floor, _RAW_DELIMS)
    bare = seg[delim + 1 :]
    if not bare or bare == REDACTION:
        return seg
    if chained:
        return seg[: delim + 1] + REDACTION
    if ":" in bare:
        head, rest = bare.split(":", 1)
        if head.lower() in _NON_CRED_SCHEMES and ":" not in rest and "/" not in rest:
            return seg
        return seg[: delim + 1] + REDACTION
    if "/" in bare:
        return seg[: delim + 1] + REDACTION
    if "%" in bare and _PCT_BYTE_RE.search(bare):
        lower_bare = bare.lower()
        if "%2f" in lower_bare or "%3a" in lower_bare or "%40" in lower_bare or "%2540" in lower_bare:
            return seg[: delim + 1] + REDACTION
    return seg


def _redact_post_redacted_at_tail(tail: str) -> str:
    match = _POST_RED_AT_SLASH_RE.match(tail)
    if match is None:
        return tail
    return match.group(1) + REDACTION + tail[match.end() :]


def _redact_raw_at(text: str) -> str:
    if "@" not in text:
        return text
    parts = text.split("@")
    out: list[str] = []
    i = 0
    last = len(parts) - 1
    prev_red = False
    while i < last:
        seg = parts[i]
        seg_is_red = seg.rstrip().endswith(REDACTION)
        end = i
        while end < last - 1:
            mid = parts[end + 1]
            if any(ch in _RAW_CHAIN_BREAK for ch in mid):
                stripped_mid = mid.strip(" \t")
                no_other_break = not any(ch in _RAW_CHAIN_BREAK for ch in stripped_mid)
                if not (
                    no_other_break
                    and stripped_mid
                    and (seg_is_red or stripped_mid.startswith("/"))
                ):
                    break
            end += 1
        chained = end > i
        cleaned = _sanitize_raw_at_segment(seg, chained=chained)
        prev_red = cleaned.rstrip().endswith(REDACTION)
        out.append(cleaned)
        out.append("@")
        i = end + 1
    tail = parts[last]
    if prev_red:
        tail = _redact_post_redacted_at_tail(tail)
    out.append(tail)
    return "".join(out)


def _last_match_end(pattern: re.Pattern[str], text: str, start: int) -> int:
    end = start
    for match in pattern.finditer(text, start):
        end = match.end()
    return end


def _last_match(pattern: re.Pattern[str], text: str, start: int) -> re.Match[str] | None:
    found: re.Match[str] | None = None
    for match in pattern.finditer(text, start):
        found = match
    return found


def _redact_encoded_at(
    text: str,
    *,
    at_split_re: re.Pattern[str],
    scheme_re: re.Pattern[str],
    dbl_slash_re: re.Pattern[str],
    delim_re: re.Pattern[str],
    chain_break_re: re.Pattern[str],
    colon_re: re.Pattern[str],
    slash_re: re.Pattern[str],
    smug_re: re.Pattern[str],
) -> str:
    tokens = at_split_re.split(text)
    if len(tokens) == 1:
        return text
    out: list[str] = []
    i = 0
    num_ats = len(tokens) // 2
    while i < num_ats:
        seg = tokens[2 * i]
        at_tok = tokens[2 * i + 1]
        end = i
        while end < num_ats - 1:
            mid = tokens[2 * (end + 1)]
            if not mid or chain_break_re.search(mid):
                break
            end += 1
        chained = end > i
        out.append(
            _sanitize_encoded_at_segment(
                seg,
                chained=chained,
                scheme_re=scheme_re,
                dbl_slash_re=dbl_slash_re,
                delim_re=delim_re,
                colon_re=colon_re,
                slash_re=slash_re,
                smug_re=smug_re,
            )
        )
        out.append(at_tok)
        i = end + 1
    out.append(tokens[2 * num_ats])
    return "".join(out)


def _sanitize_encoded_at_segment(
    seg: str,
    *,
    chained: bool,
    scheme_re: re.Pattern[str],
    dbl_slash_re: re.Pattern[str],
    delim_re: re.Pattern[str],
    colon_re: re.Pattern[str],
    slash_re: re.Pattern[str],
    smug_re: re.Pattern[str],
) -> str:
    line_start = seg.rfind("\n") + 1
    s_match = _last_match(scheme_re, seg, line_start)
    if s_match is not None:
        userinfo = seg[s_match.end() :]
        if userinfo == REDACTION:
            return seg
        if userinfo and not any(ch in userinfo for ch in "\n\"'<>"):
            return seg[: s_match.end()] + REDACTION

    d_match = _last_match(dbl_slash_re, seg, line_start)
    if d_match is not None:
        before = seg[max(line_start, d_match.start() - 5) : d_match.start()]
        before_ok = d_match.start() == line_start or bool(
            delim_re.match(before[-1:]) or delim_re.search(before[-5:])
        )
        if before_ok:
            userinfo = seg[d_match.end() :]
            if userinfo == REDACTION:
                return seg
            if userinfo and not any(ch in userinfo for ch in "\n\"'<>"):
                return seg[: d_match.end()] + REDACTION

    if "REDACTED" in seg[line_start:]:
        smug = smug_re.search(seg, line_start)
        if smug is not None:
            return seg[: smug.start()] + REDACTION

    tail_start = _last_match_end(delim_re, seg, line_start)
    bare = seg[tail_start:]
    if not bare or bare == REDACTION:
        return seg
    if chained:
        return seg[:tail_start] + REDACTION
    if colon_re.search(bare) or ":" in bare:
        return seg[:tail_start] + REDACTION
    if "/" in bare or "@" in bare:
        return seg[:tail_start] + REDACTION
    lower_bare = bare.lower()
    if "%40" in lower_bare or "%2540" in lower_bare:
        return seg[:tail_start] + REDACTION
    if slash_re.search(bare) and _PCT_BYTE_RE.search(bare):
        return seg[:tail_start] + REDACTION
    return seg


def _redact_uri_userinfo(text: str) -> str:
    if "@" in text:
        text = _redact_raw_at(text)
    if "%" in text:
        lower = text.lower()
        if "%40" in lower:
            text = _redact_encoded_at(
                text,
                at_split_re=_ENC1_AT_SPLIT_RE,
                scheme_re=_ENC1_SCHEME_RE,
                dbl_slash_re=_ENC1_DBL_SLASH_RE,
                delim_re=_ENC1_DELIM_RE,
                chain_break_re=_ENC_CHAIN_BREAK_RE,
                colon_re=_ENC1_COLON_RE,
                slash_re=_ENC1_SLASH_RE,
                smug_re=_ENC1_RED_SMUG_RE,
            )
        if "%2540" in lower:
            text = _redact_encoded_at(
                text,
                at_split_re=_ENC2_AT_SPLIT_RE,
                scheme_re=_ENC2_SCHEME_RE,
                dbl_slash_re=_ENC2_DBL_SLASH_RE,
                delim_re=_ENC2_DELIM_RE,
                chain_break_re=_ENC_CHAIN_BREAK_RE,
                colon_re=_ENC2_COLON_RE,
                slash_re=_ENC2_SLASH_RE,
                smug_re=_ENC2_RED_SMUG_RE,
            )
    return text


def _replace_quoted_or_raw(value: str) -> str:
    if value == REDACTION:
        return REDACTION
    for quote in ('\\"', '"', "'", "%2522", "%22", "%2527", "%27"):
        qlen = len(quote)
        if len(value) >= 2 * qlen and value.lower().startswith(quote.lower()) and value.lower().endswith(quote.lower()):
            return value[:qlen] + REDACTION + value[-qlen:]
    return REDACTION


def _webhook_sub(match: re.Match[str]) -> str:
    for group in match.groups():
        if group is not None:
            return group + REDACTION
    return REDACTION


def _cookie_json_sub(match: re.Match[str]) -> str:
    return match.group(1) + REDACTION + match.group(3)


def _cookie_hdr_raw_sub(match: re.Match[str]) -> str:
    return match.group(1) + match.group(2) + _replace_quoted_or_raw(match.group(3))


def _cookie_hdr_quoted_sub(match: re.Match[str]) -> str:
    return match.group(2) + REDACTION


def _auth_json_sub(match: re.Match[str]) -> str:
    return match.group(1) + (match.group(2) or "") + REDACTION + match.group(4)


def _vendor_hdr_sub(match: re.Match[str]) -> str:
    return match.group(1) + match.group(2) + _replace_quoted_or_raw(match.group(3))


def _replace_cli_val(value: str) -> str:
    if value == REDACTION:
        return REDACTION
    for quote in ('\\"', '"', "'", "%2522", "%22", "%2527", "%27"):
        qlen = len(quote)
        if len(value) >= 2 * qlen and value.lower().startswith(quote.lower()) and value.lower().endswith(quote.lower()):
            return value[:qlen] + REDACTION + value[-qlen:]
    stripped = value.rstrip(".")
    if stripped and len(stripped) < len(value):
        return REDACTION + value[len(stripped) :]
    return REDACTION


def _cli_sub(match: re.Match[str]) -> str:
    return match.group(1) + match.group(2) + _replace_cli_val(match.group(3))


def _cli_up_sub(match: re.Match[str]) -> str:
    return match.group(1) + match.group(2) + _replace_cli_val(match.group(3))


def _dbl_slash_red_pair_sub(match: re.Match[str]) -> str:
    tok = match.group(3)
    if tok.startswith("-") or "://" in tok or tok.lower().rstrip(".") in _PROSE_WORDS:
        return match.group(0)
    stripped = tok.rstrip(".")
    trailing = tok[len(stripped) :] if stripped else ""
    return "//[REDACTED]" + trailing


def _is_auth_scheme_prefix(key_part: str, value: str, end_pos: int, full: str) -> bool:
    key_clean = re.sub(r"[^a-z-]", "", key_part.lower())
    if key_clean not in ("authorization", "proxy-authorization", "auth"):
        return False
    return value.lower() in _AUTH_SCHEMES and end_pos < len(full) and full[end_pos] == " "


def _is_auth_colon_prose(key_part: str, value: str) -> bool:
    if ":" not in key_part:
        return False
    key_clean = re.sub(r"[^a-z-]", "", key_part.lower())
    return key_clean == "auth" and value.lower() in _PROSE_WORDS


def _kv_fast_sub(match: re.Match[str]) -> str:
    key_part, val = match.group(1), match.group(2)
    if _is_auth_scheme_prefix(key_part, val, match.end(), match.string):
        return match.group(0)
    if _is_auth_colon_prose(key_part, val):
        return match.group(0)
    return key_part + _replace_quoted_or_raw(val)


def _kv_enc_sub(match: re.Match[str]) -> str:
    lead, key_part, val = match.group(1), match.group(2), match.group(3)
    if _is_auth_scheme_prefix(key_part, val, match.end(), match.string):
        return match.group(0)
    if _is_auth_colon_prose(key_part, val):
        return match.group(0)
    return lead + key_part + _replace_quoted_or_raw(val)


def _bare_bearer_sub(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val == REDACTION or val.lower() in _PROSE_WORDS:
        return match.group(0)
    if val.isascii() and val.isalpha() and val.islower() and len(val) < 12:
        return match.group(0)
    return prefix + REDACTION


def _bare_token_sub(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val == REDACTION or val.lower() in _PROSE_WORDS:
        return match.group(0)
    if _has_token_secret_hint(val) or len(val) >= 16:
        return prefix + REDACTION
    return match.group(0)


def _bare_basic_sub(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val.lower() in _PROSE_WORDS:
        return match.group(0)
    if _has_token_secret_hint(val):
        return prefix + REDACTION
    return match.group(0)


def _bare_prose_pw_sub(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val == REDACTION:
        return match.group(0)
    if len(val) >= 2 and val[0] in ("\"", "'") and val[-1] == val[0]:
        return prefix + _replace_quoted_or_raw(val)
    core = val.rstrip(".")
    trailing = val[len(core) :] if core else ""
    if core == REDACTION or core.lower() in _PROSE_WORDS:
        return match.group(0)
    lower_prefix = prefix.lower()
    if " is " in lower_prefix or " was " in lower_prefix or _has_token_secret_hint(core) or len(core) >= 10:
        return prefix + REDACTION + trailing
    return match.group(0)


def _bare_prose_auth_sub(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val == REDACTION:
        return match.group(0)
    if len(val) >= 2 and val[0] in ("\"", "'") and val[-1] == val[0]:
        return prefix + _replace_quoted_or_raw(val)
    core = val.rstrip(".")
    trailing = val[len(core) :] if core else ""
    if core == REDACTION or core.lower() in _PROSE_WORDS:
        return match.group(0)
    if _has_token_secret_hint(core) or len(core) >= 12:
        return prefix + REDACTION + trailing
    return match.group(0)


def sanitize_diagnostic(raw: object, max_len: int | None = None) -> str:
    """Redact credentials/URIs/keys and strip terminal escapes in linear O(N) time."""
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    elif isinstance(raw, str):
        text = raw
    else:
        text = str(raw)
    if not text:
        return ""

    is_ascii = text.isascii()
    if not is_ascii or "\x1b" in text:
        if "\x1b" in text or "\x9b" in text or "\x9d" in text or "\x90" in text or "\x98" in text or "\x9e" in text or "\x9f" in text:
            text = _ANSI_RE.sub("", text)
    if not is_ascii or "\r" in text or "\x0b" in text or "\x0c" in text:
        text = _LINEBREAK_RE.sub("\n", text)
    text = _CTRL_HIDDEN_RE.sub("", text)

    if "PRIVATE KEY" in text:
        text = _PEM_RE.sub(REDACTION, text)
    lower = text.lower()
    if "putty-user-key-file-" in lower:
        text = _PPK_FULL_RE.sub(REDACTION, text)
        lower = text.lower()
    if "private-lines" in lower:
        text = _PPK_HEADERLESS_RE.sub(REDACTION, text)
        lower = text.lower()
    if "private-mac" in lower or "private-hash" in lower:
        text = _PPK_MAC_ONLY_RE.sub(REDACTION, text)
        lower = text.lower()

    if "@" in text or "%" in text:
        updated = _redact_uri_userinfo(text)
        if updated is not text and updated != text:
            text = updated
            lower = text.lower()
    if "//[REDACTED]" in text:
        updated = _DBL_SLASH_RED_PAIR_RE.sub(_dbl_slash_red_pair_sub, text)
        if updated != text:
            text = updated
            lower = text.lower()
    has_pct = "%" in text

    if "discord" in lower or "slack" in lower or "webhook.office.com" in lower or "bot" in lower:
        updated = _WEBHOOK_RE.sub(_webhook_sub, text)
        if updated != text:
            text = updated
            lower = text.lower()

    if "authorization" in lower:
        text = _AUTH_JSON_RE.sub(_auth_json_sub, text)
        text = _AUTH_DIGEST_HDR_RE.sub(lambda m: m.group(1) + REDACTION, text)
        text = _AUTH_SCHEME_HDR_RE.sub(lambda m: m.group(1) + REDACTION, text)
    if "cookie" in lower:
        text = _COOKIE_JSON_RE.sub(_cookie_json_sub, text)
        text = _COOKIE_HDR_QUOTED_RE.sub(_cookie_hdr_quoted_sub, text)
        text = _COOKIE_HDR_RAW_RE.sub(_cookie_hdr_raw_sub, text)
    if "digest" in lower:
        text = _BARE_DIGEST_RE.sub(lambda m: m.group(1) + REDACTION, text)
    if "x-" in lower or "private-token" in lower:
        text = _VENDOR_HDR_RE.sub(_vendor_hdr_sub, text)

    if "-u" in lower or "--user" in lower or "--proxy-user" in lower:
        text = _CLI_USERPASS_RE.sub(_cli_up_sub, text)
    if "--" in text:
        text = _CLI_FLAG_RE.sub(_cli_sub, text)

    if has_pct or '\\"' in text:
        text = _KV_ENC_RE.sub(_kv_enc_sub, text)
    elif "=" in text or ":" in text:
        text = _KV_FAST_RE.sub(_kv_fast_sub, text)

    if "bearer" in lower:
        if has_pct:
            text = _BARE_BEARER_ENC_RE.sub(_bare_bearer_sub, text)
        else:
            text = _BARE_BEARER_FAST_RE.sub(_bare_bearer_sub, text)
    if "token" in lower:
        text = _BARE_TOKEN_RE.sub(_bare_token_sub, text)
    if "basic" in lower:
        text = _BARE_BASIC_RE.sub(_bare_basic_sub, text)
    if "pass" in lower or "pwd" in lower or "pw" in lower or "secret" in lower:
        text = _BARE_PROSE_PW_RE.sub(_bare_prose_pw_sub, text)
    if "auth" in lower:
        text = _BARE_PROSE_AUTH_RE.sub(_bare_prose_auth_sub, text)

    text = _STANDALONE_TOKEN_RE.sub(REDACTION, text)

    if "\n" in text or "\t" in text or "  " in text or (text and (text[0].isspace() or text[-1].isspace())):
        text = _WS_COLLAPSE_RE.sub(" ", text).strip()
    if max_len is not None and len(text) > max_len:
        if max_len <= 3:
            return text[:max_len]
        return text[: max_len - 3] + "..."
    return text


_INVALID_UNICODE_CATS: frozenset[str] = frozenset({"Cf", "Zl", "Zp"})


def _has_invalid_env_char(value: str) -> bool:
    if _INVALID_ENV_CHAR_RE.search(value) is not None:
        return True
    if value.isascii():
        return False
    return any(unicodedata.category(ch) in _INVALID_UNICODE_CATS for ch in value)


def _has_invalid_secret_or_url_char(value: str) -> bool:
    if _INVALID_SECRET_OR_URL_RE.search(value) is not None:
        return True
    if value.isascii():
        return False
    return any(unicodedata.category(ch) in _INVALID_UNICODE_CATS for ch in value)


def _is_valid_token(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and not _has_invalid_secret_or_url_char(value)
    )


def _validate_url(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if _has_invalid_secret_or_url_char(value) or any(ch.isspace() for ch in value):
        raise ValueError(f"{name} must not contain NUL, control characters, or whitespace")
    return value


def build_env(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return the filtered, validated child environment for the managed consumer."""
    src: Mapping[str, object] = os.environ if environ is None else environ
    env: dict[str, str] = {}
    for key in ALLOWED_ENV:
        if key not in src or key in (NATS_TOKEN_ENV, NATS_URL_ENV):
            continue
        value = src[key]
        if isinstance(value, str) and not _has_invalid_env_char(value):
            env[key] = value

    token = src.get(NATS_TOKEN_ENV)
    if _is_valid_token(token) and isinstance(token, str):
        env[NATS_TOKEN_ENV] = token

    raw_url = src.get(NATS_URL_ENV)
    validated_url: str | None = None
    if raw_url is not None and raw_url != "":
        validated_url = _validate_url(NATS_URL_ENV, raw_url)

    raw_target = src.get(TARGET_URL_ENV)
    validated_target: str | None = None
    if raw_target is not None and raw_target != "":
        validated_target = _validate_url(TARGET_URL_ENV, raw_target)

    if validated_target is not None:
        env[NATS_URL_ENV] = validated_target
    elif validated_url is not None:
        env[NATS_URL_ENV] = validated_url

    return env


def _emit_json_error(
    stream: TextIO,
    code: str,
    message: str | None = None,
) -> None:
    error: dict[str, str] = {"code": code}
    if message is not None:
        error["message"] = message
    stream.write(json.dumps({"ok": False, "error": error}, allow_nan=False) + "\n")


def _validate_argv(argv: object) -> list[str] | None:
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence):
        return None
    cmd = list(argv)
    if not cmd:
        return None
    first = cmd[0]
    if not isinstance(first, str) or not first.strip() or _has_invalid_env_char(first):
        return None
    for arg in cmd:
        if not isinstance(arg, str) or "\x00" in arg or any(0xD800 <= ord(ch) <= 0xDFFF for ch in arg):
            return None
    return cmd


def _scrub_known_values(message: str, secrets: Sequence[str]) -> str:
    for secret in secrets:
        if len(secret) >= 4 and secret in message:
            message = message.replace(secret, REDACTION)
    return message


def main(
    argv: Sequence[str] | None = None,
    environ: Mapping[str, str] | None = None,
    exec_fn: Callable[[str, list[str], dict[str, str]], NoReturn] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Validate inputs, build the minimal env, and exec the target command."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    src_env = os.environ if environ is None else environ
    cmd_in = sys.argv[1:] if argv is None else argv
    runner = os.execvpe if exec_fn is None else exec_fn

    try:
        env = build_env(src_env)
    except ValueError as exc:
        _emit_json_error(out, "INVALID_NATS_URL", sanitize_diagnostic(str(exc), max_len=DEFAULT_MAX_DIAG_CHARS))
        return 1

    if not env.get(NATS_TOKEN_ENV):
        _emit_json_error(out, "MANAGED_CREDENTIAL_MISSING")
        return 1

    cmd = _validate_argv(cmd_in)
    if cmd is None:
        err.write("error: invalid command arguments\n")
        return 2

    known_secrets = [
        val
        for val in (
            env.get(NATS_TOKEN_ENV, ""),
            env.get(NATS_URL_ENV, ""),
            src_env.get(TARGET_URL_ENV, "") if isinstance(src_env.get(TARGET_URL_ENV), str) else "",
        )
        if val
    ]

    try:
        runner(cmd[0], cmd, env)
    except FileNotFoundError as exc:
        raw_msg = exc.strerror if exc.strerror else f"{type(exc).__name__}: {exc}"
        msg = sanitize_diagnostic(_scrub_known_values(raw_msg, known_secrets), max_len=DEFAULT_MAX_DIAG_CHARS)
        _emit_json_error(out, "EXEC_FAILED", msg)
        return 127
    except PermissionError as exc:
        raw_msg = exc.strerror if exc.strerror else f"{type(exc).__name__}: {exc}"
        msg = sanitize_diagnostic(_scrub_known_values(raw_msg, known_secrets), max_len=DEFAULT_MAX_DIAG_CHARS)
        _emit_json_error(out, "EXEC_FAILED", msg)
        return 126
    except (OSError, ValueError) as exc:
        raw_msg = exc.strerror if isinstance(exc, OSError) and exc.strerror else f"{type(exc).__name__}: {exc}"
        msg = sanitize_diagnostic(_scrub_known_values(raw_msg, known_secrets), max_len=DEFAULT_MAX_DIAG_CHARS)
        _emit_json_error(out, "EXEC_FAILED", msg)
        return 126
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
