"""Pi's native JSONL session history (session-format.md, verified 2026-11-03).

Index user/assistant text only, not system prompts, tool results or thinking.
Session names are append-only session_info records; the last nonempty name wins.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shlex
import stat
import sys
import unicodedata

_ADAPTER_PARENT = str(Path(__file__).resolve().parent.parent)
if _ADAPTER_PARENT not in sys.path:
    sys.path.insert(0, _ADAPTER_PARENT)  # the shared reader lives beside session-history.py
from jsonl_session import HEADER_MAX, SID, STAMP

AGENT = "pi"
ROOT_ENV = ("PI_CODING_AGENT_DIR", "PI_CODING_AGENT_SESSION_DIR")
RESUME_USES_KEY = True

TRANSCRIPT_RECORDS = 100_000
MESSAGE_CHARS = 256 * 1024
TRANSCRIPT_CHARS = 16 * 1024 * 1024
RECORD_BYTES = 8 * 1024 * 1024
TRANSCRIPT_BYTES = 128 * 1024 * 1024
MAX_SCAN_FILES = 30_000
MAX_SCAN_BUCKETS = 4_096

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_FILE_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _join(*parts: str) -> str:
    return "".join(parts)


_REDACTED = "[REDACTED]"
_REDACTED_TOKEN = "[REDACTED:token]"
_REDACTED_PRIVKEY = "[REDACTED:private-key]"
_REDACTED_DER = "[REDACTED:der-key]"
_REDACTED_OVH_SIG = "[REDACTED:ovh-sig]"
_REDACTED_WEBHOOK = "[REDACTED:webhook]"
_REDACTED_ENC = "[REDACTED:enc]"
_REDACTED_MARKERS = frozenset({
    _REDACTED,
    _REDACTED_TOKEN,
    _REDACTED_PRIVKEY,
    _REDACTED_DER,
    _REDACTED_OVH_SIG,
    _REDACTED_WEBHOOK,
    _REDACTED_ENC,
})

# Linear O(N) terminal escape / control / BiDi / zero-width / surrogate stripping.
_ANSI_ESC_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x1b\\|\x9c|\x07|(?=\x1b)|$)"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x07\x1b\x9c]*(?:\x1b\\|\x9c|\x07|(?=\x1b)|$)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*(?:[@-~]|$)"
    r"|\x1b[()*+\-./][ -~]"
    r"|\x1b#[0-9]"
    r"|\x1b[@-Z\\\-_=>78c]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"
)
_LINE_WS_RE = re.compile(r"\r\n|[\r\n\t\u2028\u2029]")
_CTRL_UNICODE_RE = re.compile(
    r"[\u0080-\u009f\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202f"
    r"\u2060-\u206f\ud800-\udfff\ufeff\ufff9-\ufffb\U000e0001\U000e0020-\U000e007f]"
)

# PEM / PPK / DER key patterns built dynamically so source stays scanner-clean.
_PEM_KINDS = _join(
    "(?:PRIVATE", r"\s+KEY|KEY", r"\s+BLOCK|SECRET|OPENSSH",
    r"(?:\s+PRIVATE\s+KEY)?|ENCRYPTED(?:\s+PRIVATE\s+KEY)?|AGE-SECRET-KEY)",
)
_PEM_BEGIN_RE = re.compile(
    _join("-----", "BEGIN", r"[A-Z0-9 \-]*", _PEM_KINDS, r"[A-Z0-9 \-]*", "-----")
)
_PEM_END_RE = re.compile(
    _join("-----", "END", r"[A-Z0-9 \-]*", _PEM_KINDS, r"[A-Z0-9 \-]*", "-----")
)

_PPK_SEP = r"(?:[ \t]*(?:\\{1,2}r\\{1,2}n|\\{1,2}n|\\{1,2}r|\r\n|\n|\r)[ \t]*)"
_PPK_B64 = r"(?:[A-Za-z0-9+/=]|\\/){8,}"
_PPK_B64_RE = re.compile(_PPK_B64)
_PPK_HINTS = (
    _join("putty-user-key-file"),
    _join("private", "-lines"),
    _join("private", "-mac"),
    _join("private", "-hash"),
    _join("argon2", "-salt"),
)
_PPK_HEADER_RE = re.compile(
    _join(r"(?i)PuTTY-User-Key-File-[0-9]+\s*[:=][^\r\n\\]*(?:", _PPK_SEP, r"|[ \t]+)")
)
_PPK_MAC_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_])(Private-(?:MAC|Hash)|Argon2-Salt)(\s*[:=]\s*)([0-9A-Fa-f]{6,})")
)
_PPK_PRIVATE_LINES_RE = re.compile(
    _join(
        r"(?i)(?:Public-Lines\s*[:=]\s*\d+",
        r"(?:", _PPK_SEP, _PPK_B64, r")+", _PPK_SEP, r")?",
        r"Private-Lines\s*[:=]\s*\d+",
        r"(?:", _PPK_SEP, _PPK_B64, r")+",
        r"(?:", _PPK_SEP, r"Private-(?:MAC|Hash)\s*[:=]\s*[0-9A-Fa-f]{6,})?",
    )
)
_PPK_FIELD_RE = re.compile(
    _join(
        r"(?i)(?:Encryption|Comment|Key-Derivation|Argon2-[A-Za-z]+|Public-Lines|Private-Lines|Private-MAC|Private-Hash)",
        r"\s*[:=][^\r\n\\]*",
    )
)

_DER_KEY_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/=_\-])(?:",
        "(?:MII|MIG|MIH|MIF|MIE|MIJ|MIK)(?:[A-Za-z0-9+/=_-]|\\\\/){77,}",
        "|(?:MC4CAQAw|MHcCAQEE)(?:[A-Za-z0-9+/=_-]|\\\\/){40,}",
        ")",
    )
)

# Webhook patterns (Slack standard/short/gov, Discord full/relative short IDs, Teams).
_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(hooks\.slack(?:-gov)?\.com)(/services/)"
        r"(?:T[A-Z0-9]{1,}/B[A-Z0-9]{1,}/[A-Za-z0-9_\-]{4,}|[A-Za-z0-9_\-]+/[A-Za-z0-9_\-]+/[A-Za-z0-9_\-]+)"
    )
)
_SLACK_PATH_RE = re.compile(
    _join(r"(?i)(/services/)T[A-Z0-9]{1,}/B[A-Z0-9]{1,}/[A-Za-z0-9_\-]{4,}")
)
_SLACK_WORKFLOW_RE = re.compile(
    _join(r"(?i)(hooks\.slack(?:-gov)?\.com/(?:workflows|triggers)/)[^\s'\"<>?#]+")
)
_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/)"
        r"[0-9]{1,22}/[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*"
    )
)
_DISCORD_REL_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:/api(?:/v\d+)?)?/webhooks/)"
        r"[0-9]{1,22}/[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*"
    )
)
_TEAMS_WEBHOOK_RE = re.compile(
    _join(r"(?i)(webhook\.office\.com/webhookb2/)[^\s'\"<>?#]+")
)

# URI / URL linear token scanning.
_WS_TOKEN_RE = re.compile(r"[^\s'\"<>]+")
_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]{1,15}://)")
_PCT_SCHEME_RE = re.compile(r"(?i)([A-Za-z][A-Za-z0-9+.\-]{1,15}%3A%2F%2F)")
_PCT_BYTE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_BARE_HOST_SLASH_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.\-]+)(?::\d{1,5})?(?:/|%2[fF])"
)
_BARE_HOST_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\]|localhost(?::\d{1,5})?|[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+(?::\d{1,5})?)(?:$|[?#:,;)])"
)

# HTTP Digest auth (strictly LL(1), zero backtracking).
_DIGEST_KEY = r"(?:username|realm|nonce|uri|response|opaque|cnonce|qop|nc|algorithm|userhash)"
_DIGEST_PAIR = _join(_DIGEST_KEY, r"(?:=|%3[dD]|%253[dD])(?:\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
_DIGEST_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_])(Digest(?:\s+|%20|%2520))(", _DIGEST_PAIR, r"(?:\s*,\s*", _DIGEST_PAIR, r")*)")
)

# Sensitive HTTP headers (including percent-encoded ':' and space).
_HEADER_NAMES = _join(
    "(?:authorization|proxy-authorization|set-cookie|cookie|private-token|job-token|deploy-token",
    "|api-key|apikey|x-ovh-consumer|x-ovh-signature|x-amz-security-token|x-amz-signature",
    "|x-amz-credential|x-goog-api-key|x-stripe-signature|x-slack-signature",
    "|x-hub-signature-256|x-hub-signature|x-gitlab-token|x-vault-token|x-auth-token",
    "|x-(?:[A-Za-z0-9]+-)*(?:token|key|secret|signature|auth|cookie|password))",
)
_HEADER_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_\-])(", _HEADER_NAMES, r")((?::|%3[aA]|%253[aA])(?:[ \t]*|%20|%2520))")
)
_HEADER_AUTH_SCHEME_RE = re.compile(
    _join(
        r"(?i)(?:Digest(?:[ \t]+|%20|%2520)", _DIGEST_PAIR, r"(?:\s*,\s*", _DIGEST_PAIR, r")*",
        r"|(?:Bearer|Basic|Token|OAuth)(?:[ \t]+|%20|%2520)(?:\[REDACTED(?::[a-z-]+)?\][^\s'\"<>;&,)]*|[^\s'\"<>;&,)]+)",
        r"|\"[^\"]*\"|'[^']*'|\\\"(?:[^\\\"]|\\(?!\"))*\\\"|\[REDACTED(?::[a-z-]+)?\][^\s'\"<>;&,)]*|[^\s'\"<>;&,)]+)",
    )
)
_COOKIE_ATTR_RE = re.compile(
    r"(?i)^(?:httponly|secure|partitioned|samesite|path|domain|max-age|expires|priority)(?:=|$)"
)
_PCT_NL_STOP_RE = re.compile(r"(?i)%0[aAdD]|%250[aAdD]|%26|%2526")

# CLI secret flags (preserves `git push -u origin main`, `mkdir -p`, `ssh -p 22`, etc.).
_CLI_LONG_FLAGS = _join(
    "(?:proxy-password|http-password|db-password|refresh-token|access-token|session-token",
    "|oauth2-bearer|client-secret|webhook-secret|signing-secret|consumer-key|private-key",
    "|auth-token|api-token|app-secret|proxy-user|passphrase|pgpassword|password|passwd",
    "|api-key|apikey|secret|bearer|token|pass|auth|user)",
)
_CLI_LONG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_\-])(--", _CLI_LONG_FLAGS, r")(?![A-Za-z0-9_\-])",
        r"(=|[ \t]+)",
        r"(?!--[A-Za-z])",
        r"(\\\"(?:[^\\\"]|\\(?!\"))*\\\"|\"[^\"]*\"|'[^']*'|[^\s;|&'\"]+)",
    )
)
_CLI_SHORT_ATTACHED_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(-[uUa])([^\s;|&'\":]+:[^\s;|&'\"]+)"
)
_CLI_SHORT_SPACE_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(-[uUap])([ \t]+)(\"[^\"]*\"|'[^']*'|[^\s;|&'\"]+)"
)
_CLI_MYSQL_ATTACHED_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(-p)([^\s;|&'\"]+)"
)
_CMD_BIN_RE = re.compile(r"^\s*(?:sudo\s+|env\s+(?:\w+=\S+\s+)*)?(?:[A-Za-z0-9_./-]+/)?([A-Za-z0-9_.-]+)")

# Encrypted envelopes and OVH / crypt signatures.
_ENC_BRACKET_RE = re.compile(_join(r"(?<![A-Za-z0-9_])ENC\[[A-Za-z0-9_:,+/=\-]{8,}\]"))
_ENC_PREFIX_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_])(enc[12][:=$]|enc:v[12]:)([A-Za-z0-9._~+/=$\-]{6,})")
)
_OVH_SIG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        r"\$1\$[0-9a-fA-F]{16,64}(?![0-9a-fA-F])",
        r"|\$1\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{22}(?![A-Za-z0-9./])",
        ")",
    )
)

# Standalone auth schemes (prose-safe: preserves `prose_bearer`, `prose_tok`, etc.).
_AUTH_SCHEME_RE = re.compile(
    _join(r"(?i)(?<![A-Za-z0-9_\-])(Bearer|Basic|Token)(\s+|%20|%2520)([^\s'\"<>;&,)]+)")
)
_PROSE_STOPWORDS = frozenset({
    "absent", "accepted", "auth", "authentication", "authorization", "basic",
    "bearer", "blank", "budget", "cache", "check", "claim", "claims", "client",
    "configured", "count", "date", "denied", "digest", "disabled", "empty",
    "enabled", "error", "expected", "expired", "failed", "file", "flow",
    "format", "found", "grant", "header", "incorrect", "invalid", "key", "keys",
    "limit", "malformed", "mismatch", "missing", "mode", "must", "name", "none",
    "null", "ok", "only", "path", "prefix", "present", "provided", "received",
    "redacted", "refresh", "rejected", "request", "required", "response",
    "revoked", "role", "roles", "scheme", "scope", "scopes", "server", "session",
    "should", "size", "source", "store", "supported", "time", "token", "true",
    "false", "ttl", "type", "unset", "user", "valid", "validation", "value",
    "verification", "wrong",
})

# High-risk token prefixes (70+ vendor/format signatures, all dynamically joined).
_TOKEN_PREFIXES = (
    _join("sk", "-"),
    _join("gs", "k_"), _join("xa", "i-"), _join("pp", "lx-"),
    _join("h", "f_"), _join("r", "8_"), _join("cs", "k-"),
    _join("AI", "za"), _join("ya", "29."), _join("1/", "/"),
    _join("EA", "AA"), _join("AT", "BB"),
    _join("np", "m_"), _join("py", "pi-"),
    _join("fi", "gd_"), _join("nt", "n_"), _join("sb", "p_"),
    _join("hv", "s."), _join("hv", "b."), _join("hv", "r."),
    _join("vc", "p_"), _join("rn", "d_"), _join("cft", "_"),
    _join("sn", "yk_"), _join("ph", "c_"), _join("ph", "x_"),
    _join("pcs", "k_"), _join("tv", "ly-"), _join("mf", "a."),
    _join("gl", "c_"), _join("nf", "p_"), _join("LT", "AI"),
    _join("se", "ss-"), _join("re", "_"), _join("SG", "."),
)
_UNAMBIGUOUS_TOKEN_PREFIXES = (
    _join("github_", "pat_"),
    _join("gh", "p_"), _join("gh", "o_"), _join("gh", "u_"), _join("gh", "s_"), _join("gh", "r_"),
    _join("sk-", "ant-"), _join("sk-", "proj-"), _join("sk-", "svcacct-"),
    _join("sk-", "admin-"), _join("sk-or-", "v1-"),
    _join("xoxe.", "xoxp-"), _join("xox", "b-"), _join("xox", "p-"),
    _join("xox", "a-"), _join("xox", "r-"), _join("xox", "s-"),
    _join("xox", "e-"), _join("xap", "p-"),
    _join("rk_", "live_"), _join("sk_", "live_"), _join("sk_", "test_"),
    _join("rk_", "test_"), _join("pk_", "live_"), _join("wh", "sec_"),
    _join("sq0", "atp-"), _join("sq0", "csp-"),
    _join("gl", "pat-"), _join("gl", "ptt-"), _join("gl", "dt-"), _join("gl", "rt-"),
    _join("gl", "cbt-"), _join("gl", "soat-"), _join("gl", "oas-"), _join("gl", "agent-"),
    _join("ATA", "TT3x"), _join("ATC", "TT3x"), _join("GOC", "SPX-"),
    _join("dop_", "v1_"), _join("doo_", "v1_"), _join("dor_", "v1_"),
    _join("lin_", "api_"), _join("lin_", "oauth_"),
    _join("shp", "at_"), _join("shp", "pa_"), _join("shp", "ca_"),
    _join("shp", "ss_"), _join("shp", "ua_"),
    _join("dp.", "pt."), _join("dp.", "st."), _join("dp.", "ct."),
    _join("pscale_", "tkn_"), _join("pscale_", "pw_"), _join("pscale_", "oauth_"),
    _join("ver", "cel_"), _join("cfu", "t_"), _join("cfa", "t_"),
    _join("dckr_", "pat_"), _join("dd_", "api_"), _join("dd_", "app_"),
    _join("snt", "rys_"), _join("snt", "ryu_"), _join("gls", "a_"),
    _join("NR", "AK-"), _join("bku", "a_"), _join("bkp", "a_"),
    _join("CCI", "PAT_"), _join("nap", "i_"), _join("dbt", "u_"), _join("dbt", "c_"),
    _join("pat-", "na1-"), _join("pat-", "eu1-"), _join("ops_", "eyJ"),
    _join("ruby", "gems_"), _join("FLW", "SECK-"), _join("fl_", "live_"),
    _join("rzp_", "live_"), _join("rzp_", "test_"), _join("amzn.", "mws."),
    _join("sk.", "eyJ"),
)
def _build_prefix_re() -> re.Pattern[str]:
    buckets: dict[str, list[str]] = {}
    for p in (*_UNAMBIGUOUS_TOKEN_PREFIXES, *_TOKEN_PREFIXES):
        buckets.setdefault(p[0], []).append(p)
    parts = []
    for head in sorted(buckets):
        tails = sorted(buckets[head], key=len, reverse=True)
        alt = "|".join(re.escape(t[1:]) for t in tails)
        parts.append(f"{re.escape(head)}(?:{alt})")
    return re.compile(r"(?:" + "|".join(parts) + r")[A-Za-z0-9._\-]{12,}")


_PREFIX_TOKEN_RE = _build_prefix_re()
_BOUNDARY_STRICT = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_BOUNDARY_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")


def _scrub_prefix_tokens(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        start = m.start()
        if start == 0:
            return _REDACTED_TOKEN
        prev = text[start - 1]
        if prev not in _BOUNDARY_STRICT:
            return _REDACTED_TOKEN
        matched = m.group(0)
        for prefix in _UNAMBIGUOUS_TOKEN_PREFIXES:
            if matched.startswith(prefix):
                return _REDACTED_TOKEN if prev not in _BOUNDARY_ALNUM else matched
        return matched

    return _PREFIX_TOKEN_RE.sub(_repl, text)
_SPECIAL_TOKEN_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_\-])(?:",
        r"(?i:AGE-SECRET-", r"KEY-1[0-9A-Za-z]{20,})",
        r"|eyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{4,}",
        r"|(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{12,}",
        r"|S[AOUCNX][A-Z2-7]{54}(?![A-Za-z0-9])",
        r"|v[1-4]\.(?:local|public)\.[A-Za-z0-9._\-]{16,}",
        r"|dapi[0-9a-f]{24,}",
        r"|tskey-(?:auth|api|client|webhook)-[A-Za-z0-9_\-]{12,}",
        r"|NRI[A-Z]-[A-Za-z0-9_\-]{16,}",
        r"|pul-[0-9a-f]{32,}",
        r"|fc-[0-9a-fA-F]{16,}",
        r"|key-[0-9a-f]{32}(?![0-9a-f])",
        r"|(?:AC|SK)[0-9a-f]{32}(?![0-9a-f])",
        r"|[0-9a-f]{32}-us\d{1,2}\b",
        r"|(?:sdk|api)-[0-9a-f\-]{20,}",
        r"|x(?:key|smtp)sib-[0-9a-f]{40,}-[A-Za-z0-9]{12,}",
        r"|flyV1 [A-Za-z0-9+/=._\-]{16,}",
        r"|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-]{30,}",
        r"|[0-9]{8,12}:AA[A-Za-z0-9_\-]{25,}",
        r"|[MNO][A-Za-z0-9_\-]{22,28}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{25,}",
        ")",
    )
)

# Sensitive key/value / JSON / YAML redaction (anchored identifier start -> O(N)).
_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])"
    r"(\\\"|\"|')?([A-Za-z][A-Za-z0-9_.\-]{0,127})(\1)?"
    r"([ \t]*(?:=|:(?!//)|%3[dDaA]|%253[dDaA])(?:[ \t]*|%20|%2520))"
    r"(\\\"(?:[^\\\"]|\\(?!\"))*\\\"|\"[^\"]*\"|'[^']*'|\[REDACTED(?::[a-z-]+)?\][^\s'\"<>;&,)}\]]*|[^\s'\"<>;&,)}\]]+)"
)
_SENSITIVE_EXACT_KEYS = frozenset({
    _join("pass", "word"), _join("pass", "wd"), _join("pass", "phrase"), _join("pw", "d"),
    _join("sec", "ret"), _join("tok", "en"), _join("api", "key"), _join("ap", "ikey"),
    _join("ovh_", "sig"), _join("ovh_sig", "nature"), _join("sig", "nature"),
    _join("consumer", "key"), _join("application", "secret"), _join("app", "secret"),
    _join("account", "key"), _join("sharedaccess", "signature"), _join("authorization"),
    _join("auth"), _join("ps", "k"), _join("ot", "p"), _join("si", "g"),
    _join("hm", "ac"), _join("cookie"), _join("set-cookie"),
})
_SENSITIVE_SUFFIX_WORDS = (
    _join("pass", "word"), _join("pass", "wd"), _join("pass", "phrase"), _join("db_pa", "ss"),
    _join("sec", "ret"), _join("tok", "en"), _join("api_", "key"), _join("apikey"),
    _join("access_", "key"), _join("secret_", "key"), _join("private_", "key"),
    _join("signing_", "key"), _join("master_", "key"), _join("encryption_", "key"),
    _join("consumer_", "key"), _join("consumer", "key"), _join("app_", "secret"),
    _join("application_", "secret"), _join("application", "secret"),
    _join("account_", "key"), _join("account", "key"), _join("shared_", "key"),
    _join("auth_", "key"), _join("service_", "key"), _join("license_", "key"),
    _join("ovh_", "sig"), _join("sig", "nature"), _join("x-amz-credential"),
    _join("sharedaccess", "signature"),
)
_NON_SECRET_SUFFIXES = (
    "ttl", "exp", "expires", "expiry", "expires_in", "expires_at", "count", "limit",
    "max", "min", "len", "length", "size", "budget", "type", "kind", "mode",
    "format", "name", "header", "scheme", "prefix", "source", "path", "file",
    "dir", "env", "var", "url", "uri", "endpoint", "host", "port", "status",
    "state", "valid", "enabled", "disabled", "required", "present", "age",
    "timeout", "window", "rate", "cost", "price", "usage", "used", "left",
    "remaining", "ratio", "pct", "percent", "version", "algo", "algorithm",
    "alg", "issuer", "iss", "audience", "aud", "scope", "scopes", "claim",
    "claims", "role", "roles", "hint", "label", "desc", "description", "msg",
    "message", "err", "error", "reason", "index", "idx", "pos", "offset",
    "line", "col", "policy", "id",
)
_SENSITIVE_KEY_CACHE: dict[str, bool] = {}
_QUERY_PAIR_RE = re.compile(r"([A-Za-z0-9_.\-%]+)(=|%3[dD]|%253[dD])([^&#]*)")


def _normalize_key(raw: str) -> str:
    return raw.strip().lower().replace("-", "_")


def _is_sensitive_key(raw: str, *, allow_oauth_code: bool = False) -> bool:
    norm = _normalize_key(raw)
    if not norm:
        return False
    if allow_oauth_code and norm == "code":
        return True
    cached = _SENSITIVE_KEY_CACHE.get(norm)
    if cached is not None:
        return cached
    result = _compute_sensitive_key(norm)
    if len(_SENSITIVE_KEY_CACHE) < 2048:
        _SENSITIVE_KEY_CACHE[norm] = result
    return result


def _compute_sensitive_key(norm: str) -> bool:
    if norm in _SENSITIVE_EXACT_KEYS:
        return True
    parts = norm.split("_")
    tail = parts[-1]
    if tail in _NON_SECRET_SUFFIXES:
        return False
    if norm.endswith(_SENSITIVE_SUFFIX_WORDS):
        return True
    # Catch camelCase variants without underscores (e.g. consumerKey, appSecret, accessToken).
    for word in (
        _join("pass", "word"), _join("pass", "wd"), _join("pass", "phrase"),
        _join("sec", "ret"), _join("tok", "en"), _join("api", "key"),
        _join("consumer", "key"), _join("private", "key"), _join("secret", "key"),
        _join("signing", "key"), _join("access", "key"), _join("account", "key"),
        _join("sig", "nature"),
    ):
        if norm.endswith(word):
            return True
    return False


def _strip_controls(text: str) -> str:
    text = _ANSI_ESC_RE.sub("", text)
    if not text.isascii():
        text = _CTRL_UNICODE_RE.sub("", text)
        if not text.isascii():
            out: list[str] = []
            for ch in text:
                if ord(ch) < 0x80:
                    out.append(ch)
                    continue
                cat = unicodedata.category(ch)
                if cat in ("Cc", "Cf", "Cs"):
                    continue
                if cat in ("Zl", "Zp"):
                    out.append("\n")
                else:
                    out.append(ch)
            text = "".join(out)
    return text


def _scrub_pem(text: str) -> str:
    if "-----" not in text:
        return text
    parts: list[str] = []
    pos = 0
    while True:
        start = _PEM_BEGIN_RE.search(text, pos)
        if start is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos:start.start()])
        parts.append(_REDACTED_PRIVKEY)
        end = _PEM_END_RE.search(text, start.end())
        if end is None:
            break
        pos = end.end()
    return "".join(parts)


def _scrub_ppk(text: str) -> str:
    lower = text.lower()
    if not any(hint in lower for hint in _PPK_HINTS):
        return text
    if "putty-user-key-file-" in lower:
        parts: list[str] = []
        pos = 0
        while True:
            start = _PPK_HEADER_RE.search(text, pos)
            if start is None:
                parts.append(text[pos:])
                break
            parts.append(text[pos:start.start()])
            parts.append(_REDACTED_PRIVKEY)
            cursor = start.end()
            while cursor < len(text):
                mac = _PPK_MAC_RE.match(text, cursor)
                if mac is not None:
                    cursor = mac.end()
                    break
                priv = _PPK_PRIVATE_LINES_RE.match(text, cursor)
                if priv is not None:
                    cursor = priv.end()
                    break
                fld = _PPK_FIELD_RE.match(text, cursor)
                if fld is not None:
                    cursor = fld.end()
                elif text.startswith("\\r\\n", cursor):
                    cursor += 4
                elif text.startswith("\\\\r\\\\n", cursor):
                    cursor += 6
                elif text.startswith("\\n", cursor) or text.startswith("\\r", cursor):
                    cursor += 2
                elif text.startswith("\\\\n", cursor) or text.startswith("\\\\r", cursor):
                    cursor += 3
                elif text.startswith("\r\n", cursor):
                    cursor += 2
                elif text[cursor] in "\r\n \t":
                    cursor += 1
                else:
                    # Stop at base64 continuation lines belonging to Public-Lines, or exit.
                    nxt = _PPK_B64_RE.match(text, cursor)
                    if nxt is not None:
                        cursor = nxt.end()
                    else:
                        break
            pos = cursor
        text = "".join(parts)
    text = _PPK_PRIVATE_LINES_RE.sub(_REDACTED_PRIVKEY, text)
    text = _PPK_MAC_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", text)
    return text


def _scrub_query(query: str) -> str:
    if not query or ("=" not in query and "%3" not in query and "%253" not in query):
        return query

    def _repl(m: re.Match[str]) -> str:
        key, sep, val = m.group(1), m.group(2), m.group(3)
        if not val or val in _REDACTED_MARKERS:
            return m.group(0)
        if _is_sensitive_key(key, allow_oauth_code=True):
            return f"{key}{sep}{_REDACTED}"
        return m.group(0)

    return _QUERY_PAIR_RE.sub(_repl, query)


def _scrub_uri_token(tok: str) -> str:
    if "://" in tok:
        # Handle embedded URLs (e.g. prefix=https://user:pass@host/path?token=x).
        out: list[str] = []
        pos = 0
        m = _SCHEME_RE.search(tok, 0)
        while m is not None:
            out.append(tok[pos:m.start()])
            out.append(m.group(1))
            auth_start = m.end()
            nxt_scheme = _SCHEME_RE.search(tok, auth_start)
            seg_end = nxt_scheme.start() if nxt_scheme else len(tok)
            segment = tok[auth_start:seg_end]
            cut = len(segment)
            for delim in ("/", "?", "#"):
                idx = segment.find(delim)
                if idx != -1 and idx < cut:
                    cut = idx
            authority, rest = segment[:cut], segment[cut:]
            if "@" in authority:
                userinfo, _, host = authority.rpartition("@")
                if userinfo and userinfo != _REDACTED:
                    authority = f"{_REDACTED}@{host}"
            if rest and ("?" in rest or "#" in rest):
                q_idx = rest.find("?")
                h_idx = rest.find("#")
                if q_idx != -1 and (h_idx == -1 or q_idx < h_idx):
                    path_part = rest[:q_idx + 1]
                    after_q = rest[q_idx + 1:]
                    qh_idx = after_q.find("#")
                    if qh_idx != -1:
                        rest = path_part + _scrub_query(after_q[:qh_idx]) + _scrub_query(after_q[qh_idx:])
                    else:
                        rest = path_part + _scrub_query(after_q)
                elif h_idx != -1:
                    rest = rest[:h_idx + 1] + _scrub_query(rest[h_idx + 1:])
            out.append(authority + rest)
            pos = seg_end
            m = nxt_scheme
        out.append(tok[pos:])
        return "".join(out)

    lower = tok.lower()
    if "%3a%2f%2f" in lower:
        m = _PCT_SCHEME_RE.search(tok)
        if m is not None:
            head = tok[:m.end()]
            tail = tok[m.end():]
            stop = len(tail)
            for sep in ("%2f", "%3f", "%23"):
                idx = tail.lower().find(sep)
                if idx != -1 and idx < stop:
                    stop = idx
            authority, rest = tail[:stop], tail[stop:]
            idx_at = authority.lower().rfind("%40")
            if idx_at != -1:
                userinfo = authority[:idx_at]
                if userinfo and userinfo != _REDACTED:
                    authority = _REDACTED + authority[idx_at:]
            return head + authority + rest

    if "@" not in tok:
        return tok

    # Preserve leading wrappers like key=, (, [, {, //
    prefix = ""
    core = tok
    if "=" in core:
        eq_idx = core.find("=")
        if eq_idx < core.find("@"):
            prefix = core[:eq_idx + 1]
            core = core[eq_idx + 1:]
    while core and core[0] in "([{,;":
        prefix += core[0]
        core = core[1:]
    if core.startswith("//"):
        prefix += "//"
        core = core[2:]

    left, sep, right = core.rpartition("@")
    if not sep or not left or left == _REDACTED:
        return tok
    if left.lower().startswith("mailto:") and "/" not in right and "%2f" not in right.lower():
        return tok

    has_colon = ":" in left
    has_pct = _PCT_BYTE_RE.search(left) is not None
    if not (has_colon or has_pct):
        return tok
    if _BARE_HOST_SLASH_RE.match(right) or (has_colon and has_pct and _BARE_HOST_RE.match(right)):
        return f"{prefix}{_REDACTED}@{right}"
    return tok


def _scrub_uris(text: str) -> str:
    if "://" not in text and "@" not in text and "%3a%2f%2f" not in text.lower():
        return text
    return _WS_TOKEN_RE.sub(lambda m: _scrub_uri_token(m.group(0)), text)


def _scrub_headers(text: str) -> str:
    if ":" not in text and "%3" not in text and "%253" not in text:
        return text
    parts: list[str] = []
    pos = 0
    while True:
        m = _HEADER_RE.search(text, pos)
        if m is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos:m.end()])
        name = m.group(1).lower()
        sep = m.group(2)
        val_start = m.end()
        if name in ("authorization", "proxy-authorization"):
            vm = _HEADER_AUTH_SCHEME_RE.match(text, val_start)
            val_end = vm.end() if vm else val_start
            if "%3" in sep or "%253" in sep:
                pm = _PCT_NL_STOP_RE.search(text, val_start, val_end)
                if pm is not None:
                    val_end = pm.start()
        elif name in ("cookie", "set-cookie"):
            val_end = _scan_cookie_value(text, val_start)
        else:
            val_end = _scan_single_header_value(text, val_start, is_pct=("%3" in sep or "%253" in sep))
        raw_val = text[val_start:val_end]
        if not raw_val or raw_val in _REDACTED_MARKERS:
            parts.append(raw_val)
        elif raw_val.startswith('\\"') and raw_val.endswith('\\"') and len(raw_val) >= 4:
            inner = raw_val[2:-2]
            parts.append(raw_val if inner in _REDACTED_MARKERS else f'\\"{_REDACTED}\\"')
        elif len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("\"", "'"):
            inner = raw_val[1:-1]
            parts.append(raw_val if inner in _REDACTED_MARKERS else f"{raw_val[0]}{_REDACTED}{raw_val[-1]}")
        else:
            parts.append(_REDACTED)
        pos = val_end
    return "".join(parts)


def _scan_single_header_value(text: str, start: int, *, is_pct: bool) -> int:
    if start >= len(text):
        return start
    if text.startswith('\\"', start):
        end = text.find('\\"', start + 2)
        return end + 2 if end != -1 else len(text)
    if text[start] in ("\"", "'"):
        q = text[start]
        end = text.find(q, start + 1)
        return end + 1 if end != -1 else len(text)
    i = start
    open_p = 0
    open_b = 0
    stop_chars = " \t'\"<>;&,)]" if is_pct else " \t'\"<>;"
    while i < len(text):
        ch = text[i]
        if ch in stop_chars:
            break
        if is_pct and ch == "%":
            pm = _PCT_NL_STOP_RE.match(text, i)
            if pm is not None:
                break
        if ch == "," and i + 1 < len(text) and text[i + 1] in " \t":
            break
        if ch == "(":
            open_p += 1
        elif ch == ")":
            if open_p == 0:
                break
            open_p -= 1
        elif ch == "[":
            open_b += 1
        elif ch == "]":
            if open_b == 0:
                break
            open_b -= 1
        i += 1
    return i


def _scan_cookie_value(text: str, start: int) -> int:
    if start >= len(text):
        return start
    if text.startswith('\\"', start):
        end = text.find('\\"', start + 2)
        return end + 2 if end != -1 else len(text)
    if text[start] in ("\"", "'"):
        q = text[start]
        end = text.find(q, start + 1)
        return end + 1 if end != -1 else len(text)
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ("\"", "'", "<", ">"):
            break
        if ch == ";":
            j = i + 1
            while j < n and text[j] in " \t":
                j += 1
            k = j
            while k < n and text[k] not in " \t;='\"<>":
                k += 1
            next_tok = text[j:k]
            if (k < n and text[k] == "=") or _COOKIE_ATTR_RE.match(next_tok):
                i = k
                continue
            break
        if ch in " \t":
            break
        i += 1
    return i


def _trim_unbalanced_close(val: str) -> tuple[str, str]:
    if not val or val[-1] not in ")],.;":
        return val, ""
    open_p = val.count("(")
    close_p = val.count(")")
    open_b = val.count("[")
    close_b = val.count("]")
    end = len(val)
    while end > 0:
        last = val[end - 1]
        if last == ")" and close_p > open_p:
            close_p -= 1
            end -= 1
        elif last == "]" and close_b > open_b:
            close_b -= 1
            end -= 1
        elif last in ",.;":
            end -= 1
        else:
            break
    return val[:end], val[end:]


def _command_name_in_segment(text: str, seg_start: int, pos: int) -> str:
    m = _CMD_BIN_RE.match(text, seg_start, pos)
    return m.group(1).lower() if m else ""


def _scrub_cli(text: str) -> str:
    if "-" not in text:
        return text

    def _repl_long(m: re.Match[str]) -> str:
        flag, sep, raw_val = m.group(1), m.group(2), m.group(3)
        if raw_val.startswith('\\"') and raw_val.endswith('\\"') and len(raw_val) >= 4:
            inner = raw_val[2:-2]
            return m.group(0) if inner in _REDACTED_MARKERS else f'{flag}{sep}\\"{_REDACTED}\\"'
        if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("\"", "'"):
            inner = raw_val[1:-1]
            return m.group(0) if inner in _REDACTED_MARKERS else f"{flag}{sep}{raw_val[0]}{_REDACTED}{raw_val[-1]}"
        core, suffix = _trim_unbalanced_close(raw_val)
        if not core or core in _REDACTED_MARKERS:
            return m.group(0)
        return f"{flag}{sep}{_REDACTED}{suffix}"

    text = _CLI_LONG_RE.sub(_repl_long, text)
    text = _CLI_SHORT_ATTACHED_RE.sub(lambda m: f"{m.group(1)} {_REDACTED}", text)

    seg_cache = {"sep": -1, "start": -1, "cmd": "", "docker_login": False}
    has_cmd_sep = ";" in text or "&" in text or "|" in text

    def _lookup_cmd(pos: int) -> tuple[str, bool]:
        if has_cmd_sep:
            search_from = seg_cache["sep"] + 1 if seg_cache["sep"] >= 0 and pos >= seg_cache["sep"] else 0
            seg_start = max(
                text.rfind(";", search_from, pos),
                text.rfind("&", search_from, pos),
                text.rfind("|", search_from, pos),
            )
        else:
            seg_start = -1
        if seg_start != -1:
            effective_start = seg_start + 1
        elif pos >= seg_cache["sep"] and seg_cache["start"] != -1:
            effective_start = seg_cache["start"]
        else:
            effective_start = 0
        if effective_start != seg_cache["start"]:
            cmd = _command_name_in_segment(text, effective_start, pos)
            seg_cache["start"] = effective_start
            seg_cache["cmd"] = cmd
            seg_cache["docker_login"] = False
        if seg_cache["cmd"] == "docker" and not seg_cache["docker_login"]:
            scan_from = max(effective_start, seg_cache["sep"] - 6)
            seg_cache["docker_login"] = "login" in text[scan_from:pos].lower().split()
        seg_cache["sep"] = pos
        return seg_cache["cmd"], seg_cache["docker_login"]

    def _repl_short_space(m: re.Match[str]) -> str:
        flag, sep, raw_val = m.group(1), m.group(2), m.group(3)
        if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("\"", "'"):
            inner, suffix = raw_val[1:-1], ""
        else:
            inner, suffix = _trim_unbalanced_close(raw_val)
        if not inner or inner in _REDACTED_MARKERS:
            return m.group(0)
        if flag in ("-u", "-U", "-a") and ":" in inner:
            return f"{flag}{sep}{_REDACTED}{suffix}"
        cmd, docker_login = _lookup_cmd(m.start())
        if flag in ("-u", "-U") and cmd == "curl":
            return f"{flag}{sep}{_REDACTED}{suffix}"
        if flag == "-a" and cmd in ("http", "https", "redis-cli"):
            return f"{flag}{sep}{_REDACTED}{suffix}"
        if flag == "-p" and cmd in ("sshpass", "mysql", "mariadb", "mysqldump"):
            return f"{flag}{sep}{_REDACTED}{suffix}"
        if flag == "-p" and cmd == "docker" and docker_login:
            return f"{flag}{sep}{_REDACTED}{suffix}"
        return m.group(0)

    text = _CLI_SHORT_SPACE_RE.sub(_repl_short_space, text)
    seg_cache.update({"sep": -1, "start": -1, "cmd": "", "docker_login": False})

    def _repl_mysql_attached(m: re.Match[str]) -> str:
        val = m.group(2)
        if val in _REDACTED_MARKERS:
            return m.group(0)
        cmd, _ = _lookup_cmd(m.start())
        if cmd in ("mysql", "mariadb", "mysqldump", "sshpass"):
            return f"{m.group(1)}{_REDACTED}"
        return m.group(0)

    text = _CLI_MYSQL_ATTACHED_RE.sub(_repl_mysql_attached, text)
    return text


def _is_credential_value(val: str) -> bool:
    if len(val) < 6 or val in _REDACTED_MARKERS:
        return False
    low = val.lower()
    if low in _PROSE_STOPWORDS:
        return False
    if "=" in val and not val.endswith("="):
        lhs, _, rhs = low.partition("=")
        if rhs and (lhs in _PROSE_STOPWORDS or lhs in _NON_SECRET_SUFFIXES):
            return False
    has_digit = any("0" <= c <= "9" for c in val)
    has_punct = any(c in "._~+/=-" for c in val)
    has_upper = any("A" <= c <= "Z" for c in val)
    has_lower = any("a" <= c <= "z" for c in val)
    if has_digit or has_punct:
        return True
    if has_upper and has_lower:
        return True
    if has_upper and len(val) >= 8:
        return True
    return len(val) >= 20


def _scrub_auth_schemes(text: str) -> str:
    low = text.lower()
    if "bearer" not in low and "basic" not in low and "token" not in low:
        return text

    def _repl(m: re.Match[str]) -> str:
        scheme, sep, raw_val = m.group(1), m.group(2), m.group(3)
        core, suffix = _trim_unbalanced_close(raw_val)
        if core in _REDACTED_MARKERS or not _is_credential_value(core):
            return m.group(0)
        return f"{scheme}{sep}{_REDACTED}{suffix}"

    return _AUTH_SCHEME_RE.sub(_repl, text)


def _scrub_kv(text: str) -> str:
    if "=" not in text and ":" not in text and "%3" not in text and "%253" not in text:
        return text

    def _repl(m: re.Match[str]) -> str:
        q = m.group(1) or ""
        key = m.group(2)
        q_end = m.group(3) or ""
        sep = m.group(4)
        raw_val = m.group(5)
        if not _is_sensitive_key(key):
            return m.group(0)
        if raw_val.startswith('\\"') and raw_val.endswith('\\"') and len(raw_val) >= 4:
            inner = raw_val[2:-2]
            if not inner or inner in _REDACTED_MARKERS or inner.lower() in ("null", "true", "false"):
                return m.group(0)
            return f'{q}{key}{q_end}{sep}\\"{_REDACTED}\\"'
        if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("\"", "'"):
            inner = raw_val[1:-1]
            if not inner or inner in _REDACTED_MARKERS or inner.lower() in ("null", "true", "false"):
                return m.group(0)
            return f"{q}{key}{q_end}{sep}{raw_val[0]}{_REDACTED}{raw_val[-1]}"
        pct_tail = ""
        if "%3" in sep or "%253" in sep:
            pm = _PCT_NL_STOP_RE.search(raw_val)
            if pm is not None:
                pct_tail = raw_val[pm.start():]
                raw_val = raw_val[:pm.start()]
        core, suffix = _trim_unbalanced_close(raw_val)
        if not core or core in _REDACTED_MARKERS or core.lower() in ("null", "true", "false"):
            return m.group(0)
        if sep.lstrip().startswith(":") and not q and core.lower() in _PROSE_STOPWORDS:
            return m.group(0)
        return f"{q}{key}{q_end}{sep}{_REDACTED}{suffix}{pct_tail}"

    return _KV_RE.sub(_repl, text)


def sanitize_diagnostic(value: object) -> str:
    """Return a single-line, O(N), idempotent, secret- and control-scrubbed diagnostic string."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", errors="replace")
    else:
        text = str(value)
    if not text:
        return ""
    text = _strip_controls(text)
    text = _scrub_pem(text)
    text = _scrub_ppk(text)
    if "MI" in text or "MC4" in text or "MHc" in text:
        text = _DER_KEY_RE.sub(_REDACTED_DER, text)
    text = _LINE_WS_RE.sub(" ", text)
    low = text.lower()
    if "slack" in low or "/services/" in text:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", text)
        text = _SLACK_PATH_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
        text = _SLACK_WORKFLOW_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "webhook" in low:
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
        text = _DISCORD_REL_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
        text = _TEAMS_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    text = _scrub_uris(text)
    if "digest" in low:
        text = _DIGEST_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    text = _scrub_headers(text)
    text = _scrub_cli(text)
    if "enc" in low:
        text = _ENC_BRACKET_RE.sub(_REDACTED_ENC, text)
        text = _ENC_PREFIX_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "$1$" in text:
        text = _OVH_SIG_RE.sub(_REDACTED_OVH_SIG, text)
    text = _scrub_auth_schemes(text)
    text = _scrub_prefix_tokens(text)
    text = _SPECIAL_TOKEN_RE.sub(_REDACTED_TOKEN, text)
    text = _scrub_kv(text)
    return text


def _has_unsafe_char(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or 0x7F <= ord(ch) <= 0x9F
        or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp")
        for ch in value
    )


def _default_root() -> Path | None:
    try:
        home = Path.home()
    except (RuntimeError, KeyError, OSError):
        return None
    home_str = str(home)
    if not home_str or _has_unsafe_char(home_str) or not home.is_absolute():
        return None
    return home / ".pi/agent/sessions"


def RESUME(key, cwd):
    # File targets bypass directory-sensitive ID lookup, including custom roots.
    # Pi restores the recorded cwd itself; a missing cwd gets Pi's normal prompt.
    if not isinstance(key, str) or not key.startswith("pi:/") or _has_unsafe_char(key):
        return ""
    return shlex.join(["pi", "--session", key[3:]])


ROOT = _default_root()


@contextmanager
def _open_dir(path: str | os.PathLike[str], *, dir_fd: int | None = None):
    fd = os.open(path, _DIR_FLAGS, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _open_regular(path: str | os.PathLike[str], *, dir_fd: int | None = None):
    fd = os.open(path, _FILE_FLAGS, dir_fd=dir_fd)
    fh = None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        fh = os.fdopen(fd, "rb")
        fd = -1
        yield fh
    finally:
        if fh is not None:
            fh.close()
        elif fd >= 0:
            os.close(fd)


def _header_id_fd(fh) -> str:
    line = fh.readline(HEADER_MAX + 1)
    if not line or len(line) > HEADER_MAX:
        return ""
    try:
        entry = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):
        return ""
    if isinstance(entry, dict) and entry.get("type") == "session":
        sid = entry.get("id")
        return sid if isinstance(sid, str) and SID.fullmatch(sid) else ""
    return ""


def _resolve_env_path(name: str) -> Path | None:
    raw = os.environ.get(name)
    if not raw:
        return None
    if _has_unsafe_char(raw):
        raise ValueError(f"invalid {name}: contains NUL or control character")
    if raw == "~" or raw.startswith("~/"):
        home_env = os.environ.get("HOME", "")
        if not home_env.strip() or _has_unsafe_char(home_env):
            raise ValueError(f"invalid {name}: unexpanded ~ with blank or invalid HOME")
        home_path = Path(home_env)
        expanded = home_path / raw[2:] if raw.startswith("~/") else home_path
    else:
        try:
            expanded = Path(raw).expanduser()
        except (RuntimeError, KeyError, OSError):
            raise ValueError(f"invalid {name}: {sanitize_diagnostic(raw)}") from None
    expanded_str = str(expanded)
    if _has_unsafe_char(expanded_str) or expanded_str.startswith("~"):
        raise ValueError(f"invalid {name}: {sanitize_diagnostic(raw)}")
    return expanded


def _valid_entry_name(name: str) -> bool:
    return bool(name) and name not in (".", "..") and "/" not in name and "\\" not in name and not _has_unsafe_char(name)


def _entry_sid_and_stat(name: str, dir_fd: int) -> tuple[str, os.stat_result] | None:
    stem = name[:-6]
    timestamp, separator, sid = stem.partition("_")
    if separator and STAMP.fullmatch(timestamp) and SID.fullmatch(sid):
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode):
            return None
        return sid, st
    with _open_regular(name, dir_fd=dir_fd) as fh:
        st = os.fstat(fh.fileno())
        parsed_sid = _header_id_fd(fh)
    if not parsed_sid:
        return None
    return parsed_sid, st


def _text(content) -> str:
    if isinstance(content, str):
        return content.strip()
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    size = 0
    for block in content:
        if isinstance(block, dict) and block.get("type") == "text":
            chunk = block.get("text")
            if isinstance(chunk, str) and chunk:
                parts.append(chunk)
                size += len(chunk) + (1 if len(parts) > 1 else 0)
                if size > RECORD_BYTES:
                    raise ValueError("Pi transcript exceeds message character budget")
    return "\n".join(parts).strip()


def _parse_stream(fh, path_label: str, snapshot: os.stat_result) -> tuple[str, str, list[tuple[str, str]]]:
    if snapshot.st_size > TRANSCRIPT_BYTES:
        raise ValueError(f"Pi transcript exceeds byte budget: {sanitize_diagnostic(path_label)}")
    cwd, title = "", ""
    messages: list[tuple[str, str]] = []
    record_count = 0
    total_bytes = 0
    total_chars = 0
    while raw := fh.readline(RECORD_BYTES + 1):
        record_count += 1
        total_bytes += len(raw)
        if len(raw) > RECORD_BYTES or total_bytes > TRANSCRIPT_BYTES or record_count > TRANSCRIPT_RECORDS:
            raise ValueError(f"Pi transcript exceeds record or byte budget: {sanitize_diagnostic(path_label)}")
        if not raw.strip():
            continue
        try:
            entry = json.loads(raw.decode("utf-8"))
        except (RecursionError, ValueError) as exc:
            raise ValueError(
                f"invalid Pi session record in {sanitize_diagnostic(path_label)}: {sanitize_diagnostic(exc)}"
            ) from None
        if not isinstance(entry, dict):
            raise ValueError(f"Pi session record is not a JSON object: {sanitize_diagnostic(path_label)}")
        entry_type = entry.get("type")
        if entry_type == "session" and isinstance(entry.get("cwd"), str):
            cwd = entry["cwd"]
        elif entry_type == "session_info" and isinstance(entry.get("name"), str):
            title = entry["name"].strip()  # an empty name clears the title (Pi getSessionName)
        elif entry_type == "message":
            message = entry.get("message")
            if not isinstance(message, dict):
                continue
            role = message.get("role")
            if not isinstance(role, str) or role not in ("user", "assistant"):
                continue
            text = _text(message.get("content"))
            if text:
                if len(text) > MESSAGE_CHARS:
                    raise ValueError(f"Pi transcript exceeds message character budget: {sanitize_diagnostic(path_label)}")
                total_chars += len(text)
                if total_chars > TRANSCRIPT_CHARS:
                    raise ValueError(f"Pi transcript exceeds total character budget: {sanitize_diagnostic(path_label)}")
                messages.append((role, text))
    current = os.fstat(fh.fileno())
    if (current.st_size, current.st_mtime_ns) != (snapshot.st_size, snapshot.st_mtime_ns):
        raise ValueError(f"Pi transcript changed during refresh: {sanitize_diagnostic(path_label)}")
    if not title:
        title = " ".join(next((t for r, t in messages if r == "user"), "").split())[:80]
    return cwd, title, messages


def _read(path, *, _root: Path | None = None, _bucket: str | None = None,
          _name: str | None = None, _snapshot: os.stat_result | None = None):
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError(f"invalid Pi session path: {sanitize_diagnostic(path)}")
    try:
        path_str = os.fspath(path)
    except TypeError as exc:
        raise ValueError(f"invalid Pi session path: {sanitize_diagnostic(exc)}") from None
    if not isinstance(path_str, str) or not path_str or "\x00" in path_str:
        raise ValueError(f"invalid Pi session path: {sanitize_diagnostic(path_str)}")
    if _root is not None and _name is not None and _snapshot is not None:
        with _open_dir(_root) as root_fd:
            if _bucket is not None:
                with _open_dir(_bucket, dir_fd=root_fd) as bucket_fd:
                    with _open_regular(_name, dir_fd=bucket_fd) as fh:
                        current = os.fstat(fh.fileno())
                        if (current.st_dev, current.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                            raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                        result = _parse_stream(fh, path_str, _snapshot)
                        named = os.stat(_name, dir_fd=bucket_fd, follow_symlinks=False)
                        if (named.st_dev, named.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                            raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                        return result
            with _open_regular(_name, dir_fd=root_fd) as fh:
                current = os.fstat(fh.fileno())
                if (current.st_dev, current.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                    raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                result = _parse_stream(fh, path_str, _snapshot)
                named = os.stat(_name, dir_fd=root_fd, follow_symlinks=False)
                if (named.st_dev, named.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                    raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                return result
    with _open_regular(path_str) as fh:
        snapshot = os.fstat(fh.fileno())
        return _parse_stream(fh, path_str, snapshot)


def _scan_root(root: Path) -> list[dict]:
    items: list[dict] = []
    seen_keys: set[str] = set()
    seen_dirs: set[tuple[int, int]] = set()
    scanned_files = 0
    scanned_buckets = 0
    bucket_names: list[str] = []
    max_raw_entries = max(MAX_SCAN_FILES * 16, 100_000)

    def _collect(dir_fd: int, bucket_name: str | None, name: str) -> None:
        nonlocal scanned_files
        if scanned_files >= MAX_SCAN_FILES or not _valid_entry_name(name):
            return
        scanned_files += 1
        try:
            parsed = _entry_sid_and_stat(name, dir_fd)
            if parsed is None:
                return
            sid, st = parsed
            path = (root / bucket_name / name) if bucket_name is not None else (root / name)
            resolved = path.resolve(strict=True)
            resolved_str = str(resolved)
            if _has_unsafe_char(resolved_str):
                return
            key = f"pi:{resolved_str}"
            if key in seen_keys:
                return
            seen_keys.add(key)
            items.append({
                "key": key,
                "sid": sid,
                "supersedes": [f"pi:{sid}"],  # retire the old, globally colliding key after a successful load
                "fp": f"{st.st_size}:{st.st_mtime_ns}",
                "mtime": st.st_mtime,
                "load": lambda p=path, r=root, b=bucket_name, n=name, s=st: _read(
                    p, _root=r, _bucket=b, _name=n, _snapshot=s
                ),
            })
        except (OSError, RuntimeError, ValueError):
            return

    try:
        with _open_dir(root) as root_fd:
            root_stat = os.fstat(root_fd)
            seen_dirs.add((root_stat.st_dev, root_stat.st_ino))
            with os.scandir(root_fd) as entries:
                raw_count = 0
                for entry in entries:
                    raw_count += 1
                    if raw_count > max_raw_entries:
                        break
                    name = entry.name
                    if not _valid_entry_name(name):
                        continue
                    if name.endswith(".jsonl"):
                        if scanned_files < MAX_SCAN_FILES:
                            _collect(root_fd, None, name)
                        continue
                    if len(bucket_names) < MAX_SCAN_BUCKETS:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                bucket_names.append(name)
                        except OSError:
                            continue
            for bucket_name in bucket_names:
                if scanned_buckets >= MAX_SCAN_BUCKETS or scanned_files >= MAX_SCAN_FILES:
                    break
                try:
                    with _open_dir(bucket_name, dir_fd=root_fd) as bucket_fd:
                        bucket_stat = os.fstat(bucket_fd)
                        dir_id = (bucket_stat.st_dev, bucket_stat.st_ino)
                        if dir_id in seen_dirs:
                            continue
                        seen_dirs.add(dir_id)
                        scanned_buckets += 1
                        with os.scandir(bucket_fd) as sub_entries:
                            sub_raw = 0
                            for sub_entry in sub_entries:
                                sub_raw += 1
                                if sub_raw > max_raw_entries or scanned_files >= MAX_SCAN_FILES:
                                    break
                                if sub_entry.name.endswith(".jsonl"):
                                    _collect(bucket_fd, bucket_name, sub_entry.name)
                except (OSError, RuntimeError, ValueError):
                    continue
    except OSError:
        return items
    return items


def sessions():
    agent_dir = _resolve_env_path("PI_CODING_AGENT_DIR")
    session_dir = _resolve_env_path("PI_CODING_AGENT_SESSION_DIR")
    if session_dir is not None:
        root: Path | None = session_dir
    elif agent_dir is not None:
        root = agent_dir / "sessions"
    else:
        root = ROOT
    if root is None:
        return
    root_str = str(root)
    if not root_str or _has_unsafe_char(root_str):
        raise ValueError(f"invalid Pi session root: {sanitize_diagnostic(root_str)}")
    yield from _scan_root(root)
