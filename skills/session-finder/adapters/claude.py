"""Read Claude Code transcripts and associate them with retained Paseo agents."""
from __future__ import annotations

from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import unicodedata
import urllib.parse
import uuid

from jsonl_session import open_regular

AGENT = "claude"
METADATA_BYTES = 512 * 1024
METADATA_SCAN_BYTES = 256 * 1024 * 1024
METADATA_SCAN_FILES = 30_000
MAX_BUCKETS = 10_000
MAX_SCAN_FILES = 100_000
RECORD_BYTES = 8 * 1024 * 1024
TRANSCRIPT_BYTES = 128 * 1024 * 1024
MESSAGE_CHARS = 256 * 1024
TRANSCRIPT_CHARS = 16 * 1024 * 1024
TRANSCRIPT_RECORDS = 100_000

_REDACTED = "[REDACTED]"
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _default_root(*parts: str) -> Path | None:
    try:
        return Path.home().joinpath(*parts)
    except (RuntimeError, KeyError, OSError):
        return None


ROOT = _default_root(".claude", "projects")
PASEO_ROOT = _default_root(".paseo", "agents")

# Linear-time ANSI / terminal control / invisible Unicode sanitization.
# OSC/DCS/APC/PM/SOS and CSI come before generic 2-byte ESC so string-terminated
# sequences are consumed whole without nested quantifiers or backtracking.
_ANSI_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[P_^X]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[ -/]*[0-~]?"
)
_CTRL_FORMAT_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f"
    r"\ufeff\ufff9-\ufffb\ud800-\udfff"
    r"\U000110bd\U000110cd\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    r"\U000e0001\U000e0020-\U000e007f]+"
)
_LINE_SEP_RE = re.compile(r"[\u2028\u2029]+")
_WS_COLLAPSE_RE = re.compile(r"[\n\t]+")

# PEM private key blocks (closed and truncated/unclosed).
_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_END_RE = re.compile(
    r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)

# PuTTY private key (PPK v2/v3) blocks: headered, all headerless escaped/raw
# variants (Encryption/Public-Lines/Private-Lines), Argon2-Salt, and MAC/Hash-only.
_PPK_LB = r"(?:\\\\r\\\\n|\\\\n|\\\\r|\\r\\n|\\n|\\r|\n)"
_PPK_B64_LINE = (
    r"(?!(?:Private-|Public-|Encryption:|Comment:|Key-Derivation:|Argon2-|PuTTY-))"
    r"[A-Za-z0-9+/=]+(?:\\/[A-Za-z0-9+/=]*)*"
)
_PPK_HEADER_RE = re.compile(
    r"PuTTY-User-Key-File-\d+:[^\n\\]*"
    r"(?:" + _PPK_LB + r"(?:(?:Encryption|Comment|Public-Lines|Private-Lines|Private-MAC|Private-Hash|Key-Derivation|Argon2-[A-Za-z]+):[^\n\\]*|" + _PPK_B64_LINE + r"))*"
)
_PPK_SECTION_RE = re.compile(
    r"(?i)(?:Public-Lines|Private-Lines)\s*:\s*\d+"
    r"(?:" + _PPK_LB + r"[ \t]*" + _PPK_B64_LINE + r")+"
)
_PPK_INLINE_RE = re.compile(
    r"(?i)(?:Public-Lines|Private-Lines)\s*:\s*\d+[ \t]+"
    r"(?!(?:Private-|Public-|Encryption:|Comment:|Key-Derivation:|Argon2-))"
    r"[A-Za-z0-9+/=]{16,}(?:\\/[A-Za-z0-9+/=]*)*"
    r"(?:[ \t]+(?!(?:Private-|Public-|Encryption:|Comment:|Key-Derivation:|Argon2-))[A-Za-z0-9+/=]{16,}(?:\\/[A-Za-z0-9+/=]*)*)*"
)
_PPK_ENC_TO_MAC_RE = re.compile(
    r"(?i)(?:Encryption\s*:\s*(?:none|aes[0-9a-z-]+)|Key-Derivation\s*:\s*Argon2[a-z0-9-]*)"
    + _PPK_LB + r"(?:Comment\s*:[^\n\\]*" + _PPK_LB + r")?"
    r"(?:Key-Derivation\s*:[^\n\\]*" + _PPK_LB + r")?"
    r"(?:Argon2-[A-Za-z]+\s*:[^\n\\]*" + _PPK_LB + r")*"
    r"(?:Public-Lines\s*:\s*\d+(?:" + _PPK_LB + r"[ \t]*" + _PPK_B64_LINE + r")*" + _PPK_LB + r")?"
    r"Private-Lines\s*:\s*\d+"
    r"(?:" + _PPK_LB + r"[ \t]*" + _PPK_B64_LINE + r")*"
)
_PPK_MAC_RE = re.compile(
    r"(?i)(?P<prefix>(?:Private-(?:MAC|Hash)|Argon2-Salt)[\"']?\s*[:=]\s*[\"']?)(?P<val>\[REDACTED\]|(?:[0-9a-fA-F]{8,}|[A-Za-z0-9+/=]{16,}))"
)

# Webhooks (Slack standard/gov/short/relative, Discord full/relative/short 1..22 IDs).
_WEBHOOK_RE = re.compile(
    r"(?i)(?P<prefix>(?:https?://)?hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/)[A-Za-z0-9._~/-]+"
    r"|(?P<srel>/services/(?-i:T[A-Z0-9]*\d[A-Z0-9]*/B[A-Z0-9]*\d[A-Z0-9]*)/)[A-Za-z0-9._~-]+"
    r"|(?P<dprefix>(?:https?://(?:(?:ptb|canary|www)\.)?discord(?:app)?\.com)?(?:/?api(?:/v\d+)?)?/webhooks/)[0-9]{1,22}/[A-Za-z0-9._~-]+"
)

# URLs with userinfo (including percent-encoded userinfo, @/ Unix sockets, protocol-relative,
# and bare percent-encoded URIs).
_SCHEME_USERINFO_RE = re.compile(
    r"(?i)(?P<scheme>[a-z][a-z0-9+.-]*://)(?P<user>[^/?#\s]+)@"
)
_PROTO_REL_USERINFO_RE = re.compile(
    r"(?P<slashes>//)(?P<user>(?=[^/?#\s]*(?::|%3[aA]|%[0-9a-fA-F]{2}))[^/?#\s]+)@"
)
_BARE_URI_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_./:-])(?!(?:mailto|file|data|javascript|about|urn|tel|sms):)"
    r"(?P<user>[^\s/?#@:]*(?::|%3[aA])[^\s/?#@]+)@"
    r"(?P<tail>/|[A-Za-z0-9.-]+(?::\d{1,5}(?:(?:/|%2f)[^\s]*)?|(?:/|%2f)[^\s]*)|\[[^\]]+\](?::\d{1,5})?(?:(?:/|%2f)[^\s]*)?)"
)
_BARE_PCT_URI_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_./:-])(?!(?:mailto|file|data|javascript|about|urn|tel|sms):)"
    r"(?P<user>[^\s/?#@:]*%[\da-f]{2}[^\s/?#@]*)@"
    r"(?P<tail>/|[A-Za-z0-9.-]+(?::\d{1,5})?(?:(?:/|%2f)[^\s]*)?|\[[^\]]+\](?::\d{1,5})?(?:(?:/|%2f)[^\s]*)?)"
)
_BARE_HOST_PORT_RE = re.compile(r"@[A-Za-z0-9.-]+:\d{1,5}\b")
_FULLY_PCT_URI_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])[A-Za-z0-9._~%-]+(?:%3a|:)[A-Za-z0-9._~%-]+%40[A-Za-z0-9._~%-]+"
)

# Headerless DER PKCS#8 / PKCS#1 / SEC1 private key base64 blobs (>= 80 chars).
_DER_KEY_RE = re.compile(
    r"(?:MI[E-P]|MHc|MFE|MC4)(?:[A-Za-z0-9+/=_-]|\\/){77,}"
)

# Specific token / cloud / API key formats split by mandatory sigil so non-matching
# 100k inputs skip entire classes in C without evaluating 70+ branches per character.
_TOK_DASH_RE = re.compile(
    r"sk-(?:ant|or|proj|svcacct|admin)-[A-Za-z0-9_-]{10,}"
    r"|sk-[A-Za-z0-9_-]{16,}"
    r"|gl(?:pat|dt|rt|imt|ptt|oas|cbt|soat|ffct|agent)-[A-Za-z0-9._-]{16,}"
    r"|GOCSPX-[A-Za-z0-9_-]{16,}"
    r"|xox[abceoprs](?:\.xox[abceoprs])?-[A-Za-z0-9-]{6,}"
    r"|xapp-\d+-[A-Za-z0-9-]{10,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|xai-[A-Za-z0-9]{20,}"
    r"|pplx-[A-Za-z0-9]{20,}"
    r"|csk-[A-Za-z0-9]{20,}"
    r"|key-[0-9a-fA-F]{32}"
    r"|PMAK-[A-Za-z0-9-]{20,}"
    r"|pul-[0-9a-fA-F]{32,}"
    r"|sq0(?:atp|csp)-[A-Za-z0-9_-]{20,}"
    r"|fc-[0-9a-fA-F]{24,}"
    r"|tskey-(?:auth|api|client|oauth)-[A-Za-z0-9-]+"
    r"|pat-(?:na|eu)1-[0-9a-fA-F-]{30,}"
    r"|NRAK-[A-Z0-9]{20,}"
    r"|NRI[AIQ]-[A-Za-z0-9_-]{20,}"
    r"|[0-9a-fA-F]{32}-us\d{1,2}"
    r"|api-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[Aa][Gg][Ee]-[Ss][Ee][Cc][Rr][Ee][Tt]-[Kk][Ee][Yy]-[0-9][A-Za-z0-9]{20,}"
)
_TOK_UNDER_RE = re.compile(
    r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|pk_live_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r"|(?:ghp|gho|ghu|ghs|ghr|ghx)_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glsa_[A-Za-z0-9_]{20,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|r8_[A-Za-z0-9]{20,}"
    r"|gsk_[A-Za-z0-9]{20,}"
    r"|fw_[A-Za-z0-9]{16,}"
    r"|tgp_v1_[A-Za-z0-9_-]{16,}"
    r"|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{24,}"
    r"|lin_api_[A-Za-z0-9]{20,}"
    r"|(?:secret|ntn)_[A-Za-z0-9]{20,}"
    r"|do[por]_v1_[0-9a-fA-F]{40,}"
    r"|cf(?:ut|at)_[A-Za-z0-9_-]{20,}"
    r"|(?:vercel|vcp|vck)_[A-Za-z0-9_-]{16,}"
    r"|sbp_[0-9a-fA-F]{24,}"
    r"|sb_secret_[A-Za-z0-9_-]{20,}"
    r"|dckr_(?:pat|oat)_[A-Za-z0-9_-]{20,}"
    r"|sntry[su]_[A-Za-z0-9+/=_-]{20,}"
    r"|pscale_(?:tkn|oauth|pw)_[A-Za-z0-9_.-]{20,}"
    r"|ops_[A-Za-z0-9+/=_-]{40,}"
    r"|re_[A-Za-z0-9_]{20,}"
    r"|fo1_[A-Za-z0-9_-]{20,}"
    r"|figd_[A-Za-z0-9_-]{20,}"
    r"|bkua_[0-9a-fA-F]{32,}"
    r"|CCIPAT_[A-Za-z0-9_]{20,}"
    r"|hca(?:ik|l)_[A-Za-z0-9]{20,}"
    r"|sq[pua]_[0-9a-fA-F]{32,}"
    r"|nf[pc]_[A-Za-z0-9]{20,}"
    r"|rnd_[A-Za-z0-9]{20,}"
    r"|napi_[A-Za-z0-9]{20,}"
    r"|sgph?_(?:local_)?[0-9a-fA-F]{32,}"
    r"|dd[po]_[A-Za-z0-9]{20,}"
    r"|rubygems_[0-9a-fA-F]{32,}"
    r"|CLOJARS_[0-9a-fA-F]{32,}"
    r"|rzp_(?:live|test)_[A-Za-z0-9]{14,}"
)
_TOK_DOT_RE = re.compile(
    r"ya29\.[0-9A-Za-z._-]{16,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|hv[sbr]\.[A-Za-z0-9_-]{20,}"
    r"|dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9_-]{20,}"
    r"|pat[A-Za-z0-9]{12,}\.[0-9a-fA-F]{32,}"
    r"|mfa\.[A-Za-z0-9_-]{20,}"
    r"|[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,40}"
    r"|eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}"
    r"|eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*){4}"
    r"|s\.[A-Za-z0-9]{24}"
)
_TOK_DOLLAR_RE = re.compile(
    r"access_token\$(?:production|sandbox)\$[0-9a-z]{12,}\$[0-9a-f]{24,}"
    r"|\$1\$[0-9a-fA-F]{32,64}"
    r"|\$(?:2[aby]|5|6|argon2(?:i|d|id))\$[^\s'\",;]+"
)
_TOK_PLAIN_HINT_RE = re.compile(
    r"A3T|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA|AIza|1//|dapi|AT[AC]TT3x|ATBB|EAAA|cmVmd|sha256~|cio|oy2|eyJrIjoi|:AA|(?:SK|AC)[0-9a-fA-F]{8}"
)
_TOK_PLAIN_RE = re.compile(
    r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|1//[0-9A-Za-z_-]{20,}"
    r"|dapi[0-9a-fA-F]{32}(?:-\d+)?"
    r"|AT[AC]TT3x[A-Za-z0-9_=-]{20,}"
    r"|ATBB[A-Za-z0-9]{20,}"
    r"|EAAA[A-Za-z0-9_-]{40,}"
    r"|cmVmd[A-Za-z0-9+/=_-]{20,}"
    r"|sha256~[A-Za-z0-9_-]{20,}"
    r"|cio[A-Za-z0-9]{24,}"
    r"|oy2[a-z0-9]{40,}"
    r"|eyJrIjoi[A-Za-z0-9+/=_-]{20,}"
    r"|(?:SK|AC)[0-9a-fA-F]{32}"
    r"|\d{6,12}:AA[A-Za-z0-9_-]{25,}"
)

_TOKEN_ALNUM_BOUNDARY = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_PRESERVED_PROSE_WORDS = frozenset({
    "a", "an", "and", "auth", "authentication", "authorization", "bearer",
    "credential", "credentials", "digest", "empty", "example", "expired",
    "false", "flow", "for", "format", "from", "header", "in", "invalid",
    "is", "key", "missing", "mode", "must", "none", "not", "null", "of",
    "or", "placeholder", "prefix", "redacted", "required", "scheme", "secret",
    "string", "the", "to", "token", "true", "type", "undefined", "unexpected",
    "unknown", "value", "was", "with",
})

# HTTP Authorization / Proxy-Authorization headers and standalone schemes.
_QUOTED_DQ = r'"[^"\\]*(?:\\.[^"\\]*)*(?:"|$)'
_QUOTED_SQ = r"'[^'\\]*(?:\\.[^'\\]*)*(?:'|$)"
_STANDALONE_DIGEST_PARAMS_RE = re.compile(
    r"(?i)(?P<prefix>\bdigest[ \t]+)"
    r"(?P<params>(?:(?:username|realm|nonce|uri|response|opaque|cnonce|qop|nc|algorithm|domain|stale)\s*=\s*(?:\[REDACTED\]|\"[^\"]*\"|'[^']*'|[^\s,;]+)(?:\s*,\s*)?)+)"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)(?P<hdr>\b(?:proxy-)?authorization[\"']?\s*[:=]\s*[\"']?)"
    r"(?P<scheme>(?:bearer|basic|digest|token|bot|apikey|api-key|oauth|jwt|dpop|hawk)(?:\s+|%20|%2520)+)?"
    r"(?P<val>\[REDACTED\]|" + _QUOTED_DQ + r"|" + _QUOTED_SQ + r"|[^\r\n,;\"'}]+)"
)
_STANDALONE_AUTH_RE = re.compile(
    r"(?i)(?P<prefix>\b(?:bearer|basic|digest)[ \t]+)(?P<val>\[REDACTED\]|[^\s'\",;)}>]+)"
)

# CLI secret flags (including trailing flags at EOF and quoted values with escapes).
_CLI_FLAG_NAMES = (
    r"(?:[a-z0-9]+-)*(?:token|api-?key|apikey|secret|secret-?key|access-?key(?:-?id)?"
    r"|secret-?access-?key|signing-?key|private-?key|master-?key|encryption-?key"
    r"|client-?secret|app-?secret|webhook-?secret|consumer-?key|consumer-?secret"
    r"|application-?secret|application-?key|ovh-?sig(?:nature)?"
    r"|pass(?:word|wd|phrase)?|pwd|bearer|oauth2-?bearer|basic-?auth"
    r"|authorization|cookie|set-?cookie|proxy-?user|jwt|credentials?"
    r"|api-?secret|session-?key|ssh-?key|deploy-?key|license-?key|hmac-?key|x-api-key)"
)
_CLI_VAL = r"(?:\[REDACTED\]|" + _QUOTED_DQ + r"|" + _QUOTED_SQ + r"|[^\s\"';,]+)"
_CLI_LONG_FLAG_RE = re.compile(
    r"(?i)(?P<flag>(?<![A-Za-z0-9-])--" + _CLI_FLAG_NAMES + r")(?P<sep>=|\s+)(?P<val>" + _CLI_VAL + r")"
)
_CLI_HNAMES = (
    r"(?:proxy-)?authorization|cookie|set-cookie|private-token|api-?key|"
    r"ocp-apim-subscription-key|dd-(?:api|application)-key|xi-api-key|stripe-signature|"
    r"x-(?:api-key|auth-token|access-token|csrf-token|xsrf-token|gitlab-token|github-token|"
    r"vault-token|amz-security-token|amz-signature|goog-api-key|slack-signature|"
    r"hub-signature(?:-256)?|webhook-secret|secret|token|session-token|master-key|"
    r"ovh-consumer|ovh-signature|ovh-application|shopify-access-token|"
    r"functions-key|subscription-key|client-secret|app-secret|consumer-key|consumer-secret|"
    r"signature|sig|auth)"
)
_CLI_HEADER_RE = re.compile(
    r"(?i)(?P<flag>(?<![A-Za-z0-9-])(?:-H(?:\s*|=)|--header(?:=|\s+)))(?:"
    r"\"(?P<hname1>" + _CLI_HNAMES + r")(?P<hsep1>\s*:\s*)(?P<hval1>[^\"\\]*(?:\\.[^\"\\]*)*)\""
    r"|'(?P<hname2>" + _CLI_HNAMES + r")(?P<hsep2>\s*:\s*)(?P<hval2>[^'\\]*(?:\\.[^'\\]*)*)')"
)
_CLI_CURL_USER_RE = re.compile(
    r"(?i)(?P<lead>\b(?:curl|wget)\b[^\r\n;&|]*?(?<![A-Za-z0-9-])"
    r"(?:(?:--user|--proxy-user|--cookie|--oauth2-bearer|-u|-U|-b)(?:=|\s+)"
    r"|-u(?=[\"']|[^\s\"':,;-]+:)"
    r"|-b(?=[\"']|[^\s\"';,-]+=)))"
    r"(?P<val>" + _CLI_VAL + r")"
)
_CLI_USER_COLON_RE = re.compile(
    r"(?i)(?P<flag>(?<![A-Za-z0-9-])(?:(?:--user|--proxy-user|-u|-U)(?:=|\s+)|-u(?=[\"']|[^\s\"':,;-]+:)))"
    r"(?P<val>\"[^\"\\:]+:[^\"\\]*(?:\\.[^\"\\]*)*(?:\"|$)|'[^'\\:]+:[^'\\]*(?:\\.[^'\\]*)*(?:'|$)|[^\s\"':,;]+:[^\s\"';,]+)"
)
_CLI_DB_PASS_RE = re.compile(
    r"(?i)(?P<lead>\b(?:sshpass|redis-cli|mysql|mariadb|mysqldump|docker\s+login|podman\s+login)\b[^\r\n;&|]*?(?<![A-Za-z0-9-])(?:-p|-a)(?:=|\s*)?)"
    r"(?P<val>" + _CLI_VAL + r")"
)

# Named key/value secrets (env vars, JSON, YAML, query params, Python dicts, OVH fields, digests).
_KV_HINT_WORDS = (
    "key", "secret", "token", "pass", "pwd", "sig", "hmac", "digest",
    "cookie", "ovh", "client_assertion", "code_verifier", "recovery_code", "backup_code",
)
_KV_NAMES = (
    r"ovh_consumer_key|ovh_application_secret|ovh_app_secret|ovh_application_key|ovh_app_key|"
    r"ovh_sig(?:nature)?|x-ovh-consumer|x-ovh-signature|x-ovh-application|"
    r"x-amz-(?:security-token|signature|credential)|x-goog-(?:signature|credential|api-key)|"
    r"x-api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-gitlab-token|"
    r"x-github-token|x-vault-token|x-webhook-secret|x-session-token|x-slack-signature|"
    r"x-hub-signature(?:-256)?|x-shopify-access-token|x-functions-key|x-subscription-key|"
    r"x-client-secret|x-app-secret|x-consumer-key|x-consumer-secret|x-master-key|"
    r"private-token|dd-api-key|dd-application-key|xi-api-key|ocp-apim-subscription-key|"
    r"stripe-signature|accountkey|sharedaccesskey|consumer_?key|consumer_?secret|"
    r"application_?secret|application_?key|app_?secret|app_?key|client_?secret|"
    r"aws_secret_access_key|aws_session_token|aws_access_key_id|"
    r"secret_access_key|access_key_id|access_?key|secret_?key|signing_?key|signing_?secret|"
    r"private_?key|master_?key|encryption_?key|webhook_?secret|session_?key|api_?secret|"
    r"api_?key|apikey|api_?token|auth_?token|access_?token|refresh_?token|id_?token|"
    r"session_?token|csrf_?token|xsrf_?token|bearer_?token|bot_?token|github_?token|"
    r"gh_?token|gitlab_?token|npm_?token|pypi_?token|slack_?token|discord_?token|"
    r"vault_?token|hf_?token|password_?hash|pass(?:word|wd|phrase)|pwd|secret|"
    r"client_assertion|code_verifier|recovery_code|backup_code|license_key|"
    r"cookie|set-cookie|set_cookie|signature|sig|hmac|digest|token"
)
_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?P<key>" + _KV_NAMES + r")(?P<q1>[\"']?)"
    r"(?P<sep>[ \t]*(?:[:=]|%3[aAdD]|%253[aAdD])[ \t]*)"
    r"(?P<val>\[REDACTED\]|" + _QUOTED_DQ + r"|" + _QUOTED_SQ + r"|[^\s&;,\"')}\]]+)"
)
_NON_SECRET_BARE_KEYS = frozenset({"token", "secret", "digest", "sig", "signature", "cookie"})
_PLACEHOLDER_RE = re.compile(r"^(?:\[REDACTED\]|<[^<>]{1,64}>|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)$")

_PCT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")
_NON_WS_RE = re.compile(r"\S+")


def _is_placeholder(val: str) -> bool:
    if not val or val == _REDACTED:
        return True
    first = val[0]
    if first not in ("<", "$", "[", '"', "'"):
        return False
    stripped = val.strip("\"'")
    return not stripped or bool(_PLACEHOLDER_RE.match(stripped))


def _preserve_quotes(raw_val: str) -> str:
    if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("'", '"'):
        return raw_val[0] + _REDACTED + raw_val[-1]
    if raw_val and raw_val[0] in ("'", '"'):
        return raw_val[0] + _REDACTED
    return _REDACTED


def _redact_pem(text: str) -> str:
    if "BEGIN " not in text:
        return text
    out: list[str] = []
    pos = 0
    while True:
        start_match = _PEM_BEGIN_RE.search(text, pos)
        if start_match is None:
            break
        out.append(text[pos : start_match.start()])
        out.append(_REDACTED)
        end_match = _PEM_END_RE.search(text, start_match.end())
        if end_match is None:
            pos = len(text)
            break
        pos = end_match.end()
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_ppk(text: str, lower: str) -> str:
    has_hdr = "putty-user-key-file-" in lower
    has_priv = "private-lines" in lower
    has_pub = "public-lines" in lower
    has_mac = "private-mac" in lower or "private-hash" in lower or "argon2-salt" in lower
    if not (has_hdr or has_priv or has_pub or has_mac):
        return text
    if has_hdr:
        text = _PPK_HEADER_RE.sub(_REDACTED, text)
    if has_priv and ("encryption" in lower or "key-derivation" in lower):
        text = _PPK_ENC_TO_MAC_RE.sub(_REDACTED, text)
    if has_priv or has_pub:
        text = _PPK_SECTION_RE.sub(_REDACTED, text)
        text = _PPK_INLINE_RE.sub(_REDACTED, text)
    if has_mac:
        text = _PPK_MAC_RE.sub(lambda m: m.group("prefix") + _REDACTED, text)
    return text


def _sub_token(match: re.Match[str]) -> str:
    text = match.string
    start = match.start()
    val = match.group(0)
    if start > 0 and text[start - 1] in _TOKEN_ALNUM_BOUNDARY:
        return val
    # Require a digit in generic Vault `s.<24 alnum>` tokens to avoid long prose words.
    if val.startswith("s.") and not any(ch.isdigit() for ch in val[2:]):
        return val
    return _REDACTED


def _sub_auth_header(match: re.Match[str]) -> str:
    val = match.group("val")
    if _is_placeholder(val):
        return match.group(0)
    scheme = match.group("scheme") or ""
    cleaned = val.strip("\"'").strip()
    if scheme and cleaned.lower() in _PRESERVED_PROSE_WORDS and len(cleaned) < 20:
        if scheme.lower().startswith(("bearer", "digest")):
            return match.group(0)
    if cleaned.lower() in ("none", "null", "true", "false"):
        return match.group(0)
    return match.group("hdr") + scheme + _preserve_quotes(val)


def _sub_standalone_auth(match: re.Match[str]) -> str:
    prefix = match.group("prefix")
    val = match.group("val")
    if _is_placeholder(val):
        return match.group(0)
    lower = val.lower()
    if lower in _PRESERVED_PROSE_WORDS:
        return match.group(0)
    scheme = prefix.strip().lower()
    if scheme == "bearer":
        has_sigil = any(ch.isdigit() or ch in "._~+/=" for ch in val)
        if not (
            (has_sigil and len(val) >= 10 and not re.fullmatch(r"(?i)rfc-?\d+", val))
            or (len(val) >= 24 and not val.islower())
        ):
            return match.group(0)
    elif scheme == "digest":
        has_sigil = any(ch.isdigit() or ch in "._~+/=-:" for ch in val)
        if not (has_sigil and len(val) >= 16):
            return match.group(0)
    elif scheme == "basic":
        if len(val) < 8 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", val):
            return match.group(0)
        if val.isalpha() and len(val) < 16:
            return match.group(0)
    return prefix + _REDACTED


def _sub_cli_flag(match: re.Match[str]) -> str:
    sep = match.group("sep")
    val = match.group("val")
    if sep[0].isspace() and re.match(r"^--?[a-zA-Z]", val):
        return match.group(0)
    if _is_placeholder(val):
        return match.group(0)
    return match.group("flag") + sep + _preserve_quotes(val)


def _sub_cli_header(match: re.Match[str]) -> str:
    if match.group("hname1") is not None:
        quote, hname, hsep, hval = '"', match.group("hname1"), match.group("hsep1"), match.group("hval1")
    else:
        quote, hname, hsep, hval = "'", match.group("hname2"), match.group("hsep2"), match.group("hval2")
    if _is_placeholder(hval):
        return match.group(0)
    return match.group("flag") + quote + hname + hsep + _REDACTED + quote


def _sub_cli_lead_val(match: re.Match[str]) -> str:
    val = match.group("val")
    if _is_placeholder(val):
        return match.group(0)
    lead = match.group("lead")
    if lead.rstrip().endswith(("-p", "-a")) and re.fullmatch(r"\d{1,5}(?::\d{1,5})?", val):
        return match.group(0)
    if re.match(r"^--?[a-zA-Z]", val) and lead[-1:].isspace():
        return match.group(0)
    return lead + _preserve_quotes(val)


def _sub_kv(match: re.Match[str]) -> str:
    val = match.group("val")
    if _is_placeholder(val):
        return match.group(0)
    cleaned = val.strip("\"'") if val[0] in ("'", '"') else val
    lower_val = cleaned.lower()
    if lower_val in ("true", "false", "null", "none", "undefined"):
        return match.group(0)
    key_lower = match.group("key").lower()
    if key_lower in _NON_SECRET_BARE_KEYS:
        if lower_val in _PRESERVED_PROSE_WORDS:
            return match.group(0)
        if key_lower == "token" and cleaned.isdigit() and len(cleaned) < 8:
            return match.group(0)
        if key_lower in ("digest", "sig", "signature") and len(cleaned) < 8:
            return match.group(0)
    return match.group("key") + match.group("q1") + match.group("sep") + _preserve_quotes(val)


def _sub_scheme_userinfo(match: re.Match[str]) -> str:
    user = match.group("user")
    if user == _REDACTED:
        return match.group(0)
    return match.group("scheme") + _REDACTED + "@"


def _sub_proto_rel(match: re.Match[str]) -> str:
    user = match.group("user")
    if user == _REDACTED:
        return match.group(0)
    return match.group("slashes") + _REDACTED + "@"


def _sub_bare_uri(match: re.Match[str]) -> str:
    if match.group("user") == _REDACTED:
        return match.group(0)
    return _REDACTED + "@" + match.group("tail")


def _redact_plain(text: str) -> str:
    lower = text.lower()
    text = _redact_pem(text)
    if "putty-user-key-file-" in lower or "private-lines" in lower or "public-lines" in lower or "private-mac" in lower or "private-hash" in lower or "argon2-salt" in lower:
        text = _redact_ppk(text, lower)
    if "webhooks/" in lower or "services/" in lower or "hooks.slack" in lower:
        text = _WEBHOOK_RE.sub(
            lambda m: (m.group("prefix") or m.group("srel") or m.group("dprefix")) + _REDACTED,
            text,
        )
    if "@" in text:
        if "://" in text:
            text = _SCHEME_USERINFO_RE.sub(_sub_scheme_userinfo, text)
        if "//" in text:
            text = _PROTO_REL_USERINFO_RE.sub(_sub_proto_rel, text)
        if ":" in text or "%3a" in lower:
            if "/" in text or "%" in text or _BARE_HOST_PORT_RE.search(text):
                text = _BARE_URI_RE.sub(_sub_bare_uri, text)
        if "%" in text:
            text = _BARE_PCT_URI_RE.sub(_sub_bare_uri, text)
    if "%40" in lower and ("%3a" in lower or (":" in text and ("/" in text or "%2f" in lower))):
        text = _FULLY_PCT_URI_RE.sub(_REDACTED, text)
    if "MI" in text or "MHc" in text or "MFE" in text or "MC4" in text:
        text = _DER_KEY_RE.sub(_REDACTED, text)
    if "-" in text:
        text = _TOK_DASH_RE.sub(_sub_token, text)
    if "_" in text:
        text = _TOK_UNDER_RE.sub(_sub_token, text)
    if "." in text:
        text = _TOK_DOT_RE.sub(_sub_token, text)
    if "$" in text:
        text = _TOK_DOLLAR_RE.sub(_sub_token, text)
    if _TOK_PLAIN_HINT_RE.search(text):
        text = _TOK_PLAIN_RE.sub(_sub_token, text)
    if "digest" in lower:
        text = _STANDALONE_DIGEST_PARAMS_RE.sub(lambda m: m.group("prefix") + _REDACTED, text)
    if "authorization" in lower:
        text = _AUTH_HEADER_RE.sub(_sub_auth_header, text)
    if "bearer" in lower or "basic" in lower or "digest" in lower:
        text = _STANDALONE_AUTH_RE.sub(_sub_standalone_auth, text)
    if "-" in text:
        if "--" in text:
            text = _CLI_LONG_FLAG_RE.sub(_sub_cli_flag, text)
        if "-h" in lower or "--header" in lower:
            text = _CLI_HEADER_RE.sub(_sub_cli_header, text)
        if "curl" in lower or "wget" in lower:
            text = _CLI_CURL_USER_RE.sub(_sub_cli_lead_val, text)
        if ":" in text and ("-u" in lower or "--user" in lower or "--proxy-user" in lower):
            text = _CLI_USER_COLON_RE.sub(
                lambda m: m.group("flag") + _preserve_quotes(m.group("val")),
                text,
            )
        if "sshpass" in lower or "redis-cli" in lower or "mysql" in lower or "mariadb" in lower or " login" in lower:
            text = _CLI_DB_PASS_RE.sub(_sub_cli_lead_val, text)
    if (":" in text or "=" in text or "%3" in lower) and any(word in lower for word in _KV_HINT_WORDS):
        text = _KV_RE.sub(_sub_kv, text)
    return text


def _sub_pct_chunk(match: re.Match[str]) -> str:
    chunk = match.group(0)
    if "%" not in chunk or not _PCT_HEX_RE.search(chunk):
        return chunk
    d1 = urllib.parse.unquote(chunk)
    if d1 != chunk and _redact_plain(d1) != d1:
        return _REDACTED
    if "+" in d1:
        d1p = urllib.parse.unquote_plus(chunk)
        if d1p != d1 and _redact_plain(d1p) != d1p:
            return _REDACTED
    if "%" in d1 and _PCT_HEX_RE.search(d1):
        d2 = urllib.parse.unquote(d1)
        if d2 != d1 and _redact_plain(d2) != d2:
            return _REDACTED
        if "+" in d2:
            d2p = urllib.parse.unquote_plus(d1)
            if d2p != d2 and _redact_plain(d2p) != d2p:
                return _REDACTED
    return chunk


def sanitize_diagnostic(value: object, *, max_len: int | None = None) -> str:
    """Strip terminal controls/invisible Unicode and redact secrets in linear O(N) time."""
    text = value if isinstance(value, str) else str(value)
    if not text:
        return ""
    if "\x1b" in text or "\x9b" in text or "\x9d" in text or "\x90" in text or "\x9f" in text or "\x9e" in text or "\x98" in text:
        text = _ANSI_RE.sub("", text)
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _CTRL_FORMAT_RE.sub("", text)
    if "\u2028" in text or "\u2029" in text:
        text = _LINE_SEP_RE.sub(" ", text)
    text = _redact_plain(text)
    if "%" in text and _PCT_HEX_RE.search(text):
        text = _NON_WS_RE.sub(_sub_pct_chunk, text)
    if "\n" in text or "\t" in text:
        text = _WS_COLLAPSE_RE.sub(" ", text)
    if max_len is not None and max_len >= 0 and len(text) > max_len:
        cut = text[:max_len]
        last_open = cut.rfind("[")
        if last_open != -1 and cut.find("]", last_open) == -1:
            if text[last_open : last_open + len(_REDACTED)] == _REDACTED:
                cut = cut[:last_open]
        text = cut
    return text


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"Invalid JSON constant: {sanitize_diagnostic(token, max_len=64)}")


def _strict_json_loads(text: str):
    return json.loads(text, parse_constant=_reject_json_constant)


@contextmanager
def _directory(path, *, dir_fd=None):
    raw = os.fspath(path)
    if (isinstance(raw, str) and "\x00" in raw) or (isinstance(raw, bytes) and b"\x00" in raw):
        raise ValueError("directory path contains NUL byte")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(raw, flags, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


@contextmanager
def _optional_directory(path, *, dir_fd=None):
    cm = _directory(path, dir_fd=dir_fd)
    try:
        fd = cm.__enter__()
    except (OSError, ValueError):
        yield None
        return
    try:
        yield fd
    except BaseException as exc:
        if not cm.__exit__(type(exc), exc, exc.__traceback__):
            raise
    else:
        cm.__exit__(None, None, None)


def _source_files(root, suffix):
    """Yield open regular files under a pinned root and project directory."""
    try:
        root_path = Path(root)
    except (TypeError, ValueError):
        return
    with _optional_directory(root_path) as root_fd:
        if root_fd is None:
            return
        try:
            buckets_cm = os.scandir(root_fd)
        except (OSError, ValueError):
            return
        scanned_buckets = 0
        scanned_files = 0
        with buckets_cm as buckets:
            while True:
                try:
                    bucket = next(buckets)
                except StopIteration:
                    break
                except (OSError, ValueError):
                    return
                scanned_buckets += 1
                if scanned_buckets > MAX_BUCKETS:
                    raise ValueError("Claude source directory exceeds bucket scan budget")
                with _optional_directory(bucket.name, dir_fd=root_fd) as bucket_fd:
                    if bucket_fd is None:
                        continue
                    try:
                        files_cm = os.scandir(bucket_fd)
                    except (OSError, ValueError):
                        continue
                    with files_cm as files:
                        while True:
                            try:
                                entry = next(files)
                            except StopIteration:
                                break
                            except (OSError, ValueError):
                                break
                            scanned_files += 1
                            if scanned_files > MAX_SCAN_FILES:
                                raise ValueError("Claude source directory exceeds file scan budget")
                            if not entry.name.endswith(suffix):
                                continue
                            try:
                                fh = open_regular(entry.name, dir_fd=bucket_fd)
                            except (OSError, ValueError):
                                continue
                            with fh:
                                yield root_path / bucket.name / entry.name, fh


def _uuid(value):
    if isinstance(value, str):
        try:
            return str(uuid.UUID(value)) == value
        except ValueError:
            pass
    return False


def _paseo_session_id(data):
    for key in ("persistence", "runtimeInfo"):
        block = data.get(key)
        sid = block.get("sessionId") if isinstance(block, dict) else None
        if _uuid(sid):
            return sid
    return None


def _agents(root):
    result = {}
    total_bytes = 0
    with closing(_source_files(root, ".json")) as files:
        for number, (_, fh) in enumerate(files, 1):
            if number > METADATA_SCAN_FILES:
                raise ValueError("Paseo metadata exceeds scan file budget")
            try:
                raw = fh.read(METADATA_BYTES + 1)
            except OSError:
                continue
            total_bytes += len(raw)
            if total_bytes > METADATA_SCAN_BYTES:
                raise ValueError("Paseo metadata exceeds scan byte budget")
            try:
                if len(raw) > METADATA_BYTES:
                    continue
                data = _strict_json_loads(raw.decode("utf-8"))
                if not isinstance(data, dict) or data.get("provider") != "claude":
                    continue
                sid = _paseo_session_id(data)
                agent_id = data.get("id")
                if sid is None or not _uuid(agent_id):
                    continue
                raw_fields = [data.get(key) for key in ("updatedAt", "title", "cwd")]
                fields = tuple("" if value is None else value for value in raw_fields)
                if any(not isinstance(value, str) for value in fields):
                    continue
                if any(len(value.encode("utf-8")) > limit
                       for value, limit in zip(fields, (64, 512, 4096), strict=True)):
                    continue
                updated, title, cwd = fields
                candidate = (updated, agent_id, title, cwd)
                if candidate > result.get(sid, ("", "", "", "")):
                    result[sid] = candidate
            except (OSError, ValueError, RecursionError):
                continue
    return result


def _read(path, fh, agent, snapshot):
    cwd, title = agent[3], agent[2]
    messages, records, total_bytes, total_chars = [], 0, 0, 0
    if snapshot.st_size > TRANSCRIPT_BYTES:
        raise ValueError("Claude transcript exceeds byte budget")
    while raw := fh.readline(RECORD_BYTES + 1):
        records += 1
        total_bytes += len(raw)
        if (len(raw) > RECORD_BYTES or total_bytes > TRANSCRIPT_BYTES
                or records > TRANSCRIPT_RECORDS):
            raise ValueError("Claude transcript exceeds record or byte budget")
        if not raw.strip():
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"Claude session record is not valid UTF-8: {sanitize_diagnostic(str(exc), max_len=256)}"
            ) from None
        try:
            entry = _strict_json_loads(decoded)
        except RecursionError as exc:
            raise ValueError(
                f"Claude session record exceeds JSON nesting limit: {sanitize_diagnostic(str(exc), max_len=256)}"
            ) from None
        except ValueError as exc:
            raise ValueError(
                f"Claude session record is invalid JSON: {sanitize_diagnostic(str(exc), max_len=256)}"
            ) from None
        if not isinstance(entry, dict):
            raise ValueError("Claude session record is not a JSON object")
        role = entry.get("type")
        message = entry.get("message")
        if role not in ("user", "assistant") or not isinstance(message, dict):
            continue
        if not cwd and isinstance(entry.get("cwd"), str):
            cwd = entry["cwd"]
        content = message.get("content")
        if isinstance(content, str):
            text = content
        elif isinstance(content, list):
            text = "\n".join(block["text"] for block in content
                             if isinstance(block, dict) and block.get("type") == "text"
                             and isinstance(block.get("text"), str))
        else:
            continue
        text = text.strip()
        if text:
            total_chars += len(text)
            if len(text) > MESSAGE_CHARS or total_chars > TRANSCRIPT_CHARS:
                raise ValueError("Claude transcript exceeds indexed text budget")
            messages.append((role, text))
    try:
        current = os.fstat(fh.fileno())
    except OSError as exc:
        raise ValueError(
            f"Claude transcript changed during refresh: {sanitize_diagnostic(str(exc), max_len=256)}"
        ) from None
    try:
        named = path.stat(follow_symlinks=False)
    except OSError:
        raise ValueError("Claude transcript moved during refresh") from None
    if (current.st_size, current.st_mtime_ns) != (snapshot.st_size, snapshot.st_mtime_ns):
        raise ValueError("Claude transcript changed during refresh")
    if (named.st_dev, named.st_ino) != (snapshot.st_dev, snapshot.st_ino):
        raise ValueError("Claude transcript moved during refresh")
    if not title:
        title = " ".join(next((text for role, text in messages if role == "user"), "").split())[:80]
    return cwd, title, messages


def _has_bad_path_char(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F or unicodedata.category(ch) in ("Cs", "Zl", "Zp"):
            return True
    return False


def _resolve_root(env_name: str, default: Path | str | None, *, absolute: bool) -> Path | None:
    raw = os.environ.get(env_name)
    if raw is None or raw == "":
        if default is None:
            return None
        try:
            path = Path(default).expanduser()
        except (RuntimeError, KeyError, OSError):
            return None
    else:
        if _has_bad_path_char(raw):
            raise ValueError(f"{env_name} contains invalid control character")
        if (raw == "~" or raw.startswith("~/")) and "HOME" in os.environ and not os.environ["HOME"].strip():
            raise ValueError(f"{env_name} cannot expand ~ with empty HOME")
        try:
            expanded = Path(raw).expanduser()
        except (RuntimeError, KeyError, OSError):
            raise ValueError(
                f"{env_name} could not expand path: {sanitize_diagnostic(raw, max_len=256)}"
            ) from None
        if raw.startswith("~") and str(expanded).startswith("~"):
            raise ValueError(
                f"{env_name} could not expand ~: {sanitize_diagnostic(raw, max_len=256)}"
            )
        if _has_bad_path_char(str(expanded)):
            raise ValueError(f"{env_name} expanded path contains invalid control character")
        path = expanded
    return path.absolute() if absolute else path


def sessions():
    root = _resolve_root("CLAUDE_PROJECTS_DIR", ROOT, absolute=True)
    paseo_root = _resolve_root("PASEO_AGENTS_DIR", PASEO_ROOT, absolute=False)
    if root is None:
        return
    agents = _agents(paseo_root) if paseo_root is not None else {}
    with closing(_source_files(root, ".jsonl")) as files:
        for path, fh in files:
            sid = path.stem
            if not _uuid(sid):
                continue
            try:
                snapshot = os.fstat(fh.fileno())
            except OSError:
                continue
            agent = agents.get(sid, ("", "", "", ""))
            fingerprint = json.dumps(
                [snapshot.st_dev, snapshot.st_ino, snapshot.st_size,
                 snapshot.st_mtime_ns, agent],
                allow_nan=False,
            )
            yield {
                "key": f"claude:{path}",
                "sid": sid,
                "fp": hashlib.sha256(fingerprint.encode("ascii")).hexdigest(),
                "mtime": snapshot.st_mtime,
                "paseo_id": agent[1],
                "paseo_updated": agent[0],
                "load": lambda p=path, f=fh, a=agent, s=snapshot: _read(p, f, a, s),
            }
