"""Hash-chained, secret-redacted audit spooler, shipper, verifier, and health checker (issue #1013).

Implements Slice 1 of the shared tamper-evident audit sink contract (`docs/audit-sink.md`):
- Envelope `ade-audit-event-v1` with monotonic `seq`, `prev_hash`, and SHA-256 `entry_hash`.
- Strict allowlist metadata filtering, forbidden-field stripping, `config/secret-deny.toml`
  redaction, URL userinfo/query scrubbing, and high-risk token scrubbing.
- Local `0700` spool directory with `0600` atomic `os.replace` writes, `flock` serialization,
  and `O_NOFOLLOW` symlink refusal.
- Argv-only SSH append-only drop (`BatchMode=yes`, `IdentitiesOnly=yes`, zero `shell=True`)
  or injectable sink command, advancing the shipped watermark only on verified exit 0.
- Chain and sink-copy tamper verification (`verify`) catching deleted, truncated, edited,
  reordered, inserted, or forged local lines.
- Warn-by-default health reporting (`status`), with opt-in refusal thresholds for backlog
  count, oldest unshipped age, or sink outage duration.

Python 3.9+ stdlib only.
"""
from __future__ import annotations

import ast
import contextlib
import datetime as dt
import errno
import fcntl
import fnmatch
import hashlib
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

sys.dont_write_bytecode = True

SCHEMA_VERSION = "ade-audit-event-v1"
GENESIS_HASH = "0" * 64
SPOOL_FILENAME = "spool.jsonl"
STATE_FILENAME = "state.json"
LOCK_FILENAME = "spool.lock"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_REFUSE = 3

DEFAULT_WARN_BACKLOG = 100
DEFAULT_WARN_OLDEST_AGE_S = 300
DEFAULT_WARN_OUTAGE_S = 300
DEFAULT_SHIP_TIMEOUT_S = 30

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_SENSITIVE_KEY_WORDS = (
    "secret",
    "token",
    "pass",
    "pwd",
    "key",
    "auth",
    "cred",
    "cookie",
    "bearer",
    "jwt",
    "sig",
    "session",
    "private",
)
_SENSITIVE_CLI_FLAGS = frozenset({
    "--token",
    "--access-token",
    "--refresh-token",
    "--password",
    "--passwd",
    "--secret",
    "--client-secret",
    "--api-key",
    "--apikey",
    "--auth",
    "--authorization",
    "--bearer",
    "--private-key",
    "--cookie",
})
_SENSITIVE_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
})
_SENSITIVE_QUERY_KEYS = frozenset({
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "authorization",
    "sig",
    "signature",
    "session",
    "session_id",
    "jwt",
    "bearer",
    "code",
    "x-amz-security-token",
    "x-amz-signature",
    "x-amz-credential",
})

FORBIDDEN_META_KEYS = frozenset({
    "env",
    "environ",
    "environment",
    "prompt",
    "prompts",
    "model_output",
    "output",
    "response",
    "message",
    "messages",
    "message_text",
    "content",
    "contents",
    "file_content",
    "file_contents",
    "body",
    "secret",
    "secrets",
    "secret_value",
    "secret_values",
    "password",
    "passwd",
    "token",
    "tokens",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "credentials",
    "authorization",
    "cookie",
    "cookies",
    "stdin",
    "stdout",
    "stderr",
})

ALLOWED_META_KEYS = frozenset({
    "agent_id",
    "provider",
    "session_id",
    "cwd",
    "argv",
    "exit_code",
    "outcome",
    "action",
    "reason",
    "reason_sha256",
    "rule",
    "override",
    "target",
    "path",
    "before_sha256",
    "after_sha256",
    "secret_name",
    "profile",
    "project",
    "release_id",
    "release_sha256",
    "uid",
    "pid",
    "ppid",
    "component",
    "detail_code",
    "backlog",
    "oldest_age_s",
    "dropped_meta_count",
})

DEFAULT_SECRET_DENY_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.key",
    "*.p12",
    "*.pfx",
    "*-key.pem",
    "*.key.pem",
    "privkey*.pem",
    "id_rsa",
    "id_ecdsa",
    "id_ed25519",
    "~/.ssh/**",
    "~/.aws/credentials",
    "~/.netrc",
    "~/.config/gh/hosts.yml",
    "~/.docker/config.json",
    "~/.kube/config",
)
DEFAULT_SECRET_ALLOW_PATTERNS: tuple[str, ...] = (
    ".env.example",
    ".env.sample",
    ".env.template",
    "*.pub",
    "~/.ssh/known_hosts",
    "~/.ssh/config",
)

# Build high-risk token/PEM regexes dynamically so static secret scanners never false-positive on source.
_PEM_RE = re.compile(
    "".join([
        "-----", "BEGIN", r"\s+[A-Z0-9 ]*", "PRIVATE", r"\s+KEY-----",
        r"[\s\S]*?(?:",
        "-----", "END", r"\s+[A-Z0-9 ]*", "PRIVATE", r"\s+KEY-----|$)",
    ])
)
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{6,})"
)
_URL_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{1,15}://[^\s'\"<>]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b")
_TOKEN_PREFIXES = (
    "".join(["gh", "p_"]),
    "".join(["gh", "o_"]),
    "".join(["gh", "u_"]),
    "".join(["gh", "s_"]),
    "".join(["gh", "r_"]),
    "".join(["github_", "pat_"]),
    "".join(["s", "k-"]),
    "".join(["rk_", "live_"]),
    "".join(["pk_", "live_"]),
    "".join(["AK", "IA"]),
    "".join(["AS", "IA"]),
    "".join(["xox", "b-"]),
    "".join(["xox", "p-"]),
    "".join(["xox", "a-"]),
    "".join(["xox", "r-"]),
    "".join(["xox", "s-"]),
    "".join(["AI", "za"]),
    "".join(["np", "m_"]),
    "".join(["py", "pi-"]),
    "".join(["gl", "pat-"]),
    "".join(["h", "f_"]),
)
_HIGH_RISK_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    + "|".join(re.escape(p) for p in _TOKEN_PREFIXES)
    + r")[A-Za-z0-9._-]{8,}"
)


class AuditError(Exception):
    """Raised on spool, redaction, chain, symlink, or shipping errors."""


@dataclass(frozen=True)
class SecretDenyPolicy:
    deny: tuple[str, ...]
    allow: tuple[str, ...]


def default_spool_dir(env: Mapping[str, str] | None = None) -> Path:
    """Resolve the default local spool directory (`ADE_AUDIT_SPOOL_DIR` or `~/.local/state/djbclark-ade/audit-spool`)."""
    env_m = os.environ if env is None else env
    override = env_m.get("ADE_AUDIT_SPOOL_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    xdg = env_m.get("XDG_STATE_HOME", "").strip()
    if xdg and Path(xdg).is_absolute():
        return Path(xdg) / "djbclark-ade" / "audit-spool"
    return Path.home() / ".local" / "state" / "djbclark-ade" / "audit-spool"


def default_secret_deny_path() -> Path | None:
    """Locate `<repo>/config/secret-deny.toml` relative to this module if present."""
    candidate = Path(__file__).resolve().parent.parent / "config" / "secret-deny.toml"
    return candidate if candidate.is_file() else None


def parse_utc_timestamp(raw: str | None = None) -> dt.datetime:
    """Parse an ISO-8601 / RFC-3339 UTC timestamp, or return current UTC time when `raw` is None."""
    if raw is None:
        return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    text = raw.strip()
    if not text:
        raise AuditError("timestamp must not be empty")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError as exc:
        raise AuditError(f"invalid ISO-8601 timestamp {raw!r}: {exc}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def format_utc_timestamp(value: dt.datetime) -> str:
    """Format a datetime as canonical UTC RFC-3339 with trailing `Z`."""
    return value.astimezone(dt.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_host() -> str:
    """Return lowercased short hostname safe for audit envelopes."""
    raw = socket.gethostname().split(".")[0].strip().lower()
    if raw and _SAFE_ID_RE.match(raw):
        return raw
    return "unknown-host"


def read_boot_id() -> str:
    """Best-effort host boot identifier (Linux `/proc/sys/kernel/random/boot_id`, else `unknown`)."""
    boot_file = Path("/proc/sys/kernel/random/boot_id")
    try:
        if boot_file.is_file():
            val = boot_file.read_text(encoding="utf-8").strip().lower()
            if val and len(val) <= 128 and "\n" not in val:
                return val
    except OSError:
        pass
    return "unknown"


def _validate_identifier(value: str, label: str) -> str:
    if not isinstance(value, str) or not value or not _SAFE_ID_RE.match(value):
        raise AuditError(f"invalid {label}: {value!r}")
    return value


# ---- Secret-deny policy loader (Python 3.9 stdlib only, no tomllib required) --------------------

def _strip_toml_comment(line: str) -> str:
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
            elif ch == "#":
                return line[:idx]
    return line


def _parse_simple_toml_arrays(text: str) -> dict[str, list[str]]:
    """Parse top-level `key = [ "a", "b" ]` string lists from config/secret-deny.toml."""
    result: dict[str, list[str]] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        cleaned = _strip_toml_comment(lines[i]).strip()
        if not cleaned:
            i += 1
            continue
        if cleaned.startswith("["):
            break  # stop before [claude] / [codex] sub-tables
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", cleaned)
        if not m:
            i += 1
            continue
        key, rhs = m.group(1), m.group(2).strip()
        if rhs.startswith("["):
            buf = [rhs]
            while "]" not in buf[-1] and i + 1 < len(lines):
                i += 1
                part = _strip_toml_comment(lines[i]).strip()
                if part:
                    buf.append(part)
            joined = " ".join(buf)
            try:
                parsed = ast.literal_eval(joined)
            except (SyntaxError, ValueError) as exc:
                raise AuditError(f"malformed TOML list for {key!r}: {exc}") from exc
            if isinstance(parsed, list) and all(isinstance(x, str) for x in parsed):
                result[key] = parsed
        i += 1
    return result


def load_secret_deny_policy(path: Path | None = None) -> SecretDenyPolicy:
    """Load deny/allow globs from `config/secret-deny.toml` (or `.json`), else built-in defaults."""
    target = path if path is not None else default_secret_deny_path()
    if target is None:
        return SecretDenyPolicy(DEFAULT_SECRET_DENY_PATTERNS, DEFAULT_SECRET_ALLOW_PATTERNS)
    raw_bytes = _read_safe_file(target)
    if raw_bytes is None:
        raise AuditError(f"secret-deny policy not found: {target}")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuditError(f"secret-deny policy is not valid UTF-8: {target}: {exc}") from exc
    if target.suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AuditError(f"invalid secret-deny JSON {target}: {exc}") from exc
        deny = tuple(str(x) for x in data.get("deny", ()))
        allow = tuple(str(x) for x in data.get("allow", ()))
        return SecretDenyPolicy(deny=deny, allow=allow)
    arrays = _parse_simple_toml_arrays(text)
    deny = tuple(arrays.get("deny", DEFAULT_SECRET_DENY_PATTERNS))
    allow = tuple(arrays.get("allow", DEFAULT_SECRET_ALLOW_PATTERNS))
    return SecretDenyPolicy(deny=deny, allow=allow)


def _glob_to_regex(pattern: str) -> re.Pattern:
    """Compile a secret-deny path glob (`*`/`?` stop at `/`, `**` crosses `/`)."""
    out: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            out.append("(?:.*/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    out.append(r"\Z")
    return re.compile("".join(out))


def _pattern_matches_candidate(pattern: str, candidate: str, home_str: str) -> bool:
    if "/" not in pattern:
        base = os.path.basename(candidate.rstrip("/"))
        return bool(base and fnmatch.fnmatchcase(base, pattern))
    expanded_pat = pattern
    if pattern == "~":
        expanded_pat = home_str
    elif pattern.startswith("~/"):
        expanded_pat = home_str.rstrip("/") + pattern[1:]
    # `dir/**` also covers the directory itself.
    if expanded_pat.endswith("/**"):
        dir_only = expanded_pat[:-3]
        if candidate.rstrip("/") == dir_only:
            return True
    if _glob_to_regex(expanded_pat).match(candidate):
        return True
    if pattern.startswith("~/"):
        if pattern.endswith("/**") and candidate.rstrip("/") == pattern[:-3]:
            return True
        if _glob_to_regex(pattern).match(candidate):
            return True
    return False


def path_matches_secret_deny(
    token: str,
    policy: SecretDenyPolicy,
    *,
    home: Path | None = None,
) -> bool:
    """Return True if `token` matches a deny pattern and no allow pattern in `policy`."""
    cleaned = token.strip().strip("'\"")
    if not cleaned:
        return False
    # Strip shell redirection prefixes like `<.env`
    while cleaned and cleaned[0] in "<>":
        cleaned = cleaned[1:]
    if not cleaned:
        return False
    home_str = str(home if home is not None else Path.home()).rstrip("/")
    candidates = [cleaned]
    if cleaned.startswith("~/"):
        candidates.append(home_str + cleaned[1:])
    elif cleaned.startswith("$HOME/"):
        candidates.append(home_str + cleaned[5:])
    elif cleaned.startswith("${HOME}/"):
        candidates.append(home_str + cleaned[7:])
    elif cleaned.startswith(home_str + "/"):
        candidates.append("~" + cleaned[len(home_str) :])

    for cand in candidates:
        denied = any(_pattern_matches_candidate(p, cand, home_str) for p in policy.deny)
        if denied:
            allowed = any(_pattern_matches_candidate(p, cand, home_str) for p in policy.allow)
            if not allowed:
                return True
    return False


# ---- Strict value, URL, token, and argv redaction -----------------------------------------------

def _scrub_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[REDACTED:url]"
    netloc = parts.netloc
    if "@" in netloc:
        _, hostport = netloc.rsplit("@", 1)
        netloc = f"[REDACTED]@{hostport}"
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        scrubbed_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            k_low = k.lower()
            if k_low in _SENSITIVE_QUERY_KEYS or any(w in k_low for w in ("token", "secret", "pass", "key", "auth", "sig")):
                scrubbed_pairs.append((k, "[REDACTED]"))
            else:
                scrubbed_pairs.append((k, _scrub_tokens_only(v)))
        query = urlencode(scrubbed_pairs, safe="[]")
    fragment = "[REDACTED]" if parts.fragment and any(w in parts.fragment.lower() for w in ("token", "secret", "code", "auth")) else _scrub_tokens_only(parts.fragment)
    return urlunsplit((parts.scheme, netloc, parts.path, query, fragment))


def _scrub_tokens_only(text: str) -> str:
    out = _PEM_RE.sub("[REDACTED:private-key]", text)
    out = _JWT_RE.sub("[REDACTED:token]", out)
    out = _HIGH_RISK_TOKEN_RE.sub("[REDACTED:token]", out)
    out = _AUTH_SCHEME_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", out)
    return out


def scrub_text(text: str) -> str:
    """Scrub PEM private keys, URL userinfo/query secrets, auth headers, and high-risk token prefixes."""
    out = _URL_RE.sub(lambda m: _scrub_url(m.group(0)), text)
    out = _scrub_tokens_only(out)
    # Scrub `Authorization: ...` header values if present inline
    out = re.sub(
        r"(?i)\b(Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token|Cookie)\s*:\s*[^\r\n]+",
        lambda m: f"{m.group(1)}: [REDACTED]",
        out,
    )
    return out


def _is_sensitive_name(name: str) -> bool:
    low = name.lower()
    return any(word in low for word in _SENSITIVE_KEY_WORDS)


def redact_argv(
    argv: Sequence[str],
    policy: SecretDenyPolicy,
    *,
    home: Path | None = None,
) -> list[str]:
    """Redact secret file paths (per config/secret-deny.toml), env assignments, CLI secret flags, URLs, and tokens."""
    out: list[str] = []
    expect_secret_value = False
    expect_header_value = False
    for raw_arg in argv:
        arg = str(raw_arg)
        if expect_secret_value:
            out.append("[REDACTED]")
            expect_secret_value = False
            continue
        if expect_header_value:
            expect_header_value = False
            if ":" in arg:
                hdr_name, _ = arg.split(":", 1)
                if hdr_name.strip().lower() in _SENSITIVE_HEADERS:
                    out.append(f"{hdr_name.strip()}: [REDACTED]")
                    continue
            out.append(scrub_text(arg))
            continue

        low = arg.lower()
        if low in _SENSITIVE_CLI_FLAGS:
            out.append(arg)
            expect_secret_value = True
            continue
        if arg in ("-H", "--header"):
            out.append(arg)
            expect_header_value = True
            continue

        # `--flag=value` forms
        if arg.startswith("-") and "=" in arg:
            flag, rhs = arg.split("=", 1)
            if _is_sensitive_name(flag):
                out.append(f"{flag}=[REDACTED]")
                continue
            if path_matches_secret_deny(rhs, policy, home=home):
                out.append(f"{flag}=[REDACTED:secret-deny]")
                continue
            out.append(f"{flag}={scrub_text(rhs)}")
            continue

        # `ENV_VAR=value` assignments: keep variable name only, never value
        m_env = _ENV_ASSIGN_RE.match(arg)
        if m_env and not arg.startswith("-") and "://" not in m_env.group(1):
            var_name = m_env.group(1)
            if var_name.isupper() or _is_sensitive_name(var_name):
                out.append(f"{var_name}=[REDACTED]")
                continue

        # Secret-deny path match
        if path_matches_secret_deny(arg, policy, home=home):
            out.append("[REDACTED:secret-deny]")
            continue

        out.append(scrub_text(arg))
    return out


def sanitize_meta(
    raw_meta: Mapping[str, Any] | None,
    policy: SecretDenyPolicy,
    *,
    strict: bool = False,
    reason_mode: str = "keep",
    home: Path | None = None,
) -> dict[str, Any]:
    """Validate, allowlist-filter, and scrub structured event metadata.

    Forbidden keys (`env`, `prompt`, `model_output`, `message`, `content`, `secret_value`, etc.)
    and non-allowlisted keys are never written to the spool. With `strict=True`, supplying any
    forbidden or non-allowlisted key raises `AuditError`.
    """
    if reason_mode not in ("keep", "hash", "drop"):
        raise AuditError(f"invalid reason_mode {reason_mode!r}; expected keep, hash, or drop")
    if not raw_meta:
        return {}
    if not isinstance(raw_meta, Mapping):
        raise AuditError("metadata must be a JSON object")

    clean: dict[str, Any] = {}
    dropped = 0
    for key, value in raw_meta.items():
        if not isinstance(key, str):
            if strict:
                raise AuditError("metadata keys must be strings")
            dropped += 1
            continue
        k_low = key.lower()
        if k_low in FORBIDDEN_META_KEYS or key not in ALLOWED_META_KEYS:
            if strict:
                raise AuditError(f"forbidden or non-allowlisted metadata field: {key!r}")
            dropped += 1
            continue

        if key == "argv":
            if not isinstance(value, list) or not all(isinstance(x, (str, int, float)) for x in value):
                raise AuditError("meta.argv must be a list of strings")
            clean["argv"] = redact_argv([str(x) for x in value], policy, home=home)
        elif key == "reason":
            if value is None:
                continue
            reason_str = scrub_text(str(value))
            if reason_mode == "drop":
                continue
            if reason_mode == "hash":
                clean["reason_sha256"] = hashlib.sha256(reason_str.encode("utf-8")).hexdigest()
            else:
                clean["reason"] = reason_str
        elif key == "path":
            path_str = str(value)
            if path_matches_secret_deny(path_str, policy, home=home):
                clean["path"] = "[REDACTED:secret-deny]"
            else:
                clean["path"] = scrub_text(path_str)
        elif key == "secret_name":
            name_str = str(value).strip()
            if "=" in name_str or any(ch.isspace() for ch in name_str) or _HIGH_RISK_TOKEN_RE.search(name_str):
                raise AuditError("meta.secret_name must be a secret identifier, not a secret value")
            clean["secret_name"] = name_str
        elif isinstance(value, bool) or value is None or isinstance(value, (int, float)):
            clean[key] = value
        elif isinstance(value, str):
            clean[key] = scrub_text(value)
        elif isinstance(value, list):
            clean[key] = [
                scrub_text(x) if isinstance(x, str) else x
                for x in value
                if isinstance(x, (str, int, float, bool)) or x is None
            ]
        else:
            if strict:
                raise AuditError(f"unsupported nested metadata value for {key!r}")
            dropped += 1

    if dropped > 0:
        clean["dropped_meta_count"] = dropped
    return clean


# ---- Canonical hashing & safe filesystem primitives ---------------------------------------------

def compute_entry_hash(entry: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 `entry_hash = SHA-256(prev_hash + '\\n' + canonical_json(entry_without_entry_hash))`."""
    prev_hash = entry.get("prev_hash")
    if not isinstance(prev_hash, str) or not _HEX64_RE.match(prev_hash):
        raise AuditError(f"invalid prev_hash: {prev_hash!r}")
    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest_input = f"{prev_hash}\n{canonical}".encode("utf-8")
    return hashlib.sha256(digest_input).hexdigest()


def _refuse_if_symlink(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise AuditError(f"cannot inspect {label} {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise AuditError(f"refusing symlinked {label}: {path}")


def _ensure_safe_dir(path: Path) -> None:
    _refuse_if_symlink(path, "spool directory")
    if not path.exists():
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise AuditError(f"spool path is not a directory: {path}")
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise AuditError(f"refusing symlinked spool directory: {path}") from exc
        raise AuditError(f"cannot open spool directory {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _read_safe_file(path: Path) -> bytes | None:
    _refuse_if_symlink(path, "file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise AuditError(f"refusing symlinked file: {path}") from exc
        raise AuditError(f"cannot open file {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditError(f"refusing non-regular file: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _atomic_write_file(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    _refuse_if_symlink(path, "file")
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(tmp_fd, mode)
        with os.fdopen(tmp_fd, "wb") as fh:
            tmp_fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        _refuse_if_symlink(path, "file")
        os.replace(tmp_name, path)
    except BaseException:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


@contextlib.contextmanager
def _spool_lock(spool_dir: Path) -> Iterator[None]:
    _ensure_safe_dir(spool_dir)
    lock_path = spool_dir / LOCK_FILENAME
    _refuse_if_symlink(lock_path, "lock file")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise AuditError(f"refusing symlinked lock file: {lock_path}") from exc
        raise AuditError(f"cannot open lock file {lock_path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditError(f"lock path is not a regular file: {lock_path}")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _load_state(spool_dir: Path) -> dict[str, Any]:
    state_path = spool_dir / STATE_FILENAME
    raw = _read_safe_file(state_path)
    default_state: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "shipped_seq": 0,
        "shipped_hash": GENESIS_HASH,
        "last_ship_ok_at": None,
        "last_ship_attempt_at": None,
        "first_failure_at": None,
        "consecutive_failures": 0,
        "last_error": None,
    }
    if raw is None:
        return default_state
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuditError(f"corrupt state file {state_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise AuditError(f"corrupt state file {state_path}: expected JSON object")
    default_state.update(data)
    return default_state


def _save_state(spool_dir: Path, state: Mapping[str, Any]) -> None:
    state_path = spool_dir / STATE_FILENAME
    payload = (json.dumps(state, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_file(state_path, payload, mode=0o600)


def _parse_jsonl_bytes(raw: bytes, label: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse JSONL bytes into `(entries, findings)` without raising on per-line syntax corruption."""
    entries: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [], [{"kind": "invalid_utf8", "line": 0, "seq": None, "detail": f"{label}: invalid UTF-8 ({exc})"}]
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            findings.append({"kind": "invalid_json", "line": lineno, "seq": None, "detail": f"{label}:{lineno}: {exc}"})
            continue
        if not isinstance(obj, dict):
            findings.append({"kind": "invalid_record", "line": lineno, "seq": None, "detail": f"{label}:{lineno}: expected JSON object"})
            continue
        entries.append(obj)
    return entries, findings


def verify_chain(entries: Sequence[Mapping[str, Any]], *, label: str = "chain") -> list[dict[str, Any]]:
    """Verify hash-chain contiguity, schema, prev_hash linkage, and SHA-256 entry_hash for `entries`."""
    findings: list[dict[str, Any]] = []
    expected_seq: int | None = None
    expected_prev = GENESIS_HASH

    for idx, entry in enumerate(entries, start=1):
        if entry.get("schema") != SCHEMA_VERSION:
            findings.append({
                "kind": "invalid_schema",
                "line": idx,
                "seq": entry.get("seq"),
                "detail": f"{label} line {idx}: unexpected schema {entry.get('schema')!r}",
            })
        seq = entry.get("seq")
        if type(seq) is not int or seq < 1:
            findings.append({
                "kind": "invalid_seq",
                "line": idx,
                "seq": seq,
                "detail": f"{label} line {idx}: seq must be a positive integer, got {seq!r}",
            })
            continue
        if expected_seq is None:
            if seq != 1:
                findings.append({
                    "kind": "missing_genesis",
                    "line": idx,
                    "seq": seq,
                    "detail": f"{label} line {idx}: chain starts at seq={seq}, expected seq=1",
                })
            expected_seq = seq
        elif seq != expected_seq:
            findings.append({
                "kind": "seq_gap_or_order",
                "line": idx,
                "seq": seq,
                "detail": f"{label} line {idx}: expected seq={expected_seq}, found seq={seq}",
            })
            expected_seq = seq

        prev_hash = entry.get("prev_hash")
        if not isinstance(prev_hash, str) or not _HEX64_RE.match(prev_hash):
            findings.append({
                "kind": "invalid_prev_hash",
                "line": idx,
                "seq": seq,
                "detail": f"{label} seq={seq}: malformed prev_hash",
            })
        elif prev_hash != expected_prev:
            findings.append({
                "kind": "broken_link",
                "line": idx,
                "seq": seq,
                "detail": f"{label} seq={seq}: prev_hash mismatch (expected {expected_prev[:12]}..., got {prev_hash[:12]}...)",
            })

        recorded_hash = entry.get("entry_hash")
        if not isinstance(recorded_hash, str) or not _HEX64_RE.match(recorded_hash):
            findings.append({
                "kind": "invalid_entry_hash",
                "line": idx,
                "seq": seq,
                "detail": f"{label} seq={seq}: malformed entry_hash",
            })
        else:
            try:
                recomputed = compute_entry_hash(entry)
                if recomputed != recorded_hash:
                    findings.append({
                        "kind": "hash_mismatch",
                        "line": idx,
                        "seq": seq,
                        "detail": f"{label} seq={seq}: entry_hash mismatch (tampered record)",
                    })
            except AuditError as exc:
                findings.append({
                    "kind": "hash_error",
                    "line": idx,
                    "seq": seq,
                    "detail": f"{label} seq={seq}: {exc}",
                })

        if isinstance(recorded_hash, str) and _HEX64_RE.match(recorded_hash):
            expected_prev = recorded_hash
        expected_seq += 1

    return findings


def _load_jsonl_path(path: Path, label: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Load a single JSONL file or a directory of sorted `*.jsonl` files. Returns `(entries, findings, exists)`."""
    _refuse_if_symlink(path, label)
    if not path.exists():
        return [], [], False
    if path.is_dir():
        all_entries: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []
        for child in sorted(path.glob("*.jsonl"), key=lambda p: p.name):
            raw = _read_safe_file(child)
            if raw is None:
                continue
            entries, findings = _parse_jsonl_bytes(raw, f"{label}/{child.name}")
            all_entries.extend(entries)
            all_findings.extend(findings)
        return all_entries, all_findings, True
    raw = _read_safe_file(path)
    if raw is None:
        return [], [], False
    entries, findings = _parse_jsonl_bytes(raw, label)
    return entries, findings, True


# ---- Core operations: emit, ship, verify, status ------------------------------------------------

def emit_event(
    *,
    spool_dir: Path,
    event: str,
    source: str = "ade",
    host: str | None = None,
    meta: Mapping[str, Any] | None = None,
    argv: Sequence[str] | None = None,
    secret_deny_path: Path | None = None,
    strict_meta: bool = False,
    reason_mode: str = "keep",
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Construct a redacted, hash-chained `ade-audit-event-v1` entry and append it atomically to `spool.jsonl`."""
    event_id = _validate_identifier(event, "event")
    source_id = _validate_identifier(source, "source")
    host_id = _validate_identifier(host if host is not None else default_host(), "host")
    policy = load_secret_deny_policy(secret_deny_path)

    merged_meta: dict[str, Any] = dict(meta) if meta else {}
    if argv is not None:
        merged_meta["argv"] = list(argv)
    clean_meta = sanitize_meta(
        merged_meta,
        policy,
        strict=strict_meta,
        reason_mode=reason_mode,
    )

    ts = format_utc_timestamp(now if now is not None else parse_utc_timestamp(None))
    boot_id = read_boot_id()
    mono_ns = time.monotonic_ns()

    with _spool_lock(spool_dir):
        spool_path = spool_dir / SPOOL_FILENAME
        existing_bytes = _read_safe_file(spool_path) or b""
        entries, parse_findings = _parse_jsonl_bytes(existing_bytes, str(spool_path))
        if parse_findings:
            raise AuditError(f"cannot append to corrupt spool: {parse_findings[0]['detail']}")
        chain_findings = verify_chain(entries, label="spool")
        if chain_findings:
            raise AuditError(f"cannot append to tampered spool: {chain_findings[0]['detail']}")

        if entries:
            prev_seq = int(entries[-1]["seq"])
            prev_hash = str(entries[-1]["entry_hash"])
        else:
            prev_seq = 0
            prev_hash = GENESIS_HASH

        record: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "seq": prev_seq + 1,
            "ts": ts,
            "host": host_id,
            "source": source_id,
            "event": event_id,
            "boot_id": boot_id,
            "mono_ns": mono_ns,
            "prev_hash": prev_hash,
            "meta": clean_meta,
        }
        record["entry_hash"] = compute_entry_hash(record)
        line_bytes = (json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")

        if existing_bytes and not existing_bytes.endswith(b"\n"):
            new_bytes = existing_bytes + b"\n" + line_bytes
        else:
            new_bytes = existing_bytes + line_bytes
        _atomic_write_file(spool_path, new_bytes, mode=0o600)

    return record


def build_ssh_sink_argv(
    *,
    ssh_bin: str = "ssh",
    ssh_target: str,
    ssh_key: str | None = None,
    ssh_known_hosts: str | None = None,
) -> list[str]:
    """Build hardened argv-only SSH invocation for the append-only sink drop."""
    if not ssh_target or ssh_target.startswith("-") or any(ch.isspace() for ch in ssh_target):
        raise AuditError(f"invalid ssh_target: {ssh_target!r}")
    argv = [
        ssh_bin,
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "ClearAllForwardings=yes",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "PermitLocalCommand=no",
        "-o", "StrictHostKeyChecking=yes",
        "-T",
    ]
    if ssh_key:
        argv.extend(["-i", ssh_key])
    if ssh_known_hosts:
        argv.extend(["-o", f"UserKnownHostsFile={ssh_known_hosts}"])
    argv.extend(["--", ssh_target])
    return argv


def ship_spool(
    *,
    spool_dir: Path,
    sink_argv: Sequence[str] | None = None,
    ssh_bin: str = "ssh",
    ssh_target: str | None = None,
    ssh_key: str | None = None,
    ssh_known_hosts: str | None = None,
    max_batch: int = 0,
    timeout_s: int = DEFAULT_SHIP_TIMEOUT_S,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Ship unshipped spool entries to the sink, advancing the watermark ONLY on verified exit 0."""
    if sink_argv is not None:
        cmd_argv = [str(x) for x in sink_argv]
        if not cmd_argv:
            raise AuditError("sink_argv must not be empty")
    elif ssh_target:
        cmd_argv = build_ssh_sink_argv(
            ssh_bin=ssh_bin,
            ssh_target=ssh_target,
            ssh_key=ssh_key,
            ssh_known_hosts=ssh_known_hosts,
        )
    else:
        raise AuditError("shipping requires --sink-cmd / --sink-cmd-json or --ssh-target")

    now_ts = format_utc_timestamp(now if now is not None else parse_utc_timestamp(None))

    with _spool_lock(spool_dir):
        spool_path = spool_dir / SPOOL_FILENAME
        raw_bytes = _read_safe_file(spool_path) or b""
        entries, parse_findings = _parse_jsonl_bytes(raw_bytes, str(spool_path))
        if parse_findings:
            raise AuditError(f"cannot ship corrupt spool: {parse_findings[0]['detail']}")
        chain_findings = verify_chain(entries, label="spool")
        if chain_findings:
            raise AuditError(f"cannot ship tampered spool: {chain_findings[0]['detail']}")

        state = _load_state(spool_dir)
        shipped_seq = int(state.get("shipped_seq", 0))
        pending = [e for e in entries if int(e["seq"]) > shipped_seq]
        if max_batch > 0:
            batch = pending[:max_batch]
        else:
            batch = pending

        if not batch:
            return {
                "ok": True,
                "shipped_count": 0,
                "shipped_seq": shipped_seq,
                "backlog": 0,
                "last_ship_ok_at": state.get("last_ship_ok_at"),
            }

        payload_lines = [
            json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            for e in batch
        ]
        payload_bytes = ("\n".join(payload_lines) + "\n").encode("utf-8")

        state["last_ship_attempt_at"] = now_ts
        try:
            proc = subprocess.run(
                cmd_argv,
                input=payload_bytes,
                capture_output=True,
                timeout=timeout_s,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
            if not state.get("first_failure_at"):
                state["first_failure_at"] = now_ts
            state["last_error"] = scrub_text(f"{type(exc).__name__}: {exc}")[:240]
            _save_state(spool_dir, state)
            return {
                "ok": False,
                "shipped_count": 0,
                "shipped_seq": shipped_seq,
                "backlog": len(pending),
                "error": state["last_error"],
            }

        if proc.returncode != 0:
            stderr_snip = proc.stderr.decode("utf-8", errors="replace").strip().splitlines()
            reason = stderr_snip[0] if stderr_snip else f"sink exited with status {proc.returncode}"
            state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
            if not state.get("first_failure_at"):
                state["first_failure_at"] = now_ts
            state["last_error"] = scrub_text(reason)[:240]
            _save_state(spool_dir, state)
            return {
                "ok": False,
                "shipped_count": 0,
                "shipped_seq": shipped_seq,
                "backlog": len(pending),
                "returncode": proc.returncode,
                "error": state["last_error"],
            }

        # Verified exit 0 -> atomically advance watermark
        new_seq = int(batch[-1]["seq"])
        new_hash = str(batch[-1]["entry_hash"])
        state["shipped_seq"] = new_seq
        state["shipped_hash"] = new_hash
        state["last_ship_ok_at"] = now_ts
        state["first_failure_at"] = None
        state["consecutive_failures"] = 0
        state["last_error"] = None
        _save_state(spool_dir, state)

        remaining = len(pending) - len(batch)
        return {
            "ok": True,
            "shipped_count": len(batch),
            "shipped_seq": new_seq,
            "shipped_hash": new_hash,
            "backlog": remaining,
            "last_ship_ok_at": now_ts,
        }


def verify_logs(
    *,
    local_path: Path | None = None,
    sink_path: Path | None = None,
    spool_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify hash-chain integrity of local spool and compare against sink copy (or state watermark)."""
    findings: list[dict[str, Any]] = []
    if local_path is None and spool_dir is not None:
        local_path = spool_dir / SPOOL_FILENAME

    local_entries: list[dict[str, Any]] = []
    local_exists = False
    if local_path is not None:
        local_entries, l_parse, local_exists = _load_jsonl_path(local_path, "local")
        findings.extend(l_parse)
        findings.extend(verify_chain(local_entries, label="local"))

    sink_entries: list[dict[str, Any]] = []
    sink_exists = False
    if sink_path is not None:
        sink_entries, s_parse, sink_exists = _load_jsonl_path(sink_path, "sink")
        findings.extend(s_parse)
        findings.extend(verify_chain(sink_entries, label="sink"))
        if not sink_exists:
            findings.append({
                "kind": "sink_missing",
                "line": 0,
                "seq": None,
                "detail": f"sink path does not exist: {sink_path}",
            })

    unshipped_tail = 0
    if sink_path is not None and local_path is not None and sink_exists:
        if sink_entries and not local_exists:
            findings.append({
                "kind": "local_deleted",
                "line": 0,
                "seq": sink_entries[0].get("seq"),
                "detail": f"local log missing ({local_path}) while sink holds {len(sink_entries)} entries",
            })
        elif sink_entries and not local_entries:
            findings.append({
                "kind": "local_truncated",
                "line": 0,
                "seq": sink_entries[0].get("seq"),
                "detail": f"local log is empty while sink holds {len(sink_entries)} entries",
            })
        else:
            local_by_seq = {e.get("seq"): e for e in local_entries if type(e.get("seq")) is int}
            for s_entry in sink_entries:
                seq = s_entry.get("seq")
                if type(seq) is not int:
                    continue
                l_entry = local_by_seq.get(seq)
                if l_entry is None:
                    findings.append({
                        "kind": "local_missing_seq",
                        "line": 0,
                        "seq": seq,
                        "detail": f"seq={seq} exists in sink but is missing from local log (deleted or truncated)",
                    })
                    continue
                if l_entry.get("entry_hash") != s_entry.get("entry_hash"):
                    findings.append({
                        "kind": "local_sink_mismatch",
                        "line": 0,
                        "seq": seq,
                        "detail": f"seq={seq} entry_hash differs between local and sink (edited or forked local log)",
                    })
                elif json.dumps(l_entry, sort_keys=True) != json.dumps(s_entry, sort_keys=True):
                    findings.append({
                        "kind": "local_sink_payload_mismatch",
                        "line": 0,
                        "seq": seq,
                        "detail": f"seq={seq} payload differs between local and sink",
                    })
            if sink_entries and local_entries:
                sink_tip_seq = int(sink_entries[-1]["seq"])
                local_tip_seq = int(local_entries[-1]["seq"])
                if local_tip_seq > sink_tip_seq:
                    unshipped_tail = local_tip_seq - sink_tip_seq

    # Also compare against pinned watermark in state.json when spool_dir is provided
    if spool_dir is not None and sink_path is None:
        state_path = spool_dir / STATE_FILENAME
        if state_path.exists() or state_path.is_symlink():
            state = _load_state(spool_dir)
            shipped_seq = int(state.get("shipped_seq", 0))
            shipped_hash = str(state.get("shipped_hash", GENESIS_HASH))
            if shipped_seq > 0:
                local_tip_seq = int(local_entries[-1]["seq"]) if local_entries and type(local_entries[-1].get("seq")) is int else 0
                if local_tip_seq < shipped_seq:
                    findings.append({
                        "kind": "local_below_watermark",
                        "line": 0,
                        "seq": shipped_seq,
                        "detail": f"local tip seq={local_tip_seq} is behind shipped watermark seq={shipped_seq}",
                    })
                else:
                    match = [e for e in local_entries if e.get("seq") == shipped_seq]
                    if not match or match[0].get("entry_hash") != shipped_hash:
                        findings.append({
                            "kind": "watermark_hash_mismatch",
                            "line": 0,
                            "seq": shipped_seq,
                            "detail": f"local seq={shipped_seq} hash does not match shipped watermark",
                        })

    return {
        "ok": len(findings) == 0,
        "local_count": len(local_entries),
        "sink_count": len(sink_entries) if sink_path is not None else None,
        "unshipped_tail": unshipped_tail,
        "findings": findings,
    }


def check_status(
    *,
    spool_dir: Path,
    now: dt.datetime | None = None,
    warn_backlog: int = DEFAULT_WARN_BACKLOG,
    warn_oldest_age_s: int = DEFAULT_WARN_OLDEST_AGE_S,
    warn_outage_s: int = DEFAULT_WARN_OUTAGE_S,
    refuse_backlog: int | None = None,
    refuse_oldest_age_s: int | None = None,
    refuse_outage_s: int | None = None,
) -> dict[str, Any]:
    """Compute spool health status: warn by default, refuse ONLY when explicit refusal thresholds trigger."""
    now_dt = now if now is not None else parse_utc_timestamp(None)
    _refuse_if_symlink(spool_dir, "spool directory")
    if spool_dir.exists():
        _ensure_safe_dir(spool_dir)
        state = _load_state(spool_dir)
        spool_path = spool_dir / SPOOL_FILENAME
        raw_bytes = _read_safe_file(spool_path) or b""
    else:
        state = {
            "shipped_seq": 0,
            "shipped_hash": GENESIS_HASH,
            "last_ship_ok_at": None,
            "last_ship_attempt_at": None,
            "first_failure_at": None,
            "consecutive_failures": 0,
            "last_error": None,
        }
        raw_bytes = b""

    entries, parse_findings = _parse_jsonl_bytes(raw_bytes, str(spool_dir / SPOOL_FILENAME))
    chain_findings = parse_findings + verify_chain(entries, label="spool")
    chain_ok = len(chain_findings) == 0

    shipped_seq = int(state.get("shipped_seq", 0))
    unshipped = [e for e in entries if type(e.get("seq")) is int and int(e["seq"]) > shipped_seq]
    backlog = len(unshipped)

    oldest_unshipped_ts: str | None = None
    oldest_unshipped_age_s: int | None = None
    if unshipped:
        ts_raw = unshipped[0].get("ts")
        if isinstance(ts_raw, str):
            oldest_unshipped_ts = ts_raw
            try:
                oldest_dt = parse_utc_timestamp(ts_raw)
                oldest_unshipped_age_s = max(0, int((now_dt - oldest_dt).total_seconds()))
            except AuditError:
                oldest_unshipped_age_s = None

    first_failure_at = state.get("first_failure_at")
    outage_duration_s: int | None = None
    if isinstance(first_failure_at, str) and first_failure_at:
        try:
            fail_dt = parse_utc_timestamp(first_failure_at)
            outage_duration_s = max(0, int((now_dt - fail_dt).total_seconds()))
        except AuditError:
            outage_duration_s = None

    consecutive_failures = int(state.get("consecutive_failures", 0))
    warnings: list[str] = []
    refuse_reasons: list[str] = []

    if consecutive_failures > 0:
        warnings.append(f"sink unreachable / behind ({consecutive_failures} consecutive failure(s))")
    if backlog >= warn_backlog:
        warnings.append(f"spool behind ({backlog} unshipped entries >= warn threshold {warn_backlog})")
    if oldest_unshipped_age_s is not None and oldest_unshipped_age_s >= warn_oldest_age_s:
        warnings.append(f"spool stuck (oldest unshipped age {oldest_unshipped_age_s}s >= warn threshold {warn_oldest_age_s}s)")
    if outage_duration_s is not None and outage_duration_s >= warn_outage_s:
        warnings.append(f"sink silent (outage duration {outage_duration_s}s >= warn threshold {warn_outage_s}s)")

    # Opt-in refusal thresholds ONLY
    if refuse_backlog is not None and backlog >= refuse_backlog:
        refuse_reasons.append(f"backlog {backlog} >= refuse threshold {refuse_backlog}")
    if refuse_oldest_age_s is not None and oldest_unshipped_age_s is not None and oldest_unshipped_age_s >= refuse_oldest_age_s:
        refuse_reasons.append(f"oldest unshipped age {oldest_unshipped_age_s}s >= refuse threshold {refuse_oldest_age_s}s")
    if refuse_outage_s is not None and outage_duration_s is not None and outage_duration_s >= refuse_outage_s:
        refuse_reasons.append(f"sink outage {outage_duration_s}s >= refuse threshold {refuse_outage_s}s")

    if not chain_ok:
        health = "error"
        exit_code = EXIT_ERROR
    elif refuse_reasons:
        health = "refuse"
        exit_code = EXIT_REFUSE
    elif warnings:
        health = "warn"
        exit_code = EXIT_OK
    else:
        health = "ok"
        exit_code = EXIT_OK

    return {
        "health": health,
        "exit_code": exit_code,
        "chain_ok": chain_ok,
        "chain_findings": chain_findings,
        "total_entries": len(entries),
        "shipped_seq": shipped_seq,
        "backlog": backlog,
        "oldest_unshipped_ts": oldest_unshipped_ts,
        "oldest_unshipped_age_s": oldest_unshipped_age_s,
        "last_ship_ok_at": state.get("last_ship_ok_at"),
        "last_ship_attempt_at": state.get("last_ship_attempt_at"),
        "first_failure_at": first_failure_at,
        "outage_duration_s": outage_duration_s,
        "consecutive_failures": consecutive_failures,
        "last_error": state.get("last_error"),
        "warnings": warnings,
        "refuse_reasons": refuse_reasons,
    }
