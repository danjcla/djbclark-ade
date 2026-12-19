"""Hash-chained, secret-redacted audit spooler, shipper, verifier, and health checker (issue #1013).

Implements Slice 1 of the shared tamper-evident audit sink contract (`docs/audit-sink.md`):
- Envelope `ade-audit-event-v1` with per-`(host, source)` monotonic `seq`, `prev_hash`,
  and SHA-256 `entry_hash` stored in isolated `<spool-dir>/streams/<host>/<source>/` streams.
- Metadata allowlist filtering, forbidden-field stripping, `config/secret-deny.toml`
  redaction (including other-user home paths), best-effort CLI flag / header / shell `-c`
  / URL / token scrubbing, and `--argv-mode redact|argv0|drop` / `--reason-mode keep|hash|drop`.
- Integer-only canonical JSON (`allow_nan=False`, rejecting floats/`NaN`/`Infinity`) for
  cross-language hash determinism.
- Local `0700` spool/stream directories (tightened if pre-existing), `0600` `O_APPEND` + `fsync`
  emits with partial-write rollback and provable unpinned torn-tail recovery (`audit.torn_tail`),
  atomic `os.replace` state/compaction writes, `flock` serialization (with separate `ship.lock`
  so `emit` never stalls on slow SSH, and `LOCK_SH` reads for `status`/`verify`), and `O_NOFOLLOW`
  symlink refusal.
- Durable pinned watermarks (`checkpoint_seq`/`checkpoint_hash`, `shipped_seq`/`shipped_hash`,
  `last_seq`/`last_hash`) validated fail-closed across `emit`, `ship`, `status`, and `verify`.
- Argv-only SSH append-only drop (`BatchMode=yes`, `IdentitiesOnly=yes`, zero `shell=True`)
  or injectable sink command, advancing the watermark and compacting delivered records out of
  the active spool only on verified exit 0.
- Chain, checkpoint, and sink-copy tamper verification (`verify`) catching deleted, truncated,
  edited, reordered, inserted, cross-linked, or forged local or sink records.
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
import shlex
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
STREAMS_DIRNAME = "streams"
SPOOL_FILENAME = "spool.jsonl"
STATE_FILENAME = "state.json"
LOCK_FILENAME = "spool.lock"
SHIP_LOCK_FILENAME = "ship.lock"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_REFUSE = 3

DEFAULT_WARN_BACKLOG = 100
DEFAULT_WARN_OLDEST_AGE_S = 300
DEFAULT_WARN_OUTAGE_S = 300
DEFAULT_SHIP_TIMEOUT_S = 30

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}\Z")
_SAFE_STREAM_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_OTHER_HOME_RE = re.compile(r"^(?:/(?:home|Users|var/home)/[^/]+|/root)(/.*)\Z")
_SHELL_C_FLAG_RE = re.compile(r"^-[A-Za-z]*c\Z")
_SHELL_ASSIGN_RE = re.compile(
    r"""(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_]*)=(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s;&|()<>]+)"""
)
_PIPE_SECRET_RE = re.compile(
    r"(?i)\b(echo|printf)\s+[^|;&\n]+(\|\s*[^|;&\n]*\b(?:sudo\s+(?:-[A-Za-z]*S[A-Za-z]*|--stdin)|--password-stdin|--with-token|chpasswd|passwd)\b)"
)
_SHELL_SEP_SPLIT_RE = re.compile(r"(\s*(?:&&|\|\||[|;\n])\s*)")
_INLINE_SENSITIVE_HEADER_RE = re.compile(
    r"(?i)\b((?:Proxy-)?Authorization|Cookie|Set-Cookie|X-[A-Za-z0-9-]*(?:Token|Key|Secret|Auth|Pass|Cred|Session|Cookie)[A-Za-z0-9-]*)\s*:\s*[^\r\n'\"]+"
)
_INLINE_SENSITIVE_KV_RE = re.compile(
    r"(?i)\b(password|passwd|passphrase|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|auth[_-]?token|secret[_-]?key)\s*([:=])\s*[^\s,'\";]+"
)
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
    "--pass",
    "-pass",
    "--passin",
    "-passin",
    "--passout",
    "-passout",
    "--passphrase",
    "--secret",
    "--client-secret",
    "--api-key",
    "--apikey",
    "--auth",
    "--authorization",
    "--bearer",
    "--private-key",
    "--cookie",
    "--user",
})
_OPTIONAL_VALUE_SECRET_FLAGS = frozenset({
    "--with-token",
})
_AUTH_DASH_A_CMDS = frozenset({
    "redis-cli",
    "valkey-cli",
    "redis-benchmark",
    "valkey-benchmark",
})
_CMD_WRAPPER_BINARIES = frozenset({
    "sudo",
    "env",
    "timeout",
    "nohup",
    "nice",
    "exec",
    "command",
    "time",
})
_NON_PASSWORD_DASH_P_CMDS = frozenset({
    "mkdir",
    "cp",
    "ln",
    "rm",
    "ls",
    "patch",
    "ps",
    "kill",
    "lsof",
    "ss",
    "netstat",
    "ssh",
    "scp",
    "sftp",
    "nc",
    "ncat",
    "socat",
})
_USER_AUTH_DASH_U_CMDS = frozenset({
    "curl",
    "wget",
    "http",
    "https",
    "xh",
    "ftp",
    "sftp",
    "smbclient",
})
_SHELL_BINARIES = frozenset({
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "mksh",
    "fish",
    "csh",
    "tcsh",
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
    "dropped_bytes",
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
    """Return lowercased short hostname safe for audit envelopes and stream paths."""
    raw = socket.gethostname().split(".")[0].strip().lower()
    if raw and ".." not in raw and _SAFE_STREAM_TOKEN_RE.match(raw):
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


def _validate_stream_token(value: str, label: str) -> str:
    """Validate a path-safe `(host, source)` stream token (alnum + `._-`, no `/` or `..`)."""
    if not isinstance(value, str) or not value or ".." in value or not _SAFE_STREAM_TOKEN_RE.match(value):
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
    else:
        # Also match `~/` secret-deny patterns against other users' absolute home paths
        # (e.g. `/home/x/.aws/credentials`, `/Users/alice/.ssh/id_ed25519`, `/root/.netrc`).
        m_other = _OTHER_HOME_RE.match(cleaned)
        if m_other:
            candidates.append("~" + m_other.group(1))

    for cand in candidates:
        denied = any(_pattern_matches_candidate(p, cand, home_str) for p in policy.deny)
        if denied:
            allowed = any(_pattern_matches_candidate(p, cand, home_str) for p in policy.allow)
            if not allowed:
                return True
    return False


# ---- Defense-in-depth value, URL, token, shell, and argv redaction ------------------------------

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
    """Best-effort scrub of PEM keys, URL credentials, auth/X-*-Token headers, inline secret k=v, and tokens."""
    out = _URL_RE.sub(lambda m: _scrub_url(m.group(0)), text)
    out = _scrub_tokens_only(out)
    out = _INLINE_SENSITIVE_HEADER_RE.sub(lambda m: f"{m.group(1)}: [REDACTED]", out)
    out = _INLINE_SENSITIVE_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", out)
    return out


def _is_sensitive_name(name: str) -> bool:
    low = name.lower()
    return any(word in low for word in _SENSITIVE_KEY_WORDS)


def _scrub_shell_command(
    cmd: str,
    policy: SecretDenyPolicy,
    *,
    home: Path | None = None,
    _depth: int = 0,
) -> str:
    """Best-effort scrub of shell `-c` command strings (env assignments, piped passwords, nested flags/paths)."""
    out = scrub_text(cmd)
    if _depth >= 3:
        return out

    # Scrub `echo <secret> | sudo -S ...`, `printf <secret> | docker login --password-stdin`, etc.
    out = _PIPE_SECRET_RE.sub(lambda m: f"{m.group(1)} [REDACTED] {m.group(2)}", out)

    # Scrub `export API_KEY=val` and inline `SECRET_VAR=val` shell assignments
    def _repl_assign(m: re.Match) -> str:
        var_name = m.group(1)
        if var_name.isupper() or _is_sensitive_name(var_name):
            return f"{var_name}=[REDACTED]"
        return m.group(0)

    out = _SHELL_ASSIGN_RE.sub(_repl_assign, out)

    # Scrub per-command segments using redact_argv when shell tokenization succeeds
    parts = _SHELL_SEP_SPLIT_RE.split(out)
    rebuilt: list[str] = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1 or not part.strip():
            rebuilt.append(part)
            continue
        try:
            tokens = shlex.split(part)
        except ValueError:
            rebuilt.append(part)
            continue
        if not tokens:
            rebuilt.append(part)
            continue
        redacted = redact_argv(tokens, policy, home=home, _depth=_depth + 1)
        if redacted == tokens:
            rebuilt.append(part)
        else:
            rebuilt.append(" ".join(
                shlex.quote(t) if (not t or any(ch.isspace() for ch in t)) else t
                for t in redacted
            ))
    return "".join(rebuilt)


def redact_argv(
    argv: Sequence[str],
    policy: SecretDenyPolicy,
    *,
    home: Path | None = None,
    _depth: int = 0,
) -> list[str]:
    """Best-effort redaction of secret file paths, env assignments, CLI secret flags, headers, shell `-c`, URLs, and tokens."""
    out: list[str] = []
    cmd0 = os.path.basename(str(argv[0])).lower() if argv else ""
    seen_lower: list[str] = []
    in_shell = False
    in_auth_dash_a_cmd = cmd0 in _AUTH_DASH_A_CMDS
    expect_secret_value = False
    expect_optional_secret_value = False
    expect_dash_u_value = False
    expect_header_value = False
    expect_shell_cmd = False

    for raw_arg in argv:
        arg = str(raw_arg)
        low = arg.lower()

        if expect_secret_value:
            out.append("[REDACTED]")
            expect_secret_value = False
            seen_lower.append("[redacted]")
            continue

        if expect_optional_secret_value:
            expect_optional_secret_value = False
            if not arg.startswith("-"):
                out.append("[REDACTED]")
                seen_lower.append("[redacted]")
                continue
            # Flag immediately follows optional-value flag (e.g. `gh auth login --with-token --hostname x`)

        if expect_dash_u_value:
            expect_dash_u_value = False
            if not arg.startswith("-") and (":" in arg or cmd0 in _USER_AUTH_DASH_U_CMDS):
                out.append("[REDACTED]")
                seen_lower.append("[redacted]")
                continue

        if expect_header_value:
            expect_header_value = False
            if ":" in arg:
                hdr_name, _ = arg.split(":", 1)
                hdr_clean = hdr_name.strip()
                if hdr_clean.lower() in _SENSITIVE_HEADERS or _is_sensitive_name(hdr_clean):
                    out.append(f"{hdr_clean}: [REDACTED]")
                    seen_lower.append("[redacted]")
                    continue
            out.append(scrub_text(arg))
            seen_lower.append(low)
            continue

        if expect_shell_cmd:
            expect_shell_cmd = False
            out.append(_scrub_shell_command(arg, policy, home=home, _depth=_depth))
            seen_lower.append("[shell-cmd]")
            continue

        arg_base = os.path.basename(arg).lower()
        if arg_base in _SHELL_BINARIES:
            in_shell = True
        if cmd0 in _CMD_WRAPPER_BINARIES and arg_base in _AUTH_DASH_A_CMDS:
            in_auth_dash_a_cmd = True

        if in_shell and _SHELL_C_FLAG_RE.match(arg):
            out.append(arg)
            expect_shell_cmd = True
            seen_lower.append(low)
            continue

        if low in _SENSITIVE_CLI_FLAGS:
            out.append(arg)
            expect_secret_value = True
            seen_lower.append(low)
            continue

        if low in _OPTIONAL_VALUE_SECRET_FLAGS:
            out.append(arg)
            expect_optional_secret_value = True
            seen_lower.append(low)
            continue

        if arg in ("-H", "--header"):
            out.append(arg)
            expect_header_value = True
            seen_lower.append(low)
            continue

        # Scoped `-a` password flags (e.g. `redis-cli -a <pw>`, `redis-cli -a<pw>`, `valkey-cli -a <pw>`).
        # Unrelated tools (`ls -a`, `git commit -a`, `cp -a`) are untouched.
        if in_auth_dash_a_cmd:
            if arg == "-a":
                out.append(arg)
                expect_secret_value = True
                seen_lower.append(low)
                continue
            if arg.startswith("-a=") and len(arg) > 3:
                out.append("-a=[REDACTED]")
                seen_lower.append("-a=[redacted]")
                continue
            if arg.startswith("-a") and len(arg) > 2 and not arg.startswith("--"):
                out.append("-a[REDACTED]")
                seen_lower.append("-a[redacted]")
                continue

        # Named sensitive single-dash `flag=value` forms (e.g. `-passin=pass:X`, `-passout=pass:X`, `-pass=pass:X`)
        # handled before attached `-p<password>` so the flag name stays intact while `mysql -pfoo=bar` still redacts.
        if arg.startswith("-") and "=" in arg:
            eq_flag, _ = arg.split("=", 1)
            if eq_flag.lower() in _SENSITIVE_CLI_FLAGS:
                out.append(f"{eq_flag}=[REDACTED]")
                seen_lower.append(eq_flag.lower())
                continue

        if arg == "-p":
            out.append(arg)
            is_non_pw_p = (
                cmd0 in _NON_PASSWORD_DASH_P_CMDS
                or (cmd0 in ("docker", "podman") and "login" not in seen_lower)
            )
            if not is_non_pw_p:
                expect_optional_secret_value = True
            seen_lower.append(low)
            continue

        # Attached short password flag like `mysql -phunter2` or `sshpass -phunter2`
        if arg.startswith("-p") and len(arg) > 2 and not arg.startswith("--"):
            out.append("-p[REDACTED]")
            seen_lower.append("-p[redacted]")
            continue

        if arg == "-u":
            out.append(arg)
            expect_dash_u_value = True
            seen_lower.append(low)
            continue

        # Attached `-ualice:pw` credential form
        if arg.startswith("-u") and len(arg) > 2 and not arg.startswith("--") and ":" in arg[2:]:
            out.append("-u[REDACTED]")
            seen_lower.append("-u[redacted]")
            continue

        # `--flag=value` forms
        if arg.startswith("-") and "=" in arg:
            flag, rhs = arg.split("=", 1)
            flag_low = flag.lower()
            if flag_low in ("-u", "--user") or _is_sensitive_name(flag):
                out.append(f"{flag}=[REDACTED]")
                seen_lower.append(flag_low)
                continue
            if path_matches_secret_deny(rhs, policy, home=home):
                out.append(f"{flag}=[REDACTED:secret-deny]")
                seen_lower.append(flag_low)
                continue
            out.append(f"{flag}={scrub_text(rhs)}")
            seen_lower.append(flag_low)
            continue

        # `ENV_VAR=value` assignments: keep variable name only, never value
        m_env = _ENV_ASSIGN_RE.match(arg)
        if m_env and not arg.startswith("-") and "://" not in m_env.group(1):
            var_name = m_env.group(1)
            if var_name.isupper() or _is_sensitive_name(var_name):
                out.append(f"{var_name}=[REDACTED]")
                seen_lower.append(var_name.lower())
                continue

        # Secret-deny path match
        if path_matches_secret_deny(arg, policy, home=home):
            out.append("[REDACTED:secret-deny]")
            seen_lower.append("[redacted]")
            continue

        out.append(scrub_text(arg))
        seen_lower.append(low)
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token!r} is forbidden")


def _assert_canonical_json_value(value: Any, label: str = "entry") -> None:
    """Enforce integer-only canonical JSON (reject floats, NaN, and Infinity for cross-language determinism)."""
    if type(value) is float:
        raise AuditError(f"floating-point values are not allowed in canonical audit JSON ({label}); use integers or strings")
    if isinstance(value, Mapping):
        for k, v in value.items():
            if not isinstance(k, str):
                raise AuditError(f"canonical audit JSON keys must be strings ({label})")
            _assert_canonical_json_value(v, f"{label}.{k}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _assert_canonical_json_value(item, f"{label}[{idx}]")
    elif value is not None and not isinstance(value, (str, bool, int)):
        raise AuditError(f"unsupported value type {type(value).__name__} in canonical audit JSON ({label})")


def sanitize_meta(
    raw_meta: Mapping[str, Any] | None,
    policy: SecretDenyPolicy,
    *,
    strict: bool = False,
    reason_mode: str = "keep",
    argv_mode: str = "redact",
    home: Path | None = None,
) -> dict[str, Any]:
    """Validate, allowlist-filter, and scrub structured event metadata.

    Forbidden keys (`env`, `prompt`, `model_output`, `message`, `content`, `secret_value`, etc.)
    and non-allowlisted keys are never written to the spool. With `strict=True`, supplying any
    forbidden or non-allowlisted key raises `AuditError`. Floats (`NaN`, `Infinity`, decimals)
    are rejected so canonical JSON hashes remain byte-identical across Python, Rust, and JS.
    """
    if reason_mode not in ("keep", "hash", "drop"):
        raise AuditError(f"invalid reason_mode {reason_mode!r}; expected keep, hash, or drop")
    if argv_mode not in ("redact", "argv0", "drop"):
        raise AuditError(f"invalid argv_mode {argv_mode!r}; expected redact, argv0, or drop")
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
            if not isinstance(value, list) or not all(
                isinstance(x, str) or (type(x) is int) for x in value
            ):
                raise AuditError("meta.argv must be a list of strings")
            if argv_mode == "drop":
                continue
            if argv_mode == "argv0":
                if not value:
                    clean["argv"] = []
                else:
                    first = str(value[0])
                    if path_matches_secret_deny(first, policy, home=home):
                        clean["argv"] = ["[REDACTED:secret-deny]"]
                    else:
                        clean["argv"] = [scrub_text(first)]
            else:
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
        elif type(value) is float:
            raise AuditError(
                f"floating-point value for meta.{key!r} is not allowed in canonical audit JSON; use an integer or string"
            )
        elif isinstance(value, bool) or value is None or type(value) is int:
            clean[key] = value
        elif isinstance(value, str):
            clean[key] = scrub_text(value)
        elif isinstance(value, list):
            sanitized_items: list[Any] = []
            for item in value:
                if type(item) is float:
                    raise AuditError(
                        f"floating-point value in meta.{key!r} is not allowed in canonical audit JSON; use integers or strings"
                    )
                if isinstance(item, str):
                    sanitized_items.append(scrub_text(item))
                elif isinstance(item, bool) or item is None or type(item) is int:
                    sanitized_items.append(item)
            clean[key] = sanitized_items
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
    _assert_canonical_json_value(payload, "entry")
    try:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise AuditError(f"cannot serialize canonical audit entry: {exc}") from exc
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


def _check_safe_existing_dir(
    path: Path,
    label: str = "spool directory",
    *,
    tighten_mode: int | None = None,
) -> bool:
    """Return True if `path` exists and is a non-symlinked directory, False if absent, else raise."""
    _refuse_if_symlink(path, label)
    if not path.exists():
        return False
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise AuditError(f"{label} path is not a directory: {path}")
        if tighten_mode is not None and stat.S_IMODE(st.st_mode) != tighten_mode:
            os.fchmod(fd, tighten_mode)
        return True
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise AuditError(f"refusing symlinked {label}: {path}") from exc
        raise AuditError(f"cannot open {label} {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _ensure_safe_dir(path: Path, label: str = "spool directory") -> None:
    _refuse_if_symlink(path, label)
    if not path.exists():
        try:
            path.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(path, 0o700)
        except OSError as exc:
            raise AuditError(f"cannot create {label} {path}: {exc}") from exc
    _check_safe_existing_dir(path, label, tighten_mode=0o700)


def _check_no_root_symlinks(spool_dir: Path) -> None:
    for name in (STREAMS_DIRNAME, SPOOL_FILENAME, STATE_FILENAME, LOCK_FILENAME, SHIP_LOCK_FILENAME):
        _refuse_if_symlink(spool_dir / name, f"spool entry ({name})")


def stream_dir_path(spool_dir: Path, host: str, source: str) -> Path:
    """Return the isolated per-`(host, source)` stream directory `<spool_dir>/streams/<host>/<source>`."""
    host_id = _validate_stream_token(host, "host")
    source_id = _validate_stream_token(source, "source")
    return spool_dir / STREAMS_DIRNAME / host_id / source_id


def _ensure_stream_dir(spool_dir: Path, host: str, source: str) -> Path:
    host_id = _validate_stream_token(host, "host")
    source_id = _validate_stream_token(source, "source")
    _ensure_safe_dir(spool_dir, "spool directory")
    _check_no_root_symlinks(spool_dir)
    streams_root = spool_dir / STREAMS_DIRNAME
    _ensure_safe_dir(streams_root, "streams directory")
    host_dir = streams_root / host_id
    _ensure_safe_dir(host_dir, "host stream directory")
    src_dir = host_dir / source_id
    _ensure_safe_dir(src_dir, "source stream directory")
    return src_dir


def discover_streams(
    spool_dir: Path,
    *,
    host: str | None = None,
    source: str | None = None,
) -> list[tuple[str, str, Path]]:
    """Discover isolated `(host, source, stream_dir)` entries under `<spool_dir>/streams/`."""
    host_filter = _validate_stream_token(host, "host") if host is not None else None
    source_filter = _validate_stream_token(source, "source") if source is not None else None
    if not _check_safe_existing_dir(spool_dir, "spool directory"):
        return []
    _check_no_root_symlinks(spool_dir)
    streams_root = spool_dir / STREAMS_DIRNAME
    if not _check_safe_existing_dir(streams_root, "streams directory"):
        return []

    if host_filter is not None and source_filter is not None:
        host_dir = streams_root / host_filter
        if not _check_safe_existing_dir(host_dir, "host stream directory"):
            return []
        src_dir = host_dir / source_filter
        if not _check_safe_existing_dir(src_dir, "source stream directory"):
            return []
        return [(host_filter, source_filter, src_dir)]

    found: list[tuple[str, str, Path]] = []
    for host_dir in sorted(streams_root.iterdir(), key=lambda p: p.name):
        _refuse_if_symlink(host_dir, "host stream directory")
        if not host_dir.is_dir():
            continue
        h_name = host_dir.name
        if host_filter is not None and h_name != host_filter:
            continue
        _validate_stream_token(h_name, "host")
        _check_safe_existing_dir(host_dir, "host stream directory")
        for src_dir in sorted(host_dir.iterdir(), key=lambda p: p.name):
            _refuse_if_symlink(src_dir, "source stream directory")
            if not src_dir.is_dir():
                continue
            s_name = src_dir.name
            if source_filter is not None and s_name != source_filter:
                continue
            _validate_stream_token(s_name, "source")
            _check_safe_existing_dir(src_dir, "source stream directory")
            found.append((h_name, s_name, src_dir))
    return found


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


def _append_safe_file(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Append `data` via `O_APPEND | O_NOFOLLOW` + `fsync`, rolling back partial writes on error."""
    _refuse_if_symlink(path, "file")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise AuditError(f"refusing symlinked file: {path}") from exc
        raise AuditError(f"cannot open file for append {path}: {exc}") from exc
    pre_size: int | None = None
    wrote_any = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditError(f"refusing non-regular file: {path}")
        pre_size = st.st_size
        os.fchmod(fd, mode)
        view = memoryview(data)
        total = 0
        while total < len(view):
            written = os.write(fd, view[total:])
            if written <= 0:
                raise AuditError(f"short write appending to {path}")
            wrote_any = True
            total += written
        os.fsync(fd)
    except (OSError, AuditError) as exc:
        if pre_size is not None and wrote_any:
            try:
                os.ftruncate(fd, pre_size)
                os.fsync(fd)
            except OSError:
                pass
        if isinstance(exc, AuditError):
            raise
        raise AuditError(f"failed appending to {path}: {exc}") from exc
    finally:
        os.close(fd)


def _atomic_write_file(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    _refuse_if_symlink(path, "file")
    tmp_fd = -1
    tmp_name: str | None = None
    try:
        tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
        os.fchmod(tmp_fd, mode)
        with os.fdopen(tmp_fd, "wb") as fh:
            tmp_fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        _refuse_if_symlink(path, "file")
        os.replace(tmp_name, path)
    except OSError as exc:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise AuditError(f"failed atomically writing {path}: {exc}") from exc
    except BaseException:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise


@contextlib.contextmanager
def _exclusive_lock(stream_dir: Path, filename: str, label: str) -> Iterator[None]:
    _ensure_safe_dir(stream_dir, "stream directory")
    lock_path = stream_dir / filename
    _refuse_if_symlink(lock_path, label)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise AuditError(f"refusing symlinked {label}: {lock_path}") from exc
        raise AuditError(f"cannot open {label} {lock_path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditError(f"{label} path is not a regular file: {lock_path}")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@contextlib.contextmanager
def _spool_lock(stream_dir: Path) -> Iterator[None]:
    with _exclusive_lock(stream_dir, LOCK_FILENAME, "lock file"):
        yield


@contextlib.contextmanager
def _ship_lock(stream_dir: Path) -> Iterator[None]:
    with _exclusive_lock(stream_dir, SHIP_LOCK_FILENAME, "ship lock file"):
        yield


@contextlib.contextmanager
def _spool_read_lock(stream_dir: Path) -> Iterator[None]:
    """Acquire a shared `LOCK_SH` on `spool.lock` if present (read-only safe; never creates files)."""
    lock_path = stream_dir / LOCK_FILENAME
    _refuse_if_symlink(lock_path, "lock file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags)
    except FileNotFoundError:
        yield
        return
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise AuditError(f"refusing symlinked lock file: {lock_path}") from exc
        raise AuditError(f"cannot open lock file {lock_path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditError(f"lock path is not a regular file: {lock_path}")
        fcntl.flock(fd, fcntl.LOCK_SH)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _default_state(host: str | None = None, source: str | None = None) -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "host": host,
        "source": source,
        "checkpoint_seq": 0,
        "checkpoint_hash": GENESIS_HASH,
        "shipped_seq": 0,
        "shipped_hash": GENESIS_HASH,
        "last_seq": 0,
        "last_hash": GENESIS_HASH,
        "pending_checkpoint_seq": None,
        "pending_checkpoint_hash": None,
        "last_ship_ok_at": None,
        "last_ship_attempt_at": None,
        "first_failure_at": None,
        "consecutive_failures": 0,
        "last_error": None,
    }


def _load_state_file(
    state_path: Path,
    *,
    host: str | None = None,
    source: str | None = None,
) -> tuple[dict[str, Any], bool]:
    raw = _read_safe_file(state_path)
    state = _default_state(host=host, source=source)
    if raw is None:
        return state, False
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise AuditError(f"corrupt state file {state_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise AuditError(f"corrupt state file {state_path}: expected JSON object")
    state.update(data)
    # Backward compatibility if a legacy state.json only persisted shipped_seq/shipped_hash
    if "last_seq" not in data and "shipped_seq" in data:
        state["last_seq"] = data["shipped_seq"]
        state["last_hash"] = data.get("shipped_hash", GENESIS_HASH)
    return state, True


def _load_state(stream_dir: Path, *, host: str | None = None, source: str | None = None) -> tuple[dict[str, Any], bool]:
    return _load_state_file(stream_dir / STATE_FILENAME, host=host, source=source)


def _save_state(stream_dir: Path, state: Mapping[str, Any]) -> None:
    state_path = stream_dir / STATE_FILENAME
    payload = (json.dumps(state, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    _atomic_write_file(state_path, payload, mode=0o600)


def _is_nonneg_int(val: Any) -> bool:
    return type(val) is int and val >= 0


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val))


def _validate_state_fields(
    state: Mapping[str, Any],
    *,
    expected_host: str | None = None,
    expected_source: str | None = None,
    label: str = "state.json",
) -> list[dict[str, Any]]:
    """Validate internal invariants of a loaded `state.json` object."""
    findings: list[dict[str, Any]] = []
    if state.get("schema") != SCHEMA_VERSION:
        findings.append({
            "kind": "corrupt_state",
            "line": 0,
            "seq": None,
            "detail": f"{label}: unexpected schema {state.get('schema')!r}",
        })

    st_host = state.get("host")
    st_source = state.get("source")
    if st_host is not None:
        if not isinstance(st_host, str) or ".." in st_host or not _SAFE_STREAM_TOKEN_RE.match(st_host):
            findings.append({
                "kind": "corrupt_state",
                "line": 0,
                "seq": None,
                "detail": f"{label}: invalid host {st_host!r}",
            })
        elif expected_host is not None and st_host != expected_host:
            findings.append({
                "kind": "stream_identity_mismatch",
                "line": 0,
                "seq": None,
                "detail": f"{label}: host={st_host!r} does not match stream host {expected_host!r}",
            })
    if st_source is not None:
        if not isinstance(st_source, str) or ".." in st_source or not _SAFE_STREAM_TOKEN_RE.match(st_source):
            findings.append({
                "kind": "corrupt_state",
                "line": 0,
                "seq": None,
                "detail": f"{label}: invalid source {st_source!r}",
            })
        elif expected_source is not None and st_source != expected_source:
            findings.append({
                "kind": "stream_identity_mismatch",
                "line": 0,
                "seq": None,
                "detail": f"{label}: source={st_source!r} does not match stream source {expected_source!r}",
            })

    cp_seq = state.get("checkpoint_seq")
    cp_hash = state.get("checkpoint_hash")
    sh_seq = state.get("shipped_seq")
    sh_hash = state.get("shipped_hash")
    last_seq = state.get("last_seq")
    last_hash = state.get("last_hash")

    for name, seq_val, hash_val in (
        ("checkpoint", cp_seq, cp_hash),
        ("shipped", sh_seq, sh_hash),
        ("last", last_seq, last_hash),
    ):
        if not _is_nonneg_int(seq_val):
            findings.append({
                "kind": "corrupt_state",
                "line": 0,
                "seq": None,
                "detail": f"{label}: {name}_seq must be a non-negative integer, got {seq_val!r}",
            })
        if not _is_hex64(hash_val):
            findings.append({
                "kind": "corrupt_state",
                "line": 0,
                "seq": None,
                "detail": f"{label}: {name}_hash must be a 64-hex SHA-256 digest",
            })
        elif _is_nonneg_int(seq_val) and seq_val == 0 and hash_val != GENESIS_HASH:
            findings.append({
                "kind": "corrupt_state",
                "line": 0,
                "seq": 0,
                "detail": f"{label}: {name}_seq=0 must pin GENESIS hash",
            })

    if findings:
        return findings

    if not (cp_seq <= sh_seq <= last_seq):
        findings.append({
            "kind": "corrupt_state",
            "line": 0,
            "seq": sh_seq,
            "detail": (
                f"{label}: invalid watermark ordering "
                f"(checkpoint_seq={cp_seq}, shipped_seq={sh_seq}, last_seq={last_seq})"
            ),
        })
    if cp_seq == sh_seq and cp_hash != sh_hash:
        findings.append({
            "kind": "corrupt_state",
            "line": 0,
            "seq": cp_seq,
            "detail": f"{label}: checkpoint_hash != shipped_hash at seq={cp_seq}",
        })
    if sh_seq == last_seq and sh_hash != last_hash:
        findings.append({
            "kind": "corrupt_state",
            "line": 0,
            "seq": sh_seq,
            "detail": f"{label}: shipped_hash != last_hash at seq={sh_seq}",
        })
    if cp_seq == last_seq and cp_hash != last_hash:
        findings.append({
            "kind": "corrupt_state",
            "line": 0,
            "seq": cp_seq,
            "detail": f"{label}: checkpoint_hash != last_hash at seq={cp_seq}",
        })

    p_seq = state.get("pending_checkpoint_seq")
    p_hash = state.get("pending_checkpoint_hash")
    if (p_seq is None) != (p_hash is None):
        findings.append({
            "kind": "corrupt_state",
            "line": 0,
            "seq": None,
            "detail": f"{label}: pending_checkpoint_seq and pending_checkpoint_hash must both be set or both null",
        })
    elif p_seq is not None:
        if not _is_nonneg_int(p_seq) or not _is_hex64(p_hash) or not (cp_seq <= p_seq <= sh_seq):
            findings.append({
                "kind": "corrupt_state",
                "line": 0,
                "seq": None,
                "detail": f"{label}: invalid pending checkpoint ({p_seq!r})",
            })
        elif p_seq == sh_seq and p_hash != sh_hash:
            findings.append({
                "kind": "corrupt_state",
                "line": 0,
                "seq": p_seq,
                "detail": f"{label}: pending_checkpoint_hash != shipped_hash at seq={p_seq}",
            })
    return findings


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
            obj = json.loads(line, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            findings.append({"kind": "invalid_json", "line": lineno, "seq": None, "detail": f"{label}:{lineno}: {exc}"})
            continue
        if not isinstance(obj, dict):
            findings.append({"kind": "invalid_record", "line": lineno, "seq": None, "detail": f"{label}:{lineno}: expected JSON object"})
            continue
        entries.append(obj)
    return entries, findings


def verify_chain(
    entries: Sequence[Mapping[str, Any]],
    *,
    label: str = "chain",
    start_seq: int = 1,
    start_prev_hash: str = GENESIS_HASH,
    expected_host: str | None = None,
    expected_source: str | None = None,
) -> list[dict[str, Any]]:
    """Verify hash-chain contiguity, schema, stream isolation, prev_hash linkage, and SHA-256 entry_hash."""
    findings: list[dict[str, Any]] = []
    expected_seq: int | None = None
    expected_prev = start_prev_hash
    stream_identity: tuple[str, str] | None = None

    for idx, entry in enumerate(entries, start=1):
        if entry.get("schema") != SCHEMA_VERSION:
            findings.append({
                "kind": "invalid_schema",
                "line": idx,
                "seq": entry.get("seq"),
                "detail": f"{label} line {idx}: unexpected schema {entry.get('schema')!r}",
            })

        rec_host = entry.get("host")
        rec_source = entry.get("source")
        if not isinstance(rec_host, str) or ".." in rec_host or not _SAFE_STREAM_TOKEN_RE.match(rec_host):
            findings.append({
                "kind": "invalid_host",
                "line": idx,
                "seq": entry.get("seq"),
                "detail": f"{label} line {idx}: invalid host {rec_host!r}",
            })
        elif expected_host is not None and rec_host != expected_host:
            findings.append({
                "kind": "host_mismatch",
                "line": idx,
                "seq": entry.get("seq"),
                "detail": f"{label} line {idx}: record host={rec_host!r} != stream host={expected_host!r}",
            })

        if not isinstance(rec_source, str) or ".." in rec_source or not _SAFE_STREAM_TOKEN_RE.match(rec_source):
            findings.append({
                "kind": "invalid_source",
                "line": idx,
                "seq": entry.get("seq"),
                "detail": f"{label} line {idx}: invalid source {rec_source!r}",
            })
        elif expected_source is not None and rec_source != expected_source:
            findings.append({
                "kind": "source_mismatch",
                "line": idx,
                "seq": entry.get("seq"),
                "detail": f"{label} line {idx}: record source={rec_source!r} != stream source={expected_source!r}",
            })

        if isinstance(rec_host, str) and isinstance(rec_source, str):
            if stream_identity is None:
                stream_identity = (rec_host, rec_source)
            elif (rec_host, rec_source) != stream_identity:
                findings.append({
                    "kind": "mixed_stream",
                    "line": idx,
                    "seq": entry.get("seq"),
                    "detail": (
                        f"{label} line {idx}: mixed stream ({rec_host}/{rec_source}) "
                        f"inside chain ({stream_identity[0]}/{stream_identity[1]})"
                    ),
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
            if seq != start_seq:
                kind = "missing_genesis" if start_seq == 1 else "spool_anchor_mismatch"
                findings.append({
                    "kind": kind,
                    "line": idx,
                    "seq": seq,
                    "detail": f"{label} line {idx}: chain starts at seq={seq}, expected seq={start_seq}",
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


def _validate_stream_spool(
    *,
    entries: Sequence[Mapping[str, Any]],
    parse_findings: Sequence[Mapping[str, Any]],
    spool_exists: bool,
    state: Mapping[str, Any],
    state_exists: bool,
    label: str = "spool",
    expected_host: str | None = None,
    expected_source: str | None = None,
) -> tuple[list[dict[str, Any]], int, str]:
    """Fail-closed validation of `spool.jsonl` against durable pinned watermarks in `state.json`.

    Returns `(findings, anchor_seq, anchor_hash)`.
    """
    findings: list[dict[str, Any]] = [dict(f) for f in parse_findings]
    if state_exists:
        state_findings = _validate_state_fields(
            state,
            expected_host=expected_host,
            expected_source=expected_source,
            label=f"{label} state.json",
        )
        if state_findings:
            findings.extend(state_findings)
            return findings, 0, GENESIS_HASH

    cp_seq = int(state.get("checkpoint_seq", 0))
    cp_hash = str(state.get("checkpoint_hash", GENESIS_HASH))
    sh_seq = int(state.get("shipped_seq", 0))
    sh_hash = str(state.get("shipped_hash", GENESIS_HASH))
    last_seq = int(state.get("last_seq", 0))
    last_hash = str(state.get("last_hash", GENESIS_HASH))
    p_seq = state.get("pending_checkpoint_seq")
    p_hash = state.get("pending_checkpoint_hash")

    anchor_seq = cp_seq
    anchor_hash = cp_hash
    # Crash-recovery: if ship crashed right after replacing spool.jsonl and before finalizing checkpoint_seq
    if isinstance(p_seq, int) and isinstance(p_hash, str) and p_seq > cp_seq:
        if entries:
            if entries[0].get("seq") == p_seq + 1 and entries[0].get("prev_hash") == p_hash:
                anchor_seq = p_seq
                anchor_hash = p_hash
        elif spool_exists and p_seq == last_seq:
            anchor_seq = p_seq
            anchor_hash = p_hash

    if not spool_exists and (last_seq > 0 or sh_seq > 0 or cp_seq > 0):
        findings.append({
            "kind": "spool_deleted",
            "line": 0,
            "seq": max(last_seq, sh_seq, cp_seq),
            "detail": (
                f"{label}: spool file is missing while state.json pins "
                f"checkpoint_seq={cp_seq}, shipped_seq={sh_seq}, last_seq={last_seq} (rollback/tamper)"
            ),
        })
        return findings, anchor_seq, anchor_hash

    findings.extend(
        verify_chain(
            entries,
            label=label,
            start_seq=anchor_seq + 1,
            start_prev_hash=anchor_hash,
            expected_host=expected_host,
            expected_source=expected_source,
        )
    )

    if entries and type(entries[-1].get("seq")) is int:
        effective_tip_seq = int(entries[-1]["seq"])
    else:
        effective_tip_seq = anchor_seq

    by_seq = {e.get("seq"): e for e in entries if type(e.get("seq")) is int}

    # Validate pinned shipped watermark (`shipped_seq`, `shipped_hash`)
    if sh_seq > anchor_seq:
        if effective_tip_seq < sh_seq:
            findings.append({
                "kind": "local_below_watermark",
                "line": 0,
                "seq": sh_seq,
                "detail": f"{label}: local tip seq={effective_tip_seq} is behind pinned shipped watermark seq={sh_seq}",
            })
        else:
            rec = by_seq.get(sh_seq)
            if rec is None or rec.get("entry_hash") != sh_hash:
                findings.append({
                    "kind": "watermark_hash_mismatch",
                    "line": 0,
                    "seq": sh_seq,
                    "detail": f"{label}: local seq={sh_seq} hash does not match pinned shipped watermark",
                })
    elif sh_seq > 0 and entries and effective_tip_seq < sh_seq:
        findings.append({
            "kind": "local_below_watermark",
            "line": 0,
            "seq": sh_seq,
            "detail": f"{label}: local tip seq={effective_tip_seq} is behind pinned shipped watermark seq={sh_seq}",
        })

    # Validate pinned last emitted tip (`last_seq`, `last_hash`)
    if effective_tip_seq < last_seq:
        findings.append({
            "kind": "local_below_last_seq",
            "line": 0,
            "seq": last_seq,
            "detail": f"{label}: local tip seq={effective_tip_seq} is behind pinned last_seq={last_seq} (truncated or rolled back)",
        })
    elif last_seq > anchor_seq:
        rec_last = by_seq.get(last_seq)
        if rec_last is None or rec_last.get("entry_hash") != last_hash:
            findings.append({
                "kind": "last_hash_mismatch",
                "line": 0,
                "seq": last_seq,
                "detail": f"{label}: local seq={last_seq} hash does not match pinned last_hash",
            })

    return findings, anchor_seq, anchor_hash


def _try_recover_torn_tail(
    *,
    stream_dir: Path,
    spool_path: Path,
    existing_bytes: bytes,
    spool_exists: bool,
    state: dict[str, Any],
    state_exists: bool,
    host_id: str,
    source_id: str,
    ts: str,
) -> tuple[list[dict[str, Any]], int, str, dict[str, Any]] | None:
    """Recover only the provable torn-tail case (crash/ENOSPC mid-append before state.last_seq advanced).

    Conditions (all required):
    1. `spool.jsonl` is non-empty and does NOT end with `\\n`.
    2. The trailing fragment after the last `\\n` fails to parse as a JSON object.
    3. Every byte before that fragment validates cleanly against `state.json`.
    4. The validated prefix tip equals `state.last_seq` (the torn fragment was at `last_seq + 1` and never pinned).

    When all conditions hold, atomically truncates `spool.jsonl` to the last newline, appends an
    `audit.torn_tail` event recording `dropped_bytes` onto the chain, updates `state.json`, and
    returns `(entries_with_torn_event, anchor_seq, anchor_hash, torn_record)`.
    """
    if not spool_exists or not existing_bytes or existing_bytes.endswith(b"\n"):
        return None

    last_nl = existing_bytes.rfind(b"\n")
    if last_nl >= 0:
        prefix_bytes = existing_bytes[: last_nl + 1]
        tail_bytes = existing_bytes[last_nl + 1 :]
    else:
        prefix_bytes = b""
        tail_bytes = existing_bytes

    if not tail_bytes:
        return None

    label = f"spool({host_id}/{source_id})"
    tail_entries, tail_parse_findings = _parse_jsonl_bytes(tail_bytes, f"{label}:tail")
    if tail_entries or not tail_parse_findings:
        return None

    prefix_entries, prefix_parse_findings = _parse_jsonl_bytes(prefix_bytes, str(spool_path))
    prefix_findings, anchor_seq, anchor_hash = _validate_stream_spool(
        entries=prefix_entries,
        parse_findings=prefix_parse_findings,
        spool_exists=True,
        state=state,
        state_exists=state_exists,
        label=label,
        expected_host=host_id,
        expected_source=source_id,
    )
    if prefix_findings:
        return None

    prefix_tip_seq = int(prefix_entries[-1]["seq"]) if prefix_entries else anchor_seq
    state_last_seq = int(state.get("last_seq", 0))
    if prefix_tip_seq != state_last_seq:
        return None

    prev_hash = str(prefix_entries[-1]["entry_hash"]) if prefix_entries else anchor_hash
    torn_record: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "seq": prefix_tip_seq + 1,
        "ts": ts,
        "host": host_id,
        "source": source_id,
        "event": "audit.torn_tail",
        "boot_id": read_boot_id(),
        "mono_ns": time.monotonic_ns(),
        "prev_hash": prev_hash,
        "meta": {
            "component": "ade-audit",
            "outcome": "recovered",
            "dropped_bytes": len(tail_bytes),
        },
    }
    torn_record["entry_hash"] = compute_entry_hash(torn_record)
    torn_line = (
        json.dumps(torn_record, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n"
    ).encode("utf-8")

    # Atomically drop the unpinned partial bytes, then record the repair on the chain.
    _atomic_write_file(spool_path, prefix_bytes, mode=0o600)
    _append_safe_file(spool_path, torn_line, mode=0o600)

    state["schema"] = SCHEMA_VERSION
    state["host"] = host_id
    state["source"] = source_id
    if anchor_seq > int(state.get("checkpoint_seq", 0)):
        state["checkpoint_seq"] = anchor_seq
        state["checkpoint_hash"] = anchor_hash
        state["pending_checkpoint_seq"] = None
        state["pending_checkpoint_hash"] = None
    state["last_seq"] = torn_record["seq"]
    state["last_hash"] = torn_record["entry_hash"]
    _save_state(stream_dir, state)

    return prefix_entries + [torn_record], anchor_seq, anchor_hash, torn_record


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
    argv_mode: str = "redact",
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Construct a redacted, hash-chained `ade-audit-event-v1` entry and append it to its `(host, source)` stream."""
    event_id = _validate_identifier(event, "event")
    source_id = _validate_stream_token(source, "source")
    host_id = _validate_stream_token(host if host is not None else default_host(), "host")
    policy = load_secret_deny_policy(secret_deny_path)

    merged_meta: dict[str, Any] = dict(meta) if meta else {}
    if argv is not None:
        merged_meta["argv"] = list(argv)
    clean_meta = sanitize_meta(
        merged_meta,
        policy,
        strict=strict_meta,
        reason_mode=reason_mode,
        argv_mode=argv_mode,
    )

    ts = format_utc_timestamp(now if now is not None else parse_utc_timestamp(None))
    boot_id = read_boot_id()
    mono_ns = time.monotonic_ns()

    stream_dir = _ensure_stream_dir(spool_dir, host_id, source_id)
    with _spool_lock(stream_dir):
        spool_path = stream_dir / SPOOL_FILENAME
        state, state_exists = _load_state(stream_dir, host=host_id, source=source_id)
        raw_bytes = _read_safe_file(spool_path)
        spool_exists = raw_bytes is not None
        existing_bytes = raw_bytes or b""

        entries, parse_findings = _parse_jsonl_bytes(existing_bytes, str(spool_path))
        findings, anchor_seq, anchor_hash = _validate_stream_spool(
            entries=entries,
            parse_findings=parse_findings,
            spool_exists=spool_exists,
            state=state,
            state_exists=state_exists,
            label=f"spool({host_id}/{source_id})",
            expected_host=host_id,
            expected_source=source_id,
        )
        recovered_tail = False
        if findings:
            recovered = _try_recover_torn_tail(
                stream_dir=stream_dir,
                spool_path=spool_path,
                existing_bytes=existing_bytes,
                spool_exists=spool_exists,
                state=state,
                state_exists=state_exists,
                host_id=host_id,
                source_id=source_id,
                ts=ts,
            )
            if recovered is None:
                raise AuditError(f"cannot append to tampered/corrupt spool: {findings[0]['detail']}")
            entries, anchor_seq, anchor_hash, _ = recovered
            recovered_tail = True

        if entries:
            prev_seq = int(entries[-1]["seq"])
            prev_hash = str(entries[-1]["entry_hash"])
        else:
            prev_seq = anchor_seq
            prev_hash = anchor_hash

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
        line_bytes = (
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n"
        ).encode("utf-8")
        if not recovered_tail and existing_bytes and not existing_bytes.endswith(b"\n"):
            line_bytes = b"\n" + line_bytes

        # Append via O_APPEND + fsync (does not rewrite delivered history; validation above is O(unshipped))
        _append_safe_file(spool_path, line_bytes, mode=0o600)

        state["schema"] = SCHEMA_VERSION
        state["host"] = host_id
        state["source"] = source_id
        if anchor_seq > int(state.get("checkpoint_seq", 0)):
            state["checkpoint_seq"] = anchor_seq
            state["checkpoint_hash"] = anchor_hash
            state["pending_checkpoint_seq"] = None
            state["pending_checkpoint_hash"] = None
        state["last_seq"] = record["seq"]
        state["last_hash"] = record["entry_hash"]
        _save_state(stream_dir, state)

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


def _compact_entries_bytes(remaining_entries: Sequence[Mapping[str, Any]]) -> bytes:
    if not remaining_entries:
        return b""
    lines = [
        json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        for e in remaining_entries
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def ship_spool(
    *,
    spool_dir: Path,
    host: str | None = None,
    source: str | None = None,
    sink_argv: Sequence[str] | None = None,
    ssh_bin: str = "ssh",
    ssh_target: str | None = None,
    ssh_key: str | None = None,
    ssh_known_hosts: str | None = None,
    max_batch: int = 0,
    timeout_s: int = DEFAULT_SHIP_TIMEOUT_S,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Ship unshipped spool entries for one `(host, source)` stream, compacting delivered records on exit 0.

    Serializes concurrent shippers via `ship.lock` while releasing `spool.lock` during the sink
    subprocess call so concurrent `emit` hooks never stall on slow or offline SSH links.
    """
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

    streams = discover_streams(spool_dir, host=host, source=source)
    if not streams:
        return {
            "ok": True,
            "host": host,
            "source": source,
            "shipped_count": 0,
            "shipped_seq": 0,
            "checkpoint_seq": 0,
            "backlog": 0,
            "last_ship_ok_at": None,
        }
    if len(streams) > 1:
        names = ", ".join(f"{h}/{s}" for h, s, _ in streams)
        raise AuditError(
            f"multiple streams in {spool_dir} ({names}); specify --host and --source to ship one stream"
        )

    stream_host, stream_source, stream_dir = streams[0]
    now_ts = format_utc_timestamp(now if now is not None else parse_utc_timestamp(None))

    # Lock order: ship.lock (outer) -> spool.lock (inner, held only for brief local disk I/O).
    with _ship_lock(stream_dir):
        spool_path = stream_dir / SPOOL_FILENAME

        # Phase 1: validate/recover spool, finish any interrupted compaction, snapshot batch to ship.
        with _spool_lock(stream_dir):
            state, state_exists = _load_state(stream_dir, host=stream_host, source=stream_source)
            raw_bytes = _read_safe_file(spool_path)
            spool_exists = raw_bytes is not None
            existing_bytes = raw_bytes or b""

            entries, parse_findings = _parse_jsonl_bytes(existing_bytes, str(spool_path))
            findings, anchor_seq, anchor_hash = _validate_stream_spool(
                entries=entries,
                parse_findings=parse_findings,
                spool_exists=spool_exists,
                state=state,
                state_exists=state_exists,
                label=f"spool({stream_host}/{stream_source})",
                expected_host=stream_host,
                expected_source=stream_source,
            )
            if findings:
                recovered = _try_recover_torn_tail(
                    stream_dir=stream_dir,
                    spool_path=spool_path,
                    existing_bytes=existing_bytes,
                    spool_exists=spool_exists,
                    state=state,
                    state_exists=state_exists,
                    host_id=stream_host,
                    source_id=stream_source,
                    ts=now_ts,
                )
                if recovered is None:
                    raise AuditError(f"cannot ship tampered/corrupt spool: {findings[0]['detail']}")
                entries, anchor_seq, anchor_hash, _ = recovered

            shipped_seq = int(state.get("shipped_seq", 0))
            shipped_hash = str(state.get("shipped_hash", GENESIS_HASH))

            # Reconcile state if emit crashed before saving last_seq or ship crashed mid-compaction
            state_dirty = False
            if entries and int(entries[-1]["seq"]) > int(state.get("last_seq", 0)):
                state["last_seq"] = int(entries[-1]["seq"])
                state["last_hash"] = str(entries[-1]["entry_hash"])
                state_dirty = True
            if anchor_seq > int(state.get("checkpoint_seq", 0)):
                state["checkpoint_seq"] = anchor_seq
                state["checkpoint_hash"] = anchor_hash
                state["pending_checkpoint_seq"] = None
                state["pending_checkpoint_hash"] = None
                state_dirty = True
            if state_dirty:
                _save_state(stream_dir, state)

            pending = [e for e in entries if int(e["seq"]) > shipped_seq]
            # Compact any already-shipped records left over from an interrupted compaction
            if shipped_seq > int(state.get("checkpoint_seq", 0)) and any(int(e["seq"]) <= shipped_seq for e in entries):
                state["pending_checkpoint_seq"] = shipped_seq
                state["pending_checkpoint_hash"] = shipped_hash
                _save_state(stream_dir, state)
                _atomic_write_file(spool_path, _compact_entries_bytes(pending), mode=0o600)
                state["checkpoint_seq"] = shipped_seq
                state["checkpoint_hash"] = shipped_hash
                state["pending_checkpoint_seq"] = None
                state["pending_checkpoint_hash"] = None
                _save_state(stream_dir, state)
                entries = pending

            batch = pending[:max_batch] if max_batch > 0 else pending
            if not batch:
                return {
                    "ok": True,
                    "host": stream_host,
                    "source": stream_source,
                    "shipped_count": 0,
                    "shipped_seq": shipped_seq,
                    "checkpoint_seq": int(state.get("checkpoint_seq", 0)),
                    "backlog": 0,
                    "last_ship_ok_at": state.get("last_ship_ok_at"),
                }

            payload_bytes = _compact_entries_bytes(batch)
            batch_count = len(batch)
            new_seq = int(batch[-1]["seq"])
            new_hash = str(batch[-1]["entry_hash"])

        # Phase 2: invoke sink subprocess WITHOUT holding spool.lock so concurrent emits never block.
        proc: subprocess.CompletedProcess | None = None
        ship_exc: Exception | None = None
        try:
            proc = subprocess.run(
                cmd_argv,
                input=payload_bytes,
                capture_output=True,
                timeout=timeout_s,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            ship_exc = exc

        # Phase 3: re-acquire spool.lock, re-validate fresh spool/state (preserving concurrent emits), and commit.
        with _spool_lock(stream_dir):
            state, state_exists = _load_state(stream_dir, host=stream_host, source=stream_source)
            raw_bytes = _read_safe_file(spool_path)
            spool_exists = raw_bytes is not None
            existing_bytes = raw_bytes or b""

            entries, parse_findings = _parse_jsonl_bytes(existing_bytes, str(spool_path))
            findings, anchor_seq, anchor_hash = _validate_stream_spool(
                entries=entries,
                parse_findings=parse_findings,
                spool_exists=spool_exists,
                state=state,
                state_exists=state_exists,
                label=f"spool({stream_host}/{stream_source})",
                expected_host=stream_host,
                expected_source=stream_source,
            )
            if findings:
                recovered = _try_recover_torn_tail(
                    stream_dir=stream_dir,
                    spool_path=spool_path,
                    existing_bytes=existing_bytes,
                    spool_exists=spool_exists,
                    state=state,
                    state_exists=state_exists,
                    host_id=stream_host,
                    source_id=stream_source,
                    ts=now_ts,
                )
                if recovered is None:
                    raise AuditError(f"cannot finalize ship on tampered/corrupt spool: {findings[0]['detail']}")
                entries, anchor_seq, anchor_hash, _ = recovered

            if entries and int(entries[-1]["seq"]) > int(state.get("last_seq", 0)):
                state["last_seq"] = int(entries[-1]["seq"])
                state["last_hash"] = str(entries[-1]["entry_hash"])

            cur_shipped_seq = int(state.get("shipped_seq", 0))
            cur_pending = [e for e in entries if int(e["seq"]) > cur_shipped_seq]
            state["last_ship_attempt_at"] = now_ts

            if ship_exc is not None:
                state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
                if not state.get("first_failure_at"):
                    state["first_failure_at"] = now_ts
                state["last_error"] = scrub_text(f"{type(ship_exc).__name__}: {ship_exc}")[:240]
                _save_state(stream_dir, state)
                return {
                    "ok": False,
                    "host": stream_host,
                    "source": stream_source,
                    "shipped_count": 0,
                    "shipped_seq": cur_shipped_seq,
                    "checkpoint_seq": int(state.get("checkpoint_seq", 0)),
                    "backlog": len(cur_pending),
                    "error": state["last_error"],
                }

            assert proc is not None
            if proc.returncode != 0:
                stderr_snip = proc.stderr.decode("utf-8", errors="replace").strip().splitlines()
                reason = stderr_snip[0] if stderr_snip else f"sink exited with status {proc.returncode}"
                state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
                if not state.get("first_failure_at"):
                    state["first_failure_at"] = now_ts
                state["last_error"] = scrub_text(reason)[:240]
                _save_state(stream_dir, state)
                return {
                    "ok": False,
                    "host": stream_host,
                    "source": stream_source,
                    "shipped_count": 0,
                    "shipped_seq": cur_shipped_seq,
                    "checkpoint_seq": int(state.get("checkpoint_seq", 0)),
                    "backlog": len(cur_pending),
                    "returncode": proc.returncode,
                    "error": state["last_error"],
                }

            # Re-verify that the shipped tip is still intact in the current spool before compacting
            by_seq = {int(e["seq"]): e for e in entries if type(e.get("seq")) is int}
            shipped_rec = by_seq.get(new_seq)
            if shipped_rec is None or shipped_rec.get("entry_hash") != new_hash:
                raise AuditError(
                    f"spool changed unexpectedly during ship: shipped tip seq={new_seq} hash no longer matches"
                )

            # Verified exit 0 -> crash-safe 3-step watermark advance + spool compaction
            # Preserves any events emitted concurrently during Phase 2!
            remaining_entries = [e for e in entries if int(e["seq"]) > new_seq]

            state["schema"] = SCHEMA_VERSION
            state["host"] = stream_host
            state["source"] = stream_source
            state["shipped_seq"] = new_seq
            state["shipped_hash"] = new_hash
            state["pending_checkpoint_seq"] = new_seq
            state["pending_checkpoint_hash"] = new_hash
            state["last_ship_ok_at"] = now_ts
            state["first_failure_at"] = None
            state["consecutive_failures"] = 0
            state["last_error"] = None
            _save_state(stream_dir, state)

            # Compact delivered records out of active spool.jsonl (0 bytes when backlog == 0)
            _atomic_write_file(spool_path, _compact_entries_bytes(remaining_entries), mode=0o600)

            state["checkpoint_seq"] = new_seq
            state["checkpoint_hash"] = new_hash
            state["pending_checkpoint_seq"] = None
            state["pending_checkpoint_hash"] = None
            _save_state(stream_dir, state)

            return {
                "ok": True,
                "host": stream_host,
                "source": stream_source,
                "shipped_count": batch_count,
                "shipped_seq": new_seq,
                "shipped_hash": new_hash,
                "checkpoint_seq": new_seq,
                "checkpoint_hash": new_hash,
                "backlog": len(remaining_entries),
                "last_ship_ok_at": now_ts,
            }


def _verify_single_target(
    *,
    local_path: Path | None,
    state_path: Path | None,
    sink_path: Path | None,
    expected_host: str | None = None,
    expected_source: str | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []

    state = _default_state(host=expected_host, source=expected_source)
    state_exists = False
    local_entries: list[dict[str, Any]] = []
    local_exists = False
    l_parse: list[dict[str, Any]] = []
    anchor_seq = 0
    anchor_hash = GENESIS_HASH

    read_lock_cm: contextlib.AbstractContextManager = (
        _spool_read_lock(local_path.parent)
        if local_path is not None and local_path.parent.is_dir()
        else contextlib.nullcontext()
    )
    with read_lock_cm:
        if state_path is not None and (state_path.exists() or state_path.is_symlink()):
            state, state_exists = _load_state_file(state_path, host=expected_host, source=expected_source)
        if local_path is not None:
            local_entries, l_parse, local_exists = _load_jsonl_path(local_path, "local")

    if local_path is not None:
        l_findings, anchor_seq, anchor_hash = _validate_stream_spool(
            entries=local_entries,
            parse_findings=l_parse,
            spool_exists=local_exists,
            state=state,
            state_exists=state_exists,
            label="local",
            expected_host=expected_host,
            expected_source=expected_source,
        )
        findings.extend(l_findings)

    sink_entries: list[dict[str, Any]] = []
    sink_exists = False
    if sink_path is not None:
        sink_entries, s_parse, sink_exists = _load_jsonl_path(sink_path, "sink")
        findings.extend(s_parse)
        findings.extend(
            verify_chain(
                sink_entries,
                label="sink",
                start_seq=1,
                start_prev_hash=GENESIS_HASH,
                expected_host=expected_host,
                expected_source=expected_source,
            )
        )
        if not sink_exists:
            findings.append({
                "kind": "sink_missing",
                "line": 0,
                "seq": None,
                "detail": f"sink path does not exist: {sink_path}",
            })

    unshipped_tail = 0
    if sink_path is not None and local_path is not None and sink_exists:
        cp_seq = anchor_seq if state_exists else 0
        cp_hash = anchor_hash if state_exists else GENESIS_HASH
        sh_seq = int(state.get("shipped_seq", 0)) if state_exists and _is_nonneg_int(state.get("shipped_seq")) else 0
        sh_hash = str(state.get("shipped_hash", GENESIS_HASH)) if state_exists else GENESIS_HASH
        last_seq = int(state.get("last_seq", 0)) if state_exists and _is_nonneg_int(state.get("last_seq")) else 0
        last_hash = str(state.get("last_hash", GENESIS_HASH)) if state_exists else GENESIS_HASH

        if sink_entries:
            sink_host = sink_entries[0].get("host")
            sink_source = sink_entries[0].get("source")
            if state_exists:
                if state.get("host") and sink_host != state.get("host"):
                    findings.append({
                        "kind": "stream_identity_mismatch",
                        "line": 0,
                        "seq": 1,
                        "detail": f"sink host={sink_host!r} != local state host={state.get('host')!r}",
                    })
                if state.get("source") and sink_source != state.get("source"):
                    findings.append({
                        "kind": "stream_identity_mismatch",
                        "line": 0,
                        "seq": 1,
                        "detail": f"sink source={sink_source!r} != local state source={state.get('source')!r}",
                    })
            if local_entries:
                l_host = local_entries[0].get("host")
                l_source = local_entries[0].get("source")
                if l_host != sink_host or l_source != sink_source:
                    findings.append({
                        "kind": "stream_identity_mismatch",
                        "line": 0,
                        "seq": local_entries[0].get("seq"),
                        "detail": f"local stream ({l_host}/{l_source}) != sink stream ({sink_host}/{sink_source})",
                    })

        if sink_entries and not local_exists:
            findings.append({
                "kind": "local_deleted",
                "line": 0,
                "seq": sink_entries[0].get("seq"),
                "detail": f"local log missing ({local_path}) while sink holds {len(sink_entries)} entries",
            })
        elif sink_entries and not local_entries and cp_seq == 0:
            findings.append({
                "kind": "local_truncated",
                "line": 0,
                "seq": sink_entries[0].get("seq"),
                "detail": f"local log is empty while sink holds {len(sink_entries)} entries",
            })
        else:
            sink_by_seq = {e.get("seq"): e for e in sink_entries if type(e.get("seq")) is int}
            local_by_seq = {e.get("seq"): e for e in local_entries if type(e.get("seq")) is int}
            sink_tip_seq = int(sink_entries[-1]["seq"]) if sink_entries and type(sink_entries[-1].get("seq")) is int else 0
            sink_tip_hash = str(sink_entries[-1].get("entry_hash", GENESIS_HASH)) if sink_entries else GENESIS_HASH

            if cp_seq > 0:
                if cp_seq > sink_tip_seq:
                    findings.append({
                        "kind": "checkpoint_ahead_of_sink",
                        "line": 0,
                        "seq": cp_seq,
                        "detail": f"local checkpoint_seq={cp_seq} is ahead of sink tip seq={sink_tip_seq}",
                    })
                else:
                    s_cp = sink_by_seq.get(cp_seq)
                    if s_cp is None or s_cp.get("entry_hash") != cp_hash:
                        findings.append({
                            "kind": "checkpoint_sink_mismatch",
                            "line": 0,
                            "seq": cp_seq,
                            "detail": f"local checkpoint_hash at seq={cp_seq} does not match sink record",
                        })

            if sh_seq > 0:
                if sh_seq > sink_tip_seq:
                    findings.append({
                        "kind": "watermark_ahead_of_sink",
                        "line": 0,
                        "seq": sh_seq,
                        "detail": f"local shipped_seq={sh_seq} is ahead of sink tip seq={sink_tip_seq}",
                    })
                else:
                    s_sh = sink_by_seq.get(sh_seq)
                    if s_sh is None or s_sh.get("entry_hash") != sh_hash:
                        findings.append({
                            "kind": "watermark_sink_mismatch",
                            "line": 0,
                            "seq": sh_seq,
                            "detail": f"local shipped_hash at seq={sh_seq} does not match sink record",
                        })

            if last_seq > 0 and last_seq <= sink_tip_seq:
                s_last = sink_by_seq.get(last_seq)
                if s_last is None or s_last.get("entry_hash") != last_hash:
                    findings.append({
                        "kind": "last_hash_sink_mismatch",
                        "line": 0,
                        "seq": last_seq,
                        "detail": f"local last_hash at seq={last_seq} does not match sink record",
                    })

            for s_entry in sink_entries:
                seq = s_entry.get("seq")
                if type(seq) is not int:
                    continue
                l_entry = local_by_seq.get(seq)
                if seq <= cp_seq and l_entry is None:
                    # Compacted away after shipping; cryptographically anchored by cp_hash verified above
                    continue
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
                elif json.dumps(l_entry, sort_keys=True, allow_nan=False) != json.dumps(s_entry, sort_keys=True, allow_nan=False):
                    findings.append({
                        "kind": "local_sink_payload_mismatch",
                        "line": 0,
                        "seq": seq,
                        "detail": f"seq={seq} payload differs between local and sink",
                    })

            local_effective_tip_seq = (
                int(local_entries[-1]["seq"])
                if local_entries and type(local_entries[-1].get("seq")) is int
                else cp_seq
            )
            if sink_tip_seq > 0 and local_effective_tip_seq > sink_tip_seq:
                first_tail = local_by_seq.get(sink_tip_seq + 1)
                if first_tail is None or first_tail.get("prev_hash") != sink_tip_hash:
                    findings.append({
                        "kind": "tail_link_mismatch",
                        "line": 0,
                        "seq": sink_tip_seq + 1,
                        "detail": f"local unshipped tail seq={sink_tip_seq + 1} does not chain from sink tip seq={sink_tip_seq}",
                    })
                unshipped_tail = local_effective_tip_seq - sink_tip_seq

    return {
        "ok": len(findings) == 0,
        "host": expected_host,
        "source": expected_source,
        "local_count": len(local_entries),
        "sink_count": len(sink_entries) if sink_path is not None else None,
        "unshipped_tail": unshipped_tail,
        "findings": findings,
    }


def verify_logs(
    *,
    local_path: Path | None = None,
    sink_path: Path | None = None,
    spool_dir: Path | None = None,
    state_path: Path | None = None,
    host: str | None = None,
    source: str | None = None,
) -> dict[str, Any]:
    """Verify hash-chain integrity, pinned checkpoints/watermarks, and local-vs-sink consistency."""
    host_id = _validate_stream_token(host, "host") if host is not None else None
    source_id = _validate_stream_token(source, "source") if source is not None else None

    if local_path is not None:
        effective_state = state_path
        if effective_state is None and local_path.name == SPOOL_FILENAME:
            sibling = local_path.parent / STATE_FILENAME
            if sibling.exists() or sibling.is_symlink():
                effective_state = sibling
        return _verify_single_target(
            local_path=local_path,
            state_path=effective_state,
            sink_path=sink_path,
            expected_host=host_id,
            expected_source=source_id,
        )

    if spool_dir is not None:
        streams = discover_streams(spool_dir, host=host_id, source=source_id)
        if not streams:
            if sink_path is not None:
                missing_local = (
                    stream_dir_path(spool_dir, host_id, source_id) / SPOOL_FILENAME
                    if host_id and source_id
                    else spool_dir / STREAMS_DIRNAME / SPOOL_FILENAME
                )
                return _verify_single_target(
                    local_path=missing_local,
                    state_path=None,
                    sink_path=sink_path,
                    expected_host=host_id,
                    expected_source=source_id,
                )
            return {
                "ok": True,
                "host": host_id,
                "source": source_id,
                "local_count": 0,
                "sink_count": None,
                "unshipped_tail": 0,
                "findings": [],
            }
        if len(streams) == 1:
            sh, ss, sdir = streams[0]
            return _verify_single_target(
                local_path=sdir / SPOOL_FILENAME,
                state_path=state_path if state_path is not None else sdir / STATE_FILENAME,
                sink_path=sink_path,
                expected_host=sh,
                expected_source=ss,
            )
        if sink_path is not None:
            names = ", ".join(f"{h}/{s}" for h, s, _ in streams)
            raise AuditError(
                f"multiple streams in {spool_dir} ({names}); specify --host and --source when comparing against --sink"
            )
        per_stream: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []
        total_local = 0
        for sh, ss, sdir in streams:
            res = _verify_single_target(
                local_path=sdir / SPOOL_FILENAME,
                state_path=sdir / STATE_FILENAME,
                sink_path=None,
                expected_host=sh,
                expected_source=ss,
            )
            per_stream.append(res)
            total_local += int(res["local_count"])
            for f in res["findings"]:
                tagged = dict(f)
                tagged["stream"] = f"{sh}/{ss}"
                all_findings.append(tagged)
        return {
            "ok": len(all_findings) == 0,
            "local_count": total_local,
            "sink_count": None,
            "unshipped_tail": 0,
            "findings": all_findings,
            "streams": per_stream,
        }

    return _verify_single_target(
        local_path=None,
        state_path=None,
        sink_path=sink_path,
        expected_host=host_id,
        expected_source=source_id,
    )


def _check_single_stream_status(
    *,
    stream_dir: Path,
    host: str,
    source: str,
    now_dt: dt.datetime,
    warn_backlog: int,
    warn_oldest_age_s: int,
    warn_outage_s: int,
    refuse_backlog: int | None,
    refuse_oldest_age_s: int | None,
    refuse_outage_s: int | None,
) -> dict[str, Any]:
    with _spool_read_lock(stream_dir):
        state, state_exists = _load_state(stream_dir, host=host, source=source)
        spool_path = stream_dir / SPOOL_FILENAME
        raw_bytes = _read_safe_file(spool_path)
    spool_exists = raw_bytes is not None

    entries, parse_findings = _parse_jsonl_bytes(raw_bytes or b"", str(spool_path))
    chain_findings, anchor_seq, _ = _validate_stream_spool(
        entries=entries,
        parse_findings=parse_findings,
        spool_exists=spool_exists,
        state=state,
        state_exists=state_exists,
        label=f"spool({host}/{source})",
        expected_host=host,
        expected_source=source,
    )
    chain_ok = len(chain_findings) == 0

    shipped_seq = int(state.get("shipped_seq", 0)) if _is_nonneg_int(state.get("shipped_seq")) else 0
    checkpoint_seq = int(state.get("checkpoint_seq", 0)) if _is_nonneg_int(state.get("checkpoint_seq")) else 0
    last_seq = int(state.get("last_seq", 0)) if _is_nonneg_int(state.get("last_seq")) else 0
    effective_tip = int(entries[-1]["seq"]) if entries and type(entries[-1].get("seq")) is int else anchor_seq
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

    consecutive_failures = int(state.get("consecutive_failures", 0)) if _is_nonneg_int(state.get("consecutive_failures")) else 0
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
        "host": host,
        "source": source,
        "health": health,
        "exit_code": exit_code,
        "chain_ok": chain_ok,
        "chain_findings": chain_findings,
        "total_entries": max(last_seq, effective_tip) if chain_ok else len(entries),
        "spool_entries": len(entries),
        "checkpoint_seq": checkpoint_seq,
        "shipped_seq": shipped_seq,
        "last_seq": last_seq,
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


def check_status(
    *,
    spool_dir: Path,
    host: str | None = None,
    source: str | None = None,
    now: dt.datetime | None = None,
    warn_backlog: int = DEFAULT_WARN_BACKLOG,
    warn_oldest_age_s: int = DEFAULT_WARN_OLDEST_AGE_S,
    warn_outage_s: int = DEFAULT_WARN_OUTAGE_S,
    refuse_backlog: int | None = None,
    refuse_oldest_age_s: int | None = None,
    refuse_outage_s: int | None = None,
) -> dict[str, Any]:
    """Compute spool health status across one or all `(host, source)` streams (warn by default, opt-in refusal)."""
    now_dt = now if now is not None else parse_utc_timestamp(None)
    streams = discover_streams(spool_dir, host=host, source=source)

    if not streams:
        return {
            "host": host,
            "source": source,
            "health": "ok",
            "exit_code": EXIT_OK,
            "chain_ok": True,
            "chain_findings": [],
            "total_entries": 0,
            "spool_entries": 0,
            "checkpoint_seq": 0,
            "shipped_seq": 0,
            "last_seq": 0,
            "backlog": 0,
            "oldest_unshipped_ts": None,
            "oldest_unshipped_age_s": None,
            "last_ship_ok_at": None,
            "last_ship_attempt_at": None,
            "first_failure_at": None,
            "outage_duration_s": None,
            "consecutive_failures": 0,
            "last_error": None,
            "warnings": [],
            "refuse_reasons": [],
        }

    if len(streams) == 1:
        sh, ss, sdir = streams[0]
        return _check_single_stream_status(
            stream_dir=sdir,
            host=sh,
            source=ss,
            now_dt=now_dt,
            warn_backlog=warn_backlog,
            warn_oldest_age_s=warn_oldest_age_s,
            warn_outage_s=warn_outage_s,
            refuse_backlog=refuse_backlog,
            refuse_oldest_age_s=refuse_oldest_age_s,
            refuse_outage_s=refuse_outage_s,
        )

    reports: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    all_warnings: list[str] = []
    all_refuse: list[str] = []
    for sh, ss, sdir in streams:
        rep = _check_single_stream_status(
            stream_dir=sdir,
            host=sh,
            source=ss,
            now_dt=now_dt,
            warn_backlog=warn_backlog,
            warn_oldest_age_s=warn_oldest_age_s,
            warn_outage_s=warn_outage_s,
            refuse_backlog=refuse_backlog,
            refuse_oldest_age_s=refuse_oldest_age_s,
            refuse_outage_s=refuse_outage_s,
        )
        reports.append(rep)
        tag = f"{sh}/{ss}"
        for f in rep["chain_findings"]:
            tagged = dict(f)
            tagged["stream"] = tag
            all_findings.append(tagged)
        all_warnings.extend(f"[{tag}] {w}" for w in rep["warnings"])
        all_refuse.extend(f"[{tag}] {r}" for r in rep["refuse_reasons"])

    chain_ok = all(r["chain_ok"] for r in reports)
    if not chain_ok:
        health = "error"
        exit_code = EXIT_ERROR
    elif all_refuse:
        health = "refuse"
        exit_code = EXIT_REFUSE
    elif all_warnings:
        health = "warn"
        exit_code = EXIT_OK
    else:
        health = "ok"
        exit_code = EXIT_OK

    ages = [r["oldest_unshipped_age_s"] for r in reports if r["oldest_unshipped_age_s"] is not None]
    outages = [r["outage_duration_s"] for r in reports if r["outage_duration_s"] is not None]
    ship_oks = [r["last_ship_ok_at"] for r in reports if r["last_ship_ok_at"]]

    return {
        "health": health,
        "exit_code": exit_code,
        "chain_ok": chain_ok,
        "chain_findings": all_findings,
        "total_entries": sum(int(r["total_entries"]) for r in reports),
        "spool_entries": sum(int(r["spool_entries"]) for r in reports),
        "shipped_seq": sum(int(r["shipped_seq"]) for r in reports),
        "backlog": sum(int(r["backlog"]) for r in reports),
        "oldest_unshipped_age_s": max(ages) if ages else None,
        "outage_duration_s": max(outages) if outages else None,
        "last_ship_ok_at": max(ship_oks) if ship_oks else None,
        "consecutive_failures": max(int(r["consecutive_failures"]) for r in reports),
        "warnings": all_warnings,
        "refuse_reasons": all_refuse,
        "streams": reports,
    }

