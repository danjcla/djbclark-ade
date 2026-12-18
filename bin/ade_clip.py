"""Shared ADE NATS coord clipboard relay library (sender and Mac receiver, 2026-12-18).

Reuses the existing ADE_COORD_V1 durable inbox (report publish, inbox pull/ack,
receipt status, role get) over the local CoordDaemon Unix socket (`coord.sock`).
Never logs clipboard content: diagnostics carry only byte counts, sha256 prefixes,
message IDs, role IDs, and sanitized reason codes.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import uuid
from typing import Any

DEFAULT_ROLE = "mac_clip"
CLIP_PAYLOAD_KIND = "clip.v1"
MAX_CLIP_BYTES = 256 * 1024  # 256 KiB raw UTF-8 cap
MAX_ENVELOPE_BYTES = 512 * 1024  # 512 KiB serialized JSON cap (well below NATS 1 MiB max_payload)
MAX_IPC_RESPONSE_BYTES = 16 * 1024 * 1024
DEFAULT_TIMEOUT_S = 15.0
DEFAULT_POLL_INTERVAL_S = 0.25
DEFAULT_RECV_LIMIT = 10
DEFAULT_RECV_INTERVAL_S = 1.0
DEFAULT_RECV_DURATION_S = 55.0
CLIP_SUBPROCESS_TIMEOUT_S = 15.0
COORD_SUBPROCESS_TIMEOUT_S = 30.0
SOCKET_IO_TIMEOUT_S = 15.0

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_NO_ROUTE = 3

SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")

_NO_ROUTE_COORD_CODES = frozenset({
    "DAEMON_UNAVAILABLE",
    "BROKER_UNAVAILABLE",
    "CREDENTIAL_MISSING",
    "CREDENTIAL_EMPTY",
    "MANAGED_BOUNDARY_UNAVAILABLE",
    "ENROLLMENT_REQUIRED",
})


class ClipError(RuntimeError):
    """Operational or validation failure (maps to exit 1)."""


class NoRouteError(ClipError):
    """Clipboard relay route unavailable (maps to exit 3)."""


def safe_token(value: Any, label: str = "token") -> str:
    if not isinstance(value, str) or not SAFE_TOKEN_RE.fullmatch(value):
        raise ClipError(f"invalid {label}")
    return value


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _read_private_json(path: Path, *, allow_root: bool = True) -> dict[str, Any]:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise NoRouteError(f"missing {path.name}") from exc
    except OSError as exc:
        raise ClipError(f"cannot stat {path.name}") from exc
    uid = os.geteuid()
    allowed_uids = (0, uid) if allow_root else (uid,)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o022) or st.st_uid not in allowed_uids:
        raise ClipError(f"untrusted file {path.name}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fst = os.fstat(fh.fileno())
            if not stat.S_ISREG(fst.st_mode) or (fst.st_mode & 0o022) or fst.st_uid not in allowed_uids:
                raise ClipError(f"untrusted file {path.name}")
            data = json.load(fh)
    except ClipError:
        raise
    except Exception as exc:
        raise ClipError(f"invalid JSON in {path.name}") from exc
    if not isinstance(data, dict):
        raise ClipError(f"expected JSON object in {path.name}")
    return data


def _merge_enrolled_registry(cfg: dict[str, Any]) -> dict[str, Any]:
    state_dir = Path(cfg["state_dir"])
    try:
        dst = os.lstat(state_dir)
    except FileNotFoundError:
        return cfg
    except OSError as exc:
        raise ClipError("cannot stat coord state_dir") from exc
    uid = os.geteuid()
    if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode) or (dst.st_mode & 0o022) or dst.st_uid not in (0, uid):
        raise ClipError("untrusted coord state_dir")
    reg_path = state_dir / "enrolled_registry.json"
    if not reg_path.exists() and not reg_path.is_symlink():
        return cfg
    reg = _read_private_json(reg_path, allow_root=True)
    if (
        reg.get("version") != 1
        or reg.get("generation") != cfg["generation"]
        or not all(isinstance(reg.get(k), dict) for k in ("roles", "aliases", "assignments", "claims"))
    ):
        raise ClipError("enrolled_registry.json version or generation mismatch")
    roles = dict(cfg["roles"])
    for role_id, dyn_role in reg["roles"].items():
        safe_token(role_id, "role_id")
        if not isinstance(dyn_role, dict):
            raise ClipError("malformed dynamic role entry")
        if role_id in cfg["roles"]:
            merged = {**dyn_role, **cfg["roles"][role_id]}
            for rt_k in ("owner", "state", "ownership_epoch"):
                if rt_k in dyn_role:
                    merged[rt_k] = dyn_role[rt_k]
            roles[role_id] = merged
        else:
            roles[role_id] = dict(dyn_role)
    assignments = dict(cfg["assignments"])
    for worker_id, assign_meta in reg["assignments"].items():
        safe_token(worker_id, "worker_id")
        if not isinstance(assign_meta, dict) or not isinstance(assign_meta.get("recipient_role"), str):
            raise ClipError("malformed dynamic assignment entry")
        safe_token(assign_meta["recipient_role"], "recipient_role")
        if worker_id in cfg["assignments"]:
            st_a = cfg["assignments"][worker_id]
            if st_a.get("recipient_role") != assign_meta["recipient_role"]:
                raise ClipError("dynamic assignment conflicts with static config")
        assignments[worker_id] = dict(assign_meta)
    return {**cfg, "roles": roles, "assignments": assignments}


def load_coord_config(*, include_registry: bool = True) -> dict[str, Any]:
    """Load and validate local ADE_COORD_CONFIG (or enrollment marker). Raises NoRouteError if unenrolled."""
    cfg_env = os.environ.get("ADE_COORD_CONFIG", "").strip()
    if cfg_env:
        cfg_path = Path(cfg_env).expanduser()
        if not cfg_path.is_absolute():
            raise ClipError("ADE_COORD_CONFIG must be absolute")
        if not cfg_path.exists() and not cfg_path.is_symlink():
            raise NoRouteError("ADE_COORD_CONFIG file absent")
    else:
        marker_env = os.environ.get("ADE_COORD_ENROLLMENT_MARKER", "").strip()
        marker_path = (
            Path(marker_env).expanduser()
            if marker_env
            else (Path.home() / ".local" / "state" / "ade-coord" / "enrollment.json")
        )
        if not marker_path.exists() and not marker_path.is_symlink():
            raise NoRouteError("host not enrolled in ADE NATS coord")
        marker = _read_private_json(marker_path, allow_root=True)
        raw_cfg = marker.get("config")
        if not isinstance(raw_cfg, str) or not Path(raw_cfg).is_absolute():
            raise ClipError("enrollment marker missing absolute config path")
        cfg_path = Path(raw_cfg)
        if not cfg_path.exists() and not cfg_path.is_symlink():
            raise ClipError("enrolled ADE coord config file missing")

    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ClipError("cannot read ADE coord config") from exc
    if not isinstance(cfg, dict):
        raise ClipError("ADE coord config must be a JSON object")

    manifest_raw = cfg.get("generation_manifest")
    state_dir_raw = cfg.get("state_dir")
    generation = cfg.get("generation")
    identity = cfg.get("identity")
    if (
        not isinstance(manifest_raw, str)
        or not Path(manifest_raw).is_absolute()
        or not isinstance(state_dir_raw, str)
        or not Path(state_dir_raw).is_absolute()
        or not isinstance(generation, str)
        or not SAFE_TOKEN_RE.fullmatch(generation)
        or not isinstance(identity, dict)
        or set(identity) != {"host", "server"}
        or not all(isinstance(identity[k], str) and identity[k].strip() for k in ("host", "server"))
        or not all(isinstance(cfg.get(k), dict) for k in ("roles", "claims", "aliases", "assignments"))
    ):
        raise ClipError("invalid ADE coord config schema")

    try:
        manifest = json.loads(Path(manifest_raw).read_text(encoding="utf-8"))
    except Exception as exc:
        raise ClipError("cannot read generation_manifest") from exc
    if not isinstance(manifest, dict) or manifest.get("generation") != generation or manifest.get("reconciled") is not True:
        raise ClipError("generation_manifest mismatch or unreconciled")

    if include_registry:
        cfg = _merge_enrolled_registry(cfg)
    return cfg


def verify_coord_sock(sock_path: Path, *, allow_sticky_parent: bool = False) -> Path:
    """Verify coord.sock is a real same-UID Unix socket inside a trusted parent directory."""
    if not sock_path.is_absolute():
        raise ClipError("coord.sock path must be absolute")
    parent = sock_path.parent
    uid = os.geteuid()
    try:
        pst = os.lstat(parent)
    except FileNotFoundError as exc:
        raise NoRouteError("coord state directory absent") from exc
    except OSError as exc:
        raise ClipError("cannot stat coord state directory") from exc
    sticky_temp = allow_sticky_parent and bool(pst.st_mode & stat.S_ISVTX)
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise ClipError("untrusted coord state directory")
    if not sticky_temp and ((pst.st_mode & 0o022) != 0 or pst.st_uid != uid):
        raise ClipError("untrusted coord state directory permissions")

    try:
        sst = os.lstat(sock_path)
    except FileNotFoundError as exc:
        raise NoRouteError("coord.sock absent (CoordDaemon not running)") from exc
    except OSError as exc:
        raise ClipError("cannot stat coord.sock") from exc
    if stat.S_ISLNK(sst.st_mode) or not stat.S_ISSOCK(sst.st_mode) or sst.st_uid != uid:
        raise ClipError("untrusted coord.sock")
    return sock_path


def resolve_coord_sock(cfg: dict[str, Any], sock_override: str | None = None) -> Path:
    raw = sock_override if sock_override is not None else os.environ.get("ADE_CLIP_COORD_SOCK", "").strip()
    if raw:
        return verify_coord_sock(Path(raw).expanduser(), allow_sticky_parent=True)
    return verify_coord_sock(Path(cfg["state_dir"]) / "coord.sock", allow_sticky_parent=False)


class CoordIpcError(ClipError):
    def __init__(self, code: str, message: str | None = None):
        self.code = code
        super().__init__(message or code)


def socket_rpc(sock_path: Path, command: str, body: dict[str, Any], *, generation: str, timeout_s: float = SOCKET_IO_TIMEOUT_S) -> Any:
    """Send one newline-delimited JSON command to CoordDaemon over coord.sock."""
    envelope = {"command": command, "input": {**body, "generation": generation}}
    encoded = (json.dumps(envelope, allow_nan=False) + "\n").encode("utf-8")
    if len(encoded) > MAX_IPC_RESPONSE_BYTES:
        raise ClipError("IPC request exceeds maximum size")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout_s)
        try:
            sock.connect(str(sock_path))
        except (FileNotFoundError, ConnectionRefusedError) as exc:
            raise NoRouteError("coord.sock not listening (CoordDaemon not running)") from exc
        except OSError as exc:
            raise ClipError("coord.sock connect failed") from exc
        sock.sendall(encoded)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_IPC_RESPONSE_BYTES:
                raise ClipError("coord.sock response exceeded maximum size")
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    except (NoRouteError, ClipError):
        raise
    except TimeoutError as exc:
        raise ClipError(f"coord.sock timed out on {command}") from exc
    except OSError as exc:
        raise ClipError(f"coord.sock I/O error on {command}") from exc
    finally:
        sock.close()

    raw = b"".join(chunks)
    if b"\n" not in raw:
        raise ClipError(f"truncated coord.sock response for {command}")
    line = raw.split(b"\n", 1)[0]
    try:
        resp = json.loads(line.decode("utf-8"))
    except Exception as exc:
        raise ClipError(f"malformed coord.sock JSON for {command}") from exc
    if not isinstance(resp, dict) or "ok" not in resp:
        raise ClipError(f"malformed coord.sock envelope for {command}")
    if not resp["ok"]:
        err = resp.get("error") if isinstance(resp.get("error"), dict) else {}
        code = str(err.get("code") or "UNKNOWN")
        if code in _NO_ROUTE_COORD_CODES:
            raise NoRouteError(f"coord unavailable ({code})")
        raise CoordIpcError(code, f"coord error ({code})")
    return resp.get("result")


def validate_input_bytes(raw: bytes, *, max_bytes: int = MAX_CLIP_BYTES) -> tuple[str, int, str]:
    """Validate raw clipboard bytes. Refuses oversized input, NUL bytes, and invalid UTF-8."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ClipError("expected raw bytes")
    data = bytes(raw)
    if len(data) > max_bytes:
        raise ClipError(f"clipboard payload exceeds {max_bytes} byte cap")
    if b"\x00" in data:
        raise ClipError("clipboard payload contains NUL byte (refused, never stripped)")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ClipError("clipboard payload is not valid UTF-8") from exc
    return text, len(data), sha256_hex(data)


def read_bounded_stdin(stream: Any, *, max_bytes: int = MAX_CLIP_BYTES) -> bytes:
    """Read raw bytes from binary stdin, stopping immediately once max_bytes + 1 is seen."""
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        chunk = stream.read(min(65536, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def resolve_sender_assignment(
    cfg: dict[str, Any],
    target_role: str,
    explicit_sender: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Select the local enrolled sender identity and its producer assignment targeting target_role."""
    assignments = cfg.get("assignments") or {}
    matching: dict[str, dict[str, Any]] = {}
    for sender_id, meta in assignments.items():
        if isinstance(meta, dict) and meta.get("recipient_role") == target_role and SAFE_TOKEN_RE.fullmatch(sender_id):
            matching[sender_id] = meta

    if explicit_sender is not None and explicit_sender.strip():
        sender_id = safe_token(explicit_sender.strip(), "sender")
        if sender_id == target_role:
            raise ClipError("sender role cannot equal target role")
        if sender_id not in matching:
            raise NoRouteError(f"no producer assignment for sender '{sender_id}' -> '{target_role}'")
        return sender_id, matching[sender_id]

    if not matching:
        raise NoRouteError(f"no sender assignment configured for role '{target_role}'")

    local_host = cfg["identity"]["host"]
    roles = cfg.get("roles") or {}

    # Prefer an assigned sender whose role record is owned by this host.
    host_owned = [
        sid
        for sid in sorted(matching)
        if sid != target_role
        and isinstance(roles.get(sid), dict)
        and isinstance((roles[sid].get("owner") or (roles[sid].get("runtime") or {}).get("owner")), dict)
        and (roles[sid].get("owner") or (roles[sid].get("runtime") or {}).get("owner")).get("host") == local_host
    ]
    if len(host_owned) == 1:
        sid = host_owned[0]
        return sid, matching[sid]

    # Next prefer conventional `clip_<host>` token when assigned.
    conventional = "clip_" + re.sub(r"[^A-Za-z0-9_-]", "_", local_host)
    if conventional in matching and conventional != target_role:
        return conventional, matching[conventional]

    # Finally allow a unique non-self assignment targeting target_role.
    non_self = [sid for sid in sorted(matching) if sid != target_role]
    if len(non_self) == 1:
        sid = non_self[0]
        return sid, matching[sid]

    raise ClipError(f"multiple sender assignments target '{target_role}'; pass --sender or ADE_CLIP_SENDER")


def send_clipboard(
    raw: bytes,
    *,
    role_id: str = DEFAULT_ROLE,
    sender: str | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
    max_bytes: int = MAX_CLIP_BYTES,
    sock_override: str | None = None,
) -> dict[str, Any]:
    """Validate and send UTF-8 clipboard bytes to target Mac role over coord.sock, waiting for processed ack."""
    role_id = safe_token(role_id, "role_id")
    if max_bytes <= 0 or max_bytes > MAX_CLIP_BYTES:
        raise ClipError(f"max_bytes must be in 1..{MAX_CLIP_BYTES}")
    if timeout_s <= 0:
        raise ClipError("timeout must be positive")
    if poll_interval_s <= 0:
        raise ClipError("poll_interval must be positive")

    text, byte_len, digest_hex = validate_input_bytes(raw, max_bytes=max_bytes)
    sha_prefix = digest_hex[:12]

    cfg = load_coord_config(include_registry=True)
    sock_path = resolve_coord_sock(cfg, sock_override=sock_override)
    generation = cfg["generation"]

    sender_id, assignment = resolve_sender_assignment(cfg, role_id, explicit_sender=sender)
    if assignment.get("message_id"):
        # Static recurring clipboard assignments omit fixed message_id so each send gets a fresh UUID.
        raise ClipError(f"assignment for '{sender_id}' pins a fixed message_id; clip assignments must omit message_id")

    role_snap = socket_rpc(sock_path, "role get", {"role_id": role_id}, generation=generation)
    if not isinstance(role_snap, dict) or not isinstance(role_snap.get("record"), dict):
        raise NoRouteError(f"Mac role '{role_id}' absent")
    role_state = role_snap["record"].get("state")
    if role_state != "active":
        raise NoRouteError(f"Mac role '{role_id}' not active ({role_state})")

    msg_id = f"clip-{uuid.uuid4().hex}"
    # Pre-flight check that CoordDaemon supports `receipt status` BEFORE publishing a report.
    try:
        socket_rpc(
            sock_path,
            "receipt status",
            {"role_id": role_id, "message_id": msg_id, "stage": "processed"},
            generation=generation,
        )
    except CoordIpcError as exc:
        if exc.code == "INVALID":
            raise NoRouteError("CoordDaemon lacks receipt status; upgrade ade-coord runtime") from exc
        raise

    producer_assignment = {**assignment, "recipient_role": role_id, "message_id": msg_id}
    report = {
        "role_id": role_id,
        "message_id": msg_id,
        "producer_assignment": producer_assignment,
        "payload": {
            "kind": CLIP_PAYLOAD_KIND,
            "sender": sender_id,
            "sender_host": cfg["identity"]["host"],
            "text": text,
            "byte_len": byte_len,
            "sha256": digest_hex,
        },
    }
    encoded_report = json.dumps(report, allow_nan=False).encode("utf-8")
    if len(encoded_report) > MAX_ENVELOPE_BYTES:
        raise ClipError(f"serialized clipboard envelope exceeds {MAX_ENVELOPE_BYTES} byte limit")

    socket_rpc(sock_path, "report publish", {"report": report, "artifacts": []}, generation=generation)

    deadline = time.monotonic() + timeout_s
    while True:
        receipt = socket_rpc(
            sock_path,
            "receipt status",
            {"role_id": role_id, "message_id": msg_id, "stage": "processed"},
            generation=generation,
        )
        if isinstance(receipt, dict) and isinstance(receipt.get("record"), dict):
            disposition = receipt["record"].get("disposition")
            if disposition == "processed":
                return {
                    "ok": True,
                    "status": "delivered",
                    "role_id": role_id,
                    "sender": sender_id,
                    "message_id": msg_id,
                    "bytes": byte_len,
                    "sha256_prefix": sha_prefix,
                    "receipt_revision": receipt.get("revision"),
                }
            raise ClipError(
                f"receiver rejected clipboard message (disposition={disposition}, msg={msg_id}, "
                f"bytes={byte_len}, sha256={sha_prefix})"
            )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ClipError(
                f"timed out after {timeout_s:g}s waiting for '{role_id}' ack "
                f"(msg={msg_id}, bytes={byte_len}, sha256={sha_prefix})"
            )
        time.sleep(min(poll_interval_s, remaining))


def validate_clip_report(
    report: Any,
    *,
    expected_role: str,
    max_bytes: int = MAX_CLIP_BYTES,
) -> tuple[str, str, str, bytes, str]:
    """Validate an incoming clip.v1 report. Returns (message_id, sender, sender_host, raw_bytes, sha256_hex)."""
    if not isinstance(report, dict):
        raise ClipError("malformed report object")
    if report.get("role_id") != expected_role:
        raise ClipError("report role_id mismatch")
    msg_id = safe_token(report.get("message_id"), "message_id")
    payload = report.get("payload")
    if not isinstance(payload, dict):
        raise ClipError("missing payload")
    if payload.get("kind") != CLIP_PAYLOAD_KIND:
        raise ClipError("unsupported payload kind")
    sender = safe_token(payload.get("sender"), "sender")
    if sender == expected_role:
        raise ClipError("self-targeted sender refused")
    sender_host = payload.get("sender_host")
    if not isinstance(sender_host, str) or not sender_host.strip() or len(sender_host) > 128:
        raise ClipError("missing or invalid sender_host")
    text = payload.get("text")
    if not isinstance(text, str):
        raise ClipError("payload text must be a string")
    if "\x00" in text:
        raise ClipError("payload contains NUL byte")
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ClipError("payload text is not valid UTF-8") from exc
    if len(raw) > max_bytes:
        raise ClipError(f"payload exceeds {max_bytes} byte cap")
    claimed_len = payload.get("byte_len")
    if type(claimed_len) is not int or claimed_len != len(raw):
        raise ClipError("payload byte_len mismatch")
    claimed_sha = payload.get("sha256")
    if not isinstance(claimed_sha, str) or not SHA256_RE.fullmatch(claimed_sha):
        raise ClipError("payload sha256 malformed")
    actual_sha = sha256_hex(raw)
    if not hmac.compare_digest(actual_sha, claimed_sha):
        raise ClipError("payload sha256 digest mismatch")
    return msg_id, sender, sender_host, raw, actual_sha


def resolve_clip_binary(clip_bin_override: str | None = None) -> Path:
    """Locate the local macOS `clip` executable."""
    raw = clip_bin_override if clip_bin_override is not None else os.environ.get("ADE_CLIP_BIN", "").strip()
    if raw:
        p = Path(raw).expanduser()
        if not p.is_file() or not os.access(p, os.X_OK):
            raise ClipError(f"configured clip binary is not executable: {p}")
        return p
    candidates = [
        Path.home() / "ops" / "site-private-djbclark" / "bin" / "clip",
        Path.home() / "ops" / "site-public-djbclark" / "tools" / "book-to-kb" / "bin" / "clip",
    ]
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    found = shutil.which("clip")
    if found:
        return Path(found)
    raise ClipError("clip executable not found")


def _safe_clip_env() -> dict[str, str]:
    keep = ("PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env["LC_CTYPE"] = "UTF-8"
    return env


class _SocketCoordClient:
    """Direct coord.sock transport for ade-clip-recv (zero subprocesses, zero sudo-secretspec fallback)."""

    def __init__(self, *, sock_override: str | None = None):
        self.cfg = load_coord_config(include_registry=True)
        self.sock_path = resolve_coord_sock(self.cfg, sock_override=sock_override)
        self.generation: str = self.cfg["generation"]
        self._snap: dict[str, Any] | None = None
        self._auth: dict[str, Any] | None = None

    def pull(self, role_id: str, limit: int) -> dict[str, Any]:
        snap = socket_rpc(self.sock_path, "role get", {"role_id": role_id}, generation=self.generation)
        if not isinstance(snap, dict) or not isinstance(snap.get("record"), dict):
            raise NoRouteError(f"role '{role_id}' absent")
        rec = snap["record"]
        if rec.get("state") != "active":
            raise NoRouteError(f"role '{role_id}' not active ({rec.get('state')})")
        owner = rec.get("owner")
        ident = self.cfg["identity"]
        if not isinstance(owner, dict) or owner.get("host") != ident["host"] or owner.get("server") != ident["server"]:
            raise ClipError("CURRENT_OWNER_REQUIRED: local host does not own target clip role")
        auth = {
            "owner": owner,
            "ownership_epoch": rec["ownership_epoch"],
            "generation": rec["generation"],
            "revision": snap["revision"],
        }
        self._snap = snap
        self._auth = auth
        res = socket_rpc(
            self.sock_path,
            "inbox pull",
            {"snapshot": snap, "authority": auth, "limit": limit, "dry_run": False},
            generation=self.generation,
        )
        if not isinstance(res, dict):
            raise ClipError("malformed inbox pull response")
        return res

    def get_role(self, role_id: str) -> dict[str, Any] | None:
        res = socket_rpc(self.sock_path, "role get", {"role_id": role_id}, generation=self.generation)
        return res if isinstance(res, dict) else None

    def ack(self, role_id: str, message_id: str, disposition: str) -> dict[str, Any]:
        if self._snap is None or self._auth is None:
            raise ClipError("ack called before pull")
        res = socket_rpc(
            self.sock_path,
            "inbox ack",
            {"snapshot": self._snap, "authority": self._auth, "message_id": message_id, "disposition": disposition},
            generation=self.generation,
        )
        return res if isinstance(res, dict) else {}


class _SubprocessCoordClient:
    """Explicit `ade-coord` CLI backend (argv list + JSON stdin, used when --coord-bin is specified)."""

    def __init__(self, coord_bin: Path):
        self.coord_bin = coord_bin
        self.generation: str | None = None

    def _run(self, group: str, cmd: str, req: dict[str, Any]) -> Any:
        payload = json.dumps(req, allow_nan=False)
        try:
            proc = subprocess.run(
                [str(self.coord_bin), group, cmd],
                input=payload,
                capture_output=True,
                text=True,
                timeout=COORD_SUBPROCESS_TIMEOUT_S,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ClipError(f"ade-coord {group} {cmd} timed out") from exc
        except OSError as exc:
            raise ClipError(f"cannot execute ade-coord: {exc}") from exc
        try:
            data = json.loads(proc.stdout)
        except Exception as exc:
            raise ClipError(f"malformed JSON from ade-coord {group} {cmd} (rc={proc.returncode})") from exc
        if not isinstance(data, dict) or not data.get("ok"):
            err = data.get("error") if isinstance(data, dict) and isinstance(data.get("error"), dict) else {}
            code = str(err.get("code") or "UNKNOWN")
            if code in _NO_ROUTE_COORD_CODES or code in {"ROLE_NOT_ENROLLED", "GENERATION_OR_ROLE_MISSING", "ROLE_NOT_ACTIVE"}:
                raise NoRouteError(f"coord unavailable ({code})")
            raise CoordIpcError(code, f"ade-coord error ({code})")
        return data.get("result")

    def pull(self, role_id: str, limit: int) -> dict[str, Any]:
        res = self._run("inbox", "pull", {"role_id": role_id, "limit": limit})
        if not isinstance(res, dict):
            raise ClipError("malformed inbox pull response")
        auth = res.get("authority")
        if isinstance(auth, dict) and isinstance(auth.get("generation"), str):
            self.generation = auth["generation"]
        return res

    def get_role(self, role_id: str) -> dict[str, Any] | None:
        res = self._run("role", "get", {"role_id": role_id})
        return res if isinstance(res, dict) else None

    def ack(self, role_id: str, message_id: str, disposition: str) -> dict[str, Any]:
        res = self._run("inbox", "ack", {"role_id": role_id, "message_id": message_id, "disposition": disposition})
        return res if isinstance(res, dict) else {}


def _verify_enrolled_sender_role(client: Any, sender_role: str, sender_host: str) -> None:
    """Confirm sender is an active enrolled role on this fleet whose owner host matches sender_host."""
    snap = client.get_role(sender_role)
    if not isinstance(snap, dict) or not isinstance(snap.get("record"), dict):
        raise ClipError(f"sender role '{sender_role}' is not enrolled")
    rec = snap["record"]
    if rec.get("role_id") != sender_role:
        raise ClipError("sender role record mismatch")
    if rec.get("state") != "active":
        raise ClipError(f"sender role '{sender_role}' is not active ({rec.get('state')})")
    if client.generation is not None and rec.get("generation") != client.generation:
        raise ClipError("sender role generation mismatch")
    owner = rec.get("owner")
    if not isinstance(owner, dict) or owner.get("host") != sender_host:
        raise ClipError("sender_host does not match enrolled sender role owner")


def recv_once(
    *,
    role_id: str = DEFAULT_ROLE,
    limit: int = DEFAULT_RECV_LIMIT,
    max_bytes: int = MAX_CLIP_BYTES,
    clip_bin_override: str | None = None,
    coord_bin_override: str | None = None,
    sock_override: str | None = None,
    allow_non_darwin: bool = False,
    log_stream: Any = None,
) -> dict[str, Any]:
    """Pull durable inbox for Mac clip role, verify enrolled sender, apply via `clip`, and ack `processed`."""
    if not allow_non_darwin and sys.platform != "darwin":
        raise NoRouteError("ade-clip-recv runs on macOS only")
    role_id = safe_token(role_id, "role_id")
    if limit <= 0 or limit > 100:
        raise ClipError("limit must be in 1..100")
    if max_bytes <= 0 or max_bytes > MAX_CLIP_BYTES:
        raise ClipError(f"max_bytes must be in 1..{MAX_CLIP_BYTES}")

    clip_bin = resolve_clip_binary(clip_bin_override)

    coord_bin_raw = coord_bin_override if coord_bin_override is not None else os.environ.get("ADE_CLIP_COORD_BIN", "").strip()
    if coord_bin_raw:
        coord_path = Path(coord_bin_raw).expanduser()
        if not coord_path.is_file() or not os.access(coord_path, os.X_OK):
            raise ClipError(f"configured coord binary is not executable: {coord_path}")
        client: Any = _SubprocessCoordClient(coord_path)
    else:
        client = _SocketCoordClient(sock_override=sock_override)

    pulled = client.pull(role_id, limit)
    messages = pulled.get("messages") if isinstance(pulled.get("messages"), list) else []
    quarantined = pulled.get("quarantined") if isinstance(pulled.get("quarantined"), list) else []

    applied: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    for item in messages:
        report = item.get("record", {}).get("report") if isinstance(item, dict) else None
        raw_msg_id = report.get("message_id") if isinstance(report, dict) else None
        raw_sender = (report.get("payload") or {}).get("sender") if isinstance(report, dict) and isinstance(report.get("payload"), dict) else None
        try:
            msg_id, sender, sender_host, raw_bytes, digest_hex = validate_clip_report(
                report,
                expected_role=role_id,
                max_bytes=max_bytes,
            )
            _verify_enrolled_sender_role(client, sender, sender_host)
        except ClipError as exc:
            reason = str(exc)
            if isinstance(raw_msg_id, str) and SAFE_TOKEN_RE.fullmatch(raw_msg_id):
                try:
                    client.ack(role_id, raw_msg_id, "rejected")
                except ClipError as ack_exc:
                    errors.append({"message_id": raw_msg_id, "reason": f"reject_ack_failed: {ack_exc}"})
                    continue
                entry = {"message_id": raw_msg_id, "sender": str(raw_sender or "unknown"), "reason": reason}
                rejected.append(entry)
                if log_stream is not None:
                    print(
                        f"ade-clip-recv: rejected msg={raw_msg_id} sender={entry['sender']} reason={reason}",
                        file=log_stream,
                    )
            else:
                errors.append({"message_id": None, "reason": reason})
            continue

        sha_prefix = digest_hex[:12]
        # Invoke `clip` WITHOUT --quiet so it keeps its UTF-8 locale and AppKit mojibake verification.
        # Capture output and never echo clipboard text to logs.
        try:
            proc = subprocess.run(
                [str(clip_bin)],
                input=raw_bytes,
                capture_output=True,
                timeout=CLIP_SUBPROCESS_TIMEOUT_S,
                env=_safe_clip_env(),
                check=False,
            )
        except subprocess.TimeoutExpired:
            errors.append({"message_id": msg_id, "bytes": len(raw_bytes), "sha256_prefix": sha_prefix, "reason": "clip_timeout"})
            if log_stream is not None:
                print(
                    f"ade-clip-recv: clip timed out msg={msg_id} sender={sender} bytes={len(raw_bytes)} sha256={sha_prefix}",
                    file=log_stream,
                )
            continue
        except OSError as exc:
            errors.append({"message_id": msg_id, "bytes": len(raw_bytes), "sha256_prefix": sha_prefix, "reason": f"clip_exec_error: {exc}"})
            if log_stream is not None:
                print(
                    f"ade-clip-recv: clip exec failed msg={msg_id} sender={sender} bytes={len(raw_bytes)} sha256={sha_prefix}",
                    file=log_stream,
                )
            continue

        if proc.returncode != 0:
            errors.append({"message_id": msg_id, "bytes": len(raw_bytes), "sha256_prefix": sha_prefix, "reason": f"clip_rc_{proc.returncode}"})
            if log_stream is not None:
                print(
                    f"ade-clip-recv: clip failed rc={proc.returncode} msg={msg_id} sender={sender} "
                    f"bytes={len(raw_bytes)} sha256={sha_prefix}",
                    file=log_stream,
                )
            continue

        client.ack(role_id, msg_id, "processed")
        entry = {
            "message_id": msg_id,
            "sender": sender,
            "bytes": len(raw_bytes),
            "sha256_prefix": sha_prefix,
        }
        applied.append(entry)
        if log_stream is not None:
            print(
                f"ade-clip-recv: applied msg={msg_id} sender={sender} bytes={len(raw_bytes)} sha256={sha_prefix}",
                file=log_stream,
            )

    return {
        "ok": len(errors) == 0,
        "role_id": role_id,
        "applied": applied,
        "rejected": rejected,
        "quarantined_count": len(quarantined),
        "errors": errors,
    }


def recv_watch(
    *,
    role_id: str = DEFAULT_ROLE,
    limit: int = DEFAULT_RECV_LIMIT,
    max_bytes: int = MAX_CLIP_BYTES,
    interval_s: float = DEFAULT_RECV_INTERVAL_S,
    duration_s: float = DEFAULT_RECV_DURATION_S,
    clip_bin_override: str | None = None,
    coord_bin_override: str | None = None,
    sock_override: str | None = None,
    allow_non_darwin: bool = False,
    log_stream: Any = None,
) -> dict[str, Any]:
    """Poll the Mac clip inbox for `duration_s` seconds (0 = until SIGTERM/SIGINT)."""
    if not allow_non_darwin and sys.platform != "darwin":
        raise NoRouteError("ade-clip-recv runs on macOS only")
    if interval_s <= 0:
        raise ClipError("interval must be positive")
    if duration_s < 0:
        raise ClipError("duration must be non-negative")

    stop = False

    def _handle_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop
        stop = True

    old_term = signal.signal(signal.SIGTERM, _handle_signal)
    old_int = signal.signal(signal.SIGINT, _handle_signal)
    deadline = (time.monotonic() + duration_s) if duration_s > 0 else None
    total_applied = 0
    total_rejected = 0
    total_errors = 0
    ticks = 0
    last_no_route: str | None = None
    try:
        while not stop:
            ticks += 1
            try:
                res = recv_once(
                    role_id=role_id,
                    limit=limit,
                    max_bytes=max_bytes,
                    clip_bin_override=clip_bin_override,
                    coord_bin_override=coord_bin_override,
                    sock_override=sock_override,
                    allow_non_darwin=allow_non_darwin,
                    log_stream=log_stream,
                )
                last_no_route = None
                total_applied += len(res["applied"])
                total_rejected += len(res["rejected"])
                total_errors += len(res["errors"])
            except NoRouteError as exc:
                reason = str(exc)
                if reason != last_no_route and log_stream is not None:
                    print(f"ade-clip-recv: waiting ({reason})", file=log_stream)
                last_no_route = reason
            except ClipError as exc:
                total_errors += 1
                if log_stream is not None:
                    print(f"ade-clip-recv: poll error ({exc})", file=log_stream)

            if stop:
                break
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(interval_s, remaining))
            else:
                time.sleep(interval_s)
    finally:
        signal.signal(signal.SIGTERM, old_term)
        signal.signal(signal.SIGINT, old_int)

    return {
        "ok": total_errors == 0,
        "role_id": role_id,
        "ticks": ticks,
        "applied_count": total_applied,
        "rejected_count": total_rejected,
        "error_count": total_errors,
    }


def main_send(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ade-clip-send",
        description="Send UTF-8 clipboard text from stdin to the Mac pasteboard role over ADE NATS coord.sock.",
    )
    parser.add_argument("--role", default=os.environ.get("ADE_CLIP_ROLE", DEFAULT_ROLE), help=f"Target Mac coord role (default: {DEFAULT_ROLE})")
    parser.add_argument("--sender", default=os.environ.get("ADE_CLIP_SENDER"), help="Local enrolled sender role ID (auto-discovered if omitted)")
    parser.add_argument("--timeout", type=float, default=float(os.environ.get("ADE_CLIP_TIMEOUT", str(DEFAULT_TIMEOUT_S))), help=f"Seconds to wait for receiver processed ack (default: {DEFAULT_TIMEOUT_S:g})")
    parser.add_argument("--poll-interval", type=float, default=DEFAULT_POLL_INTERVAL_S, help=f"Seconds between receipt status polls (default: {DEFAULT_POLL_INTERVAL_S:g})")
    parser.add_argument("--max-bytes", type=int, default=MAX_CLIP_BYTES, help=f"Maximum raw UTF-8 payload bytes (default/max: {MAX_CLIP_BYTES})")
    parser.add_argument("--sock", default=None, help="Explicit coord.sock path override (or ADE_CLIP_COORD_SOCK)")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress success status line on stderr")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit safe structured JSON result on stdout")
    args = parser.parse_args(argv)

    try:
        raw = read_bounded_stdin(sys.stdin.buffer, max_bytes=args.max_bytes)
        res = send_clipboard(
            raw,
            role_id=args.role,
            sender=args.sender,
            timeout_s=args.timeout,
            poll_interval_s=args.poll_interval,
            max_bytes=args.max_bytes,
            sock_override=args.sock,
        )
    except NoRouteError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "status": "no-route", "reason": str(exc)}))
        print(f"ade-clip-send: no route: {exc}", file=sys.stderr)
        return EXIT_NO_ROUTE
    except ClipError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "status": "error", "reason": str(exc)}))
        print(f"ade-clip-send: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.as_json:
        print(json.dumps(res))
    if not args.quiet:
        print(
            f"ade-clip-send: delivered {res['bytes']} bytes (sha256:{res['sha256_prefix']}) "
            f"to {res['role_id']} (msg {res['message_id']})",
            file=sys.stderr,
        )
    return EXIT_OK


def main_recv(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ade-clip-recv",
        description="Pull authenticated clipboard messages from the Mac ADE NATS coord inbox and apply via clip.",
    )
    parser.add_argument("--role", default=os.environ.get("ADE_CLIP_ROLE", DEFAULT_ROLE), help=f"Mac coord role to pull (default: {DEFAULT_ROLE})")
    parser.add_argument("--limit", type=int, default=DEFAULT_RECV_LIMIT, help=f"Max messages per pull (default: {DEFAULT_RECV_LIMIT})")
    parser.add_argument("--max-bytes", type=int, default=MAX_CLIP_BYTES, help=f"Maximum raw UTF-8 payload bytes (default/max: {MAX_CLIP_BYTES})")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Pull and process once then exit (default)")
    mode.add_argument("--watch", action="store_true", help="Poll repeatedly for --duration seconds")
    parser.add_argument("--interval", type=float, default=DEFAULT_RECV_INTERVAL_S, help=f"Poll interval seconds in --watch mode (default: {DEFAULT_RECV_INTERVAL_S:g})")
    parser.add_argument("--duration", type=float, default=DEFAULT_RECV_DURATION_S, help=f"Watch duration seconds; 0 runs until signal (default: {DEFAULT_RECV_DURATION_S:g})")
    parser.add_argument("--clip-bin", default=None, help="Explicit path to local clip executable (or ADE_CLIP_BIN)")
    parser.add_argument("--coord-bin", default=None, help="Explicit path to bin/ade-coord executable (or ADE_CLIP_COORD_BIN)")
    parser.add_argument("--sock", default=None, help="Explicit coord.sock path override (or ADE_CLIP_COORD_SOCK)")
    parser.add_argument("--allow-non-darwin", action="store_true", help="Allow running outside macOS (for unit tests)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit safe structured JSON summary on stdout")
    args = parser.parse_args(argv)

    try:
        if args.watch:
            res = recv_watch(
                role_id=args.role,
                limit=args.limit,
                max_bytes=args.max_bytes,
                interval_s=args.interval,
                duration_s=args.duration,
                clip_bin_override=args.clip_bin,
                coord_bin_override=args.coord_bin,
                sock_override=args.sock,
                allow_non_darwin=args.allow_non_darwin,
                log_stream=sys.stderr,
            )
        else:
            res = recv_once(
                role_id=args.role,
                limit=args.limit,
                max_bytes=args.max_bytes,
                clip_bin_override=args.clip_bin,
                coord_bin_override=args.coord_bin,
                sock_override=args.sock,
                allow_non_darwin=args.allow_non_darwin,
                log_stream=sys.stderr,
            )
    except NoRouteError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "status": "no-route", "reason": str(exc)}))
        print(f"ade-clip-recv: no route: {exc}", file=sys.stderr)
        return EXIT_NO_ROUTE
    except ClipError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "status": "error", "reason": str(exc)}))
        print(f"ade-clip-recv: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.as_json:
        print(json.dumps(res))
    return EXIT_OK if res.get("ok") else EXIT_ERROR
