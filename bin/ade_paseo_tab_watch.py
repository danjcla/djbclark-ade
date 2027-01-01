"""Multi-box Paseo tab and daemon responsiveness monitor with safe in-place remediation.

Designed to run continuously via ade-sched (`com.djbclark.ade-paseo-tab-watch`, every 120 s) on
macOS and Linux with `--local-only` (one watcher per host prevents duplicate alerts and concurrent
remote promotes); manual CLI invocations scan every enabled registered Paseo box via
``ade_paseo_fleet.Fleet`` by default:
  1. host_unreachable / host_slow       offline/error/connecting host or slow/failed fetch_agents
  2. tab_timeline_unresponsive / _slow  active/idle/initializing/error tab timeline probe failure or latency
                                        (NEVER probes status == "closed" or calls list_commands_request)
  3. tab_error_state                    non-archived agent with status == "error"
  4. tab_stuck_initializing             initializing/starting agent stale past --init-stuck-s
  5. daemon_delivery_storm              local systemd journalctl burst of delivery errors or ws_slow_request
  6. queue_cross_agent_drainable /      cross-agent messages (agent_message / agent_notification / system)
     queue_cross_agent_blocked /        queued past threshold (--queue-drain-after-s, default 180 s; paired
     queue_sync_failed                  with StartInterval 120 s => <= 5 min). Promotes contiguous eligible
                                        batches via agent.queue.promote.request ("steer") only when every
                                        safety guard passes; otherwise skips promotion and notifies the user.

Dann (`host == "dann"` or `techno-euphora` repo/cwd) is observe-only (skills/watch/SKILL.md §3b).
Never restarts paseo.service, never answers permission cards, never stops running paid work, and
never remediates self or agents with pendingPermissions.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Optional

_SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
_LIB_DIR = str(Path(_SCRIPT_DIR).parent / "lib")
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ade_diag_redact import sanitize_diagnostic  # noqa: E402
from ade_paseo_client import DaemonError, PaseoClient  # noqa: E402
from ade_paseo_fleet import Fleet  # noqa: E402
from ade_supervisor_watcher import watcher as local_watcher_target  # noqa: E402

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

DEFAULT_RPC_SLOW_S = 5.0
DEFAULT_RPC_TIMEOUT_S = 10.0
DEFAULT_INIT_STUCK_S = 180.0
DEFAULT_LOG_WINDOW_S = 300.0
DEFAULT_DELIVERY_ERR_THRESHOLD = 20
DEFAULT_SLOW_REQ_THRESHOLD = 15
DEFAULT_RENOTIFY_AFTER_S = 3600.0
DEFAULT_REMEDIATE_COOLDOWN_S = 1800.0
DEFAULT_QUEUE_DRAIN_AFTER_S = 180.0
DEFAULT_CLASS0_DRAIN_AFTER_S = 30.0
DEFAULT_CLASS1_DRAIN_AFTER_S = 120.0
DEFAULT_QUEUE_IDLE_HELD_AFTER_S = 15.0
DEFAULT_QUEUE_IDLE_STUCK_AFTER_S = 60.0
DEFAULT_PROMOTE_COOLDOWN_S = 300.0
DEFAULT_REPROBE_BACKOFF_S = 2.0
DEFAULT_CLI_TIMEOUT_S = 20.0
DEFAULT_UNSTICK_TIMEOUT_S = 90.0
DEFAULT_MAX_RUNTIME_S = 90.0
DEFAULT_MAX_REMEDIATE_S = 90.0
STATE_TTL_S = 30.0 * 86400.0
STATE_DEFAULT = Path("~/.local/state/djbclark-ade/paseo-tab-watch/state.json")
ORIGIN = "ade:paseo-tab-watch"
NOTICE_MARKER = "ade-paseo-tab-watch:"
PROBED_STATUSES = frozenset({"idle", "running", "initializing", "starting", "error"})
CROSS_AGENT_SENDER_KINDS = frozenset({"agent_message", "agent_notification", "system"})
CLEAN_DRAIN_REMEDIATIONS = frozenset({
    "promoted_in_place",
    "already_drained:not_found",
    "already_drained:already_dispatching",
    "skipped-running-not-yet-aged",
})
SEVERITY_RANK = {"warn": 1, "alert": 2}
MAX_STATE_BYTES = 8 * 1024 * 1024
MAX_NOTIFY_FINDINGS = 12
MAX_HERMES_FINDINGS = 6

DELIVERY_ERR_MARKERS = (
    "Source message delivery unavailable",
    "The socket was closed while data was being compressed",
)
SLOW_REQ_MARKER = "ws_slow_request"

RunResult = tuple[int, str, str]
Runner = Callable[[list[str], float], RunResult]


class UnknownHostError(ValueError):
    """Raised when --host specifies a host or server ID not present in the scan target set."""


@dataclass
class Finding:
    key: str
    kind: str
    severity: str
    host: str
    server_id: str
    agent_id: Optional[str] = None
    status: Optional[str] = None
    detail: str = ""
    dann_self_sufficient: bool = False
    remediation: Optional[str] = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _clean(text: Any, limit: int = 180) -> str:
    if text is None:
        return ""
    return sanitize_diagnostic(" ".join(str(text).split()), max_len=limit)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_iso_ts(value: Any) -> Optional[float]:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        return None
    ts = dt.timestamp()
    return ts if math.isfinite(ts) else None


def _is_dann_host(host_name: str) -> bool:
    return host_name.strip().lower() == "dann"


def _is_dann_agent(host_name: str, agent: Mapping[str, Any]) -> bool:
    if _is_dann_host(host_name):
        return True
    cwd = str(agent.get("cwd") or "").lower()
    labels = agent.get("labels") if isinstance(agent.get("labels"), Mapping) else {}
    repo = str(labels.get("ade.repo") or "").lower()
    return "techno-euphora" in cwd or "techno-euphora" in repo


def _is_antigravity_agent(agent: Mapping[str, Any]) -> bool:
    provider = str(agent.get("provider") or "").strip().lower()
    return provider == "antigravity" or provider.startswith("antigravity/")


def _pending_permissions(agent: Mapping[str, Any]) -> list[Any]:
    raw = agent.get("pendingPermissions")
    if isinstance(raw, list):
        return raw
    return []


def _default_run(argv: list[str], timeout: float) -> RunResult:
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
    except OSError as exc:
        return 125, "", f"{type(exc).__name__}: {exc}"


def _default_hermes_ping() -> str:
    local = Path.home() / ".local" / "bin" / "hermes-ping"
    if local.is_file() and os.access(local, os.X_OK):
        return str(local)
    return shutil.which("hermes-ping") or "hermes-ping"


def _default_paseo_bin() -> str:
    return shutil.which("paseo") or "paseo"


def _default_unstick_bin() -> str:
    return str(Path(_SCRIPT_DIR) / "ade-unstick-ask")


def _load_state(path: Path) -> dict[str, Any]:
    empty: dict[str, Any] = {"notified": {}, "remediated": {}, "promoted": {}}
    if not path.exists():
        return empty
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_STATE_BYTES:
            return empty
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return empty
        notified = data.get("notified") if isinstance(data.get("notified"), dict) else {}
        remediated = data.get("remediated") if isinstance(data.get("remediated"), dict) else {}
        promoted = data.get("promoted") if isinstance(data.get("promoted"), dict) else {}
        return {"notified": notified, "remediated": remediated, "promoted": promoted}
    except (OSError, ValueError):
        return empty


def _prune_state(state: dict[str, Any], ts_now: float, ttl_s: float = STATE_TTL_S) -> None:
    cutoff = ts_now - ttl_s
    notified = state.get("notified")
    if isinstance(notified, dict):
        for key in list(notified):
            entry = notified[key]
            if not isinstance(entry, dict):
                del notified[key]
                continue
            has_channel_dict = False
            kept_channel = False
            for ch in ("watcher", "hermes"):
                ch_val = entry.get(ch)
                if isinstance(ch_val, dict):
                    has_channel_dict = True
                    ch_ts = ch_val.get("ts")
                    if isinstance(ch_ts, (int, float)) and not isinstance(ch_ts, bool) and float(ch_ts) >= cutoff:
                        kept_channel = True
                    else:
                        del entry[ch]
            if has_channel_dict:
                if not kept_channel:
                    del notified[key]
                continue
            ts = entry.get("ts")
            if not isinstance(ts, (int, float)) or isinstance(ts, bool) or float(ts) < cutoff:
                del notified[key]
    for section in ("remediated", "promoted"):
        mapping = state.get(section)
        if isinstance(mapping, dict):
            for key in list(mapping):
                ts = mapping[key]
                if not isinstance(ts, (int, float)) or isinstance(ts, bool) or float(ts) < cutoff:
                    del mapping[key]


def _save_state(path: Path, state: dict[str, Any], *, ts_now: Optional[float] = None) -> None:
    if ts_now is not None:
        _prune_state(state, ts_now)
    parent_existed = path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    if not parent_existed:
        os.chmod(path.parent, 0o700)
    payload = json.dumps(state, sort_keys=True, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".state-", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _check_daemon_logs(
    *,
    local_host: str,
    local_server: str,
    log_window_s: float,
    delivery_err_threshold: int,
    slow_req_threshold: int,
    run: Runner,
    timeout_s: float,
) -> tuple[list[Finding], dict[str, Any]]:
    meta: dict[str, Any] = {"checked": False, "delivery_errors": 0, "slow_requests": 0}
    if sys.platform != "linux" and shutil.which("journalctl") is None:
        return [], meta
    rc, out, err = run(
        [
            "journalctl",
            "-u",
            "paseo.service",
            "--since",
            f"-{max(1, int(log_window_s))}s",
            "--no-pager",
            "-o",
            "cat",
        ],
        timeout_s,
    )
    if rc == 127:
        meta["note"] = "journalctl-unavailable"
        return [], meta
    if rc != 0:
        meta["note"] = f"journalctl-rc-{rc}: {_clean(err, 80)}"
        return [], meta
    meta["checked"] = True
    delivery_errs = 0
    slow_reqs = 0
    for line in out.splitlines():
        if any(marker in line for marker in DELIVERY_ERR_MARKERS):
            delivery_errs += 1
        if SLOW_REQ_MARKER in line:
            slow_reqs += 1
    meta["delivery_errors"] = delivery_errs
    meta["slow_requests"] = slow_reqs
    findings: list[Finding] = []
    if delivery_errs >= delivery_err_threshold or slow_reqs >= slow_req_threshold:
        findings.append(
            Finding(
                key=f"{local_host}|daemon_delivery_storm",
                kind="daemon_delivery_storm",
                severity="alert",
                host=local_host,
                server_id=local_server,
                detail=(
                    f"paseo.service last {int(log_window_s)}s: "
                    f"delivery_errors={delivery_errs} (thr={delivery_err_threshold}), "
                    f"ws_slow_request={slow_reqs} (thr={slow_req_threshold})"
                ),
                extra={
                    "window_s": int(log_window_s),
                    "delivery_errors": delivery_errs,
                    "slow_requests": slow_reqs,
                },
            )
        )
    return findings, meta


def _ws_queue_api_status(ws: Any) -> tuple[bool, str]:
    """Return (supported, reason) for Paseo queue readiness/sync API support on `ws`."""
    if not callable(getattr(ws, "rpc", None)):
        return False, "daemon client lacks RPC support"
    server_info = getattr(ws, "server_info", None)
    if not isinstance(server_info, Mapping):
        return False, "daemon server_info unavailable"
    features = server_info.get("features")
    if not isinstance(features, Mapping):
        return False, "daemon lacks queueReadinessApi/agentMessageQueue"
    if features.get("queueReadinessApi") is True or features.get("agentMessageQueue") is True:
        return True, ""
    return False, "daemon lacks queueReadinessApi/agentMessageQueue"


def sync_agent_queue(ws: Any, agent_id: str, *, timeout: float = DEFAULT_RPC_TIMEOUT_S) -> Optional[dict[str, Any]]:
    """Read an agent's queue via agent.queue.sync.request without waking closed agents."""
    supported, _reason = _ws_queue_api_status(ws)
    if not supported:
        return None
    rpc = ws.rpc
    payload, _ = rpc(
        {"type": "agent.queue.sync.request", "args": {"agentId": agent_id}},
        expected_type="agent.queue.sync.response",
        timeout=timeout,
    )
    if not isinstance(payload, Mapping) or payload.get("error"):
        raise DaemonError(str((payload or {}).get("error") or "invalid queue sync response"))
    snap = payload.get("snapshot") if isinstance(payload.get("snapshot"), Mapping) else {}
    meta = snap.get("meta") if isinstance(snap.get("meta"), Mapping) else {}
    raw_items = snap.get("items") if isinstance(snap.get("items"), list) else []
    items: list[dict[str, Any]] = []
    for entry in raw_items:
        if isinstance(entry, Mapping) and isinstance(entry.get("value"), Mapping):
            val = dict(entry["value"])
            if not _is_int(val.get("seq")) and _is_int(entry.get("seq")):
                val["seq"] = int(entry["seq"])
            items.append(val)
    readiness = meta.get("readiness") if isinstance(meta.get("readiness"), Mapping) else None
    return {
        "held": bool(meta.get("held")),
        "readiness": dict(readiness) if readiness is not None else None,
        "items": items,
    }


@contextmanager
def _temporary_ws_timeout(ws: Any, effective_timeout: float):
    """Temporarily raise WsClient / _StdlibWebSocket / routed parent timeouts to match `effective_timeout`."""
    saved: list[tuple[Any, float]] = []
    seen: set[int] = set()
    queue: list[Any] = [ws]
    while queue:
        obj = queue.pop(0)
        if obj is None or id(obj) in seen:
            continue
        seen.add(id(obj))
        cur = getattr(obj, "timeout", None)
        if isinstance(cur, (int, float)) and not isinstance(cur, bool) and cur < effective_timeout:
            try:
                obj.timeout = effective_timeout
                saved.append((obj, cur))
            except (AttributeError, TypeError):
                pass
        inner = getattr(obj, "_ws", None)
        if inner is not None:
            queue.append(inner)
        parent = getattr(obj, "parent", None)
        if parent is not None:
            queue.append(parent)
    try:
        yield
    finally:
        for obj, orig in reversed(saved):
            try:
                obj.timeout = orig
            except (AttributeError, TypeError):
                pass


_RPC_LEVEL_ERROR_PREFIXES = (
    "daemon rpc error",
    "daemon rpc failed",
)

_SOCKET_DROP_TOKENS = (
    "closed",
    "broken pipe",
    "connection reset",
    "disconnected",
    "not connected",
    "connection refused",
    "transport",
    "websocket unreachable",
    "websocket read failed",
    "websocket write failed",
)

_EOF_WORD_RE = re.compile(r"\beof\b")
_SOCKET_WORD_RE = re.compile(r"\bsocket\b")


def _is_socket_dropped_error(exc: BaseException) -> bool:
    if _is_timeout_error(exc):
        return False
    if isinstance(exc, OSError):
        return True
    if isinstance(exc, DaemonError):
        low = str(exc).lower()
        if low.startswith(_RPC_LEVEL_ERROR_PREFIXES):
            return False
        if _EOF_WORD_RE.search(low) or _SOCKET_WORD_RE.search(low):
            return True
        return any(tok in low for tok in _SOCKET_DROP_TOKENS)
    return False


def _is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    if isinstance(exc, DaemonError):
        low = str(exc).lower()
        return "timeout" in low or "timed out" in low
    return False


def _try_reopen_ws(ws: Any) -> Optional[bool]:
    """Close and reconnect a real WsClient; return None when ws lacks close/connect hooks."""
    close_fn = getattr(ws, "close", None)
    connect_fn = getattr(ws, "connect", None)
    if not callable(close_fn) or not callable(connect_fn):
        return None
    try:
        close_fn()
    except Exception:  # noqa: BLE001 - best-effort cleanup before reconnect
        pass
    try:
        connect_fn()
        return True
    except (DaemonError, OSError, TimeoutError):
        return False


def _add_host_unreachable(
    findings: list[Finding],
    *,
    host_name: str,
    server_id: str,
    is_dann: bool,
    detail: str,
    status: Optional[str] = None,
) -> None:
    if any(f.kind == "host_unreachable" and f.server_id == server_id for f in findings):
        return
    findings.append(
        Finding(
            key=f"{host_name}|host_unreachable",
            kind="host_unreachable",
            severity="alert",
            host=host_name,
            server_id=server_id,
            status=status,
            detail=detail,
            dann_self_sufficient=is_dann,
        )
    )


def promote_agent_queue_item(
    ws: Any,
    agent_id: str,
    message_id: str,
    *,
    timeout: float = DEFAULT_RPC_TIMEOUT_S,
    max_timeout: Optional[float] = None,
) -> dict[str, Any]:
    """Promote one queued item via agent.queue.promote.request with activeTurnBehavior='steer'."""
    rpc = getattr(ws, "rpc", None)
    if not callable(rpc):
        return {"promoted": False, "dispatched_ids": [], "reason": None, "error": "rpc-unavailable"}
    effective_timeout = max(timeout, 20.0)
    if max_timeout is not None:
        effective_timeout = min(effective_timeout, max(1.0, max_timeout))
    with _temporary_ws_timeout(ws, effective_timeout):
        payload, _ = rpc(
            {
                "type": "agent.queue.promote.request",
                "agentId": agent_id,
                "messageId": message_id,
                "activeTurnBehavior": "steer",
            },
            expected_type="agent.queue.promote.response",
            timeout=effective_timeout,
        )
    if not isinstance(payload, Mapping):
        return {"promoted": False, "dispatched_ids": [], "reason": None, "error": "malformed-response"}
    dispatched = payload.get("dispatchedIds")
    dispatched_ids = [str(x) for x in dispatched] if isinstance(dispatched, list) else []
    return {
        "promoted": payload.get("promoted") is True,
        "dispatched_ids": dispatched_ids,
        "reason": payload.get("reason") if isinstance(payload.get("reason"), str) else None,
        "error": payload.get("error") if isinstance(payload.get("error"), str) else None,
    }


def _queue_readiness_flags(agent: Mapping[str, Any], queue_data: Mapping[str, Any]) -> tuple[bool, bool, bool, Optional[str], bool]:
    """Return (is_running, is_compacting, can_steer, steer_blocked_reason, perms_ok)."""
    status = str(agent.get("status") or "").lower()
    readiness = queue_data.get("readiness") if isinstance(queue_data.get("readiness"), Mapping) else None
    pending_ok = len(_pending_permissions(agent)) == 0
    if readiness is not None:
        ppc = readiness.get("pendingPermissionsCount")
        if ppc is not None and (not _is_int(ppc) or ppc != 0):
            pending_ok = False
        is_running = bool(readiness.get("isRunning"))
        is_compacting = bool(readiness.get("isCompacting"))
        can_steer = bool(readiness.get("canSteer"))
        raw_blocked = readiness.get("steerBlockedReason")
        steer_blocked = str(raw_blocked).strip() if raw_blocked else None
        return is_running, is_compacting, can_steer, steer_blocked, pending_ok
    return status == "running", False, False, None, pending_ok


QUEUE_ONLY_WAIT_KEYS = ("max_queue_wait_s", "maxQueueWaitMs", "maxQueueWait")
QUEUE_ONLY_WAIT_STRINGS = frozenset({"null", "none", "inf", "infinity", "queue-only", "queue_only"})
QUEUE_ONLY_CLASS_STRINGS = frozenset({"queue-only", "queue_only", "queueonly"})


def _is_explicit_queue_only_item(item: Mapping[str, Any]) -> bool:
    """Return True only when explicit queue-only metadata is present on `item`."""
    if item.get("queueOnly") is True or item.get("queue_only") is True:
        return True
    for key in QUEUE_ONLY_WAIT_KEYS:
        if key not in item:
            continue
        val = item[key]
        if val is None:
            return True
        if isinstance(val, float) and math.isinf(val) and val > 0:
            return True
        if isinstance(val, str) and val.strip().lower() in QUEUE_ONLY_WAIT_STRINGS:
            return True
    for key in ("deliveryClass", "delivery_class", "deliveryPolicy", "deliveryMode"):
        val = item.get(key)
        if isinstance(val, str) and val.strip().lower() in QUEUE_ONLY_CLASS_STRINGS:
            return True
    return False


STEERABLE_PROVIDERS = frozenset({"claude", "codex", "pi"})
ALLOWED_STEER_TRANSPORTS = frozenset({"local", "paseo", "paired", "paired-host", "paired_host"})
BLOCKED_STEER_ORIGIN_LABELS = frozenset({
    "ade:coord-wake",
    "ade:cloud-intake",
    "ade:cloud-relay",
    "ade:clip-recv",
    "ade:nats",
    "ade:cloud",
    "ade:holepunch",
    "ade:github",
    "ade:bridge",
})
BLOCKED_STEER_ORIGIN_TOKENS = frozenset({"nats", "cloud", "holepunch", "github", "bridge", "relay"})


def _provider_base(agent: Mapping[str, Any]) -> str:
    raw = str(agent.get("provider") or "").strip().lower()
    if not raw:
        return ""
    return re.split(r"[/:-]", raw, maxsplit=1)[0]


def _is_blocked_steer_origin_label(label: str) -> bool:
    s = label.strip().lower()
    if s in BLOCKED_STEER_ORIGIN_LABELS or "coord-wake" in s or "coord_wake" in s:
        return True
    return bool(set(re.split(r"[^a-z0-9]+", s)) & BLOCKED_STEER_ORIGIN_TOKENS)


def _disallowed_running_origin_blocker(item: Mapping[str, Any]) -> Optional[str]:
    """Block bridge/Cloud/NATS/Holepunch/GitHub/ade:coord-wake and unattributed system origins while running."""
    sender = item.get("sender") if isinstance(item.get("sender"), Mapping) else {}
    for container in (item, sender):
        for key in ("originTransport", "origin_transport"):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                norm = val.strip().lower()
                if norm not in ALLOWED_STEER_TRANSPORTS:
                    return f"disallowed_origin_transport:{_clean(norm, 40)}"
    sender_kind = str(sender.get("kind") or "").lower()
    if sender_kind == "system":
        labels = [
            str(val).strip()
            for val in (sender.get("label"), sender.get("origin"), item.get("sourceOrigin"), item.get("origin"))
            if isinstance(val, str) and val.strip()
        ]
        if not labels:
            return "unattributed_system_origin"
        for lbl in labels:
            if _is_blocked_steer_origin_label(lbl):
                return f"disallowed_steer_origin:{_clean(lbl.lower(), 40)}"
        return None
    for val in (item.get("sourceOrigin"), item.get("origin"), sender.get("origin")):
        if isinstance(val, str) and val.strip() and _is_blocked_steer_origin_label(val):
            return f"disallowed_steer_origin:{_clean(val.strip().lower(), 40)}"
    return None


def _delivery_class_of(item: Mapping[str, Any]) -> Optional[int]:
    raw_dc = item["deliveryClass"] if "deliveryClass" in item else item.get("delivery_class")
    return int(raw_dc) if _is_int(raw_dc) and raw_dc in {0, 1, 2, 3} else None


def _running_drain_threshold_s(
    item: Mapping[str, Any],
    *,
    host_server_id: str,
    default_drain_after_s: float,
) -> tuple[float, Optional[int]]:
    """Return (threshold_s, delivery_class) for promoting a queued item while the recipient runs."""
    delivery_class = _delivery_class_of(item)
    sender = item.get("sender") if isinstance(item.get("sender"), Mapping) else {}
    sender_srv = str(sender.get("serverId") or "").strip()
    is_cross_host = bool(sender_srv and sender_srv != host_server_id)
    if delivery_class == 0 and not is_cross_host:
        base = min(DEFAULT_CLASS0_DRAIN_AFTER_S, default_drain_after_s)
    elif delivery_class == 1 or (delivery_class == 0 and is_cross_host):
        base = min(DEFAULT_CLASS1_DRAIN_AFTER_S, default_drain_after_s)
    else:
        base = default_drain_after_s
    for sec_key in ("max_queue_wait_s", "maxQueueWait"):
        if sec_key in item:
            val = item[sec_key]
            if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val) and val >= 0:
                base = max(base, float(val))
    if "maxQueueWaitMs" in item:
        val = item["maxQueueWaitMs"]
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val) and val >= 0:
            base = max(base, float(val) / 1000.0)
    return base, delivery_class


def _make_sender_labels_resolver(
    fleet: Any,
    *,
    host_server_id: str,
    ws: Any,
    rpc_timeout_s: float,
    cache: dict[tuple[str, str], Optional[dict[str, Any]]],
) -> Callable[[Mapping[str, Any]], Optional[Mapping[str, Any]]]:
    def _resolve(item: Mapping[str, Any]) -> Optional[Mapping[str, Any]]:
        sender = item.get("sender") if isinstance(item.get("sender"), Mapping) else {}
        if isinstance(sender.get("labels"), Mapping):
            return dict(sender["labels"])
        sender_id = str(sender.get("agentId") or sender.get("id") or "").strip()
        if not sender_id:
            return None
        sender_server = str(sender.get("serverId") or "").strip() or host_server_id
        cache_key = (sender_server, sender_id)
        if cache_key in cache:
            return cache[cache_key]
        rec: Any = None
        try:
            if sender_server == host_server_id:
                rec = ws.fetch_agent(sender_id, timeout=rpc_timeout_s)
            elif sender_server in fleet.hosts and str(fleet.hosts[sender_server].get("status") or "").lower() not in {"offline", "error", "connecting"}:
                with fleet.connect(sender_server) as sws:
                    rec = sws.fetch_agent(sender_id, timeout=rpc_timeout_s)
            else:
                cache[cache_key] = None
                return None
        except (DaemonError, OSError, TimeoutError):
            cache[cache_key] = None
            return None
        raw_labels = rec.get("labels") if isinstance(rec, Mapping) else None
        if not isinstance(raw_labels, Mapping):
            cache[cache_key] = None
            return None
        resolved = dict(raw_labels)
        cache[cache_key] = resolved
        return resolved

    return _resolve


def _evaluate_queue_blocker(
    agent: Mapping[str, Any],
    queue_data: Mapping[str, Any],
    item: Mapping[str, Any],
    items_sorted: list[dict[str, Any]],
    *,
    dann_agent: bool,
    self_agent_id: str,
    ts_now: Optional[float] = None,
    sender_labels_fn: Optional[Callable[[Mapping[str, Any]], Optional[Mapping[str, Any]]]] = None,
) -> Optional[str]:
    """Return a blocker reason if promoting `item` would be unsafe, else None."""
    if dann_agent:
        return "dann_self_sufficient"
    agent_id = str(agent.get("id") or "")
    if self_agent_id and agent_id == self_agent_id:
        return "self_agent"
    if agent.get("archivedAt") is not None or agent.get("archived") is True:
        return "agent_archived"
    status = str(agent.get("status") or "").lower()
    if status == "closed":
        return "agent_closed"
    if status == "error":
        return "agent_error"
    is_running, is_compacting, can_steer, steer_blocked, perms_ok = _queue_readiness_flags(agent, queue_data)
    raw_labels = agent.get("labels")
    if raw_labels is not None and not isinstance(raw_labels, Mapping):
        return "invalid_labels"
    if raw_labels is None and is_running:
        return "recipient_labels_unavailable"
    labels = raw_labels if isinstance(raw_labels, Mapping) else {}
    if str(labels.get("ade.kind") or "").strip().lower() == "external-review":
        return "external_review"
    if "ade.nosteer_until" in labels:
        until_ts = _parse_iso_ts(labels.get("ade.nosteer_until"))
        if until_ts is None:
            return "invalid_nosteer_until"
        check_ts = ts_now if ts_now is not None else time.time()
        if until_ts > check_ts:
            return "nosteer_until"
    readiness = queue_data.get("readiness")
    if status in {"initializing", "starting"} and not (isinstance(readiness, Mapping) and not is_running and not is_compacting):
        return "agent_initializing"
    if not perms_ok:
        return "pending_permissions"
    if is_compacting:
        return "agent_compacting"
    if is_running and not can_steer:
        return "running_cannot_steer"
    if is_running:
        base_prov = _provider_base(agent)
        if base_prov not in STEERABLE_PROVIDERS:
            return f"provider_not_steerable:{base_prov or 'unknown'}"
    if is_running and steer_blocked:
        return f"steer_blocked:{steer_blocked}"

    item_seq = item.get("seq")
    item_idx = next((i for i, it in enumerate(items_sorted) if it is item), None)
    if item_idx is None:
        item_id = item.get("id")
        if item_id:
            item_idx = next((i for i, it in enumerate(items_sorted) if it.get("id") == item_id), None)
    for other_idx, other in enumerate(items_sorted):
        if str(other.get("state") or "queued").lower() != "queued":
            continue
        other_seq = other.get("seq")
        sender = other.get("sender") if isinstance(other.get("sender"), Mapping) else {}
        sender_kind = str(sender.get("kind") or "").lower()
        if _is_int(item_seq) and _is_int(other_seq):
            is_before = other_seq < item_seq
            in_batch = other_seq <= item_seq
        elif item_idx is None:
            return "queue_order_unknown"
        else:
            is_before = other_idx < item_idx
            in_batch = other_idx <= item_idx
        if is_before and sender_kind == "user":
            return "human_item_ahead"
        if not in_batch:
            continue
        if is_running and (other.get("providerSwitch") or other.get("sessionMode") is not None):
            return "provider_or_mode_switch"
        if is_running and _is_explicit_queue_only_item(other):
            return "queue_only"
        if is_running:
            origin_blocker = _disallowed_running_origin_blocker(other)
            if origin_blocker is not None:
                return origin_blocker
        if sender_kind in {"agent_message", "agent_notification"}:
            s_labels = (
                sender_labels_fn(other)
                if sender_labels_fn is not None
                else (sender.get("labels") if isinstance(sender.get("labels"), Mapping) else None)
            )
            if s_labels is not None and str(s_labels.get("ade.kind") or "").strip().lower() == "external-review":
                return "sender_external_review"
            if s_labels is None and is_running:
                return "sender_labels_unavailable"
    return None


def _sort_queue_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        items,
        key=lambda it: (0, int(it["seq"])) if _is_int(it.get("seq")) else (1, 0),
    )


def _is_self_notice_item(item: Mapping[str, Any]) -> bool:
    sender = item.get("sender") if isinstance(item.get("sender"), Mapping) else {}
    if str(sender.get("kind") or "").lower() != "system":
        return False
    if str(sender.get("label") or "").strip() == ORIGIN:
        return True
    text = item.get("text")
    return isinstance(text, str) and text.lstrip().startswith(NOTICE_MARKER)


def _is_unstick_candidate(
    agent: Mapping[str, Any],
    *,
    is_local: bool,
    dann_agent: bool,
    self_agent_id: str,
    ts_now: float,
) -> bool:
    if not is_local or dann_agent:
        return False
    agent_id = str(agent.get("id") or "")
    if not agent_id or (self_agent_id and agent_id == self_agent_id):
        return False
    if str(agent.get("status") or "").lower() != "running" or not _is_antigravity_agent(agent):
        return False
    if _pending_permissions(agent):
        return False
    raw_labels = agent.get("labels")
    if raw_labels is not None and not isinstance(raw_labels, Mapping):
        return False
    labels = raw_labels if isinstance(raw_labels, Mapping) else {}
    if str(labels.get("ade.kind") or "").strip().lower() == "external-review":
        return False
    if "ade.nosteer_until" in labels:
        until_ts = _parse_iso_ts(labels.get("ade.nosteer_until"))
        if until_ts is None or until_ts > ts_now:
            return False
    return True


def _recheck_running_batch_eligibility(
    items_sorted: list[dict[str, Any]],
    target_item: Mapping[str, Any],
    *,
    host_server_id: str,
    ts_now: float,
    queue_drain_after_s: float,
) -> Optional[str]:
    """Verify every queued item in the promoted batch satisfies running thresholds/origin rules.

    Returns:
      - None if every item in the batch is eligible to steer while running,
      - "not_yet_aged" if an item in the batch has not reached its running drain threshold,
      - "blocked:<reason>" if an unexpected sender or invalid enqueuedAt entered the batch.
    """
    target_seq = target_item.get("seq")
    target_idx = next((i for i, it in enumerate(items_sorted) if it is target_item), None)
    if target_idx is None:
        tid = target_item.get("id")
        if tid:
            target_idx = next((i for i, it in enumerate(items_sorted) if it.get("id") == tid), None)
    for other_idx, other in enumerate(items_sorted):
        if str(other.get("state") or "queued").lower() != "queued":
            continue
        other_seq = other.get("seq")
        if _is_int(target_seq) and _is_int(other_seq):
            in_batch = other_seq <= target_seq
        elif target_idx is None:
            return "blocked:queue_order_unknown"
        else:
            in_batch = other_idx <= target_idx
        if not in_batch:
            continue
        if _is_self_notice_item(other):
            continue
        sender = other.get("sender") if isinstance(other.get("sender"), Mapping) else {}
        sender_kind = str(sender.get("kind") or "").lower()
        if sender_kind not in CROSS_AGENT_SENDER_KINDS:
            return f"blocked:preceding_sender:{sender_kind or 'unknown'}"
        enqueued_ts = _parse_iso_ts(other.get("enqueuedAt"))
        if enqueued_ts is None:
            return "blocked:invalid_enqueued_at"
        req_threshold, _ = _running_drain_threshold_s(
            other,
            host_server_id=host_server_id,
            default_drain_after_s=queue_drain_after_s,
        )
        if (ts_now - enqueued_ts) < req_threshold:
            return "not_yet_aged"
    return None


def _check_agent_queue_findings(
    ws: Any,
    agent: Mapping[str, Any],
    *,
    host_name: str,
    server_id: str,
    dann_agent: bool,
    self_agent_id: str,
    ts_now: float,
    queue_drain_after_s: float,
    queue_idle_drain_after_s: float,
    rpc_timeout_s: float,
    sender_labels_fn: Optional[Callable[[Mapping[str, Any]], Optional[Mapping[str, Any]]]] = None,
) -> tuple[list[Finding], int, bool]:
    agent_id = str(agent.get("id") or "")
    status = str(agent.get("status") or "").lower()
    queue_data = sync_agent_queue(ws, agent_id, timeout=rpc_timeout_s)
    if queue_data is None:
        return [], 0, False
    items_sorted = _sort_queue_items(queue_data["items"])
    if not items_sorted:
        return [], 0, True
    is_running, is_compacting, _can_steer, _steer_blocked, _perms_ok = _queue_readiness_flags(agent, queue_data)
    findings: list[Finding] = []
    # Collect the contiguous eligible prefix of aged cross-agent items so one promote
    # drains the entire eligible batch in FIFO order without crossing any user item,
    # provider/mode switch, or un-aged item.
    eligible_prefix: list[tuple[dict[str, Any], float, str, bool, Optional[int], float]] = []
    prefix_closed = False
    prefix_close_reason: Optional[str] = None

    def _close_prefix(reason: str) -> None:
        nonlocal prefix_closed, prefix_close_reason
        if not prefix_closed:
            prefix_close_reason = reason
        prefix_closed = True

    for item in items_sorted:
        if str(item.get("state") or "queued").lower() != "queued":
            continue
        item_id = str(item.get("id") or "")
        if not item_id:
            continue
        sender = item.get("sender") if isinstance(item.get("sender"), Mapping) else {}
        sender_kind = str(sender.get("kind") or "").lower()
        if _is_self_notice_item(item):
            if sender_kind not in CROSS_AGENT_SENDER_KINDS:
                _close_prefix(f"preceding_sender:{sender_kind or 'unknown'}")
            continue
        if sender_kind not in CROSS_AGENT_SENDER_KINDS:
            _close_prefix(f"preceding_sender:{sender_kind or 'unknown'}")
            continue
        enqueued_ts = _parse_iso_ts(item.get("enqueuedAt"))
        if enqueued_ts is None:
            _close_prefix("preceding_invalid_enqueued_at")
            continue
        age_s = ts_now - enqueued_ts
        item_held = bool(item.get("held") or queue_data.get("held"))
        if not is_running and not is_compacting and status == "idle":
            threshold = queue_idle_drain_after_s if item_held else min(DEFAULT_QUEUE_IDLE_STUCK_AFTER_S, queue_drain_after_s)
            delivery_class = _delivery_class_of(item)
        else:
            threshold, delivery_class = _running_drain_threshold_s(
                item, host_server_id=server_id, default_drain_after_s=queue_drain_after_s
            )
        if age_s < threshold:
            _close_prefix("preceding_not_yet_aged")
            continue
        blocker = _evaluate_queue_blocker(
            agent,
            queue_data,
            item,
            items_sorted,
            dann_agent=dann_agent,
            self_agent_id=self_agent_id,
            ts_now=ts_now,
            sender_labels_fn=sender_labels_fn,
        )
        if blocker == "self_agent":
            _close_prefix("self_agent")
            continue
        if blocker is not None:
            _close_prefix(f"preceding_blocked:{blocker}")
            findings.append(
                Finding(
                    key=f"{host_name}|{agent_id}|{item_id}|queue_cross_agent_blocked",
                    kind="queue_cross_agent_blocked",
                    severity="alert",
                    host=host_name,
                    server_id=server_id,
                    agent_id=agent_id,
                    status=status,
                    detail=f"cross-agent msg {item_id[:7]} queued {int(age_s)}s on {agent_id[:7]} NOT drained ({blocker})",
                    dann_self_sufficient=dann_agent,
                    extra={
                        "message_id": item_id,
                        "age_s": round(age_s, 1),
                        "blocker": blocker,
                        "sender_kind": sender_kind,
                        "held": item_held,
                        "delivery_class": delivery_class,
                        "threshold_s": threshold,
                    },
                )
            )
        elif not prefix_closed:
            eligible_prefix.append((item, age_s, sender_kind, item_held, delivery_class, threshold))
        elif prefix_close_reason != "self_agent":
            reason = prefix_close_reason or "preceding_item_blocked"
            findings.append(
                Finding(
                    key=f"{host_name}|{agent_id}|{item_id}|queue_cross_agent_blocked",
                    kind="queue_cross_agent_blocked",
                    severity="alert",
                    host=host_name,
                    server_id=server_id,
                    agent_id=agent_id,
                    status=status,
                    detail=f"cross-agent msg {item_id[:7]} queued {int(age_s)}s on {agent_id[:7]} NOT drained ({reason})",
                    dann_self_sufficient=dann_agent,
                    extra={
                        "message_id": item_id,
                        "age_s": round(age_s, 1),
                        "blocker": reason,
                        "sender_kind": sender_kind,
                        "held": item_held,
                        "delivery_class": delivery_class,
                        "threshold_s": threshold,
                    },
                )
            )

    if eligible_prefix:
        last_item, age_s, sender_kind, item_held, delivery_class, threshold = eligible_prefix[-1]
        last_id = str(last_item.get("id") or "")
        batch_n = len(eligible_prefix)
        batch_note = f", batch={batch_n}" if batch_n > 1 else ""
        findings.append(
            Finding(
                key=f"{host_name}|{agent_id}|{last_id}|queue_cross_agent_drainable",
                kind="queue_cross_agent_drainable",
                severity="warn",
                host=host_name,
                server_id=server_id,
                agent_id=agent_id,
                status=status,
                detail=f"cross-agent msg {last_id[:7]} queued {int(age_s)}s on {agent_id[:7]} ({status}, held={item_held}{batch_note}) ready to drain",
                dann_self_sufficient=dann_agent,
                extra={
                    "message_id": last_id,
                    "age_s": round(age_s, 1),
                    "sender_kind": sender_kind,
                    "held": item_held,
                    "seq": last_item.get("seq"),
                    "batch_count": batch_n,
                    "delivery_class": delivery_class,
                    "threshold_s": threshold,
                },
            )
        )
    return findings, len(items_sorted), True


def _confirm_stop_payload(rc: int, stdout: str, expected_agent_id: str) -> tuple[bool, str]:
    """Require exit 0 and structured stoppedCount >= 1 (with expected_agent_id in agentIds when present)."""
    if rc != 0:
        return False, f"stop-failed:rc={rc}"
    try:
        data = json.loads(stdout)
    except (TypeError, ValueError):
        return False, "stop-failed:unconfirmed"
    if not isinstance(data, Mapping):
        return False, "stop-failed:unconfirmed"
    stopped_count = data.get("stoppedCount")
    if not _is_int(stopped_count) or stopped_count < 1:
        return False, "stop-failed:unconfirmed"
    agent_ids = data.get("agentIds")
    if agent_ids is not None and (not isinstance(agent_ids, list) or expected_agent_id not in agent_ids):
        return False, "stop-failed:unconfirmed"
    return True, "ok"


def scan_fleet(
    fleet: Any,
    *,
    hosts_filter: Optional[set[str]] = None,
    local_only: bool = False,
    rpc_slow_s: float = DEFAULT_RPC_SLOW_S,
    rpc_timeout_s: float = DEFAULT_RPC_TIMEOUT_S,
    init_stuck_s: float = DEFAULT_INIT_STUCK_S,
    check_daemon_logs: bool = True,
    check_queue_drain: bool = True,
    queue_drain_after_s: float = DEFAULT_QUEUE_DRAIN_AFTER_S,
    queue_idle_drain_after_s: float = DEFAULT_QUEUE_IDLE_HELD_AFTER_S,
    self_agent_id: str = "",
    max_runtime_s: float = DEFAULT_MAX_RUNTIME_S,
    log_window_s: float = DEFAULT_LOG_WINDOW_S,
    delivery_err_threshold: int = DEFAULT_DELIVERY_ERR_THRESHOLD,
    slow_req_threshold: int = DEFAULT_SLOW_REQ_THRESHOLD,
    run: Runner = _default_run,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    cli_timeout_s: float = DEFAULT_CLI_TIMEOUT_S,
    on_phase1_complete: Optional[Callable[[list[Finding]], None]] = None,
    unreachable_servers: Optional[set[str]] = None,
) -> tuple[list[Finding], dict[str, Any]]:
    local_server = fleet.local_server
    local_name = fleet.host_name(local_server) or local_server
    servers = [local_server] if local_only else [local_server, *fleet.hosts.keys()]
    dead_servers: set[str] = unreachable_servers if unreachable_servers is not None else set()
    if hosts_filter:
        known = set(servers) | {fleet.host_name(s) for s in servers if fleet.host_name(s)}
        unknown = sorted(h for h in hosts_filter if h not in known)
        if unknown:
            raise UnknownHostError(f"unknown --host value(s): {', '.join(unknown)}")
    findings: list[Finding] = []
    hosts_summary: list[dict[str, Any]] = []
    local_unstick_candidates: list[str] = []
    timeline_hosts: list[tuple[str, str, bool, dict[str, Any], list[tuple[Mapping[str, Any], str, str, bool]]]] = []
    sender_labels_cache: dict[tuple[str, str], Optional[dict[str, Any]]] = {}
    skipped_closed = 0
    probed_tabs = 0
    queues_checked = 0
    queued_items_seen = 0
    queue_sync_errors_total = 0
    deadline = (monotonic() + max_runtime_s) if max_runtime_s > 0 else math.inf
    budget_exceeded = False
    budget_phase = ""

    # Phase 1 (queue-first across ALL selected hosts): connect, list agents, inspect queues,
    # and collect status findings before ANY host runs slow sequential timeline probes.
    for server_id in servers:
        if monotonic() >= deadline:
            budget_exceeded = True
            budget_phase = "queue_pass"
            break
        host_name = fleet.host_name(server_id) or server_id
        if hosts_filter and host_name not in hosts_filter and server_id not in hosts_filter:
            continue
        is_local = server_id == local_server
        is_dann = _is_dann_host(host_name)
        row_summary: dict[str, Any] = {
            "host": host_name,
            "server_id": server_id,
            "local": is_local,
            "dann_self_sufficient": is_dann,
            "status": "ok",
            "agents_seen": 0,
            "probed": 0,
            "skipped_closed": 0,
            "queue_sync_errors": 0,
        }
        hosts_summary.append(row_summary)

        if not is_local:
            reg_status = str(fleet.hosts.get(server_id, {}).get("status") or "").lower()
            if reg_status in {"offline", "error", "connecting"}:
                row_summary["status"] = reg_status
                dead_servers.add(server_id)
                _add_host_unreachable(
                    findings,
                    host_name=host_name,
                    server_id=server_id,
                    is_dann=is_dann,
                    status=reg_status,
                    detail=f"registered host status is {reg_status}",
                )
                continue

        try:
            with fleet.connect(server_id) as ws:
                t0 = monotonic()
                agents = ws.fetch_agents(
                    include_background=True,
                    include_archived=False,
                    timeout=rpc_timeout_s,
                )
                list_rtt = monotonic() - t0
                row_summary["fetch_agents_ms"] = round(list_rtt * 1000, 1)
                row_summary["agents_seen"] = len(agents)
                if list_rtt > rpc_slow_s:
                    findings.append(
                        Finding(
                            key=f"{host_name}|host_slow",
                            kind="host_slow",
                            severity="warn",
                            host=host_name,
                            server_id=server_id,
                            detail=f"fetch_agents took {list_rtt:.2f}s (> {rpc_slow_s:.1f}s)",
                            dann_self_sufficient=is_dann,
                            extra={"rtt_s": round(list_rtt, 3)},
                        )
                    )

                ts_now = now()
                live_agents: list[tuple[Mapping[str, Any], str, str, bool]] = []
                for agent in agents:
                    if not isinstance(agent, Mapping):
                        continue
                    if agent.get("archivedAt") is not None or agent.get("archived") is True:
                        continue
                    agent_id = agent.get("id")
                    if not isinstance(agent_id, str) or not agent_id:
                        continue
                    status = str(agent.get("status") or "").lower()
                    dann_agent = _is_dann_agent(host_name, agent)
                    live_agents.append((agent, agent_id, status, dann_agent))

                for agent, agent_id, _status, _dann_agent in live_agents:
                    raw_labels = agent.get("labels")
                    if isinstance(raw_labels, Mapping):
                        sender_labels_cache[(server_id, agent_id)] = dict(raw_labels)
                sender_labels_fn = _make_sender_labels_resolver(
                    fleet,
                    host_server_id=server_id,
                    ws=ws,
                    rpc_timeout_s=rpc_timeout_s,
                    cache=sender_labels_cache,
                )

                host_queue_check = check_queue_drain
                if check_queue_drain:
                    q_supported, q_reason = _ws_queue_api_status(ws)
                    if not q_supported:
                        host_queue_check = False
                        row_summary["queue_api"] = "unsupported"
                        if not any(f.kind == "queue_api_unsupported" and f.server_id == server_id for f in findings):
                            findings.append(
                                Finding(
                                    key=f"{host_name}|queue_api_unsupported",
                                    kind="queue_api_unsupported",
                                    severity="warn",
                                    host=host_name,
                                    server_id=server_id,
                                    detail=f"queue inspection unavailable on {host_name}: {q_reason}",
                                    dann_self_sufficient=is_dann,
                                    extra={"reason": q_reason},
                                )
                            )
                host_q_errors = 0
                host_dead = False
                for agent, agent_id, status, dann_agent in live_agents:
                    if monotonic() >= deadline:
                        budget_exceeded = True
                        budget_phase = "queue_pass"
                        break
                    if host_queue_check:
                        try:
                            q_findings, q_count, q_checked = _check_agent_queue_findings(
                                ws,
                                agent,
                                host_name=host_name,
                                server_id=server_id,
                                dann_agent=dann_agent,
                                self_agent_id=self_agent_id,
                                ts_now=ts_now,
                                queue_drain_after_s=queue_drain_after_s,
                                queue_idle_drain_after_s=queue_idle_drain_after_s,
                                rpc_timeout_s=rpc_timeout_s,
                                sender_labels_fn=sender_labels_fn,
                            )
                            if q_checked:
                                queues_checked += 1
                            queued_items_seen += q_count
                            findings.extend(q_findings)
                        except (DaemonError, OSError, TimeoutError) as exc:
                            if _is_socket_dropped_error(exc):
                                retry_handled = False
                                reopened = _try_reopen_ws(ws)
                                if reopened is True:
                                    try:
                                        q_findings, q_count, q_checked = _check_agent_queue_findings(
                                            ws,
                                            agent,
                                            host_name=host_name,
                                            server_id=server_id,
                                            dann_agent=dann_agent,
                                            self_agent_id=self_agent_id,
                                            ts_now=ts_now,
                                            queue_drain_after_s=queue_drain_after_s,
                                            queue_idle_drain_after_s=queue_idle_drain_after_s,
                                            rpc_timeout_s=rpc_timeout_s,
                                            sender_labels_fn=sender_labels_fn,
                                        )
                                        if q_checked:
                                            queues_checked += 1
                                        queued_items_seen += q_count
                                        findings.extend(q_findings)
                                        retry_handled = True
                                    except (DaemonError, OSError, TimeoutError) as retry_exc:
                                        if not _is_socket_dropped_error(retry_exc):
                                            host_q_errors += 1
                                            queue_sync_errors_total += 1
                                            if _is_timeout_error(retry_exc) and _try_reopen_ws(ws) is False:
                                                exc = retry_exc
                                            else:
                                                retry_handled = True
                                        else:
                                            exc = retry_exc
                                if not retry_handled:
                                    dead_servers.add(server_id)
                                    row_summary["status"] = "unreachable"
                                    _add_host_unreachable(
                                        findings,
                                        host_name=host_name,
                                        server_id=server_id,
                                        is_dann=is_dann,
                                        detail=f"host socket dropped during queue sync: {_clean(exc, 120)}",
                                    )
                                    host_dead = True
                                    break
                            else:
                                host_q_errors += 1
                                queue_sync_errors_total += 1
                                if _is_timeout_error(exc) and _try_reopen_ws(ws) is False:
                                    dead_servers.add(server_id)
                                    row_summary["status"] = "unreachable"
                                    _add_host_unreachable(
                                        findings,
                                        host_name=host_name,
                                        server_id=server_id,
                                        is_dann=is_dann,
                                        detail=f"host reconnect failed after queue timeout: {_clean(exc, 120)}",
                                    )
                                    host_dead = True
                                    break
                    if _is_unstick_candidate(
                        agent,
                        is_local=is_local,
                        dann_agent=dann_agent,
                        self_agent_id=self_agent_id,
                        ts_now=ts_now,
                    ):
                        local_unstick_candidates.append(agent_id)
                    if status == "error":
                        findings.append(
                            Finding(
                                key=f"{host_name}|{agent_id}|tab_error_state",
                                kind="tab_error_state",
                                severity="alert",
                                host=host_name,
                                server_id=server_id,
                                agent_id=agent_id,
                                status=status,
                                detail=f"agent {agent_id[:7]} is in error state",
                                dann_self_sufficient=dann_agent,
                                extra={"pending_permissions": len(_pending_permissions(agent))},
                            )
                        )
                    if status in {"initializing", "starting"}:
                        updated_ts = _parse_iso_ts(agent.get("updatedAt"))
                        if updated_ts is not None and (ts_now - updated_ts) >= init_stuck_s:
                            age_s = round(ts_now - updated_ts, 1)
                            findings.append(
                                Finding(
                                    key=f"{host_name}|{agent_id}|tab_stuck_initializing",
                                    kind="tab_stuck_initializing",
                                    severity="alert",
                                    host=host_name,
                                    server_id=server_id,
                                    agent_id=agent_id,
                                    status=status,
                                    detail=f"agent {agent_id[:7]} stuck in {status} for {age_s:.0f}s",
                                    dann_self_sufficient=dann_agent,
                                    extra={
                                        "age_s": age_s,
                                        "pending_permissions": len(_pending_permissions(agent)),
                                    },
                                )
                            )

                row_summary["queue_sync_errors"] = host_q_errors
                if host_q_errors > 0:
                    all_failed = len(live_agents) > 0 and host_q_errors >= len(live_agents)
                    findings.append(
                        Finding(
                            key=f"{host_name}|queue_sync_failed",
                            kind="queue_sync_failed",
                            severity="alert" if all_failed else "warn",
                            host=host_name,
                            server_id=server_id,
                            detail=f"queue sync failed for {host_q_errors}/{len(live_agents)} agent(s) on {host_name}",
                            dann_self_sufficient=is_dann,
                            extra={"failed_count": host_q_errors, "agents_count": len(live_agents)},
                        )
                    )

                if not host_dead:
                    probe_targets: list[tuple[Mapping[str, Any], str, str, bool]] = []
                    for agent, agent_id, status, dann_agent in live_agents:
                        if status == "closed":
                            row_summary["skipped_closed"] += 1
                            skipped_closed += 1
                            continue
                        if status in PROBED_STATUSES:
                            probe_targets.append((agent, agent_id, status, dann_agent))
                    timeline_hosts.append((server_id, host_name, is_dann, row_summary, probe_targets))
        except (DaemonError, OSError, TimeoutError) as exc:
            row_summary["status"] = "unreachable"
            dead_servers.add(server_id)
            _add_host_unreachable(
                findings,
                host_name=host_name,
                server_id=server_id,
                is_dann=is_dann,
                detail=f"host probe failed: {_clean(exc, 120)}",
            )
        if budget_exceeded:
            break

    # Promote eligible queue items right after Phase 1 (before slow Phase 2 timeline probes
    # or ade-unstick-ask checks) so hung tabs never push queue draining past the 300s SLA.
    if on_phase1_complete is not None:
        on_phase1_complete(findings)

    # Phase 2: timeline probes across hosts ONLY after every host completed Phase 1.
    # NEVER call fetch_agent_timeline on closed tabs or call list_commands_request.
    if not budget_exceeded:
        for server_id, host_name, is_dann, row_summary, probe_targets in timeline_hosts:
            if server_id in dead_servers:
                row_summary["status"] = "unreachable"
                continue
            if not probe_targets:
                continue
            if monotonic() >= deadline:
                budget_exceeded = True
                budget_phase = "timeline_pass"
                break
            try:
                with fleet.connect(server_id) as ws:
                    for _agent, agent_id, status, dann_agent in probe_targets:
                        if monotonic() >= deadline:
                            budget_exceeded = True
                            budget_phase = "timeline_pass"
                            break
                        row_summary["probed"] += 1
                        probed_tabs += 1
                        tp0 = monotonic()
                        try:
                            ws.fetch_agent_timeline(agent_id, limit=5, timeout=rpc_timeout_s)
                        except (DaemonError, OSError, TimeoutError) as exc:
                            if _is_socket_dropped_error(exc):
                                reopened = _try_reopen_ws(ws)
                                if reopened is True:
                                    try:
                                        ws.fetch_agent_timeline(agent_id, limit=5, timeout=rpc_timeout_s)
                                    except (DaemonError, OSError, TimeoutError) as retry_exc:
                                        if _is_socket_dropped_error(retry_exc):
                                            dead_servers.add(server_id)
                                            row_summary["status"] = "unreachable"
                                            _add_host_unreachable(
                                                findings,
                                                host_name=host_name,
                                                server_id=server_id,
                                                is_dann=is_dann,
                                                detail=f"host socket dropped during timeline probe: {_clean(retry_exc, 120)}",
                                            )
                                            break
                                        findings.append(
                                            Finding(
                                                key=f"{host_name}|{agent_id}|tab_timeline_unresponsive",
                                                kind="tab_timeline_unresponsive",
                                                severity="alert",
                                                host=host_name,
                                                server_id=server_id,
                                                agent_id=agent_id,
                                                status=status,
                                                detail=f"timeline probe failed for {agent_id[:7]}: {_clean(retry_exc, 120)}",
                                                dann_self_sufficient=dann_agent,
                                                extra={"pending_permissions": len(_pending_permissions(_agent))},
                                            )
                                        )
                                    else:
                                        tl_rtt = monotonic() - tp0
                                        if tl_rtt > rpc_slow_s:
                                            findings.append(
                                                Finding(
                                                    key=f"{host_name}|{agent_id}|tab_timeline_slow",
                                                    kind="tab_timeline_slow",
                                                    severity="warn",
                                                    host=host_name,
                                                    server_id=server_id,
                                                    agent_id=agent_id,
                                                    status=status,
                                                    detail=f"timeline probe for {agent_id[:7]} took {tl_rtt:.2f}s (> {rpc_slow_s:.1f}s)",
                                                    dann_self_sufficient=dann_agent,
                                                    extra={"rtt_s": round(tl_rtt, 3)},
                                                )
                                            )
                                    continue
                                dead_servers.add(server_id)
                                row_summary["status"] = "unreachable"
                                _add_host_unreachable(
                                    findings,
                                    host_name=host_name,
                                    server_id=server_id,
                                    is_dann=is_dann,
                                    detail=f"host socket dropped during timeline probe: {_clean(exc, 120)}",
                                )
                                break
                            findings.append(
                                Finding(
                                    key=f"{host_name}|{agent_id}|tab_timeline_unresponsive",
                                    kind="tab_timeline_unresponsive",
                                    severity="alert",
                                    host=host_name,
                                    server_id=server_id,
                                    agent_id=agent_id,
                                    status=status,
                                    detail=f"timeline probe failed for {agent_id[:7]}: {_clean(exc, 120)}",
                                    dann_self_sufficient=dann_agent,
                                    extra={"pending_permissions": len(_pending_permissions(_agent))},
                                )
                            )
                            if _is_timeout_error(exc) and _try_reopen_ws(ws) is False:
                                dead_servers.add(server_id)
                                row_summary["status"] = "unreachable"
                                _add_host_unreachable(
                                    findings,
                                    host_name=host_name,
                                    server_id=server_id,
                                    is_dann=is_dann,
                                    detail=f"host reconnect failed after timeline timeout: {_clean(exc, 120)}",
                                )
                                break
                        else:
                            tl_rtt = monotonic() - tp0
                            if tl_rtt > rpc_slow_s:
                                findings.append(
                                    Finding(
                                        key=f"{host_name}|{agent_id}|tab_timeline_slow",
                                        kind="tab_timeline_slow",
                                        severity="warn",
                                        host=host_name,
                                        server_id=server_id,
                                        agent_id=agent_id,
                                        status=status,
                                        detail=f"timeline probe for {agent_id[:7]} took {tl_rtt:.2f}s (> {rpc_slow_s:.1f}s)",
                                        dann_self_sufficient=dann_agent,
                                        extra={"rtt_s": round(tl_rtt, 3)},
                                    )
                                )
            except (DaemonError, OSError, TimeoutError) as exc:
                dead_servers.add(server_id)
                row_summary["status"] = "unreachable"
                _add_host_unreachable(
                    findings,
                    host_name=host_name,
                    server_id=server_id,
                    is_dann=is_dann,
                    detail=f"host probe failed: {_clean(exc, 120)}",
                )
            if budget_exceeded:
                break

    if budget_exceeded:
        findings.append(
            Finding(
                key=f"{local_name}|scan_budget_exceeded",
                kind="scan_budget_exceeded",
                severity="warn",
                host=local_name,
                server_id=local_server,
                detail=(
                    f"scan stopped early after {max_runtime_s:.0f}s budget during "
                    f"{budget_phase or 'scan'} (queues_checked={queues_checked}, probed_tabs={probed_tabs})"
                ),
                extra={
                    "max_runtime_s": max_runtime_s,
                    "phase": budget_phase or "scan",
                    "queues_checked": queues_checked,
                    "probed_tabs": probed_tabs,
                },
            )
        )

    daemon_logs_meta: dict[str, Any] = {"checked": False}
    if (
        check_daemon_logs
        and not budget_exceeded
        and (not hosts_filter or local_name in hosts_filter or local_server in hosts_filter)
    ):
        log_findings, daemon_logs_meta = _check_daemon_logs(
            local_host=local_name,
            local_server=local_server,
            log_window_s=log_window_s,
            delivery_err_threshold=delivery_err_threshold,
            slow_req_threshold=slow_req_threshold,
            run=run,
            timeout_s=cli_timeout_s,
        )
        findings.extend(log_findings)

    meta = {
        "hosts": hosts_summary,
        "probed_tabs": probed_tabs,
        "skipped_closed": skipped_closed,
        "queues_checked": queues_checked,
        "queued_items_seen": queued_items_seen,
        "queue_sync_errors": queue_sync_errors_total,
        "scan_budget_exceeded": budget_exceeded,
        "unreachable_servers": sorted(dead_servers),
        "local_unstick_candidates": local_unstick_candidates,
        "daemon_logs": daemon_logs_meta,
    }
    return findings, meta


def _stop_label_guard(agent: Mapping[str, Any], ts_now: float) -> Optional[str]:
    """Block unattended agent stop when ade.nosteer_until or external-review labels apply."""
    raw_labels = agent.get("labels")
    if raw_labels is not None and not isinstance(raw_labels, Mapping):
        return "skipped-invalid-labels"
    labels = raw_labels if isinstance(raw_labels, Mapping) else {}
    if str(labels.get("ade.kind") or "").strip().lower() == "external-review":
        return "skipped-external-review"
    if "ade.nosteer_until" in labels:
        until_ts = _parse_iso_ts(labels.get("ade.nosteer_until"))
        if until_ts is None:
            return "skipped-invalid-nosteer-until"
        if until_ts > ts_now:
            return "skipped-nosteer-until"
    return None


def promote_queue_findings(
    fleet: Any,
    findings: list[Finding],
    state: dict[str, Any],
    *,
    dry_run: bool = False,
    self_agent_id: str = "",
    promote_cooldown_s: float = DEFAULT_PROMOTE_COOLDOWN_S,
    queue_drain_after_s: float = DEFAULT_QUEUE_DRAIN_AFTER_S,
    rpc_timeout_s: float = DEFAULT_RPC_TIMEOUT_S,
    max_remediate_s: float = DEFAULT_MAX_REMEDIATE_S,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    deadline: Optional[float] = None,
    unreachable_servers: Optional[set[str]] = None,
) -> list[dict[str, Any]]:
    """Promote eligible un-remediated queue_cross_agent_drainable findings in place."""
    actions: list[dict[str, Any]] = []
    promoted_map: dict[str, Any] = state.setdefault("promoted", {})
    dead_servers: set[str] = unreachable_servers if unreachable_servers is not None else set()
    promo_deadline = deadline if deadline is not None else ((monotonic() + max_remediate_s) if max_remediate_s > 0 else math.inf)
    budget_exceeded = False
    ts_now = now()
    for f in list(findings):
        if f.kind != "queue_cross_agent_drainable" or f.remediation is not None:
            continue
        msg_id = str(f.extra.get("message_id") or "")
        if not f.agent_id or not msg_id:
            continue
        if f.server_id in dead_servers:
            f.remediation = "skipped-host-unreachable"
            continue
        if f.dann_self_sufficient:
            f.remediation = "skipped-dann-self-sufficient"
            continue
        if self_agent_id and f.agent_id == self_agent_id:
            f.remediation = "skipped-self"
            continue
        promo_key = f"{f.host}|{f.agent_id}|{msg_id}"
        last_promo = promoted_map.get(promo_key)
        if isinstance(last_promo, (int, float)) and (ts_now - float(last_promo)) < promote_cooldown_s:
            f.remediation = "skipped-cooldown"
            continue
        if dry_run:
            f.remediation = "would-promote"
            continue
        if budget_exceeded or monotonic() >= promo_deadline:
            budget_exceeded = True
            f.remediation = "skipped-promote-budget"
            continue
        call_rpc_timeout = rpc_timeout_s if math.isinf(promo_deadline) else min(rpc_timeout_s, max(1.0, promo_deadline - monotonic()))
        promote_called = False
        ws_ref: Any = None
        try:
            with fleet.connect(f.server_id) as ws:
                ws_ref = ws
                try:
                    fresh_agent = ws.fetch_agent(f.agent_id, timeout=call_rpc_timeout)
                    fresh_queue = sync_agent_queue(ws, f.agent_id, timeout=call_rpc_timeout)
                except (DaemonError, OSError, TimeoutError) as recheck_exc:
                    if _is_socket_dropped_error(recheck_exc) and _try_reopen_ws(ws) is True:
                        fresh_agent = ws.fetch_agent(f.agent_id, timeout=call_rpc_timeout)
                        fresh_queue = sync_agent_queue(ws, f.agent_id, timeout=call_rpc_timeout)
                    else:
                        raise
                if fresh_queue is None:
                    f.severity = "alert"
                    f.remediation = "promote_failed:queue-api-unavailable"
                    actions.append({"action": "promote", "host": f.host, "agent_id": f.agent_id, "message_id": msg_id, "result": f.remediation})
                    continue
                items_sorted = _sort_queue_items(fresh_queue["items"])
                target_item = next(
                    (it for it in items_sorted if str(it.get("id") or "") == msg_id and str(it.get("state") or "queued").lower() == "queued"),
                    None,
                )
                if target_item is None:
                    f.remediation = "already_drained:not_found"
                    actions.append({"action": "promote", "host": f.host, "agent_id": f.agent_id, "message_id": msg_id, "result": f.remediation})
                    continue
                recheck_sender_labels = _make_sender_labels_resolver(
                    fleet,
                    host_server_id=f.server_id,
                    ws=ws,
                    rpc_timeout_s=call_rpc_timeout,
                    cache={},
                )
                recheck_ts = now()
                blocker = _evaluate_queue_blocker(
                    fresh_agent,
                    fresh_queue,
                    target_item,
                    items_sorted,
                    dann_agent=_is_dann_agent(f.host, fresh_agent),
                    self_agent_id=self_agent_id,
                    ts_now=recheck_ts,
                    sender_labels_fn=recheck_sender_labels,
                )
                if blocker is None:
                    fresh_is_running, _, _, _, _ = _queue_readiness_flags(fresh_agent, fresh_queue)
                    if fresh_is_running:
                        batch_check = _recheck_running_batch_eligibility(
                            items_sorted,
                            target_item,
                            host_server_id=f.server_id,
                            ts_now=recheck_ts,
                            queue_drain_after_s=queue_drain_after_s,
                        )
                        if batch_check == "not_yet_aged":
                            f.remediation = "skipped-running-not-yet-aged"
                            actions.append({"action": "promote-skipped", "host": f.host, "agent_id": f.agent_id, "message_id": msg_id, "reason": "running_not_yet_aged"})
                            continue
                        if batch_check is not None:
                            blocker = batch_check[len("blocked:"):] if batch_check.startswith("blocked:") else batch_check
                if blocker is not None:
                    f.kind = "queue_cross_agent_blocked"
                    f.severity = "alert"
                    f.remediation = f"blocked:{blocker}"
                    f.extra["blocker"] = blocker
                    f.detail = f"cross-agent msg {msg_id[:7]} on {f.agent_id[:7]} NOT drained on recheck ({blocker})"
                    actions.append({"action": "promote-blocked", "host": f.host, "agent_id": f.agent_id, "message_id": msg_id, "blocker": blocker})
                    continue
                if monotonic() >= promo_deadline:
                    budget_exceeded = True
                    f.remediation = "skipped-promote-budget"
                    continue
                # Stamp cooldown before calling promote RPC so a timeout/exception cannot tight-loop retries.
                promoted_map[promo_key] = ts_now
                promote_called = True
                promo_max_timeout = None if math.isinf(promo_deadline) else max(1.0, promo_deadline - monotonic())
                res = promote_agent_queue_item(ws, f.agent_id, msg_id, timeout=rpc_timeout_s, max_timeout=promo_max_timeout)
        except (DaemonError, OSError, TimeoutError) as exc:
            if _is_socket_dropped_error(exc):
                reopened = _try_reopen_ws(ws_ref) if (promote_called and ws_ref is not None) else None
                if reopened is not True:
                    dead_servers.add(f.server_id)
                    _add_host_unreachable(
                        findings,
                        host_name=f.host,
                        server_id=f.server_id,
                        is_dann=f.dann_self_sufficient,
                        detail=f"host socket dropped during promote: {_clean(exc, 120)}",
                    )
                if not promote_called:
                    f.remediation = "skipped-host-unreachable"
                else:
                    f.severity = "alert"
                    f.remediation = f"promote_failed:{_clean(exc, 80)}"
            elif _is_timeout_error(exc) and ws_ref is not None and _try_reopen_ws(ws_ref) is False:
                dead_servers.add(f.server_id)
                _add_host_unreachable(
                    findings,
                    host_name=f.host,
                    server_id=f.server_id,
                    is_dann=f.dann_self_sufficient,
                    detail=f"host reconnect failed after promote timeout: {_clean(exc, 120)}",
                )
                if not promote_called:
                    f.remediation = "skipped-host-unreachable"
                else:
                    f.severity = "alert"
                    f.remediation = f"promote_failed:{_clean(exc, 80)}"
            else:
                f.severity = "alert"
                f.remediation = f"promote_failed:{_clean(exc, 80)}"
            actions.append({"action": "promote", "host": f.host, "agent_id": f.agent_id, "message_id": msg_id, "result": f.remediation})
            continue
        if res["promoted"]:
            f.remediation = "promoted_in_place"
            f.extra["dispatched_ids"] = res["dispatched_ids"]
        elif res["reason"] in {"not_found", "already_dispatching"}:
            f.remediation = f"already_drained:{res['reason']}"
        else:
            f.severity = "alert"
            f.remediation = f"promote_failed:{_clean(res.get('error') or res.get('reason') or 'unknown', 80)}"
        actions.append({"action": "promote", "host": f.host, "agent_id": f.agent_id, "message_id": msg_id, "result": f.remediation})
    if budget_exceeded and not any(x.kind == "remediate_budget_exceeded" for x in findings):
        local_host = fleet.host_name(fleet.local_server) or fleet.local_server
        findings.append(
            Finding(
                key=f"{local_host}|remediate_budget_exceeded",
                kind="remediate_budget_exceeded",
                severity="warn",
                host=local_host,
                server_id=fleet.local_server,
                detail=f"remediation stopped early after {max_remediate_s:.0f}s budget during promote",
                extra={"max_remediate_s": max_remediate_s, "phase": "promote"},
            )
        )
    return actions


def remediate_findings(
    fleet: Any,
    findings: list[Finding],
    state: dict[str, Any],
    *,
    dry_run: bool = False,
    self_agent_id: str = "",
    init_stuck_s: float = DEFAULT_INIT_STUCK_S,
    remediate_cooldown_s: float = DEFAULT_REMEDIATE_COOLDOWN_S,
    promote_cooldown_s: float = DEFAULT_PROMOTE_COOLDOWN_S,
    queue_drain_after_s: float = DEFAULT_QUEUE_DRAIN_AFTER_S,
    reprobe_backoff_s: float = DEFAULT_REPROBE_BACKOFF_S,
    rpc_timeout_s: float = DEFAULT_RPC_TIMEOUT_S,
    unstick_candidates: Optional[list[str]] = None,
    unstick_timeout_s: float = DEFAULT_UNSTICK_TIMEOUT_S,
    max_remediate_s: float = DEFAULT_MAX_REMEDIATE_S,
    allow_unstick_stop: bool = False,
    paseo_bin: str = "paseo",
    unstick_bin: str = "",
    run: Runner = _default_run,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    cli_timeout_s: float = DEFAULT_CLI_TIMEOUT_S,
    budget_deadline: Optional[float] = None,
    unreachable_servers: Optional[set[str]] = None,
) -> list[dict[str, Any]]:
    dead_servers: set[str] = unreachable_servers if unreachable_servers is not None else set()
    rem_deadline = budget_deadline if budget_deadline is not None else ((monotonic() + max_remediate_s) if max_remediate_s > 0 else math.inf)
    actions = promote_queue_findings(
        fleet,
        findings,
        state,
        dry_run=dry_run,
        self_agent_id=self_agent_id,
        promote_cooldown_s=promote_cooldown_s,
        queue_drain_after_s=queue_drain_after_s,
        rpc_timeout_s=rpc_timeout_s,
        max_remediate_s=max_remediate_s,
        now=now,
        monotonic=monotonic,
        deadline=rem_deadline,
        unreachable_servers=dead_servers,
    )
    local_host = fleet.host_name(fleet.local_server) or fleet.local_server
    rem_budget_exceeded = False
    rem_budget_phase = ""
    # Never invoke ade-unstick-ask without --only-agent: it scans all local Antigravity
    # agents without checking Dann exclusions or --host filters. Default to --check unless
    # --allow-unstick-stop is explicitly opted in (avoids unattended agent stops).
    unstick_flag = "--apply" if allow_unstick_stop else "--check"
    for aid in ([] if fleet.local_server in dead_servers else (unstick_candidates or [])):
        if not unstick_bin or not Path(unstick_bin).is_file():
            break
        if monotonic() >= rem_deadline:
            rem_budget_exceeded = True
            rem_budget_phase = "unstick"
            break
        if dry_run:
            actions.append({"action": "ade-unstick-ask", "mode": unstick_flag.lstrip("-"), "host": local_host, "agent_id": aid, "status": "would-run"})
            continue
        call_timeout = unstick_timeout_s if math.isinf(rem_deadline) else min(unstick_timeout_s, max(1.0, rem_deadline - monotonic()))
        rc, out, err = run([unstick_bin, unstick_flag, "--only-agent", aid, "--json"], call_timeout)
        parsed_dict: Optional[Mapping[str, Any]] = None
        if out.strip():
            try:
                parsed = json.loads(out)
                if isinstance(parsed, Mapping):
                    parsed_dict = parsed
            except (TypeError, ValueError):
                parsed_dict = None
        results = parsed_dict.get("results") if parsed_dict is not None else None
        errors = parsed_dict.get("errors") if parsed_dict is not None else None
        actions.append(
            {
                "action": "ade-unstick-ask",
                "host": local_host,
                "agent_id": aid,
                "rc": rc,
                "detail": _clean(out if rc == 0 else err, 140),
            }
        )
        has_errors = isinstance(errors, list) and len(errors) > 0
        invalid_json = rc == 0 and bool(out.strip()) and parsed_dict is None
        if rc != 0 or has_errors or invalid_json:
            err_bits: list[str] = []
            if has_errors:
                for er in errors[:2]:
                    if isinstance(er, Mapping):
                        part = er.get("error") or er.get("action") or er.get("stage") or er
                        err_bits.append(_clean(part, 80))
                    else:
                        err_bits.append(_clean(er, 80))
            if not err_bits:
                if invalid_json:
                    err_bits.append("invalid-json")
                else:
                    raw_msg = err if err.strip() else out
                    err_bits.append(_clean(raw_msg, 120) if raw_msg.strip() else f"exit {rc}")
            result_actions = [
                str(r.get("action"))
                for r in (results or [])
                if isinstance(r, Mapping) and r.get("action")
            ] if isinstance(results, list) else []
            if result_actions:
                err_bits.append(f"actions={','.join(result_actions)}")
            err_summary = "; ".join(err_bits)
            print(
                f"ade-paseo-tab-watch: ade-unstick-ask failed for {aid[:7]} (rc={rc}): {err_summary}",
                file=sys.stderr,
            )
            findings.append(
                Finding(
                    key=f"{local_host}|{aid}|unstick_ask_failed",
                    kind="unstick_ask_failed",
                    severity="alert",
                    host=local_host,
                    server_id=fleet.local_server,
                    agent_id=aid,
                    status="running",
                    remediation=f"unstick-failed:rc={rc}",
                    detail=f"ade-unstick-ask failed for {aid[:7]} (rc={rc}): {err_summary}",
                    extra={"rc": rc, "errors": errors[:4] if isinstance(errors, list) else []},
                )
            )
        elif isinstance(results, list) and results:
            for res in results:
                if not isinstance(res, Mapping):
                    continue
                res_action = str(res.get("action") or "acted")
                reason = _clean(res.get("reason"), 80)
                if res_action == "would-recover":
                    msg = f"ade-unstick-ask detected hung ask_question on {aid[:7]} (read-only check; pass --allow-unstick-stop or authorize stop)"
                    print(f"ade-paseo-tab-watch: {msg}", file=sys.stderr)
                    findings.append(
                        Finding(
                            key=f"{local_host}|{aid}|unstick_ask_detected",
                            kind="unstick_ask_detected",
                            severity="alert",
                            host=local_host,
                            server_id=fleet.local_server,
                            agent_id=aid,
                            status="running",
                            remediation="needs_operator_unstick",
                            detail=msg,
                            extra={
                                "rc": rc,
                                "unstick_action": res_action,
                                "stuck_seconds": res.get("stuck_seconds"),
                            },
                        )
                    )
                    continue
                sev = "alert" if (res_action == "recovered-by-cancel" or "failed" in res_action) else "warn"
                msg = f"ade-unstick-ask {res_action} on {aid[:7]}" + (f" ({reason})" if reason else "")
                print(f"ade-paseo-tab-watch: {msg}", file=sys.stderr)
                findings.append(
                    Finding(
                        key=f"{local_host}|{aid}|unstick_ask_action|{res_action}",
                        kind="unstick_ask_action",
                        severity=sev,
                        host=local_host,
                        server_id=fleet.local_server,
                        agent_id=aid,
                        status="running",
                        remediation=res_action,
                        detail=msg,
                        extra={
                            "rc": rc,
                            "unstick_action": res_action,
                            "stuck_seconds": res.get("stuck_seconds"),
                        },
                    )
                )

    remediated_map: dict[str, Any] = state.setdefault("remediated", {})
    local_server = fleet.local_server
    ts_now = now()

    for f in list(findings):
        if f.kind not in {"tab_stuck_initializing", "tab_error_state", "tab_timeline_unresponsive"}:
            continue
        if not f.agent_id:
            continue
        if f.server_id in dead_servers:
            f.remediation = "skipped-host-unreachable"
            continue
        if f.dann_self_sufficient:
            f.remediation = "skipped-dann-self-sufficient"
            continue
        if self_agent_id and f.agent_id == self_agent_id:
            f.remediation = "skipped-self"
            continue
        if f.extra.get("pending_permissions", 0) > 0:
            f.remediation = "skipped-pending-permissions"
            continue
        rem_key = f"{f.host}|{f.agent_id}|{f.kind}"
        last_ts = remediated_map.get(rem_key)
        if isinstance(last_ts, (int, float)) and (ts_now - float(last_ts)) < remediate_cooldown_s:
            f.remediation = "skipped-cooldown"
            continue
        if dry_run:
            f.remediation = f"would-remediate:{f.kind}"
            continue
        if rem_budget_exceeded or monotonic() >= rem_deadline:
            rem_budget_exceeded = True
            rem_budget_phase = rem_budget_phase or "remediate"
            f.remediation = "skipped-remediate-budget"
            continue

        is_local = f.server_id == local_server
        if f.kind == "tab_stuck_initializing" and is_local:
            try:
                with fleet.connect(f.server_id) as ws:
                    fresh = ws.fetch_agent(f.agent_id, timeout=rpc_timeout_s)
                    fresh_status = str(fresh.get("status") or "").lower()
                    if (
                        fresh.get("archivedAt") is not None
                        or _pending_permissions(fresh)
                        or fresh_status not in {"initializing", "starting"}
                    ):
                        f.remediation = f"skipped-changed:{fresh_status or 'archived'}"
                        continue
                    fresh_updated = _parse_iso_ts(fresh.get("updatedAt"))
                    if fresh_updated is None:
                        f.remediation = "skipped-missing-updated-at"
                        continue
                    if (now() - fresh_updated) < init_stuck_s:
                        f.remediation = "skipped-fresh-updated"
                        continue
                    label_skip = _stop_label_guard(fresh, now())
                    if label_skip is not None:
                        f.remediation = label_skip
                        continue
            except (DaemonError, OSError, TimeoutError) as exc:
                if _is_socket_dropped_error(exc):
                    dead_servers.add(f.server_id)
                    _add_host_unreachable(
                        findings,
                        host_name=f.host,
                        server_id=f.server_id,
                        is_dann=f.dann_self_sufficient,
                        detail=f"host socket dropped during reverify: {_clean(exc, 120)}",
                    )
                    f.remediation = "skipped-host-unreachable"
                    continue
                f.remediation = f"reverify-failed:{_clean(exc, 80)}"
                continue
            rc, out, err = run([paseo_bin, "agent", "stop", f.agent_id, "--json"], cli_timeout_s)
            remediated_map[rem_key] = ts_now
            ok_stop, stop_status = _confirm_stop_payload(rc, out, f.agent_id)
            if not ok_stop:
                f.remediation = stop_status
                actions.append({"action": "stop", "agent_id": f.agent_id, "host": f.host, "rc": rc, "result": stop_status, "detail": _clean(err or out, 100)})
                continue
            if reprobe_backoff_s > 0:
                sleep(reprobe_backoff_s)
            try:
                with fleet.connect(f.server_id) as ws:
                    post = ws.fetch_agent(f.agent_id, timeout=rpc_timeout_s)
                    post_status = str(post.get("status") or "").lower()
                    if post.get("archivedAt") is not None or post_status == "closed":
                        f.remediation = "recovered_stopped_closed"
                    elif post_status in {"idle", "running"}:
                        ws.fetch_agent_timeline(f.agent_id, limit=5, timeout=rpc_timeout_s)
                        f.remediation = "recovered_in_place"
                    else:
                        f.remediation = "needs_assisted_handoff"
            except (DaemonError, OSError, TimeoutError):
                f.remediation = "needs_assisted_handoff"
            actions.append({"action": "stop-and-reprobe", "agent_id": f.agent_id, "host": f.host, "result": f.remediation})
            continue

        # tab_error_state, tab_timeline_unresponsive, or remote stuck initializing:
        # re-probe once after backoff without waking closed agents or misreporting stuck states as recovered.
        if reprobe_backoff_s > 0:
            sleep(reprobe_backoff_s)
        try:
            with fleet.connect(f.server_id) as ws:
                fresh = ws.fetch_agent(f.agent_id, timeout=rpc_timeout_s)
                fresh_status = str(fresh.get("status") or "").lower()
                if fresh.get("archivedAt") is not None or fresh_status == "closed":
                    f.remediation = "skipped-closed"
                elif fresh_status == "error":
                    f.remediation = "needs_assisted_handoff"
                elif f.kind == "tab_stuck_initializing" and fresh_status in {"initializing", "starting"}:
                    f.remediation = "needs_assisted_handoff"
                elif fresh_status in {"idle", "running"}:
                    ws.fetch_agent_timeline(f.agent_id, limit=5, timeout=rpc_timeout_s)
                    f.remediation = "recovered_transient"
                else:
                    f.remediation = "needs_assisted_handoff"
        except (DaemonError, OSError, TimeoutError) as exc:
            if _is_socket_dropped_error(exc):
                dead_servers.add(f.server_id)
                _add_host_unreachable(
                    findings,
                    host_name=f.host,
                    server_id=f.server_id,
                    is_dann=f.dann_self_sufficient,
                    detail=f"host socket dropped during reprobe: {_clean(exc, 120)}",
                )
                f.remediation = "skipped-host-unreachable"
                continue
            f.remediation = "needs_assisted_handoff"
        remediated_map[rem_key] = ts_now
        actions.append({"action": "reprobe", "agent_id": f.agent_id, "host": f.host, "result": f.remediation})

    if rem_budget_exceeded and not any(x.kind == "remediate_budget_exceeded" for x in findings):
        findings.append(
            Finding(
                key=f"{local_host}|remediate_budget_exceeded",
                kind="remediate_budget_exceeded",
                severity="warn",
                host=local_host,
                server_id=fleet.local_server,
                detail=f"remediation stopped early after {max_remediate_s:.0f}s budget during {rem_budget_phase or 'remediate'}",
                extra={"max_remediate_s": max_remediate_s, "phase": rem_budget_phase or "remediate"},
            )
        )

    return actions


def _channel_record(prev: Any, channel: str) -> Optional[tuple[float, str]]:
    """Return (ts, severity) for `channel`, supporting per-channel dicts and legacy flat entries."""
    if not isinstance(prev, dict):
        return None
    ch_val = prev.get(channel)
    if isinstance(ch_val, dict):
        ch_ts = ch_val.get("ts")
        if isinstance(ch_ts, (int, float)) and not isinstance(ch_ts, bool):
            return float(ch_ts), str(ch_val.get("severity") or "")
        return None
    if ch_val is True:
        legacy_ts = prev.get("ts")
        if isinstance(legacy_ts, (int, float)) and not isinstance(legacy_ts, bool):
            return float(legacy_ts), str(prev.get("severity") or "")
    return None


def _channel_due(
    prev: Any,
    channel: str,
    severity: str,
    ts_now: float,
    renotify_after_s: float,
) -> bool:
    rec = _channel_record(prev, channel)
    if rec is None:
        return True
    ch_ts, ch_sev = rec
    prev_sev = SEVERITY_RANK.get(ch_sev, 0)
    sev = SEVERITY_RANK.get(severity, 1)
    if renotify_after_s > 0 and (ts_now - ch_ts) < renotify_after_s and sev <= prev_sev:
        return False
    return True


def _notified_channels_due(
    prev: Any,
    severity: str,
    ts_now: float,
    renotify_after_s: float,
) -> tuple[bool, bool]:
    """Return (need_watcher, need_hermes) tracking each channel independently."""
    return (
        _channel_due(prev, "watcher", severity, ts_now, renotify_after_s),
        _channel_due(prev, "hermes", severity, ts_now, renotify_after_s),
    )


def _record_channel_sent(
    notified: dict[str, Any],
    key: str,
    channel: str,
    ts_now: float,
    severity: str,
) -> None:
    """Record delivery for `channel` without copying stale True flags for the other channel."""
    prev = notified.get(key)
    entry: dict[str, Any] = {}
    other = "hermes" if channel == "watcher" else "watcher"
    other_rec = _channel_record(prev, other)
    if other_rec is not None:
        entry[other] = {"ts": other_rec[0], "severity": other_rec[1]}
    entry[channel] = {"ts": ts_now, "severity": severity}
    notified[key] = entry


def select_notifiable_channels(
    findings: list[Finding],
    state: dict[str, Any],
    *,
    renotify_after_s: float = DEFAULT_RENOTIFY_AFTER_S,
    now: Callable[[], float] = time.time,
) -> tuple[list[Finding], list[Finding]]:
    notified: dict[str, Any] = state.setdefault("notified", {})
    ts_now = now()
    watcher_due: list[Finding] = []
    hermes_due: list[Finding] = []
    for f in findings:
        if f.kind == "queue_cross_agent_drainable" and f.remediation in CLEAN_DRAIN_REMEDIATIONS:
            continue
        need_w, need_h = _notified_channels_due(notified.get(f.key), f.severity, ts_now, renotify_after_s)
        if need_w:
            watcher_due.append(f)
        if need_h:
            hermes_due.append(f)
    return watcher_due, hermes_due


def format_notice(findings: list[Finding]) -> str:
    lines = [f"{NOTICE_MARKER} {len(findings)} finding(s):"]
    for f in findings[:MAX_NOTIFY_FINDINGS]:
        rem = f" [{f.remediation}]" if f.remediation else ""
        dann = " [dann-observe-only]" if f.dann_self_sufficient else ""
        lines.append(f"- [{f.severity}] {f.host} {f.kind}{rem}{dann}: {f.detail}")
    if len(findings) > MAX_NOTIFY_FINDINGS:
        lines.append(f"... (+{len(findings) - MAX_NOTIFY_FINDINGS} more)")
    return "\n".join(lines)


def format_hermes_line(findings: list[Finding]) -> str:
    hosts = sorted({f.host for f in findings})
    handoffs = sum(1 for f in findings if (f.remediation or "").startswith("needs_assisted_handoff"))
    recovered = sum(1 for f in findings if f.remediation in {"recovered_in_place", "recovered_transient", "recovered_stopped_closed"})
    parts = [f"paseo-tab-watch: {len(findings)} finding(s) on {','.join(hosts)}"]
    if recovered:
        parts.append(f"recovered={recovered}")
    if handoffs:
        parts.append(f"needs_handoff={handoffs}")
    named = findings[:MAX_HERMES_FINDINGS]
    summaries = [f"{f.host}/{f.kind}:{_clean(f.detail, 48)}" for f in named]
    if len(findings) > MAX_HERMES_FINDINGS:
        summaries.append(f"+{len(findings) - MAX_HERMES_FINDINGS} more")
    parts.append(f"items={'; '.join(summaries)}")
    return " | ".join(parts)


def notify_findings(
    fleet: Any,
    watcher_due: list[Finding],
    hermes_due: list[Finding],
    state: dict[str, Any],
    *,
    hermes_ping: str,
    run: Runner = _default_run,
    now: Callable[[], float] = time.time,
    cli_timeout_s: float = DEFAULT_CLI_TIMEOUT_S,
    watcher_lookup: Callable[[Any], Optional[str]] = local_watcher_target,
) -> dict[str, Any]:
    info: dict[str, Any] = {
        "watcher_notified": False,
        "hermes_notified": False,
        "watcher_due": len(watcher_due),
        "hermes_due": len(hermes_due),
    }
    notified: dict[str, Any] = state.setdefault("notified", {})
    ts_now = now()

    if watcher_due:
        try:
            target = watcher_lookup(fleet.root)
            if target:
                fleet.root.send_unarchived_notice(target, format_notice(watcher_due), origin=ORIGIN)
                info["watcher_notified"] = True
                info["watcher_target"] = target
                for f in watcher_due[:MAX_NOTIFY_FINDINGS]:
                    _record_channel_sent(notified, f.key, "watcher", ts_now, f.severity)
        except (DaemonError, OSError, ValueError) as exc:
            info["watcher_error"] = _clean(exc, 100)

    if hermes_due:
        rc, _out, err = run([hermes_ping, format_hermes_line(hermes_due)], cli_timeout_s)
        if rc == 0:
            info["hermes_notified"] = True
            for f in hermes_due[:MAX_HERMES_FINDINGS]:
                _record_channel_sent(notified, f.key, "hermes", ts_now, f.severity)
        else:
            info["hermes_error"] = f"rc={rc}: {_clean(err, 100)}"
    return info


def _notify_out_of_band_error(
    state: dict[str, Any],
    *,
    dedup_key: str,
    headline: str,
    err_detail: str,
    hermes_ping: str,
    renotify_after_s: float,
    run: Runner,
    now: Callable[[], float],
    state_path: Path,
) -> None:
    ts_now = now()
    notified = state.setdefault("notified", {})
    _need_w, need_h = _notified_channels_due(notified.get(dedup_key), "alert", ts_now, renotify_after_s)
    if not need_h:
        return
    msg = f"{headline} | {_clean(err_detail, 120)}"
    rc, _out, _err = run([hermes_ping, msg], DEFAULT_CLI_TIMEOUT_S)
    if rc == 0:
        _record_channel_sent(notified, dedup_key, "hermes", ts_now, "alert")
        try:
            _save_state(state_path, state, ts_now=ts_now)
        except OSError:
            pass


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="observe only (default)")
    mode.add_argument("--apply", action="store_true", help="run safe in-place remediations")
    p.add_argument("--notify", action="store_true", help="send deduplicated passive alerts to watcher and hermes-ping")
    p.add_argument("--dry-run", action="store_true", help="write no state, send no alerts, run no remediations")
    p.add_argument("--json", action="store_true", help="emit JSON report on stdout")
    p.add_argument("--host", action="append", default=[], metavar="NAME", help="restrict scan to host name or server ID (repeatable)")
    p.add_argument("--local-only", action="store_true", help="restrict scan and remediation to the local Paseo daemon only (recommended for per-host scheduled jobs)")
    p.add_argument("--rpc-slow-s", type=float, default=DEFAULT_RPC_SLOW_S)
    p.add_argument("--rpc-timeout-s", type=float, default=DEFAULT_RPC_TIMEOUT_S)
    p.add_argument("--max-runtime-s", type=float, default=DEFAULT_MAX_RUNTIME_S, help="soft budget for scan phase (default 90s)")
    p.add_argument("--max-remediate-s", type=float, default=DEFAULT_MAX_REMEDIATE_S, help="soft budget for post-scan unstick and remediation checks (default 90s)")
    p.add_argument("--init-stuck-s", type=float, default=DEFAULT_INIT_STUCK_S)
    p.add_argument("--log-window-s", type=float, default=DEFAULT_LOG_WINDOW_S)
    p.add_argument("--delivery-error-threshold", type=int, default=DEFAULT_DELIVERY_ERR_THRESHOLD)
    p.add_argument("--slow-request-threshold", type=int, default=DEFAULT_SLOW_REQ_THRESHOLD)
    p.add_argument("--no-daemon-logs", action="store_true", help="skip local journalctl delivery/slow-request checks")
    p.add_argument("--no-queue-drain", action="store_true", help="skip cross-agent queue inspection and auto-draining")
    p.add_argument("--queue-drain-after-s", type=float, default=DEFAULT_QUEUE_DRAIN_AFTER_S)
    p.add_argument("--queue-idle-drain-after-s", type=float, default=DEFAULT_QUEUE_IDLE_HELD_AFTER_S)
    p.add_argument("--promote-cooldown", type=float, default=DEFAULT_PROMOTE_COOLDOWN_S)
    p.add_argument("--renotify-after", type=float, default=DEFAULT_RENOTIFY_AFTER_S)
    p.add_argument("--remediate-cooldown", type=float, default=DEFAULT_REMEDIATE_COOLDOWN_S)
    p.add_argument("--state-file", default=None, help=f"state file (default {STATE_DEFAULT})")
    p.add_argument("--paseo", default=None, help="paseo CLI binary")
    p.add_argument("--unstick-bin", default=None, help="ade-unstick-ask binary")
    p.add_argument(
        "--allow-unstick-stop",
        action="store_true",
        help="opt in to passing --apply (steer then stop fallback) to ade-unstick-ask; default --apply runs ade-unstick-ask --check read-only",
    )
    p.add_argument("--hermes-ping", default=None, help="hermes-ping binary")
    return p


def main(
    argv: Optional[list[str]] = None,
    *,
    fleet_factory: Optional[Callable[[], Any]] = None,
    run: Runner = _default_run,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    watcher_lookup: Callable[[Any], Optional[str]] = local_watcher_target,
) -> int:
    args = build_parser().parse_args(argv)
    for field_name in (
        "rpc_slow_s",
        "rpc_timeout_s",
        "max_runtime_s",
        "max_remediate_s",
        "init_stuck_s",
        "log_window_s",
        "queue_drain_after_s",
        "queue_idle_drain_after_s",
        "promote_cooldown",
        "renotify_after",
        "remediate_cooldown",
    ):
        val = getattr(args, field_name)
        if not math.isfinite(val) or val < 0:
            print(f"ade-paseo-tab-watch: invalid --{field_name.replace('_', '-')}: {val}", file=sys.stderr)
            return EXIT_ERROR
    if args.rpc_timeout_s <= 0:
        print("ade-paseo-tab-watch: --rpc-timeout-s must be > 0", file=sys.stderr)
        return EXIT_ERROR
    if args.local_only and args.host:
        print("ade-paseo-tab-watch: --local-only cannot be combined with --host", file=sys.stderr)
        return EXIT_ERROR

    state_path = Path(args.state_file).expanduser() if args.state_file else STATE_DEFAULT.expanduser()
    state = _load_state(state_path)
    hosts_filter = set(args.host) if args.host else None
    paseo_bin = args.paseo or _default_paseo_bin()
    unstick_bin = args.unstick_bin if args.unstick_bin is not None else _default_unstick_bin()
    hermes_ping = args.hermes_ping or _default_hermes_ping()
    self_agent_id = (os.environ.get("PASEO_AGENT_ID") or "").strip()

    make_fleet = fleet_factory or (lambda: Fleet(PaseoClient(timeout=args.rpc_timeout_s)))
    state_touched = False
    daemon_connected = False
    runtime_error = False
    state_save_failed = False
    try:
        with make_fleet() as fleet:
            daemon_connected = True
            actions: list[dict[str, Any]] = []
            dead_servers: set[str] = set()
            promote_elapsed_s = 0.0

            def _early_promote(phase1_findings: list[Finding]) -> None:
                nonlocal state_touched, promote_elapsed_s
                if not args.apply:
                    return
                state_touched = True
                t0 = monotonic()
                actions.extend(
                    promote_queue_findings(
                        fleet,
                        phase1_findings,
                        state,
                        dry_run=args.dry_run,
                        self_agent_id=self_agent_id,
                        promote_cooldown_s=args.promote_cooldown,
                        queue_drain_after_s=args.queue_drain_after_s,
                        rpc_timeout_s=args.rpc_timeout_s,
                        max_remediate_s=args.max_remediate_s,
                        now=now,
                        monotonic=monotonic,
                        unreachable_servers=dead_servers,
                    )
                )
                promote_elapsed_s += max(0.0, monotonic() - t0)

            findings, meta = scan_fleet(
                fleet,
                hosts_filter=hosts_filter,
                local_only=args.local_only,
                rpc_slow_s=args.rpc_slow_s,
                rpc_timeout_s=args.rpc_timeout_s,
                init_stuck_s=args.init_stuck_s,
                check_daemon_logs=not args.no_daemon_logs,
                check_queue_drain=not args.no_queue_drain,
                queue_drain_after_s=args.queue_drain_after_s,
                queue_idle_drain_after_s=args.queue_idle_drain_after_s,
                self_agent_id=self_agent_id,
                max_runtime_s=args.max_runtime_s,
                log_window_s=args.log_window_s,
                delivery_err_threshold=args.delivery_error_threshold,
                slow_req_threshold=args.slow_request_threshold,
                run=run,
                now=now,
                monotonic=monotonic,
                on_phase1_complete=_early_promote if args.apply else None,
                unreachable_servers=dead_servers,
            )

            if args.apply:
                state_touched = True
                rem_budget_deadline = (monotonic() + (args.max_remediate_s - promote_elapsed_s)) if args.max_remediate_s > 0 else math.inf
                actions.extend(
                    remediate_findings(
                        fleet,
                        findings,
                        state,
                        dry_run=args.dry_run,
                        self_agent_id=self_agent_id,
                        init_stuck_s=args.init_stuck_s,
                        remediate_cooldown_s=args.remediate_cooldown,
                        promote_cooldown_s=args.promote_cooldown,
                        queue_drain_after_s=args.queue_drain_after_s,
                        rpc_timeout_s=args.rpc_timeout_s,
                        unstick_candidates=meta.get("local_unstick_candidates"),
                        max_remediate_s=args.max_remediate_s,
                        allow_unstick_stop=args.allow_unstick_stop,
                        paseo_bin=paseo_bin,
                        unstick_bin=unstick_bin,
                        run=run,
                        sleep=sleep,
                        now=now,
                        monotonic=monotonic,
                        budget_deadline=rem_budget_deadline,
                        unreachable_servers=dead_servers,
                    )
                )

            notify_info: dict[str, Any] = {"enabled": bool(args.notify), "would_send": 0}
            if args.notify and findings:
                watcher_due, hermes_due = select_notifiable_channels(
                    findings, state, renotify_after_s=args.renotify_after, now=now
                )
                unique_due = {f.key: f for f in (*watcher_due, *hermes_due)}
                notify_info["would_send"] = len(unique_due)
                if args.dry_run:
                    if unique_due:
                        notify_info["preview"] = format_notice(list(unique_due.values()))
                elif watcher_due or hermes_due:
                    state_touched = True
                    res = notify_findings(
                        fleet,
                        watcher_due,
                        hermes_due,
                        state,
                        hermes_ping=hermes_ping,
                        run=run,
                        now=now,
                        watcher_lookup=watcher_lookup,
                    )
                    notify_info.update(res)
    except UnknownHostError as exc:
        runtime_error = True
        print(f"ade-paseo-tab-watch: {exc}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - runtime failure exits 2, never 1 (findings)
        runtime_error = True
        detail = f"{type(exc).__name__}: {_clean(exc, 160)}"
        print(f"ade-paseo-tab-watch: runtime error: {detail}", file=sys.stderr)
        if args.notify and not args.dry_run:
            if not daemon_connected:
                _notify_out_of_band_error(
                    state,
                    dedup_key="local|daemon_unreachable",
                    headline="paseo-tab-watch: local Paseo daemon unreachable",
                    err_detail=detail,
                    hermes_ping=hermes_ping,
                    renotify_after_s=args.renotify_after,
                    run=run,
                    now=now,
                    state_path=state_path,
                )
            else:
                _notify_out_of_band_error(
                    state,
                    dedup_key="local|runtime_error",
                    headline="paseo-tab-watch: tab-watch runtime error",
                    err_detail=detail,
                    hermes_ping=hermes_ping,
                    renotify_after_s=args.renotify_after,
                    run=run,
                    now=now,
                    state_path=state_path,
                )
    finally:
        if state_touched and not args.dry_run:
            try:
                _save_state(state_path, state, ts_now=now())
            except OSError as exc:
                print(f"ade-paseo-tab-watch: state save error: {_clean(exc, 120)}", file=sys.stderr)
                state_save_failed = True

    if runtime_error or state_save_failed:
        return EXIT_ERROR

    report = {
        "mode": "apply" if args.apply else "check",
        "dry_run": bool(args.dry_run),
        "checked_at": datetime.fromtimestamp(now(), tz=timezone.utc).isoformat(),
        "findings": [f.to_dict() for f in findings],
        "actions": actions,
        "notify": notify_info,
        **meta,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if not findings:
            print(
                f"ade-paseo-tab-watch: ok ({len(meta['hosts'])} host(s), "
                f"probed={meta['probed_tabs']}, skipped_closed={meta['skipped_closed']})"
            )
        else:
            print(format_notice(findings))
    return EXIT_FINDINGS if findings else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
