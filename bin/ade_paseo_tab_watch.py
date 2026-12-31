"""Multi-box Paseo tab and daemon responsiveness monitor with safe in-place remediation.

Designed to run continuously via ade-sched (`com.djbclark.ade-paseo-tab-watch`, every 300 s) on
macOS and Linux. Inspects every enabled registered Paseo box via ``ade_paseo_fleet.Fleet``:
  1. host_unreachable / host_slow       offline/error/connecting host or slow/failed fetch_agents
  2. tab_timeline_unresponsive / _slow  active/idle/initializing/error tab timeline probe failure or latency
                                        (NEVER probes status == "closed" or calls list_commands_request)
  3. tab_error_state                    non-archived agent with status == "error"
  4. tab_stuck_initializing             initializing/starting agent stale past --init-stuck-s
  5. daemon_delivery_storm              local systemd journalctl burst of delivery errors or ws_slow_request

Dann (`host == "dann"` or `techno-euphora` repo/cwd) is observe-only (skills/watch/SKILL.md §3b).
Never restarts paseo.service, never answers permission cards, never stops running paid work, and
never remediates self or agents with pendingPermissions.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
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
DEFAULT_REPROBE_BACKOFF_S = 2.0
DEFAULT_CLI_TIMEOUT_S = 20.0
STATE_DEFAULT = Path("~/.local/state/djbclark-ade/paseo-tab-watch/state.json")
ORIGIN = "ade:paseo-tab-watch"
PROBED_STATUSES = frozenset({"idle", "running", "initializing", "starting", "error"})
SEVERITY_RANK = {"warn": 1, "alert": 2}
MAX_STATE_BYTES = 8 * 1024 * 1024
MAX_NOTIFY_FINDINGS = 12

DELIVERY_ERR_MARKERS = (
    "Source message delivery unavailable",
    "The socket was closed while data was being compressed",
)
SLOW_REQ_MARKER = "ws_slow_request"

RunResult = tuple[int, str, str]
Runner = Callable[[list[str], float], RunResult]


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
    empty: dict[str, Any] = {"notified": {}, "remediated": {}}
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
        return {"notified": notified, "remediated": remediated}
    except (OSError, ValueError):
        return empty


def _save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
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


def scan_fleet(
    fleet: Any,
    *,
    hosts_filter: Optional[set[str]] = None,
    rpc_slow_s: float = DEFAULT_RPC_SLOW_S,
    rpc_timeout_s: float = DEFAULT_RPC_TIMEOUT_S,
    init_stuck_s: float = DEFAULT_INIT_STUCK_S,
    check_daemon_logs: bool = True,
    log_window_s: float = DEFAULT_LOG_WINDOW_S,
    delivery_err_threshold: int = DEFAULT_DELIVERY_ERR_THRESHOLD,
    slow_req_threshold: int = DEFAULT_SLOW_REQ_THRESHOLD,
    run: Runner = _default_run,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    cli_timeout_s: float = DEFAULT_CLI_TIMEOUT_S,
) -> tuple[list[Finding], dict[str, Any]]:
    local_server = fleet.local_server
    servers = [local_server, *fleet.hosts.keys()]
    findings: list[Finding] = []
    hosts_summary: list[dict[str, Any]] = []
    skipped_closed = 0
    probed_tabs = 0

    for server_id in servers:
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
        }
        hosts_summary.append(row_summary)

        if not is_local:
            reg_status = str(fleet.hosts.get(server_id, {}).get("status") or "").lower()
            if reg_status in {"offline", "error", "connecting"}:
                row_summary["status"] = reg_status
                findings.append(
                    Finding(
                        key=f"{host_name}|host_unreachable",
                        kind="host_unreachable",
                        severity="alert",
                        host=host_name,
                        server_id=server_id,
                        status=reg_status,
                        detail=f"registered host status is {reg_status}",
                        dann_self_sufficient=is_dann,
                    )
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
                    if status == "closed":
                        row_summary["skipped_closed"] += 1
                        skipped_closed += 1
                        continue
                    if status not in PROBED_STATUSES:
                        continue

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

                    # Probe timeline without ever calling list_commands_request.
                    row_summary["probed"] += 1
                    probed_tabs += 1
                    tp0 = monotonic()
                    try:
                        ws.fetch_agent_timeline(agent_id, limit=5, timeout=rpc_timeout_s)
                    except (DaemonError, OSError, TimeoutError) as exc:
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
                                extra={"pending_permissions": len(_pending_permissions(agent))},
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
        except (DaemonError, OSError, TimeoutError) as exc:
            row_summary["status"] = "unreachable"
            findings.append(
                Finding(
                    key=f"{host_name}|host_unreachable",
                    kind="host_unreachable",
                    severity="alert",
                    host=host_name,
                    server_id=server_id,
                    detail=f"host probe failed: {_clean(exc, 120)}",
                    dann_self_sufficient=is_dann,
                )
            )

    daemon_logs_meta: dict[str, Any] = {"checked": False}
    local_name = fleet.host_name(local_server) or local_server
    if check_daemon_logs and (not hosts_filter or local_name in hosts_filter or local_server in hosts_filter):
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
        "daemon_logs": daemon_logs_meta,
    }
    return findings, meta


def remediate_findings(
    fleet: Any,
    findings: list[Finding],
    state: dict[str, Any],
    *,
    dry_run: bool = False,
    self_agent_id: str = "",
    remediate_cooldown_s: float = DEFAULT_REMEDIATE_COOLDOWN_S,
    reprobe_backoff_s: float = DEFAULT_REPROBE_BACKOFF_S,
    rpc_timeout_s: float = DEFAULT_RPC_TIMEOUT_S,
    allow_handoff: bool = False,
    paseo_bin: str = "paseo",
    unstick_bin: str = "",
    run: Runner = _default_run,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], float] = time.time,
    cli_timeout_s: float = DEFAULT_CLI_TIMEOUT_S,
) -> list[dict[str, Any]]:
    actions: list[dict[str, Any]] = []
    if not dry_run and unstick_bin and Path(unstick_bin).is_file():
        rc, out, err = run([unstick_bin, "--apply", "--json"], max(cli_timeout_s, 45.0))
        actions.append(
            {
                "action": "ade-unstick-ask",
                "host": fleet.host_name(fleet.local_server) or fleet.local_server,
                "rc": rc,
                "detail": _clean(out if rc == 0 else err, 140),
            }
        )
    elif dry_run and unstick_bin:
        actions.append({"action": "ade-unstick-ask", "status": "would-run"})

    remediated_map: dict[str, Any] = state.setdefault("remediated", {})
    local_server = fleet.local_server
    ts_now = now()

    for f in findings:
        if f.kind not in {"tab_stuck_initializing", "tab_error_state", "tab_timeline_unresponsive"}:
            continue
        if not f.agent_id:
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
        last_ts = remediated_map.get(f.agent_id)
        if isinstance(last_ts, (int, float)) and (ts_now - float(last_ts)) < remediate_cooldown_s:
            f.remediation = "skipped-cooldown"
            continue
        if dry_run:
            f.remediation = f"would-remediate:{f.kind}"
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
            except (DaemonError, OSError, TimeoutError) as exc:
                f.remediation = f"reverify-failed:{_clean(exc, 80)}"
                continue
            rc, _out, err = run([paseo_bin, "agent", "stop", f.agent_id, "--json"], cli_timeout_s)
            remediated_map[f.agent_id] = ts_now
            if rc != 0:
                f.remediation = f"stop-failed:rc={rc}"
                actions.append({"action": "stop", "agent_id": f.agent_id, "host": f.host, "rc": rc, "detail": _clean(err, 100)})
                continue
            if reprobe_backoff_s > 0:
                sleep(reprobe_backoff_s)
            try:
                with fleet.connect(f.server_id) as ws:
                    ws.fetch_agent(f.agent_id, timeout=rpc_timeout_s)
                    ws.fetch_agent_timeline(f.agent_id, limit=5, timeout=rpc_timeout_s)
                f.remediation = "recovered_in_place"
            except (DaemonError, OSError, TimeoutError):
                f.remediation = "needs_assisted_handoff"
            actions.append({"action": "stop-and-reprobe", "agent_id": f.agent_id, "host": f.host, "result": f.remediation})
            continue

        # tab_error_state, tab_timeline_unresponsive, or remote stuck initializing:
        # re-probe once after backoff before flagging needs_assisted_handoff.
        if reprobe_backoff_s > 0:
            sleep(reprobe_backoff_s)
        remediated_map[f.agent_id] = ts_now
        try:
            with fleet.connect(f.server_id) as ws:
                fresh = ws.fetch_agent(f.agent_id, timeout=rpc_timeout_s)
                fresh_status = str(fresh.get("status") or "").lower()
                if fresh_status == "error":
                    f.remediation = "needs_assisted_handoff"
                else:
                    ws.fetch_agent_timeline(f.agent_id, limit=5, timeout=rpc_timeout_s)
                    f.remediation = "recovered_transient"
        except (DaemonError, OSError, TimeoutError):
            f.remediation = "needs_assisted_handoff"
        if f.remediation == "needs_assisted_handoff" and allow_handoff and not self_agent_id:
            f.remediation = "needs_assisted_handoff:no-caller-agent-id"
        actions.append({"action": "reprobe", "agent_id": f.agent_id, "host": f.host, "result": f.remediation})

    return actions


def select_notifiable(
    findings: list[Finding],
    state: dict[str, Any],
    *,
    renotify_after_s: float = DEFAULT_RENOTIFY_AFTER_S,
    now: Callable[[], float] = time.time,
) -> list[Finding]:
    notified: dict[str, Any] = state.setdefault("notified", {})
    ts_now = now()
    out: list[Finding] = []
    for f in findings:
        prev = notified.get(f.key)
        sev = SEVERITY_RANK.get(f.severity, 1)
        if isinstance(prev, dict):
            prev_ts = prev.get("ts")
            prev_sev = SEVERITY_RANK.get(str(prev.get("severity") or ""), 0)
            if (
                renotify_after_s > 0
                and isinstance(prev_ts, (int, float))
                and (ts_now - float(prev_ts)) < renotify_after_s
                and sev <= prev_sev
            ):
                continue
        out.append(f)
    return out


def format_notice(findings: list[Finding]) -> str:
    lines = [f"ade-paseo-tab-watch: {len(findings)} finding(s) across fleet:"]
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
    recovered = sum(1 for f in findings if f.remediation in {"recovered_in_place", "recovered_transient"})
    parts = [f"paseo-tab-watch: {len(findings)} finding(s) on {','.join(hosts)}"]
    if recovered:
        parts.append(f"recovered={recovered}")
    if handoffs:
        parts.append(f"needs_handoff={handoffs}")
    first = findings[0]
    parts.append(f"top={first.kind}:{_clean(first.detail, 80)}")
    return " | ".join(parts)


def notify_findings(
    fleet: Any,
    to_send: list[Finding],
    *,
    hermes_ping: str,
    run: Runner = _default_run,
    cli_timeout_s: float = DEFAULT_CLI_TIMEOUT_S,
    watcher_lookup: Callable[[Any], Optional[str]] = local_watcher_target,
) -> dict[str, Any]:
    info: dict[str, Any] = {"watcher_notified": False, "hermes_notified": False}
    if not to_send:
        return info
    body = format_notice(to_send)
    try:
        target = watcher_lookup(fleet.root)
        if target:
            fleet.root.send_unarchived_notice(target, body, origin=ORIGIN)
            info["watcher_notified"] = True
            info["watcher_target"] = target
    except (DaemonError, OSError, ValueError) as exc:
        info["watcher_error"] = _clean(exc, 100)

    rc, _out, err = run([hermes_ping, format_hermes_line(to_send)], cli_timeout_s)
    if rc == 0:
        info["hermes_notified"] = True
    else:
        info["hermes_error"] = f"rc={rc}: {_clean(err, 100)}"
    return info


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="observe only (default)")
    mode.add_argument("--apply", action="store_true", help="run safe in-place remediations")
    p.add_argument("--notify", action="store_true", help="send deduplicated passive alerts to watcher and hermes-ping")
    p.add_argument("--dry-run", action="store_true", help="write no state, send no alerts, run no remediations")
    p.add_argument("--json", action="store_true", help="emit JSON report on stdout")
    p.add_argument("--host", action="append", default=[], metavar="NAME", help="restrict scan to host name or server ID (repeatable)")
    p.add_argument("--rpc-slow-s", type=float, default=DEFAULT_RPC_SLOW_S)
    p.add_argument("--rpc-timeout-s", type=float, default=DEFAULT_RPC_TIMEOUT_S)
    p.add_argument("--init-stuck-s", type=float, default=DEFAULT_INIT_STUCK_S)
    p.add_argument("--log-window-s", type=float, default=DEFAULT_LOG_WINDOW_S)
    p.add_argument("--delivery-error-threshold", type=int, default=DEFAULT_DELIVERY_ERR_THRESHOLD)
    p.add_argument("--slow-request-threshold", type=int, default=DEFAULT_SLOW_REQ_THRESHOLD)
    p.add_argument("--no-daemon-logs", action="store_true", help="skip local journalctl delivery/slow-request checks")
    p.add_argument("--renotify-after", type=float, default=DEFAULT_RENOTIFY_AFTER_S)
    p.add_argument("--remediate-cooldown", type=float, default=DEFAULT_REMEDIATE_COOLDOWN_S)
    p.add_argument("--allow-handoff", action="store_true", help="reserved for interactive caller with PASEO_AGENT_ID")
    p.add_argument("--state-file", default=None, help=f"state file (default {STATE_DEFAULT})")
    p.add_argument("--paseo", default=None, help="paseo CLI binary")
    p.add_argument("--unstick-bin", default=None, help="ade-unstick-ask binary")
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
    for field_name in ("rpc_slow_s", "rpc_timeout_s", "init_stuck_s", "log_window_s", "renotify_after", "remediate_cooldown"):
        val = getattr(args, field_name)
        if not math.isfinite(val) or val < 0:
            print(f"ade-paseo-tab-watch: invalid --{field_name.replace('_', '-')}: {val}", file=sys.stderr)
            return EXIT_ERROR
    if args.rpc_timeout_s <= 0:
        print("ade-paseo-tab-watch: --rpc-timeout-s must be > 0", file=sys.stderr)
        return EXIT_ERROR

    state_path = Path(args.state_file).expanduser() if args.state_file else STATE_DEFAULT.expanduser()
    state = _load_state(state_path)
    hosts_filter = set(args.host) if args.host else None
    paseo_bin = args.paseo or _default_paseo_bin()
    unstick_bin = args.unstick_bin if args.unstick_bin is not None else _default_unstick_bin()
    hermes_ping = args.hermes_ping or _default_hermes_ping()
    self_agent_id = (os.environ.get("PASEO_AGENT_ID") or "").strip()

    make_fleet = fleet_factory or (lambda: Fleet(PaseoClient(timeout=args.rpc_timeout_s)))
    try:
        with make_fleet() as fleet:
            findings, meta = scan_fleet(
                fleet,
                hosts_filter=hosts_filter,
                rpc_slow_s=args.rpc_slow_s,
                rpc_timeout_s=args.rpc_timeout_s,
                init_stuck_s=args.init_stuck_s,
                check_daemon_logs=not args.no_daemon_logs,
                log_window_s=args.log_window_s,
                delivery_err_threshold=args.delivery_error_threshold,
                slow_req_threshold=args.slow_request_threshold,
                run=run,
                now=now,
                monotonic=monotonic,
            )

            actions: list[dict[str, Any]] = []
            if args.apply:
                actions = remediate_findings(
                    fleet,
                    findings,
                    state,
                    dry_run=args.dry_run,
                    self_agent_id=self_agent_id,
                    remediate_cooldown_s=args.remediate_cooldown,
                    rpc_timeout_s=args.rpc_timeout_s,
                    allow_handoff=args.allow_handoff,
                    paseo_bin=paseo_bin,
                    unstick_bin=unstick_bin,
                    run=run,
                    sleep=sleep,
                    now=now,
                )

            notify_info: dict[str, Any] = {"enabled": bool(args.notify), "would_send": 0}
            if args.notify and findings:
                to_send = select_notifiable(findings, state, renotify_after_s=args.renotify_after, now=now)
                notify_info["would_send"] = len(to_send)
                if args.dry_run:
                    if to_send:
                        notify_info["preview"] = format_notice(to_send)
                elif to_send:
                    res = notify_findings(
                        fleet,
                        to_send,
                        hermes_ping=hermes_ping,
                        run=run,
                        watcher_lookup=watcher_lookup,
                    )
                    notify_info.update(res)
                    if res.get("watcher_notified") or res.get("hermes_notified"):
                        ts_now = now()
                        for f in to_send:
                            state.setdefault("notified", {})[f.key] = {"ts": ts_now, "severity": f.severity}
    except Exception as exc:  # noqa: BLE001 - runtime failure exits 2, never 1 (findings)
        print(f"ade-paseo-tab-watch: runtime error: {type(exc).__name__}: {_clean(exc, 160)}", file=sys.stderr)
        return EXIT_ERROR

    if not args.dry_run and (args.apply or args.notify):
        try:
            _save_state(state_path, state)
        except OSError as exc:
            print(f"ade-paseo-tab-watch: state save error: {_clean(exc, 120)}", file=sys.stderr)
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
