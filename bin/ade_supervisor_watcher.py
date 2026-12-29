"""Resolve a local or explicitly registered fleet fallback or queue a guarded notice to it."""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import sys

from ade_paseo_client import (
    ENV_DAEMON_URL, DaemonError, PaseoClient, _read_bounded_regular, resolve_paseo_home,
)
from ade_paseo_fleet import AGENT_ID, Fleet
from ade_send_guard import SERVER_ID_RE, guard_registered
from ade_queue_age import real_run
from ade_send_origin import ADE_SEND_ORIGIN_OFF, clients_compatible

BIN = Path(__file__).resolve().parent


def read_config(command):
    rc, output, _ = real_run(command, 5)
    if rc == 0:
        value = json.loads(output)
        if isinstance(value, dict):
            return value
    return {}


def local_system_queue_admitted(server_id):
    # The allowlist below names the physical host. It cannot authorize a
    # daemon selected by an override, even through a local tunnel.
    if os.environ.get(ENV_DAEMON_URL) or os.environ.get("PASEO_HOST") or os.environ.get(ADE_SEND_ORIGIN_OFF):
        return False
    expected = _read_bounded_regular(resolve_paseo_home() / "server-id", 128)
    return bool(expected and expected.strip() == server_id.encode() and clients_compatible((), os.environ))


def watcher(ws):
    config = read_config([str(BIN / "load-watch"), "watcher", "show", "--json"])
    target = config.get("target")
    if config.get("channel") != "paseo" or not isinstance(target, str) or not AGENT_ID.fullmatch(target):
        return None
    local_server = ws.server_info.get("serverId")
    if not isinstance(local_server, str) or not local_server or not local_system_queue_admitted(local_server):
        return None
    if config.get("server_id"):
        if config["server_id"] != local_server:
            return None
    elif config.get("paseo_home"):
        status = read_config(["paseo", "daemon", "status", "--json"])
        home = status.get("home")
        if (status.get("serverId") != local_server or not isinstance(home, str)
                or not isinstance(config["paseo_home"], str)
                or Path(config["paseo_home"]).resolve() != Path(home).resolve()):
            return None
    features = ws.server_info.get("features")
    if (not isinstance(features, dict) or features.get("nonAgentMessageQueueArchiveGuard") is not True
            or features.get("systemMessageOrigin") is not True):
        return None
    snapshot = ws.fetch_agent(target)
    if (snapshot.get("id") != target or snapshot.get("archivedAt") is not None
            or snapshot.get("status") not in ("idle", "running")):
        return None
    return target


def fleet_registration():
    state = Path(os.environ.get("ADE_SUPERVISOR_STATE_DIR") or
                 Path.home() / ".local/state/djbclark-ade/supervisor")
    raw = _read_bounded_regular(state / "fleet-watcher.json", 4096)
    if not raw:
        return None
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("channel") != "paseo":
        return None
    target, server = data.get("target"), data.get("server_id")
    if isinstance(target, str) and AGENT_ID.fullmatch(target) and isinstance(server, str) and SERVER_ID_RE.fullmatch(server):
        return target, server
    return None


def fleet_target(fleet, target, server):
    if server not in fleet.hosts or server in fleet.unavailable:
        return False
    host = fleet.host_name(server)
    if not host or not clients_compatible(("--host", host), os.environ):
        return False
    if any(fleet.host_name(other) == host for other in (fleet.local_server, *fleet.hosts) if other != server):
        return False
    route = guard_registered(target, fleet)
    return route.action == "pass" and route.target == target and route.server_id == server


@contextmanager
def fallback_route():
    if os.environ.get(ENV_DAEMON_URL) or os.environ.get("PASEO_HOST") or os.environ.get(ADE_SEND_ORIGIN_OFF):
        raise ValueError("unverified local daemon")
    with ExitStack() as stack:
        try:
            ws = stack.enter_context(PaseoClient(timeout=5).websocket())
            local = watcher(ws)
        except (DaemonError, OSError, ValueError):
            local = None
        if local:
            yield local, ws
            return
    registration = fleet_registration()
    if not registration:
        raise ValueError("no fleet watcher")
    target, server = registration
    with remote_route(target, server, registration=registration) as route:
        yield route


@contextmanager
def remote_route(target, server, *, registration=None, supervisor=None):
    if (os.environ.get(ENV_DAEMON_URL) or os.environ.get("PASEO_HOST") or os.environ.get(ADE_SEND_ORIGIN_OFF)
            or not AGENT_ID.fullmatch(target) or not SERVER_ID_RE.fullmatch(server)):
        raise ValueError("unverified remote route")
    with Fleet() as fleet:
        if supervisor:
            decision = guard_registered(supervisor, fleet)
            if (decision.action not in ("pass", "redirect") or decision.target != target
                    or decision.server_id != server):
                raise ValueError("supervisor changed")
        elif not registration:
            raise ValueError("no registration")
        expected = _read_bounded_regular(resolve_paseo_home() / "server-id", 128)
        if not expected or expected.strip() != fleet.local_server.encode() or not fleet_target(fleet, target, server):
            raise ValueError("fleet watcher unavailable")
        with fleet.connect(server) as ws:
            snapshot = ws.fetch_agent(target)
            features = ws.server_info.get("features") or {}
            if (ws.server_info.get("serverId") != server or not isinstance(features, dict)
                    or features.get("systemMessageOrigin") is not True
                    or features.get("nonAgentMessageQueueArchiveGuard") is not True
                    or snapshot.get("id") != target or snapshot.get("archivedAt") is not None
                    or snapshot.get("status") not in ("idle", "running")
                    or (registration and registration != fleet_registration())):
                raise ValueError("fleet watcher changed or unavailable")
            yield f"{server}/{target}", ws


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--send", metavar="EXPECTED_WATCHER")
    parser.add_argument("--supervisor")
    args = parser.parse_args()
    try:
        if args.supervisor:
            server, target = (args.send or "").split("/", 1)
            context = remote_route(target, server, supervisor=args.supervisor)
        else:
            context = fallback_route()
        with context as (route, ws):
            if args.send is None:
                print(route)
            else:
                if args.send != route:
                    return 1
                prompt = sys.stdin.read(65537)
                if not prompt or len(prompt.encode("utf-8")) > 65536:
                    return 1
                target = route.rsplit("/", 1)[-1]
                receipt = ws.send_unarchived_notice(target, prompt, origin="ade:supervisor-scan")
                print(json.dumps({"status": receipt.get("deliveryStatus") or "queued"}))
    except (DaemonError, LookupError, OSError, ValueError):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
