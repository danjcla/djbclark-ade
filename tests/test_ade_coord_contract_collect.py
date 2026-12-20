"""Offline tests for retirement contract collection, symlink refusal, mismatch details, and contract doctor checks."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
DRIVER = REPO / "bin" / "ade-coord"
sys.path.insert(0, str(REPO / "bin"))

import ade_coord as coord  # noqa: E402
import ade_coord_handoff as handoff_mod  # noqa: E402

FAKE_PASEO = r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

state_path = Path(os.environ["FAKE_PASEO_STATE"])
state = json.loads(state_path.read_text())
argv = sys.argv[1:]
state.setdefault("calls", []).append(argv)

def save():
    state_path.write_text(json.dumps(state))

if argv == ["daemon", "status", "--json"]:
    statuses = state.get("daemon_statuses") or [state.get("daemon_status")]
    idx = state.get("daemon_idx", 0)
    state["daemon_idx"] = idx + 1
    out = statuses[min(idx, len(statuses) - 1)]
    save()
    if out == "__FAIL__":
        sys.exit(1)
    print(json.dumps(out))
    sys.exit(0)

if argv[:3] == ["agent", "run", "--json"]:
    save()
    if state.get("run_fail"):
        sys.exit(1)
    if "run_output" in state:
        print(json.dumps(state["run_output"]))
        sys.exit(0)
    print(json.dumps({"agentId": state.get("canary_id", "canary-123")}))
    sys.exit(0)

if argv[:2] == ["agent", "inspect"] and argv[-1] == "--json":
    agent_id = argv[2]
    inspections = state.get("inspect_by_agent", {})
    if agent_id in inspections:
        val = inspections[agent_id]
        save()
        if isinstance(val, list):
            pos = state.setdefault("inspect_pos", {}).get(agent_id, 0)
            state["inspect_pos"][agent_id] = pos + 1
            save()
            print(json.dumps(val[min(pos, len(val) - 1)]))
        else:
            print(json.dumps(val))
        sys.exit(0)
    if state.get("archived"):
        out = state.get("post_inspect", {
            "Id": agent_id,
            "Provider": state.get("provider", "codex"),
            "Archived": True,
            "Status": "closed",
            "PendingPermissions": [],
        })
    else:
        seq = state.get("pre_inspects")
        if seq:
            pos = state.get("pre_idx", 0)
            state["pre_idx"] = pos + 1
            out = seq[min(pos, len(seq) - 1)]
        else:
            out = {
                "Id": agent_id,
                "Provider": state.get("provider", "codex"),
                "Archived": False,
                "Status": "idle",
                "PendingPermissions": [],
            }
    save()
    if out == "__FAIL__":
        sys.exit(1)
    print(json.dumps(out))
    sys.exit(0)

if argv[:2] == ["agent", "archive"] and argv[-1] == "--json":
    if state.get("archive_fail"):
        save()
        sys.exit(1)
    state["archived"] = True
    save()
    print(json.dumps({"agentId": argv[2], "status": "archived"}))
    sys.exit(0)

save()
sys.stderr.write(f"unexpected fake paseo argv: {argv}\n")
sys.exit(2)
"""


def _write_fake_paseo(tmp_dir: Path, state: dict) -> tuple[dict, Path]:
    bin_dir = tmp_dir / "fake-bin"
    bin_dir.mkdir(exist_ok=True)
    paseo_path = bin_dir / "paseo"
    paseo_path.write_text(FAKE_PASEO)
    paseo_path.chmod(0o755)
    state_path = tmp_dir / "paseo-state.json"
    state_path.write_text(json.dumps(state))
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "FAKE_PASEO_STATE": str(state_path),
    }
    return env, state_path


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


class _FakeCoordSocket:
    """Minimal AF_UNIX coord.sock so the real CLI can run offline."""

    def __init__(self, state_dir: Path, handler=None):
        self.sock_path = state_dir / "coord.sock"
        self.handler = handler
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.sock_path))
        self.server.listen(4)
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def _serve(self):
        while not self.stop:
            try:
                conn, _ = self.server.accept()
            except OSError:
                break
            with conn:
                raw = conn.recv(65536)
                if self.handler is not None and raw:
                    req = json.loads(raw.decode("utf-8").split("\n", 1)[0])
                    reply = self.handler(req)
                else:
                    reply = {"ok": True, "result": {"stream": "ADE_COORD_V1", "capacity": {"warning": False}}}
                conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))

    def __exit__(self, *exc):
        self.stop = True
        try:
            self.server.close()
        finally:
            self.thread.join(timeout=2)


class ContractCollectCliTests(unittest.TestCase):
    def _run_cli(self, args: list[str], env: dict, stdin: str = "") -> tuple[int, dict, str]:
        proc = subprocess.run(
            [sys.executable, "-I", str(DRIVER), *args],
            input=stdin,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        return proc.returncode, json.loads(proc.stdout), proc.stderr

    def test_happy_path_collect_writes_proof_backup_and_manifest_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            manifest = root / "generation.json"
            original = {
                "generation": "g1",
                "reconciled": True,
                "custom_field": "keep-me",
                "retirement_contracts": [
                    {"provider": "claude", "daemon_version": "0.14.0", "server": "srv_1", "verified": True},
                ],
            }
            orig_bytes = json.dumps(original, indent=2).encode("utf-8")
            manifest.write_bytes(orig_bytes)
            manifest.chmod(0o644)

            env, state_path = _write_fake_paseo(root, {
                "daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1", "hostname": "h1"},
                "provider": "codex",
                "canary_id": "canary-codex-1",
            })
            rc, payload, stderr = self._run_cli(
                ["contract", "collect", "--provider", "codex", "--server", "srv_1", "--manifest", str(manifest)],
                env,
            )
            self.assertEqual(rc, 0, f"{payload} {stderr}")
            self.assertTrue(payload["ok"])
            res = payload["result"]
            self.assertEqual(res["status"], "collected")
            self.assertTrue(res["manifest_updated"])
            self.assertEqual(res["canary_agent"], "canary-codex-1")

            proof_path = Path(res["proof_path"])
            backup_path = Path(res["backup_path"])
            self.assertEqual(proof_path.parent, manifest.parent)
            self.assertEqual(backup_path, root / "generation.json.bak")
            self.assertEqual(_mode(proof_path), 0o600)
            self.assertEqual(_mode(backup_path), 0o600)
            self.assertEqual(_mode(manifest), 0o600)
            self.assertEqual(backup_path.read_bytes(), orig_bytes)

            updated = json.loads(manifest.read_text())
            self.assertEqual(updated["custom_field"], "keep-me")
            expected = {"provider": "codex", "daemon_version": "0.21.1", "server": "srv_1", "verified": True}
            self.assertEqual(updated["retirement_contracts"], [*original["retirement_contracts"], expected])

            proof = json.loads(proof_path.read_text())
            self.assertEqual(proof["contract"], expected)
            self.assertEqual(proof["canary_agent"], "canary-codex-1")
            self.assertEqual(proof["post_archive_inspect"]["Archived"], True)
            self.assertEqual(proof["post_archive_inspect"]["Status"], "closed")

            calls = json.loads(state_path.read_text())["calls"]
            self.assertEqual(calls[0], ["daemon", "status", "--json"])
            self.assertEqual(calls[1][:3], ["agent", "run", "--json"])
            self.assertEqual(calls[2], ["agent", "inspect", "canary-codex-1", "--json"])
            self.assertEqual(calls[3], ["agent", "archive", "canary-codex-1", "--json"])
            self.assertEqual(calls[4], ["agent", "inspect", "canary-codex-1", "--json"])
            self.assertEqual(calls[5], ["daemon", "status", "--json"])

    def test_custom_proof_dir_dict_manifest_and_idempotent_rerun(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            manifest = root / "generation.json"
            proof_dir = root / "proofs"
            orig_bytes = json.dumps({
                "generation": "g1",
                "reconciled": True,
                "retirement_contracts": {
                    "claude": {"daemon_version": "0.14.0", "server": "srv_1", "verified": True},
                },
            }).encode("utf-8")
            manifest.write_bytes(orig_bytes)

            env, _ = _write_fake_paseo(root, {
                "daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"},
                "provider": "pi",
            })
            rc, payload, _ = self._run_cli(
                ["contract", "collect", "--provider", "pi", "--manifest", str(manifest), "--proof-dir", str(proof_dir)],
                env,
            )
            self.assertEqual(rc, 0, payload)
            self.assertEqual(Path(payload["result"]["proof_path"]).parent, proof_dir)
            self.assertEqual(_mode(Path(payload["result"]["proof_path"])), 0o600)
            self.assertEqual(Path(payload["result"]["backup_path"]).read_bytes(), orig_bytes)
            updated = json.loads(manifest.read_text())
            self.assertEqual(updated["retirement_contracts"], [
                {"provider": "claude", "daemon_version": "0.14.0", "server": "srv_1", "verified": True},
                {"provider": "pi", "daemon_version": "0.21.1", "server": "srv_1", "verified": True},
            ])

            # Re-running when already verified preserves manifest byte-for-byte without duplicating.
            after_first = manifest.read_bytes()
            env2, _ = _write_fake_paseo(root, {
                "daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"},
                "provider": "pi",
            })
            rc2, payload2, _ = self._run_cli(
                ["contract", "collect", "--provider", "pi", "--manifest", str(manifest), "--proof-dir", str(proof_dir)],
                env2,
            )
            self.assertEqual(rc2, 0, payload2)
            self.assertEqual(payload2["result"]["status"], "already-present")
            self.assertFalse(payload2["result"]["manifest_updated"])
            self.assertEqual(manifest.read_bytes(), after_first)

    def test_replaces_unverified_matching_entry_in_place(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            manifest = root / "generation.json"
            orig = {
                "generation": "g1",
                "reconciled": True,
                "retirement_contracts": [
                    {"provider": "codex", "daemon_version": "0.21.1", "server": "srv_1", "verified": False},
                ],
            }
            orig_bytes = json.dumps(orig).encode("utf-8")
            manifest.write_bytes(orig_bytes)
            env, _ = _write_fake_paseo(root, {
                "daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"},
                "provider": "codex",
            })
            rc, payload, _ = self._run_cli(
                ["contract", "collect", "--provider", "codex", "--manifest", str(manifest)],
                env,
            )
            self.assertEqual(rc, 0, payload)
            self.assertEqual(payload["result"]["status"], "collected")
            self.assertEqual(Path(payload["result"]["backup_path"]).read_bytes(), orig_bytes)
            updated = json.loads(manifest.read_text())
            self.assertEqual(updated["retirement_contracts"], [
                {"provider": "codex", "daemon_version": "0.21.1", "server": "srv_1", "verified": True},
            ])

    def test_dry_run_makes_no_writes_and_does_not_launch_canary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            manifest = root / "generation.json"
            orig_bytes = json.dumps({"generation": "g1", "reconciled": True, "retirement_contracts": []}).encode("utf-8")
            manifest.write_bytes(orig_bytes)
            proof_dir = root / "new-proofs"
            env, state_path = _write_fake_paseo(root, {
                "daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"},
                "provider": "codex",
            })
            rc, payload, _ = self._run_cli(
                [
                    "contract", "collect", "--provider", "codex", "--server", "srv_1",
                    "--manifest", str(manifest), "--proof-dir", str(proof_dir), "--dry-run",
                ],
                env,
            )
            self.assertEqual(rc, 0, payload)
            self.assertEqual(payload["result"]["status"], "dry-run")
            self.assertTrue(payload["result"]["would_launch_canary"])
            self.assertFalse(payload["result"]["already_present"])
            self.assertEqual(manifest.read_bytes(), orig_bytes)
            self.assertFalse((root / "generation.json.bak").exists())
            self.assertFalse(proof_dir.exists())
            calls = json.loads(state_path.read_text())["calls"]
            self.assertEqual(calls, [["daemon", "status", "--json"]])

    def test_failures_and_incomplete_readback_never_mutate_manifest(self):
        cases = [
            ("incomplete_status", {"daemon_status": {"serverId": "srv_1", "note": "timeout"}}, "DAEMON_STATUS_UNAVAILABLE"),
            ("server_mismatch", {"daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_other"}}, "DAEMON_SERVER_MISMATCH"),
            ("run_fail", {"daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"}, "run_fail": True}, "NATIVE_RETIREMENT_UNKNOWN"),
            ("run_no_agent", {"daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"}, "run_output": {}}, "CANARY_LAUNCH_FAILED"),
            ("archive_fail", {"daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"}, "archive_fail": True}, "NATIVE_RETIREMENT_UNKNOWN"),
            ("not_closed", {
                "daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"},
                "post_inspect": {"Provider": "codex", "Archived": True, "Status": "idle"},
            }, "CANARY_RETIREMENT_NOT_VERIFIED"),
            ("not_archived", {
                "daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"},
                "post_inspect": {"Provider": "codex", "Archived": False, "Status": "closed"},
            }, "CANARY_RETIREMENT_NOT_VERIFIED"),
            ("wrong_provider", {
                "daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"},
                "post_inspect": {"Provider": "claude", "Archived": True, "Status": "closed"},
            }, "CANARY_RETIREMENT_NOT_VERIFIED"),
            ("daemon_changed", {
                "daemon_statuses": [
                    {"daemonVersion": "0.21.1", "serverId": "srv_1"},
                    {"daemonVersion": "0.22.0", "serverId": "srv_1"},
                ],
            }, "DAEMON_CHANGED_DURING_CANARY"),
        ]
        for label, extra, expected_code in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                manifest = root / "generation.json"
                orig_bytes = json.dumps({"generation": "g1", "reconciled": True, "retirement_contracts": []}).encode("utf-8")
                manifest.write_bytes(orig_bytes)
                state = {"provider": "codex", **extra}
                # Test incomplete status fast via direct call with sleep=lambda _: None.
                if label == "incomplete_status":
                    bad_status = extra["daemon_status"]
                    with self.assertRaises(coord.CoordinationError) as ctx:
                        handoff_mod.collect_contract(
                            "codex",
                            server="srv_1",
                            manifest_path=str(manifest),
                            native_call=lambda *a, _bad=bad_status: _bad,
                            sleep=lambda _s: None,
                        )
                    self.assertEqual(str(ctx.exception), expected_code)
                else:
                    env, _ = _write_fake_paseo(root, state)
                    rc, payload, _ = self._run_cli(
                        ["contract", "collect", "--provider", "codex", "--server", "srv_1", "--manifest", str(manifest)],
                        env,
                    )
                    self.assertEqual(rc, 1, payload)
                    self.assertFalse(payload["ok"])
                    self.assertIn(expected_code, payload["error"]["code"])
                self.assertEqual(manifest.read_bytes(), orig_bytes)
                self.assertFalse((root / "generation.json.bak").exists())
                self.assertEqual(list(root.glob("retirement-contract-*.json")), [])

    def test_symlink_refusal_on_manifest_backup_proof_and_dirs(self):
        cases = ("manifest", "backup_live", "backup_dangling", "proof_live", "proof_dangling", "proof_dir", "manifest_dir", "missing_proof_dir_parent")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                real_dir = root / "real"
                real_dir.mkdir()
                decoy = root / "decoy.json"
                decoy.write_text('{"decoy": true}')
                manifest = real_dir / "generation.json"
                orig_bytes = json.dumps({"generation": "g1", "reconciled": True, "retirement_contracts": []}).encode("utf-8")
                proof_dir = None

                if case == "manifest":
                    real_manifest = root / "real-manifest.json"
                    real_manifest.write_bytes(orig_bytes)
                    manifest.symlink_to(real_manifest)
                else:
                    manifest.write_bytes(orig_bytes)
                if case == "backup_live":
                    (real_dir / "generation.json.bak").symlink_to(decoy)
                elif case == "backup_dangling":
                    (real_dir / "generation.json.bak").symlink_to(root / "nonexistent")
                elif case == "proof_live":
                    (real_dir / "retirement-contract-codex-srv_1-0.21.1.json").symlink_to(decoy)
                elif case == "proof_dangling":
                    (real_dir / "retirement-contract-codex-srv_1-0.21.1.json").symlink_to(root / "nonexistent")
                elif case == "proof_dir":
                    real_proofs = root / "real-proofs"
                    real_proofs.mkdir()
                    proof_dir = root / "proofs-link"
                    proof_dir.symlink_to(real_proofs, target_is_directory=True)
                elif case == "manifest_dir":
                    link_dir = root / "dir-link"
                    link_dir.symlink_to(real_dir, target_is_directory=True)
                    manifest = link_dir / "generation.json"
                elif case == "missing_proof_dir_parent":
                    real_parent = root / "real-parent"
                    real_parent.mkdir()
                    link_parent = root / "parent-link"
                    link_parent.symlink_to(real_parent, target_is_directory=True)
                    proof_dir = link_parent / "child"

                env, state_path = _write_fake_paseo(root, {
                    "daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"},
                    "provider": "codex",
                })
                args = ["contract", "collect", "--provider", "codex", "--server", "srv_1", "--manifest", str(manifest)]
                if proof_dir is not None:
                    args += ["--proof-dir", str(proof_dir)]
                rc, payload, _ = self._run_cli(args, env)
                self.assertEqual(rc, 1, payload)
                self.assertEqual(payload["error"]["code"], "SYMLINK_REFUSED")
                self.assertEqual(decoy.read_text(), '{"decoy": true}')
                calls = json.loads(state_path.read_text()).get("calls", [])
                self.assertFalse(any(c[:2] == ["agent", "run"] for c in calls))

    def test_contract_check_and_doctor_check_flag_missing_pairs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            manifest = root / "generation.json"
            manifest.write_text(json.dumps({
                "generation": "g1",
                "reconciled": True,
                "retirement_contracts": [
                    {"provider": "claude", "daemon_version": "0.21.1", "server": "srv_1", "verified": True},
                    {"provider": "codex", "daemon_version": "0.14.0", "server": "srv_1", "verified": True},
                    {"provider": "pi", "daemon_version": "0.21.1", "server": "srv_1", "verified": False},
                ],
            }))
            cfg_path = root / "coord.json"
            cfg_path.write_text(json.dumps({
                "generation": "g1",
                "generation_manifest": str(manifest),
                "state_dir": str(state_dir),
                "identity": {"host": "h1", "server": "srv_1"},
                "roles": {
                    "role_ok": {
                        "runtime": {
                            "owner": {"host": "h1", "server": "srv_1", "agent": "a_ok"},
                            "close_contract": {"provider": "claude", "daemon_version": "0.21.1", "server": "srv_1", "verified": True},
                        },
                    },
                    "role_stale_ver": {
                        "runtime": {
                            "owner": {"host": "h1", "server": "srv_1", "agent": "a_codex"},
                            "close_contract": {"provider": "codex", "daemon_version": "0.14.0", "server": "srv_1", "verified": True},
                        },
                    },
                    "role_unverified_pi": {
                        "runtime": {
                            "owner": {"host": "h1", "server": "srv_1", "agent": "a_pi"},
                        },
                    },
                    "role_remote": {
                        "runtime": {
                            "owner": {"host": "h2", "server": "srv_remote", "agent": "a_rem"},
                        },
                    },
                    "role_retired": {
                        "state": "retired",
                        "runtime": {
                            "owner": {"host": "h1", "server": "srv_1", "agent": "a_old"},
                        },
                    },
                },
                "claims": {},
                "aliases": {},
                "assignments": {},
            }))
            marker = root / "enrollment.json"
            marker.write_text(json.dumps({"config": str(cfg_path)}))
            env, _ = _write_fake_paseo(root, {
                "daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"},
                "inspect_by_agent": {
                    "a_pi": {"Id": "a_pi", "Provider": "pi", "Archived": False, "Status": "idle"},
                },
            })
            env.update({
                "ADE_COORD_CONFIG": str(cfg_path),
                "ADE_COORD_ENROLLMENT_MARKER": str(marker),
            })

            rc, payload, stderr = self._run_cli(["contract", "check"], env)
            self.assertEqual(rc, 0, f"{payload} {stderr}")
            report = payload["result"]
            self.assertFalse(report["ok"])
            self.assertEqual(report["daemon_version"], "0.21.1")
            self.assertEqual(
                [(r["role_id"], r["provider"], r["daemon_version"], r["server"]) for r in report["missing"]],
                [
                    ("role_stale_ver", "codex", "0.21.1", "srv_1"),
                    ("role_unverified_pi", "pi", "0.21.1", "srv_1"),
                ],
            )
            statuses = {r["role_id"]: r["status"] for r in report["rows"]}
            self.assertEqual(statuses, {
                "role_ok": "ok",
                "role_stale_ver": "missing",
                "role_unverified_pi": "missing",
                "role_remote": "skipped",
                "role_retired": "skipped",
            })

            # Real `ade-coord doctor check` over a fake coord.sock attaches retirement_contracts.
            with _FakeCoordSocket(state_dir):
                rc2, payload2, stderr2 = self._run_cli(["doctor", "check"], env, stdin="{}")
            self.assertEqual(rc2, 0, f"{payload2} {stderr2}")
            doc_contracts = payload2["result"]["retirement_contracts"]
            self.assertFalse(doc_contracts["ok"])
            self.assertEqual([r["role_id"] for r in doc_contracts["missing"]], ["role_stale_ver", "role_unverified_pi"])

    def test_contract_check_reports_unavailable_daemon_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            manifest = root / "generation.json"
            manifest.write_text(json.dumps({"generation": "g1", "reconciled": True, "retirement_contracts": []}))
            cfg = {
                "generation": "g1",
                "generation_manifest": str(manifest),
                "identity": {"host": "h1", "server": "srv_1"},
                "roles": {
                    "pilot": {"runtime": {"close_contract": {"provider": "codex", "daemon_version": "0.14.0", "server": "srv_1"}}},
                },
            }
            report = handoff_mod.check_retirement_contracts(
                cfg=cfg,
                native_call=lambda *a: {"serverId": "srv_1", "note": "timeout"},
                sleep=lambda _s: None,
            )
            self.assertFalse(report["ok"])
            self.assertEqual(report["daemon_status_error"], "DAEMON_STATUS_UNAVAILABLE")
            self.assertEqual(report["unknown"][0]["reason"], "daemon_status_unavailable")

    def test_mismatch_refusal_names_triple_in_handoff_and_cli_error_json(self):
        err = handoff_mod.ContractMismatchError(provider="codex", daemon_version="0.21.1", server="srv_1")
        self.assertEqual(err.code, "RUNNING_DAEMON_CONTRACT_MISMATCH")
        for token in ("codex", "0.21.1", "srv_1"):
            self.assertIn(token, str(err))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            manifest = root / "generation.json"
            manifest.write_text(json.dumps({
                "generation": "g1",
                "reconciled": True,
                "retirement_contracts": [
                    {"provider": "codex", "daemon_version": "0.14.0", "server": "srv_1", "verified": True},
                ],
            }))
            cfg = {
                "generation": "g1",
                "generation_manifest": str(manifest),
                "state_dir": str(state_dir),
                "identity": {"host": "h1", "server": "srv_1"},
                "roles": {
                    "pilot": {
                        "controller": True,
                        "controlled_pilot": True,
                        "resource_free": True,
                        "successors": [{"host": "h1", "server": "srv_1", "agent": "a_succ"}],
                        "runtime": {
                            "owner": {"host": "h1", "server": "srv_1", "agent": "a_pred"},
                            "ownership_epoch": 1,
                            "processes": [],
                            "close_contract": {"provider": "codex", "daemon_version": "0.14.0", "server": "srv_1", "verified": True},
                        },
                    },
                },
                "claims": {},
                "aliases": {"a_pred": "pilot"},
                "assignments": {},
            }
            chk = root / "chk.md"
            chk.write_bytes(b"# chk\n")
            role = {
                "revision": 1,
                "record": {
                    "role_id": "pilot",
                    "generation": "g1",
                    "owner": {"host": "h1", "server": "srv_1", "agent": "a_pred"},
                    "ownership_epoch": 1,
                    "state": "active",
                    "bindings": [],
                    "successors": [{"host": "h1", "server": "srv_1", "agent": "a_succ"}],
                },
            }
            with patch.object(handoff_mod.time, "sleep", lambda _s: None):
                with self.assertRaises(coord.CoordinationError) as ctx:
                    handoff_mod.transfer(
                        {
                            "role_id": "pilot",
                            "next_owner": {"host": "h1", "server": "srv_1", "agent": "a_succ"},
                            "attempt_id": "att-mismatch",
                            "checkpoint_path": str(chk),
                        },
                        cfg=cfg,
                        native_call=lambda *a: {"daemonVersion": "0.21.1", "serverId": "srv_1"},
                        protocol=lambda *a, **kw: role,
                    )
            self.assertEqual(getattr(ctx.exception, "code", None), "RUNNING_DAEMON_CONTRACT_MISMATCH")
            self.assertEqual(ctx.exception.missing, {"provider": "codex", "daemon_version": "0.21.1", "server": "srv_1"})
            for token in ("codex", "0.21.1", "srv_1"):
                self.assertIn(token, str(ctx.exception))

            cli_state = root / "cli-state"
            cli_state.mkdir(mode=0o700)
            cfg_cli = {**cfg, "state_dir": str(cli_state)}
            cfg_path = root / "coord.json"
            cfg_path.write_text(json.dumps(cfg_cli))
            marker = root / "enrollment.json"
            marker.write_text(json.dumps({"config": str(cfg_path)}))
            env, _ = _write_fake_paseo(root, {
                "daemon_status": {"daemonVersion": "0.21.1", "serverId": "srv_1"},
            })
            env.update({"ADE_COORD_CONFIG": str(cfg_path), "ADE_COORD_ENROLLMENT_MARKER": str(marker)})
            with _FakeCoordSocket(cli_state, handler=lambda _req: {"ok": True, "result": role}):
                rc, payload, stderr = self._run_cli(
                    ["handoff", "transfer"],
                    env,
                    stdin=json.dumps({
                        "role_id": "pilot",
                        "next_owner": {"host": "h1", "server": "srv_1", "agent": "a_succ"},
                        "attempt_id": "att-mismatch-cli",
                        "checkpoint_path": str(chk),
                    }),
                )
            self.assertEqual(rc, 1, f"{payload} {stderr}")
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error"]["code"], "RUNNING_DAEMON_CONTRACT_MISMATCH")
            self.assertEqual(
                payload["error"]["missing"],
                {"provider": "codex", "daemon_version": "0.21.1", "server": "srv_1"},
            )
            for token in ("codex", "0.21.1", "srv_1"):
                self.assertIn(token, payload["error"]["message"])


if __name__ == "__main__":
    unittest.main()
