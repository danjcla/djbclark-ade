"""Unit and adversarial tests for hardened .github/scripts/ade_pytest_shadow_collect.py."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / ".github/scripts/ade_pytest_shadow_collect.py"
SPEC = importlib.util.spec_from_file_location("ade_pytest_shadow_collect_test", SCRIPT)
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class FileIOAndJSONGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_python310_ast_parse(self):
        for source in (SCRIPT, Path(__file__)):
            ast.parse(source.read_text(encoding="utf-8"), feature_version=(3, 10))

    def test_read_json_file_accepts_regular_single_link(self):
        path = self.dir / "ok.json"
        path.write_text('{"a": 1, "b": "x"}', encoding="utf-8")
        self.assertEqual(mod.read_json_file(path), {"a": 1, "b": "x"})

    def test_read_json_file_rejects_symlink(self):
        target = self.dir / "real.json"
        target.write_text('{"a": 1}', encoding="utf-8")
        link = self.dir / "link.json"
        link.symlink_to(target)
        with self.assertRaises(OSError):
            mod.read_json_file(link)

    def test_read_json_file_rejects_symlink_parent(self):
        sub = self.dir / "real_dir"
        sub.mkdir()
        (sub / "ok.json").write_text('{"a": 1}', encoding="utf-8")
        link_dir = self.dir / "link_dir"
        link_dir.symlink_to(sub)
        with self.assertRaises(OSError):
            mod.read_json_file(link_dir / "ok.json")

    def test_read_json_file_rejects_hardlink(self):
        orig = self.dir / "orig.json"
        orig.write_text('{"a": 1}', encoding="utf-8")
        alias = self.dir / "alias.json"
        os.link(orig, alias)
        with self.assertRaisesRegex(ValueError, "unreadable-input"):
            mod.read_json_file(orig)

    def test_read_json_file_rejects_directory(self):
        sub = self.dir / "subdir"
        sub.mkdir()
        with self.assertRaisesRegex(ValueError, "unreadable-input"):
            mod.read_json_file(sub)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX mkfifo required")
    def test_read_json_file_rejects_fifo_without_blocking(self):
        fifo = self.dir / "pipe.json"
        os.mkfifo(fifo)
        t0 = time.monotonic()
        with self.assertRaisesRegex(ValueError, "unreadable-input"):
            mod.read_json_file(fifo)
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_read_json_file_rejects_oversized_input(self):
        path = self.dir / "big.json"
        path.write_bytes(b" " * 128 + b"{}")
        with self.assertRaisesRegex(ValueError, "oversized-input"):
            mod.read_json_file(path, max_bytes=64)

    def test_identity_cap_and_shared_strict_parser(self):
        path = self.dir / "identity.json"
        for payload in (
            b'{"k": 1, "k": 2}',
            b'{"x": NaN}',
            b'{"x": 1e9999}',
            b"[" * (mod.evidence.MAX_JSON_DEPTH + 1) + b"]" * (mod.evidence.MAX_JSON_DEPTH + 1),
            b'{"n": ' + b"1" * (mod.evidence.MAX_INT_DIGITS + 1) + b"}",
            br'{"s": "\uD800"}',
            b'{"s": "\xff"}',
        ):
            with self.subTest(payload=payload):
                path.write_bytes(payload)
                with self.assertRaises(ValueError):
                    mod.read_json_file(path, max_bytes=mod.MAX_IDENTITY_BYTES)
        path.write_bytes(b"{}" + b" " * (mod.MAX_IDENTITY_BYTES - 2))
        self.assertEqual(mod.read_json_file(path, max_bytes=mod.MAX_IDENTITY_BYTES), {})
        with path.open("ab") as stream:
            stream.write(b" ")
        with self.assertRaisesRegex(ValueError, "oversized-input"):
            mod.read_json_file(path, max_bytes=mod.MAX_IDENTITY_BYTES)

    def test_identity_cap_applies_when_reported_size_is_stale(self):
        path = self.dir / "identity.json"
        path.write_bytes(b"{}" + b" " * 64)
        stale_size = mock.Mock(st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_size=2)
        with mock.patch.object(mod.evidence.os, "fstat", return_value=stale_size):
            with self.assertRaisesRegex(ValueError, "oversized-input"):
                mod.read_json_file(path, max_bytes=64)

    def test_publish_once_atomic_0600_no_overwrite_and_cleanup(self):
        dst = self.dir / "out.json"
        mod.publish_once(dst, {"ok": True})
        self.assertEqual(json.loads(dst.read_text(encoding="utf-8")), {"ok": True})
        st = os.lstat(dst)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        self.assertEqual(st.st_nlink, 1)
        self.assertEqual(list(self.dir.glob(".ade-shadow-*")), [])

        # Existing destination must never be replaced.
        with self.assertRaises(FileExistsError):
            mod.publish_once(dst, {"ok": False})
        self.assertEqual(json.loads(dst.read_text(encoding="utf-8")), {"ok": True})
        self.assertEqual(list(self.dir.glob(".ade-shadow-*")), [])

        # Non-finite values rejected before writing.
        nan_dst = self.dir / "nan.json"
        with self.assertRaises(ValueError):
            mod.publish_once(nan_dst, {"x": float("nan")})
        self.assertFalse(nan_dst.exists())

    def test_atomic_write_bytes_replace_and_guards(self):
        dst = self.dir / "rep.json"
        mod._atomic_write_bytes(dst, b'{"v":1}', replace=True)
        mod._atomic_write_bytes(dst, b'{"v":2}', replace=True)
        self.assertEqual(dst.read_bytes(), b'{"v":2}')
        self.assertEqual(stat.S_IMODE(os.lstat(dst).st_mode), 0o600)
        self.assertEqual(list(self.dir.glob(".ade-shadow-*")), [])

        # Symlink destination refused on replace
        target = self.dir / "target.json"
        target.write_bytes(b"keep")
        sym = self.dir / "sym.json"
        sym.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "not-regular-file"):
            mod._atomic_write_bytes(sym, b"bad", replace=True)
        self.assertEqual(target.read_bytes(), b"keep")

        # Hardlink destination refused on replace
        hl = self.dir / "hl.json"
        os.link(target, hl)
        with self.assertRaisesRegex(ValueError, "hardlink-refused"):
            mod._atomic_write_bytes(hl, b"bad", replace=True)

        # Oversized record in publish_once is a silent no-op (existing contract).
        oversized = self.dir / "huge.json"
        mod.publish_once(oversized, {"pad": "a" * (mod.evidence.MAX_INPUT + 10)})
        self.assertFalse(oversized.exists())

    def test_path_and_home_limits(self):
        self.assertEqual(mod.MAX_HOME_LEN, 4096)
        env = mod._scrubbed_git_env({
            "PATH": "relative/dir:/usr/bin:/bin",
            "HOME": "/" + "a" * (mod.MAX_HOME_LEN + 1),
            "ADE_SHADOW_IDENTITY": "/tmp/x",
            "GIT_DIR": "/tmp/evil",
            "PYTHONPATH": "/tmp/evil",
            "UNRELATED_SETTING": "not passed to child",
        })
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertNotIn("HOME", env)
        self.assertNotIn("ADE_SHADOW_IDENTITY", env)
        self.assertNotIn("GIT_DIR", env)
        self.assertNotIn("PYTHONPATH", env)
        self.assertNotIn("UNRELATED_SETTING", env)
        self.assertEqual(env["GIT_OPTIONAL_LOCKS"], "0")
        self.assertEqual(env["GIT_NO_REPLACE_OBJECTS"], "1")


class SubprocessGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_run_bounded_arg_and_timeout_validation(self):
        for bad_argv in ([], ["git", "ok\x00bad"], [123], "git status"):
            with self.subTest(bad_argv=bad_argv):
                with self.assertRaisesRegex(ValueError, "invalid-argv"):
                    mod._run_bounded(bad_argv, cwd=self.dir)
        for bad_to in (0, -1, True, float("nan"), float("inf"), 999.0):
            with self.subTest(bad_to=bad_to):
                with self.assertRaisesRegex(ValueError, "invalid-timeout"):
                    mod._run_bounded(["true"], cwd=self.dir, timeout=bad_to)
        sym_dir = self.dir / "symdir"
        sym_dir.symlink_to(self.dir)
        with self.assertRaisesRegex(ValueError, "invalid-cwd"):
            mod._run_bounded(["true"], cwd=sym_dir)

    def test_failed_child_does_not_return_argv_or_output(self):
        payload = "untrusted child diagnostic"
        py_code = (
            f"import sys; print({payload!r}); "
            f"print({payload!r}, file=sys.stderr); sys.exit(3)"
        )
        with self.assertRaises(subprocess.CalledProcessError) as ctx:
            mod._run_bounded([sys.executable, "-c", py_code], cwd=self.dir, timeout=5.0)
        self.assertEqual(ctx.exception.returncode, 3)
        self.assertIsNone(ctx.exception.output)
        self.assertIsNone(ctx.exception.stderr)
        self.assertNotIn(payload, str(ctx.exception))

    def test_timeout_reaps_descendant_after_leader_exits(self):
        armed = self.dir / "armed"
        survived = self.dir / "survived"
        descendant = (
            "import signal, time; from pathlib import Path; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            f"Path({str(armed)!r}).touch(); time.sleep(1.2); "
            f"Path({str(survived)!r}).touch()"
        )
        launcher = f"import subprocess, sys; subprocess.Popen([sys.executable, '-c', {descendant!r}])"
        with self.assertRaises(subprocess.TimeoutExpired) as ctx:
            mod._run_bounded([sys.executable, "-c", launcher], cwd=self.dir, timeout=0.6)
        self.assertTrue(armed.exists(), "descendant never started")
        self.assertIsNone(ctx.exception.output)
        self.assertIsNone(ctx.exception.stderr)
        self.assertNotIn(str(armed), str(ctx.exception))
        time.sleep(0.8)
        self.assertFalse(survived.exists(), "descendant survived the group timeout")

    def test_group_kill_uses_new_session_pid_after_leader_exits(self):
        child = mock.Mock(pid=424242)
        child.poll.return_value = 0
        with mock.patch.object(mod.os, "killpg") as killpg, mock.patch.object(mod.time, "sleep"):
            mod._kill_process_group(child)
        self.assertEqual(killpg.call_args_list, [
            mock.call(child.pid, signal.SIGTERM),
            mock.call(child.pid, signal.SIGKILL),
        ])
        child.wait.assert_called_once()

    def test_group_kill_refuses_current_process_group(self):
        child = mock.Mock(pid=os.getpgrp())
        child.poll.return_value = None
        with mock.patch.object(mod.os, "killpg") as killpg:
            mod._kill_process_group(child)
        killpg.assert_not_called()
        child.kill.assert_called_once()
        child.wait.assert_called_once()

    def test_selector_setup_failure_reaps_child_and_closes_stdout(self):
        child = mock.Mock(pid=424242)
        with mock.patch.object(mod.subprocess, "Popen", return_value=child), \
             mock.patch.object(mod.selectors, "DefaultSelector", side_effect=OSError("selector")), \
             mock.patch.object(mod, "_kill_process_group") as reap:
            with self.assertRaisesRegex(OSError, "selector"):
                mod._run_bounded(["git"], cwd=self.dir)
        reap.assert_called_once_with(child)
        child.stdout.close.assert_called_once()

    def test_run_bounded_enforces_stdout_cap(self):
        with self.assertRaisesRegex(ValueError, "command-output-limit"):
            mod._run_bounded(
                [sys.executable, "-c", "import sys; sys.stdout.write('x' * 10000)"],
                cwd=self.dir,
                timeout=5.0,
                max_stdout=128,
            )

    def test_checked_head_rejects_non_sha_output(self):
        with mock.patch.object(mod, "_run_bounded", return_value="not-a-sha\n"):
            with self.assertRaisesRegex(ValueError, "invalid-head-sha"):
                mod.checked_head(self.dir)

    def test_terminal_and_configure_guards(self):
        self.assertIsNone(mod.terminal("not-a-dict"))
        self.assertIsNone(mod.terminal({"setup": "weird", "teardown": "passed"}))
        cfg = mock.Mock()
        with mock.patch.dict(os.environ, {
            "ADE_SHADOW_IDENTITY": "relative/id.json",
            "ADE_SHADOW_OUTCOME": str(self.dir / "out.json"),
        }, clear=False), mock.patch.object(mod, "full_invocation", return_value=True):
            mod.pytest_configure(cfg)
        cfg.pluginmanager.register.assert_not_called()

        session = mock.Mock()
        session.exitstatus = True
        collector = mod.Collector({"tested_sha": "1" * 40}, self.dir / "bool.json")
        gen = collector.pytest_sessionfinish(session)
        next(gen)
        with self.assertRaises(StopIteration):
            next(gen)
        self.assertFalse((self.dir / "bool.json").exists())
