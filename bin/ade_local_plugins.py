"""Observe directory plugins and reconcile the single local ADE canary."""

import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCHEME = "ade-plugin-deploy-v1"
CANARY = "ade-window-name"
DIGEST = re.compile(r"[0-9a-f]{64}")
ORIGINS = {f"{prefix}github.com{sep}{owner}/djbclark-ade{suffix}"
           for prefix, sep in (("https://", "/"), ("ssh://git@", "/"), ("git@", ":"))
           for owner in ("frdminc", "djbclark") for suffix in ("", ".git")}
INPUTS = {
    CANARY: ("bin/ade_ws_autoname.py", "bin/ade_ws_names.py"),
    "ade-claim": ("bin/ade_claims.py", "bin/ade-git-guard", "libexec/agent-bin/git", "libexec/git-hooks"),
    "ade-codex-plan": (),
    "ade-coord": ("bin/ade-coord", "bin/ade_coord_controller.py", "bin/ade_coord_flock_exec.py",
                  "bin/ade_coord_wake_once.py", "lib/ade-coord", "libexec/agent-bin/paseo",
                  "libexec/agent-bin/git", "bin/ade-git-guard", "bin/ade_claims.py", "libexec/git-hooks",
                  "docs/nats-coordination.md"),
    "ade-retired-guard": (),
    "ade-yolo": (),
}
EXCLUDED_DIRS = {".cache", "__pycache__", "test", "tests", "docs"}
KNOWN_LINKS = {"libexec/agent-bin/git": "../../bin/ade-git-guard"}
REQUIRED_HOOKS = {"agent.create.after", "agent.turn.after", "agent.open.before"}


class Unverified(Exception):
    """Evidence needed for a safe observation or mutation is missing."""


def is_digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def excluded(relative):
    # All other plugin directory files are candidates, including bundles and ignored files.
    path = Path(relative)
    return (any(part in EXCLUDED_DIRS for part in path.parts)
            or path.name in {".DS_Store", ".gitignore", "README.md", "DELIVERY.md"}
            or path.name.endswith((".test.mjs", ".test.js", ".test.ts")))


def git_bytes(repo, env, *args):
    proc = subprocess.run(["git", "-C", str(repo), *args], env=env, timeout=15, capture_output=True, check=False)
    if proc.returncode:
        raise Unverified("Git snapshot unavailable")
    return proc.stdout


def walk_inputs(path, relative=""):
    entry = path.lstat()
    if not stat.S_ISDIR(entry.st_mode):
        yield path
        return
    for child in sorted(path.iterdir()):
        name = f"{relative}/{child.name}" if relative else child.name
        if not excluded(name):
            yield from walk_inputs(child, name)


def read_input(path, entry):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        actual = os.fstat(file.fileno())
        if (not stat.S_ISREG(actual.st_mode)
                or (actual.st_dev, actual.st_ino, actual.st_mode) != (entry.st_dev, entry.st_ino, entry.st_mode)):
            raise Unverified("deploy input changed during the scan")
        return file.read()


def fingerprint(repo, env, plugin_id, revision):
    source = f"plugins/{plugin_id}"
    manifest = f"{source}/paseo-plugin.json"
    scopes = (source, *INPUTS[plugin_id])
    # ls-tree records committed modes and blobs. Walking separately includes untracked
    # and ignored files even when git status or index stat caching would hide them.
    tree = git_bytes(repo, env, "ls-tree", "-rz", revision, "--", *scopes)
    committed = {}
    for entry in tree.split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid = meta.decode("ascii").split()
        rel = os.fsdecode(name)
        scope = next(scope for scope in scopes if rel == scope or rel.startswith(f"{scope}/"))
        if scope != rel and excluded(rel.removeprefix(f"{scope}/")):
            continue
        if kind != "blob":
            raise Unverified("an input is a nested Git checkout")
        committed[rel] = mode, oid
    if manifest not in committed:
        raise Unverified("plugin manifest is absent from the committed input set")

    found = {}
    for scope in scopes:
        root = repo / scope
        if root.resolve() != root and scope not in KNOWN_LINKS:
            raise Unverified("input scope is symlinked")
        for path in walk_inputs(root):
            rel = str(path.relative_to(repo))
            mode, oid = committed.get(rel, ("", ""))
            if not oid:
                raise Unverified("untracked or ignored input in an owned deploy scope")
            entry = path.lstat()
            if stat.S_ISLNK(entry.st_mode) and mode == "120000" and os.readlink(path) == KNOWN_LINKS.get(rel):
                data = os.fsencode(os.readlink(path))
                if not path.resolve().is_relative_to(repo):
                    raise Unverified("symlink escapes the checkout")
            elif stat.S_ISREG(entry.st_mode) and mode == ("100755" if entry.st_mode & stat.S_IXUSR else "100644"):
                data = read_input(path, entry)
            else:
                raise Unverified("unexpected input type, mode or symlink")
            git_hash = hashlib.sha1 if len(oid) == 40 else hashlib.sha256
            if git_hash(f"blob {len(data)}\0".encode() + data).hexdigest() != oid:
                raise Unverified("disk input differs from the committed bytes")
            if rel == manifest:
                try:
                    metadata = json.loads(data)
                except ValueError:
                    raise Unverified("plugin manifest is malformed") from None
                if not isinstance(metadata, dict) or metadata.get("id") != plugin_id:
                    raise Unverified("plugin manifest identity does not match the deploy scope")
            found[rel] = (mode, hashlib.sha256(data).hexdigest())
    if found.keys() != committed.keys():
        raise Unverified("committed deploy input is missing")
    return hashlib.sha256(json.dumps([SCHEME, sorted(found.items())],
                                     ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def directory_source(row):
    installation = row.get("installation")
    identity = installation.get("identity") if isinstance(installation, dict) else None
    path = row.get("path")
    if not isinstance(path, str) or not Path(path).is_absolute():
        return None
    # Older Paseo rows may have an explicit source but no installation identity.
    if row.get("npm") is not None or row.get("remote") or row.get("source") == "git":
        return None
    if isinstance(identity, dict):
        return path if identity.get("kind") == "directory" and identity.get("path") == path else None
    return path if row.get("source") == "directory" else None


def paseo_json(profile, *argv, timeout=8):
    try:
        proc = subprocess.run(["paseo", "--home", str(profile), *argv, "--json"],
                              capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise Unverified("Paseo request timed out") from None
    except OSError:
        raise Unverified("Paseo CLI is unavailable") from None
    if proc.returncode:
        raise Unverified("Paseo request failed")
    try:
        return json.loads(proc.stdout)
    except ValueError:
        raise Unverified("Paseo response is not JSON") from None


def daemon_epoch(profile, call):
    status = call(profile, "daemon", "status")
    if not isinstance(status, dict) or (status.get("home"), status.get("localDaemon"),
                                      status.get("connectedDaemon")) != (str(profile), "running", "reachable"):
        raise Unverified("local daemon identity is unavailable")
    keys = ("serverId", "startedAt", "pid", "workerPid")
    server, started, supervisor, worker = (status.get(key) for key in keys)
    if not (isinstance(server, str) and re.fullmatch(r"srv_[A-Za-z0-9_-]+", server)
            and isinstance(started, (str, int)) and not isinstance(started, bool) and started
            and all(type(pid) is int and pid > 1 for pid in (supervisor, worker))):
        raise Unverified("local daemon epoch is incomplete")
    return {key: status[key] for key in keys} | {"profile": str(profile)}


def activation(row, epoch):
    """Only accept an explicitly versioned, daemon-attested activation record."""
    proof = row.get("activation")
    if (not epoch or row.get("enabled") is not True or row.get("status") != "running"
            or not isinstance(proof, dict) or proof.get("scheme") != SCHEME
            or proof.get("epoch") != epoch or proof.get("source") != directory_source(row)
            or type(proof.get("generation")) is not int or proof["generation"] < 1
            or not is_digest(proof.get("fingerprint"))):
        return None
    return proof


def read_journal(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    except OSError:
        raise Unverified("reload journal could not be opened") from None
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as file:
            st = os.fstat(file.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077
                    or st.st_size > 64 * 1024):
                raise Unverified("reload journal is not a private regular file")
            record = json.load(file)
        if not isinstance(record, dict) or record.get("schema") != 1:
            raise Unverified("reload journal schema is unknown")
        return record
    except (OSError, ValueError):
        raise Unverified("reload journal is unreadable") from None


def write_journal(path, record):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as file:
        temp = Path(file.name)
        try:
            json.dump({"schema": 1, **record}, file, sort_keys=True)
            file.flush()
            os.fsync(file.fileno())
            os.replace(temp, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temp.unlink(missing_ok=True)


def coord_artifact(source, profile):
    # This identifies the configured artifact on disk, independent of any running code.
    root = profile.parent / ".local/share/djbclark-ade/coord"
    plugin = Path(source)
    current = root / "current"
    target = None
    try:
        if plugin == current / "plugins/ade-coord":
            target = current.readlink()
            if target.parts != ("releases", target.name):
                return None
            plugin = root / target / "plugins/ade-coord"
        release = plugin.parent.parent
        if (plugin.parts[-2:] != ("plugins", "ade-coord") or release.parent != root / "releases"
                or not re.fullmatch(r"[0-9a-f]{12}-[0-9a-f]{12}", release.name)
                or plugin.resolve(strict=True) != plugin):
            return None
        fd = os.open(release / ".archive-sha256", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "r", encoding="ascii") as file:
            st = os.fstat(file.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022
                    or st.st_size > 65):
                return None
            digest = file.read().strip()
        if target is not None and current.readlink() != target:
            return None
    except (OSError, ValueError, RuntimeError):
        return None
    return digest if is_digest(digest) and digest.startswith(release.name.split("-")[1]) else None


def snapshot(repo, profile, env, journal, call):
    """Read-only inventory, bracketed by local daemon epoch observations."""
    try:
        before = daemon_epoch(profile, call)
    except Unverified:
        before = None
    rows = call(profile, "plugin", "ls")
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise Unverified("Paseo plugin list is malformed")
    try:
        epoch = before if before == daemon_epoch(profile, call) else None
    except Unverified:
        epoch = None

    try:
        revision = git_bytes(repo, env, "rev-parse", "HEAD").decode("ascii").strip()
    except Unverified:
        revision = None
    result = []
    by_id = {}
    for row in rows:
        pid, source = row.get("id"), directory_source(row)
        if not isinstance(pid, str) or not source:
            continue
        if pid in by_id:
            raise Unverified("duplicate directory plugin identity")
        by_id[pid] = row
        checkout, detail = None, None
        artifact = coord_artifact(source, profile) if pid == "ade-coord" else None
        if pid not in INPUTS:
            detail = "no ADE deploy scope for this plugin"
        elif not revision:
            detail = "checkout revision is unknown"
        else:
            try:
                checkout = fingerprint(repo, env, pid, revision)
            except (OSError, RuntimeError, subprocess.TimeoutExpired, Unverified) as exc:
                detail = str(exc) if isinstance(exc, Unverified) else "deploy inputs could not be read"
        last = journal.get("receipt")
        receipt = last if (isinstance(last, dict) and last.get("plugin") == pid
                           and last.get("source") == source) else None
        proof = activation(row, epoch)
        result.append({"id": pid, "configured_source": source, "enabled": row.get("enabled") is True,
                       "status": row.get("status"), "checkout_revision": revision,
                       "source_matches_checkout": pid in INPUTS and source == str(repo / "plugins" / pid),
                       "checkout_fingerprint": checkout, "fingerprint_issue": detail,
                       "dependency_artifact": artifact, "loaded_digest": proof["fingerprint"] if proof else None,
                       "last_verified_reload": receipt})
    return sorted(result, key=lambda row: row["id"]), by_id, epoch


def promoted(repo, env):
    def value(*args):
        return git_bytes(repo, env, *args).decode().strip()

    gitdir = repo / ".git"
    ref = "refs/remotes/origin/master"
    if (gitdir.is_symlink() or not gitdir.is_dir()
            or value("rev-parse", "--show-toplevel") != str(repo)
            or value("rev-parse", "--absolute-git-dir") != str(gitdir)
            or value("remote", "get-url", "origin") not in ORIGINS
            or value("symbolic-ref", "HEAD") != "refs/heads/master"
            or value("rev-parse", "--symbolic-full-name", "@{upstream}") != ref
            or value("rev-parse", "HEAD") != value("rev-parse", ref)):
        raise Unverified("reload needs the promoted canonical ADE master checkout")


def postcondition(raw, epoch, intent):
    proof = activation(raw, epoch)
    hooks = proof.get("hooks") if proof else None
    return (proof is not None and proof.get("operationId") == intent["operation_id"]
            and proof["source"] == intent["source"] and raw.get("id") == intent["plugin"]
            and proof["fingerprint"] == intent["candidate"]
            and proof["generation"] == intent["generation"] + 1
            and proof.get("windowNamingProbe") == "passed"
            and isinstance(hooks, list) and all(isinstance(hook, str) for hook in hooks)
            and REQUIRED_HOOKS <= set(hooks))


def reconcile(repo, profile, env, path, journal, call, rep):
    promoted(repo, env)
    rows, raw, epoch = snapshot(repo, profile, env, journal, call)
    rep["plugins"] = rows
    current = next((row for row in rows if row["id"] == CANARY), None)
    if "pending" in journal:
        rep["plugin_reload_pending"] = journal["pending"]
        # Even a healthy row can describe the old bundle while a timed-out reload
        # is queued. Preserve the intent for incident readback, never retry it here.
        raise Unverified("prior reload is unresolved; inspect the pending intent and runtime readback")
    if not current or not current["enabled"] or current["status"] != "running":
        raise Unverified("canary is unavailable, disabled or unhealthy")
    if not current["source_matches_checkout"]:
        raise Unverified("configured plugin source is outside the canonical deploy scope")
    if current["fingerprint_issue"] or not current["checkout_fingerprint"]:
        raise Unverified(current["fingerprint_issue"] or "checkout fingerprint is unknown")
    proof = activation(raw[CANARY], epoch)
    if not proof:
        raise Unverified("loaded digest is unknown; the daemon has no authoritative activation record")
    candidate = current["checkout_fingerprint"]
    if proof["fingerprint"] == candidate:
        return "unchanged"
    if proof.get("conditionalReload") != 1 or type(proof["conditionalReload"]) is not int:
        raise Unverified("Paseo does not advertise checked, fenced reload support")

    intent = {"operation_id": str(uuid.uuid4()), "plugin": CANARY, "epoch": epoch,
              "source": current["configured_source"], "generation": proof["generation"],
              "loaded": proof["fingerprint"], "candidate": candidate,
              "revision": current["checkout_revision"]}
    pending = {**intent, "at": datetime.now(timezone.utc).isoformat(), "phase": "reload_requested"}
    write_journal(path, {**journal, "pending": pending})
    rep["plugin_reload_pending"] = pending
    # The versioned native capability must compare this intent inside its
    # lifecycle queue, validate the candidate before unload and fence launches.
    failure = None
    try:
        reply = call(profile, "plugin", "reload", CANARY, "--expect-activation",
                     json.dumps(intent, separators=(",", ":")), timeout=45)
        if not isinstance(reply, dict) or not postcondition(reply, epoch, intent):
            failure = "reload response did not prove activation"
    except Unverified as exc:
        failure = str(exc)
    # Read back even on timeout or malformed replies. Never send a second reload.
    phase = "reload_response" if failure else "readback"
    try:
        after, live, new_epoch = snapshot(repo, profile, env, journal, call)
        rep["plugins"] = after
        found = next((row for row in after if row["id"] == CANARY), {})
        promoted(repo, env)
        if not failure and (new_epoch != epoch or found.get("checkout_revision") != intent["revision"]
                            or found.get("checkout_fingerprint") != candidate
                            or not postcondition(live.get(CANARY, {}), new_epoch, intent)):
            failure = "readback did not prove the same source, epoch and healthy activation"
    except (OSError, subprocess.TimeoutExpired, Unverified):
        failure = failure or "Paseo or checkout readback failed"
    if failure:
        pending.update(phase=phase, failure=failure)
        write_journal(path, {**journal, "pending": pending})
        raise Unverified(f"{failure}; reload intent remains pending after readback")
    receipt = {**intent, "verified_generation": intent["generation"] + 1,
               "verified_at": datetime.now(timezone.utc).isoformat()}
    write_journal(path, {"receipt": receipt})
    rep.pop("plugin_reload_pending")
    found["last_verified_reload"] = receipt
    return "reloaded"


def run_local_plugins(rep, repo, state_path, *, apply, canonical, invoked_from, git_env,
                      call=paseo_json):
    profile = Path.home() / ".paseo"
    path = Path(state_path).with_name(Path(state_path).name + ".plugins.json")
    rep.update(plugin_schema=1, plugins=[], plugin_observation_error=None)
    if apply:
        rep["plugin_reload"] = "refused"
    try:
        if os.environ.get("PASEO_HOST") or (os.environ.get("PASEO_HOME")
                                            and Path(os.environ["PASEO_HOME"]).expanduser() != profile):
            raise Unverified("remote or alternate Paseo profile is selected")
        if profile.resolve() != profile:
            raise Unverified("default Paseo profile is symlinked")
        if not apply:
            try:
                journal = read_journal(path)
            except Unverified as exc:
                rep["plugin_observation_error"] = str(exc)
                journal = {}
            rep["plugins"], _, _ = snapshot(repo, profile, git_env, journal, call)
            if "pending" in journal:
                rep["plugin_reload_pending"] = journal["pending"]
            return True
        if invoked_from != canonical or repo != canonical:
            raise Unverified("reload must run from and target the canonical checkout")
        promoted(repo, git_env)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = os.open(path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(lock, "rb") as file:
            st = os.fstat(file.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
                raise Unverified("reload lock is not a private regular file")
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            journal = read_journal(path)
            rep["plugin_reload"] = reconcile(repo, profile, git_env, path, journal, call, rep)
        return True
    except (OSError, RuntimeError, subprocess.TimeoutExpired, Unverified) as exc:
        rep["plugin_observation_error"] = str(exc) if isinstance(exc, Unverified) else "local plugin evidence unavailable"
        if apply and "plugin_reload_pending" in rep:
            rep["plugin_reload"] = "pending"
        return False
