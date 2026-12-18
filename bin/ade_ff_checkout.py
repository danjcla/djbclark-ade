"""Shared collision check, fast-forward checkout, detached-HEAD rollback, and unhold guard.

Implements fleet-auto-update F4 (docs/fleet-auto-update.md sections C.4, C.6, F)
so ``bin/ade-update`` and ``bin/ade-update-auto`` share a single implementation
for:
- Working-tree porcelain parsing and path/ancestor/descendant collision detection
  (honoring ``core.ignorecase``).
- Checkout safety inspection (top-of-work-tree, no merge/rebase/cherry-pick/
  bisect/revert in progress, remote default branch via ``refs/remotes/<remote>/HEAD``,
  active ``ade_claims`` guard).
- Fast-forward target validation (strict 40-hex commit SHA, descendant of HEAD,
  ancestor of fetched remote default branch) and ``git merge --ff-only <target>``
  with optional ``ops_release_lock`` flock serialization.
- ``djbclark-ade``-only automatic rollback via ``git switch --detach <pre>``
  under an ``ade_claims`` hold claim (never ``git reset``; ``~/ops`` checkouts
  are never auto-rolled back).
- ``djbclark-ade``-only unhold guard: refuses unless HEAD still equals ``<pre>``,
  a target strictly newer than the rolled-back commit exists on the default
  branch, and no path changed by the return switch or fast-forward collides with
  local work; then switches back, fast-forwards, and releases the hold claim.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

sys.dont_write_bytecode = True

EXIT_OK = 0
EXIT_DIRTY = 2
EXIT_NON_FF = 3
EXIT_ERROR = 4

LOCAL_TIMEOUT = 60
NET_TIMEOUT = 300
MERGE_TIMEOUT = 300

SHA_RE = re.compile(r"^[0-9a-f]{40}\Z")
GIT_LOCATION_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
)
NON_FF_MARKERS = (
    "not possible to fast-forward",
    "diverging branches",
    "cannot fast-forward",
    "can't be fast-forwarded",
)  # git 2.56 wording, LC_ALL=C

IN_PROGRESS_MARKERS: tuple[tuple[str, str], ...] = (
    ("MERGE_HEAD", "merge"),
    ("rebase-merge", "rebase"),
    ("rebase-apply", "rebase"),
    ("CHERRY_PICK_HEAD", "cherry-pick"),
    ("BISECT_LOG", "bisect"),
    ("REVERT_HEAD", "revert"),
)


def is_full_sha(value: Any) -> bool:
    """True iff ``value`` is a strict 40-character hexadecimal SHA."""
    return isinstance(value, str) and bool(SHA_RE.fullmatch(value.strip().lower()))


def normalize_sha(value: Any) -> Optional[str]:
    """Return lowercase 40-char hex SHA if valid, else None."""
    if not isinstance(value, str):
        return None
    cand = value.strip().lower()
    return cand if SHA_RE.fullmatch(cand) else None


def git_env() -> dict[str, str]:
    """Sanitized environment for every git call: local replacement refs never authorize bytes."""
    env = {k: v for k, v in os.environ.items() if k not in GIT_LOCATION_VARS}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return env


def git_run(
    repo: str | os.PathLike[str],
    *args: str,
    git_bin: str = "git",
    timeout: int = LOCAL_TIMEOUT,
) -> tuple[int, str, str]:
    """Execute git with an argv list (never a shell). Returns (rc, stdout, stderr)."""
    argv = [git_bin, "-C", str(repo), *args]
    try:
        proc = subprocess.run(  # noqa: S603 — argv list only
            argv,
            env=git_env(),
            capture_output=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s: {shlex.join(argv)}"
    except OSError as exc:
        return 127, "", f"{argv[0]}: {exc}"


def git_out(
    repo: str | os.PathLike[str],
    *args: str,
    git_bin: str = "git",
    timeout: int = LOCAL_TIMEOUT,
) -> tuple[bool, str, str]:
    """Run git and return (ok, stripped_stdout, error_text)."""
    rc, out, err = git_run(repo, *args, git_bin=git_bin, timeout=timeout)
    if rc != 0:
        return False, "", (err or out).strip()
    return True, out.strip(), ""


def git_z(
    repo: str | os.PathLike[str],
    *args: str,
    git_bin: str = "git",
    timeout: int = LOCAL_TIMEOUT,
) -> tuple[bool, list[str], str]:
    """Return NUL-separated fields of a ``-z`` git command without stripping path whitespace."""
    rc, out, err = git_run(repo, *args, git_bin=git_bin, timeout=timeout)
    if rc != 0:
        return False, [], (err or out).strip()
    fields = out.split("\0")
    if fields and fields[-1] == "":
        fields = fields[:-1]
    return True, fields, ""


def pull_failure_code(text: str) -> int:
    """Classify a ``git merge --ff-only`` failure into EXIT_DIRTY (2), EXIT_NON_FF (3), or EXIT_ERROR (4)."""
    low = "\n".join(ln for ln in text.lower().splitlines() if not ln.startswith("remote:"))
    if "would be overwritten" in low:
        return EXIT_DIRTY
    return EXIT_NON_FF if any(m in low for m in NON_FF_MARKERS) else EXIT_ERROR


def parse_porcelain_z(fields: Iterable[str]) -> set[str]:
    """Parse ``git status --porcelain -z`` fields into the set of dirty/untracked/ignored paths."""
    parts = list(fields)
    dirty: set[str] = set()
    i = 0
    while i < len(parts):
        entry = parts[i]
        if len(entry) >= 4:
            code, path = entry[:2], entry[3:]
            dirty.add(path)
            if ("R" in code or "C" in code) and i + 1 < len(parts):
                # Rename/copy carries the source path as the next NUL-delimited field.
                dirty.add(parts[i + 1])
                i += 2
                continue
        i += 1
    return dirty


def collides(
    changed: Iterable[str],
    dirty: Iterable[str],
    ignorecase: bool = False,
) -> dict[str, str]:
    """Return ``{changed_path: colliding_local_path}`` for paths a fast-forward cannot safely touch.

    Detects:
    - exact path matches,
    - a local file or ignored directory above a changed path (e.g. local ``foo`` vs ``foo/bar``),
    - a local path below a changed path (e.g. local ``foo/x`` vs incoming file ``foo``).
    Honors ``core.ignorecase`` when ``ignorecase=True``.
    """
    def key(p: str) -> str:
        p = p.rstrip("/")
        return p.casefold() if ignorecase else p

    local: dict[str, str] = {}
    for p in dirty:
        local.setdefault(key(p), p.rstrip("/"))
    above: dict[str, str] = {}
    for orig in sorted(local.values()):
        parts = orig.split("/")
        for n in range(1, len(parts)):
            above.setdefault(key("/".join(parts[:n])), orig)
    hits: dict[str, str] = {}
    for c in changed:
        parts = c.split("/")
        mine = next(
            (
                local[key("/".join(parts[:n]))]
                for n in range(1, len(parts) + 1)
                if key("/".join(parts[:n])) in local
            ),
            None,
        )
        hit = mine or above.get(key(c))
        if hit:
            hits[c] = hit
    return dict(sorted(hits.items()))


def git_ignorecase(repo: str | os.PathLike[str], *, git_bin: str = "git") -> bool:
    """True when this checkout's ``core.ignorecase`` is true."""
    rc, out, _ = git_run(repo, "config", "--bool", "--get", "core.ignorecase", git_bin=git_bin)
    return rc == 0 and out.strip() == "true"


def resolve_git_dir(repo: str | os.PathLike[str], *, git_bin: str = "git") -> Optional[Path]:
    """Return resolved absolute git-dir for ``repo`` if it is the top of a work tree, else None."""
    ok_top, top, _ = git_out(repo, "rev-parse", "--show-toplevel", git_bin=git_bin)
    if not ok_top or not top:
        return None
    try:
        if Path(top).resolve() != Path(repo).resolve():
            return None
    except OSError:
        return None
    ok_gd, gd, _ = git_out(repo, "rev-parse", "--absolute-git-dir", git_bin=git_bin)
    if not ok_gd or not gd:
        return None
    return Path(gd)


def check_in_progress(repo: str | os.PathLike[str], *, git_bin: str = "git") -> Optional[str]:
    """Return the in-progress git operation kind (merge/rebase/cherry-pick/bisect/revert), or None."""
    gdir = resolve_git_dir(repo, git_bin=git_bin)
    if gdir is None:
        return None
    for marker, kind in IN_PROGRESS_MARKERS:
        if (gdir / marker).exists():
            return kind
    return None


def remote_default_branch(
    repo: str | os.PathLike[str],
    remote: str = "origin",
    *,
    git_bin: str = "git",
) -> tuple[Optional[str], Optional[str]]:
    """Resolve ``refs/remotes/<remote>/HEAD`` to ``(branch_name, remote_ref)`` without hardcoding a name.

    Returns ``(None, None)`` if the remote HEAD symbolic ref is absent or invalid.
    """
    if not remote or remote.startswith("-") or any(ch.isspace() for ch in remote):
        return None, None
    ref = f"refs/remotes/{remote}/HEAD"
    ok, target, _ = git_out(repo, "symbolic-ref", "--quiet", ref, git_bin=git_bin)
    prefix = f"refs/remotes/{remote}/"
    if not ok or not target.startswith(prefix):
        return None, None
    branch = target[len(prefix):].strip()
    if not branch or branch == "HEAD":
        return None, None
    return branch, f"{remote}/{branch}"


def _load_claims_module() -> Any:
    """Load sibling ``bin/ade_claims.py`` without writing bytecode."""
    here = Path(__file__).resolve().parent
    cand = here / "ade_claims.py"
    if not cand.is_file():
        return None
    here_str = str(here)
    if here_str not in sys.path:
        sys.path.insert(0, here_str)
    try:
        import ade_claims  # noqa: PLC0415

        return ade_claims
    except Exception:  # noqa: BLE001
        return None


def _claim_matches_owner(claim: dict[str, Any], expected_owner: str) -> bool:
    if not expected_owner:
        return False
    if str(claim.get("id") or "") == expected_owner:
        return True
    owner = claim.get("owner") if isinstance(claim.get("owner"), dict) else {}
    for key in ("agent", "record", "session"):
        if str(owner.get(key) or "") == expected_owner:
            return True
    allow = claim.get("allow") if isinstance(claim.get("allow"), list) else []
    return expected_owner in allow


def check_active_claim(
    repo: str | os.PathLike[str],
    *,
    expected_owner: Optional[str] = None,
    claims_mod: Any = None,
) -> dict[str, Any]:
    """Check whether ``repo`` has an active ``ade_claims`` claim by another owner (fail-closed on unreadable claims).

    Returns ``{"blocked": bool, "claim": dict|None, "owner": str|None, "error": str|None}``.
    """
    mod = claims_mod if claims_mod is not None else _load_claims_module()
    if mod is None:
        cand = Path(__file__).resolve().parent / "ade_claims.py"
        why = (
            f"ade_claims module failed to import ({cand})"
            if cand.is_file()
            else f"ade_claims module unavailable ({cand})"
        )
        return {"blocked": True, "claim": None, "owner": None, "error": why}
    try:
        # Strict scan catches unreadable/corrupt claim files (fail closed).
        if hasattr(mod, "list_claims"):
            mod.list_claims("active", strict=True)
        claim = mod.claim_at(str(Path(repo).resolve()))
    except Exception as exc:  # noqa: BLE001 — fail closed when claim registry cannot be read
        return {
            "blocked": True,
            "claim": None,
            "owner": None,
            "error": f"claims unreadable: {exc}",
        }
    if claim is None:
        return {"blocked": False, "claim": None, "owner": None, "error": None}
    if expected_owner and _claim_matches_owner(claim, expected_owner):
        return {
            "blocked": False,
            "claim": claim,
            "owner": expected_owner,
            "error": None,
        }
    label = mod.owner_label(claim) if hasattr(mod, "owner_label") else str(claim.get("id") or "unknown")
    return {
        "blocked": True,
        "claim": claim,
        "owner": label,
        "error": None,
    }


def _hold_claim_id(repo: str | os.PathLike[str]) -> str:
    digest = hashlib.sha256(str(Path(repo).resolve()).encode("utf-8")).hexdigest()[:10]
    return f"update-auto-hold-{digest}"


def acquire_hold_claim(
    repo: str | os.PathLike[str],
    *,
    branch: str,
    base_sha: str,
    claim_owner: str = "update-auto",
    claim_id: Optional[str] = None,
    purpose: str = "update-auto rollback hold",
    claims_mod: Any = None,
    git_bin: str = "git",
) -> tuple[bool, Optional[str], Optional[str]]:
    """Acquire (or reuse own) active ``ade_claims`` hold claim on ``repo``.

    Returns ``(ok, claim_id, error)``.
    """
    mod = claims_mod if claims_mod is not None else _load_claims_module()
    if mod is None:
        return False, None, "ade_claims module unavailable"
    resolved = str(Path(repo).resolve())
    check = check_active_claim(resolved, expected_owner=claim_owner, claims_mod=mod)
    if check["blocked"]:
        return False, None, check["error"] or f"claimed by {check['owner']}"
    if check["claim"] is not None:
        return True, str(check["claim"].get("id")), None

    cid = claim_id or _hold_claim_id(resolved)
    ok_orig, origin_url, _ = git_out(resolved, "config", "--get", "remote.origin.url", git_bin=git_bin)
    repo_origin = origin_url if ok_orig else ""
    try:
        # If an older released/expired claim with the same deterministic id exists, create a fresh suffixed id.
        if mod.read_claim(cid) is not None:
            cid = f"{cid}-{int(time.time())}"
        rec = mod.make_claim(
            id=cid,
            path=resolved,
            branch=branch or "HEAD",
            base_sha=base_sha,
            repo_origin=repo_origin,
            owner_record=claim_owner,
            owner_agent=claim_owner,
            role="builder",
            purpose=purpose,
            created_by=claim_owner,
            ttl_hours=0,  # held until explicit unhold (C.4 rule 3)
        )
        mod.create_claim(rec, pointer_for=resolved)
        return True, cid, None
    except Exception as exc:  # noqa: BLE001
        return False, None, f"cannot acquire hold claim: {exc}"


def release_hold_claim(
    claim_id: Optional[str],
    *,
    repo: Optional[str | os.PathLike[str]] = None,
    claim_owner: str = "update-auto",
    claims_mod: Any = None,
) -> tuple[bool, Optional[str]]:
    """Release an active hold claim owned by ``claim_owner``."""
    mod = claims_mod if claims_mod is not None else _load_claims_module()
    if mod is None:
        return False, "ade_claims module unavailable"
    cid = claim_id
    if not cid and repo is not None:
        existing = check_active_claim(repo, expected_owner=claim_owner, claims_mod=mod)
        if existing["claim"] is not None and not existing["blocked"]:
            cid = str(existing["claim"].get("id") or "")
    if not cid:
        return True, None
    try:
        rec = mod.read_claim(cid)
        if rec is None:
            return True, None
        if not _claim_matches_owner(rec, claim_owner):
            return False, f"claim {cid!r} is not owned by {claim_owner!r}"
        mod.set_state(cid, "released")
        return True, None
    except Exception as exc:  # noqa: BLE001
        return False, f"cannot release hold claim {cid!r}: {exc}"


@contextlib.contextmanager
def _ops_flock(lock_path: Optional[Path], *, timeout: float = 15.0) -> Iterator[None]:
    """Acquire exclusive flock on ``ops_release_lock`` when configured (C.4 rule 5)."""
    if lock_path is None:
        yield
        return
    lp = Path(lock_path)
    lp.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(
        str(lp),
        os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    try:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES):
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"ops release lock held: {lp}") from exc
                time.sleep(0.05)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def check_ff_collisions(
    repo: str | os.PathLike[str],
    from_rev: str,
    to_rev: str,
    *,
    git_bin: str = "git",
) -> tuple[bool, dict[str, str], bool, str]:
    """Compute collisions between ``from_rev..to_rev`` diff paths and working-tree dirt.

    Returns ``(ok, hits_dict, ignorecase, error_text)``.
    """
    ok_d, diff_fields, err_d = git_z(
        repo, "diff", "--name-only", "-z", "--no-renames", from_rev, to_rev, git_bin=git_bin,
    )
    if not ok_d:
        return False, {}, False, f"git diff failed: {err_d}"
    ok_s, status_fields, err_s = git_z(
        repo,
        "--no-optional-locks",
        "status",
        "--porcelain",
        "-z",
        "--untracked-files=all",
        "--ignored=matching",
        git_bin=git_bin,
    )
    if not ok_s:
        return False, {}, False, f"git status failed: {err_s}"
    dirty = parse_porcelain_z(status_fields)
    ignorecase = git_ignorecase(repo, git_bin=git_bin)
    hits = collides(set(diff_fields), dirty, ignorecase=ignorecase)
    return True, hits, ignorecase, ""


def validate_ff_target(
    repo: str | os.PathLike[str],
    target_sha: str,
    *,
    head: Optional[str] = None,
    upstream_tip: Optional[str] = None,
    remote_head_ref: Optional[str] = None,
    git_bin: str = "git",
) -> dict[str, Any]:
    """Validate that ``target_sha`` is a strict 40-hex commit eligible for fast-forward.

    Checks:
    1. Strict 40-char hex format.
    2. Commit object exists (``cat-file -e <sha>^{commit}``).
    3. ``head`` is an ancestor of ``target_sha`` (fast-forward only; never diverges or rewinds).
    4. ``target_sha`` is an ancestor of ``upstream_tip`` (and ``remote_head_ref`` if provided).
    """
    norm = normalize_sha(target_sha)
    if norm is None:
        return {"ok": False, "code": EXIT_DIRTY, "reason": "invalid_sha", "detail": f"invalid 40-hex commit SHA: {target_sha!r}"}

    rc_obj, _, err_obj = git_run(repo, "cat-file", "-e", f"{norm}^{{commit}}", git_bin=git_bin)
    if rc_obj != 0:
        return {
            "ok": False,
            "code": EXIT_NON_FF,
            "reason": "unknown_commit",
            "detail": f"commit {norm} not found in repository" + (f": {err_obj.strip()}" if err_obj.strip() else ""),
        }

    cur_head = normalize_sha(head) if head else None
    if cur_head is None:
        ok_h, h_out, h_err = git_out(repo, "rev-parse", "HEAD", git_bin=git_bin)
        if not ok_h:
            return {"ok": False, "code": EXIT_ERROR, "reason": "head_error", "detail": h_err}
        cur_head = normalize_sha(h_out)
        if cur_head is None:
            return {"ok": False, "code": EXIT_ERROR, "reason": "head_error", "detail": f"unexpected HEAD: {h_out!r}"}

    if cur_head != norm:
        rc_anc, _, err_anc = git_run(repo, "merge-base", "--is-ancestor", cur_head, norm, git_bin=git_bin)
        if rc_anc == 1:
            return {
                "ok": False,
                "code": EXIT_NON_FF,
                "reason": "not_descendant_of_head",
                "detail": f"target {norm[:12]} is not a fast-forward descendant of HEAD {cur_head[:12]}",
            }
        if rc_anc != 0:
            return {
                "ok": False,
                "code": EXIT_ERROR,
                "reason": "merge_base_error",
                "detail": f"git merge-base failed: {err_anc.strip()}",
            }

    if upstream_tip is not None:
        up_sha = normalize_sha(upstream_tip)
        if up_sha is None:
            ok_u, u_out, u_err = git_out(repo, "rev-parse", upstream_tip, git_bin=git_bin)
            if not ok_u:
                return {"ok": False, "code": EXIT_ERROR, "reason": "upstream_error", "detail": u_err}
            up_sha = normalize_sha(u_out)
        if up_sha is None:
            return {"ok": False, "code": EXIT_ERROR, "reason": "upstream_error", "detail": f"invalid upstream tip: {upstream_tip!r}"}
        rc_up, _, err_up = git_run(repo, "merge-base", "--is-ancestor", norm, up_sha, git_bin=git_bin)
        if rc_up == 1:
            return {
                "ok": False,
                "code": EXIT_NON_FF,
                "reason": "not_on_upstream",
                "detail": f"target {norm[:12]} is not an ancestor of fetched upstream {up_sha[:12]}",
            }
        if rc_up != 0:
            return {"ok": False, "code": EXIT_ERROR, "reason": "merge_base_error", "detail": err_up.strip()}

    if remote_head_ref:
        rc_rh, _, err_rh = git_run(repo, "merge-base", "--is-ancestor", norm, remote_head_ref, git_bin=git_bin)
        if rc_rh == 1:
            return {
                "ok": False,
                "code": EXIT_NON_FF,
                "reason": "not_on_remote_default_branch",
                "detail": f"target {norm[:12]} is not an ancestor of remote default branch {remote_head_ref}",
            }
        if rc_rh != 0:
            return {"ok": False, "code": EXIT_ERROR, "reason": "merge_base_error", "detail": err_rh.strip()}

    return {
        "ok": True,
        "code": EXIT_OK,
        "reason": "current" if cur_head == norm else "ff_eligible",
        "head": cur_head,
        "target": norm,
        "already_at_target": cur_head == norm,
    }


def inspect_checkout(
    repo: str | os.PathLike[str],
    *,
    target_sha: Optional[str] = None,
    fetch: bool = False,
    expected_owner: Optional[str] = None,
    allow_detached_target: bool = False,
    require_default_branch: bool = True,
    git_bin: str = "git",
    claims_mod: Any = None,
) -> dict[str, Any]:
    """Inspect a primary checkout under docs/fleet-auto-update.md section C.4 rules.

    Refuses on:
    - missing/non-git/non-toplevel directory,
    - unresolved merge, rebase, cherry-pick, bisect, or revert,
    - active ``ade_claims`` claim by another owner (or unreadable claims dir),
    - detached HEAD (unless ``allow_detached_target=True`` and ``HEAD == target_sha``),
    - missing upstream or non-default branch (when ``require_default_branch=True``),
    - local commits ahead of upstream (diverged),
    - invalid/non-ff ``target_sha``,
    - working-tree / untracked / ignored collisions on paths changed by the fast-forward.
    """
    repo_path = Path(repo)
    res: dict[str, Any] = {
        "ok": False,
        "outcome": "refused",
        "code": EXIT_ERROR,
        "reason": None,
        "detail": "",
        "repo": str(repo_path),
        "head": None,
        "branch": None,
        "upstream": None,
        "upstream_head": None,
        "default_branch": None,
        "remote_head_ref": None,
        "ahead": 0,
        "behind": 0,
        "target": normalize_sha(target_sha) if target_sha is not None else None,
        "blocked_by": [],
        "collisions": {},
        "ignorecase": False,
        "detached": False,
        "claim": None,
    }

    if not repo_path.is_dir():
        res.update(outcome="failed", code=EXIT_ERROR, reason="missing", detail=f"not a directory: {repo_path}")
        return res

    gdir = resolve_git_dir(repo_path, git_bin=git_bin)
    if gdir is None:
        res.update(outcome="failed", code=EXIT_ERROR, reason="not_worktree_root", detail=f"{repo_path} is not the top of a git work tree")
        return res

    in_prog = check_in_progress(repo_path, git_bin=git_bin)
    if in_prog is not None:
        res.update(
            outcome="refused",
            code=EXIT_DIRTY,
            reason=f"in_progress:{in_prog}",
            detail=f"{in_prog} in progress in {repo_path}",
        )
        return res

    claim_state = check_active_claim(repo_path, expected_owner=expected_owner, claims_mod=claims_mod)
    if claim_state["blocked"]:
        detail = claim_state["error"] or f"checkout claimed by {claim_state['owner']}"
        res.update(
            outcome="refused",
            code=EXIT_DIRTY,
            reason="claimed",
            detail=detail,
            claim=claim_state["claim"],
        )
        return res
    res["claim"] = claim_state["claim"]

    ok_h, head_out, head_err = git_out(repo_path, "rev-parse", "HEAD", git_bin=git_bin)
    if not ok_h or not is_full_sha(head_out):
        res.update(outcome="failed", code=EXIT_ERROR, reason="head_error", detail=head_err or "cannot resolve HEAD")
        return res
    head = head_out.lower()
    res["head"] = head

    ok_b, branch, br_err = git_out(repo_path, "rev-parse", "--abbrev-ref", "HEAD", git_bin=git_bin)
    if not ok_b:
        res.update(outcome="failed", code=EXIT_ERROR, reason="branch_error", detail=br_err)
        return res
    res["branch"] = branch
    res["detached"] = branch == "HEAD"

    if branch == "HEAD":
        norm_target = normalize_sha(target_sha) if target_sha is not None else None
        if allow_detached_target and norm_target is not None and head == norm_target:
            res.update(ok=True, outcome="current", code=EXIT_OK, reason="detached_target_match", target=norm_target)
            return res
        res.update(
            outcome="refused",
            code=EXIT_NON_FF,
            reason="detached_head",
            detail=f"{repo_path} has a detached HEAD ({head[:12]})",
        )
        return res

    ok_u, upstream, _ = git_out(repo_path, "rev-parse", "--abbrev-ref", "@{u}", git_bin=git_bin)
    if not ok_u or not upstream:
        res.update(
            outcome="refused",
            code=EXIT_ERROR,
            reason="no_upstream",
            detail=f"branch {branch} in {repo_path} has no upstream",
        )
        return res
    res["upstream"] = upstream

    ok_rem, remote_name, _ = git_out(repo_path, "config", "--get", f"branch.{branch}.remote", git_bin=git_bin)
    remote = remote_name if ok_rem and remote_name else (upstream.split("/", 1)[0] if "/" in upstream else "")
    def_branch, rem_head_ref = remote_default_branch(repo_path, remote=remote or "origin", git_bin=git_bin)
    res["default_branch"] = def_branch
    res["remote_head_ref"] = rem_head_ref

    if require_default_branch:
        if def_branch is None or rem_head_ref is None:
            res.update(
                outcome="refused",
                code=EXIT_NON_FF,
                reason="no_remote_head",
                detail=f"refs/remotes/{remote or 'origin'}/HEAD is not set; refusing without remote default branch",
            )
            return res
        if branch != def_branch or upstream != rem_head_ref:
            res.update(
                outcome="refused",
                code=EXIT_NON_FF,
                reason="not_default_branch",
                detail=f"branch {branch} (upstream {upstream}) is not remote default branch {def_branch} ({rem_head_ref})",
            )
            return res

    if fetch:
        if not remote or remote.startswith("-") or any(ch.isspace() for ch in remote):
            res.update(outcome="failed", code=EXIT_ERROR, reason="invalid_remote", detail=f"invalid remote {remote!r}")
            return res
        rc_f, f_out, f_err = git_run(repo_path, "fetch", "--quiet", "--", remote, git_bin=git_bin, timeout=NET_TIMEOUT)
        if rc_f != 0:
            res.update(
                outcome="failed",
                code=EXIT_ERROR,
                reason="fetch_failed",
                detail=f"git fetch {remote} failed: {(f_err or f_out).strip()[:200]}",
            )
            return res

    ok_up, up_sha, up_err = git_out(repo_path, "rev-parse", "@{u}", git_bin=git_bin)
    if not ok_up or not is_full_sha(up_sha):
        res.update(outcome="failed", code=EXIT_ERROR, reason="upstream_error", detail=up_err or "cannot resolve @{u}")
        return res
    up_sha = up_sha.lower()
    res["upstream_head"] = up_sha

    ok_cnt, cnt_out, cnt_err = git_out(repo_path, "rev-list", "--left-right", "--count", f"HEAD...{up_sha}", git_bin=git_bin)
    if not ok_cnt:
        res.update(outcome="failed", code=EXIT_ERROR, reason="rev_list_error", detail=cnt_err)
        return res
    parts = cnt_out.split()
    if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
        res.update(outcome="failed", code=EXIT_ERROR, reason="rev_list_error", detail=f"unexpected rev-list output: {cnt_out!r}")
        return res
    ahead, behind = int(parts[0]), int(parts[1])
    res["ahead"] = ahead
    res["behind"] = behind

    if ahead > 0:
        res.update(
            outcome="refused",
            code=EXIT_NON_FF,
            reason="diverged" if behind > 0 else "local_commits",
            detail=f"{branch} has {ahead} local commit(s) not on {upstream} (behind {behind})",
        )
        return res

    effective_target = up_sha if target_sha is None else target_sha
    val = validate_ff_target(
        repo_path,
        effective_target,
        head=head,
        upstream_tip=up_sha,
        remote_head_ref=rem_head_ref if require_default_branch else None,
        git_bin=git_bin,
    )
    if not val["ok"]:
        res.update(outcome="refused", code=val["code"], reason=val["reason"], detail=val["detail"])
        return res
    norm_target = val["target"]
    res["target"] = norm_target

    if norm_target == head:
        res.update(ok=True, outcome="current", code=EXIT_OK, reason="current")
        return res

    ok_col, hits, ignorecase, col_err = check_ff_collisions(repo_path, head, norm_target, git_bin=git_bin)
    if not ok_col:
        res.update(outcome="failed", code=EXIT_ERROR, reason="collision_check_failed", detail=col_err)
        return res
    res["ignorecase"] = ignorecase
    res["collisions"] = hits
    res["blocked_by"] = sorted(hits)
    if hits:
        res.update(
            outcome="refused",
            code=EXIT_DIRTY,
            reason="collision",
            detail="working-tree collision on: " + ", ".join(sorted(hits)[:10]),
        )
        return res

    res.update(ok=True, outcome="ready", code=EXIT_OK, reason="ff_eligible")
    return res


def ff_checkout(
    repo: str | os.PathLike[str],
    target_sha: Optional[str] = None,
    *,
    fetch: bool = False,
    expected_owner: Optional[str] = None,
    require_default_branch: bool = True,
    ops_lock_path: Optional[Path] = None,
    ops_lock_timeout: float = 15.0,
    git_bin: str = "git",
    claims_mod: Any = None,
) -> dict[str, Any]:
    """Safely fast-forward ``repo`` to ``target_sha`` (or upstream tip if None) via ``git merge --ff-only``.

    Never runs stash, reset, rebase, merge-commit, or commit.
    """
    try:
        lock_ctx = _ops_flock(ops_lock_path, timeout=ops_lock_timeout)
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "outcome": "failed",
            "code": EXIT_ERROR,
            "reason": "ops_lock_error",
            "detail": str(exc),
            "repo": str(repo),
        }

    try:
        with lock_ctx:
            insp = inspect_checkout(
                repo,
                target_sha=target_sha,
                fetch=fetch,
                expected_owner=expected_owner,
                allow_detached_target=False,
                require_default_branch=require_default_branch,
                git_bin=git_bin,
                claims_mod=claims_mod,
            )
            insp["head_before"] = insp.get("head")
            insp["head_after"] = insp.get("head")
            insp["pulled"] = False
            if not insp["ok"]:
                return insp
            if insp["outcome"] == "current":
                insp["outcome"] = "current"
                return insp

            target = str(insp["target"])
            rc, out, err = git_run(
                repo, "merge", "--ff-only", "--no-autostash", target, git_bin=git_bin, timeout=MERGE_TIMEOUT,
            )
            ok_after, after_sha, _ = git_out(repo, "rev-parse", "HEAD", git_bin=git_bin)
            head_after = after_sha.lower() if ok_after and is_full_sha(after_sha) else insp["head_before"]
            insp["head_after"] = head_after
            if rc != 0 and head_after == target:
                insp.update(
                    ok=True,
                    outcome="ok",
                    pulled=True,
                    merge_warning=(err or out).strip()[:300],
                )
                return insp
            if rc != 0:
                code = pull_failure_code(err or out)
                insp.update(
                    ok=False,
                    outcome="refused" if code in (EXIT_DIRTY, EXIT_NON_FF) else "failed",
                    code=code,
                    reason="merge_refused" if code in (EXIT_DIRTY, EXIT_NON_FF) else "merge_failed",
                    detail=(err or out).strip()[:300],
                )
                return insp
            insp.update(ok=True, outcome="ok", pulled=True, reason="fast_forwarded")
            return insp
    except TimeoutError as exc:
        return {
            "ok": False,
            "outcome": "deferred",
            "code": EXIT_ERROR,
            "reason": "ops_lock_held",
            "detail": str(exc),
            "repo": str(repo),
            "pulled": False,
        }


def capture_porcelain(repo: str | os.PathLike[str], *, git_bin: str = "git") -> Optional[str]:
    """Capture ``git status --porcelain`` snapshot before a checkout move (C.6)."""
    rc, out, _ = git_run(repo, "--no-optional-locks", "status", "--porcelain", git_bin=git_bin)
    return out if rc == 0 else None


def rollback_detach(
    repo: str | os.PathLike[str],
    prev_sha: str,
    *,
    expected_head: str,
    expected_porcelain: Optional[str] = None,
    allow_missing_porcelain: bool = False,
    claim_owner: str = "update-auto",
    claim_id: Optional[str] = None,
    take_claim: bool = True,
    git_bin: str = "git",
    claims_mod: Any = None,
) -> dict[str, Any]:
    """Automatic rollback for ``djbclark-ade`` ONLY: take hold claim, then ``git switch --detach <prev_sha>``.

    Never runs ``git reset``; the branch ref stays untouched. Refuses if:
    - ``prev_sha`` or ``expected_head`` is not a valid 40-hex commit SHA,
    - current HEAD != ``expected_head``,
    - another owner holds an active ``ade_claims`` claim on ``repo``,
    - ``expected_porcelain`` is None (unless ``allow_missing_porcelain=True``) or current
      ``git status --porcelain`` differs from ``expected_porcelain``,
    - working-tree paths collide with ``HEAD -> prev_sha``,
    - ``git switch --detach`` refuses (e.g., local edit would be overwritten).
    """
    repo_path = Path(repo)
    res: dict[str, Any] = {
        "ok": False,
        "rolled_back": False,
        "repo": str(repo_path),
        "prev_sha": normalize_sha(prev_sha),
        "expected_head": normalize_sha(expected_head),
        "head_before": None,
        "head_after": None,
        "claim_id": None,
        "reason": None,
        "detail": "",
    }
    norm_prev = res["prev_sha"]
    norm_exp = res["expected_head"]
    if norm_prev is None or norm_exp is None:
        res.update(reason="invalid_sha", detail="prev_sha and expected_head must be 40-hex commit SHAs")
        return res

    if resolve_git_dir(repo_path, git_bin=git_bin) is None:
        res.update(reason="not_worktree_root", detail=f"{repo_path} is not the top of a git work tree")
        return res

    in_prog = check_in_progress(repo_path, git_bin=git_bin)
    if in_prog is not None:
        res.update(reason=f"in_progress:{in_prog}", detail=f"{in_prog} in progress; refusing rollback")
        return res

    ok_h, cur_head_raw, h_err = git_out(repo_path, "rev-parse", "HEAD", git_bin=git_bin)
    if not ok_h or not is_full_sha(cur_head_raw):
        res.update(reason="head_error", detail=h_err or "cannot resolve HEAD")
        return res
    cur_head = cur_head_raw.lower()
    res["head_before"] = cur_head
    res["head_after"] = cur_head

    if cur_head != norm_exp:
        res.update(
            reason="head_changed",
            detail=f"HEAD {cur_head[:12]} no longer equals expected moved commit {norm_exp[:12]}",
        )
        return res

    rc_obj, _, _ = git_run(repo_path, "cat-file", "-e", f"{norm_prev}^{{commit}}", git_bin=git_bin)
    if rc_obj != 0:
        res.update(reason="unknown_prev_commit", detail=f"rollback commit {norm_prev} not found")
        return res

    claim_state = check_active_claim(repo_path, expected_owner=claim_owner, claims_mod=claims_mod)
    if claim_state["blocked"]:
        res.update(
            reason="claimed_by_other",
            detail=claim_state["error"] or f"checkout claimed by {claim_state['owner']}",
        )
        return res

    if expected_porcelain is None:
        if not allow_missing_porcelain:
            res.update(
                reason="missing_porcelain_snapshot",
                detail="pre-move git status --porcelain snapshot unavailable; refusing rollback",
            )
            return res
    else:
        cur_porcelain = capture_porcelain(repo_path, git_bin=git_bin)
        if cur_porcelain is None or cur_porcelain != expected_porcelain:
            res.update(
                reason="working_tree_changed",
                detail="git status --porcelain differs from pre-move snapshot; refusing rollback",
            )
            return res

    ok_col, hits, _, col_err = check_ff_collisions(repo_path, cur_head, norm_prev, git_bin=git_bin)
    if not ok_col:
        res.update(reason="collision_check_failed", detail=col_err)
        return res
    if hits:
        res.update(
            reason="collision",
            detail="working-tree collision blocks rollback: " + ", ".join(sorted(hits)[:10]),
            blocked_by=sorted(hits),
        )
        return res

    ok_br, branch, _ = git_out(repo_path, "rev-parse", "--abbrev-ref", "HEAD", git_bin=git_bin)
    created_new_claim = False
    acquired_id: Optional[str] = None
    if take_claim:
        had_own = claim_state["claim"] is not None
        ok_c, cid, c_err = acquire_hold_claim(
            repo_path,
            branch=branch if ok_br else "HEAD",
            base_sha=norm_prev,
            claim_owner=claim_owner,
            claim_id=claim_id,
            claims_mod=claims_mod,
            git_bin=git_bin,
        )
        if not ok_c:
            res.update(reason="claim_failed", detail=c_err or "cannot acquire hold claim")
            return res
        acquired_id = cid
        created_new_claim = not had_own
        res["claim_id"] = acquired_id

    rc_sw, sw_out, sw_err = git_run(repo_path, "switch", "--detach", norm_prev, git_bin=git_bin)
    ok_after, after_raw, _ = git_out(repo_path, "rev-parse", "HEAD", git_bin=git_bin)
    head_after = after_raw.lower() if ok_after and is_full_sha(after_raw) else cur_head
    res["head_after"] = head_after

    if rc_sw != 0 or head_after != norm_prev:
        if created_new_claim and acquired_id:
            release_hold_claim(acquired_id, repo=repo_path, claim_owner=claim_owner, claims_mod=claims_mod)
            res["claim_id"] = None
        res.update(
            reason="switch_refused",
            detail=f"git switch --detach {norm_prev[:12]} failed: {(sw_err or sw_out).strip()[:240]}",
        )
        return res

    res.update(ok=True, rolled_back=True, reason="rolled_back")
    return res


def unhold_checkout(
    repo: str | os.PathLike[str],
    target_sha: str,
    *,
    rollback_sha: str,
    bad_sha: str,
    default_branch: Optional[str] = None,
    remote: str = "origin",
    claim_id: Optional[str] = None,
    claim_owner: str = "update-auto",
    git_bin: str = "git",
    claims_mod: Any = None,
) -> dict[str, Any]:
    """Unhold guard for ``djbclark-ade`` detached-HEAD rollback (docs/fleet-auto-update.md C.4 rule 3).

    Refuses unless:
    1. HEAD is still detached AND equals ``rollback_sha`` (``<pre>``).
    2. ``target_sha`` is a valid 40-hex commit on ``refs/remotes/<remote>/HEAD`` that is
       strictly newer than ``bad_sha`` (``target_sha != bad_sha`` and ``bad_sha`` is an
       ancestor of ``target_sha``) and a fast-forward descendant of the local default branch.
    3. No foreign ``ade_claims`` claim holds the checkout.
    4. No path changed by ``HEAD -> default_branch`` OR ``default_branch -> target_sha``
       collides with local working-tree modifications, staged changes, untracked or ignored files.
    Then executes ``git switch <default_branch>`` and ``git merge --ff-only <target_sha>``
    and releases the hold claim.
    """
    repo_path = Path(repo)
    res: dict[str, Any] = {
        "ok": False,
        "unheld": False,
        "repo": str(repo_path),
        "head_before": None,
        "head_after": None,
        "branch": None,
        "target": normalize_sha(target_sha),
        "rollback_sha": normalize_sha(rollback_sha),
        "bad_sha": normalize_sha(bad_sha),
        "claim_released": False,
        "blocked_by": [],
        "reason": None,
        "detail": "",
    }
    norm_target = res["target"]
    norm_rollback = res["rollback_sha"]
    norm_bad = res["bad_sha"]
    if norm_target is None or norm_rollback is None or norm_bad is None:
        res.update(reason="invalid_sha", detail="target_sha, rollback_sha, and bad_sha must be 40-hex SHAs")
        return res

    if resolve_git_dir(repo_path, git_bin=git_bin) is None:
        res.update(reason="not_worktree_root", detail=f"{repo_path} is not the top of a git work tree")
        return res

    in_prog = check_in_progress(repo_path, git_bin=git_bin)
    if in_prog is not None:
        res.update(reason=f"in_progress:{in_prog}", detail=f"{in_prog} in progress; refusing unhold")
        return res

    claim_state = check_active_claim(repo_path, expected_owner=claim_owner, claims_mod=claims_mod)
    if claim_state["blocked"]:
        res.update(
            reason="claimed_by_other",
            detail=claim_state["error"] or f"checkout claimed by {claim_state['owner']}",
        )
        return res

    ok_h, head_raw, h_err = git_out(repo_path, "rev-parse", "HEAD", git_bin=git_bin)
    if not ok_h or not is_full_sha(head_raw):
        res.update(reason="head_error", detail=h_err or "cannot resolve HEAD")
        return res
    head = head_raw.lower()
    res["head_before"] = head
    res["head_after"] = head

    ok_br, cur_br, _ = git_out(repo_path, "rev-parse", "--abbrev-ref", "HEAD", git_bin=git_bin)
    if not ok_br or cur_br != "HEAD":
        res.update(
            reason="not_detached",
            detail=f"HEAD is on branch {cur_br!r}, not detached at rollback commit {norm_rollback[:12]}",
        )
        return res
    if head != norm_rollback:
        res.update(
            reason="head_moved_from_rollback",
            detail=f"HEAD {head[:12]} does not equal recorded rollback commit {norm_rollback[:12]}",
        )
        return res

    def_br, rem_head_ref = remote_default_branch(repo_path, remote=remote, git_bin=git_bin)
    branch = def_br or default_branch
    if not branch or not rem_head_ref:
        res.update(
            reason="no_remote_head",
            detail=f"cannot resolve refs/remotes/{remote}/HEAD for default branch",
        )
        return res
    res["branch"] = branch

    ok_br_sha, branch_sha_raw, br_sha_err = git_out(repo_path, "rev-parse", f"refs/heads/{branch}", git_bin=git_bin)
    if not ok_br_sha or not is_full_sha(branch_sha_raw):
        res.update(reason="missing_default_branch", detail=br_sha_err or f"local branch {branch} missing")
        return res
    branch_sha = branch_sha_raw.lower()

    # Target must be strictly newer than the rolled-back bad commit and on the remote default branch.
    if norm_target == norm_bad:
        res.update(
            reason="target_not_newer_than_bad",
            detail=f"target {norm_target[:12]} equals rolled-back commit {norm_bad[:12]}",
        )
        return res
    rc_bad_anc, _, _ = git_run(repo_path, "merge-base", "--is-ancestor", norm_bad, norm_target, git_bin=git_bin)
    if rc_bad_anc != 0:
        res.update(
            reason="target_not_newer_than_bad",
            detail=f"target {norm_target[:12]} is not strictly newer than rolled-back commit {norm_bad[:12]}",
        )
        return res

    val = validate_ff_target(
        repo_path,
        norm_target,
        head=branch_sha,
        upstream_tip=rem_head_ref,
        remote_head_ref=rem_head_ref,
        git_bin=git_bin,
    )
    if not val["ok"]:
        res.update(reason=val["reason"], detail=val["detail"])
        return res

    # Scoped collision check: paths changed by return switch (HEAD -> branch) UNION ff (branch -> target).
    ok_d1, diff1, err_d1 = git_z(repo_path, "diff", "--name-only", "-z", "--no-renames", head, branch_sha, git_bin=git_bin)
    if not ok_d1:
        res.update(reason="collision_check_failed", detail=f"git diff (switch) failed: {err_d1}")
        return res
    ok_d2, diff2, err_d2 = git_z(repo_path, "diff", "--name-only", "-z", "--no-renames", branch_sha, norm_target, git_bin=git_bin)
    if not ok_d2:
        res.update(reason="collision_check_failed", detail=f"git diff (ff) failed: {err_d2}")
        return res
    ok_st, st_fields, err_st = git_z(
        repo_path,
        "--no-optional-locks",
        "status",
        "--porcelain",
        "-z",
        "--untracked-files=all",
        "--ignored=matching",
        git_bin=git_bin,
    )
    if not ok_st:
        res.update(reason="collision_check_failed", detail=f"git status failed: {err_st}")
        return res
    dirty = parse_porcelain_z(st_fields)
    ignorecase = git_ignorecase(repo_path, git_bin=git_bin)
    hits = collides(set(diff1) | set(diff2), dirty, ignorecase=ignorecase)
    if hits:
        res.update(
            reason="collision",
            blocked_by=sorted(hits),
            detail="working-tree collision blocks unhold: " + ", ".join(sorted(hits)[:10]),
        )
        return res

    rc_sw, sw_out, sw_err = git_run(repo_path, "switch", branch, git_bin=git_bin)
    if rc_sw != 0:
        res.update(
            reason="switch_failed",
            detail=f"git switch {branch} failed: {(sw_err or sw_out).strip()[:240]}",
        )
        return res

    if branch_sha != norm_target:
        rc_ff, ff_out, ff_err = git_run(
            repo_path, "merge", "--ff-only", "--no-autostash", norm_target, git_bin=git_bin, timeout=MERGE_TIMEOUT,
        )
        if rc_ff != 0:
            # Return to rollback detached commit if fast-forward failed unexpectedly.
            git_run(repo_path, "switch", "--detach", norm_rollback, git_bin=git_bin)
            res.update(
                reason="merge_failed",
                detail=f"git merge --ff-only --no-autostash {norm_target[:12]} failed: {(ff_err or ff_out).strip()[:240]}",
            )
            return res

    ok_final, final_raw, _ = git_out(repo_path, "rev-parse", "HEAD", git_bin=git_bin)
    final_sha = final_raw.lower() if ok_final and is_full_sha(final_raw) else head
    res["head_after"] = final_sha
    if final_sha != norm_target:
        res.update(reason="head_mismatch_after_unhold", detail=f"HEAD {final_sha[:12]} != target {norm_target[:12]}")
        return res

    ok_rel, rel_err = release_hold_claim(claim_id, repo=repo_path, claim_owner=claim_owner, claims_mod=claims_mod)
    res["claim_released"] = ok_rel
    if not ok_rel and rel_err:
        res["claim_release_warning"] = rel_err

    res.update(ok=True, unheld=True, reason="unheld")
    return res
