"""Bounded Actions sampling and native Git synchronization for CI pools."""

import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
LIMITS_URL = "https://docs.github.com/en/actions/reference/limits"
PLAN_LIMITS = {"Free": 20, "Pro": 40, "Team": 60, "Enterprise": 500}
ACTIVE = {"queued", "in_progress", "waiting", "pending", "requested"}
PAGE_SIZE = 100
SHA = re.compile(r"[0-9a-f]{40}")
NAME = re.compile(r"[a-zA-Z0-9_.-]+")


class CommandError(Exception):
    """External command failed. Raw subprocess output can contain credentials."""


class BudgetExhausted(CommandError):
    pass


def run(argv, *, env=None, codes=(0,), timeout=45):
    try:
        result = subprocess.run(argv, env=env, text=True, capture_output=True, check=False, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CommandError(f"{Path(argv[0]).name} could not run or timed out") from exc
    if result.returncode not in codes:
        raise CommandError(f"{Path(argv[0]).name} exited {result.returncode}")
    return result


class GitHub:
    def __init__(self, budget, reserve):
        self.binary = os.environ.get("ADE_CI_POOLS_GH", "gh")
        self.budget = budget
        self.reserve = reserve
        self.calls = 0

    def request(self, endpoint):
        if self.budget <= 0:
            raise BudgetExhausted("GitHub API call budget reached")
        self.budget -= 1
        self.calls += 1
        return json.loads(run([self.binary, "api", "--hostname", "github.com", endpoint]).stdout)

    def check_quota(self):
        remaining = self.request("rate_limit")["resources"]["core"]["remaining"]
        if remaining <= self.reserve:
            raise BudgetExhausted("GitHub API quota reserve reached")
        self.budget = min(self.budget, remaining - self.reserve)

    def pages(self, endpoint, key=None, **params):
        for page in range(1, 11):
            query = urlencode({**params, "per_page": PAGE_SIZE, "page": page})
            result = self.request(f"{endpoint}?{query}")
            rows = result[key] if key else result
            yield from rows
            if len(rows) < PAGE_SIZE or (key and result["total_count"] <= page * PAGE_SIZE):
                return
        raise CommandError("GitHub pagination limit reached")


def stamp(value):
    return datetime.fromisoformat(value) if value else None


def iso(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def utcnow():
    return datetime.now(timezone.utc)


def load_json(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def read_rows(path):
    if path.exists():
        with path.open() as stream:
            return [json.loads(line) for line in stream if line.endswith("\n")]
    return []


def atomic_lines(path, rows):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        temporary = Path(out.name)
        try:
            for row in rows:
                out.write(json.dumps(row, separators=(",", ":")) + "\n")
            out.flush()
            os.fsync(out.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def append_rows(path, rows):
    # Caller holds the telemetry lock. Discard an interrupted final record.
    if not rows:
        return
    with path.open("a+b") as out:
        end = out.seek(0, os.SEEK_END)
        while end:
            start = max(0, end - 8192)
            out.seek(start)
            newline = out.read(end - start).rfind(b"\n")
            if newline >= 0:
                out.truncate(start + newline + 1)
                break
            end = start
        else:
            out.truncate(0)
        for row in rows:
            out.write((json.dumps(row, separators=(",", ":")) + "\n").encode())
        out.flush()
        os.fsync(out.fileno())


@contextmanager
def lock(directory, filename):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / filename).open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def runner_type(job):
    group = (job.get("runner_group_name") or "").casefold()
    labels = {label.casefold() for label in job.get("labels", [])}
    if "self-hosted" in labels:
        return "self-hosted"
    if group == "github actions" or "github-hosted" in labels:
        return "hosted"
    if group and group != "default":
        return "unknown"
    if not group and any(re.fullmatch(r"(ubuntu|windows|macos)-(latest|[0-9][a-z0-9.-]*)", label)
                         for label in labels):
        return "hosted"
    return "self-hosted" if group == "default" else "unknown"


def seconds_between(start, end):
    return (end - start).total_seconds() if start and end and end >= start else None


def job_row(pool, repo, workflow, job):
    created, started, completed = (stamp(job.get(key)) for key in
                                   ("created_at", "started_at", "completed_at"))
    runner = runner_type(job)
    # GitHub can set equal start/end timestamps on jobs without a runner.
    executed = bool(job.get("runner_id") or job.get("runner_name"))
    return {
        "id": job["id"], "pool": pool, "repo": repo, "run_id": workflow["id"],
        "workflow_path": workflow["path"], "event": workflow["event"],
        "branch": workflow.get("head_branch"), "status": job["status"],
        "conclusion": job.get("conclusion"), "runner": runner,
        "created_at": job.get("created_at"), "started_at": job.get("started_at"),
        "completed_at": job.get("completed_at"),
        "wait_seconds": seconds_between(created, started) if executed else None,
        "duration_seconds": seconds_between(started, completed) if executed else None,
    }


def discover(gh, config, cursor, now):
    if cursor.get("inventory_at") and now - stamp(cursor["inventory_at"]) < timedelta(hours=1):
        return cursor["inventory"]
    inventory = {}
    for pool, settings in config["pools"].items():
        if settings["kind"] == "org":
            # Include private repositories visible to the active CLI account.
            repos = gh.pages(f"orgs/{pool}/repos", type="all")
            inventory[pool] = sorted(repo["full_name"] for repo in repos)
        else:
            inventory[pool] = [f"{pool}/{repo}" for repo in config["sync"]["repos"]]
    cursor.update(inventory=inventory, inventory_at=iso(now))
    return inventory


def sample_repo(gh, pool, repo, entry, now, initial, jobs):
    snapshot = {"repo": repo, "pool": pool, "at": iso(now), "runs": [], "jobs": []}
    cutoff = stamp(entry.get("complete_at")) or now - initial
    known = entry.setdefault("completed", {})
    active = entry.setdefault("active", {})
    listed = gh.pages(f"repos/{repo}/actions/runs", "workflow_runs", created=f">={iso(cutoff - initial)}")
    seen_runs = set()
    for workflow in listed:
        collect_run(gh, pool, repo, workflow, cutoff, known, active, snapshot, jobs)
        seen_runs.add(str(workflow["id"]))
    # Runs can outlive the creation lookback. Keep polling active attempts.
    for run_id in sorted(active.keys() - seen_runs):
        workflow = gh.request(f"repos/{repo}/actions/runs/{run_id}")
        collect_run(gh, pool, repo, workflow, cutoff, known, active, snapshot, jobs)
    expiry = iso(cutoff - initial)
    entry["completed"] = {key: when for key, when in known.items() if when >= expiry}
    entry["complete_at"] = iso(now)
    return snapshot


def collect_run(gh, pool, repo, workflow, cutoff, known, active, snapshot, jobs):
    run_id = str(workflow["id"])
    current = workflow.get("run_attempt") or 1
    for attempt in range(1, current + 1):
        key = f"{run_id}/{attempt}"
        if key in known:
            continue
        endpoint = f"repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs"
        rows = list(gh.pages(endpoint, "jobs"))
        for raw in rows:
            row = job_row(pool, repo, workflow, raw)
            if raw["status"] in ACTIVE:
                snapshot["jobs"].append(row)
            elif raw["status"] == "completed" and stamp(row["completed_at"]) and stamp(row["completed_at"]) >= cutoff:
                jobs.setdefault((repo, row["id"]), row)
        if attempt != current or workflow["status"] == "completed":
            known[key] = workflow["updated_at"]
    if workflow["status"] in ACTIVE:
        active[run_id] = True
        snapshot["runs"].append({key: workflow.get(key) for key in
                                 ("id", "status", "path", "head_branch", "event", "created_at", "run_attempt")})
    else:
        active.pop(run_id, None)


def sample(config, directory):
    settings = config["sample"]
    with lock(directory, "telemetry.lock"):
        now = utcnow()
        cursor_path = directory / "sample-cursor.json"
        cursor = load_json(cursor_path, {"repos": {}})
        interval = timedelta(seconds=max(60, settings["min_repo_interval_seconds"]))
        if cursor.get("at") and now - stamp(cursor["at"]) < interval:
            print("Sample skipped inside minimum poll interval")
            return 0
        gh = GitHub(settings["max_api_calls"], settings["min_api_remaining"])
        gh.check_quota()
        inventory = discover(gh, config, cursor, now)
        entries = cursor["repos"]
        candidates = sorted((entries.get(repo, {}).get("polled_at", ""), pool, repo)
                            for pool, repos in inventory.items() for repo in repos)
        jobs_path = directory / "jobs.jsonl"
        jobs = {(row["repo"], row["id"]): row for row in read_rows(jobs_path)}
        recorded_ids = set(jobs)
        snapshots = []
        errors = []
        initial = timedelta(minutes=settings["initial_lookback_minutes"])
        # Persist an admission before network calls, including a failed or interrupted poll.
        cursor["at"] = now.isoformat()
        atomic_lines(cursor_path, [cursor])
        for _, pool, repo in candidates:
            entry = entries.setdefault(repo, {})
            polled = utcnow()
            if entry.get("polled_at") and polled - stamp(entry["polled_at"]) < interval:
                continue
            entry["polled_at"] = polled.isoformat()
            try:
                snapshot = sample_repo(gh, pool, repo, entry, now, initial, jobs)
                snapshot["at"] = iso(utcnow())
                snapshots.append(snapshot)
            except BudgetExhausted:
                break
            except CommandError as exc:
                errors.append({"repo": repo, "reason": str(exc)})
        record = {"at": iso(now), "api_calls": gh.calls,
                  "expected_repos": {pool: len(repos) for pool, repos in inventory.items()},
                  "repos": snapshots, "errors": errors}
        samples_path = directory / "samples.jsonl"
        new_jobs = [row for key, row in jobs.items() if key not in recorded_ids]
        append_rows(jobs_path, new_jobs)
        append_rows(samples_path, [record])
        atomic_lines(cursor_path, [cursor])
    print(f"Recorded {len(new_jobs)} new jobs, {len(snapshots)}/{len(candidates)} repositories, "
          f"{len(errors)} API errors")
    for pool, repos in inventory.items():
        covered = [row for row in snapshots if row["pool"] == pool]
        print(f"{pool}: {len(covered)}/{len(repos)} repositories, "
              f"{sum(run['status'] == 'queued' for row in covered for run in row['runs'])} queued runs, "
              f"{sum(run['status'] == 'in_progress' for row in covered for run in row['runs'])} in-progress runs, "
              f"{sum(job['status'] == 'queued' for row in covered for job in row['jobs'])} queued jobs, "
              f"{sum(job['status'] == 'in_progress' for row in covered for job in row['jobs'])} in-progress jobs")
    for error in errors:
        print(f"{error['repo']}: {error['reason']}", file=sys.stderr)
    return int(bool(errors))


def percentile(values, fraction):
    if not values:
        return None
    return sorted(values)[math.ceil(len(values) * fraction) - 1]


def metrics(jobs, snapshots, limit, since, now, thresholds):
    hours = defaultdict(list)
    waits = []
    timeline = Counter()
    minutes = Counter()
    missing_waits = 0
    for job in jobs:
        started, completed = stamp(job["started_at"]), stamp(job["completed_at"])
        if job["duration_seconds"]:
            begin, end = max(started, since), min(completed, now)
            if begin < end:
                minutes[job["runner"]] += (end - begin).total_seconds() / 60
                if job["runner"] == "hosted":
                    timeline[begin] += 1
                    timeline[end] -= 1
        if job["runner"] == "hosted" and job["wait_seconds"] is not None and since <= started <= now:
            wait = job["wait_seconds"] / 60
            waits.append(wait)
            hour = started.replace(minute=0, second=0, microsecond=0)
            hours[iso(hour)].append(wait)
        elif job["runner"] == "hosted" and job["wait_seconds"] is None:
            missing_waits += 1
    completed_ids = {(job["repo"], job["id"]) for job in jobs}
    ongoing = {}
    snapshot_peak = 0
    periods = []
    for at, observations in snapshots.items():
        active = [job for repo in observations for job in repo["jobs"]]
        for repo in observations:
            observed = stamp(repo["at"])
            running = [job for job in repo["jobs"] if job["runner"] == "hosted" and job["status"] == "in_progress"]
            snapshot_peak = max(snapshot_peak, len(running))
            for job in running:
                key = job["repo"], job["id"]
                start = stamp(job["started_at"])
                if key not in completed_ids and start and max(start, since) < observed:
                    ongoing[key] = (max(start, since), observed)
        queued = [job for job in active if job["status"] == "queued"]
        if queued:
            oldest = max((max(0, (stamp(repo["at"]) - stamp(job["created_at"])).total_seconds() / 60)
                          for repo in observations for job in repo["jobs"]
                          if job["status"] == "queued" and job["created_at"]), default=0)
            periods.append({"at": at, "queued_jobs": len(queued), "oldest_minutes": round(oldest, 2)})
    for begin, end in ongoing.values():
        timeline[begin] += 1
        timeline[end] -= 1
    current = peak = 0
    for instant in sorted(timeline):
        current += timeline[instant]
        peak = max(peak, current)
    hourly = {hour: percentile(values, 0.9) for hour, values in sorted(hours.items())}
    significant = sum(wait > thresholds["significant_minutes"] for wait in hourly.values())
    return {
        "jobs": len(jobs), "jobs_by_runner": dict(Counter(job["runner"] for job in jobs)),
        "runner_minutes": round(sum(minutes.values()), 2),
        "hosted_runner_minutes": round(minutes["hosted"], 2),
        "peak_hosted": max(peak, snapshot_peak), "plan_limit": limit,
        "queue_wait_minutes": {label: percentile(waits, fraction) for label, fraction in
                               (("p50", 0.5), ("p90", 0.9), ("p99", 0.99), ("max", 1))},
        "wait_observations": len(waits), "hosted_jobs_missing_wait": missing_waits,
        "active_hours": len(hours), "significant_hours": significant,
        "significant_fraction": significant / len(hours) if hours else None,
        "slow_hours": {hour: wait for hour, wait in hourly.items() if wait > thresholds["slow_minutes"]},
        "worst_queue_hours": sorted(hourly.items(), key=lambda row: row[1], reverse=True)[:5],
        "worst_snapshots": sorted(periods, key=lambda row: (row["queued_jobs"], row["oldest_minutes"]),
                                  reverse=True)[:5],
    }


def build_report(config, jobs, samples, since, now):
    pools = {}
    thresholds = config["thresholds"]
    for pool, settings in config["pools"].items():
        pool_jobs = [job for job in jobs if job["pool"] == pool]
        snapshots = {row["at"]: [repo for repo in row["repos"] if repo["pool"] == pool] for row in samples}
        repo_jobs = defaultdict(list)
        for job in pool_jobs:
            repo_jobs[job["repo"]].append(job)
        repo_samples = defaultdict(dict)
        for at, repos in snapshots.items():
            for repo in repos:
                repo_samples[repo["repo"]][at] = [repo]
        limit = settings.get("plan_limit", PLAN_LIMITS["Free"])
        pools[pool] = metrics(pool_jobs, snapshots, limit, since, now, thresholds)
        pools[pool]["coverage"] = {
            "samples": len(samples),
            "latest_at": samples[-1]["at"] if samples else None,
            "latest_repos": len(next(reversed(snapshots.values()), [])),
            "latest_expected_repos": samples[-1]["expected_repos"].get(pool, 0) if samples else 0,
            "observed_repos": len(repo_samples),
            "partial_samples": sum(len(snapshots[row["at"]]) < row["expected_repos"].get(pool, 0)
                                   for row in samples),
        }
        pools[pool]["repos"] = {repo: metrics(repo_jobs[repo], repo_samples[repo], limit, since, now, thresholds)
                                for repo in sorted(repo_jobs.keys() | repo_samples.keys())}
    frdminc = pools["frdminc"]
    fraction = frdminc["significant_fraction"]
    if fraction is None:
        verdict = "Insufficient hosted-job wait data to assess frdminc capacity."
    else:
        significant = fraction > thresholds["significant_active_hour_fraction"]
        result = "Yes" if significant else "No"
        verdict = (f"{result} by the wait threshold ({frdminc['significant_hours']}/{frdminc['active_hours']} "
                   f"active UTC hours). Peak observed hosted jobs: {frdminc['peak_hosted']}/{frdminc['plan_limit']}. "
                   "Waits alone do not identify their cause.")
    return {"since": iso(since), "through": iso(now), "pools": pools, "thresholds": thresholds,
            "plan_limits": PLAN_LIMITS, "plan_limits_source": LIMITS_URL, "verdict": verdict}


def print_metrics(label, data):
    wait = " ".join(f"{key}={value:.2f}" if value is not None else f"{key}=n/a"
                    for key, value in data["queue_wait_minutes"].items())
    print(f"{label}: {data['jobs']} jobs, {data['runner_minutes']:.2f} runner-min "
          f"({data['hosted_runner_minutes']:.2f} hosted), peak hosted {data['peak_hosted']}/{data['plan_limit']}")
    print(f"  Hosted wait (min, n={data['wait_observations']}): {wait}; "
          f"{len(data['slow_hours'])}/{data['active_hours']} slow hours")
    for hour, value in data["worst_queue_hours"]:
        print(f"  {hour} hourly p90 {value:.2f} min")
    for snapshot in data["worst_snapshots"]:
        print(f"  {snapshot['at']} snapshot: {snapshot['queued_jobs']} queued, "
              f"oldest {snapshot['oldest_minutes']:.2f} min")


def report(config, directory, days, as_json):
    now = utcnow()
    since = now - timedelta(days=days)
    with lock(directory, "telemetry.lock"):
        jobs = [row for row in read_rows(directory / "jobs.jsonl")
                if since <= stamp(row["completed_at"]) <= now]
        samples = [row for row in read_rows(directory / "samples.jsonl") if since <= stamp(row["at"]) <= now]
    data = build_report(config, jobs, samples, since, now)
    if as_json:
        print(json.dumps(data, indent=2))
        return 0
    print(f"CI pools {data['since']} through {data['through']} (UTC)")
    for pool, metrics_data in data["pools"].items():
        coverage = metrics_data["coverage"]
        print_metrics(pool, metrics_data)
        print(f"  Coverage: {coverage['samples']} snapshots, {coverage['partial_samples']} partial, "
              f"{coverage['observed_repos']} distinct repos; latest "
              f"{coverage['latest_repos']}/{coverage['latest_expected_repos']} repos")
        for repo, item in metrics_data["repos"].items():
            if item["jobs"] or item["worst_snapshots"] or item["peak_hosted"]:
                print_metrics(f"  {repo}", item)
    print("GitHub standard hosted jobs")
    for plan, limit in PLAN_LIMITS.items():
        print(f"  {plan:12} {limit:3}")
    print(LIMITS_URL)
    print(f"Is frdminc capacity still a significant bottleneck? {data['verdict']}")
    return 0


class GitMirror:
    def __init__(self, path, *, filtered):
        self.binary = os.environ.get("ADE_CI_POOLS_GIT", "git")
        self.path = path
        self.filtered = filtered
        if not path.exists():
            run([self.binary, "init", "--bare", str(path)])

    def git(self, *args, **kwargs):
        return run([self.binary, "-C", str(self.path), *args], **kwargs)

    def fetch(self, url, namespace):
        result = self.git("ls-remote", "--symref", url, "HEAD")
        default = next((line.split()[1] for line in result.stdout.splitlines()
                        if line.startswith("ref: refs/heads/")), None)
        if not default:
            raise CommandError("remote default branch unavailable")
        options = ["--filter=tree:0"] if self.filtered else []
        self.git("fetch", "--prune", "--no-tags", "--no-write-fetch-head", *options,
                 url, f"+refs/heads/*:refs/{namespace}/*", timeout=240)
        prefix = f"refs/{namespace}/"
        refs = self.git("for-each-ref", "--format=%(objectname) %(refname)", prefix)
        branches = {}
        for line in refs.stdout.splitlines():
            sha, ref = line.split()
            if not SHA.fullmatch(sha) or not ref.startswith(prefix):
                raise CommandError("unexpected mirror ref")
            branches["refs/heads/" + ref.removeprefix(prefix)] = sha
        if default not in branches:
            raise CommandError("remote default absent from fetched refs")
        return default, branches

    def ancestor(self, old, new):
        return self.git("merge-base", "--is-ancestor", old, new, codes=(0, 1)).returncode == 0

    def absent(self, url, ref):
        result = self.git("ls-remote", "--exit-code", "--refs", url, ref, codes=(0, 2))
        return result.returncode == 2

    def push(self, url, ref, sha, env, *, observed=None):
        # A deletion requires compare-and-swap against the inspected tip.
        # Ordinary updates have no lease or force and obey Git's fast-forward check.
        lease = [f"--force-with-lease={ref}:{observed}"] if observed else []
        self.git("-c", "credential.helper=", "-c", "http.followRedirects=false",
                 "push", "--porcelain", *lease, url, f"{sha}:{ref}", env=env, timeout=180)


def sync_repo(mirror, upstream_url, fork_url, state, env=None):
    default, upstream = mirror.fetch(upstream_url, "upstream")
    fork_default, fork = mirror.fetch(fork_url, "fork")
    previously_seen = set(state.get("upstream_refs", []))
    last_synced = state.setdefault("last_synced", {})
    updates = {}
    failed = False
    counts = Counter()
    for ref in [default, *sorted(upstream.keys() - {default})]:
        old, new = fork.get(ref), upstream[ref]
        if old == new:
            last_synced[ref] = new
            counts["current"] += 1
            continue
        if old and not mirror.ancestor(old, new):
            action = "ahead" if mirror.ancestor(new, old) else "diverged"
            print(f"  skip {action} {ref}")
            counts[action] += 1
            failed = True
            continue
        action = "fast-forward" if old else "create"
        try:
            if env is not None:
                mirror.push(fork_url, ref, new, env)
                last_synced[ref] = new
                updates[ref.removeprefix("refs/heads/")] = new
            counts[action] += 1
        except CommandError as exc:
            print(f"  failed {action} {ref}: {exc}")
            failed = True

    for ref in sorted(fork.keys() - upstream.keys()):
        old = fork[ref]
        synced = last_synced.get(ref)
        # Compare with the last common tip first, retaining unmerged fork work.
        merged = mirror.ancestor(old, upstream[default]) if ref in previously_seen and ref != fork_default else False
        if ref not in previously_seen or ref == fork_default or not (
            merged or (synced and mirror.ancestor(old, synced))
        ):
            counts["retained fork ref"] += 1
            continue
        try:
            if env is not None:
                if not mirror.absent(upstream_url, ref):
                    print(f"  skip recreated upstream ref {ref}")
                    failed = True
                    continue
                mirror.push(fork_url, ref, "", env, observed=old)
                last_synced.pop(ref, None)
            counts["delete"] += 1
        except CommandError as exc:
            print(f"  failed delete {ref}: {exc}")
            failed = True
    # Keep evidence for retrying a failed or currently unsafe deletion.
    state["upstream_refs"] = sorted(upstream.keys() | (previously_seen & fork.keys()))
    print("  " + ", ".join(f"{action}={count}" for action, count in sorted(counts.items())))
    return failed, updates


def first_sync_runs(gh, owner, first):
    total = 0
    for name, updates in first["updates"].items():
        for workflow in gh.pages(f"repos/{owner}/{name}/actions/runs", "workflow_runs",
                                 event="push", created=f"{first['started_at']}..{first['window_end']}"):
            if updates.get(workflow["head_branch"]) == workflow["head_sha"]:
                total += 1
    return total


def sync_forks(config, directory, cache, apply):
    settings = config["sync"]
    owner = settings["fork_owner"]
    if any(not NAME.fullmatch(name) or name in {".", ".."} for name in
           [owner, settings["upstream"], *settings["repos"]]):
        raise CommandError("invalid configured repository or account name")
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = None
    state_path = directory / "sync.json"
    with lock(directory, "sync.lock"):
        state = load_json(state_path, {"repos": {}})
        started = utcnow()
        if apply:
            gh_binary = os.environ.get("ADE_CI_POOLS_GH", "gh")
            token = run([gh_binary, "auth", "token", "--hostname", "github.com", "--user", owner]).stdout.strip()
            if not token:
                raise CommandError("fork account credential unavailable")
            env = {**os.environ, "GIT_ASKPASS": str(ROOT / "bin/ade-ci-pools"), "GIT_TERMINAL_PROMPT": "0",
                   "ADE_CI_PUSH_TOKEN": token, "ADE_CI_PUSH_USER": owner}
        failed = False
        first = state.get("first")
        recording_first = apply and first is None
        if recording_first:
            first = {"started_at": iso(started), "updates": {}}
        cache_mode = cache if apply else cache / "dry-run"
        cache_mode.mkdir(mode=0o700, exist_ok=True)
        for name in settings["repos"]:
            upstream = f"{settings['upstream']}/{name}"
            fork = f"{owner}/{name}"
            print(f"{upstream} -> {fork} ({'apply' if apply else 'dry-run'})", flush=True)
            try:
                mirror = GitMirror(cache_mode / f"{name}.git", filtered=not apply)
                repo_state = state["repos"].setdefault(name, {})
                error, updates = sync_repo(mirror, f"https://github.com/{upstream}.git",
                                           f"https://github.com/{fork}.git", repo_state, env)
                failed |= error
                if apply:
                    if recording_first:
                        first["updates"][name] = updates
                        first["window_end"] = iso(utcnow() + timedelta(minutes=5))
                        state["first"] = first
                    atomic_lines(state_path, [state])
            except CommandError as exc:
                print(f"  failed: {exc}")
                failed = True
        if apply and first and not first.get("final"):
            try:
                gh = GitHub(40, config["sample"]["min_api_remaining"])
                gh.check_quota()
                first["observed_runs"] = first_sync_runs(gh, owner, first)
                first["final"] = started > stamp(first["window_end"]) + timedelta(minutes=15)
                atomic_lines(state_path, [state])
                print(f"First sync: {first['observed_runs']} matching push workflow runs "
                      f"({'final' if first['final'] else 'provisional'})")
            except CommandError as exc:
                print(f"First sync run count unavailable: {exc}")
                failed = True
        elif not apply:
            print("Dry-run: 0 pushes and 0 workflow runs triggered")
    return int(failed)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "config/ci-pools.toml")
    parser.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/djbclark-ade/ci-pools")
    parser.add_argument("--cache-dir", type=Path, default=Path.home() / ".cache/djbclark-ade/ci-forks")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sample")
    summary = commands.add_parser("report")
    summary.add_argument("--days", type=int, default=7)
    summary.add_argument("--json", action="store_true")
    sync = commands.add_parser("sync-forks")
    sync.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "report" and not 1 <= args.days <= 365:
        parser.error("--days must be between 1 and 365")
    try:
        config = tomllib.loads(args.config.read_text())
        if args.command == "sample":
            return sample(config, args.state_dir)
        if args.command == "report":
            return report(config, args.state_dir, args.days, args.json)
        return sync_forks(config, args.state_dir, args.cache_dir, args.apply)
    except (OSError, ValueError, KeyError, TypeError, CommandError) as exc:
        # Keep unexpected external metadata and subprocess output out of logs.
        detail = str(exc) if isinstance(exc, CommandError) else type(exc).__name__
        print(f"ade-ci-pools: {args.command}: {detail}", file=sys.stderr)
        return 3
