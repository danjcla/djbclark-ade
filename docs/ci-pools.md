# GitHub Actions CI pools

The frdminc organization and the danjcla account have separate standard hosted runner pools.
`ade-ci-pools` measures both and maintains the danjcla forks. The per-run routing decision
is tracked separately and depends on [PR #1710](https://github.com/frdminc/djbclark-ade/pull/1710).

## Collecting data

`bin/ade-ci-pools sample` uses the active GitHub CLI account to read Actions metadata.
It refreshes the inventory of visible frdminc repositories hourly and samples the seven
configured danjcla forks. Repositories are polled oldest first, at most once per minute,
with a cap of 185 REST calls per invocation and a 500-call core quota reserve. API pages
contain at most 100 records. Each repository starts with a one-hour completion lookback,
then advances its own watermark. The run query overlaps that watermark and continues to
poll previously observed active runs even after they age out of the creation window.
An old run first rerun outside that window can be missed. Repository coverage can also lag
on a busy sample or after an API error. In-flight metadata is a collection of observations
made throughout the sample.

The sampler captures queued and in-progress runs and jobs, including other active states
such as approval waits. Completed job records contain repository, workflow path, event,
branch, runner classification, conclusion, timestamps, queue wait
(`started_at - created_at`), and duration (`completed_at - started_at`).
Execution timestamps for jobs without a runner are excluded from wait and runtime
calculations. Group and labels identify recognized hosted and self-hosted runners.
Ambiguous runners stay unknown. Standard hosted labels allow classification when
GitHub omits the runner group. GitHub may delay job creation until a dependency,
approval, or workflow concurrency slot clears, so job wait excludes time before
the job was created and can include delays unrelated to runner capacity.

The sampler stores `jobs.jsonl`, `samples.jsonl`, and its cursor under
`~/.local/state/djbclark-ade/ci-pools/`. It serializes reads and writes with a lock,
appends telemetry and atomically replaces the cursor, and deduplicates completed jobs by repository and job ID.
It stores metadata only. The files retain data for subsequent reports.

## Fork synchronization

Run `bin/ade-ci-pools sync-forks` to preview. The tool fetches the upstream and fork
heads into separate namespaces in a bare cache under
`~/.cache/djbclark-ade/ci-forks/`. Dry-run uses its own tree-filtered cache; the apply
cache retains full objects for pushes. The upstream default branch is processed first.
With `--apply`, the tool pushes exact upstream commit SHAs using ordinary
fast-forward refspecs. Ahead and diverged branches are reported and skipped. A
failed branch does not stop work on the rest.

Deletion requires evidence from a prior apply that the upstream branch existed.
Its fork tip must be an ancestor of the current upstream default or its last
known common SHA. The fork default is excluded from deletion. Apply rechecks
that the upstream branch remains absent and guards the delete against the
observed fork SHA with a lease. An ordinary update never uses a forced refspec
or a lease. A concurrent fork advance causes the delete to fail instead of
deleting the unseen tip. Branches already absent upstream when the job first
runs lack deletion evidence and are retained.

Apply obtains the danjcla credential via `gh auth token --user danjcla`.
The Git password helper receives it through the push environment. The active
GitHub CLI account stays as it was. Verify the danjcla credential has Workflows
write before enabling apply, since updating refs containing workflow changes
may require it.

Pushes can trigger the workflows currently enabled in the forks. Apply saves
the successful first-sync branch and SHA pairs and recounts matching push runs
on later syncs to allow delayed registration. The first count is provisional.
The count covers matching runs in the first sync window plus five minutes
and is finalized after another 15 minutes. A dry-run triggers zero runs.

Exit codes for sync are 0 for success, 1 for skipped ahead/diverged branches or
per-branch failures, 2 for usage, and 3 for environment or credentials.

## Scheduling and the December 27 decision

The inventory offers two unchosen, five-minute jobs for vps-hub.
The lead installs them there after reviewing the dry-run, danjcla permissions,
and the projected first-sync cost. Keep the two inventory intervals and
`config/ci-pools.toml` in sync. Start collection on December 20, 2026 and review
daily with `bin/ade-ci-pools report --days 1`. Record the first-sync run count
once the apply job has run. Leave per-run routing with its
follow-up.

On December 27, run `bin/ade-ci-pools report --days 7` and save the JSON with
`--json` for further comparison. Check sample coverage and inspect the worst
queued snapshots and hourly p90 values. By default an active hour has at least
one measured hosted-job wait, a slow hour has a p90 above five minutes, and
significant delay means a p90 above ten minutes in more than 10% of active UTC
hours. Queue percentiles use nearest rank. Runner-minutes come from completed
jobs and are clipped to the report window. Hosted peak combines measured job
intervals and in-progress observations and is a lower bound. Queued snapshot totals
combine repositories observed during one sweep. Repo peaks use the
same shared account plan limit.

Recommend Enterprise if the frdminc wait threshold is exceeded and the queued
periods line up with the hosted pool approaching its limit. Check approval
waits, workflow concurrency, runner labels and coverage before attributing
over-limit waits to plan capacity. Keep Free if the threshold stays below the
configured cutoff with adequate coverage. Extend measurement if the week has
substantial gaps or the attribution is unclear.

| GitHub plan | Concurrent standard hosted jobs |
| --- | ---: |
| Free | 20 |
| Pro | 40 |
| Team | 60 |
| Enterprise | 500 |

See [GitHub Actions limits](https://docs.github.com/en/actions/reference/limits).
