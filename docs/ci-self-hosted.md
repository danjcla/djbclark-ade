# Staged private GitHub Actions runner setup

The 2026-12-26 rollout moves private Linux x64 CI to self-hosted capacity on
`vps-hub` and `bigmac`. Blacksmith is the immediate bridge and ongoing overflow.
These templates are for an operator-approved pilot. Apply them only after
reviewing the current plan, capacity, network rules and registration mechanism.

## GitHub access

In **frdminc → Settings → Actions → Runner groups**, create the group with the
following desired state. The repository names represent the initial allowlist.
Check that each repository is still private before adding it.

```yaml
name: frdminc-self-hosted
visibility: selected
allows_public_repositories: false
repositories:
  - frdminc/techno-euphora
  - frdminc/hyades-bench
  - frdminc/ci-image-plektra-ghcr-staging
  - frdminc/peer-link
  - frdminc/site-private-dann
```

Confirm custom groups are available on the current org plan in the settings UI.
Keep the bridge in place if the private group cannot be provisioned.
Record the assigned group ID for the registration controller. At the org and
repository Actions settings, require approval for all external contributors
where applicable, and leave private fork workflow execution disabled. If a
repository must enable private fork runs, enforce the self-hosted boundary with
selected trusted workflows pinned to protected refs in the runner group, or
keep that repository out of the group. Approval alone never authorizes a fork
job on these runners. Keep public repositories and public fork PRs outside the
group and avoid `pull_request_target` jobs that check out or execute PR code.

Example for a trusted private same-repository job:

```yaml
permissions:
  contents: read
jobs:
  checks:
    if: github.event_name == 'push' || github.event_name == 'workflow_dispatch' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)
    runs-on:
      group: frdminc-self-hosted
      labels: [self-hosted, linux, x64, vps-hub]
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
```

See [runner group access controls](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/manage-access) and
[ephemeral runner registration](https://docs.github.com/en/actions/reference/runners/self-hosted-runners).
The operator waived the third-party isolation concern for eligible internal
`frdminc` jobs. Runner access still grants code execution on the selected
runner and network. Review workflows individually before enrollment.

## vps-hub — two rootless Podman slots

Host snapshot on Dec 26: NixOS x86_64, 8 vCPU, 23 GiB RAM (~7.9 GiB free),
4 GiB swap, Podman available, and Gradle cache on tailnet TCP 5071. Start with
1.5 CPUs and 2.5 GiB per job. Two instances cap nominal runner consumption at
3 CPUs and 5 GiB, leaving headroom for the cache and agents. Tune only after
observing queueing, cgroup pressure and Gradle cache latency with both slots
busy.

First build an Ubuntu 24.04 x64 image with a reviewed GitHub Actions runner
release unpacked in `/opt/actions-runner`, runner OS dependencies and Git.
Build it elsewhere, verify the upstream runner archive checksum and stage
the immutable image in the dedicated rootless storage under the tag below.
Set the image USER to an unprivileged user who owns the runner directory.
Include only tools needed by the migrated jobs. Container actions and services
require separate runtime support, so use the bridge for such jobs until proven.

Merge the following NixOS template into the staged host configuration. Set
`uid` and both subordinate ranges after checking allocations. Migrate one
slot at a time. This module declares exactly two manually started units.

```nix
{ pkgs, ... }:
let
  uid = 992;
  subId = 240000;
  slot = number: {
    description = "Ephemeral private CI runner slot ${number}";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    serviceConfig = {
      User = "ade-ci-runner";
      Group = "ade-ci-runner";
      RuntimeDirectory = "ade-ci-slot-${number}";
      Environment = "XDG_RUNTIME_DIR=/run/ade-ci-slot-${number}";
      LoadCredential = "runner.jit:/run/ade-ci-control/slot-${number}.jit";
      CPUQuota = "150%";
      MemoryMax = "2560M";
      MemorySwapMax = "0";
      TasksMax = 512;
      Delegate = true;
      Restart = "no";
      RuntimeMaxSec = "40min";
      TimeoutStopSec = "30s";
      ExecStart = pkgs.writeShellScript "ade-ci-slot-${number}" ''
        set -eu
        exec ${pkgs.podman}/bin/podman run --rm --pull=never \
          --name ade-ci-slot-${number} --cgroups=disabled \
          --network=pasta --cap-drop=ALL --security-opt=no-new-privileges \
          --entrypoint=/bin/bash -i localhost/ade-actions-ubuntu-2404:validated \
          -ec 'cd /opt/actions-runner; IFS= read -r jit; exec ./run.sh --jitconfig "$jit"' \
          < "$CREDENTIALS_DIRECTORY/runner.jit"
      '';
      ExecStopPost = "-${pkgs.podman}/bin/podman rm -f --ignore ade-ci-slot-${number}";
    };
    path = [ pkgs.shadow pkgs.passt ];
  };
in {
  virtualisation.podman.enable = true;
  users.groups.ade-ci-runner = {};
  users.users.ade-ci-runner = {
    isSystemUser = true;
    inherit uid;
    group = "ade-ci-runner";
    home = "/var/lib/ade-ci-runner";
    createHome = true;
    subUidRanges = [{ startUid = subId; count = 65536; }];
    subGidRanges = [{ startGid = subId; count = 65536; }];
  };
  systemd.services = {
    ade-ci-slot-1 = slot "1";
    ade-ci-slot-2 = slot "2";
  };
}
```

An operator-controlled registration controller generates one fresh JIT config
per slot using the org `generate-jitconfig` endpoint with the group ID,
unique name, labels `self-hosted,linux,x64,vps-hub`, and work folder `_work`.
Supply the encoded value as a newline-terminated root-only file at the
`LoadCredential` path. Keep registration credentials on the controller.
Remove the input file after systemd copies it. Replenish only the two named
slots after they exit, with a fresh registration each time. Capture runner
diagnostics externally before the container disappears and check for stale
registrations or containers on recovery. Verify rootless user namespace
helpers, image permissions, cgroup inheritance and cleanup on a disposable
host before enabling any replenishment.

Publish no ports, mount no host sockets, home directories or caches, and
deny container access to host and tailnet services by default. Allow TCP 5071
only if a workflow explicitly needs an approved cache route. Before pilot
approval, verify the runner cannot bind or interfere with 5071 and benchmark
the service under two representative jobs. Keep the systemd budget even when
using the cache.

## bigmac — disposable Ubuntu guests

Reserve one slot initially. Admission must cover the entire guest lifetime.
Use the existing local CI decision and memory admission via `bgrun` and keep
the controller command in the foreground until guest teardown. The same
org group applies, with a `bigmac` host label. Use actual runner architecture:
native Ubuntu arm64 matches `[self-hosted, linux, arm64, bigmac]`. An arm64
runner with Rosetta-backed amd64 tooling still advertises arm64. Keep jobs
requiring an x64 runner on vps-hub or Blacksmith until an x64 guest userspace
and runner pass the matching canary.

Tart path: prepare a clean, powered-off Ubuntu 24.04 arm64 base
`ade-ci-ubuntu2404` with the verified runner, SSH, and a dedicated
unprivileged guest user. Trust the clone's provisioned host key explicitly.
Keep the base free of runner registrations, host mounts and credentials.
Supply one newline-terminated JIT payload on standard input. The following
controller script is a template for an approved headless admission command
(`BG_OFFLOAD=0 ~/.local/bin/bgrun <controller-script>`).

```bash
#!/usr/bin/env bash
set -euo pipefail
vm="ade-ci-$(uuidgen)"
tart clone ade-ci-ubuntu2404 "$vm"
cleanup() {
  tart stop "$vm" || true
  tart delete "$vm"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
tart run --no-graphics "$vm" </dev/null &
ip=$(tart ip --wait 120 "$vm")
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes "ade-ci@$ip" \
  'cd /opt/actions-runner && IFS= read -r jit && exec ./run.sh --jitconfig "$jit"'
```

The Tart clone uses APFS copy-on-write. Use an ephemeral guest network and
an isolated known-hosts file populated by the provisioning controller.
Provide external diagnostics and a controller timeout that runs cleanup.
Confirm the clone has been deleted before admitting another slot.

Kiri path: use the dedicated Ubuntu guest or container path documented in
[VM and container operations](../skills/vm-and-containers/SKILL.md). The Kiri
Docker context puts each disposable Ubuntu runner container inside the VM.
Rosetta can supply amd64 userspace where the pilot proves it compatible.
Use an image preloaded in the CI Kiri context and the same reviewed
runner image contract as Podman. Run the entire script through admitted
`bgrun`, with the one-time JIT payload on stdin.

```bash
#!/usr/bin/env bash
set -euo pipefail
name="ade-ci-$(uuidgen)"
cleanup() { docker --context kiri rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker --context kiri run --rm --pull=never --name "$name" \
  --platform linux/arm64 --cpus=2 --memory=3g --cap-drop=ALL \
  --security-opt=no-new-privileges --entrypoint=/bin/bash -i \
  ade-actions-ubuntu-2404:validated \
  -ec 'cd /opt/actions-runner; IFS= read -r jit; exec ./run.sh --jitconfig "$jit"'
```

Verify the dedicated Kiri context and disable host loopback relay before
admission. Prefer the Tart clone when a disposable whole guest is required.
Keep permanent macOS runners deferred. If a private macOS job appears,
coordinate Blacksmith with Skydive, use WarpBuild, or admit an on-demand Tart
guest.

## Personal private repositories

Blacksmith, WarpBuild and organization runner groups require an org. Transfer
an eligible private repository to `frdminc` after reviewing permissions,
integrations, protected branches and package ownership, then explicitly add
it to the selected group. If it stays in `djbclark/*`, register an ephemeral
runner using the repository-level JIT endpoint, omit the org group from
`runs-on` and use a separate repo-scoped registration and slot. The same
trusted-event and fork restrictions apply.

## Enforcement and cutover

1. **Bridge now.** Coordinate with Skydive to enable Blacksmith only for the
   five selected private repos, verify `blacksmith-2vcpu-ubuntu-2404`, and
   change workflows in those repos through separate reviewed PRs. Verify
   the first completed run in every repository. Keep the prior workflow
   revisions for rollback to an approved private runner.
2. **Pilot self-hosted.** Verify approval and visibility settings and a
   representative workflow per host. Confirm ephemeral teardown, log
   retention, runner labels, resource limits and Gradle cache telemetry.
   Move `techno-euphora` first once checks pass. Use path filters and workflow
   concurrency with `cancel-in-progress: true` to trim redundant runs.
   Preserve required-check behavior when adding filters (use an always-running
   check or aggregator if needed). The Dec 20–26 sample was 1,092 jobs,
   759 billed minutes and 116 actual minutes, about 6,500 billed minutes/mo
   at that pace. Cut over before consuming Blacksmith's 3,000 free minutes.
3. **Enforce.** Provision Python with PyYAML through the approved CI
   environment, then require a review check running
   `bin/ade-ci-label-lint --private /path/to/private-checkout` for changes to
   workflow YAML. Use explicit workflow files for narrow reviews. The lint
   checks literal labels, lists, and direct `matrix.os` or
   `matrix['os']` selectors with literal axes and include values. Review
   computed expressions, excluded matrix combinations, reusable workflow
   callers/callees and the actual GitHub runner-group settings separately.
   A same-line `# ade-ci-label-lint: allow-hosted <reason>` on a runner value
   or list header records a reviewed exception. Reserve `--allow-hosted`
   for an explicitly approved whole-scan override. Keep the check itself on
   an eligible private runner or run from an approved external review job.
4. **Dec 31 npm audit.** The Dec 26 review of `frdminc/paseo`
   `npm-release.yml` found `id-token: write` for OIDC and no reference to
   `paseo-api-2` or `paseo-3-api-key`. The operator should still inspect
   token expiry and usage directly at npmjs.com before Dec 31.
5. **Jan 1 review.** Recheck the GitHub allowance reset and actual
   provider usage with Skydive. Keep GitHub's metered cap at $0, review the
   75/90/100% alerts and verify they track the usable allowance. Compare
   Blacksmith consumption against its recurring allowance and move overflow
   back to owned capacity where possible. If either host fails its canary,
   pause its slots and return affected jobs to the approved bridge within
   budget.
