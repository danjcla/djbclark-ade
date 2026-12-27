import json
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

TOOL = Path(__file__).resolve().parents[1] / "bin/ade-ci-label-lint"


def run(*args):
    return subprocess.run([sys.executable, str(TOOL), *map(str, args)], capture_output=True, text=True)


def workflow(tmp_path, source, name="ci.yml"):
    directory = tmp_path / ".github" / "workflows"
    directory.mkdir(parents=True, exist_ok=True)
    file = directory / name
    file.write_text(textwrap.dedent(source).lstrip("\n"), encoding="utf-8")
    return file


@pytest.mark.parametrize("label", [
    "ubuntu-latest", "ubuntu-24.04", "ubuntu-22.04", "ubuntu-20.04",
    "ubuntu-slim", "ubuntu-24.04-arm", "ubuntu-22.04-arm", "ubuntu-26.04",
    "ubuntu-26.04-arm", "ubuntu-latest-8-cores",
    "macos-26", "macos-latest", "windows-2025", "windows-latest",
])
def test_hosted_labels(tmp_path, label):
    path = workflow(tmp_path, f"jobs:\n  build:\n    runs-on: {label}\n")
    result = run("--private", "--json", tmp_path, path)
    assert result.returncode == 1
    assert json.loads(result.stdout) == {
        "violations": [{"path": str(path), "line": 3, "job": "build", "label": label}],
        "errors": [],
    }


def test_sequences_mapping_matrix_and_non_job_text(tmp_path):
    workflow(tmp_path, """
        jobs:
          flow:
            runs-on: [self-hosted, ubuntu-22.04]
          block:
            runs-on:
              - self-hosted
              - windows-latest
          group:
            runs-on:
              group: private-group
              labels: macos-latest
          matrix:
            strategy:
              matrix:
                os: [self-hosted, ubuntu-24.04]
                unrelated: [ubuntu-20.04]
                include:
                  - os: macos-26
            runs-on: "${{ matrix['os'] }}"
          step:
            runs-on: self-hosted
            steps:
              - run: |
                  runs-on: ubuntu-latest
        """, "ci.yaml")
    result = run("--private", "--json", tmp_path)
    assert result.returncode == 1
    assert [item["label"] for item in json.loads(result.stdout)["violations"]] == [
        "ubuntu-22.04", "windows-latest", "macos-latest", "ubuntu-24.04", "macos-26",
    ]


def test_overrides_and_allowed_labels(tmp_path):
    workflow(tmp_path, """
        jobs:
          scalar:
            runs-on: 'ubuntu-latest' # ade-ci-label-lint: allow-hosted migration
          list:
            runs-on: [ubuntu-24.04, macos-26] # ade-ci-label-lint: allow-hosted migration
          block:
            runs-on: # ade-ci-label-lint: allow-hosted migration
              - ubuntu-22.04
          item:
            runs-on:
              - windows-latest # ade-ci-label-lint: allow-hosted migration
              - self-hosted
          allowed:
            runs-on: [self-hosted, blacksmith-2vcpu-ubuntu-2404, warp-ubuntu]
          called:
            uses: owner/repo/.github/workflows/test.yml@main
        """)
    assert run("--private", tmp_path).returncode == 0

    path = workflow(tmp_path, """
        jobs:
          missing-reason:
            runs-on: ubuntu-latest # ade-ci-label-lint: allow-hosted
          fake:
            runs-on:
              - ubuntu-latest
              - 'label # ade-ci-label-lint: allow-hosted fake'
        """, "extra.yml")
    result = run("--private", path)
    assert result.returncode == 1
    assert "missing-reason" in result.stdout
    assert "fake" in result.stdout
    assert run(path).returncode == 0
    assert run("--private", "--allow-hosted", path).returncode == 0


def test_bad_input_and_no_workflows(tmp_path):
    assert run("--private", tmp_path).returncode == 0
    assert run("--private").returncode == 2
    assert run("--private", tmp_path / "absent.yml").returncode == 2
    path = workflow(tmp_path, "jobs: [")
    result = run("--private", "--json", path)
    assert result.returncode == 2
    report = json.loads(result.stdout)
    assert report["violations"] == []
    assert str(path) in report["errors"][0]


@pytest.mark.parametrize("target_exists", [True, False])
@pytest.mark.parametrize("kind", ["file", "workflows", "github"])
def test_symlinks_are_rejected(tmp_path, target_exists, kind):
    repo = tmp_path / "repo"
    target = tmp_path / "outside"
    if kind == "file":
        link = repo / ".github" / "workflows" / "escape.yml"
        if target_exists:
            target.write_text("outside-content: [secret", encoding="utf-8")
    else:
        link = repo / ".github"
        if kind == "workflows":
            link /= "workflows"
        if target_exists:
            directory = target / "workflows" if kind == "github" else target
            directory.mkdir(parents=True)
            (directory / "escape.yml").write_text("outside-content: [secret", encoding="utf-8")
    link.parent.mkdir(parents=True)
    link.symlink_to(target, target_is_directory=kind != "file")
    for path in (repo, repo / ".github" / "workflows" / "escape.yml"):
        result = run("--private", "--json", path)
        assert result.returncode == 2
        assert "symlink" in json.loads(result.stdout)["errors"][0]
        assert "outside-content" not in result.stdout


@pytest.mark.parametrize("format_args", [[], ["--json"]])
def test_yaml_diagnostic_does_not_expose_source(tmp_path, format_args):
    path = workflow(tmp_path, "TOP_SECRET_KEY: [unclosed_token_12345")
    result = run("--private", *format_args, path)
    assert result.returncode == 2
    diagnostic = json.loads(result.stdout)["errors"][0] if format_args else result.stderr
    assert str(path) in diagnostic
    assert "invalid YAML (ParserError) at line 1, column" in diagnostic
    assert "TOP_SECRET_KEY" not in diagnostic
    assert "unclosed_token_12345" not in diagnostic


@pytest.mark.parametrize("source", [
    "jobs: " + "[" * 100 + "null" + "]" * 100,
    "cycle: &cycle [*cycle]\njobs: {}",
    "base: &n0 [self-hosted]\n" + "".join(
        f"node{i}: &n{i} [*n{i-1}, *n{i-1}, *n{i-1}, *n{i-1}]\n" for i in range(1, 10)
    ) + "jobs: {}",
])
def test_yaml_bounds(tmp_path, source):
    result = run("--private", "--json", workflow(tmp_path, source))
    assert result.returncode == 2
    assert "node/depth limit" in json.loads(result.stdout)["errors"][0]


@pytest.mark.parametrize(("matrix", "runner", "expected"), [
    ("{os: [[self-hosted, linux], [ubuntu-24.04]]}", "${{ matrix.os }}", "ubuntu-24.04"),
    ("{include: [{os: [self-hosted, ubuntu-24.04]}]}", "${{ matrix.os }}", "ubuntu-24.04"),
    ("{os: [ubuntu-24.04]}", "' ${{ matrix.os }} '", "ubuntu-24.04"),
    ("{os: [ubuntu-24.04]}", '"${{ matrix[ \'os\' ] }}"', "ubuntu-24.04"),
    ("{include: [{runner: {os: macos-26}}]}", "${{ matrix.runner.os }}", "macos-26"),
    ("{runner: [{os: [windows-latest]}]}", """'${{ matrix.runner[ "os" ] }}'""", "windows-latest"),
    ("{runner: {os: [ubuntu-24.04]}}", "${{ matrix.runner.os }}", "ubuntu-24.04"),
    ("{}", "[self-hosted, [linux, [ubuntu-24.04]]]", "ubuntu-24.04"),
    ("{}", "|\n      ubuntu-latest", "ubuntu-latest"),
    ("{}", ">\n      ubuntu-latest", "ubuntu-latest"),
])
def test_nested_and_padded_runner_labels(tmp_path, matrix, runner, expected):
    path = workflow(tmp_path, f"jobs:\n  build:\n    strategy:\n      matrix: {matrix}\n    runs-on: {runner}\n")
    result = run("--private", "--json", path)
    assert result.returncode == 1
    assert [violation["label"] for violation in json.loads(result.stdout)["violations"]] == [expected]


@pytest.mark.parametrize("source", [
    "jobs: {}\njobs: {build: {runs-on: ubuntu-latest}}",
    "jobs: {build: {runs-on: {labels: self-hosted, labels: ubuntu-latest}}}",
    "jobs: {build: {strategy: {matrix: {}, matrix: {os: [ubuntu-latest]}}}}",
    "jobs: { [a, b]: { runs-on: ubuntu-latest } }",
    "jobs: {42: {runs-on: ubuntu-latest}}",
    "jobs: {null: {runs-on: ubuntu-latest}}",
    "jobs: {~: {runs-on: ubuntu-latest}}",
    """jobs: {on: {runs-on: self-hosted}, "on": {runs-on: ubuntu-latest}}""",
    "jobs: {off: {runs-on: self-hosted}, off: {runs-on: ubuntu-latest}}",
])
def test_invalid_mapping_keys(tmp_path, source):
    result = run("--private", "--json", workflow(tmp_path, source))
    assert result.returncode == 2
    assert "key at line" in json.loads(result.stdout)["errors"][0]
    assert not result.stderr


def test_mapping_labels_header_waiver(tmp_path):
    path = workflow(tmp_path, """
        jobs:
          build:
            runs-on:
              group: private-group
              labels: # ade-ci-label-lint: allow-hosted migration
                - ubuntu-latest
        """)
    assert run("--private", path).returncode == 0


def test_repeated_matrix_lookup_is_bounded(tmp_path):
    labels = "\n".join("      - ${{ matrix.os }}" for _ in range(150))
    items = ", ".join(["self-hosted"] * 150)
    path = workflow(tmp_path, f"jobs:\n  build:\n    strategy:\n      matrix: {{os: [{items}]}}\n    runs-on:\n{labels}\n")
    result = run("--private", "--json", path)
    assert result.returncode == 2
    assert "matrix runner lookup exceeds traversal limit" in json.loads(result.stdout)["errors"][0]


@pytest.mark.parametrize("explicit", [False, True])
def test_symlinked_ancestor_above_repo_is_allowed(tmp_path, explicit):
    repo = tmp_path / "private" / "repo"
    path = workflow(repo, "jobs: {build: {runs-on: ubuntu-latest}}")
    alias = tmp_path / "host-alias"
    alias.symlink_to(repo.parent, target_is_directory=True)
    argument = alias / repo.name
    if explicit:
        argument /= path.relative_to(repo)
    result = run("--private", "--json", argument)
    assert result.returncode == 1
    assert [violation["label"] for violation in json.loads(result.stdout)["violations"]] == ["ubuntu-latest"]


def test_explicit_parent_traversal_through_workflow_symlink_is_rejected(tmp_path):
    repo = tmp_path / "repo"
    workflow(repo, "jobs: {}")
    outside = tmp_path / "outside" / "child"
    outside.mkdir(parents=True)
    (outside.parent / "escape.yml").write_text("jobs: {}", encoding="utf-8")
    alias = repo / ".github" / "workflows" / "alias"
    alias.symlink_to(outside, target_is_directory=True)
    result = run("--private", "--json", alias / ".." / "escape.yml")
    assert result.returncode == 2
    assert "symlink" in json.loads(result.stdout)["errors"][0]


@pytest.mark.parametrize(("matrix", "selector"), [
    ("{OS: [ubuntu-24.04]}", "matrix.os"),
    ("{OS: [ubuntu-24.04]}", "MATRIX.os"),
    ("{include: [{Runner: {OS: ubuntu-24.04}}]}", "MaTrIx.runner.os"),
])
def test_matrix_selectors_match_case_insensitively(tmp_path, matrix, selector):
    path = workflow(tmp_path, f"jobs:\n  build:\n    strategy:\n      matrix: {matrix}\n    runs-on: ${{{{ {selector} }}}}\n")
    result = run("--private", "--json", path)
    assert result.returncode == 1
    assert [violation["label"] for violation in json.loads(result.stdout)["violations"]] == ["ubuntu-24.04"]


@pytest.mark.parametrize("job_id", ["on", "off", "yes", "no", "true", "false", "y", "n"])
@pytest.mark.parametrize(("label", "exit_code"), [("self-hosted", 0), ("ubuntu-latest", 1)])
def test_unquoted_boolean_like_job_ids(tmp_path, job_id, label, exit_code):
    path = workflow(tmp_path, f"jobs: {{{job_id}: {{runs-on: {label}}}}}")
    result = run("--private", "--json", path)
    assert result.returncode == exit_code
    report = json.loads(result.stdout)
    assert report["errors"] == []
    assert [violation["job"] for violation in report["violations"]] == ([job_id] if exit_code else [])
@pytest.mark.parametrize(("expression", "violation"), [
    ("${{ vars.CI_RUNNER || 'groundbox-2vcpu-ubuntu-2404' }}", None),
    ("${{ vars.CI_RUNNER || 'groundbox-flex-2vcpu' }}", None),
    ('${{ VaRs.ci_runner||"ubicloud-standard-2-ubuntu-2404"}}', None),
    ("${{ vars.CI_RUNNER || 'blacksmith-2vcpu-ubuntu-2404' }}", None),
    ("${{ vars.CI_RUNNER || 'self-hosted' }}", None),
    ("${{ vars.CI_RUNNER || 'ubuntu-latest' }}", "ubuntu-latest"),
    ('${{ VARS.CI_RUNNER || "ubuntu-24.04" }}', "ubuntu-24.04"),
    ("${{  VaRs.ci_runner||'macos-26'}}", "macos-26"),
    ('${{ vars.CI_RUNNER || "windows-latest" }}', "windows-latest"),
    ("${{ vars.CI_RUNNER || 'ubuntu-latest' }} # ade-ci-label-lint: allow-hosted approved runner", None),
    ("${{ vars.CI_RUNNER || 'ubuntu-latest' }} # ade-ci-label-lint: allow-hosted", "ubuntu-latest"),
    ("${{ vars['CI_RUNNER'] || 'ubuntu-latest' }}", "ubuntu-latest"),
    ('${{ vars["CI_RUNNER"] || "macos-26" }}', "macos-26"),
    ("${{ VaRs[ 'ci_runner' ] || 'groundbox-flex-2vcpu' }}", None),
    ('${{ vars["CI_RUNNER"] || "ade-linux-x64" }}', None),
    ('${{ vars["CI_RUNNER"] || "ubuntu-latest" }} # ade-ci-label-lint: allow-hosted approved runner', None),
])
def test_variable_default(tmp_path, expression, violation):
    path = workflow(tmp_path, f"jobs:\n  build:\n    runs-on: {expression}\n")
    result = run("--private", "--json", path)
    assert result.returncode == (1 if violation else 0)
    assert json.loads(result.stdout) == {
        "violations": [{"path": str(path), "line": 3, "job": "build", "label": violation}] if violation else [],
        "errors": [],
    }


@pytest.mark.parametrize("flags", [[], ["--private"]])
def test_npm_token_secrets_rejected_public_and_private(tmp_path, flags):
    path = workflow(tmp_path, """
        env:
          WF_TOKEN: ${{ secrets.NPM_API_TOKEN }}
        jobs:
          publish:
            runs-on: ubuntu-latest # ade-ci-label-lint: allow-hosted npm-trusted-publishing
            env:
              NODE_AUTH_TOKEN: ${{ secrets.NODE_AUTH_TOKEN }}
            steps:
              - env:
                  NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
                run: npm publish --access public
        """, "publish-npm.yml")
    result = run(*flags, "--json", path)
    assert result.returncode == 1
    violations = json.loads(result.stdout)["violations"]
    assert [(v["job"], v["rule"], v["label"]) for v in violations] == [
        ("<workflow>", "npm-token-secret", "${{ secrets.NPM_API_TOKEN }}"),
        ("publish", "npm-token-secret", "${{ secrets.NODE_AUTH_TOKEN }}"),
        ("publish", "npm-token-secret", "${{ secrets.NPM_TOKEN }}"),
    ]
    assert run("--allow-npm-token", *flags, path).returncode == 0


def test_npm_token_waivers_and_github_packages_allowed(tmp_path):
    ok_path = workflow(tmp_path, """
        jobs:
          gh_pkg:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/setup-node@v6
                with:
                  registry-url: https://npm.pkg.github.com
              - env:
                  NODE_AUTH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
                run: npm publish
          waived:
            runs-on: ubuntu-latest
            steps:
              - env:
                  NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }} # ade-ci-label-lint: allow-npm-token legacy-fork
                run: npm publish
        """, "pkg.yml")
    assert run(ok_path).returncode == 0

    bad_waiver = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - env:
                  NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }} # ade-ci-label-lint: allow-npm-token
                run: npm publish
        """, "bad.yml")
    result = run("--json", bad_waiver)
    assert result.returncode == 1
    assert [v["rule"] for v in json.loads(result.stdout)["violations"]] == ["npm-token-secret"]


@pytest.mark.parametrize("runner", ["self-hosted", "blacksmith-2vcpu-ubuntu-2404", "warp-ubuntu-2404-x64-4x"])
def test_npm_publish_requires_github_hosted_runner(tmp_path, runner):
    path = workflow(tmp_path, f"""
        jobs:
          publish:
            runs-on: {runner}
            steps:
              - run: npm publish --access public --provenance
        """, "publish-npm.yml")
    result = run("--json", path)
    assert result.returncode == 1
    assert json.loads(result.stdout) == {
        "violations": [{"path": str(path), "line": 3, "job": "publish", "label": runner, "rule": "npm-publish-non-hosted"}],
        "errors": [],
    }
    assert run("--allow-npm-token", path).returncode == 0


def test_npm_publish_hosted_dry_run_stage_and_gh_pkg_rules(tmp_path):
    path = workflow(tmp_path, """
        jobs:
          oidc_publish:
            runs-on: ubuntu-latest # ade-ci-label-lint: allow-hosted npm-trusted-publishing
            permissions:
              id-token: write
            steps:
              - run: npm publish --access public --provenance
          dry_run:
            runs-on: self-hosted
            steps:
              - run: npm publish --dry-run
          staged:
            runs-on: self-hosted
            steps:
              - run: npm stage publish
          gh_pkg_self_hosted:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v6
                with:
                  registry-url: https://npm.pkg.github.com
              - env:
                  NODE_AUTH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
                run: npm publish
        """, "publish.yml")
    assert run("--private", path).returncode == 0


def test_npm_token_secrets_inside_run_scripts(tmp_path):
    path = workflow(tmp_path, """
        jobs:
          single:
            runs-on: ubuntu-latest
            steps:
              - run: echo "//registry.npmjs.org/:_authToken=${{ secrets.NPM_TOKEN }}" >> ~/.npmrc
          block:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  set -euo pipefail
                  # ${{ secrets.NPM_TOKEN }}
                  export NODE_AUTH_TOKEN="${{ secrets.NODE_AUTH_TOKEN }}"
                  npm publish --access public
          waived_header:
            runs-on: ubuntu-latest
            steps:
              - run: | # ade-ci-label-lint: allow-npm-token legacy-script
                  export NPM_TOKEN="${{ secrets.NPM_TOKEN }}"
          waived_line:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  export NODE_AUTH_TOKEN="${{ secrets.NODE_AUTH_TOKEN }}" # ade-ci-label-lint: allow-npm-token legacy-line
        """, "run-secrets.yml")
    result = run("--json", path)
    assert result.returncode == 1
    violations = json.loads(result.stdout)["violations"]
    assert [(v["job"], v["line"], v["rule"], v["label"]) for v in violations] == [
        ("single", 5, "npm-token-secret", "${{ secrets.NPM_TOKEN }}"),
        ("block", 12, "npm-token-secret", "${{ secrets.NODE_AUTH_TOKEN }}"),
    ]
    assert run("--allow-npm-token", path).returncode == 0


def test_npm_publish_backslash_continued_shell_lines(tmp_path):
    ok_path = workflow(tmp_path, """
        jobs:
          dry_run:
            runs-on: self-hosted
            steps:
              - run: |
                  npm publish \\
                    --access public \\
                    --dry-run
        """, "continued-ok.yml")
    assert run(ok_path).returncode == 0

    bad_path = workflow(tmp_path, """
        jobs:
          real_publish:
            runs-on: self-hosted
            steps:
              - run: |
                  # comment ending with backslash \\
                  npm publish \\
                    --access public
        """, "continued-bad.yml")
    result = run("--json", bad_path)
    assert result.returncode == 1
    assert [(v["job"], v["rule"], v["label"]) for v in json.loads(result.stdout)["violations"]] == [
        ("real_publish", "npm-publish-non-hosted", "self-hosted"),
    ]


def test_npm_publish_registry_url_hostname_parsing(tmp_path):
    spoof_path = workflow(tmp_path, """
        jobs:
          spoof:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v6
                with:
                  registry-url: https://evil.example/?next=https://npm.pkg.github.com
              - run: npm publish
        """, "spoof.yml")
    result = run("--json", spoof_path)
    assert result.returncode == 1
    assert [(v["job"], v["rule"], v["label"]) for v in json.loads(result.stdout)["violations"]] == [
        ("spoof", "npm-publish-non-hosted", "self-hosted"),
    ]

    gh_flag_ok = workflow(tmp_path, """
        jobs:
          gh_pkg:
            runs-on: self-hosted
            steps:
              - run: npm publish --registry https://npm.pkg.github.com
        """, "gh-flag.yml")
    assert run(gh_flag_ok).returncode == 0

    override_bad = workflow(tmp_path, """
        jobs:
          override:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v6
                with:
                  registry-url: https://npm.pkg.github.com
              - run: npm publish --registry https://registry.npmjs.org
        """, "override.yml")
    result = run("--json", override_bad)
    assert result.returncode == 1
    assert [(v["job"], v["rule"], v["label"]) for v in json.loads(result.stdout)["violations"]] == [
        ("override", "npm-publish-non-hosted", "self-hosted"),
    ]


def test_npm_publish_variable_default_non_hosted(tmp_path):
    path = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: ${{ vars.CI_RUNNER || 'groundbox-2vcpu-ubuntu-2404' }}
            steps:
              - run: npm publish --access public --provenance
        """, "var-default-npm.yml")
    result = run("--json", path)
    assert result.returncode == 1
    assert json.loads(result.stdout) == {
        "violations": [{
            "path": str(path),
            "line": 3,
            "job": "publish",
            "label": "groundbox-2vcpu-ubuntu-2404",
            "rule": "npm-publish-non-hosted",
        }],
        "errors": [],
    }


def test_npm_token_quoted_index_secret_references(tmp_path):
    path = workflow(tmp_path, """
        env:
          WF_TOKEN: ${{ secrets['NPM_TOKEN'] }}
        jobs:
          publish:
            runs-on: ubuntu-latest
            env:
              NODE_AUTH_TOKEN: ${{ secrets["NODE_AUTH_TOKEN"] }}
            steps:
              - run: echo "${{ secrets[ 'NPM_API_TOKEN' ] }}"
              - env:
                  NPM_TOKEN: ${{ secrets['NPM_TOKEN'] }} # ade-ci-label-lint: allow-npm-token legacy
                run: echo ok
        """, "quoted-secrets.yml")
    result = run("--json", path)
    assert result.returncode == 1
    violations = json.loads(result.stdout)["violations"]
    assert [(v["job"], v["rule"], v["label"]) for v in violations] == [
        ("<workflow>", "npm-token-secret", "${{ secrets['NPM_TOKEN'] }}"),
        ("publish", "npm-token-secret", '${{ secrets["NODE_AUTH_TOKEN"] }}'),
        ("publish", "npm-token-secret", "${{ secrets[ 'NPM_API_TOKEN' ] }}"),
    ]
    assert run("--allow-npm-token", path).returncode == 0


@pytest.mark.parametrize(("cmd", "expect_rc"), [
    ("npm publish --dry-run=true", 0),
    ("npm publish --dry-run=false", 1),
    ("npm publish --dry-run false", 1),
    ("npm --dry-run false publish", 1),
    ("npm publish --dry-run true", 0),
    ("npm publish --dry-run=0", 0),
    ("npm publish --dry-run --no-dry-run", 1),
    ("npm publish --no-dry-run false", 0),
    ("npm publish --no-dry-run true", 1),
    ("npm publish --no-dry-run --dry-run", 0),
])
def test_npm_publish_dry_run_boolean_values(tmp_path, cmd, expect_rc):
    path = workflow(tmp_path, f"""
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: {cmd}
        """, "dry-run-bool.yml")
    result = run("--json", path)
    assert result.returncode == expect_rc
    if expect_rc:
        assert [(v["job"], v["rule"]) for v in json.loads(result.stdout)["violations"]] == [
            ("publish", "npm-publish-non-hosted"),
        ]


@pytest.mark.parametrize(("cmd", "expect_rc"), [
    ("npm publish # --dry-run", 1),
    ("npm publish # --registry https://npm.pkg.github.com", 1),
    ("echo 'npm publish'", 0),
    ('echo "npm publish"', 0),
    ("echo $'npm publish # not a comment'", 0),
    ("npm publish --registry $'https://npm.pkg.github.com'", 0),
    ("npm publish --tag $(echo canary) --dry-run", 0),
])
def test_npm_publish_shell_comments_and_quotes(tmp_path, cmd, expect_rc):
    path = workflow(tmp_path, f"""
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  {cmd}
        """, "shell-quotes.yml")
    assert run(path).returncode == expect_rc


@pytest.mark.parametrize(("cmd", "expect_rc"), [
    ("npm publish --dry-run && npm publish --access public", 1),
    ("npm stage publish; npm publish", 1),
    ("npm publish --registry https://npm.pkg.github.com && npm publish", 1),
    ("npm publish --dry-run && npm stage publish", 0),
    ("npm publish 2>&1 --dry-run", 0),
    ("npm publish --access public; echo ok # ade-ci-label-lint: allow-npm-token not-publish", 1),
    ("npm publish --access public # ade-ci-label-lint: allow-npm-token legacy", 0),
])
def test_npm_publish_chained_commands(tmp_path, cmd, expect_rc):
    path = workflow(tmp_path, f"""
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  {cmd}
        """, "chained.yml")
    assert run(path).returncode == expect_rc


def test_npm_publish_env_registry_precedence(tmp_path):
    for label, wf_body, expect_rc in [
        (
            "step-override-npmjs",
            """
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - uses: actions/setup-node@v6
                    with:
                      registry-url: https://npm.pkg.github.com
                  - env:
                      NPM_CONFIG_REGISTRY: https://registry.npmjs.org
                    run: npm publish
            """,
            1,
        ),
        (
            "job-override-lowercase",
            """
            jobs:
              publish:
                runs-on: self-hosted
                env:
                  npm_config_registry: https://registry.npmjs.org
                steps:
                  - uses: actions/setup-node@v6
                    with:
                      registry-url: https://npm.pkg.github.com
                  - run: npm publish
            """,
            1,
        ),
        (
            "workflow-override-npmjs",
            """
            env:
              NPM_CONFIG_REGISTRY: https://registry.npmjs.org
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - uses: actions/setup-node@v6
                    with:
                      registry-url: https://npm.pkg.github.com
                  - run: npm publish
            """,
            1,
        ),
        (
            "inline-override-npmjs",
            """
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - uses: actions/setup-node@v6
                    with:
                      registry-url: https://npm.pkg.github.com
                  - run: NPM_CONFIG_REGISTRY=https://registry.npmjs.org npm publish
            """,
            1,
        ),
        (
            "step-env-gh-pkg-no-setup-node",
            """
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - env:
                      NPM_CONFIG_REGISTRY: https://npm.pkg.github.com
                    run: npm publish
            """,
            0,
        ),
        (
            "step-gh-pkg-overrides-job-npmjs",
            """
            jobs:
              publish:
                runs-on: self-hosted
                env:
                  NPM_CONFIG_REGISTRY: https://registry.npmjs.org
                steps:
                  - env:
                      NPM_CONFIG_REGISTRY: https://npm.pkg.github.com
                    run: npm publish
            """,
            0,
        ),
    ]:
        path = workflow(tmp_path, wf_body, f"{label}.yml")
        assert run(path).returncode == expect_rc, label


def test_npm_publish_runner_group_routing(tmp_path):
    group_only = workflow(tmp_path, """
        jobs:
          publish:
            runs-on:
              group: frdminc-self-hosted
            steps:
              - run: npm publish --access public
        """, "group-only.yml")
    res = run("--json", group_only)
    assert res.returncode == 1
    assert [(v["job"], v["label"], v["rule"]) for v in json.loads(res.stdout)["violations"]] == [
        ("publish", "group:frdminc-self-hosted", "npm-publish-non-hosted"),
    ]

    group_only_waived = workflow(tmp_path, """
        jobs:
          publish:
            runs-on:
              group: frdminc-self-hosted # ade-ci-label-lint: allow-npm-token reviewed-group
            steps:
              - run: npm publish --access public
        """, "group-only-waived.yml")
    assert run(group_only_waived).returncode == 0

    group_hosted_label = workflow(tmp_path, """
        jobs:
          publish:
            runs-on:
              group: frdminc-self-hosted
              labels: ubuntu-latest
            steps:
              - run: npm publish --access public
        """, "group-hosted-label.yml")
    res2 = run("--json", group_hosted_label)
    assert res2.returncode == 1
    assert [(v["job"], v["label"], v["rule"]) for v in json.loads(res2.stdout)["violations"]] == [
        ("publish", "group:frdminc-self-hosted:ubuntu-latest", "npm-publish-non-hosted"),
    ]

    group_hosted_waived = workflow(tmp_path, """
        jobs:
          publish:
            runs-on:
              group: frdminc-self-hosted # ade-ci-label-lint: allow-npm-token reviewed-group
              labels: ubuntu-latest
            steps:
              - run: npm publish --access public
        """, "group-hosted-waived.yml")
    assert run(group_hosted_waived).returncode == 0


def test_npm_publish_scoped_setup_node_and_registries(tmp_path):
    unrelated_action = workflow(tmp_path / "u1", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - uses: custom/action@v1
                with:
                  registry-url: https://npm.pkg.github.com
              - run: npm publish
        """, "unrelated.yml")
    assert run(unrelated_action).returncode == 1

    conditional_setup = workflow(tmp_path / "u2", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - if: inputs.use_ghcr
                uses: actions/setup-node@v6
                with:
                  registry-url: https://npm.pkg.github.com
              - run: npm publish
        """, "conditional.yml")
    assert run(conditional_setup).returncode == 1

    scoped_unscoped_pkg = workflow(tmp_path / "u3", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v6
                with:
                  registry-url: https://npm.pkg.github.com
                  scope: '@myorg'
              - run: npm publish
        """, "scoped-unscoped.yml")
    (tmp_path / "u3" / "package.json").write_text(json.dumps({"name": "unscoped-pkg"}), encoding="utf-8")
    assert run(scoped_unscoped_pkg).returncode == 1

    scoped_matching_pkg = workflow(tmp_path / "u4", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v6
                with:
                  registry-url: https://npm.pkg.github.com
                  scope: '@myorg'
              - run: npm publish
        """, "scoped-match.yml")
    (tmp_path / "u4" / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
    assert run(scoped_matching_pkg).returncode == 0

    third_party_reg = workflow(tmp_path / "u5", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish --registry https://packages.internal.example/npm/
        """, "third-party.yml")
    assert run(third_party_reg).returncode == 0

    dynamic_reg = workflow(tmp_path / "u6", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish --registry ${{ vars.NPM_REGISTRY }}
        """, "dynamic.yml")
    assert run(dynamic_reg).returncode == 1

    pubcfg_npmjs = workflow(tmp_path / "u7", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v6
                with:
                  registry-url: https://npm.pkg.github.com
              - run: npm publish
        """, "pubcfg-npmjs.yml")
    (tmp_path / "u7" / "package.json").write_text(
        json.dumps({"name": "@myorg/pkg", "publishConfig": {"registry": "https://registry.npmjs.org"}}),
        encoding="utf-8",
    )
    assert run(pubcfg_npmjs).returncode == 1

    pubcfg_other = workflow(tmp_path / "u8", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish
        """, "pubcfg-other.yml")
    (tmp_path / "u8" / "package.json").write_text(
        json.dumps({"name": "@myorg/pkg", "publishConfig": {"registry": "https://npm.pkg.github.com"}}),
        encoding="utf-8",
    )
    assert run(pubcfg_other).returncode == 0

    npmrc_override = workflow(tmp_path / "u9", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v6
                with:
                  registry-url: https://npm.pkg.github.com
              - run: npm publish
        """, "npmrc-override.yml")
    (tmp_path / "u9" / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
    (tmp_path / "u9" / ".npmrc").write_text("@myorg:registry=https://registry.npmjs.org\n", encoding="utf-8")
    assert run(npmrc_override).returncode == 1


def test_npm_run_secret_command_bound_waivers_and_flag_independence(tmp_path):
    fake_waiver = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  echo 'x # ade-ci-label-lint: allow-npm-token fake' "${{ secrets.NPM_TOKEN }}"
        """, "fake-waiver.yml")
    assert run(fake_waiver).returncode == 1

    chained_waiver = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  export A="${{ secrets.NPM_TOKEN }}"; echo ok # ade-ci-label-lint: allow-npm-token only-echo
        """, "chained-waiver.yml")
    assert run(chained_waiver).returncode == 1

    exact_waiver = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  export A="${{ secrets.NPM_TOKEN }}" # ade-ci-label-lint: allow-npm-token legacy
        """, "exact-waiver.yml")
    assert run(exact_waiver).returncode == 0

    both_rules = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: export A="${{ secrets.NPM_TOKEN }}"
        """, "both-rules.yml")
    res_allow_hosted = run("--private", "--allow-hosted", "--json", both_rules)
    assert res_allow_hosted.returncode == 1
    assert [v["rule"] for v in json.loads(res_allow_hosted.stdout)["violations"]] == ["npm-token-secret"]
    res_allow_npm = run("--private", "--allow-npm-token", "--json", both_rules)
    assert res_allow_npm.returncode == 1
    assert "rule" not in json.loads(res_allow_npm.stdout)["violations"][0]


def test_npm_shell_single_pass_comments_multiline_strings_and_heredocs(tmp_path):
    comment_backslash = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  echo ok # comment \\
                  npm publish --access public
        """, "comment-bs.yml")
    assert run(comment_backslash).returncode == 1

    multiline_double = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  echo "hello
                  npm publish --access public
                  world"
        """, "multiline-dq.yml")
    assert run(multiline_double).returncode == 0

    multiline_single = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  echo 'hello
                  npm publish --access public
                  world'
        """, "multiline-sq.yml")
    assert run(multiline_single).returncode == 0

    heredoc_ok = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  cat <<'EOF'
                  npm publish --access public
                  EOF
        """, "heredoc-ok.yml")
    assert run(heredoc_ok).returncode == 0

    heredoc_secret = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  cat <<'EOF'
                  token=${{ secrets.NPM_TOKEN }}
                  EOF
        """, "heredoc-secret.yml")
    res = run("--json", heredoc_secret)
    assert res.returncode == 1
    assert [(v["job"], v["line"], v["rule"]) for v in json.loads(res.stdout)["violations"]] == [
        ("publish", 7, "npm-token-secret"),
    ]

    multiline_secret = workflow(tmp_path, """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  echo "hello
                  ${{ secrets.NPM_TOKEN }}
                  world"
        """, "multiline-secret.yml")
    res2 = run("--json", multiline_secret)
    assert res2.returncode == 1
    assert [(v["job"], v["line"], v["rule"]) for v in json.loads(res2.stdout)["violations"]] == [
        ("publish", 7, "npm-token-secret"),
    ]
