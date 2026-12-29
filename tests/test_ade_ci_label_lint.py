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
                  scope: '@myorg'
              - env:
                  NODE_AUTH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
                run: npm publish
        """, "publish.yml")
    (tmp_path / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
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
    for label, pkg_json, wf_body, expect_rc in [
        (
            "step-override-npmjs",
            None,
            """
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - uses: actions/setup-node@v6
                    with:
                      registry-url: https://packages.internal.example/
                  - env:
                      NPM_CONFIG_REGISTRY: https://registry.npmjs.org
                    run: npm publish
            """,
            1,
        ),
        (
            "job-override-lowercase",
            None,
            """
            jobs:
              publish:
                runs-on: self-hosted
                env:
                  npm_config_registry: https://registry.npmjs.org
                steps:
                  - uses: actions/setup-node@v6
                    with:
                      registry-url: https://packages.internal.example/
                  - run: npm publish
            """,
            1,
        ),
        (
            "workflow-override-npmjs",
            None,
            """
            env:
              NPM_CONFIG_REGISTRY: https://registry.npmjs.org
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - uses: actions/setup-node@v6
                    with:
                      registry-url: https://packages.internal.example/
                  - run: npm publish
            """,
            1,
        ),
        (
            "inline-override-npmjs",
            None,
            """
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - uses: actions/setup-node@v6
                    with:
                      registry-url: https://packages.internal.example/
                  - run: NPM_CONFIG_REGISTRY=https://registry.npmjs.org npm publish
            """,
            1,
        ),
        (
            "scoped-step-override-npmjs",
            {"name": "@myorg/pkg"},
            """
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - uses: actions/setup-node@v6
                    with:
                      registry-url: https://npm.pkg.github.com
                      scope: '@myorg'
                  - env:
                      npm_config_@myorg:registry: https://registry.npmjs.org
                    run: npm publish
            """,
            1,
        ),
        (
            "scoped-inline-override-npmjs",
            {"name": "@myorg/pkg"},
            """
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - uses: actions/setup-node@v6
                    with:
                      registry-url: https://npm.pkg.github.com
                      scope: '@myorg'
                  - run: env npm_config_@myorg:registry=https://registry.npmjs.org npm publish
            """,
            1,
        ),
        (
            "unscoped-env-does-not-override-scoped-setup",
            {"name": "@myorg/pkg"},
            """
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - uses: actions/setup-node@v6
                    with:
                      registry-url: https://npm.pkg.github.com
                      scope: '@myorg'
                  - env:
                      NPM_CONFIG_REGISTRY: https://registry.npmjs.org
                    run: npm publish
            """,
            0,
        ),
        (
            "step-env-gh-pkg-no-setup-node",
            None,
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
            None,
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
        case_dir = tmp_path / label
        path = workflow(case_dir, wf_body, f"{label}.yml")
        if pkg_json is not None:
            (case_dir / "package.json").write_text(json.dumps(pkg_json), encoding="utf-8")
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


def test_npm_publish_runner_group_unresolved_matrix_and_empty_labels(tmp_path):
    group_unresolved_matrix = workflow(tmp_path, """
        jobs:
          publish:
            strategy:
              matrix: ${{ fromJson(needs.setup.outputs.matrix) }}
            runs-on:
              group: self-hosted-group
              labels: ${{ matrix.runner }}
            steps:
              - run: npm publish --access public
        """, "group-unresolved-matrix.yml")
    res = run("--json", group_unresolved_matrix)
    assert res.returncode == 1
    assert [(v["job"], v["label"], v["rule"]) for v in json.loads(res.stdout)["violations"]] == [
        ("publish", "group:self-hosted-group:${{ matrix.runner }}", "npm-publish-non-hosted"),
    ]

    group_unresolved_waived = workflow(tmp_path, """
        jobs:
          publish:
            strategy:
              matrix: ${{ fromJson(needs.setup.outputs.matrix) }}
            runs-on:
              group: self-hosted-group # ade-ci-label-lint: allow-npm-token reviewed-group
              labels: ${{ matrix.runner }}
            steps:
              - run: npm publish --access public
        """, "group-unresolved-waived.yml")
    assert run(group_unresolved_waived).returncode == 0

    group_empty_labels = workflow(tmp_path, """
        jobs:
          publish:
            runs-on:
              group: self-hosted-group
              labels: []
            steps:
              - run: npm publish --access public
        """, "group-empty-labels.yml")
    res_empty = run("--json", group_empty_labels)
    assert res_empty.returncode == 1
    assert [(v["job"], v["label"], v["rule"]) for v in json.loads(res_empty.stdout)["violations"]] == [
        ("publish", "group:self-hosted-group", "npm-publish-non-hosted"),
    ]

    unresolved_no_group = workflow(tmp_path, """
        jobs:
          publish:
            strategy:
              matrix: ${{ fromJson(needs.setup.outputs.matrix) }}
            runs-on: ${{ matrix.runner }}
            steps:
              - run: npm publish --access public
        """, "unresolved-no-group.yml")
    res_nogroup = run("--json", unresolved_no_group)
    assert res_nogroup.returncode == 1
    assert [(v["job"], v["label"], v["rule"]) for v in json.loads(res_nogroup.stdout)["violations"]] == [
        ("publish", "${{ matrix.runner }}", "npm-publish-non-hosted"),
    ]


def test_npm_publish_setup_node_default_scope_and_per_key_precedence(tmp_path):
    gh_no_scope_unscoped = workflow(tmp_path / "p1", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v7
                with:
                  registry-url: https://npm.pkg.github.com
              - run: npm publish
        """, "gh-no-scope-unscoped.yml")
    (tmp_path / "p1" / "package.json").write_text(json.dumps({"name": "unscoped-pkg"}), encoding="utf-8")
    assert run(gh_no_scope_unscoped).returncode == 1

    gh_no_scope_scoped = workflow(tmp_path / "p2", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v7
                with:
                  registry-url: https://npm.pkg.github.com
              - run: npm publish
        """, "gh-no-scope-scoped.yml")
    (tmp_path / "p2" / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
    assert run(gh_no_scope_scoped).returncode == 1

    project_overrides_setup_scoped = workflow(tmp_path / "p3", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v7
                with:
                  registry-url: https://npm.pkg.github.com
                  scope: '@myorg'
              - run: npm publish
        """, "proj-overrides-setup-scoped.yml")
    (tmp_path / "p3" / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
    (tmp_path / "p3" / ".npmrc").write_text("@myorg:registry=https://registry.npmjs.org\n", encoding="utf-8")
    assert run(project_overrides_setup_scoped).returncode == 1

    project_overrides_setup_default = workflow(tmp_path / "p4", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v7
                with:
                  registry-url: https://packages.internal.example/
              - run: npm publish
        """, "proj-overrides-setup-default.yml")
    (tmp_path / "p4" / "package.json").write_text(json.dumps({"name": "unscoped-pkg"}), encoding="utf-8")
    (tmp_path / "p4" / ".npmrc").write_text("registry=https://registry.npmjs.org\n", encoding="utf-8")
    assert run(project_overrides_setup_default).returncode == 1

    cli_generic_loses_to_project_scoped = workflow(tmp_path / "p5", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish --registry https://packages.internal.example/
        """, "cli-generic-loses.yml")
    (tmp_path / "p5" / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
    (tmp_path / "p5" / ".npmrc").write_text("@myorg:registry=https://registry.npmjs.org\n", encoding="utf-8")
    assert run(cli_generic_loses_to_project_scoped).returncode == 1

    pubcfg_generic_loses_to_project_scoped = workflow(tmp_path / "p6", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish
        """, "pubcfg-generic-loses.yml")
    (tmp_path / "p6" / "package.json").write_text(
        json.dumps({"name": "@myorg/pkg", "publishConfig": {"registry": "https://packages.internal.example/"}}),
        encoding="utf-8",
    )
    (tmp_path / "p6" / ".npmrc").write_text("@myorg:registry=https://registry.npmjs.org\n", encoding="utf-8")
    assert run(pubcfg_generic_loses_to_project_scoped).returncode == 1

    cli_scoped_beats_project_scoped = workflow(tmp_path / "p7", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish --@myorg:registry=https://packages.internal.example/
        """, "cli-scoped-beats.yml")
    (tmp_path / "p7" / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
    (tmp_path / "p7" / ".npmrc").write_text("@myorg:registry=https://registry.npmjs.org\n", encoding="utf-8")
    assert run(cli_scoped_beats_project_scoped).returncode == 0

    userconfig_override_clears_setup = workflow(tmp_path / "p8", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - uses: actions/setup-node@v7
                with:
                  registry-url: https://packages.internal.example/
              - run: npm publish --userconfig=./custom.npmrc
        """, "userconfig-override.yml")
    assert run(userconfig_override_clears_setup).returncode == 1


def test_npm_publish_working_dir_cd_positional_and_unresolved_targets(tmp_path):
    def make_monorepo(name, sub_pubcfg=None, root_npmrc="registry=https://packages.internal.example/\n"):
        root = tmp_path / name
        sub = root / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(json.dumps({"name": "root-pkg"}), encoding="utf-8")
        if root_npmrc is not None:
            (root / ".npmrc").write_text(root_npmrc, encoding="utf-8")
        sub_pkg = {"name": "sub-pkg"}
        if sub_pubcfg is not None:
            sub_pkg["publishConfig"] = sub_pubcfg
        (sub / "package.json").write_text(json.dumps(sub_pkg), encoding="utf-8")
        return root

    r1 = make_monorepo("wd-pubcfg", {"registry": "https://registry.npmjs.org"})
    wf1 = workflow(r1, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - working-directory: packages/sub
                run: npm publish
        """, "wd-pubcfg.yml")
    assert run(wf1).returncode == 1

    r2 = make_monorepo("wd-no-sub-npmrc")
    wf2 = workflow(r2, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - working-directory: packages/sub
                run: npm publish
        """, "wd-no-sub-npmrc.yml")
    assert run(wf2).returncode == 1

    r3 = make_monorepo("job-default-wd", {"registry": "https://registry.npmjs.org"})
    wf3 = workflow(r3, """
        jobs:
          publish:
            runs-on: self-hosted
            defaults:
              run:
                working-directory: packages/sub
            steps:
              - run: npm publish
        """, "job-default-wd.yml")
    assert run(wf3).returncode == 1

    r4 = make_monorepo("wf-default-wd", {"registry": "https://registry.npmjs.org"})
    wf4 = workflow(r4, """
        defaults:
          run:
            working-directory: packages/sub
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish
        """, "wf-default-wd.yml")
    assert run(wf4).returncode == 1

    r5 = make_monorepo("cd-static", {"registry": "https://registry.npmjs.org"})
    wf5 = workflow(r5, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  cd packages/sub && npm publish
        """, "cd-static.yml")
    assert run(wf5).returncode == 1

    r6 = make_monorepo("cd-dynamic")
    wf6 = workflow(r6, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  cd "$DIR" && npm publish
        """, "cd-dynamic.yml")
    assert run(wf6).returncode == 1

    r7 = make_monorepo("subshell-no-leak", {"registry": "https://registry.npmjs.org"})
    wf7 = workflow(r7, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  (cd packages/sub && npm publish --dry-run)
                  npm publish
        """, "subshell-no-leak.yml")
    assert run(wf7).returncode == 0

    r8 = make_monorepo("pos-npmjs", {"registry": "https://registry.npmjs.org"})
    wf8 = workflow(r8, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish ./packages/sub
        """, "pos-npmjs.yml")
    assert run(wf8).returncode == 1

    r9 = make_monorepo("pos-gh", {"registry": "https://npm.pkg.github.com"})
    wf9 = workflow(r9, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish ./packages/sub
        """, "pos-gh.yml")
    assert run(wf9).returncode == 0

    for label, cmd in [
        ("matrix-wd", None),
        ("tarball", "npm publish ./dist/pkg.tgz"),
        ("git-shorthand", "npm publish packages/sub"),
        ("workspace-flag", "npm publish -w packages/sub"),
    ]:
        r = make_monorepo(f"unresolved-{label}")
        if label == "matrix-wd":
            body = """
                jobs:
                  publish:
                    runs-on: self-hosted
                    steps:
                      - working-directory: ${{ matrix.dir }}
                        run: npm publish
                """
        else:
            body = f"""
                jobs:
                  publish:
                    runs-on: self-hosted
                    steps:
                      - run: {cmd}
                """
        assert run(workflow(r, body, f"{label}.yml")).returncode == 1, label


@pytest.mark.parametrize(("cmd", "expect_rc"), [
    ("npm publish --no-dry-run=false", 0),
    ("npm publish --no-dry-run=true", 1),
    ("npm publish --dry-run --no-dry-run=true", 1),
    ("npm publish --dry-run --no-dry-run=0", 1),
    ("npm publish --dry-run --no-dry-run=false", 0),
    ("npm publish --dry-run=false --no-dry-run=false", 0),
    ("npm publish --no-dry-run=FALSE", 1),
    ("npm publish --dry-run=FALSE", 0),
])
def test_npm_publish_negated_dry_run_equals_and_case_sensitivity(tmp_path, cmd, expect_rc):
    path = workflow(tmp_path, f"""
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: {cmd}
        """, "neg-dry-run.yml")
    assert run(path).returncode == expect_rc


def test_npm_shell_token_continuity_arith_and_empty_heredoc(tmp_path):
    split_cmd = workflow(tmp_path / "s1", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  np\\
                  m pub\\
                  lish
        """, "split-cmd.yml")
    assert run(split_cmd).returncode == 1

    split_reg = workflow(tmp_path / "s2", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  npm publish --reg\\
                  istry=https://registry.npmjs.org
        """, "split-reg.yml")
    (tmp_path / "s2" / ".npmrc").write_text("registry=https://packages.internal.example/\n", encoding="utf-8")
    assert run(split_reg).returncode == 1

    for label, script in [
        ("arith-plain", "(( x = 1 << 2 ))\nnpm publish"),
        ("arith-if", "if (( x << 1 )); then npm publish; fi"),
        ("arith-for", "for (( i=0; i < (1 << 2); i++ )); do npm publish; done"),
        ("arith-and", "(( a <<= 2 )) && npm publish"),
        ("nested-subshell", "((npm publish); echo ok)"),
    ]:
        wf = workflow(tmp_path / label, f"""
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - run: |
                      {textwrap.indent(script, "                      ").lstrip()}
            """, f"{label}.yml")
        assert run(wf).returncode == 1, label

    arith_secret = workflow(tmp_path / "arith-secret", """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  (( x = ${{ secrets.NPM_TOKEN }} << 1 ))
        """, "arith-secret.yml")
    res_as = run("--json", arith_secret)
    assert res_as.returncode == 1
    assert [(v["job"], v["rule"]) for v in json.loads(res_as.stdout)["violations"]] == [
        ("publish", "npm-token-secret"),
    ]

    empty_hd_sq = workflow(tmp_path / "hd1", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  cat <<''
                  npm publish

                  echo done
        """, "hd-sq.yml")
    assert run(empty_hd_sq).returncode == 0

    empty_hd_dq = workflow(tmp_path / "hd2", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  cat <<""
                  npm publish

                  echo done
        """, "hd-dq.yml")
    assert run(empty_hd_dq).returncode == 0

    empty_hd_tab = workflow(tmp_path / "hd3", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  cat <<-''
                  npm publish
                  \t
                  echo done
        """, "hd-tab.yml")
    assert run(empty_hd_tab).returncode == 0

    empty_hd_after = workflow(tmp_path / "hd4", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  cat <<''
                  body

                  npm publish
        """, "hd-after.yml")
    assert run(empty_hd_after).returncode == 1

    empty_hd_secret = workflow(tmp_path / "hd5", """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  cat <<''
                  ${{ secrets.NPM_TOKEN }}

        """, "hd-secret.yml")
    res_hd = run("--json", empty_hd_secret)
    assert res_hd.returncode == 1
    assert [(v["job"], v["rule"]) for v in json.loads(res_hd.stdout)["violations"]] == [
        ("publish", "npm-token-secret"),
    ]


def test_npm_publish_workspace_root_npmrc_resolution(tmp_path):
    def make_ws(name, workspaces, root_npmrc, child_npmrc=None):
        root = tmp_path / name
        sub = root / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(
            json.dumps({"name": "root-ws", "private": True, "workspaces": workspaces}),
            encoding="utf-8",
        )
        if root_npmrc is not None:
            (root / ".npmrc").write_text(root_npmrc, encoding="utf-8")
        (sub / "package.json").write_text(json.dumps({"name": "@myorg/sub"}), encoding="utf-8")
        if child_npmrc is not None:
            (sub / ".npmrc").write_text(child_npmrc, encoding="utf-8")
        return root

    r1 = make_ws(
        "ws-list-root-npmjs",
        ["packages/*"],
        "registry=https://registry.npmjs.org\n",
        "registry=https://packages.internal.example/\n",
    )
    wf1 = workflow(r1, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - working-directory: packages/sub
                run: npm publish
        """, "ws-list.yml")
    assert run(wf1).returncode == 1

    r2 = make_ws(
        "ws-dict-root-npmjs",
        {"packages": ["packages/*"]},
        "registry=https://registry.npmjs.org\n",
        "registry=https://packages.internal.example/\n",
    )
    wf2 = workflow(r2, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - working-directory: packages/sub
                run: npm publish
        """, "ws-dict.yml")
    assert run(wf2).returncode == 1

    r3 = make_ws(
        "ws-root-thirdparty-no-child-rc",
        ["packages/*"],
        "registry=https://packages.internal.example/\n",
    )
    wf3 = workflow(r3, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - working-directory: packages/sub
                run: npm publish
        """, "ws-root-tp.yml")
    assert run(wf3).returncode == 0

    r4 = make_ws(
        "ws-complex-glob",
        ["{a,b}/*"],
        "registry=https://packages.internal.example/\n",
        "registry=https://packages.internal.example/\n",
    )
    wf4 = workflow(r4, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - working-directory: packages/sub
                run: npm publish
        """, "ws-complex.yml")
    assert run(wf4).returncode == 1

    r5 = make_ws(
        "ws-disabled-uses-child",
        ["packages/*"],
        "registry=https://registry.npmjs.org\n",
        "registry=https://packages.internal.example/\n",
    )
    wf5 = workflow(r5, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - working-directory: packages/sub
                run: npm publish --no-workspaces
        """, "ws-disabled.yml")
    assert run(wf5).returncode == 0


def test_npm_publish_explicit_userconfig_resolution(tmp_path):
    r1 = tmp_path / "uc-inrepo-npmjs"
    wf1 = workflow(r1, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish --userconfig=./custom.npmrc
        """, "uc-flag.yml")
    (r1 / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
    (r1 / ".npmrc").write_text("registry=https://packages.internal.example/\n", encoding="utf-8")
    (r1 / "custom.npmrc").write_text("@myorg:registry=https://registry.npmjs.org\n", encoding="utf-8")
    assert run(wf1).returncode == 1

    for env_level, wf_body in [
        (
            "step",
            """
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - env:
                      NPM_CONFIG_USERCONFIG: ./custom.npmrc
                    run: npm publish
            """,
        ),
        (
            "job",
            """
            jobs:
              publish:
                runs-on: self-hosted
                env:
                  NPM_CONFIG_USERCONFIG: ./custom.npmrc
                steps:
                  - run: npm publish
            """,
        ),
    ]:
        r_env = tmp_path / f"uc-env-{env_level}"
        wf_env = workflow(r_env, wf_body, f"uc-{env_level}.yml")
        (r_env / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
        (r_env / ".npmrc").write_text("registry=https://packages.internal.example/\n", encoding="utf-8")
        (r_env / "custom.npmrc").write_text("@myorg:registry=https://registry.npmjs.org\n", encoding="utf-8")
        assert run(wf_env).returncode == 1, env_level

    r2 = tmp_path / "uc-inrepo-gh"
    wf2 = workflow(r2, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish --userconfig=./custom.npmrc
        """, "uc-gh.yml")
    (r2 / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
    (r2 / ".npmrc").write_text("registry=https://registry.npmjs.org\n", encoding="utf-8")
    (r2 / "custom.npmrc").write_text("@myorg:registry=https://npm.pkg.github.com\n", encoding="utf-8")
    assert run(wf2).returncode == 0

    r3 = tmp_path / "uc-unknown-fails-closed"
    wf3 = workflow(r3, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish --userconfig=/tmp/out.npmrc
        """, "uc-unknown.yml")
    (r3 / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
    (r3 / ".npmrc").write_text("registry=https://packages.internal.example/\n", encoding="utf-8")
    assert run(wf3).returncode == 1

    r4 = tmp_path / "uc-unknown-higher-scoped-exempt"
    wf4 = workflow(r4, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish --userconfig=/tmp/out.npmrc
        """, "uc-unknown-higher.yml")
    (r4 / "package.json").write_text(json.dumps({"name": "@myorg/pkg"}), encoding="utf-8")
    (r4 / ".npmrc").write_text("@myorg:registry=https://npm.pkg.github.com\n", encoding="utf-8")
    assert run(wf4).returncode == 0


def test_npm_publish_piped_bg_conditional_cd_and_tool_dir_flags(tmp_path):
    def make_pair(name, root_pubcfg=None, child_pubcfg=None, child_npmrc=None, root_npmrc=None):
        root = tmp_path / name
        sub = root / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        root_pkg = {"name": "root-pkg"}
        if root_pubcfg is not None:
            root_pkg["publishConfig"] = root_pubcfg
        (root / "package.json").write_text(json.dumps(root_pkg), encoding="utf-8")
        if root_npmrc is not None:
            (root / ".npmrc").write_text(root_npmrc, encoding="utf-8")
        sub_pkg = {"name": "sub-pkg"}
        if child_pubcfg is not None:
            sub_pkg["publishConfig"] = child_pubcfg
        (sub / "package.json").write_text(json.dumps(sub_pkg), encoding="utf-8")
        if child_npmrc is not None:
            (sub / ".npmrc").write_text(child_npmrc, encoding="utf-8")
        return root

    for label, script in [
        ("pipe-out", "cd packages/sub | cat; npm publish"),
        ("pipe-in", "echo hi | cd packages/sub; npm publish"),
        ("bg", "cd packages/sub & npm publish"),
        ("if-block", "if true; then\n  cd packages/sub\nfi\nnpm publish"),
        ("false-and", "false && cd packages/sub; npm publish"),
    ]:
        r = make_pair(
            f"cd-{label}",
            root_pubcfg={"registry": "https://registry.npmjs.org"},
            child_pubcfg={"registry": "https://packages.internal.example/"},
        )
        wf = workflow(r, f"""
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - run: |
                      {textwrap.indent(script, "                      ").lstrip()}
            """, f"{label}.yml")
        assert run(wf).returncode == 1, label

    for label, cmd in [
        ("npm-cwd-after", "npm publish --cwd packages/sub"),
        ("npm-cwd-eq-after", "npm publish --cwd=packages/sub"),
        ("npm-cwd-eq-before", "npm --cwd=packages/sub publish"),
    ]:
        r = make_pair(
            label,
            root_pubcfg={"registry": "https://registry.npmjs.org"},
            child_pubcfg={"registry": "https://packages.internal.example/"},
        )
        wf = workflow(r, f"""
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - run: {cmd}
            """, f"{label}.yml")
        assert run(wf).returncode == 1, label

    for label, cmd in [
        ("yarn-cwd", "yarn --cwd packages/sub publish"),
        ("pnpm-dash-C", "pnpm -C packages/sub publish"),
    ]:
        r = make_pair(
            label,
            root_pubcfg={"registry": "https://registry.npmjs.org"},
            child_pubcfg={"registry": "https://packages.internal.example/"},
        )
        wf = workflow(r, f"""
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - run: {cmd}
            """, f"{label}.yml")
        assert run(wf).returncode == 0, label

    r_prefix_rc = make_pair(
        "npm-dash-C-npmrc",
        child_npmrc="registry=https://packages.internal.example/\n",
    )
    wf_prefix_rc = workflow(r_prefix_rc, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm -C packages/sub publish
        """, "npm-c-rc.yml")
    assert run(wf_prefix_rc).returncode == 0

    r_prefix_pubcfg = make_pair(
        "npm-dash-C-pubcfg",
        root_pubcfg={"registry": "https://registry.npmjs.org"},
        child_pubcfg={"registry": "https://packages.internal.example/"},
    )
    wf_prefix_pubcfg = workflow(r_prefix_pubcfg, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm -C packages/sub publish
        """, "npm-c-pubcfg.yml")
    assert run(wf_prefix_pubcfg).returncode == 1


def test_npm_lint_bugbot_regressions(tmp_path):
    redir_ok = workflow(tmp_path / "b1", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: npm publish --registry https://npm.pkg.github.com > publish.log
              - run: npm publish --registry https://npm.pkg.github.com 2> err.log
        """, "redir.yml")
    assert run(redir_ok).returncode == 0

    reusable_secrets = workflow(tmp_path / "b2", """
        jobs:
          call_secrets:
            uses: org/repo/.github/workflows/pub.yml@main
            secrets:
              token: ${{ secrets.NPM_TOKEN }}
          call_with:
            uses: org/repo/.github/workflows/pub.yml@main
            with:
              token: ${{ secrets.NPM_TOKEN }}
        """, "reusable.yml")
    res_rs = run("--json", reusable_secrets)
    assert res_rs.returncode == 1
    assert [(v["job"], v["rule"]) for v in json.loads(res_rs.stdout)["violations"]] == [
        ("call_secrets", "npm-token-secret"),
        ("call_with", "npm-token-secret"),
    ]

    for label, cmd in [
        ("yarn-berry", "yarn npm publish"),
        ("yarn-ws-foreach", "yarn workspaces foreach -A npm publish"),
        ("yarn-ws-single", "yarn workspace @org/a npm publish"),
        ("pnpm-r", "pnpm publish -r"),
        ("pnpm-recursive", "pnpm --recursive publish"),
        ("cmd-subst", 'echo "$(npm publish)"'),
        ("backtick-subst", "echo `npm publish`"),
        ("npm-dash-f", "npm -f publish"),
        ("trailing-dot", "npm publish --registry https://registry.npmjs.org."),
        ("sudo-long", "sudo --user root npm publish"),
        ("brace-plain", "{ npm publish; }"),
    ]:
        wf = workflow(tmp_path / label, f"""
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - run: |
                      {cmd}
            """, f"{label}.yml")
        if label in ("pnpm-r", "pnpm-recursive"):
            (tmp_path / label / ".npmrc").write_text("registry=https://packages.internal.example/\n", encoding="utf-8")
        assert run(wf).returncode == 1, label

    for label, cmd in [
        ("quoted-cmd-subst", "echo '$(npm publish)'"),
        ("quoted-backtick", "echo '`npm publish`'"),
    ]:
        wf = workflow(tmp_path / label, f"""
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - run: |
                      {cmd}
            """, f"{label}.yml")
        assert run(wf).returncode == 0, label

    for label, child_reg, expect_rc in [
        ("env-chdir-npmjs", "https://registry.npmjs.org", 1),
        ("env-chdir-tp", "https://packages.internal.example/", 0),
    ]:
        root = tmp_path / label
        sub = root / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        (sub / "package.json").write_text(
            json.dumps({"name": "sub", "publishConfig": {"registry": child_reg}}),
            encoding="utf-8",
        )
        wf = workflow(root, """
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - run: env -C packages/sub npm publish
                  - run: env --chdir packages/sub npm publish
            """, f"{label}.yml")
        assert run(wf).returncode == expect_rc, label

    brace_cd = tmp_path / "brace-cd"
    sub_b = brace_cd / "packages" / "sub"
    sub_b.mkdir(parents=True, exist_ok=True)
    (brace_cd / ".npmrc").write_text("registry=https://packages.internal.example/\n", encoding="utf-8")
    (sub_b / "package.json").write_text(
        json.dumps({"name": "sub", "publishConfig": {"registry": "https://registry.npmjs.org"}}),
        encoding="utf-8",
    )
    wf_brace = workflow(brace_cd, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  { cd packages/sub; npm publish; }
        """, "brace-cd.yml")
    assert run(wf_brace).returncode == 1

    multiline_expr = workflow(tmp_path / "ml-secret", """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  echo "${{
                    secrets.NPM_TOKEN
                  }}"
        """, "ml-secret.yml")
    res_ml = run("--json", multiline_expr)
    assert res_ml.returncode == 1
    assert [(v["job"], v["rule"]) for v in json.loads(res_ml.stdout)["violations"]] == [
        ("publish", "npm-token-secret"),
    ]


def test_npm_lint_r4_regressions(tmp_path):
    # Finding 1: npm scope fallback across scoped/unscoped manifests, CLI, env, publishConfig, empty reset.
    def make_scope_repo(name, pkg_json, npmrc):
        root = tmp_path / name
        root.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(json.dumps(pkg_json), encoding="utf-8")
        (root / ".npmrc").write_text(npmrc, encoding="utf-8")
        return root

    s1 = make_scope_repo(
        "scope-fallback-scoped-pkg",
        {"name": "@other/pkg"},
        "registry=https://packages.internal.example/\nscope=@npmjsscope\n@npmjsscope:registry=https://registry.npmjs.org\n",
    )
    assert run(workflow(s1, "jobs:\n  p:\n    runs-on: self-hosted\n    steps:\n      - run: npm publish\n", "s1.yml")).returncode == 1

    for label, cmd in [
        ("scope-cli-eq", "npm publish --scope=@npmjsscope"),
        ("scope-cli-space", "npm publish --scope @npmjsscope"),
        ("scope-dynamic", 'npm publish --scope="$SCOPE"'),
    ]:
        s = make_scope_repo(
            label,
            {"name": "unscoped-pkg"},
            "registry=https://packages.internal.example/\n@npmjsscope:registry=https://registry.npmjs.org\n",
        )
        assert run(workflow(s, f"jobs:\n  p:\n    runs-on: self-hosted\n    steps:\n      - run: {cmd}\n", f"{label}.yml")).returncode == 1, label

    s_env = make_scope_repo(
        "scope-env",
        {"name": "unscoped-pkg"},
        "registry=https://packages.internal.example/\n@npmjsscope:registry=https://registry.npmjs.org\n",
    )
    wf_env = workflow(s_env, """
        jobs:
          p:
            runs-on: self-hosted
            steps:
              - env:
                  NPM_CONFIG_SCOPE: '@npmjsscope'
                run: npm publish
        """, "s-env.yml")
    assert run(wf_env).returncode == 1

    s_pubcfg = make_scope_repo(
        "scope-pubcfg",
        {"name": "unscoped-pkg", "publishConfig": {"scope": "@npmjsscope"}},
        "registry=https://packages.internal.example/\n@npmjsscope:registry=https://registry.npmjs.org\n",
    )
    assert run(workflow(s_pubcfg, "jobs:\n  p:\n    runs-on: self-hosted\n    steps:\n      - run: npm publish\n", "s-pubcfg.yml")).returncode == 1

    for label, cmd in [
        ("scope-cli-empty-resets", "npm publish --scope="),
        ("scope-cli-other-overrides", "npm publish --scope=@other"),
    ]:
        s_ok = make_scope_repo(
            label,
            {"name": "unscoped-pkg"},
            "registry=https://packages.internal.example/\nscope=@npmjsscope\n@npmjsscope:registry=https://registry.npmjs.org\n",
        )
        assert run(workflow(s_ok, f"jobs:\n  p:\n    runs-on: self-hosted\n    steps:\n      - run: {cmd}\n", f"{label}.yml")).returncode == 0, label

    # Finding 2: piped, backgrounded, and conditional brace groups must not mutate parent cwd.
    def make_pair(name, root_reg, child_reg):
        root = tmp_path / name
        sub = root / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(json.dumps({"name": "root", "publishConfig": {"registry": root_reg}}), encoding="utf-8")
        (sub / "package.json").write_text(json.dumps({"name": "sub", "publishConfig": {"registry": child_reg}}), encoding="utf-8")
        return root

    for label, script in [
        ("brace-pipe-inline", "{ cd packages/sub; } | cat; npm publish"),
        ("brace-pipe-multiline", "{\n  cd packages/sub\n} | cat\nnpm publish"),
        ("brace-pipe-redir", "{ cd packages/sub; } 2>/dev/null | cat; npm publish"),
        ("brace-pipe-nested", "{ { cd packages/sub; }; } | cat; npm publish"),
        ("brace-bg", "{ cd packages/sub; } & npm publish"),
        ("brace-pipe-in", "echo hi | { cd packages/sub; }; npm publish"),
        ("brace-false-and", "false && { cd packages/sub; }; npm publish"),
        ("brace-false-or", "false || { cd packages/sub; }; npm publish"),
    ]:
        r = make_pair(label, "https://registry.npmjs.org", "https://packages.internal.example/")
        wf = workflow(r, f"""
            jobs:
              publish:
                runs-on: self-hosted
                steps:
                  - run: |
                      {textwrap.indent(script, "                      ").lstrip()}
            """, f"{label}.yml")
        assert run(wf).returncode == 1, label

    r_inner = make_pair("brace-inner-pub", "https://packages.internal.example/", "https://registry.npmjs.org")
    wf_inner = workflow(r_inner, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  { cd packages/sub; npm publish; } | cat
        """, "brace-inner.yml")
    assert run(wf_inner).returncode == 1

    r_outer_tp = make_pair("brace-outer-tp", "https://packages.internal.example/", "https://registry.npmjs.org")
    wf_outer_tp = workflow(r_outer_tp, """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  { cd packages/sub; } | cat; npm publish
        """, "brace-outer-tp.yml")
    assert run(wf_outer_tp).returncode == 0

    # Finding 3: sibling command substitutions are isolated from each other.
    for label, cmd in [
        ("sib-subst", 'echo "$(cd packages/sub && pwd)" "$(npm publish)"'),
        ("sib-backtick", "echo `cd packages/sub && pwd` `npm publish`"),
    ]:
        r = make_pair(label, "https://registry.npmjs.org", "https://packages.internal.example/")
        wf = workflow(r, f"jobs:\n  p:\n    runs-on: self-hosted\n    steps:\n      - run: |\n          {cmd}\n", f"{label}.yml")
        assert run(wf).returncode == 1, label

    r_sib_tp = make_pair("sib-tp", "https://packages.internal.example/", "https://registry.npmjs.org")
    wf_sib_tp = workflow(r_sib_tp, """
        jobs:
          p:
            runs-on: self-hosted
            steps:
              - run: |
                  echo "$(cd packages/sub && pwd)" "$(npm publish)"
        """, "sib-tp.yml")
    assert run(wf_sib_tp).returncode == 0

    # Finding 4: unquoted multiline GitHub Actions expressions and command-bound waivers.
    unquoted_ml = workflow(tmp_path / "gha-uq", """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  echo ${{
                    secrets.NPM_TOKEN
                  }}
        """, "gha-uq.yml")
    res_uq = run("--json", unquoted_ml)
    assert res_uq.returncode == 1
    assert [(v["job"], v["line"], v["rule"]) for v in json.loads(res_uq.stdout)["violations"]] == [
        ("publish", 6, "npm-token-secret"),
    ]

    unquoted_waived = workflow(tmp_path / "gha-waived", """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  echo ${{
                    secrets.NPM_TOKEN
                  }} # ade-ci-label-lint: allow-npm-token legacy
        """, "gha-waived.yml")
    assert run(unquoted_waived).returncode == 0

    unquoted_later_waiver = workflow(tmp_path / "gha-later", """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  echo ${{
                    secrets.NPM_TOKEN
                  }}; echo ok # ade-ci-label-lint: allow-npm-token only-echo
        """, "gha-later.yml")
    assert run(unquoted_later_waiver).returncode == 1

    unquoted_fake_waiver = workflow(tmp_path / "gha-fake", """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  echo ${{ ' # ade-ci-label-lint: allow-npm-token fake' }} ${{ secrets.NPM_TOKEN }}
        """, "gha-fake.yml")
    assert run(unquoted_fake_waiver).returncode == 1

    sq_ml = workflow(tmp_path / "gha-sq", """
        jobs:
          publish:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  echo '${{
                    secrets['NPM_TOKEN']
                  }}'
        """, "gha-sq.yml")
    assert run(sq_ml).returncode == 1

    # Finding 5: numbered heredoc descriptors must not enter argv.
    hd_fd3 = workflow(tmp_path / "hd-fd3", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  npm publish --registry https://packages.internal.example/ 3<<'EOF'
                  hello
                  EOF
        """, "hd-fd3.yml")
    assert run(hd_fd3).returncode == 0

    hd_fd0 = workflow(tmp_path / "hd-fd0", """
        jobs:
          publish:
            runs-on: self-hosted
            steps:
              - run: |
                  npm publish --registry https://packages.internal.example/ 0<<-EOF
                  \thello
                  \tEOF
        """, "hd-fd0.yml")
    assert run(hd_fd0).returncode == 0


def test_npm_lint_r5_regressions(tmp_path):
    def make_repo(name, pkg_json, npmrc):
        root = tmp_path / name
        root.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(json.dumps(pkg_json), encoding="utf-8")
        (root / ".npmrc").write_text(npmrc, encoding="utf-8")
        return root

    # Finding 1: case-sensitive CLI option spelling, case-sensitive scope lookup, .npmrc quoting/comments.
    for label, pkg_json, npmrc, cmd, expect_rc in [
        (
            "upper-SCOPE-ignored",
            {"name": "unscoped"},
            "@myscope:registry=https://packages.internal.example/\n",
            "npm publish --SCOPE=@myscope",
            1,
        ),
        (
            "mixed-scope-mismatch",
            {"name": "unscoped"},
            "@myscope:registry=https://packages.internal.example/\n",
            "npm publish --scope=@MyScope",
            1,
        ),
        (
            "upper-REGISTRY-ignored",
            {"name": "unscoped"},
            "",
            "npm publish --REGISTRY=https://packages.internal.example/",
            1,
        ),
        (
            "mixed-cli-scoped-reg-mismatch",
            {"name": "@myscope/pkg"},
            "",
            "npm publish --@MyScope:registry=https://packages.internal.example/",
            1,
        ),
        (
            "npmrc-double-quoted-scope",
            {"name": "unscoped"},
            'registry=https://packages.internal.example/\nscope="@myscope"\n@myscope:registry=https://registry.npmjs.org\n',
            "npm publish",
            1,
        ),
        (
            "npmrc-single-quoted-scope",
            {"name": "unscoped"},
            "registry=https://packages.internal.example/\nscope='@myscope'\n@myscope:registry=https://registry.npmjs.org\n",
            "npm publish",
            1,
        ),
        (
            "npmrc-hash-comment-scope",
            {"name": "unscoped"},
            "registry=https://packages.internal.example/\nscope=@myscope # inline comment\n@myscope:registry=https://registry.npmjs.org\n",
            "npm publish",
            1,
        ),
        (
            "npmrc-semi-comment-scope",
            {"name": "unscoped"},
            "registry=https://packages.internal.example/\nscope=@myscope ; semicolon comment\n@myscope:registry=https://registry.npmjs.org\n",
            "npm publish",
            1,
        ),
        (
            "mixed-scope-exact-npmjs",
            {"name": "unscoped"},
            "registry=https://packages.internal.example/\n@MyScope:registry=https://registry.npmjs.org\n",
            "npm publish --scope=@MyScope",
            1,
        ),
        (
            "mixed-scope-exact-tp",
            {"name": "unscoped"},
            "registry=https://packages.internal.example/\n@MyScope:registry=https://packages.internal.example/\n",
            "npm publish --scope=@MyScope",
            0,
        ),
    ]:
        root = make_repo(label, pkg_json, npmrc)
        wf = workflow(root, f"jobs:\n  p:\n    runs-on: self-hosted\n    steps:\n      - run: {cmd}\n", f"{label}.yml")
        assert run(wf).returncode == expect_rc, label

    # Finding 2: shopt -s lastpipe inside inline brace groups and compound prefixes.
    def make_pair(name):
        root = tmp_path / name
        sub = root / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(
            json.dumps({"name": "root", "publishConfig": {"registry": "https://packages.internal.example/"}}),
            encoding="utf-8",
        )
        (sub / "package.json").write_text(
            json.dumps({"name": "sub", "publishConfig": {"registry": "https://registry.npmjs.org"}}),
            encoding="utf-8",
        )
        return root

    for label, script, expect_rc in [
        ("brace-shopt-then-pipe", "{ shopt -s lastpipe; }; echo hi | { cd packages/sub; }; npm publish", 1),
        ("brace-shopt-wrapping-pipe", "{ shopt -s lastpipe; echo hi | { cd packages/sub; }; }; npm publish", 1),
        ("brace-shopt-qs", "{ shopt -qs lastpipe; }; echo hi | cd packages/sub; npm publish", 1),
        ("if-shopt-then-pipe", "if true; then shopt -s lastpipe; fi; echo hi | { cd packages/sub; }; npm publish", 1),
        ("builtin-shopt-then-pipe", "builtin shopt -s lastpipe; echo hi | { cd packages/sub; }; npm publish", 1),
        ("subshell-shopt-no-leak", "(shopt -s lastpipe); echo hi | { cd packages/sub; }; npm publish", 0),
        ("piped-brace-shopt-no-leak", "{ shopt -s lastpipe; } | cat; echo hi | { cd packages/sub; }; npm publish", 0),
    ]:
        r = make_pair(label)
        wf = workflow(r, f"jobs:\n  p:\n    runs-on: self-hosted\n    steps:\n      - run: |\n          {script}\n", f"{label}.yml")
        assert run(wf).returncode == expect_rc, label


def test_npm_lint_r6_regressions(tmp_path):
    def make_repo(name, npmrc):
        root = tmp_path / name
        root.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(json.dumps({"name": "unscoped"}), encoding="utf-8")
        (root / ".npmrc").write_text(npmrc, encoding="utf-8")
        return root

    # Finding 1: preserve INI section boundaries; only top-level keys apply.
    for label, npmrc, expect_rc in [
        (
            "section-overrides-npmjs-ignored",
            "registry=https://registry.npmjs.org\n[other]\nregistry=https://packages.internal.example/ # comment\n",
            1,
        ),
        (
            "section-only-scope-and-reg-ignored",
            '[other]\nscope="@myscope"\n@myscope:registry=https://packages.internal.example/\nregistry=https://packages.internal.example/\n',
            1,
        ),
        (
            "empty-section-stops-top-level",
            "[]\nregistry=https://packages.internal.example/\n",
            1,
        ),
        (
            "proto-section-stops-top-level",
            "[__proto__]\nregistry=https://packages.internal.example/\n",
            1,
        ),
        (
            "leading-space-not-section",
            "  [not-a-section]  \nregistry=https://packages.internal.example/\n",
            0,
        ),
        (
            "trailing-comment-not-section",
            "[not-a-section] # comment\nregistry=https://packages.internal.example/\n",
            0,
        ),
        (
            "top-level-tp-section-npmjs-ignored",
            "registry=https://packages.internal.example/\n[other]\nregistry=https://registry.npmjs.org\n",
            0,
        ),
    ]:
        root = make_repo(label, npmrc)
        wf = workflow(root, "jobs:\n  p:\n    runs-on: self-hosted\n    steps:\n      - run: npm publish\n", f"{label}.yml")
        assert run(wf).returncode == expect_rc, label

    # Finding 2: final-pipeline brace-group parent scope depends on lastpipe at entry.
    for label, script, expect_rc in [
        ("lastpipe-enabled-inside-final-group", "echo hi | { shopt -s lastpipe; cd packages/sub; }; npm publish", 0),
        ("lastpipe-enabled-before-pipeline", "{ shopt -s lastpipe; }; echo hi | { cd packages/sub; }; npm publish", 1),
    ]:
        root = tmp_path / label
        sub = root / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(
            json.dumps({"name": "root", "publishConfig": {"registry": "https://packages.internal.example/"}}),
            encoding="utf-8",
        )
        (sub / "package.json").write_text(
            json.dumps({"name": "sub", "publishConfig": {"registry": "https://registry.npmjs.org"}}),
            encoding="utf-8",
        )
        wf = workflow(root, f"jobs:\n  p:\n    runs-on: self-hosted\n    steps:\n      - run: |\n          {script}\n", f"{label}.yml")
        assert run(wf).returncode == expect_rc, label


def test_npm_lint_r7_regressions(tmp_path):
    def make_pair(name):
        root = tmp_path / name
        sub = root / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(
            json.dumps({"name": "root", "publishConfig": {"registry": "https://packages.internal.example/"}}),
            encoding="utf-8",
        )
        (sub / "package.json").write_text(
            json.dumps({"name": "sub", "publishConfig": {"registry": "https://registry.npmjs.org"}}),
            encoding="utf-8",
        )
        return root

    for label, body, expect_rc in [
        (
            "step-shell-lastpipe-brace",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -O lastpipe -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "step-shell-lastpipe-cd",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -O lastpipe -e {0}
                    run: |
                      echo hi | cd packages/sub; npm publish
            """,
            1,
        ),
        (
            "job-default-shell-lastpipe",
            """
            jobs:
              p:
                runs-on: self-hosted
                defaults:
                  run:
                    shell: bash -O lastpipe {0}
                steps:
                  - run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "wf-default-shell-lastpipe",
            """
            defaults:
              run:
                shell: bash -O lastpipe {0}
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "custom-zsh-shell",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: zsh {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "dynamic-shell",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: ${{ inputs.shell }}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "env-bashopts-lastpipe",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash
                    env:
                      BASHOPTS: lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "env-bash-env-init",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash
                    env:
                      BASH_ENV: ./init.sh
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "builtin-bash-ignores-inner-lastpipe",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash
                    run: |
                      echo hi | { shopt -s lastpipe; cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "step-bashopts-empty-overrides-wf",
            """
            env:
              BASHOPTS: lastpipe
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash
                    env:
                      BASHOPTS: ""
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "step-bash-overrides-job-custom-shell",
            """
            jobs:
              p:
                runs-on: self-hosted
                defaults:
                  run:
                    shell: bash -O lastpipe {0}
                steps:
                  - shell: bash
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
    ]:
        r = make_pair(label)
        assert run(workflow(r, body, f"{label}.yml")).returncode == expect_rc, label


def test_npm_lint_r8_regressions(tmp_path):
    def make_pair(name):
        root = tmp_path / name
        sub = root / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(
            json.dumps({"name": "root", "publishConfig": {"registry": "https://packages.internal.example/"}}),
            encoding="utf-8",
        )
        (sub / "package.json").write_text(
            json.dumps({"name": "sub", "publishConfig": {"registry": "https://registry.npmjs.org"}}),
            encoding="utf-8",
        )
        return root

    for label, body, expect_rc in [
        (
            "bash-e-ordinary",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bash-noprofile-norc-eo-pipefail",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash --noprofile --norc -eo pipefail {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "abs-bash-quoted-placeholder",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /usr/bin/bash --noprofile --norc -euo pipefail "{0}"
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "env-bash-e",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /usr/bin/env bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bash-enable-then-disable-no-env",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -O lastpipe +O lastpipe {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bash-clustered-plus-eO-lastpipe",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -O globstar -O lastpipe +eO lastpipe {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bash-flag-after-placeholder-ignored",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -e -- {0} -O lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bash-p-ignores-bashopts-and-bash-env",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -p {0}
                    env:
                      BASHOPTS: lastpipe
                      BASH_ENV: ./init.sh
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bash-o-privileged-ignores-env",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -o privileged {0}
                    env:
                      BASHOPTS: lastpipe
                      BASH_ENV: ./init.sh
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bash-pe-enable-disable-ignores-env",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -pe -O lastpipe +O lastpipe {0}
                    env:
                      BASHOPTS: lastpipe
                      BASH_ENV: ./init.sh
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bash-posix-skips-bash-env",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash --posix {0}
                    env:
                      BASH_ENV: ./init.sh
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bash-noprofile-login-allowed",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash --noprofile --login -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "sh-skips-bash-env",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: sh
                    env:
                      BASH_ENV: ./init.sh
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "sh-p-ignores-bashopts",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: sh -p -e {0}
                    env:
                      BASHOPTS: lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "shellopts-privileged-ignores-env",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash
                    env:
                      SHELLOPTS: privileged
                      BASHOPTS: lastpipe
                      BASH_ENV: ./init.sh
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "step-bash-env-null-clears-wf",
            """
            env:
              BASH_ENV: ./init.sh
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash
                    env:
                      BASH_ENV: null
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bash-disable-insufficient-with-bashopts",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash +O lastpipe {0}
                    env:
                      BASHOPTS: lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-enable-disable-insufficient-with-bashopts",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -O lastpipe +O lastpipe {0}
                    env:
                      BASHOPTS: lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-disable-insufficient-with-bash-env",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash +O lastpipe {0}
                    env:
                      BASH_ENV: ./init.sh
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-p-explicit-lastpipe-flagged",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -p -O lastpipe {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-p-then-plus-p-reads-bashopts",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -p +p {0}
                    env:
                      BASHOPTS: lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-o-priv-then-plus-o-priv-reads-bash-env",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -o privileged +o privileged {0}
                    env:
                      BASH_ENV: ./init.sh
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-posix-still-reads-bashopts",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash --posix {0}
                    env:
                      BASHOPTS: lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-posix-then-plus-o-posix-reads-bash-env",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash --posix +o posix {0}
                    env:
                      BASH_ENV: ./init.sh
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-disable-after-placeholder-ignored",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -O lastpipe {0} +O lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-login-reads-profile",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -l -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-plus-l-enables-login",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash +l -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-login-privileged-still-reads-profile",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -l -p {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-long-privileged-invalid-conservative",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash --privileged {0}
                    env:
                      BASHOPTS: lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-long-after-short-conservative",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash -e --noprofile {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-rcfile-conservative",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash --rcfile ./init.sh {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "bash-wrapper-script-conservative",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: bash wrapper.sh {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "env-assignment-conservative",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: env BASHOPTS=lastpipe bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "sh-template-reads-bashopts",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: sh -e {0}
                    env:
                      BASHOPTS: lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
    ]:
        r = make_pair(label)
        assert run(workflow(r, body, f"{label}.yml")).returncode == expect_rc, label


def test_npm_lint_r9_regressions(tmp_path):
    def make_pair(name):
        root = tmp_path / name
        sub = root / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(
            json.dumps({"name": "root", "publishConfig": {"registry": "https://packages.internal.example/"}}),
            encoding="utf-8",
        )
        (sub / "package.json").write_text(
            json.dumps({"name": "sub", "publishConfig": {"registry": "https://registry.npmjs.org"}}),
            encoding="utf-8",
        )
        return root

    for label, body, expect_rc in [
        (
            "bin-bash-e",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /bin/bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "env-bash-e-bare",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: env bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bin-env-dd-bin-bash-e",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /bin/env -- /bin/bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "bin-sh-e-skips-bash-env",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /bin/sh -e {0}
                    env:
                      BASH_ENV: ./init.sh
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "usr-bin-env-sh-p-ignores-bashopts",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /usr/bin/env sh -p -e {0}
                    env:
                      BASHOPTS: lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            0,
        ),
        (
            "rel-dot-scripts-bash",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: ./scripts/bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "rel-scripts-bash",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: scripts/bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "usr-bin-env-rel-dot-scripts-bash",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /usr/bin/env ./scripts/bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "env-rel-scripts-bash",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: env scripts/bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "env-tmp-custom-bash",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: env /tmp/custom/bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "tmp-custom-bash",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /tmp/custom/bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "usr-local-bin-bash",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /usr/local/bin/bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "dotdot-traversal-bash",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /usr/bin/../tmp/bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "rel-bin-env-bash",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: ./bin/env bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "tmp-env-bash",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /tmp/env bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "chained-env-bash",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /usr/bin/env env bash -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "rel-dot-scripts-sh",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: ./scripts/sh -e {0}
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
        (
            "usr-bin-env-rel-dot-scripts-sh-p",
            """
            jobs:
              p:
                runs-on: self-hosted
                steps:
                  - shell: /usr/bin/env ./scripts/sh -p -e {0}
                    env:
                      BASHOPTS: lastpipe
                    run: |
                      echo hi | { cd packages/sub; }; npm publish
            """,
            1,
        ),
    ]:
        r = make_pair(label)
        assert run(workflow(r, body, f"{label}.yml")).returncode == expect_rc, label
