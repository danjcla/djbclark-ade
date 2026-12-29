### Added

- Guarded GitHub Actions workflows in `bin/ade-ci-label-lint` against `NPM_TOKEN`/`NODE_AUTH_TOKEN` secret publishing and non-GitHub-hosted npmjs.org publish jobs (with `--allow-npm-token` and inline waivers), and documented the OIDC trusted-publishing rule and 2027-02-28 token expiry deadline in `skills/ci-resources/SKILL.md`, `docs/ci-runners.md`, and `docs/ci-self-hosted.md` (#1972)
