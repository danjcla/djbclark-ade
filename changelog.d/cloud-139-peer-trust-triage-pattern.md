### Fixed

- `config/peer-trust.toml` and `claude/hooks/peer_trust_gate.py` replaced bare `triage` in `title_patterns` / `DEFAULT_SENSITIVE_PATTERNS` with word-bounded external-artifact patterns (`\b(?:pr|prs|issue|issues|external|untrusted)[-_ ]triage\b` and `\btriage[-_ ](?:pr|prs|issue|issues)\b`), so ordinary internal worker titles such as `CI failure triage`, `flake triage`, and `bug triage` without `ade.kind=external-review` are no longer falsely flagged as external-security-sensitive while PR, issue, external, and untrusted triage titles remain flagged (#1732).
