### Security

- Hardened `claude/hooks/secret_read_gate.py` against four Bash shell-read bypasses (`${x:-*}` parameter-expansion words, unquoted `{a:,}*` / `{"a b",}*` brace expansions, non-heredoc `PS0`-`PS4` / `PROMPT_COMMAND` command substitutions, and recursive `git` magic pathspecs such as `:*` across subdirectories and hidden `.env` files) with fake-secret regression tests and updated `docs/secret-deny.md` (#1585)
