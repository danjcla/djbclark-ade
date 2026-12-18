### Fixed

- `bin/ade_claims.py`, `docs/git-guard.md`: ported Git 2.52+'s config-key validation (`_parse_config_key`) across `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`, `-c`, `--config-env` (splitting at the last `=`), and `clone --config`, failing closed (`hook-config`, exit 77) on unparsable/invalid keys or transports so Git <= 2.51's whitespace trimming cannot bypass refusals; aligned `GIT_CONFIG_COUNT` parsing with Git's `strtoul` rules including `""` as `0`; removed `realpath` from the identity-guard command exemption so symlinks never match (#1535)
