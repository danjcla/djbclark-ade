### Fixed

- `bin/ade_claims.py`: ported Git's config-key validation (`_parse_config_key`) across `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`, `-c`, and `--config-env` (splitting `--config-env` at the last `=`), aligned `GIT_CONFIG_COUNT` parsing with Git's `strtoul` rules including `""` as `0`, and removed `realpath` from the identity-guard command exemption so symlinks never match (#1535)
