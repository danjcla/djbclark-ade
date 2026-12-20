### Changed

- `config/fork-picks.toml`: track the Paseo fork pick `paseo-queue-retain-on-provider-failure` (frdminc/paseo#47, merged as `077fb246`; upstream issue getpaseo/paseo#14115) for Fork 15: queued messages are kept while a provider is failed and drained on recovery. (#1688)
