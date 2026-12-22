### Added

- Baton handoff-writer launches: ADE plugin `ade-baton-writer-quota` checks the chosen pool, falls back to a healthy writer pool, and preserves a quota-failed writer; Macs only; live install waits for operator approval (#1915)
- Baton writer identity uses create marks and Baton's persisted `writing` workspace, not a provider/model profile match; malformed quota decisions refuse the launch (#1915)
