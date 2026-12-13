### Changed

- `ade-lead-of ensure` now opens every repo lead as a Hermes agent from the new `[lead_launch]` table in `config/ade.toml` (provider, model, thinking, mode; a missing or malformed table fails closed, no router fallback) and queues the new lead a message with its own agent id, since Hermes sets no `PASEO_AGENT_ID`. Workers and slices are unchanged: `[routing].never_route` keeps `hermes`. (#1472)
- Mapped `hermes` to the unattended mode `full-access` (source-backed by a live Hermes agent's `AvailableModes`) so a Hermes lead can self-handoff to a Hermes successor; Hermes stays a same-provider successor only (a cross-provider handoff onto `hermes` is still refused) and never a worker or router target. (#1472)
