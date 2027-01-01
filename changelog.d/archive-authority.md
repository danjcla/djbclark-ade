### Security

- Required verified archive authority on `bin/ade-request-archive` requests and `sweep` fulfillment (including `--all`): removed the `supervisor/lead` alert-pointer fallback so it never confers archive rights, verified explicit `--to` and `--lead` targets against the caller's owning lead (`ade.lead` / `ParentAgentId`) or verified standing watcher and their validated successors, and re-verified live caller and request target authority at sweep time to guard stale or unauthorized pending requests (#1998).
