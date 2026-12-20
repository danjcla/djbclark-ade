### Security

- Guarded `bin/pi-cursor-agent` against Cursor API-key leaks and `auth.json` clobbering by stripping `--api-key <val>` / `--api-key=<val>` from forwarded argv and popping `CURSOR_API_KEY` and `CURSOR_API_KEY_FILE` from the child environment before exec, emitting one value-free stderr warning, and documented not setting `CURSOR_API_KEY` in `agents.providers.pi.env` in `docs/pi-services.md` (#1814).
