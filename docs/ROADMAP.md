# `sep2640` Roadmap

## Completed

- **v1.0.0 – v1.2.0:** Core SEP-2640 linter, auto-fixer, SHA-256 lockfile, dual-era HTTP/stdio wire prober, chaos fixture server, fleet `.mcp.json` auditor, in-flight security scanner, verified pull, org policy gate, SARIF/JUnit reporters, GitHub Action.
- **v1.3.0 – v1.4.1:** Policy presets (`policy init`), `FLEET003` secret hygiene, live `--watch`, `SEC005`, `explain` rule registry, `doctor` health check, CLI boolean-flag/timeout fixes, full Windows/macOS/Linux cross-OS compatibility & 3-OS CI matrix.
- **v1.5.0:** `sep2640.config.json` / `package.json#sep2640` loader, unified `applyRuleOverrides()`, `LintRulePlugin` extension API, safe inline suppressions, `SPEC016` unclosed code fences, `HttpTransportError` auth/endpoint hints, `mergeLockfiles()`, and `--github` Actions annotations.

## In Progress

- **Permanent Engineering Safeguards (`AGENTS.md`, `docs/*`):** Establishing durable repository instructions, architecture records, ADRs, and development continuity.
- **v1.6.0 Targeted Improvements (Phase 2):** See `docs/DEVELOPMENT_LOG.md` for active audit findings and implementation items.

## Pending / Future Priorities

- Optional external HTTP/HTTPS link checker (`lint --check-external-links`) with strict timeout and opt-in flag.
- Reusable HTTP middleware helper (`createSkillsHandler`) for embedding SEP-2640 endpoints directly in existing Node/Express/Fastify servers.
- Interactive `sep2640 config init` generator if user demand warrants it.
