# `sep2640` Development Log

## 2026-12-07 — Phase 1 & Phase 2: Permanent Safeguards + Hardening & Zero-Port Fetch Handler
- **Phase 1:** Stored verbatim governance prompts at `docs/prompts/agent.md` and `docs/prompts/improve.md`; established `AGENTS.md`, `docs/PROJECT_STATE.md`, `docs/ARCHITECTURE.md`, `docs/KNOWN_ISSUES.md`, `docs/ROADMAP.md`, `docs/DEVELOPMENT_LOG.md`, and ADRs `0001`–`0002`.
- **Phase 2:** Fixed invalid-URL crash and lockfile duplication in `src/fleet.ts`, added strict schema validation (`validatePolicyObject`) and closed `POLICY004`/`POLICY007`/`POLICY008` remote-probe bypasses in `src/policy.ts`, and exported zero-port `createSkillsRpcHandler` + Web Standards `createSkillsFetchHandler` from `src/chaos.ts` with 4 new regression/feature tests in `src/test/v16-features.test.ts`.

## 2026-12-06 — v1.5.0
- Shipped `sep2640.config.json` / `package.json#sep2640` config loader, `LintRulePlugin`, safe inline suppressions, `SPEC016`, `HttpTransportError`, `mergeLockfiles()`, and `--github` Actions annotations (`47/47` tests passing, published to npm).

## 2026-12-04 — v1.4.0 & v1.4.1
- Shipped `SEC005`, `explain`, `doctor`, CLI boolean-flag/timeout fixes, and full Windows/macOS/Linux cross-OS compatibility with 3-OS GitHub Actions CI matrix.
