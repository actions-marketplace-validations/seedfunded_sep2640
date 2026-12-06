# `sep2640` Architecture

## Module Dependency Layers

`sep2640` is structured in strict acyclic layers with zero runtime dependencies:

1. **Core Primitives (no internal dependencies):**
   - `src/types.ts` — Protocol constants (`SEP2640_CLI_VERSION`, `SEP2640_EXTENSION_ID`, `SEP2640_MAX_FILES`, `SEP2640_MAX_BYTES`) and shared interfaces.
   - `src/crypto.ts` — Web Crypto (`crypto.subtle`) SHA-256 hashing, canonical JSON serialization, and `deepEqual`.
   - `src/fs-utils.ts` — Cross-OS path containment (`isPathInside`), Windows-safe filename validation (`isSafeFilenameSegment`), and portable `watchDirectoryRecursive`.
   - `src/frontmatter.ts` — Zero-dependency YAML frontmatter parser.
   - `src/rules.ts` — Canonical diagnostic rule catalog (`RULE_CATALOG`, `lookupRule`).

2. **Shared Security, Policy & Config Layer:**
   - `src/security.ts` — Pure in-memory static scanners (`SEC001`–`SEC005`, token estimators) shared by both offline `lint.ts` and live `probe.ts`.
   - `src/policy.ts` — Org security policy presets (`standard`, `strict`, `enterprise`) and evaluators for lint/probe reports.
   - `src/config.ts` — Project config loader (`sep2640.config.json`, `package.json#sep2640`), `applyRuleOverrides()`, and safe inline suppression parser (`NON_SUPPRESSIBLE_INLINE_RULES`).

3. **Domain Engines:**
   - `src/manifest.ts` — Local directory discovery and SEP-2640 manifest/directory-tree compilation.
   - `src/lint.ts` — Offline linter (`LintRulePlugin` extension point), auto-fixer (`fixPath`), and batch runner.
   - `src/lockfile.ts` — Lockfile creation, deterministic serialization, `mergeLockfiles`, and security-aware diffing.
   - `src/transport.ts` — Dual-era MCP Streamable HTTP (`HttpTransportError`, multi-line SSE) and stdio NDJSON (`createStdioTransport`) transports.
   - `src/probe.ts` — Live wire conformance & integrity prober (`WIRE000`–`WIRE029`) + in-flight `security.ts` audit.
   - `src/pull.ts` — Pre-write verified skill materializer (probe -> policy -> memory SHA-256 verify -> safe disk write -> lint).
   - `src/fleet.ts` — Multi-server `.mcp.json` fleet auditor (`FLEET001`–`FLEET003`) + unified lockfile pin/verify.
   - `src/chaos.ts` — Local `--dir` skill server (with `--watch`/`reload`) and deterministic adversarial fault server.
   - `src/scaffold.ts` — YAML-safe Agent Skill scaffolder.
   - `src/doctor.ts` — Local environment and project health checker.

4. **Presentation & Entry Points:**
   - `src/reporters.ts` — Terminal, SARIF 2.1.0 (enriched from `rules.ts`), JUnit XML, and GitHub Actions annotations (`--github`).
   - `src/cli.ts` — CLI argument parser (`BOOLEAN_FLAGS`, `--flag=value`, `--timeout`) and command dispatcher.
   - `src/index.ts` — Public library barrel export (exposed via `package.json#exports` for ESM and CJS).

## Primary Extension Points

- **Custom Lint Rules (`LintRulePlugin` in `src/lint.ts`):** Consumers pass `customRules: LintRulePlugin[]` to `lintSkillDirectory()` / `lintPath()` to enforce org-specific conventions without modifying core code.
- **Project Config (`Sep2640Config` in `src/config.ts`):** Declarative policy selection, per-rule severity overrides, and skill exclusions shared across CLI commands.
- **Subpath Exports (`package.json#exports`):** Direct imports for `sep2640`, `sep2640/lint`, `sep2640/lockfile`, `sep2640/probe`, and `sep2640/chaos`.

## Architectural Constraints

- No third-party runtime dependencies (`package.json#dependencies` stays `{}`).
- All security scanning that applies to remote skills must remain pure/in-memory in `src/security.ts`.
- Dual ESM/CJS builds must remain clean via `tsconfig.json`, `tsconfig.cjs.json`, and `scripts/fix-cjs.mjs`.
