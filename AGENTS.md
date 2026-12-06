# AGENTS.md — Permanent Engineering Instructions for `sep2640`

## Project Overview

`sep2640` is a zero-dependency TypeScript CLI, programmatic library, and GitHub Action for the **Model Context Protocol (MCP) Skills extension (`io.modelcontextprotocol/skills`, SEP-2640)** and the **Agent Skills (`SKILL.md`)** specification.

Intended users:
- MCP server authors implementing `skills/list`, `skills/get`, `resources/read`, and `resources/directory/read`.
- AI host/client builders verifying SHA-256 manifests, caching hints, and anti-rug-pull behavior.
- Security and platform teams auditing `.mcp.json` fleets, enforcing org policies, and pinning `skills-mcp.lock.json` in CI.

## Required Reading Before Making Changes

Before modifying any code or starting a task, read these files in order—never rely solely on chat history:
1. `docs/prompts/agent.md` — **Permanent Engineering Constitution** (read-only; defines how all AI agents must work and protect this repo).
2. `docs/prompts/improve.md` — **Transformation & Improvement Mission** (read-only; defines audit, research, and quality standards).
3. `AGENTS.md` (this file)
4. `docs/PROJECT_STATE.md` (verified current capabilities and limitations)
5. `docs/ARCHITECTURE.md` (module boundaries, data flows, extension points)
6. `docs/KNOWN_ISSUES.md` (active limitations and edge cases)
7. `docs/ROADMAP.md` and `docs/DEVELOPMENT_LOG.md` (continuity context)

## Setup, Build, Test & Validation Commands

- **Runtime requirement:** Node.js `>= 20.0.0` (built-in `fetch`, `crypto.subtle`, `node:test`).
- **Runtime dependencies:** **0** (`package.json#dependencies` MUST stay `{}`).
- **Cross-OS support:** macOS, Linux, and Windows (CI runs `ubuntu-latest`, `macos-latest`, `windows-latest` on Node 20/22/24).

```bash
npm install
npm run typecheck     # tsc --noEmit -p tsconfig.json
npm run build         # Dual ESM (dist/esm) + CJS (dist/cjs) via scripts/fix-cjs.mjs
npm test              # Builds and runs all node --test dist/esm/test/*.test.js suites
npm run bench         # Runs scripts/bench.mjs performance benchmarks
npm pack --dry-run    # Verifies npm tarball contents (dist/, README.md, LICENSE, CHANGELOG.md)
```

## Architecture Boundaries & Conventions

- **Zero runtime dependencies:** Use Node built-ins (`node:fs`, `node:path`, `node:http`, `node:child_process`, `crypto.subtle`, `fetch`).
- **Dual ESM + CJS:** All internal imports MUST use `.js` extensions so ESM works natively and `scripts/fix-cjs.mjs` rewrites CJS cleanly.
- **Single source of truth for version:** `SEP2640_CLI_VERSION` in `src/types.ts` MUST match `package.json#version`.
- **Shared security logic:** Never duplicate scanning logic between offline `lint.ts` and remote `probe.ts`; put pure in-memory scanners in `src/security.ts`.
- **Cross-OS filesystem helpers:** Use `isPathInside`, `isSafeFilenameSegment`, and `watchDirectoryRecursive` from `src/fs-utils.ts` instead of raw case-sensitive `startsWith` or unguarded `fs.watch(..., { recursive: true })`.
- **Author attribution:** Use `@seedfunded` only in repo metadata, docs, and commits.

## Security Expectations & Prohibited Actions

- **Untrusted skill content:** Remote skills MUST be verified (SHA-256 digests, raw byte sizes, frontmatter parity, and org policy) in memory *before* writing any bytes to disk (`src/pull.ts`).
- **Non-suppressible rules:** Inline `SKILL.md` comments (`<!-- sep2640-disable ... -->`) MUST NEVER be allowed to suppress critical security/integrity rules (`NON_SUPPRESSIBLE_INLINE_RULES` in `src/config.ts`).
- **No secrets in repo or fixtures:** Never commit real API keys, tokens, or credentials.
- **Git safety:** NEVER run `git reset --hard`, `git clean -fd`, history rewrites, or destructive force pushes automatically. Never overwrite uncommitted user work. Always split commits cleanly by logical concern (fixes, features, tests, docs/release).
- **Prompt preservation:** Never modify, overwrite, or relocate `docs/prompts/agent.md` or `docs/prompts/improve.md`.

## Mandatory Session-Start Procedure

1. Read `AGENTS.md` and relevant `docs/` files.
2. Check `git status` and recent `git log`; preserve any uncommitted user changes.
3. Inspect the actual source and test files for the target component.
4. Establish a baseline (`npm run typecheck` and relevant tests) before editing.

## Mandatory Session-End Procedure

1. Review `git diff` and `git status` to verify all changes are intentional and minimal.
2. Run `npm run typecheck`, `npm run build`, and tests; report exact commands and outcomes, clearly distinguishing **Verified**, **Inferred**, and **Unverified** results.
3. Update `docs/PROJECT_STATE.md`, `docs/ARCHITECTURE.md`, `docs/DEVELOPMENT_LOG.md`, `docs/ROADMAP.md`, `docs/KNOWN_ISSUES.md`, and ADRs in `docs/decisions/` when behavior or structure materially changes.
4. Do not commit, push, or publish unless explicitly requested or authorized.
