# ADR-0001: Zero Runtime Dependencies & Dual ESM/CommonJS Packaging

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

`sep2640` is both a security-critical CLI (invoked via `npx sep2640` in CI and developer terminals) and a programmatic library imported by MCP servers, test harnesses, and hosts across ESM and CommonJS Node 20+ environments.

## Alternatives Considered

1. Depend on `js-yaml`, `commander`, `chokidar`, and `@modelcontextprotocol/sdk`.
2. Ship ESM-only with zero dependencies.
3. Ship dual ESM (`dist/esm`) + CommonJS (`dist/cjs`) with zero runtime dependencies using Node 20+ built-ins (`fetch`, `crypto.subtle`, `node:test`, `node:fs`, `node:http`).

## Decision

Choose **Option 3**: zero runtime dependencies with dual ESM and CommonJS output compiled via TypeScript (`tsconfig.json` + `tsconfig.cjs.json` + `scripts/fix-cjs.mjs`).

## Consequences

- **Positive:** Zero supply-chain transitive dependency exposure, instant `npx` cold starts, deterministic Web Crypto SHA-256 across Node/Bun/Deno/Edge, and universal ESM + CJS compatibility.
- **Trade-off:** We own our YAML frontmatter parser (`src/frontmatter.ts`) and CLI flag parser (`src/cli.ts`), which requires thorough unit/regression tests for edge cases.
