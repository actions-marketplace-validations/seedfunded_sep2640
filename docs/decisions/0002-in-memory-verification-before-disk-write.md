# ADR-0002: Verify Remote Skills In-Memory Before Writing to Disk

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

`sep2640 probe` and `sep2640 pull` interact with potentially untrusted or compromised remote MCP servers. Writing unverified bytes to disk before checking SHA-256 digests, org policy, or path safety creates a local file-write / path-traversal / rug-pull exposure window.

## Alternatives Considered

1. Download files directly into `--out` and run `lint` afterward, deleting on failure.
2. Probe, enforce org policy, verify every resource's raw byte size, SHA-256 digest, frontmatter parity, and cross-OS filename safety strictly in memory, and materialize to disk only after all checks pass.

## Decision

Choose **Option 2**. All remote security scanners live in pure in-memory functions (`src/security.ts`), and `src/pull.ts` stages verified `Uint8Array` buffers before any `fs.writeFileSync` call.

## Consequences

- **Positive:** Compromised or policy-violating servers cannot write a single file to the target directory during `probe` or `pull`.
- **Trade-off:** Peak memory usage during `pull` scales with the skill size (bounded by SEP-2640's 16 MiB per-skill limit).
