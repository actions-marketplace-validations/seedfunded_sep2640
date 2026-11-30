# Changelog

All notable changes to `sep2640` will be documented in this file.

## [1.0.0] - 2026-11-30

### Added
- **Dual-Layer Semantic Spec Linter (`lint` + `probe`)**: Enforces Agent Skills (`SKILL.md`) format rules, SEP-2640 limits (512 files / 16 MiB), progressive-disclosure token/line budgets, relative link checks, and live MCP wire conformance (`capabilities`, `skills/list`, `skills/get`, `resources/read`, `resources/directory/read`, `ttlMs`, `cacheScope`, `resultType: "complete"`, raw byte size, SHA-256 digests, and field-by-field frontmatter parity).
- **Anti-Rug-Pull SHA-256 Lockfile (`lock`, `verify --frozen`, `diff`)**: Deterministic `skills-mcp.lock.json` pinned by `(serverIdentity, skillUri)` that detects silent remote drift, added/removed files, `"dynamic"` downgrade attacks, and `allowed-tools` privilege escalation.
- **Adversarial SEP-2640 Chaos Fixture Server (`serve --fault`)**: Zero-dependency local HTTP MCP server with 10 deterministic spec-violation fault modes including `rug-pull-on-second-read`, `digest-mismatch`, `size-lie`, `frontmatter-spoof`, and `missing-cache-hints`.
- **Static Security & Trust-Boundary Auditor**: Detects invisible Unicode/BiDi prompt injection, overly broad `allowed-tools` wildcards, cross-server URI references, nested `SKILL.md` activation traps, suspicious script patterns, and symlink/path-traversal escapes.
- **Spec-Compliant Scaffolder & Manifest Compiler (`init` + `manifest`)**: Generates spec-valid Agent Skills (`workflow`, `api-guide`, `code-review`) and exact SEP-2640 JSON manifests.
- **CI Reporters & Reusable GitHub Action**: Outputs Terminal, JSON, SARIF 2.1.0 (GitHub Code Scanning), and JUnit XML, with a drop-in `action.yml`.
