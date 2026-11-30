# Changelog

All notable changes to `sep2640` will be documented in this file.

## [1.1.0] - 2026-11-30

### Added
- **Dual-Era MCP Protocol Auto-Negotiation (`src/transport.ts`, `src/probe.ts`, `src/chaos.ts`):** Automatically discovers MCP `2026-07-28` stateless servers via `server/discover` with full `params._meta` (`protocolVersion`, `clientInfo`, `clientCapabilities.extensions["io.modelcontextprotocol/skills"]`) and `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` headers, falling back seamlessly to `2025-11-25` `initialize` + `notifications/initialized`.
- **Full Stdio Transport (`--stdio`):** Supports `probe`, `lock`, `verify`, `pull`, and `serve --stdio` over NDJSON stdio so developers can test, pin, and chaos-test local Claude Code / desktop MCP servers.
- **Serve Any Local Skills Folder (`serve --dir ./skills`):** Compiles any local Agent Skills directory on the fly into a 100% SEP-2640 Beta MCP server (HTTP or stdio, full SHA-256 manifests, `directoryRead` with strict cursor validation, and optional `--fault` injection).
- **Verified Remote Skill Pull & Audit (`pull`):** Fetches remote skills via `resources/read`, verifies raw byte size, SHA-256 digest, YAML frontmatter parity, and strict path containment in memory before writing to disk, then runs the offline static/security linter and optional lockfile export.
- **Enterprise Org Security Policy Gate (`--policy` / `evaluatePolicyOnLint` / `evaluatePolicyOnProbe`):** Enforces org-level rules (`allowDynamic`, `denyAllowedTools`, `maxFiles`, `maxBytes`, `maxBodyTokens`, `maxMetadataTokens`, `allowNestedSkills`, `allowCrossServerUris`, `requireDirectoryRead`, `requireLicense`) with SARIF 2.1.0 and JUnit XML reporting.

## [1.0.1] - 2026-11-30

### Fixed
- Set executable mode (`0755`) on `dist/esm/cli.js` during build so `npx sep2640` works globally.
- Send negotiated `MCP-Protocol-Version` header, display `protocolVersion` in probe output, and add `--header` auth flag for `probe`, `lock`, and `verify`.

## [1.0.0] - 2026-11-30

### Added
- Initial release: offline Agent Skills + SEP-2640 semantic & security linter, SHA-256 anti-rug-pull lockfile, live HTTP wire prober, 10-fault chaos fixture server, SARIF 2.1.0 + JUnit XML reporters, skill scaffolder, and reusable GitHub Action.
