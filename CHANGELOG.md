# Changelog

All notable changes to `sep2640` will be documented in this file.

## [1.3.0] - 2026-12-02

### Added
- **Policy Presets (`sep2640 policy init --preset standard|strict|enterprise`):** Generates ready-to-use `sep2640.policy.json` security baselines (`POLICY_PRESETS` / `getPolicyPreset`).
- **MCP Config Secret Hygiene & `env`/`cwd` Forwarding (`FLEET003`):** `parseMcpConfigFile` now forwards `env` and `cwd` directly to stdio MCP servers without lossy shell-string round-tripping, and `auditMcpFleet` warns (`FLEET003`) on hardcoded credentials in `.mcp.json` headers or env vars.
- **Live Watch Mode (`lint --watch`, `serve --dir --watch`):** Automatically re-lints skills or recompiles the live SEP-2640 server manifest when files change on disk.
- **Auto-Config Discovery & Multi-Header Support:** `sep2640 audit` automatically discovers `.mcp.json` or `.vscode/mcp.json` when `--config` is omitted, and CLI commands accept repeated `--header "Key: Value"` flags.

### Fixed
- **URI Percent-Encoding Parity (`src/manifest.ts`):** Resource and directory URIs now percent-encode path segments (`encodeURIComponent`) so filenames with spaces or special characters round-trip cleanly through `serve` and `pull`.
- **Multi-Line SSE & Stdio Cleanup (`src/transport.ts`):** Fixed `text/event-stream` parsing to join multi-line `data:` frames per SSE event, and ensured `stdio.close()` immediately rejects pending in-flight requests instead of hanging until timeout.
- **Pre-Write Policy Enforcement (`src/pull.ts`):** Evaluates `--policy` against the remote probe report *before* writing any skill files to disk.
- **Full-Manifest Verification & YAML Edge Cases (`src/probe.ts`, `src/frontmatter.ts`, `src/lint.ts`):** Removed the silent 64-file verification cap in `probe` (now verifies up to `SEP2640_MAX_FILES` = 512), parsed YAML `null`/`~` scalars accurately, ignored fenced code blocks for `LINK002`/`SEC003` checks, and quoted inputs in `action.yml`.

## [1.2.0] - 2026-12-01

### Added
- **Multi-Server MCP Fleet Auditor & Unified Lockfile (`sep2640 audit --config .mcp.json`):** Parses Claude Code (`.mcp.json`), Claude Desktop (`claude_desktop_config.json`), Cursor, and VS Code (`.vscode/mcp.json`) configs with safe `${ENV_VAR}` expansion; probes all configured HTTP and stdio servers concurrently; detects cross-server skill name collisions (`FLEET001`), aggregates total startup metadata token budget (`FLEET002`), and supports unified multi-server `--lock` / `--verify` against `skills-mcp.lock.json`.
- **In-Flight Zero-Disk Remote Security Scanner (`src/security.ts`, `src/probe.ts`):** Runs static security (`SEC001` hidden Unicode/BiDi, `SEC002` broad `allowed-tools`, `SEC003` cross-server URIs, `SEC004` nested `SKILL.md`) and progressive-disclosure token budget checks directly on fetched wire bytes during `probe` without touching disk.
- **Deep SEP-2640 Conformance Parity in `probe`:** Added `skills/list` vs. `skills/get` entry parity (`WIRE021`), duplicate URI / pagination loop detection (`WIRE022`), `resources/read` unknown URI `-32602` (`WIRE023`), `resources/directory/read` negative & recursive descent checks (`WIRE024`–`WIRE027`), and `SKILL.md` `text/markdown` MIME check (`WIRE028`).
- **Safe Deterministic Auto-Fixer (`sep2640 lint --fix`):** Strips UTF-8 BOM and invisible Unicode/BiDi characters, normalizes CRLF to LF, ensures trailing newlines (preventing cross-OS SHA-256 drift), and quotes non-string `metadata` frontmatter values.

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
