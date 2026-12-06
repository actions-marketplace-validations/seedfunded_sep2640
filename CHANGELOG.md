# Changelog

All notable changes to `sep2640` will be documented in this file.

## [1.6.0] - 2026-12-07

### Added
- **Zero-Port Web Standards Skills Server (`createSkillsFetchHandler` & `createSkillsRpcHandler` in `src/chaos.ts`):** Embeds a SEP-2640 MCP Skills endpoint directly in Node 20+, Cloudflare Workers, Deno, Bun, or zero-port unit tests using standard `Request` / `Response` with CORS preflight and `reload()`.
- **Project Config Scaffolding (`sep2640 config init` & `createDefaultProjectConfig`):** Generates a starter `sep2640.config.json` from `standard`, `strict`, or `enterprise` presets.
- **Permanent Engineering Knowledge Base (`AGENTS.md`, `docs/`):** Added repository architecture docs, ADRs, known-issues tracking, and development continuity logs.

### Fixed
- **Remote Policy Parity & Strict Schema Validation (`src/policy.ts`):** Enforced `maxMetadataTokens` (`POLICY004`), `allowNestedSkills` (`POLICY007`), and `allowCrossServerUris` (`POLICY008`) on remote `probe`/`pull` reports, and added `validatePolicyObject()` to reject mistyped JSON policy values (e.g. string `"false"` or `"64"`).
- **Symlink-Cycle Protection & Manifest Limit Guards (`src/manifest.ts`, `src/lint.ts`):** Added `visitedDirs` cycle tracking across `buildSkillBundle`, `lintSkillDirectory`, and `fixSkillDirectory`, guarded broken symlinks with contextual errors, and enforced SEP-2640 `512`-file / `16 MiB` limits before reading files into memory.
- **Fleet Invalid-URL Safety & Lockfile Reuse (`src/fleet.ts`):** Guarded `new URL()` so unexpanded/invalid URLs report cleanly as unreachable instead of crashing `auditMcpFleet`, and delegated `createFleetLockfile` to `mergeLockfiles`.
- **Doctor Config Parity, Empty-Dir Lint UX & Cross-Node CI (`src/doctor.ts`, `src/cli.ts`, `scripts/run-tests.mjs`):** Forwarded `sep2640.config.json` rules/strict/ignoreSkills into `runDoctor`, added an actionable message when `lint` finds 0 skills, and added `scripts/run-tests.mjs` for 9/9 green CI across Ubuntu, macOS, and Windows on Node 20, 22, and 24.

## [1.5.0] - 2026-12-06

### Added
- **Project Configuration & Rule Override Pipeline (`src/config.ts`):** Auto-loads `sep2640.config.json` or `"sep2640"` from `package.json` (override with `--config-file`) supporting policy presets/paths/inline objects, per-rule severity overrides (`"off" | "info" | "warning" | "error"`), `strict`, `timeoutMs`, `ignoreSkills`, and fleet thresholds.
- **Extensible Linter Plugin API (`LintRulePlugin` & `SkillLintContext` in `src/lint.ts`):** Programmatic callers can register custom organization/domain lint rules via `LintOptions.customRules`.
- **Safe Inline Suppressions (`<!-- sep2640-disable RULE -->` / `<!-- sep2640-disable-next-line RULE -->`):** Allows authors to suppress non-critical warnings per line or per file while refusing to let untrusted `SKILL.md` files silence critical security rules (`SEC001`, `SEC006`, `WIRE015`–`WIRE018`).
- **Unclosed Markdown Code Fence Detection (`SPEC016`):** Flags unclosed ` ``` ` / `~~~` fences in `SKILL.md` that corrupt agent instruction parsing.
- **GitHub Actions Native Annotations (`--github`, `formatDiagnosticsGitHub`):** Emits `::error`, `::warning`, and `::notice` annotations directly on offending `SKILL.md` lines in PR diffs, and enriches SARIF rules from `RULE_CATALOG`.
- **Lockfile Composition Helper (`mergeLockfiles` in `src/lockfile.ts`):** Cleanly combines multiple single-server lockfiles into a unified fleet lockfile.

### Fixed
- **Unified Cross-Server URI Scanner (`src/security.ts`, `src/lint.ts`):** Deduplicated `extractCrossServerUris` and updated shared `scanCrossServerUris` to skip fenced code blocks so remote `probe` no longer emits false-positive `SEC003` warnings on Markdown examples.
- **Actionable HTTP Auth & Endpoint Diagnostics (`HttpTransportError` in `src/transport.ts`, `src/probe.ts`):** Preserves HTTP status and `WWW-Authenticate` headers so `probe` provides targeted remediation hints for `401`/`403` (Bearer/OAuth), `404` (missing `/mcp` path), and `405` (Streamable HTTP POST).

## [1.4.1] - 2026-12-04

### Fixed
- **Cross-OS Compatibility (Windows, macOS, Linux):**
  - **Windows stdio `.cmd` spawning & process termination (`src/transport.ts`):** Added `windowsHide: true`, automatic `shell: true` for bare `.cmd`/`.bat` shims (`npx`, `npm`, `pnpm`, `uvx`) on `win32`, and portable `child.kill()` on Windows.
  - **Case-insensitive Windows path containment (`src/fs-utils.ts`, `src/lint.ts`, `src/manifest.ts`, `src/pull.ts`):** Replaced case-sensitive `startsWith` checks with `isPathInside()` so `C:\...` vs `c:\...` drive-letter casing never triggers false symlink/traversal errors.
  - **Windows-safe filenames during `pull` (`src/fs-utils.ts`, `src/pull.ts`):** Rejects Windows-illegal characters (`< > : " | ? *`) and reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`) cleanly with `PULL004`.
  - **Portable recursive watch fallback (`src/fs-utils.ts`, `src/cli.ts`, `src/chaos.ts`):** Added `watchDirectoryRecursive()` with automatic subdirectory-watcher fallback for Linux environments where `fs.watch(..., { recursive: true })` is unsupported.
  - **3-OS CI Matrix (`.github/workflows/ci.yml`, `scripts/fix-cjs.mjs`):** Expanded GitHub Actions CI to test `ubuntu-latest`, `macos-latest`, and `windows-latest` across Node 20, 22, and 24.

## [1.4.0] - 2026-12-04

### Added
- **Built-in Rule Explainer (`sep2640 explain [RULE_ID]` / `--list` / `--json`):** Offline documentation, default severity, spec reference, and remediation guidance for SEP-2640 and Agent Skills diagnostic rules (`src/rules.ts`).
- **Project & Environment Doctor (`sep2640 doctor [dir] [--json]`):** One-command health check for Node/Web Crypto runtime, `.mcp.json` / `.vscode/mcp.json`, `sep2640.policy.json`, `skills-mcp.lock.json`, and local Agent Skills (`src/doctor.ts`).
- **Concealed Directive & Unsafe Remote-Pipe Detection (`SEC005`):** Detects instruction-override phrases hidden inside Markdown HTML comments and remote downloads piped directly into shells/interpreters in both offline `lint` and in-flight remote `probe`.
- **CLI `--timeout <ms>` & `--flag=value` Syntax:** Configurable timeout across `probe`, `audit`, `pull`, `lock`, and `verify`, plus standard `--key=value` flag parsing.

### Fixed
- **CLI Boolean Flag Consumption Bug (`src/cli.ts`):** Boolean flags like `--strict`, `--fix`, and `--double-read` no longer swallow the following positional target path or URL.
- **Unicode Skill Name URI Parity (`src/probe.ts`, `src/pull.ts`):** `extractSkillNameFromUri` now percent-decodes URI segments so valid Unicode Agent Skills names pass `WIRE008`, and `pullSkills` supports Unicode names while guarding `decodeURIComponent` against malformed percent-encoding crashes and enforcing `SEP2640_MAX_FILES` / `SEP2640_MAX_BYTES`.
- **Wire Schema & Binary Double-Read Fixes (`src/probe.ts`):** Added `WIRE029` to enforce non-empty `frontmatter.description` on wire `Skill` entries, decoded `SKILL.md` even when returned as base64 `blob`, and fixed binary byte-length comparison in `--double-read`.
- **YAML Multi-Line Plain Scalars & Safe Scaffolder Quoting (`src/frontmatter.ts`, `src/scaffold.ts`):** Supported indented multi-line plain scalars in YAML frontmatter and YAML-quoted special characters (`:`, `#`, quotes) in scaffolded `description`/`license`.
- **HTTP Dev/Chaos Server Hardening & CORS (`src/chaos.ts`):** Added a 4 MiB request body cap (`413 Payload Too Large`) and CORS headers + `OPTIONS` preflight for browser MCP Inspectors.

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
