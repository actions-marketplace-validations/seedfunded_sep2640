# `sep2640` Project State

**Current Version:** `1.6.0` (verified in `package.json` and `src/types.ts`)  
**Runtime:** Node.js `>= 20.0.0`, zero runtime dependencies, dual ESM (`dist/esm`) + CommonJS (`dist/cjs`).  
**CI:** GitHub Actions 3-OS matrix (`ubuntu-latest`, `macos-latest`, `windows-latest` × Node `20`, `22`, `24`) via `scripts/run-tests.mjs` (9/9 passing).

## Implemented & Verified Capabilities

| Area | Entry Point(s) | Status |
| :--- | :--- | :--- |
| **Offline Linter & Auto-Fixer** | `src/lint.ts` (`lintSkillDirectory`, `lintPath`, `fixPath`) | Implemented. Validates Agent Skills format, SEP-2640 limits (`512` files / `16 MiB`), token budgets, relative links, unclosed fences (`SPEC016`), `SEC001`–`SEC006` (incl. symlink-cycle protection), custom `LintRulePlugin`, safe inline suppressions, and `--watch`. |
| **YAML Frontmatter Parser** | `src/frontmatter.ts` (`parseSkillFrontmatter`) | Implemented. Zero-dependency parser supporting scalars, `null`/`~`, quoted escapes, multi-line plain scalars, block scalars (`|`/`>`), flow arrays/objects, and 1-level nested maps/lists. |
| **Manifest Compiler** | `src/manifest.ts` (`buildSkillBundle`, `buildListSkillsManifest`) | Implemented. Compiles local skills into SEP-2640 `skills/list` payloads with Web Crypto SHA-256 digests, raw byte sizes, percent-encoded URIs, symlink-cycle & limit guards, and `directoryRead` trees. |
| **Anti-Rug-Pull Lockfile** | `src/lockfile.ts` (`createLockfileFromEntries`, `diffLockfiles`, `mergeLockfiles`) | Implemented. Pins `(serverIdentity, uri)`, per-file SHA-256 digests/sizes, `frontmatterHash`, and `allowed-tools` scope; detects tampering, dynamic downgrades, and tool escalation. |
| **Live Wire Prober** | `src/probe.ts` (`probeSkillsServer`) | Implemented. Dual-era MCP `2026-07-28` (`server/discover`) + `2025-11-25` (`initialize`) negotiation over Streamable HTTP (incl. multi-line SSE) and stdio; verifies up to 512 files, `WIRE000`–`WIRE029`, `--double-read`, and in-flight `security.ts` scanning. |
| **Fleet Auditor** | `src/fleet.ts` (`auditMcpFleet`, `parseMcpConfigFile`) | Implemented. Audits `.mcp.json` / `.vscode/mcp.json`, forwards `env`/`cwd`, guards invalid URLs, detects cross-server collisions (`FLEET001`), startup token budgets (`FLEET002`), hardcoded secrets (`FLEET003`), and pins/verifies unified lockfiles. |
| **Verified Pull** | `src/pull.ts` (`pullSkills`) | Implemented. Probes, evaluates org policy, verifies SHA-256 digests/sizes/frontmatter in memory, validates cross-OS safe filenames, and only then writes to disk. |
| **Policy & Project Config** | `src/policy.ts`, `src/config.ts` | Implemented. Built-in presets (`standard`, `strict`, `enterprise`), strict `validatePolicyObject()`, full `POLICY001`–`POLICY010` parity on lint & probe, `sep2640 config init`, `sep2640.config.json` / `package.json#sep2640` auto-loading, and unified `applyRuleOverrides()`. |
| **Chaos & Local Dev Server** | `src/chaos.ts` (`startChaosSkillsServer`, `startStdioSkillsServer`, `createSkillsRpcHandler`, `createSkillsFetchHandler`) | Implemented. Serves local `--dir` (with `--watch` & `reload()`) or 11 deterministic adversarial fault modes over HTTP (4 MiB body cap + CORS), stdio, or zero-port Web Standards Fetch. |
| **Diagnostics, Doctor & Reporters** | `src/rules.ts`, `src/doctor.ts`, `src/reporters.ts`, `src/scaffold.ts` | Implemented. Offline `explain` rule catalog, `doctor` project health check, SARIF 2.1.0, JUnit XML, GitHub Actions `--github` annotations, and `init` scaffolder. |
| **GitHub Action** | `action.yml` | Implemented. Composite action supporting `lint`, `verify`, `probe`, and `audit` with SARIF/JUnit/policy inputs. |

## Known Current Limitations

See `docs/KNOWN_ISSUES.md` for tracked limitations (including YAML parser subset bounds and `resources: "dynamic"` verification limits).
