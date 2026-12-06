#!/usr/bin/env node
/**
 * sep2640 CLI — Skills over MCP (SEP-2640) Spec Linter, Auto-Fixer, SHA-256 Lockfile,
 * Dual-Era HTTP/Stdio Wire Prober, Fleet Config Auditor, Verified Pull, Org Policy Gate,
 * Project Config Loader, Rule Explainer, Project Doctor, Local/Chaos Skill Server, and Scaffolder.
 */

import fs from "node:fs";
import path from "node:path";
import { ALL_CHAOS_FAULTS, startChaosSkillsServer, startStdioSkillsServer } from "./chaos.js";
import {
  applyRuleOverrides,
  createDefaultProjectConfig,
  loadProjectConfig,
  type LoadedProjectConfig,
} from "./config.js";
import { runDoctor } from "./doctor.js";
import { auditMcpFleet, formatFleetAuditMarkdown } from "./fleet.js";
import { watchDirectoryRecursive } from "./fs-utils.js";
import { fixPath, lintPath } from "./lint.js";
import {
  createLockfileFromEntries,
  diffLockfiles,
  formatLockfileDiffMarkdown,
  readLockfile,
  writeLockfile,
} from "./lockfile.js";
import { buildListSkillsManifest } from "./manifest.js";
import {
  evaluatePolicyOnLint,
  evaluatePolicyOnProbe,
  getPolicyPreset,
  loadPolicy,
  type PolicyPresetName,
} from "./policy.js";
import { probeSkillsServer } from "./probe.js";
import { pullSkills } from "./pull.js";
import {
  diagnosticsToJunitXml,
  formatDiagnosticsGitHub,
  formatDiagnosticsTerminal,
  toSarif,
} from "./reporters.js";
import { lookupRule, RULE_CATALOG } from "./rules.js";
import { scaffoldSkill } from "./scaffold.js";
import { SEP2640_CLI_VERSION, type ChaosFaultMode, type Diagnostic } from "./types.js";

const BOOLEAN_FLAGS = new Set([
  "help",
  "version",
  "fix",
  "strict",
  "watch",
  "json",
  "markdown",
  "github",
  "frozen",
  "double-read",
  "fail-on-collision",
  "no-directory-read",
  "with-server-snippet",
  "overwrite",
  "list",
]);

function printHelp(): void {
  console.log(`sep2640 v${SEP2640_CLI_VERSION} — Skills over MCP (SEP-2640) Linter, Lockfile, Prober, Fleet Auditor, Pull, Policy, Doctor & Server

Usage:
  sep2640 lint <dir> [--fix] [--strict] [--watch] [--policy <file>] [--config-file <file>] [--json] [--github] [--sarif <file>] [--junit <file>]
  sep2640 manifest <dir> [--out <file>] [--scheme skill] [--ttl 300000] [--cache-scope public]
  sep2640 lock <dir|url> | --stdio "<cmd>" [--out skills-mcp.lock.json] [--server <id>] [--header "Key: Value"] [--timeout 10000]
  sep2640 verify <dir|url> | --stdio "<cmd>" [--lockfile skills-mcp.lock.json] [--frozen] [--header "Key: Value"] [--timeout 10000] [--json] [--markdown] [--github] [--sarif <file>] [--junit <file>]
  sep2640 diff <old.lock.json> <new.lock.json> [--json] [--markdown]
  sep2640 probe <url> | --stdio "<cmd>" [--double-read] [--policy <file>] [--config-file <file>] [--header "Key: Value"] [--timeout 10000] [--json] [--github] [--sarif <file>] [--junit <file>]
  sep2640 audit [--config <.mcp.json>] [--lock <file>] [--verify <file>] [--policy <file>] [--config-file <file>] [--fail-on-collision] [--max-meta-tokens 2000] [--double-read] [--timeout 10000] [--json] [--markdown] [--github] [--sarif <file>] [--junit <file>]
  sep2640 pull <url> | --stdio "<cmd>" --out <dir> [--lockfile <file>] [--policy <file>] [--config-file <file>] [--header "Key: Value"] [--timeout 10000] [--json] [--github] [--sarif <file>]
  sep2640 policy init [--preset standard|strict|enterprise] [--out sep2640.policy.json]
  sep2640 explain [RULE_ID] [--list] [--json]
  sep2640 doctor [dir] [--json]
  sep2640 serve [--dir <skills-dir>] [--watch] [--port 4050 | --stdio] [--fault <mode>] [--no-directory-read]
  sep2640 init <skill-name> [--dir .] [--template workflow|api-guide|code-review] [--with-server-snippet] [--overwrite]

Project configuration:
  Auto-loads sep2640.config.json or package.json#sep2640 when present (override with --config-file <path>).

Chaos fault modes for 'serve --fault':
  ${ALL_CHAOS_FAULTS.join(", ")}
`);
}

interface ParsedFlags {
  positionals: string[];
  flags: Record<string, string | boolean>;
  headersList: string[];
}

function parseFlags(argv: string[]): ParsedFlags {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  const headersList: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (token === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (token.startsWith("--")) {
      const body = token.slice(2);
      const eqIdx = body.indexOf("=");
      if (eqIdx > 0) {
        const key = body.slice(0, eqIdx);
        const val = body.slice(eqIdx + 1);
        if (key === "header") headersList.push(val);
        else flags[key] = val;
        continue;
      }
      const key = body;
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
        continue;
      }
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        if (key === "header") {
          headersList.push(next);
        } else {
          flags[key] = next;
        }
        i++;
      } else {
        flags[key] = true;
      }
    } else if (token === "-h") {
      flags["help"] = true;
    } else if (token === "-v") {
      flags["version"] = true;
    } else {
      positionals.push(token);
    }
  }
  return { positionals, flags, headersList };
}

function parseTimeoutFlag(raw: string | boolean | undefined): number | undefined {
  if (typeof raw !== "string") return undefined;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

function writeReports(
  suiteName: string,
  diagnostics: Diagnostic[],
  flags: Record<string, string | boolean>,
  checks?: { id: string; name: string; passed: boolean; severity: Diagnostic["severity"]; detail: string }[]
): void {
  if (typeof flags.sarif === "string") {
    fs.writeFileSync(
      flags.sarif,
      JSON.stringify(toSarif(diagnostics, SEP2640_CLI_VERSION), null, 2) + "\n",
      "utf8"
    );
  }
  if (typeof flags.junit === "string") {
    fs.writeFileSync(flags.junit, diagnosticsToJunitXml(suiteName, diagnostics, checks), "utf8");
  }
  if (flags.github && diagnostics.length > 0) {
    console.log(formatDiagnosticsGitHub(diagnostics));
  }
}

function isHttpUrl(target: string): boolean {
  return target.startsWith("http://") || target.startsWith("https://");
}

function parseHeaders(headersList: string[]): Record<string, string> | undefined {
  if (headersList.length === 0) return undefined;
  const out: Record<string, string> = {};
  for (const raw of headersList) {
    const idx = raw.indexOf(":");
    if (idx > 0) {
      out[raw.slice(0, idx).trim()] = raw.slice(idx + 1).trim();
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function discoverDefaultMcpConfig(): string | undefined {
  const candidates = [".mcp.json", ".vscode/mcp.json", "mcp.json"];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return undefined;
}

async function resolveEntries(
  target: string | undefined,
  stdioCommand: string | undefined,
  serverFlag?: string,
  headers?: Record<string, string>,
  timeoutMs?: number
) {
  if (stdioCommand) {
    const probe = await probeSkillsServer({ stdioCommand, serverIdentity: serverFlag, timeoutMs });
    return { serverIdentity: probe.serverIdentity, entries: probe.entries };
  }
  const resolvedTarget = target ?? ".";
  if (isHttpUrl(resolvedTarget)) {
    const probe = await probeSkillsServer({
      url: resolvedTarget,
      serverIdentity: serverFlag,
      headers,
      timeoutMs,
    });
    return { serverIdentity: probe.serverIdentity, entries: probe.entries };
  }
  const manifest = await buildListSkillsManifest(resolvedTarget);
  return {
    serverIdentity: serverFlag ?? `local:${path.basename(path.resolve(resolvedTarget))}`,
    entries: manifest.skills,
  };
}

function runLintOnce(
  target: string,
  flags: Record<string, string | boolean>,
  project: LoadedProjectConfig
): boolean {
  if (flags.fix) {
    const fixRes = fixPath(target);
    if (!flags.json && !flags.github && fixRes.filesModified > 0) {
      console.log(`Auto-fixed ${fixRes.filesModified} file(s):`);
      for (const c of fixRes.changes) {
        console.log(`  ✎ ${c.file}: ${c.fixes.join(", ")}`);
      }
    }
  }

  const strict = Boolean(flags.strict || project.config.strict);
  const report = lintPath(target, {
    strict,
    rules: project.config.rules,
    ignoreSkills: project.config.ignoreSkills,
  });
  let allDiags = report.skills.flatMap((s) => s.diagnostics);
  let passed = report.valid;

  const activePolicy =
    typeof flags.policy === "string" ? loadPolicy(flags.policy) : project.resolvedPolicy;
  if (activePolicy) {
    const policyRes = evaluatePolicyOnLint(report, activePolicy);
    allDiags = applyRuleOverrides([...allDiags, ...policyRes.diagnostics], project.config.rules);
    passed = passed && policyRes.passed;
  }

  writeReports("sep2640-lint", allDiags, flags);

  if (flags.json) {
    console.log(JSON.stringify({ ...report, valid: passed, diagnostics: allDiags }, null, 2));
  } else if (!flags.github) {
    for (const s of report.skills) {
      console.log(
        `\n[${s.valid ? "PASS" : "FAIL"}] ${s.skillName} (${s.metrics.fileCount} files, ${s.metrics.totalBytes}B, ~${s.metrics.estimatedMetadataTokens} meta / ~${s.metrics.estimatedBodyTokens} body tokens)`
      );
      console.log(formatDiagnosticsTerminal(s.diagnostics));
    }
    const policyDiags = allDiags.filter((d) => d.category === "policy");
    if (policyDiags.length > 0) {
      console.log("\nPolicy Violations:");
      console.log(formatDiagnosticsTerminal(policyDiags));
    }
    console.log(
      report.skillsChecked === 0
        ? `\nNo SKILL.md directories found under "${target}". Run \`sep2640 init <name>\` to scaffold a skill.`
        : `\nChecked ${report.skillsChecked} skill(s): ${report.errorCount} error(s), ${report.warningCount} warning(s), ${policyDiags.length} policy violation(s).`
    );
  }
  return passed;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0] === "--help" || args[0] === "-h") {
    printHelp();
    process.exit(0);
  }
  if (args[0] === "--version" || args[0] === "-v") {
    console.log(SEP2640_CLI_VERSION);
    process.exit(0);
  }

  const command = args[0]!;
  const { positionals, flags, headersList } = parseFlags(args.slice(1));
  const headers = parseHeaders(headersList);
  const project = loadProjectConfig(
    ".",
    typeof flags["config-file"] === "string" ? flags["config-file"] : undefined
  );
  const timeoutMs = parseTimeoutFlag(flags.timeout) ?? project.config.timeoutMs;
  const activePolicy =
    typeof flags.policy === "string" ? loadPolicy(flags.policy) : project.resolvedPolicy;

  if (flags.help) {
    printHelp();
    process.exit(0);
  }

  if (command === "explain") {
    const ruleId = positionals[0];
    if (!ruleId || flags.list) {
      if (flags.json) {
        console.log(JSON.stringify(RULE_CATALOG, null, 2));
      } else {
        for (const r of RULE_CATALOG) {
          console.log(`${r.id.padEnd(10)} [${r.defaultSeverity.padEnd(7)}] (${r.category}) ${r.summary}`);
        }
      }
      return;
    }
    const doc = lookupRule(ruleId);
    if (!doc) {
      console.error(`Unknown rule "${ruleId}". Run \`sep2640 explain --list\` to see all documented rules.`);
      process.exit(2);
    }
    if (flags.json) {
      console.log(JSON.stringify(doc, null, 2));
    } else {
      console.log(`${doc.id} (${doc.defaultSeverity}, ${doc.category})`);
      console.log(`Summary:     ${doc.summary}`);
      console.log(`Remediation: ${doc.remediation}`);
      if (doc.specRef) console.log(`Spec Ref:    ${doc.specRef}`);
    }
    return;
  }

  if (command === "doctor") {
    const report = runDoctor(positionals[0] ?? ".");
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`sep2640 doctor (${report.cwd}): ${report.passed ? "HEALTHY" : "ISSUES FOUND"}`);
      for (const c of report.checks) {
        const icon =
          c.status === "pass" ? "✓" : c.status === "warn" ? "⚠" : c.status === "fail" ? "✗" : "-";
        console.log(`  ${icon} ${c.label} — ${c.detail}`);
        if (c.hint) console.log(`      ↳ ${c.hint}`);
      }
    }
    process.exit(report.passed ? 0 : 1);
  }

  if (command === "lint") {
    const target = positionals[0] ?? ".";
    const passed = runLintOnce(target, flags, project);
    if (flags.watch) {
      console.log(`\nWatching ${path.resolve(target)} for changes...`);
      let timer: NodeJS.Timeout | undefined;
      watchDirectoryRecursive(target, () => {
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          console.log("\n--- Re-linting ---");
          runLintOnce(target, { ...flags, fix: false }, project);
        }, 150);
      });
      await new Promise(() => undefined);
    }
    process.exit(passed ? 0 : 1);
  }

  if (command === "config") {
    const sub = positionals[0] ?? "init";
    if (sub !== "init") {
      console.error(
        `Unknown config subcommand: ${sub}. Use: sep2640 config init [--preset standard|strict|enterprise] [--out sep2640.config.json]`
      );
      process.exit(2);
    }
    const rawPreset = typeof flags.preset === "string" ? flags.preset : "standard";
    const preset: PolicyPresetName =
      rawPreset === "strict" || rawPreset === "enterprise" ? rawPreset : "standard";
    const outPath = typeof flags.out === "string" ? flags.out : "sep2640.config.json";
    const cfg = createDefaultProjectConfig(preset);
    fs.writeFileSync(outPath, JSON.stringify(cfg, null, 2) + "\n", "utf8");
    console.log(`Created ${preset} sep2640 project config at ${outPath}`);
    return;
  }

  if (command === "policy") {
    const sub = positionals[0] ?? "init";
    if (sub !== "init") {
      console.error(`Unknown policy subcommand: ${sub}. Use: sep2640 policy init [--preset standard|strict|enterprise] [--out sep2640.policy.json]`);
      process.exit(2);
    }
    const rawPreset = typeof flags.preset === "string" ? flags.preset : "standard";
    const preset: PolicyPresetName =
      rawPreset === "strict" || rawPreset === "enterprise" ? rawPreset : "standard";
    const outPath = typeof flags.out === "string" ? flags.out : "sep2640.policy.json";
    const policyObj = getPolicyPreset(preset);
    fs.writeFileSync(outPath, JSON.stringify(policyObj, null, 2) + "\n", "utf8");
    console.log(`Created ${preset} SEP-2640 security policy at ${outPath}`);
    return;
  }

  if (command === "audit") {
    const configPath =
      typeof flags.config === "string"
        ? flags.config
        : positionals[0] ?? discoverDefaultMcpConfig();
    if (!configPath) {
      console.error("Usage: sep2640 audit --config <.mcp.json> (no .mcp.json or .vscode/mcp.json found in current directory)");
      process.exit(2);
    }

    const report = await auditMcpFleet({
      configPath,
      timeoutMs,
      policy: activePolicy,
      lockfileOut: typeof flags.lock === "string" ? flags.lock : undefined,
      verifyLockfilePath: typeof flags.verify === "string" ? flags.verify : undefined,
      failOnCollision: Boolean(flags["fail-on-collision"] || project.config.failOnCollision),
      maxFleetMetadataTokens:
        typeof flags["max-meta-tokens"] === "string"
          ? Number(flags["max-meta-tokens"])
          : project.config.maxFleetMetadataTokens ?? 2000,
      checkRugPullDoubleRead: Boolean(flags["double-read"]),
    });

    const finalDiags = applyRuleOverrides(report.diagnostics, project.config.rules);
    const passed = report.passed && finalDiags.every((d) => d.severity !== "error");

    writeReports("sep2640-audit", finalDiags, flags);

    if (flags.json) {
      console.log(JSON.stringify({ ...report, passed, diagnostics: finalDiags }, null, 2));
    } else if (flags.markdown) {
      process.stdout.write(formatFleetAuditMarkdown(report));
    } else if (!flags.github) {
      console.log(
        `[${passed ? "PASS" : "FAIL"}] Audited ${report.serversChecked} MCP server(s) from ${report.source} (${report.serversWithSkills} with skills, ${report.totalSkills} skills, ~${report.totalMetadataTokens} startup meta tokens, ${report.collisions.length} collision(s), ${report.durationMs}ms)`
      );
      for (const s of report.servers) {
        const tag = !s.reachable
          ? "UNREACHABLE"
          : !s.skillsEnabled
            ? "NO SKILLS"
            : s.passed
              ? "PASS"
              : "FAIL";
        console.log(
          `  [${tag}] ${s.name} (${s.transport}) — ${s.skillsCount} skill(s), ~${s.metadataTokens} meta tokens, directoryRead=${s.directoryReadDeclared}`
        );
      }
      if (finalDiags.length > 0) {
        console.log("\nDiagnostics:");
        console.log(formatDiagnosticsTerminal(finalDiags));
      }
    }
    process.exit(passed ? 0 : 1);
  }

  if (command === "manifest") {
    const target = positionals[0] ?? ".";
    const manifest = await buildListSkillsManifest(target, {
      scheme: typeof flags.scheme === "string" ? flags.scheme : "skill",
      ttlMs: typeof flags.ttl === "string" ? Number(flags.ttl) : 300_000,
      cacheScope: typeof flags["cache-scope"] === "string" ? flags["cache-scope"] : "public",
    });
    const outJson = JSON.stringify(manifest, null, 2) + "\n";
    if (typeof flags.out === "string") {
      fs.writeFileSync(flags.out, outJson, "utf8");
      console.log(`Wrote SEP-2640 manifest (${manifest.skills.length} skills) to ${flags.out}`);
    } else {
      process.stdout.write(outJson);
    }
    return;
  }

  if (command === "lock") {
    const outPath = typeof flags.out === "string" ? flags.out : "skills-mcp.lock.json";
    const { serverIdentity, entries } = await resolveEntries(
      positionals[0],
      typeof flags.stdio === "string" ? flags.stdio : undefined,
      typeof flags.server === "string" ? flags.server : undefined,
      headers,
      timeoutMs
    );
    const lock = await createLockfileFromEntries(serverIdentity, entries);
    writeLockfile(outPath, lock);
    console.log(`Pinned ${Object.keys(lock.skills).length} skill(s) from ${serverIdentity} -> ${outPath}`);
    return;
  }

  if (command === "verify") {
    const lockPath = typeof flags.lockfile === "string" ? flags.lockfile : "skills-mcp.lock.json";
    const expected = readLockfile(lockPath);
    const { serverIdentity, entries } = await resolveEntries(
      positionals[0],
      typeof flags.stdio === "string" ? flags.stdio : undefined,
      typeof flags.server === "string" ? flags.server : undefined,
      headers,
      timeoutMs
    );
    const actual = await createLockfileFromEntries(serverIdentity, entries);
    const diff = diffLockfiles(expected, actual);
    writeReports("sep2640-verify", diff.diagnostics, flags);

    if (flags.json) {
      console.log(JSON.stringify(diff, null, 2));
    } else if (flags.markdown) {
      process.stdout.write(formatLockfileDiffMarkdown(diff));
    } else if (!flags.github) {
      console.log(
        diff.clean
          ? `[PASS] Verified ${Object.keys(actual.skills).length} skill(s) against ${lockPath}`
          : `[FAIL] Lockfile drift detected (${diff.drifts.length} issue(s))`
      );
      console.log(formatDiagnosticsTerminal(diff.diagnostics));
    }
    process.exit(diff.clean ? 0 : 1);
  }

  if (command === "diff") {
    const oldPath = positionals[0];
    const newPath = positionals[1];
    if (!oldPath || !newPath) {
      console.error("Usage: sep2640 diff <old.lock.json> <new.lock.json>");
      process.exit(2);
    }
    const diff = diffLockfiles(readLockfile(oldPath), readLockfile(newPath));
    if (flags.json) {
      console.log(JSON.stringify(diff, null, 2));
    } else if (flags.markdown) {
      process.stdout.write(formatLockfileDiffMarkdown(diff));
    } else {
      console.log(formatDiagnosticsTerminal(diff.diagnostics));
    }
    process.exit(diff.clean ? 0 : 1);
  }

  if (command === "probe") {
    const url = positionals[0];
    const stdioCommand = typeof flags.stdio === "string" ? flags.stdio : undefined;
    if (!url && !stdioCommand) {
      console.error('Usage: sep2640 probe <url> | --stdio "<cmd>"');
      process.exit(2);
    }
    const report = await probeSkillsServer({
      url,
      stdioCommand,
      headers,
      timeoutMs,
      checkRugPullDoubleRead: Boolean(flags["double-read"]),
    });

    let allDiags = [...report.diagnostics];
    let passed = report.passed;
    if (activePolicy) {
      const policyRes = evaluatePolicyOnProbe(report, activePolicy);
      allDiags.push(...policyRes.diagnostics);
      passed = passed && policyRes.passed;
    }
    allDiags = applyRuleOverrides(allDiags, project.config.rules);
    passed = passed && allDiags.every((d) => d.severity !== "error");

    writeReports("sep2640-probe", allDiags, flags, report.checks);
    if (flags.json) {
      console.log(JSON.stringify({ ...report, passed, diagnostics: allDiags }, null, 2));
    } else if (!flags.github) {
      const proto = report.protocolVersion ? `, ${report.discoveryMethod ?? "mcp"} ${report.protocolVersion}` : "";
      console.log(
        `[${passed ? "PASS" : "FAIL"}] Probed ${report.target} (${report.skillsDiscovered} skills${proto}, ${report.durationMs}ms)`
      );
      for (const c of report.checks) {
        console.log(`  ${c.passed ? "✓" : "✗"} ${c.name} — ${c.detail}`);
      }
      if (allDiags.length > 0) {
        console.log("\nDiagnostics:");
        console.log(formatDiagnosticsTerminal(allDiags));
      }
    }
    process.exit(passed ? 0 : 1);
  }

  if (command === "pull") {
    const url = positionals[0];
    const stdioCommand = typeof flags.stdio === "string" ? flags.stdio : undefined;
    const outDir = typeof flags.out === "string" ? flags.out : undefined;
    if ((!url && !stdioCommand) || !outDir) {
      console.error('Usage: sep2640 pull <url> | --stdio "<cmd>" --out <dir>');
      process.exit(2);
    }
    const report = await pullSkills({
      url,
      stdioCommand,
      outDir,
      headers,
      timeoutMs,
      policy: activePolicy,
      lockfileOut: typeof flags.lockfile === "string" ? flags.lockfile : undefined,
    });

    let allDiags = [...report.diagnostics];
    let passed = report.passed;
    if (activePolicy && report.lintReport) {
      const policyRes = evaluatePolicyOnLint(report.lintReport, activePolicy);
      allDiags.push(...policyRes.diagnostics);
      passed = passed && policyRes.passed;
    }
    allDiags = applyRuleOverrides(allDiags, project.config.rules);

    writeReports("sep2640-pull", allDiags, flags);
    if (flags.json) {
      console.log(JSON.stringify({ ...report, passed, diagnostics: allDiags }, null, 2));
    } else if (!flags.github) {
      console.log(
        `[${passed ? "PASS" : "FAIL"}] Pulled ${report.skillsPulled.length} verified skill(s) from ${report.target} -> ${report.outDir}`
      );
      for (const s of report.skillsPulled) {
        console.log(`  + ${s.name} (${s.filesWritten} files, ${s.bytesWritten}B)`);
      }
      if (allDiags.length > 0) {
        console.log("\nDiagnostics:");
        console.log(formatDiagnosticsTerminal(allDiags));
      }
    }
    process.exit(passed ? 0 : 1);
  }

  if (command === "serve") {
    const fault = (typeof flags.fault === "string" ? flags.fault : "none") as ChaosFaultMode;
    if (!ALL_CHAOS_FAULTS.includes(fault)) {
      console.error(`Unknown fault mode "${fault}". Valid: ${ALL_CHAOS_FAULTS.join(", ")}`);
      process.exit(2);
    }
    const dir = typeof flags.dir === "string" ? flags.dir : undefined;
    const directoryRead = !flags["no-directory-read"];
    const watch = Boolean(flags.watch);

    if (flags.stdio) {
      await startStdioSkillsServer({ dir, fault, directoryRead });
      return;
    }

    const port = typeof flags.port === "string" ? Number(flags.port) : 4050;
    const server = await startChaosSkillsServer({ port, dir, watch, fault, directoryRead });
    console.log(
      `SEP-2640 skills server listening at ${server.url} (source=${dir ?? "built-in"}, watch=${watch}, fault=${server.fault})`
    );
    process.on("SIGINT", async () => {
      await server.close();
      process.exit(0);
    });
    return;
  }

  if (command === "init") {
    const name = positionals[0];
    if (!name) {
      console.error("Usage: sep2640 init <skill-name>");
      process.exit(2);
    }
    const template =
      flags.template === "api-guide" || flags.template === "code-review"
        ? flags.template
        : "workflow";
    const result = scaffoldSkill({
      name,
      targetDir: typeof flags.dir === "string" ? flags.dir : ".",
      template,
      description: typeof flags.description === "string" ? flags.description : undefined,
      license: typeof flags.license === "string" ? flags.license : "MIT",
      withMcpServerSnippet: Boolean(flags["with-server-snippet"]),
      overwrite: Boolean(flags.overwrite),
    });
    console.log(`Scaffolded SEP-2640 skill "${name}" in ${result.skillDir}:`);
    for (const f of result.filesCreated) {
      console.log(`  + ${f}`);
    }
    return;
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exit(2);
}

main().catch((err) => {
  console.error(`sep2640 error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
