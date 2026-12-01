#!/usr/bin/env node
/**
 * sep2640 CLI — Skills over MCP (SEP-2640) Spec Linter, Auto-Fixer, SHA-256 Lockfile,
 * Dual-Era HTTP/Stdio Wire Prober, Fleet Config Auditor, Verified Pull, Org Policy Gate,
 * Local/Chaos Skill Server, and Scaffolder.
 */

import fs from "node:fs";
import path from "node:path";
import { ALL_CHAOS_FAULTS, startChaosSkillsServer, startStdioSkillsServer } from "./chaos.js";
import { auditMcpFleet, formatFleetAuditMarkdown } from "./fleet.js";
import { fixPath, lintPath } from "./lint.js";
import {
  createLockfileFromEntries,
  diffLockfiles,
  formatLockfileDiffMarkdown,
  readLockfile,
  writeLockfile,
} from "./lockfile.js";
import { buildListSkillsManifest } from "./manifest.js";
import { evaluatePolicyOnLint, evaluatePolicyOnProbe, loadPolicy } from "./policy.js";
import { probeSkillsServer } from "./probe.js";
import { pullSkills } from "./pull.js";
import {
  diagnosticsToJunitXml,
  formatDiagnosticsTerminal,
  toSarif,
} from "./reporters.js";
import { scaffoldSkill } from "./scaffold.js";
import type { ChaosFaultMode, Diagnostic } from "./types.js";

function printHelp(): void {
  console.log(`sep2640 — Skills over MCP (SEP-2640) Linter, Lockfile, Prober, Fleet Auditor, Pull, Policy & Server

Usage:
  sep2640 lint <dir> [--fix] [--strict] [--policy <file>] [--json] [--sarif <file>] [--junit <file>]
  sep2640 manifest <dir> [--out <file>] [--scheme skill] [--ttl 300000] [--cache-scope public]
  sep2640 lock <dir|url> | --stdio "<cmd>" [--out skills-mcp.lock.json] [--server <id>] [--header "Key: Value"]
  sep2640 verify <dir|url> | --stdio "<cmd>" [--lockfile skills-mcp.lock.json] [--frozen] [--header "Key: Value"] [--json] [--markdown] [--sarif <file>] [--junit <file>]
  sep2640 diff <old.lock.json> <new.lock.json> [--json] [--markdown]
  sep2640 probe <url> | --stdio "<cmd>" [--double-read] [--policy <file>] [--header "Key: Value"] [--json] [--sarif <file>] [--junit <file>]
  sep2640 audit --config <.mcp.json> [--lock <file>] [--verify <file>] [--policy <file>] [--fail-on-collision] [--max-meta-tokens 2000] [--double-read] [--json] [--markdown] [--sarif <file>] [--junit <file>]
  sep2640 pull <url> | --stdio "<cmd>" --out <dir> [--lockfile <file>] [--policy <file>] [--header "Key: Value"] [--json] [--sarif <file>]
  sep2640 serve [--dir <skills-dir>] [--port 4050 | --stdio] [--fault <mode>] [--no-directory-read]
  sep2640 init <skill-name> [--dir .] [--template workflow|api-guide|code-review] [--with-server-snippet] [--overwrite]

Chaos fault modes for 'serve --fault':
  ${ALL_CHAOS_FAULTS.join(", ")}
`);
}

function parseFlags(argv: string[]): { positionals: string[]; flags: Record<string, string | boolean> } {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else if (token === "-h") {
      flags["help"] = true;
    } else {
      positionals.push(token);
    }
  }
  return { positionals, flags };
}

function writeReports(
  suiteName: string,
  diagnostics: Diagnostic[],
  flags: Record<string, string | boolean>,
  checks?: { id: string; name: string; passed: boolean; severity: Diagnostic["severity"]; detail: string }[]
): void {
  if (typeof flags.sarif === "string") {
    fs.writeFileSync(flags.sarif, JSON.stringify(toSarif(diagnostics, "1.2.0"), null, 2) + "\n", "utf8");
  }
  if (typeof flags.junit === "string") {
    fs.writeFileSync(flags.junit, diagnosticsToJunitXml(suiteName, diagnostics, checks), "utf8");
  }
}

function isHttpUrl(target: string): boolean {
  return target.startsWith("http://") || target.startsWith("https://");
}

function parseHeaderFlag(raw: string | boolean | undefined): Record<string, string> | undefined {
  if (typeof raw !== "string") return undefined;
  const idx = raw.indexOf(":");
  if (idx <= 0) return undefined;
  return { [raw.slice(0, idx).trim()]: raw.slice(idx + 1).trim() };
}

async function resolveEntries(
  target: string | undefined,
  stdioCommand: string | undefined,
  serverFlag?: string,
  headers?: Record<string, string>
) {
  if (stdioCommand) {
    const probe = await probeSkillsServer({ stdioCommand, serverIdentity: serverFlag });
    return { serverIdentity: probe.serverIdentity, entries: probe.entries };
  }
  const resolvedTarget = target ?? ".";
  if (isHttpUrl(resolvedTarget)) {
    const probe = await probeSkillsServer({ url: resolvedTarget, serverIdentity: serverFlag, headers });
    return { serverIdentity: probe.serverIdentity, entries: probe.entries };
  }
  const manifest = await buildListSkillsManifest(resolvedTarget);
  return {
    serverIdentity: serverFlag ?? `local:${path.basename(path.resolve(resolvedTarget))}`,
    entries: manifest.skills,
  };
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0] === "--help" || args[0] === "-h") {
    printHelp();
    process.exit(0);
  }

  const command = args[0]!;
  const { positionals, flags } = parseFlags(args.slice(1));

  if (flags.help) {
    printHelp();
    process.exit(0);
  }

  if (command === "lint") {
    const target = positionals[0] ?? ".";
    if (flags.fix) {
      const fixRes = fixPath(target);
      if (!flags.json && fixRes.filesModified > 0) {
        console.log(`Auto-fixed ${fixRes.filesModified} file(s):`);
        for (const c of fixRes.changes) {
          console.log(`  ✎ ${c.file}: ${c.fixes.join(", ")}`);
        }
      }
    }

    const report = lintPath(target, { strict: Boolean(flags.strict) });
    const allDiags = report.skills.flatMap((s) => s.diagnostics);
    let passed = report.valid;

    if (typeof flags.policy === "string") {
      const policyRes = evaluatePolicyOnLint(report, loadPolicy(flags.policy));
      allDiags.push(...policyRes.diagnostics);
      passed = passed && policyRes.passed;
    }

    writeReports("sep2640-lint", allDiags, flags);

    if (flags.json) {
      console.log(JSON.stringify({ ...report, valid: passed, diagnostics: allDiags }, null, 2));
    } else {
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
        `\nChecked ${report.skillsChecked} skill(s): ${report.errorCount} error(s), ${report.warningCount} warning(s), ${policyDiags.length} policy violation(s).`
      );
    }
    process.exit(passed ? 0 : 1);
  }

  if (command === "audit") {
    const configPath =
      typeof flags.config === "string"
        ? flags.config
        : positionals[0];
    if (!configPath) {
      console.error("Usage: sep2640 audit --config <.mcp.json>");
      process.exit(2);
    }

    const report = await auditMcpFleet({
      configPath,
      policy: typeof flags.policy === "string" ? loadPolicy(flags.policy) : undefined,
      lockfileOut: typeof flags.lock === "string" ? flags.lock : undefined,
      verifyLockfilePath: typeof flags.verify === "string" ? flags.verify : undefined,
      failOnCollision: Boolean(flags["fail-on-collision"]),
      maxFleetMetadataTokens:
        typeof flags["max-meta-tokens"] === "string" ? Number(flags["max-meta-tokens"]) : 2000,
      checkRugPullDoubleRead: Boolean(flags["double-read"]),
    });

    writeReports("sep2640-audit", report.diagnostics, flags);

    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else if (flags.markdown) {
      process.stdout.write(formatFleetAuditMarkdown(report));
    } else {
      console.log(
        `[${report.passed ? "PASS" : "FAIL"}] Audited ${report.serversChecked} MCP server(s) from ${report.source} (${report.serversWithSkills} with skills, ${report.totalSkills} skills, ~${report.totalMetadataTokens} startup meta tokens, ${report.collisions.length} collision(s), ${report.durationMs}ms)`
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
      if (report.diagnostics.length > 0) {
        console.log("\nDiagnostics:");
        console.log(formatDiagnosticsTerminal(report.diagnostics));
      }
    }
    process.exit(report.passed ? 0 : 1);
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
      parseHeaderFlag(flags.header)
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
      parseHeaderFlag(flags.header)
    );
    const actual = await createLockfileFromEntries(serverIdentity, entries);
    const diff = diffLockfiles(expected, actual);
    writeReports("sep2640-verify", diff.diagnostics, flags);

    if (flags.json) {
      console.log(JSON.stringify(diff, null, 2));
    } else if (flags.markdown) {
      process.stdout.write(formatLockfileDiffMarkdown(diff));
    } else {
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
      headers: parseHeaderFlag(flags.header),
      checkRugPullDoubleRead: Boolean(flags["double-read"]),
    });

    const allDiags = [...report.diagnostics];
    let passed = report.passed;
    if (typeof flags.policy === "string") {
      const policyRes = evaluatePolicyOnProbe(report, loadPolicy(flags.policy));
      allDiags.push(...policyRes.diagnostics);
      passed = passed && policyRes.passed;
    }

    writeReports("sep2640-probe", allDiags, flags, report.checks);
    if (flags.json) {
      console.log(JSON.stringify({ ...report, passed, diagnostics: allDiags }, null, 2));
    } else {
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
      headers: parseHeaderFlag(flags.header),
      lockfileOut: typeof flags.lockfile === "string" ? flags.lockfile : undefined,
    });

    const allDiags = [...report.diagnostics];
    let passed = report.passed;
    if (typeof flags.policy === "string" && report.lintReport) {
      const policyRes = evaluatePolicyOnLint(report.lintReport, loadPolicy(flags.policy));
      allDiags.push(...policyRes.diagnostics);
      passed = passed && policyRes.passed;
    }

    writeReports("sep2640-pull", allDiags, flags);
    if (flags.json) {
      console.log(JSON.stringify({ ...report, passed, diagnostics: allDiags }, null, 2));
    } else {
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

    if (flags.stdio) {
      await startStdioSkillsServer({ dir, fault, directoryRead });
      return;
    }

    const port = typeof flags.port === "string" ? Number(flags.port) : 4050;
    const server = await startChaosSkillsServer({ port, dir, fault, directoryRead });
    console.log(
      `SEP-2640 skills server listening at ${server.url} (source=${dir ?? "built-in"}, fault=${server.fault})`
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
