#!/usr/bin/env node
/**
 * sep2640 CLI — Skills over MCP (SEP-2640) Spec Linter, SHA-256 Lockfile,
 * Live Wire Prober, Adversarial Chaos Server, and Scaffolder.
 */

import fs from "node:fs";
import path from "node:path";
import { ALL_CHAOS_FAULTS, startChaosSkillsServer } from "./chaos.js";
import { lintPath } from "./lint.js";
import {
  createLockfileFromEntries,
  diffLockfiles,
  formatLockfileDiffMarkdown,
  readLockfile,
  writeLockfile,
} from "./lockfile.js";
import { buildListSkillsManifest } from "./manifest.js";
import { probeSkillsServer } from "./probe.js";
import {
  diagnosticsToJunitXml,
  formatDiagnosticsTerminal,
  toSarif,
} from "./reporters.js";
import { scaffoldSkill } from "./scaffold.js";
import type { ChaosFaultMode, Diagnostic } from "./types.js";

function printHelp(): void {
  console.log(`sep2640 — Skills over MCP (SEP-2640) Linter, SHA-256 Lockfile, Prober & Chaos Server

Usage:
  sep2640 lint <dir> [--strict] [--json] [--sarif <file>] [--junit <file>]
  sep2640 manifest <dir> [--out <file>] [--scheme skill] [--ttl 300000] [--cache-scope public]
  sep2640 lock <dir-or-url> [--out skills-mcp.lock.json] [--server <id>] [--header "Key: Value"]
  sep2640 verify <dir-or-url> [--lockfile skills-mcp.lock.json] [--frozen] [--header "Key: Value"] [--json] [--markdown] [--sarif <file>] [--junit <file>]
  sep2640 diff <old.lock.json> <new.lock.json> [--json] [--markdown]
  sep2640 probe <url> [--double-read] [--header "Key: Value"] [--json] [--sarif <file>] [--junit <file>]
  sep2640 serve [--port 4050] [--fault <mode>] [--no-directory-read]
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
    fs.writeFileSync(flags.sarif, JSON.stringify(toSarif(diagnostics), null, 2) + "\n", "utf8");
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

async function resolveEntries(target: string, serverFlag?: string, headers?: Record<string, string>) {
  if (isHttpUrl(target)) {
    const probe = await probeSkillsServer({ url: target, serverIdentity: serverFlag, headers });
    return {
      serverIdentity: probe.serverIdentity,
      entries: probe.entries,
    };
  }
  const manifest = await buildListSkillsManifest(target);
  return {
    serverIdentity: serverFlag ?? `local:${path.basename(path.resolve(target))}`,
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
    const report = lintPath(target, { strict: Boolean(flags.strict) });
    const allDiags = report.skills.flatMap((s) => s.diagnostics);
    writeReports("sep2640-lint", allDiags, flags);

    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      for (const s of report.skills) {
        console.log(
          `\n[${s.valid ? "PASS" : "FAIL"}] ${s.skillName} (${s.metrics.fileCount} files, ${s.metrics.totalBytes}B, ~${s.metrics.estimatedMetadataTokens} meta / ~${s.metrics.estimatedBodyTokens} body tokens)`
        );
        console.log(formatDiagnosticsTerminal(s.diagnostics));
      }
      console.log(
        `\nChecked ${report.skillsChecked} skill(s): ${report.errorCount} error(s), ${report.warningCount} warning(s), ${report.infoCount} info.`
      );
    }
    process.exit(report.valid ? 0 : 1);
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
    const target = positionals[0] ?? ".";
    const outPath = typeof flags.out === "string" ? flags.out : "skills-mcp.lock.json";
    const { serverIdentity, entries } = await resolveEntries(
      target,
      typeof flags.server === "string" ? flags.server : undefined,
      parseHeaderFlag(flags.header)
    );
    const lock = await createLockfileFromEntries(serverIdentity, entries);
    writeLockfile(outPath, lock);
    console.log(
      `Pinned ${Object.keys(lock.skills).length} skill(s) from ${serverIdentity} -> ${outPath}`
    );
    return;
  }

  if (command === "verify") {
    const target = positionals[0] ?? ".";
    const lockPath =
      typeof flags.lockfile === "string" ? flags.lockfile : "skills-mcp.lock.json";
    const expected = readLockfile(lockPath);
    const { serverIdentity, entries } = await resolveEntries(
      target,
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
    if (!url) {
      console.error("Usage: sep2640 probe <url>");
      process.exit(2);
    }
    const report = await probeSkillsServer({
      url,
      headers: parseHeaderFlag(flags.header),
      checkRugPullDoubleRead: Boolean(flags["double-read"]),
    });
    writeReports("sep2640-probe", report.diagnostics, flags, report.checks);
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      const proto = report.protocolVersion ? `, protocol ${report.protocolVersion}` : "";
      console.log(
        `[${report.passed ? "PASS" : "FAIL"}] Probed ${report.target} (${report.skillsDiscovered} skills${proto}, ${report.durationMs}ms)`
      );
      for (const c of report.checks) {
        console.log(`  ${c.passed ? "✓" : "✗"} ${c.name} — ${c.detail}`);
      }
      if (report.diagnostics.length > 0) {
        console.log("\nDiagnostics:");
        console.log(formatDiagnosticsTerminal(report.diagnostics));
      }
    }
    process.exit(report.passed ? 0 : 1);
  }

  if (command === "serve") {
    const port = typeof flags.port === "string" ? Number(flags.port) : 4050;
    const fault = (typeof flags.fault === "string" ? flags.fault : "none") as ChaosFaultMode;
    if (!ALL_CHAOS_FAULTS.includes(fault)) {
      console.error(`Unknown fault mode "${fault}". Valid: ${ALL_CHAOS_FAULTS.join(", ")}`);
      process.exit(2);
    }
    const server = await startChaosSkillsServer({
      port,
      fault,
      directoryRead: !flags["no-directory-read"],
    });
    console.log(`SEP-2640 chaos fixture server listening at ${server.url} (fault=${server.fault})`);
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
