/**
 * Multi-Server MCP Fleet Auditor & Unified Lockfile (`sep2640 audit --config .mcp.json`).
 * Parses Claude Code (.mcp.json), Claude Desktop (claude_desktop_config.json),
 * Cursor, and VS Code (.vscode/mcp.json) configs; probes every server concurrently;
 * detects cross-server skill name collisions (impersonation surface per SEP-2640);
 * calculates total startup metadata token cost across the entire fleet; and can
 * pin or verify a unified multi-server `skills-mcp.lock.json`.
 */

import fs from "node:fs";
import { createLockfileFromEntries, diffLockfiles, readLockfile, writeLockfile } from "./lockfile.js";
import { evaluatePolicyOnProbe } from "./policy.js";
import { probeSkillsServer } from "./probe.js";
import { estimateTokens } from "./security.js";
import {
  SEP2640_EXTENSION_ID,
  SEP2640_PROTOCOL_REVISION,
  type Diagnostic,
  type LockfileDiffReport,
  type ProbeReport,
  type Sep2640Policy,
  type SkillEntry,
  type SkillsLockfile,
} from "./types.js";

export interface McpServerConfigEntry {
  name: string;
  transport: "http" | "stdio";
  url?: string;
  headers?: Record<string, string>;
  stdioCommand?: string;
  stdioArgs?: string[];
  stdioEnv?: Record<string, string>;
  stdioCwd?: string;
  rawHeaders?: Record<string, string>;
  rawEnv?: Record<string, string>;
}

export interface FleetSkillCollision {
  skillName: string;
  servers: Array<{ serverName: string; serverIdentity: string; uri: string }>;
}

export interface FleetServerAudit {
  name: string;
  transport: "http" | "stdio";
  target: string;
  serverIdentity: string;
  reachable: boolean;
  skillsEnabled: boolean;
  passed: boolean;
  skillsCount: number;
  metadataTokens: number;
  directoryReadDeclared: boolean;
  protocolVersion?: string;
  errorCount: number;
  warningCount: number;
  report: ProbeReport;
}

export interface FleetAuditOptions {
  configPath?: string;
  servers?: McpServerConfigEntry[];
  timeoutMs?: number;
  maxFleetMetadataTokens?: number;
  failOnCollision?: boolean;
  checkRugPullDoubleRead?: boolean;
  policy?: Sep2640Policy;
  lockfileOut?: string;
  verifyLockfilePath?: string;
}

export interface FleetAuditReport {
  source: string;
  passed: boolean;
  serversChecked: number;
  serversWithSkills: number;
  totalSkills: number;
  totalMetadataTokens: number;
  collisions: FleetSkillCollision[];
  servers: FleetServerAudit[];
  lockfileDiff?: LockfileDiffReport;
  diagnostics: Diagnostic[];
  durationMs: number;
}

function expandEnvPlaceholders(value: string): string {
  return value.replace(/\$\{([^}]+)\}/g, (_match, varName: string) => {
    const clean = varName.startsWith("env:") ? varName.slice(4) : varName;
    return process.env[clean] ?? "";
  });
}

function looksLikeHardcodedSecret(value: string): boolean {
  if (/\$\{[^}]+\}/.test(value)) return false;
  const trimmed = value.trim();
  if (/^Bearer\s+[A-Za-z0-9._-]{16,}$/i.test(trimmed)) return true;
  if (/^(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})$/.test(trimmed)) {
    return true;
  }
  return false;
}

export function parseMcpConfigFile(configPath: string): McpServerConfigEntry[] {
  const raw = fs.readFileSync(configPath, "utf8");
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  const mapObj =
    (parsed.mcpServers && typeof parsed.mcpServers === "object"
      ? (parsed.mcpServers as Record<string, unknown>)
      : undefined) ??
    (parsed.servers && typeof parsed.servers === "object"
      ? (parsed.servers as Record<string, unknown>)
      : undefined);

  if (!mapObj) {
    throw new Error(
      `No "mcpServers" or "servers" object found in MCP config file: ${configPath}`
    );
  }

  const entries: McpServerConfigEntry[] = [];
  for (const [name, rawDef] of Object.entries(mapObj)) {
    if (!rawDef || typeof rawDef !== "object" || Array.isArray(rawDef)) continue;
    const def = rawDef as Record<string, unknown>;
    if (def.disabled === true) continue;

    if (typeof def.url === "string" && def.url.trim() !== "") {
      const headers: Record<string, string> = {};
      const rawHeaders: Record<string, string> = {};
      if (def.headers && typeof def.headers === "object" && !Array.isArray(def.headers)) {
        for (const [hk, hv] of Object.entries(def.headers as Record<string, unknown>)) {
          if (typeof hv === "string") {
            rawHeaders[hk] = hv;
            headers[hk] = expandEnvPlaceholders(hv);
          }
        }
      }
      entries.push({
        name,
        transport: "http",
        url: expandEnvPlaceholders(def.url.trim()),
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        rawHeaders: Object.keys(rawHeaders).length > 0 ? rawHeaders : undefined,
      });
    } else if (typeof def.command === "string" && def.command.trim() !== "") {
      const args = Array.isArray(def.args)
        ? def.args.filter((a): a is string => typeof a === "string").map(expandEnvPlaceholders)
        : [];
      const stdioEnv: Record<string, string> = {};
      const rawEnv: Record<string, string> = {};
      if (def.env && typeof def.env === "object" && !Array.isArray(def.env)) {
        for (const [ek, ev] of Object.entries(def.env as Record<string, unknown>)) {
          if (typeof ev === "string") {
            rawEnv[ek] = ev;
            stdioEnv[ek] = expandEnvPlaceholders(ev);
          }
        }
      }
      entries.push({
        name,
        transport: "stdio",
        stdioCommand: expandEnvPlaceholders(def.command.trim()),
        stdioArgs: args,
        stdioEnv: Object.keys(stdioEnv).length > 0 ? stdioEnv : undefined,
        stdioCwd: typeof def.cwd === "string" ? expandEnvPlaceholders(def.cwd) : undefined,
        rawEnv: Object.keys(rawEnv).length > 0 ? rawEnv : undefined,
      });
    }
  }

  return entries;
}

export async function createFleetLockfile(
  serverEntries: Array<{ serverIdentity: string; entries: SkillEntry[] }>,
  nowIso: string = new Date().toISOString()
): Promise<SkillsLockfile> {
  const combined: SkillsLockfile = {
    lockfileVersion: 1,
    spec: SEP2640_EXTENSION_ID,
    protocolRevision: SEP2640_PROTOCOL_REVISION,
    generatedAt: nowIso,
    skills: {},
  };

  for (const item of serverEntries) {
    const partial = await createLockfileFromEntries(item.serverIdentity, item.entries, nowIso);
    Object.assign(combined.skills, partial.skills);
  }

  return combined;
}

export async function auditMcpFleet(options: FleetAuditOptions): Promise<FleetAuditReport> {
  const started = performance.now();
  const servers =
    options.servers ?? (options.configPath ? parseMcpConfigFile(options.configPath) : []);
  const source = options.configPath ?? "inline-fleet";
  const maxFleetMetadataTokens = options.maxFleetMetadataTokens ?? 2000;

  const audits = await Promise.all(
    servers.map(async (srv): Promise<FleetServerAudit> => {
      const report = await probeSkillsServer({
        url: srv.url,
        stdioCommand: srv.stdioCommand,
        stdioArgs: srv.stdioArgs,
        stdioEnv: srv.stdioEnv,
        stdioCwd: srv.stdioCwd,
        headers: srv.headers,
        timeoutMs: options.timeoutMs,
        checkRugPullDoubleRead: options.checkRugPullDoubleRead,
        serverIdentity: srv.url ? new URL(srv.url).origin + new URL(srv.url).pathname : `stdio:${srv.name}`,
      });

      const reachable = !report.diagnostics.some((d) => d.ruleId === "WIRE000");
      const skillsEnabled = !report.diagnostics.some((d) => d.ruleId === "WIRE001");
      const metadataTokens = report.entries.reduce(
        (sum, e) =>
          sum + estimateTokens(`${e.frontmatter?.name ?? ""} ${e.frontmatter?.description ?? ""}`),
        0
      );

      let passed = report.passed;
      if (options.policy && skillsEnabled) {
        const policyRes = evaluatePolicyOnProbe(report, options.policy);
        report.diagnostics.push(...policyRes.diagnostics);
        passed = passed && policyRes.passed;
      }

      const errorCount = report.diagnostics.filter((d) => d.severity === "error").length;
      const warningCount = report.diagnostics.filter((d) => d.severity === "warning").length;

      return {
        name: srv.name,
        transport: srv.transport,
        target: srv.url ?? `stdio:${srv.name}`,
        serverIdentity: report.serverIdentity,
        reachable,
        skillsEnabled,
        passed,
        skillsCount: report.skillsDiscovered,
        metadataTokens,
        directoryReadDeclared: report.directoryReadDeclared,
        protocolVersion: report.protocolVersion,
        errorCount,
        warningCount,
        report,
      };
    })
  );

  const diagnostics: Diagnostic[] = [];
  for (const srv of servers) {
    for (const [hk, hv] of Object.entries(srv.rawHeaders ?? {})) {
      if (looksLikeHardcodedSecret(hv)) {
        diagnostics.push({
          ruleId: "FLEET003",
          severity: "warning",
          category: "security",
          message: `Server "${srv.name}" header "${hk}" in ${source} appears to contain a hardcoded secret.`,
          file: source,
          hint: "Replace hardcoded credentials with ${env:YOUR_VAR} so secrets are not committed to MCP config files.",
        });
      }
    }
    for (const [ek, ev] of Object.entries(srv.rawEnv ?? {})) {
      if (looksLikeHardcodedSecret(ev)) {
        diagnostics.push({
          ruleId: "FLEET003",
          severity: "warning",
          category: "security",
          message: `Server "${srv.name}" env "${ek}" in ${source} appears to contain a hardcoded secret.`,
          file: source,
          hint: "Replace hardcoded credentials with ${env:" + ek + "} so secrets are not committed to MCP config files.",
        });
      }
    }
  }
  for (const a of audits) {
    diagnostics.push(...a.report.diagnostics);
  }

  // Detect cross-server skill name collisions (impersonation surface per SEP-2640)
  const nameMap = new Map<
    string,
    Array<{ serverName: string; serverIdentity: string; uri: string }>
  >();
  for (const a of audits) {
    for (const entry of a.report.entries) {
      const skillName =
        typeof entry.frontmatter?.name === "string" ? entry.frontmatter.name : entry.uri;
      const list = nameMap.get(skillName) ?? [];
      list.push({ serverName: a.name, serverIdentity: a.serverIdentity, uri: entry.uri });
      nameMap.set(skillName, list);
    }
  }

  const collisions: FleetSkillCollision[] = [];
  for (const [skillName, providers] of nameMap) {
    const distinctServers = new Set(providers.map((p) => p.serverName));
    if (distinctServers.size > 1) {
      collisions.push({ skillName, servers: providers });
      diagnostics.push({
        ruleId: "FLEET001",
        severity: options.failOnCollision ? "error" : "warning",
        category: "fleet",
        message: `Cross-server skill name collision for "${skillName}" across servers: ${[...distinctServers].join(", ")}.`,
        file: source,
        hint: "Per SEP-2640, hosts must namespace colliding skills by server identity so one server cannot silently impersonate another.",
        specRef: "SEP-2640: Security Considerations",
      });
    }
  }

  const totalMetadataTokens = audits.reduce((sum, a) => sum + a.metadataTokens, 0);
  if (totalMetadataTokens > maxFleetMetadataTokens) {
    diagnostics.push({
      ruleId: "FLEET002",
      severity: "warning",
      category: "fleet",
      message: `Total fleet startup skill metadata is ~${totalMetadataTokens} tokens across ${audits.reduce((s, a) => s + a.skillsCount, 0)} skills (budget: ${maxFleetMetadataTokens} tokens).`,
      file: source,
      hint: "Tighten skill descriptions or disable unused MCP servers to avoid startup context bloat.",
    });
  }

  const fleetLock = await createFleetLockfile(
    audits
      .filter((a) => a.skillsEnabled)
      .map((a) => ({ serverIdentity: a.serverIdentity, entries: a.report.entries }))
  );

  if (options.lockfileOut) {
    writeLockfile(options.lockfileOut, fleetLock);
  }

  let lockfileDiff: LockfileDiffReport | undefined;
  if (options.verifyLockfilePath) {
    const expected = readLockfile(options.verifyLockfilePath);
    lockfileDiff = diffLockfiles(expected, fleetLock);
    diagnostics.push(...lockfileDiff.diagnostics);
  }

  const passed =
    audits.every((a) => !a.skillsEnabled || a.passed) &&
    diagnostics.every((d) => d.severity !== "error");

  return {
    source,
    passed,
    serversChecked: audits.length,
    serversWithSkills: audits.filter((a) => a.skillsEnabled).length,
    totalSkills: audits.reduce((sum, a) => sum + a.skillsCount, 0),
    totalMetadataTokens,
    collisions,
    servers: audits,
    lockfileDiff,
    diagnostics,
    durationMs: Math.round(performance.now() - started),
  };
}

export function formatFleetAuditMarkdown(report: FleetAuditReport): string {
  const lines: string[] = [
    `## SEP-2640 MCP Fleet Audit: ${report.passed ? "PASS" : "FAIL"}`,
    "",
    `- **Config:** \`${report.source}\``,
    `- **Servers:** ${report.serversWithSkills}/${report.serversChecked} serve SEP-2640 skills`,
    `- **Total skills:** ${report.totalSkills} (~${report.totalMetadataTokens} startup metadata tokens)`,
    `- **Cross-server name collisions:** ${report.collisions.length}`,
    "",
    "| Server | Transport | Status | Skills | Meta Tokens | directoryRead | Errors | Warnings |",
    "| :--- | :--- | :--- | ---: | ---: | :--- | ---: | ---: |",
  ];
  for (const s of report.servers) {
    const status = !s.reachable
      ? "UNREACHABLE"
      : !s.skillsEnabled
        ? "NO SKILLS"
        : s.passed
          ? "PASS"
          : "FAIL";
    lines.push(
      `| \`${s.name}\` | ${s.transport} | **${status}** | ${s.skillsCount} | ~${s.metadataTokens} | ${s.directoryReadDeclared ? "yes" : "no"} | ${s.errorCount} | ${s.warningCount} |`
    );
  }
  if (report.collisions.length > 0) {
    lines.push("", "### Cross-Server Skill Name Collisions");
    for (const c of report.collisions) {
      lines.push(
        `- **\`${c.skillName}\`**: ${c.servers.map((s) => `\`${s.serverName}\` (\`${s.uri}\`)`).join(", ")}`
      );
    }
  }
  lines.push("");
  return lines.join("\n");
}
