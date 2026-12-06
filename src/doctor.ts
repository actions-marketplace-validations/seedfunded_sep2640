/**
 * Project & Environment Health Check (`sep2640 doctor`).
 * Inspects Node runtime, local MCP config files (.mcp.json / .vscode/mcp.json),
 * local Agent Skills directories, org policy JSON, and lockfile validity in one pass.
 */

import fs from "node:fs";
import path from "node:path";
import { loadProjectConfig } from "./config.js";
import { parseMcpConfigFile } from "./fleet.js";
import { lintPath } from "./lint.js";
import { readLockfile } from "./lockfile.js";
import { discoverSkillDirectories } from "./manifest.js";
import { loadPolicy } from "./policy.js";

export interface DoctorCheck {
  id: string;
  label: string;
  status: "pass" | "warn" | "fail" | "skip";
  detail: string;
  hint?: string;
}

export interface DoctorReport {
  cwd: string;
  passed: boolean;
  checks: DoctorCheck[];
}

export function runDoctor(rootDir: string = "."): DoctorReport {
  const cwd = path.resolve(rootDir);
  const checks: DoctorCheck[] = [];

  // 1. Node.js runtime + Web Crypto
  const major = Number(process.versions.node.split(".")[0]);
  const hasSubtle = Boolean(globalThis.crypto?.subtle);
  checks.push({
    id: "runtime",
    label: "Node.js & Web Crypto runtime",
    status: major >= 20 && hasSubtle ? "pass" : "fail",
    detail: `Node ${process.version}, crypto.subtle=${hasSubtle}`,
    hint: major < 20 ? "Upgrade to Node 20+ for built-in Web Crypto and fetch." : undefined,
  });

  // 1b. Project config (sep2640.config.json or package.json#sep2640)
  let loadedConfig: ReturnType<typeof loadProjectConfig> | undefined;
  try {
    loadedConfig = loadProjectConfig(cwd);
    if (loadedConfig.source) {
      const ruleCount = Object.keys(loadedConfig.config.rules ?? {}).length;
      checks.push({
        id: "project-config",
        label: `Project config (${path.basename(loadedConfig.source)})`,
        status: "pass",
        detail: `Loaded (${ruleCount} rule override(s), strict=${Boolean(loadedConfig.config.strict)}).`,
      });
    } else {
      checks.push({
        id: "project-config",
        label: "Project config (sep2640.config.json)",
        status: "skip",
        detail: "Not present (using built-in defaults).",
      });
    }
  } catch (err) {
    checks.push({
      id: "project-config",
      label: "Project config (sep2640.config.json)",
      status: "fail",
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  // 2. MCP config discovery & syntax/secret hygiene
  const configCandidates = [".mcp.json", ".vscode/mcp.json", "mcp.json"];
  const foundConfig = configCandidates.find((c) => fs.existsSync(path.join(cwd, c)));
  if (!foundConfig) {
    checks.push({
      id: "mcp-config",
      label: "MCP client config (.mcp.json / .vscode/mcp.json)",
      status: "skip",
      detail: "No .mcp.json or .vscode/mcp.json found in project root.",
    });
  } else {
    try {
      const servers = parseMcpConfigFile(path.join(cwd, foundConfig));
      checks.push({
        id: "mcp-config",
        label: `MCP config (${foundConfig})`,
        status: "pass",
        detail: `Parsed ${servers.length} active MCP server(s) (${servers.filter((s) => s.transport === "http").length} http, ${servers.filter((s) => s.transport === "stdio").length} stdio).`,
      });
    } catch (err) {
      checks.push({
        id: "mcp-config",
        label: `MCP config (${foundConfig})`,
        status: "fail",
        detail: err instanceof Error ? err.message : String(err),
        hint: `Fix JSON syntax or ensure "mcpServers" / "servers" is defined in ${foundConfig}.`,
      });
    }
  }

  // 3. Policy file check
  const policyPath = path.join(cwd, "sep2640.policy.json");
  if (!fs.existsSync(policyPath)) {
    checks.push({
      id: "policy",
      label: "Org security policy (sep2640.policy.json)",
      status: "skip",
      detail: "Not present.",
      hint: "Run `sep2640 policy init --preset standard` to create a baseline security policy.",
    });
  } else {
    try {
      const pol = loadPolicy(policyPath);
      checks.push({
        id: "policy",
        label: "Org security policy (sep2640.policy.json)",
        status: "pass",
        detail: `Valid policy JSON (allowDynamic=${pol.allowDynamic ?? true}, maxFiles=${pol.maxFiles ?? 512}).`,
      });
    } catch (err) {
      checks.push({
        id: "policy",
        label: "Org security policy (sep2640.policy.json)",
        status: "fail",
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // 4. Lockfile check
  const lockPath = path.join(cwd, "skills-mcp.lock.json");
  if (!fs.existsSync(lockPath)) {
    checks.push({
      id: "lockfile",
      label: "Anti-rug-pull lockfile (skills-mcp.lock.json)",
      status: "skip",
      detail: "Not present.",
      hint: "Run `sep2640 audit --lock skills-mcp.lock.json` or `sep2640 lock <target>` to pin SHA-256 digests.",
    });
  } else {
    try {
      const lock = readLockfile(lockPath);
      const count = Object.keys(lock.skills).length;
      checks.push({
        id: "lockfile",
        label: "Anti-rug-pull lockfile (skills-mcp.lock.json)",
        status: "pass",
        detail: `Valid lockfile v${lock.lockfileVersion} pinning ${count} skill(s) (revision ${lock.protocolRevision}).`,
      });
    } catch (err) {
      checks.push({
        id: "lockfile",
        label: "Anti-rug-pull lockfile (skills-mcp.lock.json)",
        status: "fail",
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // 5. Local skills directory check
  const skillRoots = [cwd, path.join(cwd, "skills"), path.join(cwd, ".claude", "skills")];
  let checkedDir: string | undefined;
  let skillDirs: string[] = [];
  for (const candidate of skillRoots) {
    if (!fs.existsSync(candidate)) continue;
    try {
      const found = discoverSkillDirectories(candidate);
      if (found.length > 0) {
        checkedDir = candidate;
        skillDirs = found;
        break;
      }
    } catch {
      // ignore
    }
  }

  if (!checkedDir || skillDirs.length === 0) {
    checks.push({
      id: "local-skills",
      label: "Local Agent Skills",
      status: "skip",
      detail: "No local SKILL.md directories found in ./, ./skills, or ./.claude/skills.",
    });
  } else {
    const lint = lintPath(checkedDir, {
      strict: loadedConfig?.config.strict,
      rules: loadedConfig?.config.rules,
      ignoreSkills: loadedConfig?.config.ignoreSkills,
    });
    const rel = path.relative(cwd, checkedDir) || ".";
    checks.push({
      id: "local-skills",
      label: `Local Agent Skills (${rel})`,
      status: lint.errorCount > 0 ? "fail" : lint.warningCount > 0 ? "warn" : "pass",
      detail: `Checked ${lint.skillsChecked} skill(s): ${lint.errorCount} error(s), ${lint.warningCount} warning(s).`,
      hint:
        lint.errorCount > 0 || lint.warningCount > 0
          ? `Run \`sep2640 lint ${rel} --fix\` to repair safe formatting/Unicode issues.`
          : undefined,
    });
  }

  return {
    cwd,
    passed: checks.every((c) => c.status !== "fail"),
    checks,
  };
}
