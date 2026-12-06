/**
 * Enterprise Org Security Policy Gate for Skills over MCP (SEP-2640).
 * Evaluates local lint reports OR live wire probe reports against org rules
 * (allowDynamic, denyAllowedTools, file/size/token caps, nested skills,
 * cross-server URIs, directoryRead requirement, license requirement).
 */

import fs from "node:fs";
import { estimateTokens, parseAllowedTools } from "./security.js";
import type {
  Diagnostic,
  LintBatchReport,
  PolicyEvaluationReport,
  ProbeReport,
  Sep2640Policy,
} from "./types.js";

export type PolicyPresetName = "standard" | "strict" | "enterprise";

export const POLICY_PRESETS: Record<PolicyPresetName, Sep2640Policy> = {
  standard: {
    allowDynamic: true,
    denyAllowedTools: ["Bash(*)", "Shell(*)", "Write(*)"],
    maxFiles: 256,
    maxBytes: 8 * 1024 * 1024,
    maxBodyTokens: 5000,
    maxMetadataTokens: 150,
    allowNestedSkills: false,
    allowCrossServerUris: true,
    requireDirectoryRead: false,
    requireLicense: false,
  },
  strict: {
    allowDynamic: false,
    denyAllowedTools: ["*", "Bash", "Bash(*)", "Shell(*)", "Write(*)"],
    maxFiles: 64,
    maxBytes: 2 * 1024 * 1024,
    maxBodyTokens: 3500,
    maxMetadataTokens: 120,
    allowNestedSkills: false,
    allowCrossServerUris: false,
    requireDirectoryRead: true,
    requireLicense: true,
  },
  enterprise: {
    allowDynamic: false,
    denyAllowedTools: ["*", "Bash", "Bash(*)", "Shell(*)", "Write(*)", "WebFetch(*)"],
    maxFiles: 128,
    maxBytes: 4 * 1024 * 1024,
    maxBodyTokens: 4000,
    maxMetadataTokens: 130,
    allowNestedSkills: false,
    allowCrossServerUris: false,
    requireDirectoryRead: true,
    requireLicense: true,
  },
};

export function getPolicyPreset(name: PolicyPresetName): Sep2640Policy {
  return structuredClone(POLICY_PRESETS[name]);
}

const BOOLEAN_POLICY_KEYS = [
  "allowDynamic",
  "allowNestedSkills",
  "allowCrossServerUris",
  "requireDirectoryRead",
  "requireLicense",
] as const;

const NUMBER_POLICY_KEYS = [
  "maxFiles",
  "maxBytes",
  "maxBodyTokens",
  "maxMetadataTokens",
] as const;

export function validatePolicyObject(raw: unknown, sourceLabel: string): Sep2640Policy {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`Invalid policy JSON in ${sourceLabel}: expected an object.`);
  }
  const obj = raw as Record<string, unknown>;
  for (const key of BOOLEAN_POLICY_KEYS) {
    if (obj[key] !== undefined && typeof obj[key] !== "boolean") {
      throw new Error(`Invalid policy field "${key}" in ${sourceLabel}: expected boolean, got ${typeof obj[key]}.`);
    }
  }
  for (const key of NUMBER_POLICY_KEYS) {
    if (
      obj[key] !== undefined &&
      (typeof obj[key] !== "number" || !Number.isFinite(obj[key]) || (obj[key] as number) < 0)
    ) {
      throw new Error(`Invalid policy field "${key}" in ${sourceLabel}: expected non-negative number.`);
    }
  }
  if (obj.denyAllowedTools !== undefined) {
    if (
      !Array.isArray(obj.denyAllowedTools) ||
      !obj.denyAllowedTools.every((item) => typeof item === "string")
    ) {
      throw new Error(`Invalid policy field "denyAllowedTools" in ${sourceLabel}: expected string[].`);
    }
  }
  return obj as Sep2640Policy;
}

export function loadPolicy(policyPath: string): Sep2640Policy {
  const raw = fs.readFileSync(policyPath, "utf8");
  const parsed = JSON.parse(raw) as unknown;
  return validatePolicyObject(parsed, policyPath);
}

function matchesToolPattern(tool: string, pattern: string): boolean {
  if (pattern === "*") return true;
  if (!pattern.includes("*")) return tool.toLowerCase() === pattern.toLowerCase();
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i").test(tool);
}

export function evaluatePolicyOnLint(
  report: LintBatchReport,
  policy: Sep2640Policy
): PolicyEvaluationReport {
  const diagnostics: Diagnostic[] = [];

  for (const skill of report.skills) {
    const fileLabel = `${skill.skillName}/SKILL.md`;

    if (policy.maxFiles !== undefined && skill.metrics.fileCount > policy.maxFiles) {
      diagnostics.push({
        ruleId: "POLICY001",
        severity: "error",
        category: "policy",
        message: `Policy violation: "${skill.skillName}" has ${skill.metrics.fileCount} files (policy maxFiles=${policy.maxFiles}).`,
        file: fileLabel,
      });
    }

    if (policy.maxBytes !== undefined && skill.metrics.totalBytes > policy.maxBytes) {
      diagnostics.push({
        ruleId: "POLICY002",
        severity: "error",
        category: "policy",
        message: `Policy violation: "${skill.skillName}" is ${skill.metrics.totalBytes} bytes (policy maxBytes=${policy.maxBytes}).`,
        file: fileLabel,
      });
    }

    if (
      policy.maxBodyTokens !== undefined &&
      skill.metrics.estimatedBodyTokens > policy.maxBodyTokens
    ) {
      diagnostics.push({
        ruleId: "POLICY003",
        severity: "error",
        category: "policy",
        message: `Policy violation: "${skill.skillName}" body is ~${skill.metrics.estimatedBodyTokens} tokens (policy maxBodyTokens=${policy.maxBodyTokens}).`,
        file: fileLabel,
      });
    }

    if (
      policy.maxMetadataTokens !== undefined &&
      skill.metrics.estimatedMetadataTokens > policy.maxMetadataTokens
    ) {
      diagnostics.push({
        ruleId: "POLICY004",
        severity: "error",
        category: "policy",
        message: `Policy violation: "${skill.skillName}" metadata is ~${skill.metrics.estimatedMetadataTokens} tokens (policy maxMetadataTokens=${policy.maxMetadataTokens}).`,
        file: fileLabel,
      });
    }

    if (policy.requireLicense) {
      const lic = skill.frontmatter?.license;
      if (typeof lic !== "string" || lic.trim() === "") {
        diagnostics.push({
          ruleId: "POLICY005",
          severity: "error",
          category: "policy",
          message: `Policy violation: "${skill.skillName}" is missing required frontmatter 'license'.`,
          file: fileLabel,
        });
      }
    }

    if (policy.denyAllowedTools && policy.denyAllowedTools.length > 0) {
      const tools = parseAllowedTools(skill.frontmatter?.["allowed-tools"]);
      for (const tool of tools) {
        const deniedBy = policy.denyAllowedTools.find((pat) => matchesToolPattern(tool, pat));
        if (deniedBy) {
          diagnostics.push({
            ruleId: "POLICY006",
            severity: "error",
            category: "policy",
            message: `Policy violation: "${skill.skillName}" requests denied tool "${tool}" (matched policy pattern "${deniedBy}").`,
            file: fileLabel,
          });
        }
      }
    }

    if (policy.allowNestedSkills === false) {
      for (const d of skill.diagnostics) {
        if (d.ruleId === "SEC004") {
          diagnostics.push({
            ruleId: "POLICY007",
            severity: "error",
            category: "policy",
            message: `Policy violation: "${skill.skillName}" contains nested SKILL.md (${d.file ?? "unknown"}), disallowed by allowNestedSkills=false.`,
            file: d.file ?? fileLabel,
          });
        }
      }
    }

    if (policy.allowCrossServerUris === false) {
      for (const d of skill.diagnostics) {
        if (d.ruleId === "SEC003") {
          diagnostics.push({
            ruleId: "POLICY008",
            severity: "error",
            category: "policy",
            message: `Policy violation: "${skill.skillName}" references cross-server URI, disallowed by allowCrossServerUris=false.`,
            file: fileLabel,
            line: d.line,
          });
        }
      }
    }
  }

  return {
    passed: diagnostics.every((d) => d.severity !== "error"),
    diagnostics,
  };
}

export function evaluatePolicyOnProbe(
  report: ProbeReport,
  policy: Sep2640Policy
): PolicyEvaluationReport {
  const diagnostics: Diagnostic[] = [];

  if (policy.requireDirectoryRead && !report.directoryReadDeclared) {
    diagnostics.push({
      ruleId: "POLICY009",
      severity: "error",
      category: "policy",
      message: `Policy violation: server "${report.serverIdentity}" does not declare directoryRead: true (required by policy).`,
      file: report.target,
    });
  }

  for (const entry of report.entries) {
    const label = entry.frontmatter?.name ?? entry.uri;

    if (policy.allowDynamic === false && entry.resources === "dynamic") {
      diagnostics.push({
        ruleId: "POLICY010",
        severity: "error",
        category: "policy",
        message: `Policy violation: skill "${label}" uses resources: "dynamic", disallowed by allowDynamic=false.`,
        file: entry.uri,
      });
    }

    if (Array.isArray(entry.resources)) {
      if (policy.maxFiles !== undefined && entry.resources.length > policy.maxFiles) {
        diagnostics.push({
          ruleId: "POLICY001",
          severity: "error",
          category: "policy",
          message: `Policy violation: skill "${label}" has ${entry.resources.length} files (policy maxFiles=${policy.maxFiles}).`,
          file: entry.uri,
        });
      }
      const totalBytes = entry.resources.reduce((acc, r) => acc + (r.size ?? 0), 0);
      if (policy.maxBytes !== undefined && totalBytes > policy.maxBytes) {
        diagnostics.push({
          ruleId: "POLICY002",
          severity: "error",
          category: "policy",
          message: `Policy violation: skill "${label}" is ${totalBytes} bytes (policy maxBytes=${policy.maxBytes}).`,
          file: entry.uri,
        });
      }
    }

    if (policy.maxMetadataTokens !== undefined) {
      const metaTokens = estimateTokens(
        `${entry.frontmatter?.name ?? ""} ${entry.frontmatter?.description ?? ""}`
      );
      if (metaTokens > policy.maxMetadataTokens) {
        diagnostics.push({
          ruleId: "POLICY004",
          severity: "error",
          category: "policy",
          message: `Policy violation: skill "${label}" metadata is ~${metaTokens} tokens (policy maxMetadataTokens=${policy.maxMetadataTokens}).`,
          file: entry.uri,
        });
      }
    }

    if (policy.requireLicense) {
      const lic = entry.frontmatter?.license;
      if (typeof lic !== "string" || lic.trim() === "") {
        diagnostics.push({
          ruleId: "POLICY005",
          severity: "error",
          category: "policy",
          message: `Policy violation: skill "${label}" is missing required frontmatter 'license'.`,
          file: entry.uri,
        });
      }
    }

    if (policy.denyAllowedTools && policy.denyAllowedTools.length > 0) {
      const tools = parseAllowedTools(entry.frontmatter?.["allowed-tools"]);
      for (const tool of tools) {
        const deniedBy = policy.denyAllowedTools.find((pat) => matchesToolPattern(tool, pat));
        if (deniedBy) {
          diagnostics.push({
            ruleId: "POLICY006",
            severity: "error",
            category: "policy",
            message: `Policy violation: skill "${label}" requests denied tool "${tool}" (matched policy pattern "${deniedBy}").`,
            file: entry.uri,
          });
        }
      }
    }
  }

  if (policy.allowNestedSkills === false) {
    for (const d of report.diagnostics) {
      if (d.ruleId === "SEC004") {
        diagnostics.push({
          ruleId: "POLICY007",
          severity: "error",
          category: "policy",
          message: `Policy violation: remote skill contains nested SKILL.md (${d.file ?? report.target}), disallowed by allowNestedSkills=false.`,
          file: d.file ?? report.target,
        });
      }
    }
  }

  if (policy.allowCrossServerUris === false) {
    for (const d of report.diagnostics) {
      if (d.ruleId === "SEC003") {
        diagnostics.push({
          ruleId: "POLICY008",
          severity: "error",
          category: "policy",
          message: `Policy violation: remote skill references cross-server URI (${d.file ?? report.target}), disallowed by allowCrossServerUris=false.`,
          file: d.file ?? report.target,
          line: d.line,
        });
      }
    }
  }

  return {
    passed: diagnostics.every((d) => d.severity !== "error"),
    diagnostics,
  };
}
