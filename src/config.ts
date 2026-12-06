/**
 * Project configuration loader (`sep2640.config.json` or `"sep2640"` in `package.json`)
 * and unified diagnostic rule-override / inline-suppression pipeline.
 */

import fs from "node:fs";
import path from "node:path";
import { getPolicyPreset, loadPolicy, type PolicyPresetName } from "./policy.js";
import type { Diagnostic, DiagnosticSeverity, Sep2640Policy } from "./types.js";

export type RuleOverrideLevel = "off" | DiagnosticSeverity;

export interface Sep2640Config {
  /** Policy preset name ("standard" | "strict" | "enterprise"), path to JSON policy, or inline policy object. */
  policy?: PolicyPresetName | string | Sep2640Policy;
  /** Per-rule severity overrides (e.g. { "BUDGET004": "off", "SEC003": "error" }). */
  rules?: Record<string, RuleOverrideLevel>;
  /** Treat warnings as errors in lint. */
  strict?: boolean;
  /** Default network/stdio timeout in ms. */
  timeoutMs?: number;
  /** Max combined startup metadata tokens for `audit`. */
  maxFleetMetadataTokens?: number;
  /** Fail `audit` on cross-server skill name collisions. */
  failOnCollision?: boolean;
  /** Skill directory names to skip when linting multi-skill directories. */
  ignoreSkills?: string[];
}

export interface LoadedProjectConfig {
  source?: string;
  config: Sep2640Config;
  resolvedPolicy?: Sep2640Policy;
}

const VALID_OVERRIDE_LEVELS = new Set<string>(["off", "info", "warning", "error"]);
const POLICY_PRESET_NAMES = new Set<string>(["standard", "strict", "enterprise"]);

/** Critical integrity/security rules that untrusted SKILL.md inline comments cannot suppress. */
export const NON_SUPPRESSIBLE_INLINE_RULES = new Set<string>([
  "SEC001",
  "SEC006",
  "WIRE015",
  "WIRE016",
  "WIRE017",
  "WIRE018",
]);

function validateConfigObject(raw: unknown, sourceLabel: string): Sep2640Config {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`Invalid sep2640 config in ${sourceLabel}: expected a JSON object.`);
  }
  const obj = raw as Record<string, unknown>;
  if (obj.rules !== undefined) {
    if (!obj.rules || typeof obj.rules !== "object" || Array.isArray(obj.rules)) {
      throw new Error(`Invalid "rules" in ${sourceLabel}: expected a map of ruleId -> "off"|"info"|"warning"|"error".`);
    }
    for (const [k, v] of Object.entries(obj.rules as Record<string, unknown>)) {
      if (typeof v !== "string" || !VALID_OVERRIDE_LEVELS.has(v)) {
        throw new Error(
          `Invalid rule override "${k}": "${String(v)}" in ${sourceLabel} (expected "off", "info", "warning", or "error").`
        );
      }
    }
  }
  return obj as Sep2640Config;
}

export function createDefaultProjectConfig(
  preset: PolicyPresetName = "standard"
): Sep2640Config {
  return {
    policy: preset,
    strict: preset !== "standard",
    timeoutMs: 10_000,
    maxFleetMetadataTokens: 2000,
    failOnCollision: preset !== "standard",
    ignoreSkills: [],
    rules: {},
  };
}

export function resolveConfigPolicy(
  policy: Sep2640Config["policy"],
  baseDir: string
): Sep2640Policy | undefined {
  if (!policy) return undefined;
  if (typeof policy === "object") return policy;
  if (POLICY_PRESET_NAMES.has(policy)) {
    return getPolicyPreset(policy as PolicyPresetName);
  }
  const resolvedPath = path.resolve(baseDir, policy);
  return loadPolicy(resolvedPath);
}

/**
 * Loads `sep2640.config.json` (or `"sep2640"` inside `package.json`) from `cwd`.
 * Returns an empty config object when no config file is present.
 */
export function loadProjectConfig(
  cwd: string = ".",
  explicitConfigPath?: string
): LoadedProjectConfig {
  const baseDir = path.resolve(cwd);

  if (explicitConfigPath) {
    const abs = path.resolve(baseDir, explicitConfigPath);
    const parsed = JSON.parse(fs.readFileSync(abs, "utf8")) as unknown;
    const config = validateConfigObject(parsed, abs);
    return {
      source: abs,
      config,
      resolvedPolicy: resolveConfigPolicy(config.policy, path.dirname(abs)),
    };
  }

  const configJsonPath = path.join(baseDir, "sep2640.config.json");
  if (fs.existsSync(configJsonPath)) {
    const parsed = JSON.parse(fs.readFileSync(configJsonPath, "utf8")) as unknown;
    const config = validateConfigObject(parsed, configJsonPath);
    return {
      source: configJsonPath,
      config,
      resolvedPolicy: resolveConfigPolicy(config.policy, baseDir),
    };
  }

  const pkgJsonPath = path.join(baseDir, "package.json");
  if (fs.existsSync(pkgJsonPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8")) as Record<string, unknown>;
      if (pkg.sep2640 !== undefined) {
        const config = validateConfigObject(pkg.sep2640, `${pkgJsonPath}#sep2640`);
        return {
          source: `${pkgJsonPath}#sep2640`,
          config,
          resolvedPolicy: resolveConfigPolicy(config.policy, baseDir),
        };
      }
    } catch (err) {
      if (err instanceof Error && err.message.startsWith("Invalid")) throw err;
    }
  }

  return { config: {} };
}

/**
 * Applies per-rule severity overrides from project config consistently across any diagnostic list.
 */
export function applyRuleOverrides(
  diagnostics: Diagnostic[],
  rules?: Record<string, RuleOverrideLevel>
): Diagnostic[] {
  if (!rules || Object.keys(rules).length === 0) return diagnostics;
  const normalized = new Map<string, RuleOverrideLevel>();
  for (const [k, v] of Object.entries(rules)) {
    normalized.set(k.trim().toUpperCase(), v);
  }
  const out: Diagnostic[] = [];
  for (const d of diagnostics) {
    const override = normalized.get(d.ruleId.toUpperCase());
    if (override === "off") continue;
    if (override) {
      out.push({ ...d, severity: override });
    } else {
      out.push(d);
    }
  }
  return out;
}

export interface InlineSuppressions {
  fileWide: Set<string>;
  byLine: Map<number, Set<string>>;
}

const DISABLE_FILE_REGEX = /<!--\s*sep2640-disable\s+([A-Za-z0-9_,\s-]+?)\s*-->/g;
const DISABLE_NEXT_LINE_REGEX = /<!--\s*sep2640-disable-next-line\s+([A-Za-z0-9_,\s-]+?)\s*-->/g;

function parseRuleList(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim().toUpperCase())
    .filter((s) => s.length > 0 && !NON_SUPPRESSIBLE_INLINE_RULES.has(s));
}

export function parseInlineSuppressions(markdown: string): InlineSuppressions {
  const fileWide = new Set<string>();
  const byLine = new Map<number, Set<string>>();
  const lines = markdown.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    DISABLE_NEXT_LINE_REGEX.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = DISABLE_NEXT_LINE_REGEX.exec(line)) !== null) {
      const targetLine = i + 2; // 1-indexed next line
      const set = byLine.get(targetLine) ?? new Set<string>();
      for (const r of parseRuleList(m[1]!)) set.add(r);
      if (set.size > 0) byLine.set(targetLine, set);
    }

    DISABLE_FILE_REGEX.lastIndex = 0;
    while ((m = DISABLE_FILE_REGEX.exec(line)) !== null) {
      for (const r of parseRuleList(m[1]!)) fileWide.add(r);
    }
  }

  return { fileWide, byLine };
}

export function filterInlineSuppressed(
  diagnostics: Diagnostic[],
  suppressions: InlineSuppressions
): Diagnostic[] {
  if (suppressions.fileWide.size === 0 && suppressions.byLine.size === 0) {
    return diagnostics;
  }
  return diagnostics.filter((d) => {
    const id = d.ruleId.toUpperCase();
    if (NON_SUPPRESSIBLE_INLINE_RULES.has(id)) return true;
    if (suppressions.fileWide.has(id)) return false;
    if (d.line && suppressions.byLine.get(d.line)?.has(id)) return false;
    return true;
  });
}
