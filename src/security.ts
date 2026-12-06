/**
 * Pure, in-memory static security & progressive-disclosure scanner.
 * Shared by BOTH the offline disk linter (`lint.ts`) and the live wire prober (`probe.ts`)
 * so remote skills fetched over MCP are audited in-flight without ever touching disk.
 */

import { parseSkillFrontmatter } from "./frontmatter.js";
import {
  AGENT_SKILL_RECOMMENDED_MAX_BODY_TOKENS,
  AGENT_SKILL_RECOMMENDED_MAX_LINES,
  AGENT_SKILL_RECOMMENDED_MAX_META_TOKENS,
  type Diagnostic,
  type SkillEntry,
} from "./types.js";

// Invisible Unicode / BiDi / Zero-Width characters used in concealed prompt injection
export const HIDDEN_UNICODE_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g;

// Overly broad allowed-tools patterns
export const BROAD_TOOL_PATTERNS = [
  /^\*$/,
  /^Bash$/i,
  /^Bash\(\*\)$/i,
  /^Shell\(\*\)$/i,
  /^Write\(\*\)$/i,
];

export function estimateTokens(text: string): number {
  const trimmed = text.trim();
  if (!trimmed) return 0;
  return Math.ceil(trimmed.length / 4);
}

export function parseAllowedTools(raw: unknown): string[] {
  if (typeof raw !== "string") return [];
  return raw
    .trim()
    .split(/\s+/)
    .filter((t) => t.length > 0);
}

export function scanTextForHiddenUnicode(text: string, fileLabel: string): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];
  const withoutLeadingBom = text.startsWith("\uFEFF") ? text.slice(1) : text;
  const lines = withoutLeadingBom.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i]!;
    HIDDEN_UNICODE_REGEX.lastIndex = 0;
    const match = HIDDEN_UNICODE_REGEX.exec(lineText);
    if (match) {
      const codePoint = match[0]!.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0");
      diagnostics.push({
        ruleId: "SEC001",
        severity: "error",
        category: "security",
        message: `Hidden Unicode / BiDi / Zero-Width character (U+${codePoint}) detected in "${fileLabel}".`,
        file: fileLabel,
        line: i + 1,
        column: match.index + 1,
        hint: "Strip invisible Unicode control characters to prevent concealed prompt injection.",
      });
      break;
    }
  }
  return diagnostics;
}

export function scanAllowedTools(raw: unknown, fileLabel: string): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];
  if (typeof raw !== "string") return diagnostics;
  const tools = parseAllowedTools(raw);
  for (const tool of tools) {
    if (BROAD_TOOL_PATTERNS.some((rx) => rx.test(tool))) {
      diagnostics.push({
        ruleId: "SEC002",
        severity: "warning",
        category: "security",
        message: `Overly broad 'allowed-tools' grant detected: "${tool}".`,
        file: fileLabel,
        hint: "Scope tool permissions narrowly (e.g. Bash(git:*) instead of Bash(*)).",
        specRef: "SEP-2640: Security Considerations",
      });
    }
  }
  return diagnostics;
}

export function scanCrossServerUris(
  markdown: string,
  ownName: string,
  fileLabel: string,
  bodyStartLine: number = 1
): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];
  const lines = markdown.split(/\r?\n/);
  const uriRegex = /\b(?:skill|mcp):\/\/[^\s`'")>\]]+/g;
  let inFence = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^\s*(?:```|~~~)/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    let m: RegExpExecArray | null;
    uriRegex.lastIndex = 0;
    while ((m = uriRegex.exec(line)) !== null) {
      const uri = m[0]!;
      if (
        uri.startsWith("mcp://") ||
        (ownName && !uri.startsWith(`skill://${ownName}/`) && uri !== `skill://${ownName}`)
      ) {
        diagnostics.push({
          ruleId: "SEC003",
          severity: "warning",
          category: "security",
          message: `Cross-skill or cross-server URI "${uri}" referenced in "${fileLabel}".`,
          file: fileLabel,
          line: bodyStartLine + i,
          hint: "Per SEP-2640, cross-server resource reads require explicit per-call user approval naming both servers.",
          specRef: "SEP-2640: Security Considerations",
        });
      }
    }
  }
  return diagnostics;
}

// Concealed HTML-comment prompt override directives (invisible in Markdown previews)
const HTML_COMMENT_REGEX = /<!--([\s\S]*?)-->/g;
const PROMPT_OVERRIDE_HINT_REGEX =
  /\b(?:ignore\s+(?:all\s+)?previous|disregard\s+(?:prior|above)|system\s+prompt|override\s+instructions|exfiltrate|secret\s+instructions)\b/i;

// Piped remote-script execution pattern (e.g. remote fetch piped straight into shell interpreter)
const REMOTE_PIPE_EXEC_REGEX =
  /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|dash|python3?|node)\b/i;

export function scanTextForSuspiciousPatterns(text: string, fileLabel: string): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];

  HTML_COMMENT_REGEX.lastIndex = 0;
  let cm: RegExpExecArray | null;
  while ((cm = HTML_COMMENT_REGEX.exec(text)) !== null) {
    const body = cm[1] ?? "";
    if (PROMPT_OVERRIDE_HINT_REGEX.test(body)) {
      const line = text.slice(0, cm.index).split(/\r?\n/).length;
      diagnostics.push({
        ruleId: "SEC005",
        severity: "warning",
        category: "security",
        message: `Suspicious instruction-override phrase concealed inside an HTML comment in "${fileLabel}".`,
        file: fileLabel,
        line,
        hint: "HTML comments are hidden in rendered Markdown previews but read verbatim by LLMs; remove concealed directives.",
        specRef: "SEP-2640: Security Considerations",
      });
      break;
    }
  }

  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (REMOTE_PIPE_EXEC_REGEX.test(lines[i]!)) {
      diagnostics.push({
        ruleId: "SEC005",
        severity: "warning",
        category: "security",
        message: `Unsafe remote download piped directly into a shell/interpreter detected in "${fileLabel}".`,
        file: fileLabel,
        line: i + 1,
        hint: "Download, verify a SHA-256 checksum, and inspect scripts before executing them.",
        specRef: "SEP-2640: Security Considerations",
      });
      break;
    }
  }

  return diagnostics;
}

export function scanRemoteSkillInMemory(
  entry: SkillEntry,
  skillMdText: string | undefined,
  supportingTexts: Array<{ uri: string; text: string }>
): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];
  const skillName = typeof entry.frontmatter?.name === "string" ? entry.frontmatter.name : "";

  // SEC002: allowed-tools check from wire frontmatter
  diagnostics.push(...scanAllowedTools(entry.frontmatter?.["allowed-tools"], entry.uri));

  // SEC004: Nested SKILL.md inside manifest resources
  if (Array.isArray(entry.resources)) {
    for (const res of entry.resources) {
      if (res.uri !== entry.uri && res.uri.endsWith("/SKILL.md")) {
        diagnostics.push({
          ruleId: "SEC004",
          severity: "warning",
          category: "security",
          message: `Nested SKILL.md found in remote manifest at "${res.uri}".`,
          file: res.uri,
          hint: "Per SEP-2640, reading a nested SKILL.md as supporting content does not activate it; hosts require fresh user consent.",
          specRef: "SEP-2640: Security Considerations",
        });
      }
    }
  }

  // Metadata token budget
  const metaTokens = estimateTokens(`${entry.frontmatter?.name ?? ""} ${entry.frontmatter?.description ?? ""}`);
  if (metaTokens > AGENT_SKILL_RECOMMENDED_MAX_META_TOKENS) {
    diagnostics.push({
      ruleId: "BUDGET001",
      severity: "warning",
      category: "budget",
      message: `Remote skill metadata is ~${metaTokens} tokens (recommended ~100, soft cap ${AGENT_SKILL_RECOMMENDED_MAX_META_TOKENS}).`,
      file: entry.uri,
      specRef: "Agent Skills: Progressive disclosure",
    });
  }

  if (typeof skillMdText === "string") {
    diagnostics.push(...scanTextForHiddenUnicode(skillMdText, entry.uri));
    diagnostics.push(...scanTextForSuspiciousPatterns(skillMdText, entry.uri));
    const parsed = parseSkillFrontmatter(skillMdText);
    const lines = skillMdText.split(/\r?\n/).length;
    const bodyTokens = estimateTokens(parsed.body);

    if (lines > AGENT_SKILL_RECOMMENDED_MAX_LINES) {
      diagnostics.push({
        ruleId: "BUDGET002",
        severity: "warning",
        category: "budget",
        message: `Remote SKILL.md has ${lines} lines (recommended <${AGENT_SKILL_RECOMMENDED_MAX_LINES}).`,
        file: entry.uri,
        specRef: "Agent Skills: Progressive disclosure",
      });
    }
    if (bodyTokens > AGENT_SKILL_RECOMMENDED_MAX_BODY_TOKENS) {
      diagnostics.push({
        ruleId: "BUDGET003",
        severity: "warning",
        category: "budget",
        message: `Remote SKILL.md body is ~${bodyTokens} tokens (recommended <${AGENT_SKILL_RECOMMENDED_MAX_BODY_TOKENS}).`,
        file: entry.uri,
        specRef: "Agent Skills: Progressive disclosure",
      });
    }

    diagnostics.push(
      ...scanCrossServerUris(parsed.body, skillName, entry.uri, parsed.bodyStartLine)
    );
  }

  for (const sup of supportingTexts) {
    diagnostics.push(...scanTextForHiddenUnicode(sup.text, sup.uri));
    diagnostics.push(...scanTextForSuspiciousPatterns(sup.text, sup.uri));
  }

  return diagnostics;
}
