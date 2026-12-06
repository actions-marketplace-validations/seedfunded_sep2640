/**
 * Offline Agent Skills + SEP-2640 Semantic & Safety Linter.
 * Enforces Agent Skills format rules, SEP-2640 server limits,
 * progressive-disclosure budgets, relative link integrity, and static checks.
 */

import fs from "node:fs";
import path from "node:path";
import {
  applyRuleOverrides,
  filterInlineSuppressed,
  parseInlineSuppressions,
  type RuleOverrideLevel,
} from "./config.js";
import { parseSkillFrontmatter } from "./frontmatter.js";
import { isPathInside } from "./fs-utils.js";
import { discoverSkillDirectories } from "./manifest.js";
import {
  BROAD_TOOL_PATTERNS,
  estimateTokens,
  HIDDEN_UNICODE_REGEX,
  parseAllowedTools,
  scanCrossServerUris,
  scanTextForSuspiciousPatterns,
} from "./security.js";
import {
  AGENT_SKILL_MAX_COMPATIBILITY_LENGTH,
  AGENT_SKILL_MAX_DESCRIPTION_LENGTH,
  AGENT_SKILL_MAX_NAME_LENGTH,
  AGENT_SKILL_RECOMMENDED_MAX_BODY_TOKENS,
  AGENT_SKILL_RECOMMENDED_MAX_LINES,
  AGENT_SKILL_RECOMMENDED_MAX_META_TOKENS,
  SEP2640_MAX_BYTES,
  SEP2640_MAX_FILES,
  type Diagnostic,
  type LintBatchReport,
  type LintSkillReport,
  type SkillFrontmatter,
} from "./types.js";

const IGNORED_NAMES = new Set([".DS_Store", "Thumbs.db", ".git", "node_modules"]);
const SKILL_NAME_REGEX = /^[\p{Ll}\p{Nd}]+(?:-[\p{Ll}\p{Nd}]+)*$/u;

export interface SkillLintContext {
  skillDir: string;
  skillName: string;
  skillMdContent: string;
  frontmatter?: SkillFrontmatter;
  body: string;
  bodyStartLine: number;
  files: string[];
}

export interface LintRulePlugin {
  id: string;
  check(ctx: SkillLintContext): Diagnostic[];
}

export interface LintOptions {
  strict?: boolean;
  includeHidden?: boolean;
  rules?: Record<string, RuleOverrideLevel>;
  customRules?: LintRulePlugin[];
  ignoreSkills?: string[];
}

function extractRelativeReferences(markdown: string): { ref: string; line: number }[] {
  const refs: { ref: string; line: number }[] = [];
  const lines = markdown.split(/\r?\n/);
  const mdLinkRegex = /\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
  const inlineCodePathRegex = /`((?:references|scripts|assets)\/[^`\s]+)`/g;
  let inFence = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^\s*(?:```|~~~)/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    let m: RegExpExecArray | null;

    mdLinkRegex.lastIndex = 0;
    while ((m = mdLinkRegex.exec(line)) !== null) {
      const target = m[1]!;
      if (
        !target.startsWith("http://") &&
        !target.startsWith("https://") &&
        !target.startsWith("mailto:") &&
        !target.startsWith("#") &&
        !target.startsWith("skill://") &&
        !target.startsWith("mcp://")
      ) {
        refs.push({ ref: target.split("#")[0]!, line: i + 1 });
      }
    }

    inlineCodePathRegex.lastIndex = 0;
    while ((m = inlineCodePathRegex.exec(line)) !== null) {
      refs.push({ ref: m[1]!, line: i + 1 });
    }
  }

  return refs;
}

function findUnclosedCodeFenceLine(markdown: string): number | null {
  const lines = markdown.split(/\r?\n/);
  let openFenceChar: "`" | "~" | null = null;
  let openLine = -1;
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trimStart();
    if (!openFenceChar) {
      if (trimmed.startsWith("```")) {
        openFenceChar = "`";
        openLine = i + 1;
      } else if (trimmed.startsWith("~~~")) {
        openFenceChar = "~";
        openLine = i + 1;
      }
    } else {
      if (
        (openFenceChar === "`" && /^`{3,}\s*$/.test(trimmed)) ||
        (openFenceChar === "~" && /^~{3,}\s*$/.test(trimmed))
      ) {
        openFenceChar = null;
        openLine = -1;
      }
    }
  }
  return openFenceChar ? openLine : null;
}



export function lintSkillDirectory(
  skillDir: string,
  options: LintOptions = {}
): LintSkillReport {
  const resolvedRoot = path.resolve(skillDir);
  const dirName = path.basename(resolvedRoot);
  const diagnostics: Diagnostic[] = [];

  if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
    diagnostics.push({
      ruleId: "SPEC001",
      severity: "error",
      category: "spec",
      message: `Skill directory does not exist: ${resolvedRoot}`,
      file: resolvedRoot,
      specRef: "Agent Skills: Directory structure",
    });
    return finalizeReport(resolvedRoot, dirName, diagnostics, {
      fileCount: 0,
      totalBytes: 0,
      skillMdLines: 0,
      estimatedMetadataTokens: 0,
      estimatedBodyTokens: 0,
      referencedFiles: [],
      orphanFiles: [],
    });
  }

  const realRoot = fs.realpathSync(resolvedRoot);
  const skillMdPath = path.join(realRoot, "SKILL.md");

  if (!fs.existsSync(skillMdPath)) {
    diagnostics.push({
      ruleId: "SPEC001",
      severity: "error",
      category: "spec",
      message: "Missing required root SKILL.md file.",
      file: "SKILL.md",
      hint: "Create a SKILL.md file with YAML frontmatter (name and description) at the root of the skill directory.",
      specRef: "Agent Skills: Directory structure",
    });
    return finalizeReport(realRoot, dirName, diagnostics, {
      fileCount: 0,
      totalBytes: 0,
      skillMdLines: 0,
      estimatedMetadataTokens: 0,
      estimatedBodyTokens: 0,
      referencedFiles: [],
      orphanFiles: [],
    });
  }

  let fileCount = 0;
  let totalBytes = 0;
  const allRelativeFiles = new Set<string>();
  const visitedDirs = new Set<string>([realRoot]);

  function walk(currentDir: string, relDir: string): void {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    );
    for (const dirent of entries) {
      if (IGNORED_NAMES.has(dirent.name)) continue;
      if (!options.includeHidden && dirent.name.startsWith(".")) continue;

      const absPath = path.join(currentDir, dirent.name);
      const relPath = relDir ? `${relDir}/${dirent.name}` : dirent.name;

      let realPath: string;
      try {
        realPath = fs.realpathSync(absPath);
      } catch {
        diagnostics.push({
          ruleId: "SEC006",
          severity: "error",
          category: "security",
          message: `Broken symlink detected at "${relPath}".`,
          file: relPath,
          hint: "Remove broken symlinks or replace them with regular files inside the skill directory.",
        });
        continue;
      }

      if (!isPathInside(realRoot, realPath)) {
        diagnostics.push({
          ruleId: "SEC006",
          severity: "error",
          category: "security",
          message: `Symlink "${relPath}" escapes skill root directory.`,
          file: relPath,
          hint: "All skill resources MUST reside inside the skill directory.",
          specRef: "SEP-2640: Security Considerations",
        });
        continue;
      }

      const stat = fs.statSync(realPath);
      if (stat.isDirectory()) {
        if (visitedDirs.has(realPath)) {
          diagnostics.push({
            ruleId: "SEC006",
            severity: "error",
            category: "security",
            message: `Symlink cycle detected at "${relPath}".`,
            file: relPath,
            hint: "Remove cyclic directory symlinks inside the skill directory.",
            specRef: "SEP-2640: Security Considerations",
          });
          continue;
        }
        visitedDirs.add(realPath);
        walk(realPath, relPath);
      } else if (stat.isFile()) {
        fileCount++;
        totalBytes += stat.size;
        allRelativeFiles.add(relPath);

        if (dirent.name === "SKILL.md" && relDir !== "") {
          diagnostics.push({
            ruleId: "SEC004",
            severity: "warning",
            category: "security",
            message: `Nested SKILL.md found at "${relPath}".`,
            file: relPath,
            hint: "Per SEP-2640, reading a nested SKILL.md as supporting content does not activate it; hosts require fresh user consent.",
            specRef: "SEP-2640: Security Considerations",
          });
        }

        const ext = path.extname(dirent.name).toLowerCase();
        if (
          [".md", ".mdx", ".txt", ".sh", ".bash", ".py", ".js", ".ts", ".mjs", ".cjs", ".yaml", ".yml", ".json"].includes(
            ext
          ) &&
          stat.size <= 2 * 1024 * 1024
        ) {
          const text = fs.readFileSync(realPath, "utf8");
          const contentWithoutLeadingBom = text.startsWith("\uFEFF") ? text.slice(1) : text;
          const fileLines = contentWithoutLeadingBom.split(/\r?\n/);

          for (let li = 0; li < fileLines.length; li++) {
            const lineText = fileLines[li]!;
            HIDDEN_UNICODE_REGEX.lastIndex = 0;
            const match = HIDDEN_UNICODE_REGEX.exec(lineText);
            if (match) {
              const codePoint = match[0]!.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0");
              diagnostics.push({
                ruleId: "SEC001",
                severity: "error",
                category: "security",
                message: `Hidden Unicode / BiDi / Zero-Width character (U+${codePoint}) detected in "${relPath}".`,
                file: relPath,
                line: li + 1,
                column: match.index + 1,
                hint: "Remove invisible Unicode formatting characters from skill files.",
              });
              break;
            }
          }

          diagnostics.push(...scanTextForSuspiciousPatterns(contentWithoutLeadingBom, relPath));
        }
      }
    }
  }

  walk(realRoot, "");

  if (fileCount > SEP2640_MAX_FILES) {
    diagnostics.push({
      ruleId: "LIMIT001",
      severity: "error",
      category: "limits",
      message: `Skill contains ${fileCount} files, exceeding SEP-2640 limit of ${SEP2640_MAX_FILES} files.`,
      file: "SKILL.md",
      hint: "Split large skill catalogs into focused skills or remove unnecessary assets.",
      specRef: "SEP-2640: Limits",
    });
  }

  if (totalBytes > SEP2640_MAX_BYTES) {
    diagnostics.push({
      ruleId: "LIMIT002",
      severity: "error",
      category: "limits",
      message: `Skill total size is ${(totalBytes / (1024 * 1024)).toFixed(2)} MiB, exceeding SEP-2640 limit of 16 MiB.`,
      file: "SKILL.md",
      hint: "Reduce binary assets or externalize large data files.",
      specRef: "SEP-2640: Limits",
    });
  }

  const skillMdContent = fs.readFileSync(skillMdPath, "utf8");
  const parsed = parseSkillFrontmatter(skillMdContent);
  const skillMdLines = skillMdContent.split(/\r?\n/).length;

  let frontmatter: SkillFrontmatter | undefined;
  let skillName = dirName;

  if (!parsed.ok) {
    diagnostics.push({
      ruleId: "SPEC002",
      severity: "error",
      category: "frontmatter",
      message: parsed.error ?? "Failed to parse YAML frontmatter.",
      file: "SKILL.md",
      line: parsed.errorLine ?? 1,
      specRef: "Agent Skills: Frontmatter",
    });
  } else {
    frontmatter = parsed.frontmatter;

    if (typeof frontmatter.name !== "string" || frontmatter.name.trim() === "") {
      diagnostics.push({
        ruleId: "SPEC003",
        severity: "error",
        category: "frontmatter",
        message: "Missing required frontmatter field 'name'.",
        file: "SKILL.md",
        line: 2,
        specRef: "Agent Skills: name field",
      });
    } else {
      skillName = frontmatter.name;
      if (frontmatter.name.length > AGENT_SKILL_MAX_NAME_LENGTH) {
        diagnostics.push({
          ruleId: "SPEC004",
          severity: "error",
          category: "frontmatter",
          message: `Frontmatter 'name' is ${frontmatter.name.length} characters (max ${AGENT_SKILL_MAX_NAME_LENGTH}).`,
          file: "SKILL.md",
          specRef: "Agent Skills: name field",
        });
      }
      if (!SKILL_NAME_REGEX.test(frontmatter.name)) {
        diagnostics.push({
          ruleId: "SPEC005",
          severity: "error",
          category: "frontmatter",
          message: `Invalid frontmatter 'name' ("${frontmatter.name}"): must use lowercase alphanumeric characters and single hyphens only, without leading, trailing, or consecutive hyphens.`,
          file: "SKILL.md",
          specRef: "Agent Skills: name field",
        });
      }
      if (frontmatter.name !== dirName) {
        diagnostics.push({
          ruleId: "SPEC006",
          severity: "error",
          category: "frontmatter",
          message: `Frontmatter 'name' ("${frontmatter.name}") does not match parent directory name ("${dirName}").`,
          file: "SKILL.md",
          hint: `Rename the directory to "${frontmatter.name}" or update frontmatter.name to "${dirName}".`,
          specRef: "SEP-2640: Reading Skill Content",
        });
      }
    }

    if (typeof frontmatter.description !== "string" || frontmatter.description.trim() === "") {
      diagnostics.push({
        ruleId: "SPEC007",
        severity: "error",
        category: "frontmatter",
        message: "Missing required frontmatter field 'description'.",
        file: "SKILL.md",
        line: 2,
        specRef: "Agent Skills: description field",
      });
    } else {
      if (frontmatter.description.length > AGENT_SKILL_MAX_DESCRIPTION_LENGTH) {
        diagnostics.push({
          ruleId: "SPEC008",
          severity: "error",
          category: "frontmatter",
          message: `Frontmatter 'description' is ${frontmatter.description.length} characters (max ${AGENT_SKILL_MAX_DESCRIPTION_LENGTH}).`,
          file: "SKILL.md",
          specRef: "Agent Skills: description field",
        });
      } else if (frontmatter.description.trim().length < 25) {
        diagnostics.push({
          ruleId: "SPEC009",
          severity: "warning",
          category: "frontmatter",
          message: "Frontmatter 'description' is very short (<25 chars); agents rely on it to decide when to load this skill.",
          file: "SKILL.md",
          hint: "Describe both what the skill does and specific trigger conditions ('Use when...').",
          specRef: "Agent Skills: description field",
        });
      }
    }

    if (frontmatter.compatibility !== undefined) {
      if (typeof frontmatter.compatibility !== "string") {
        diagnostics.push({
          ruleId: "SPEC010",
          severity: "error",
          category: "frontmatter",
          message: "Frontmatter 'compatibility' must be a string.",
          file: "SKILL.md",
        });
      } else if (frontmatter.compatibility.length > AGENT_SKILL_MAX_COMPATIBILITY_LENGTH) {
        diagnostics.push({
          ruleId: "SPEC011",
          severity: "error",
          category: "frontmatter",
          message: `Frontmatter 'compatibility' is ${frontmatter.compatibility.length} characters (max ${AGENT_SKILL_MAX_COMPATIBILITY_LENGTH}).`,
          file: "SKILL.md",
          specRef: "Agent Skills: compatibility field",
        });
      }
    }

    if (frontmatter.metadata !== undefined) {
      if (
        typeof frontmatter.metadata !== "object" ||
        frontmatter.metadata === null ||
        Array.isArray(frontmatter.metadata)
      ) {
        diagnostics.push({
          ruleId: "SPEC012",
          severity: "error",
          category: "frontmatter",
          message: "Frontmatter 'metadata' must be a key-value map of strings.",
          file: "SKILL.md",
          specRef: "Agent Skills: metadata field",
        });
      } else {
        for (const [k, v] of Object.entries(frontmatter.metadata)) {
          if (typeof v !== "string") {
            diagnostics.push({
              ruleId: "SPEC013",
              severity: "warning",
              category: "frontmatter",
              message: `Frontmatter metadata.${k} should be a string (got ${typeof v}).`,
              file: "SKILL.md",
              hint: `Quote the value in YAML, e.g. ${k}: "${String(v)}".`,
            });
          }
          if (k.startsWith("io.modelcontextprotocol/")) {
            diagnostics.push({
              ruleId: "SPEC014",
              severity: "info",
              category: "spec",
              message: `metadata key "${k}" uses the reserved 'io.modelcontextprotocol/' MCP extension namespace.`,
              file: "SKILL.md",
            });
          }
        }
      }
    }

    if (frontmatter["allowed-tools"] !== undefined) {
      if (typeof frontmatter["allowed-tools"] !== "string") {
        diagnostics.push({
          ruleId: "SPEC015",
          severity: "error",
          category: "frontmatter",
          message: "Frontmatter 'allowed-tools' must be a space-separated string.",
          file: "SKILL.md",
          specRef: "Agent Skills: allowed-tools field",
        });
      } else {
        const tools = parseAllowedTools(frontmatter["allowed-tools"]);
        for (const tool of tools) {
          if (BROAD_TOOL_PATTERNS.some((rx) => rx.test(tool))) {
            diagnostics.push({
              ruleId: "SEC002",
              severity: "warning",
              category: "security",
              message: `Overly broad 'allowed-tools' grant detected: "${tool}".`,
              file: "SKILL.md",
              hint: "Scope tool permissions narrowly (e.g. Bash(git:*) instead of Bash(*)).",
              specRef: "SEP-2640: Security Considerations",
            });
          }
        }
      }
    }
  }

  const metaText = `${frontmatter?.name ?? ""} ${frontmatter?.description ?? ""}`;
  const estimatedMetadataTokens = estimateTokens(metaText);
  const estimatedBodyTokens = estimateTokens(parsed.body);

  if (estimatedMetadataTokens > AGENT_SKILL_RECOMMENDED_MAX_META_TOKENS) {
    diagnostics.push({
      ruleId: "BUDGET001",
      severity: "warning",
      category: "budget",
      message: `Metadata (name + description) is ~${estimatedMetadataTokens} tokens (recommended ~100, soft cap ${AGENT_SKILL_RECOMMENDED_MAX_META_TOKENS}).`,
      file: "SKILL.md",
      hint: "Tighten description so startup skill catalogs stay lean.",
      specRef: "Agent Skills: Progressive disclosure",
    });
  }

  if (skillMdLines > AGENT_SKILL_RECOMMENDED_MAX_LINES) {
    diagnostics.push({
      ruleId: "BUDGET002",
      severity: "warning",
      category: "budget",
      message: `SKILL.md has ${skillMdLines} lines (recommended <${AGENT_SKILL_RECOMMENDED_MAX_LINES} lines).`,
      file: "SKILL.md",
      hint: "Move detailed reference tables or procedures into references/ files.",
      specRef: "Agent Skills: Progressive disclosure",
    });
  }

  if (estimatedBodyTokens > AGENT_SKILL_RECOMMENDED_MAX_BODY_TOKENS) {
    diagnostics.push({
      ruleId: "BUDGET003",
      severity: "warning",
      category: "budget",
      message: `SKILL.md body is ~${estimatedBodyTokens} tokens (recommended <${AGENT_SKILL_RECOMMENDED_MAX_BODY_TOKENS} tokens).`,
      file: "SKILL.md",
      hint: "Split long instructions into on-demand files under references/.",
      specRef: "Agent Skills: Progressive disclosure",
    });
  }

  const rawRefs = extractRelativeReferences(parsed.body);
  const referencedFiles = new Set<string>();

  for (const { ref, line } of rawRefs) {
    if (!ref) continue;
    const normalizedRef = ref.replace(/^\.\//, "");
    if (normalizedRef.includes("..")) {
      diagnostics.push({
        ruleId: "LINK001",
        severity: "error",
        category: "links",
        message: `Path traversal reference "${ref}" is not allowed in SKILL.md.`,
        file: "SKILL.md",
        line: parsed.bodyStartLine + line - 1,
        hint: "Reference files strictly within the skill root directory.",
      });
      continue;
    }

    const targetPath = path.resolve(realRoot, normalizedRef);
    if (!isPathInside(realRoot, targetPath)) {
      diagnostics.push({
        ruleId: "LINK001",
        severity: "error",
        category: "links",
        message: `Reference "${ref}" resolves outside skill root.`,
        file: "SKILL.md",
        line: parsed.bodyStartLine + line - 1,
      });
      continue;
    }

    if (!fs.existsSync(targetPath)) {
      diagnostics.push({
        ruleId: "LINK002",
        severity: "error",
        category: "links",
        message: `Broken relative file reference "${ref}" in SKILL.md.`,
        file: "SKILL.md",
        line: parsed.bodyStartLine + line - 1,
        hint: "Create the missing file or fix the relative path.",
        specRef: "Agent Skills: File references",
      });
    } else {
      referencedFiles.add(normalizedRef);
      const depth = normalizedRef.split("/").length - 1;
      if (depth > 2) {
        diagnostics.push({
          ruleId: "LINK003",
          severity: "warning",
          category: "links",
          message: `Deeply nested file reference "${ref}" (depth ${depth}); Agent Skills recommends keeping references one level deep.`,
          file: "SKILL.md",
          line: parsed.bodyStartLine + line - 1,
          specRef: "Agent Skills: File references",
        });
      }
    }
  }

  const unclosedFenceLine = findUnclosedCodeFenceLine(parsed.body);
  if (unclosedFenceLine !== null) {
    diagnostics.push({
      ruleId: "SPEC016",
      severity: "warning",
      category: "spec",
      message: `Unclosed Markdown code fence opened at line ${parsed.bodyStartLine + unclosedFenceLine - 1} in SKILL.md.`,
      file: "SKILL.md",
      line: parsed.bodyStartLine + unclosedFenceLine - 1,
      hint: "Close every opening ``` or ~~~ fence so downstream instructions are not swallowed as code.",
      specRef: "Agent Skills: Body content",
    });
  }

  diagnostics.push(
    ...scanCrossServerUris(parsed.body, skillName, "SKILL.md", parsed.bodyStartLine)
  );

  const orphanFiles: string[] = [];
  for (const relFile of allRelativeFiles) {
    if (relFile === "SKILL.md" || relFile.toUpperCase().startsWith("LICENSE")) continue;
    if (!referencedFiles.has(relFile)) {
      orphanFiles.push(relFile);
    }
  }
  if (orphanFiles.length > 0) {
    diagnostics.push({
      ruleId: "BUDGET004",
      severity: "info",
      category: "budget",
      message: `${orphanFiles.length} supporting file(s) are not referenced from SKILL.md: ${orphanFiles.slice(0, 5).join(", ")}${orphanFiles.length > 5 ? "…" : ""}.`,
      file: "SKILL.md",
      hint: "Reference supporting files from SKILL.md or remove unused files to keep manifests minimal.",
    });
  }

  // Run extensible custom rule plugins when provided
  if (options.customRules && options.customRules.length > 0) {
    const ctx: SkillLintContext = {
      skillDir: realRoot,
      skillName,
      skillMdContent,
      frontmatter,
      body: parsed.body,
      bodyStartLine: parsed.bodyStartLine,
      files: [...allRelativeFiles].sort(),
    };
    for (const plugin of options.customRules) {
      diagnostics.push(...plugin.check(ctx));
    }
  }

  const suppressions = parseInlineSuppressions(skillMdContent);
  const afterInline = filterInlineSuppressed(diagnostics, suppressions);
  const finalDiagnostics = applyRuleOverrides(afterInline, options.rules);

  return finalizeReport(
    realRoot,
    skillName,
    finalDiagnostics,
    {
      fileCount,
      totalBytes,
      skillMdLines,
      estimatedMetadataTokens,
      estimatedBodyTokens,
      referencedFiles: [...referencedFiles].sort(),
      orphanFiles: orphanFiles.sort(),
    },
    frontmatter,
    options.strict
  );
}

function finalizeReport(
  skillDir: string,
  skillName: string,
  diagnostics: Diagnostic[],
  metrics: LintSkillReport["metrics"],
  frontmatter?: SkillFrontmatter,
  strict?: boolean
): LintSkillReport {
  let errorCount = 0;
  let warningCount = 0;
  let infoCount = 0;
  for (const d of diagnostics) {
    if (d.severity === "error") errorCount++;
    else if (d.severity === "warning") warningCount++;
    else infoCount++;
  }
  const valid = strict ? errorCount === 0 && warningCount === 0 : errorCount === 0;
  return {
    skillDir,
    skillName,
    valid,
    errorCount,
    warningCount,
    infoCount,
    diagnostics,
    metrics,
    frontmatter,
  };
}

export function lintPath(targetPath: string, options: LintOptions = {}): LintBatchReport {
  const ignoreSet = new Set(options.ignoreSkills ?? []);
  const dirs = discoverSkillDirectories(targetPath).filter(
    (dir) => !ignoreSet.has(path.basename(dir))
  );
  const skills = dirs.map((dir) => lintSkillDirectory(dir, options));
  let errorCount = 0;
  let warningCount = 0;
  let infoCount = 0;
  for (const s of skills) {
    errorCount += s.errorCount;
    warningCount += s.warningCount;
    infoCount += s.infoCount;
  }
  const valid = skills.length > 0 && skills.every((s) => s.valid);
  return {
    target: path.resolve(targetPath),
    valid,
    skillsChecked: skills.length,
    errorCount,
    warningCount,
    infoCount,
    skills,
  };
}

export interface AutoFixChange {
  file: string;
  fixes: string[];
}

export interface AutoFixReport {
  target: string;
  filesModified: number;
  changes: AutoFixChange[];
}

const FIXABLE_TEXT_EXTS = new Set([
  ".md",
  ".mdx",
  ".txt",
  ".sh",
  ".bash",
  ".py",
  ".js",
  ".ts",
  ".mjs",
  ".cjs",
  ".yaml",
  ".yml",
  ".json",
]);

function quoteNonStringMetadataInFrontmatter(content: string): { text: string; changed: boolean } {
  const lines = content.split("\n");
  if (lines[0]?.trim() !== "---") return { text: content, changed: false };
  let closingIdx = -1;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i]!.trim() === "---" || lines[i]!.trim() === "...") {
      closingIdx = i;
      break;
    }
  }
  if (closingIdx === -1) return { text: content, changed: false };

  let changed = false;
  let inMetadata = false;
  for (let i = 1; i < closingIdx; i++) {
    const line = lines[i]!;
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      inMetadata = /^metadata\s*:\s*$/.test(line.trim());
      continue;
    }
    if (inMetadata && indent > 0) {
      const m = /^(\s+[^:#\s][^:]*:\s*)(true|false|-?(?:0|[1-9]\d*)(?:\.\d+)?)(\s*(?:#.*)?)$/.exec(
        line
      );
      if (m) {
        lines[i] = `${m[1]}"${m[2]}"${m[3]}`;
        changed = true;
      }
    }
  }

  return { text: lines.join("\n"), changed };
}

export function fixSkillDirectory(skillDir: string): AutoFixReport {
  const realRoot = fs.realpathSync(path.resolve(skillDir));
  const changes: AutoFixChange[] = [];
  const visitedDirs = new Set<string>([realRoot]);

  function walk(currentDir: string, relDir: string): void {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    );
    for (const dirent of entries) {
      if (IGNORED_NAMES.has(dirent.name) || dirent.name.startsWith(".")) continue;
      const absPath = path.join(currentDir, dirent.name);
      const relPath = relDir ? `${relDir}/${dirent.name}` : dirent.name;
      let realPath: string;
      try {
        realPath = fs.realpathSync(absPath);
      } catch {
        continue;
      }
      if (!isPathInside(realRoot, realPath)) continue;
      const stat = fs.statSync(realPath);
      if (stat.isDirectory()) {
        if (visitedDirs.has(realPath)) continue;
        visitedDirs.add(realPath);
        walk(realPath, relPath);
      } else if (stat.isFile()) {
        const ext = path.extname(dirent.name).toLowerCase();
        if (!FIXABLE_TEXT_EXTS.has(ext) || stat.size > 2 * 1024 * 1024) continue;

        const original = fs.readFileSync(realPath, "utf8");
        let next = original;
        const fixes: string[] = [];

        if (next.startsWith("\uFEFF")) {
          next = next.slice(1);
          fixes.push("stripped UTF-8 BOM");
        }
        if (next.includes("\r\n")) {
          next = next.replace(/\r\n/g, "\n");
          fixes.push("normalized CRLF to LF");
        }
        HIDDEN_UNICODE_REGEX.lastIndex = 0;
        if (HIDDEN_UNICODE_REGEX.test(next)) {
          next = next.replace(HIDDEN_UNICODE_REGEX, "");
          fixes.push("removed invisible Unicode/BiDi characters");
        }
        if (relPath === "SKILL.md") {
          const quoted = quoteNonStringMetadataInFrontmatter(next);
          if (quoted.changed) {
            next = quoted.text;
            fixes.push("quoted non-string frontmatter metadata values");
          }
        }
        if (next.length > 0 && !next.endsWith("\n")) {
          next += "\n";
          fixes.push("added trailing newline");
        }

        if (next !== original) {
          fs.writeFileSync(realPath, next, "utf8");
          changes.push({ file: relPath, fixes });
        }
      }
    }
  }

  walk(realRoot, "");

  return {
    target: realRoot,
    filesModified: changes.length,
    changes,
  };
}

export function fixPath(targetPath: string): AutoFixReport {
  const dirs = discoverSkillDirectories(targetPath);
  const allChanges: AutoFixChange[] = [];
  for (const dir of dirs) {
    const res = fixSkillDirectory(dir);
    const prefix = dirs.length > 1 ? `${path.basename(dir)}/` : "";
    for (const c of res.changes) {
      allChanges.push({ file: `${prefix}${c.file}`, fixes: c.fixes });
    }
  }
  return {
    target: path.resolve(targetPath),
    filesModified: allChanges.length,
    changes: allChanges,
  };
}
