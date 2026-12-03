/**
 * Zero-dependency YAML frontmatter parser tailored for Agent Skills SKILL.md files.
 * Handles CRLF/LF, single/double quoted strings, block scalars (| and >),
 * nested string maps (e.g. metadata:), arrays, booleans, numbers, and comments.
 */

import type { SkillFrontmatter } from "./types.js";

export interface ParsedFrontmatterResult {
  ok: boolean;
  frontmatter: SkillFrontmatter;
  body: string;
  bodyStartLine: number;
  rawYaml: string;
  error?: string;
  errorLine?: number;
}

function stripInlineComment(raw: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && raw[i - 1] !== "\\") {
      inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble && (i === 0 || raw[i - 1] === " " || raw[i - 1] === "\t")) {
      return raw.slice(0, i).trimEnd();
    }
  }
  return raw.trimEnd();
}

function parseScalar(raw: string): unknown {
  const trimmed = stripInlineComment(raw).trim();
  if (trimmed === "") return "";
  if (trimmed === "null" || trimmed === "~") return null;
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(trimmed)) {
    const num = Number(trimmed);
    if (Number.isFinite(num)) return num;
  }
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2)
  ) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return trimmed.slice(1, -1);
    }
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replace(/''/g, "'");
  }
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlowItems(inner).map((item) => parseScalar(item));
  }
  if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return {};
    const out: Record<string, unknown> = {};
    for (const pair of splitFlowItems(inner)) {
      const idx = pair.indexOf(":");
      if (idx > 0) {
        const k = String(parseScalar(pair.slice(0, idx)));
        const v = parseScalar(pair.slice(idx + 1));
        out[k] = v;
      }
    }
    return out;
  }
  return trimmed;
}

function splitFlowItems(input: string): string[] {
  const items: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let depth = 0;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && input[i - 1] !== "\\") inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === "[" || ch === "{") depth++;
      else if (ch === "]" || ch === "}") depth--;
      else if (ch === "," && depth === 0) {
        items.push(current.trim());
        current = "";
        continue;
      }
    }
    current += ch;
  }
  if (current.trim().length > 0) items.push(current.trim());
  return items;
}

export function parseSkillFrontmatter(content: string): ParsedFrontmatterResult {
  const normalized = content.replace(/^\uFEFF/, "");
  const lines = normalized.split(/\r?\n/);

  if (lines[0]?.trim() !== "---") {
    return {
      ok: false,
      frontmatter: {},
      body: normalized,
      bodyStartLine: 1,
      rawYaml: "",
      error: "SKILL.md must begin with a YAML frontmatter delimiter '---' on line 1.",
      errorLine: 1,
    };
  }

  let closingIdx = -1;
  for (let i = 1; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (trimmed === "---" || trimmed === "...") {
      closingIdx = i;
      break;
    }
  }

  if (closingIdx === -1) {
    return {
      ok: false,
      frontmatter: {},
      body: "",
      bodyStartLine: 1,
      rawYaml: lines.slice(1).join("\n"),
      error: "Unterminated YAML frontmatter: missing closing '---' delimiter.",
      errorLine: 1,
    };
  }

  const yamlLines = lines.slice(1, closingIdx);
  const body = lines.slice(closingIdx + 1).join("\n");
  const rawYaml = yamlLines.join("\n");
  const result: Record<string, unknown> = {};

  let i = 0;
  while (i < yamlLines.length) {
    const line = yamlLines[i]!;
    const lineNum = i + 2;
    const trimmed = line.trim();

    if (trimmed === "" || trimmed.startsWith("#")) {
      i++;
      continue;
    }

    const indent = line.length - line.trimStart().length;
    if (indent > 0) {
      return {
        ok: false,
        frontmatter: result as SkillFrontmatter,
        body,
        bodyStartLine: closingIdx + 2,
        rawYaml,
        error: `Unexpected indentation at line ${lineNum}.`,
        errorLine: lineNum,
      };
    }

    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) {
      return {
        ok: false,
        frontmatter: result as SkillFrontmatter,
        body,
        bodyStartLine: closingIdx + 2,
        rawYaml,
        error: `Invalid YAML key-value syntax at line ${lineNum}: "${trimmed}".`,
        errorLine: lineNum,
      };
    }

    const key = line.slice(0, colonIdx).trim().replace(/^["']|["']$/g, "");
    const rawVal = line.slice(colonIdx + 1).trim();

    // Block scalar (| or > or |- or >-)
    if (/^[|>][+-]?$/.test(rawVal)) {
      const folded = rawVal.startsWith(">");
      const chompStrip = rawVal.endsWith("-");
      const blockLines: string[] = [];
      let blockIndent = -1;
      i++;
      while (i < yamlLines.length) {
        const nextLine = yamlLines[i]!;
        if (nextLine.trim() === "") {
          blockLines.push("");
          i++;
          continue;
        }
        const nextIndent = nextLine.length - nextLine.trimStart().length;
        if (nextIndent === 0) break;
        if (blockIndent === -1) blockIndent = nextIndent;
        blockLines.push(nextLine.slice(Math.min(blockIndent, nextIndent)));
        i++;
      }
      let text = folded
        ? blockLines.join(" ").replace(/\s+/g, " ").trim()
        : blockLines.join("\n");
      if (chompStrip) {
        text = text.replace(/\n+$/, "");
      }
      result[key] = text;
      continue;
    }

    // Nested map or sequence
    if (rawVal === "" || rawVal.startsWith("#")) {
      i++;
      const nestedLines: { line: string; lineNum: number; indent: number }[] = [];
      while (i < yamlLines.length) {
        const nextLine = yamlLines[i]!;
        const nextTrimmed = nextLine.trim();
        if (nextTrimmed === "" || nextTrimmed.startsWith("#")) {
          i++;
          continue;
        }
        const nextIndent = nextLine.length - nextLine.trimStart().length;
        if (nextIndent === 0) break;
        nestedLines.push({ line: nextLine, lineNum: i + 2, indent: nextIndent });
        i++;
      }

      if (nestedLines.length === 0) {
        result[key] = "";
      } else if (nestedLines[0]!.line.trimStart().startsWith("- ")) {
        result[key] = nestedLines.map((nl) =>
          parseScalar(nl.line.trimStart().slice(2))
        );
      } else {
        const nestedObj: Record<string, unknown> = {};
        for (const nl of nestedLines) {
          const inner = nl.line.trim();
          const cIdx = inner.indexOf(":");
          if (cIdx <= 0) {
            return {
              ok: false,
              frontmatter: result as SkillFrontmatter,
              body,
              bodyStartLine: closingIdx + 2,
              rawYaml,
              error: `Invalid nested YAML mapping at line ${nl.lineNum}: "${inner}".`,
              errorLine: nl.lineNum,
            };
          }
          const subKey = inner.slice(0, cIdx).trim().replace(/^["']|["']$/g, "");
          const subVal = parseScalar(inner.slice(cIdx + 1));
          nestedObj[subKey] = subVal;
        }
        result[key] = nestedObj;
      }
      continue;
    }

    // Plain scalar with optional indented multi-line continuation (common in SKILL.md descriptions)
    let combinedVal = rawVal;
    i++;
    const isQuoted =
      (rawVal.startsWith('"') && rawVal.endsWith('"') && rawVal.length >= 2) ||
      (rawVal.startsWith("'") && rawVal.endsWith("'") && rawVal.length >= 2);
    const isFlow =
      (rawVal.startsWith("[") && rawVal.endsWith("]")) ||
      (rawVal.startsWith("{") && rawVal.endsWith("}"));
    if (!isQuoted && !isFlow) {
      while (i < yamlLines.length) {
        const contLine = yamlLines[i]!;
        const contTrimmed = contLine.trim();
        if (contTrimmed === "" || contTrimmed.startsWith("#")) break;
        const contIndent = contLine.length - contLine.trimStart().length;
        if (contIndent === 0) break;
        combinedVal += " " + contTrimmed;
        i++;
      }
    }
    result[key] = parseScalar(combinedVal);
  }

  return {
    ok: true,
    frontmatter: result as SkillFrontmatter,
    body,
    bodyStartLine: closingIdx + 2,
    rawYaml,
  };
}
