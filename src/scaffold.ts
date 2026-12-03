/**
 * Spec-compliant Agent Skill + SEP-2640 Scaffolder.
 * Generates clean, progressive-disclosure Agent Skills (workflow, api-guide,
 * code-review) and optional @modelcontextprotocol/sdk v2.4+ server snippets.
 */

import fs from "node:fs";
import path from "node:path";
import type { ScaffoldOptions, ScaffoldResult } from "./types.js";

const VALID_NAME_REGEX = /^[\p{Ll}\p{Nd}]+(?:-[\p{Ll}\p{Nd}]+)*$/u;

function yamlFormatScalar(value: string): string {
  if (/[:#"'`\n\r\t{}[\],&*?|>!%@]|^\s|\s$/.test(value)) {
    return JSON.stringify(value);
  }
  return value;
}

export function scaffoldSkill(options: ScaffoldOptions): ScaffoldResult {
  if (!VALID_NAME_REGEX.test(options.name) || options.name.length > 64) {
    throw new Error(
      `Invalid skill name "${options.name}": must be 1-64 lowercase alphanumeric characters and single hyphens only.`
    );
  }

  const template = options.template ?? "workflow";
  const license = options.license ?? "MIT";
  const skillDir = path.resolve(options.targetDir, options.name);

  if (fs.existsSync(skillDir) && !options.overwrite) {
    throw new Error(`Target skill directory already exists: ${skillDir} (pass --overwrite to replace)`);
  }

  fs.mkdirSync(path.join(skillDir, "references"), { recursive: true });

  const description =
    options.description ??
    (template === "api-guide"
      ? `Guide agents through calling the ${options.name} API safely with pagination, retries, and error handling. Use when integrating or troubleshooting ${options.name} endpoints.`
      : template === "code-review"
        ? `Review pull requests for ${options.name} using security, correctness, and test coverage standards. Use when reviewing diffs or preparing a release.`
        : `Execute the ${options.name} multi-step workflow with explicit verification gates and rollback steps. Use when running ${options.name} tasks.`);

  const skillMd = [
    "---",
    `name: ${options.name}`,
    `description: ${yamlFormatScalar(description)}`,
    `license: ${yamlFormatScalar(license)}`,
    "metadata:",
    `  template: "${template}"`,
    '  version: "1.0.0"',
    "---",
    "",
    `# ${options.name}`,
    "",
    "## Workflow",
    "",
    "1. Read [the reference guide](references/REFERENCE.md) before making any mutating calls.",
    "2. Verify preconditions and summarize the planned changes for the user.",
    "3. Execute each step in order and verify outputs against the checklist.",
    "",
    "## Safety & Verification",
    "",
    "- Confirm destructive or irreversible operations before running them.",
    "- Report concrete outputs, status codes, and any skipped steps.",
    "",
  ].join("\n");

  const referenceMd = [
    `# ${options.name} Reference`,
    "",
    "## Checklist",
    "",
    "- Confirm input parameters and authentication scope.",
    "- Validate outputs against expected schemas.",
    "- Document edge cases and recovery steps here to keep `SKILL.md` under 500 lines.",
    "",
  ].join("\n");

  const filesCreated: string[] = [];

  const skillMdPath = path.join(skillDir, "SKILL.md");
  fs.writeFileSync(skillMdPath, skillMd, "utf8");
  filesCreated.push(skillMdPath);

  const refPath = path.join(skillDir, "references", "REFERENCE.md");
  fs.writeFileSync(refPath, referenceMd, "utf8");
  filesCreated.push(refPath);

  if (options.withMcpServerSnippet) {
    const snippetPath = path.join(skillDir, "assets", "mcp-server-example.ts");
    fs.mkdirSync(path.dirname(snippetPath), { recursive: true });
    const snippet = [
      "// Example SEP-2640 Skills over MCP server registration (@modelcontextprotocol/sdk v2.4+)",
      "// Keep this example in assets/ or move it into your MCP server source tree.",
      'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";',
      'import { loadSkills, attachSkills } from "@modelcontextprotocol/sdk/ext/skills";',
      "",
      "export async function createServerWithSkills(skillsDir: string) {",
      '  const server = new McpServer({ name: "my-skills-server", version: "1.0.0" });',
      "  const catalog = await loadSkills(skillsDir);",
      "  attachSkills(server, catalog, { directoryRead: true, ttlMs: 300_000, cacheScope: \"public\" });",
      "  return server;",
      "}",
      "",
    ].join("\n");
    fs.writeFileSync(snippetPath, snippet, "utf8");
    filesCreated.push(snippetPath);
  }

  return {
    skillDir,
    filesCreated,
  };
}
