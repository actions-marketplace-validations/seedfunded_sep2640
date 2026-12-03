/**
 * Verified Remote Skill Pull & Audit (`sep2640 pull`).
 * Downloads skills from any HTTP or stdio SEP-2640 MCP server, verifies every
 * file's raw byte size, SHA-256 digest, YAML frontmatter parity, and strict
 * path containment BEFORE writing a single byte to disk, then runs the offline
 * static & security linter on the materialized directory.
 */

import fs from "node:fs";
import path from "node:path";
import { deepEqual, sha256Digest } from "./crypto.js";
import { parseSkillFrontmatter } from "./frontmatter.js";
import { lintPath } from "./lint.js";
import { createLockfileFromEntries, writeLockfile } from "./lockfile.js";
import { evaluatePolicyOnProbe } from "./policy.js";
import { probeSkillsServer } from "./probe.js";
import { createHttpTransport, createStdioTransport, type McpTransport } from "./transport.js";
import {
  SEP2640_CLI_VERSION,
  SEP2640_MAX_BYTES,
  SEP2640_MAX_FILES,
  type Diagnostic,
  type PulledSkillSummary,
  type PullSkillsReport,
  type ReadResourceResult,
  type Sep2640Policy,
} from "./types.js";

const VALID_SKILL_NAME_REGEX = /^[\p{Ll}\p{Nd}]+(?:-[\p{Ll}\p{Nd}]+)*$/u;

export interface PullSkillsOptions {
  url?: string;
  stdioCommand?: string;
  stdioArgs?: string[];
  stdioEnv?: Record<string, string | undefined>;
  stdioCwd?: string;
  headers?: Record<string, string>;
  outDir: string;
  lockfileOut?: string;
  policy?: Sep2640Policy;
  serverIdentity?: string;
  timeoutMs?: number;
}

function safeRelativePath(skillRootUri: string, resourceUri: string): string | null {
  const prefix = `${skillRootUri}/`;
  if (!resourceUri.startsWith(prefix)) return null;
  const relEncoded = resourceUri.slice(prefix.length);
  if (!relEncoded) return null;
  let segments: string[];
  try {
    segments = relEncoded.split("/").map((s) => decodeURIComponent(s));
  } catch {
    return null;
  }
  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || seg.includes("/") || seg.includes("\\") || seg.includes("\0")) {
      return null;
    }
  }
  return segments.join("/");
}

export async function pullSkills(options: PullSkillsOptions): Promise<PullSkillsReport> {
  const probe = await probeSkillsServer({
    url: options.url,
    stdioCommand: options.stdioCommand,
    stdioArgs: options.stdioArgs,
    stdioEnv: options.stdioEnv,
    stdioCwd: options.stdioCwd,
    headers: options.headers,
    timeoutMs: options.timeoutMs,
    serverIdentity: options.serverIdentity,
  });

  const outDir = path.resolve(options.outDir);
  const diagnostics: Diagnostic[] = [...probe.diagnostics];
  const skillsPulled: PulledSkillSummary[] = [];

  if (options.policy) {
    const prePolicy = evaluatePolicyOnProbe(probe, options.policy);
    diagnostics.push(...prePolicy.diagnostics);
    if (!prePolicy.passed) {
      return {
        target: probe.target,
        serverIdentity: probe.serverIdentity,
        outDir,
        passed: false,
        skillsPulled,
        diagnostics,
      };
    }
  }

  if (!probe.passed) {
    return {
      target: probe.target,
      serverIdentity: probe.serverIdentity,
      outDir,
      passed: false,
      skillsPulled,
      diagnostics,
    };
  }

  const transport: McpTransport = options.stdioCommand
    ? createStdioTransport({
        command: options.stdioCommand,
        args: options.stdioArgs,
        env: options.stdioEnv,
        cwd: options.stdioCwd,
        timeoutMs: options.timeoutMs,
      })
    : createHttpTransport({
        url: options.url!,
        headers: options.headers,
        timeoutMs: options.timeoutMs,
      });

  try {
    transport.setProtocolMode(
      probe.discoveryMethod === "initialize" ? "2025-11-25" : "2026-07-28",
      probe.protocolVersion
    );
    if (probe.discoveryMethod === "initialize") {
      await transport.request("initialize", {
        protocolVersion: probe.protocolVersion ?? "2025-11-25",
        capabilities: {},
        clientInfo: { name: "sep2640", version: SEP2640_CLI_VERSION },
      });
    }

    fs.mkdirSync(outDir, { recursive: true });

    for (const entry of probe.entries) {
      if (entry.resources === "dynamic") {
        diagnostics.push({
          ruleId: "PULL001",
          severity: "warning",
          category: "security",
          message: `Skipped pulling "${entry.uri}" because resources="dynamic" cannot be cryptographically verified.`,
          file: entry.uri,
        });
        continue;
      }

      if (!entry.uri.endsWith("/SKILL.md")) {
        diagnostics.push({
          ruleId: "PULL002",
          severity: "error",
          category: "wire",
          message: `Cannot pull skill with non-standard URI "${entry.uri}" (must end with /SKILL.md).`,
          file: entry.uri,
        });
        continue;
      }

      const skillRootUri = entry.uri.slice(0, -"/SKILL.md".length);
      const skillName =
        typeof entry.frontmatter.name === "string" &&
        entry.frontmatter.name.length <= 64 &&
        VALID_SKILL_NAME_REGEX.test(entry.frontmatter.name)
          ? entry.frontmatter.name
          : null;

      if (!skillName) {
        diagnostics.push({
          ruleId: "PULL003",
          severity: "error",
          category: "security",
          message: `Refused to materialize skill "${entry.uri}": unsafe or missing frontmatter.name.`,
          file: entry.uri,
        });
        continue;
      }

      const declaredTotalBytes = entry.resources.reduce(
        (sum, r) => sum + (typeof r.size === "number" ? r.size : 0),
        0
      );
      if (entry.resources.length > SEP2640_MAX_FILES || declaredTotalBytes > SEP2640_MAX_BYTES) {
        diagnostics.push({
          ruleId: "PULL004",
          severity: "error",
          category: "limits",
          message: `Refused to pull "${skillName}": manifest exceeds SEP-2640 limits (${entry.resources.length} files / ${declaredTotalBytes} bytes).`,
          file: entry.uri,
        });
        continue;
      }

      // Stage all bytes in memory and verify EVERY file before touching disk
      const staged: Array<{ relPath: string; bytes: Uint8Array }> = [];
      let skillVerified = true;

      for (const resItem of entry.resources) {
        const relPath = safeRelativePath(skillRootUri, resItem.uri);
        if (!relPath) {
          skillVerified = false;
          diagnostics.push({
            ruleId: "PULL004",
            severity: "error",
            category: "security",
            message: `Blocked unsafe resource path "${resItem.uri}" outside skill root "${skillRootUri}".`,
            file: resItem.uri,
          });
          break;
        }

        const readRes = await transport.request<ReadResourceResult>("resources/read", {
          uri: resItem.uri,
        });
        const content = readRes.result?.contents?.[0];
        if (readRes.error || !content) {
          skillVerified = false;
          diagnostics.push({
            ruleId: "PULL005",
            severity: "error",
            category: "wire",
            message: `Failed to fetch "${resItem.uri}" during pull.`,
            file: resItem.uri,
          });
          break;
        }

        const rawBytes =
          typeof content.text === "string"
            ? new TextEncoder().encode(content.text)
            : typeof content.blob === "string"
              ? Uint8Array.from(Buffer.from(content.blob, "base64"))
              : new Uint8Array();

        const actualDigest = await sha256Digest(rawBytes);
        if (rawBytes.byteLength !== resItem.size || actualDigest !== resItem.digest) {
          skillVerified = false;
          diagnostics.push({
            ruleId: "PULL006",
            severity: "error",
            category: "security",
            message: `Aborted pull of "${skillName}": integrity mismatch on "${resItem.uri}" (expected ${resItem.digest} / ${resItem.size}B, got ${actualDigest} / ${rawBytes.byteLength}B).`,
            file: resItem.uri,
          });
          break;
        }

        if (resItem.uri === entry.uri && typeof content.text === "string") {
          const parsedFm = parseSkillFrontmatter(content.text);
          if (!parsedFm.ok || !deepEqual(parsedFm.frontmatter, entry.frontmatter)) {
            skillVerified = false;
            diagnostics.push({
              ruleId: "PULL007",
              severity: "error",
              category: "security",
              message: `Aborted pull of "${skillName}": SKILL.md frontmatter does not match manifest.`,
              file: entry.uri,
            });
            break;
          }
        }

        staged.push({ relPath, bytes: rawBytes });
      }

      if (!skillVerified) continue;

      const skillOutDir = path.join(outDir, skillName);
      let bytesWritten = 0;
      for (const file of staged) {
        const dest = path.resolve(skillOutDir, file.relPath);
        if (!dest.startsWith(skillOutDir + path.sep)) {
          throw new Error(`Path traversal blocked: ${file.relPath}`);
        }
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, file.bytes);
        bytesWritten += file.bytes.byteLength;
      }

      skillsPulled.push({
        name: skillName,
        uri: entry.uri,
        dir: skillOutDir,
        filesWritten: staged.length,
        bytesWritten,
      });
    }
  } finally {
    await transport.close();
  }

  let lintReport = undefined;
  if (skillsPulled.length > 0) {
    lintReport = lintPath(outDir);
    diagnostics.push(...lintReport.skills.flatMap((s) => s.diagnostics));
  }

  if (options.lockfileOut) {
    const lock = await createLockfileFromEntries(probe.serverIdentity, probe.entries);
    writeLockfile(options.lockfileOut, lock);
  }

  return {
    target: probe.target,
    serverIdentity: probe.serverIdentity,
    outDir,
    passed: diagnostics.every((d) => d.severity !== "error"),
    skillsPulled,
    diagnostics,
    lintReport,
  };
}
