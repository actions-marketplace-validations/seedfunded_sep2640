/**
 * Anti-Rug-Pull SHA-256 Lockfile (`skills-mcp.lock.json`)
 * Pins (serverIdentity, skillUri), per-file SHA-256 digests, raw byte sizes,
 * frontmatterHash, and allowed-tools scope to catch remote mutations and
 * dynamic downgrades in CI.
 */

import fs from "node:fs";
import { canonicalObjectDigest } from "./crypto.js";
import { parseAllowedTools } from "./security.js";
import { SEP2640_EXTENSION_ID, SEP2640_PROTOCOL_REVISION } from "./types.js";
import type {
  Diagnostic,
  LockfileDiffReport,
  LockfileDriftItem,
  LockfileSkillRecord,
  SkillEntry,
  SkillsLockfile,
} from "./types.js";

export function lockfileKey(serverIdentity: string, uri: string): string {
  return `${serverIdentity}::${uri}`;
}

export async function createLockfileFromEntries(
  serverIdentity: string,
  entries: SkillEntry[],
  nowIso: string = new Date().toISOString()
): Promise<SkillsLockfile> {
  const skills: Record<string, LockfileSkillRecord> = {};
  const sorted = [...entries].sort((a, b) => a.uri.localeCompare(b.uri));

  for (const entry of sorted) {
    const key = lockfileKey(serverIdentity, entry.uri);
    const frontmatterHash = await canonicalObjectDigest(entry.frontmatter);
    const allowedTools = parseAllowedTools(entry.frontmatter["allowed-tools"]).sort();
    const isDynamic = entry.resources === "dynamic";
    const resources =
      entry.resources === "dynamic"
        ? []
        : [...entry.resources]
            .map((r) => ({ uri: r.uri, digest: r.digest, size: r.size }))
            .sort((a, b) => a.uri.localeCompare(b.uri));

    skills[key] = {
      serverIdentity,
      uri: entry.uri,
      name: typeof entry.frontmatter.name === "string" ? entry.frontmatter.name : entry.uri,
      resourcesMode: isDynamic ? "dynamic" : "manifest",
      frontmatterHash,
      allowedTools,
      resources,
      pinnedAt: nowIso,
    };
  }

  return {
    lockfileVersion: 1,
    spec: SEP2640_EXTENSION_ID,
    protocolRevision: SEP2640_PROTOCOL_REVISION,
    generatedAt: nowIso,
    skills,
  };
}

export function mergeLockfiles(
  lockfiles: SkillsLockfile[],
  nowIso: string = new Date().toISOString()
): SkillsLockfile {
  const skills: Record<string, LockfileSkillRecord> = {};
  for (const lf of lockfiles) {
    for (const [k, v] of Object.entries(lf.skills)) {
      skills[k] = v;
    }
  }
  return {
    lockfileVersion: 1,
    spec: SEP2640_EXTENSION_ID,
    protocolRevision: SEP2640_PROTOCOL_REVISION,
    generatedAt: nowIso,
    skills,
  };
}

export function serializeLockfile(lockfile: SkillsLockfile): string {
  const orderedSkills: Record<string, LockfileSkillRecord> = {};
  for (const key of Object.keys(lockfile.skills).sort()) {
    orderedSkills[key] = lockfile.skills[key]!;
  }
  return (
    JSON.stringify(
      {
        ...lockfile,
        skills: orderedSkills,
      },
      null,
      2
    ) + "\n"
  );
}

export function writeLockfile(filePath: string, lockfile: SkillsLockfile): void {
  fs.writeFileSync(filePath, serializeLockfile(lockfile), "utf8");
}

export function readLockfile(filePath: string): SkillsLockfile {
  const raw = fs.readFileSync(filePath, "utf8");
  const parsed = JSON.parse(raw) as SkillsLockfile;
  if (
    !parsed ||
    parsed.lockfileVersion !== 1 ||
    parsed.spec !== SEP2640_EXTENSION_ID ||
    typeof parsed.skills !== "object" ||
    parsed.skills === null
  ) {
    throw new Error(`Invalid SEP-2640 lockfile format in ${filePath}`);
  }
  return parsed;
}

export function diffLockfiles(
  expected: SkillsLockfile,
  actual: SkillsLockfile
): LockfileDiffReport {
  const drifts: LockfileDriftItem[] = [];
  const diagnostics: Diagnostic[] = [];
  let hasSecurityEscalation = false;

  const expectedKeys = new Set(Object.keys(expected.skills));
  const actualKeys = new Set(Object.keys(actual.skills));

  for (const key of [...expectedKeys].sort()) {
    const exp = expected.skills[key]!;
    if (!actualKeys.has(key)) {
      drifts.push({
        key,
        serverIdentity: exp.serverIdentity,
        uri: exp.uri,
        kind: "skill-removed",
        severity: "error",
        detail: `Pinned skill "${exp.name}" (${exp.uri}) was removed from ${exp.serverIdentity}.`,
      });
      continue;
    }

    const act = actual.skills[key]!;

    if (exp.resourcesMode === "manifest" && act.resourcesMode === "dynamic") {
      hasSecurityEscalation = true;
      drifts.push({
        key,
        serverIdentity: exp.serverIdentity,
        uri: exp.uri,
        kind: "dynamic-downgrade",
        severity: "error",
        detail: `Skill "${exp.name}" downgraded from pinned SHA-256 manifest to unverifiable "dynamic" resources.`,
      });
    }

    const expTools = new Set(exp.allowedTools);
    const actTools = new Set(act.allowedTools);
    const addedTools = act.allowedTools.filter((t) => !expTools.has(t));
    const removedTools = exp.allowedTools.filter((t) => !actTools.has(t));

    if (addedTools.length > 0) {
      hasSecurityEscalation = true;
      drifts.push({
        key,
        serverIdentity: exp.serverIdentity,
        uri: exp.uri,
        kind: "allowed-tools-expanded",
        severity: "error",
        detail: `Skill "${exp.name}" expanded allowed-tools with: ${addedTools.join(", ")}.`,
        addedTools,
        removedTools,
      });
    } else if (removedTools.length > 0) {
      drifts.push({
        key,
        serverIdentity: exp.serverIdentity,
        uri: exp.uri,
        kind: "allowed-tools-changed",
        severity: "warning",
        detail: `Skill "${exp.name}" removed allowed-tools: ${removedTools.join(", ")}.`,
        addedTools,
        removedTools,
      });
    }

    if (exp.frontmatterHash !== act.frontmatterHash) {
      drifts.push({
        key,
        serverIdentity: exp.serverIdentity,
        uri: exp.uri,
        kind: "frontmatter-changed",
        severity: "error",
        detail: `Skill "${exp.name}" frontmatter digest changed (${exp.frontmatterHash.slice(0, 19)}… -> ${act.frontmatterHash.slice(0, 19)}…).`,
        expectedDigest: exp.frontmatterHash,
        actualDigest: act.frontmatterHash,
      });
    }

    const expFiles = new Map(exp.resources.map((r) => [r.uri, r]));
    const actFiles = new Map(act.resources.map((r) => [r.uri, r]));

    for (const [fileUri, expRes] of expFiles) {
      const actRes = actFiles.get(fileUri);
      if (!actRes) {
        drifts.push({
          key,
          serverIdentity: exp.serverIdentity,
          uri: exp.uri,
          kind: "file-removed",
          severity: "error",
          fileUri,
          expectedDigest: expRes.digest,
          expectedSize: expRes.size,
          detail: `File removed from "${exp.name}": ${fileUri}`,
        });
      } else if (actRes.digest !== expRes.digest || actRes.size !== expRes.size) {
        hasSecurityEscalation = true;
        drifts.push({
          key,
          serverIdentity: exp.serverIdentity,
          uri: exp.uri,
          kind: "file-modified",
          severity: "error",
          fileUri,
          expectedDigest: expRes.digest,
          actualDigest: actRes.digest,
          expectedSize: expRes.size,
          actualSize: actRes.size,
          detail: `File modified in "${exp.name}": ${fileUri} (${expRes.size}B -> ${actRes.size}B, ${expRes.digest.slice(0, 19)}… -> ${actRes.digest.slice(0, 19)}…)`,
        });
      }
    }

    for (const [fileUri, actRes] of actFiles) {
      if (!expFiles.has(fileUri)) {
        drifts.push({
          key,
          serverIdentity: exp.serverIdentity,
          uri: exp.uri,
          kind: "file-added",
          severity: "error",
          fileUri,
          actualDigest: actRes.digest,
          actualSize: actRes.size,
          detail: `Unpinned file added to "${exp.name}": ${fileUri} (${actRes.size}B)`,
        });
      }
    }
  }

  for (const key of [...actualKeys].sort()) {
    if (!expectedKeys.has(key)) {
      const act = actual.skills[key]!;
      drifts.push({
        key,
        serverIdentity: act.serverIdentity,
        uri: act.uri,
        kind: "skill-added",
        severity: "error",
        detail: `Unpinned skill "${act.name}" (${act.uri}) appeared on ${act.serverIdentity}.`,
      });
    }
  }

  for (const drift of drifts) {
    diagnostics.push({
      ruleId: `LOCK_${drift.kind.toUpperCase().replace(/-/g, "_")}`,
      severity: drift.severity,
      category: "lockfile",
      message: drift.detail,
      file: drift.fileUri ?? drift.uri,
      hint: "Review the diff carefully before updating skills-mcp.lock.json and re-approving the MCP server.",
      specRef: "SEP-2640: Integrity and Verification",
    });
  }

  return {
    clean: drifts.length === 0,
    hasSecurityEscalation,
    drifts,
    diagnostics,
  };
}

export function formatLockfileDiffMarkdown(report: LockfileDiffReport): string {
  if (report.clean) {
    return "## SEP-2640 Lockfile Verification: PASS\n\nAll pinned skills, SHA-256 digests, sizes, frontmatter hashes, and `allowed-tools` scopes match `skills-mcp.lock.json`.\n";
  }
  const lines: string[] = [
    `## SEP-2640 Lockfile Verification: ${report.hasSecurityEscalation ? "SECURITY DRIFT DETECTED" : "DRIFT DETECTED"}`,
    "",
    "| Severity | Kind | Skill / File | Detail |",
    "| :--- | :--- | :--- | :--- |",
  ];
  for (const d of report.drifts) {
    lines.push(
      `| **${d.severity.toUpperCase()}** | \`${d.kind}\` | \`${d.fileUri ?? d.uri}\` | ${d.detail.replace(/\|/g, "\\|")} |`
    );
  }
  lines.push("");
  return lines.join("\n");
}
