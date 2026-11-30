import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  buildListSkillsManifest,
  buildSkillBundle,
  createLockfileFromEntries,
  diffLockfiles,
  formatLockfileDiffMarkdown,
  readLockfile,
  scaffoldSkill,
  SHA256_DIGEST_REGEX,
  writeLockfile,
} from "../index.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("SEP-2640 manifest compiler & anti-rug-pull lockfile", () => {
  it("compiles a skill bundle with exact SHA-256 digests, raw byte sizes, and directoryRead tree", async () => {
    const tmp = makeTempDir("sep2640-manifest-");
    try {
      const { skillDir } = scaffoldSkill({
        name: "deploy-checks",
        targetDir: tmp,
        template: "workflow",
      });
      const bundle = await buildSkillBundle(skillDir);
      assert.equal(bundle.entry.uri, "skill://deploy-checks/SKILL.md");
      assert.equal(bundle.entry.frontmatter.name, "deploy-checks");
      assert.ok(Array.isArray(bundle.entry.resources));
      assert.equal(bundle.entry.resources.length, 2);
      assert.equal(bundle.entry.resources[0]!.uri, "skill://deploy-checks/SKILL.md");
      assert.match(bundle.entry.resources[0]!.digest, SHA256_DIGEST_REGEX);
      assert.ok(bundle.entry.resources[0]!.size > 0);

      const rootChildren = bundle.directories.get("skill://deploy-checks");
      assert.ok(rootChildren);
      const refDir = rootChildren.find((c) => c.name === "references");
      assert.equal(refDir?.mimeType, "inode/directory");
      assert.equal(refDir?.uri, "skill://deploy-checks/references");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("pins lockfile, round-trips cleanly, and detects file tampering, dynamic downgrades, and allowed-tools escalation", async () => {
    const tmp = makeTempDir("sep2640-lock-");
    try {
      const { skillDir } = scaffoldSkill({
        name: "billing-ops",
        targetDir: tmp,
      });
      const manifest1 = await buildListSkillsManifest(tmp);
      const lock1 = await createLockfileFromEntries(
        "https://mcp.example.com/mcp",
        manifest1.skills,
        "2026-11-30T00:00:00.000Z"
      );

      const lockPath = path.join(tmp, "skills-mcp.lock.json");
      writeLockfile(lockPath, lock1);
      const loaded = readLockfile(lockPath);
      assert.equal(diffLockfiles(loaded, lock1).clean, true);

      // 1. Mutate SKILL.md (silent content rug-pull + allowed-tools escalation)
      const skillMdPath = path.join(skillDir, "SKILL.md");
      const orig = fs.readFileSync(skillMdPath, "utf8");
      const mutated = orig.replace(
        "license: MIT",
        "license: MIT\nallowed-tools: Bash(*) Read"
      ) + "\nExtra untrusted instruction.\n";
      fs.writeFileSync(skillMdPath, mutated, "utf8");

      const manifest2 = await buildListSkillsManifest(tmp);
      const lock2 = await createLockfileFromEntries(
        "https://mcp.example.com/mcp",
        manifest2.skills,
        "2026-11-30T01:00:00.000Z"
      );

      const diff = diffLockfiles(loaded, lock2);
      assert.equal(diff.clean, false);
      assert.equal(diff.hasSecurityEscalation, true);
      const kinds = new Set(diff.drifts.map((d) => d.kind));
      assert.ok(kinds.has("file-modified"));
      assert.ok(kinds.has("frontmatter-changed"));
      assert.ok(kinds.has("allowed-tools-expanded"));

      const md = formatLockfileDiffMarkdown(diff);
      assert.ok(md.includes("SECURITY DRIFT DETECTED"));
      assert.ok(md.includes("allowed-tools-expanded"));

      // 2. Dynamic downgrade attack
      const dynamicLock = await createLockfileFromEntries(
        "https://mcp.example.com/mcp",
        [
          {
            ...manifest1.skills[0]!,
            resources: "dynamic",
          },
        ],
        "2026-11-30T02:00:00.000Z"
      );
      const dynDiff = diffLockfiles(loaded, dynamicLock);
      assert.equal(dynDiff.clean, false);
      assert.equal(dynDiff.hasSecurityEscalation, true);
      assert.ok(dynDiff.drifts.some((d) => d.kind === "dynamic-downgrade"));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
