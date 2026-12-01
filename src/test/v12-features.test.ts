import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  auditMcpFleet,
  fixSkillDirectory,
  formatFleetAuditMarkdown,
  lintSkillDirectory,
  parseMcpConfigFile,
  probeSkillsServer,
  scaffoldSkill,
  startChaosSkillsServer,
} from "../index.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("sep2640 v1.2.0 fleet audit, in-flight security, deep conformance & auto-fix", () => {
  it("audits a multi-server .mcp.json fleet (HTTP + stdio), detects cross-server skill collisions, calculates startup token cost, and pins/verifies a unified lockfile", async () => {
    const tmp = makeTempDir("sep2640-fleet-");
    const httpServer = await startChaosSkillsServer({ fault: "none" });
    const cliPath = path.resolve("dist/esm/cli.js");

    try {
      const configPath = path.join(tmp, ".mcp.json");
      fs.writeFileSync(
        configPath,
        JSON.stringify(
          {
            mcpServers: {
              "team-http": {
                url: httpServer.url,
              },
              "local-stdio": {
                command: process.execPath,
                args: [cliPath, "serve", "--stdio", "--fault", "none"],
              },
            },
          },
          null,
          2
        ),
        "utf8"
      );

      const parsed = parseMcpConfigFile(configPath);
      assert.equal(parsed.length, 2);

      const lockPath = path.join(tmp, "skills-mcp.lock.json");
      const report = await auditMcpFleet({
        configPath,
        lockfileOut: lockPath,
        maxFleetMetadataTokens: 10, // force FLEET002 warning
      });

      assert.equal(report.serversChecked, 2);
      assert.equal(report.serversWithSkills, 2);
      assert.equal(report.totalSkills, 2);
      assert.ok(report.totalMetadataTokens > 10);
      assert.equal(report.collisions.length, 1);
      assert.equal(report.collisions[0]!.skillName, "code-review");
      assert.ok(report.diagnostics.some((d) => d.ruleId === "FLEET001"));
      assert.ok(report.diagnostics.some((d) => d.ruleId === "FLEET002"));
      assert.ok(fs.existsSync(lockPath));

      const md = formatFleetAuditMarkdown(report);
      assert.ok(md.includes("Cross-Server Skill Name Collisions"));
      assert.ok(md.includes("`code-review`"));

      // Verify unified fleet lockfile passes cleanly and failOnCollision fails cleanly
      const verified = await auditMcpFleet({
        configPath,
        verifyLockfilePath: lockPath,
        failOnCollision: true,
      });
      assert.equal(verified.lockfileDiff?.clean, true);
      assert.equal(verified.passed, false);
    } finally {
      await httpServer.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("scans remote fetched skill bytes in-flight without touching disk (detects SEC001, SEC002, SEC003, SEC004)", async () => {
    const tmp = makeTempDir("sep2640-inflight-");
    const skillDir = path.join(tmp, "remote-audit");
    fs.mkdirSync(path.join(skillDir, "sub"), { recursive: true });
    fs.writeFileSync(
      path.join(skillDir, "SKILL.md"),
      [
        "---",
        "name: remote-audit",
        "description: Remote skill with security findings to test in-flight scanner.",
        "allowed-tools: Bash(*) Read",
        "---",
        "",
        "# Remote Audit",
        "Invisible\u200Bchar and cross-server ref skill://other-server/SKILL.md",
        "",
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(skillDir, "sub", "SKILL.md"),
      "---\nname: nested\ndescription: Nested skill.\n---\n",
      "utf8"
    );

    const server = await startChaosSkillsServer({ dir: tmp, fault: "none" });
    try {
      const report = await probeSkillsServer({ url: server.url });
      const ruleIds = new Set(report.diagnostics.map((d) => d.ruleId));
      assert.equal(report.passed, false, "SEC001 hidden unicode should fail probe");
      assert.ok(ruleIds.has("SEC001"), "expected in-flight SEC001");
      assert.ok(ruleIds.has("SEC002"), "expected in-flight SEC002");
      assert.ok(ruleIds.has("SEC003"), "expected in-flight SEC003");
      assert.ok(ruleIds.has("SEC004"), "expected in-flight SEC004");
      assert.ok(report.checks.some((c) => c.id === "unknown-resource-error" && c.passed));
      assert.ok(report.checks.some((c) => c.id === "list-get-parity:remote-audit" && c.passed));
    } finally {
      await server.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("auto-fixes BOM, CRLF, hidden Unicode, unquoted metadata, and missing trailing newline with lint --fix", () => {
    const tmp = makeTempDir("sep2640-autofix-");
    try {
      const { skillDir } = scaffoldSkill({ name: "clean-fix", targetDir: tmp });
      const skillMdPath = path.join(skillDir, "SKILL.md");
      const dirty =
        "\uFEFF---\r\n" +
        "name: clean-fix\r\n" +
        "description: Skill with BOM, CRLF, hidden zero-width char, and unquoted metadata.\r\n" +
        "license: MIT\r\n" +
        "metadata:\r\n" +
        "  version: 2\r\n" +
        "  enabled: true\r\n" +
        "---\r\n\r\n" +
        "# Clean Fix\r\n" +
        "Read [guide](references/REFERENCE.md) without\u200Bhidden chars.";
      fs.writeFileSync(skillMdPath, dirty, "utf8");

      const before = lintSkillDirectory(skillDir, { strict: true });
      assert.equal(before.valid, false);

      const fixReport = fixSkillDirectory(skillDir);
      assert.equal(fixReport.filesModified, 1);
      assert.ok(fixReport.changes[0]!.fixes.length >= 4);

      const after = lintSkillDirectory(skillDir, { strict: true });
      assert.equal(after.valid, true, JSON.stringify(after.diagnostics, null, 2));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
