import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  evaluatePolicyOnLint,
  evaluatePolicyOnProbe,
  lintPath,
  probeSkillsServer,
  pullSkills,
  scaffoldSkill,
  startChaosSkillsServer,
} from "../index.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("sep2640 v1.1.0 evolutionary features", () => {
  it("auto-negotiates MCP 2026-07-28 server/discover AND falls back to 2025-11-25 initialize", async () => {
    const modern = await startChaosSkillsServer({ fault: "none" });
    const legacy = await startChaosSkillsServer({ fault: "none", legacyInitializeOnly: true });
    try {
      const modernReport = await probeSkillsServer({ url: modern.url });
      assert.equal(modernReport.passed, true);
      assert.equal(modernReport.discoveryMethod, "server/discover");
      assert.equal(modernReport.protocolVersion, "2026-07-28");

      const legacyReport = await probeSkillsServer({ url: legacy.url });
      assert.equal(legacyReport.passed, true);
      assert.equal(legacyReport.discoveryMethod, "initialize");
      assert.equal(legacyReport.protocolVersion, "2025-11-25");
    } finally {
      await modern.close();
      await legacy.close();
    }
  });

  it("serves any local skills folder via --dir and passes full SEP-2640 wire probe", async () => {
    const tmp = makeTempDir("sep2640-local-serve-");
    try {
      scaffoldSkill({ name: "release-gate", targetDir: tmp, template: "workflow" });
      scaffoldSkill({ name: "api-helper", targetDir: tmp, template: "api-guide" });

      const server = await startChaosSkillsServer({ dir: tmp, fault: "none" });
      try {
        const report = await probeSkillsServer({
          url: server.url,
          checkRugPullDoubleRead: true,
        });
        assert.equal(report.passed, true, JSON.stringify(report.diagnostics, null, 2));
        assert.equal(report.skillsDiscovered, 2);
        assert.equal(report.directoryReadDeclared, true);
      } finally {
        await server.close();
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("probes a live stdio SEP-2640 server end-to-end (clean and digest-mismatch)", async () => {
    const cliPath = path.resolve("dist/esm/cli.js");
    const cleanReport = await probeSkillsServer({
      stdioCommand: `"${process.execPath}" "${cliPath}" serve --stdio --fault none`,
      checkRugPullDoubleRead: true,
    });
    assert.equal(cleanReport.passed, true, JSON.stringify(cleanReport.diagnostics, null, 2));
    assert.equal(cleanReport.transport, "stdio");
    assert.equal(cleanReport.discoveryMethod, "server/discover");
    assert.equal(cleanReport.skillsDiscovered, 1);

    const faultyReport = await probeSkillsServer({
      stdioCommand: `"${process.execPath}" "${cliPath}" serve --stdio --fault digest-mismatch`,
    });
    assert.equal(faultyReport.passed, false);
    assert.ok(faultyReport.diagnostics.some((d) => d.ruleId === "WIRE016"));
  });

  it("pulls and verifies remote skills to disk, and refuses to materialize tampered servers", async () => {
    const outClean = makeTempDir("sep2640-pull-clean-");
    const outBad = makeTempDir("sep2640-pull-bad-");
    const cleanServer = await startChaosSkillsServer({ fault: "none" });
    const badServer = await startChaosSkillsServer({ fault: "digest-mismatch" });

    try {
      const lockPath = path.join(outClean, "skills-mcp.lock.json");
      const okRes = await pullSkills({
        url: cleanServer.url,
        outDir: outClean,
        lockfileOut: lockPath,
      });
      assert.equal(okRes.passed, true, JSON.stringify(okRes.diagnostics, null, 2));
      assert.equal(okRes.skillsPulled.length, 1);
      assert.ok(fs.existsSync(path.join(outClean, "code-review", "SKILL.md")));
      assert.ok(fs.existsSync(path.join(outClean, "code-review", "references", "checklist.md")));
      assert.ok(fs.existsSync(lockPath));

      const badRes = await pullSkills({
        url: badServer.url,
        outDir: outBad,
      });
      assert.equal(badRes.passed, false);
      assert.equal(badRes.skillsPulled.length, 0);
      assert.equal(fs.existsSync(path.join(outBad, "code-review", "SKILL.md")), false);
    } finally {
      await cleanServer.close();
      await badServer.close();
      fs.rmSync(outClean, { recursive: true, force: true });
      fs.rmSync(outBad, { recursive: true, force: true });
    }
  });

  it("enforces enterprise org security policies on both lint and live probe reports", async () => {
    const tmp = makeTempDir("sep2640-policy-");
    const dynServer = await startChaosSkillsServer({ fault: "dynamic-resources", directoryRead: false });
    try {
      const { skillDir } = scaffoldSkill({ name: "ops-runbook", targetDir: tmp });
      const skillMdPath = path.join(skillDir, "SKILL.md");
      fs.writeFileSync(
        skillMdPath,
        fs.readFileSync(skillMdPath, "utf8").replace("license: MIT", "allowed-tools: Bash(*) Read"),
        "utf8"
      );

      const lint = lintPath(tmp);
      const lintPolicy = evaluatePolicyOnLint(lint, {
        requireLicense: true,
        denyAllowedTools: ["Bash(*)"],
        maxFiles: 1,
      });
      assert.equal(lintPolicy.passed, false);
      const lintIds = new Set(lintPolicy.diagnostics.map((d) => d.ruleId));
      assert.ok(lintIds.has("POLICY001"));
      assert.ok(lintIds.has("POLICY005"));
      assert.ok(lintIds.has("POLICY006"));

      const probe = await probeSkillsServer({ url: dynServer.url });
      const probePolicy = evaluatePolicyOnProbe(probe, {
        allowDynamic: false,
        requireDirectoryRead: true,
      });
      assert.equal(probePolicy.passed, false);
      const probeIds = new Set(probePolicy.diagnostics.map((d) => d.ruleId));
      assert.ok(probeIds.has("POLICY009"));
      assert.ok(probeIds.has("POLICY010"));
    } finally {
      await dynServer.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
