import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { describe, it } from "node:test";
import {
  createLockfileFromEntries,
  diffLockfiles,
  probeSkillsServer,
  startChaosSkillsServer,
} from "../index.js";
import type { ChaosFaultMode } from "../types.js";

describe("Live SEP-2640 Chaos Server & Wire Prober", () => {
  it("passes all semantic checks against a clean SEP-2640 server", async () => {
    const server = await startChaosSkillsServer({ fault: "none" });
    try {
      const report = await probeSkillsServer({
        url: server.url,
        checkRugPullDoubleRead: true,
      });
      assert.equal(report.passed, true, JSON.stringify(report.diagnostics, null, 2));
      assert.equal(report.skillsDiscovered, 1);
      assert.equal(report.directoryReadDeclared, true);

      // Pin remote server into lockfile and verify clean match
      const lock = await createLockfileFromEntries(report.serverIdentity, report.entries);
      const diff = diffLockfiles(lock, lock);
      assert.equal(diff.clean, true);
    } finally {
      await server.close();
    }
  });

  const faultCases: { fault: ChaosFaultMode; expectedRule: string; doubleRead?: boolean }[] = [
    { fault: "digest-mismatch", expectedRule: "WIRE016" },
    { fault: "size-lie", expectedRule: "WIRE015" },
    { fault: "frontmatter-spoof", expectedRule: "WIRE017" },
    { fault: "name-uri-mismatch", expectedRule: "WIRE008" },
    { fault: "missing-cache-hints", expectedRule: "WIRE003" },
    { fault: "limit-exceeded", expectedRule: "WIRE010" },
    { fault: "bad-directory-uri", expectedRule: "WIRE019" },
    { fault: "rug-pull-on-second-read", expectedRule: "WIRE018", doubleRead: true },
  ];

  for (const tc of faultCases) {
    it(`detects chaos fault "${tc.fault}" with rule ${tc.expectedRule}`, async () => {
      const server = await startChaosSkillsServer({ fault: tc.fault });
      try {
        const report = await probeSkillsServer({
          url: server.url,
          checkRugPullDoubleRead: tc.doubleRead,
        });
        assert.equal(report.passed, false);
        assert.ok(
          report.diagnostics.some((d) => d.ruleId === tc.expectedRule),
          `Expected ${tc.expectedRule} in ${JSON.stringify(report.diagnostics.map((d) => d.ruleId))}`
        );
      } finally {
        await server.close();
      }
    });
  }

  it("emits WIRE009 warning on dynamic-resources server", async () => {
    const server = await startChaosSkillsServer({ fault: "dynamic-resources" });
    try {
      const report = await probeSkillsServer({ url: server.url });
      assert.ok(report.diagnostics.some((d) => d.ruleId === "WIRE009" && d.severity === "warning"));
    } finally {
      await server.close();
    }
  });

  it("supports CommonJS require() parity", () => {
    const require = createRequire(import.meta.url);
    const cjs = require("../../cjs/index.cjs") as Record<string, unknown>;
    assert.equal(typeof cjs.lintSkillDirectory, "function");
    assert.equal(typeof cjs.buildListSkillsManifest, "function");
    assert.equal(typeof cjs.createLockfileFromEntries, "function");
    assert.equal(typeof cjs.diffLockfiles, "function");
    assert.equal(typeof cjs.probeSkillsServer, "function");
    assert.equal(typeof cjs.startChaosSkillsServer, "function");
    assert.equal(typeof cjs.scaffoldSkill, "function");
    assert.equal(typeof cjs.toSarif, "function");
  });
});
