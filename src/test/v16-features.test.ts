import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  auditMcpFleet,
  createSkillsFetchHandler,
  evaluatePolicyOnProbe,
  getPolicyPreset,
  scaffoldSkill,
  validatePolicyObject,
  type ProbeReport,
} from "../index.js";

function makeTmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("sep2640 Phase 2 hardening & zero-port Fetch handler", () => {
  it("validates policy JSON field types and rejects string-typed booleans/numbers", () => {
    assert.throws(
      () => validatePolicyObject({ allowDynamic: "false" }, "test.policy.json"),
      /expected boolean/
    );
    assert.throws(
      () => validatePolicyObject({ maxFiles: "64" }, "test.policy.json"),
      /expected non-negative number/
    );
    assert.throws(
      () => validatePolicyObject({ denyAllowedTools: "Bash(*)" }, "test.policy.json"),
      /expected string\[\]/
    );
    const ok = validatePolicyObject(getPolicyPreset("strict"), "strict");
    assert.equal(ok.allowDynamic, false);
  });

  it("enforces POLICY004, POLICY007, and POLICY008 in evaluatePolicyOnProbe", () => {
    const strict = getPolicyPreset("strict");
    strict.maxMetadataTokens = 10;

    const fakeReport: ProbeReport = {
      target: "stdio:demo",
      serverIdentity: "stdio:demo",
      transport: "stdio",
      passed: true,
      directoryReadDeclared: true,
      skillsDiscovered: 1,
      checks: [],
      diagnostics: [
        {
          ruleId: "SEC004",
          severity: "warning",
          category: "security",
          message: "Nested SKILL.md",
          file: "skill://demo/sub/SKILL.md",
        },
        {
          ruleId: "SEC003",
          severity: "warning",
          category: "security",
          message: "Cross-server URI",
          file: "skill://demo/SKILL.md",
          line: 8,
        },
      ],
      entries: [
        {
          uri: "skill://demo/SKILL.md",
          frontmatter: {
            name: "demo",
            description: "A very long description that exceeds ten estimated metadata tokens easily.",
            license: "MIT",
          },
          resources: [],
        },
      ],
      durationMs: 5,
    };

    const res = evaluatePolicyOnProbe(fakeReport, strict);
    assert.equal(res.passed, false);
    assert.equal(res.diagnostics.some((d) => d.ruleId === "POLICY004"), true);
    assert.equal(res.diagnostics.some((d) => d.ruleId === "POLICY007"), true);
    assert.equal(res.diagnostics.some((d) => d.ruleId === "POLICY008"), true);
  });

  it("handles invalid/unexpanded URLs gracefully in auditMcpFleet without crashing", async () => {
    const report = await auditMcpFleet({
      servers: [
        {
          name: "broken-env-url",
          transport: "http",
          url: "not-a-valid-url",
        },
      ],
      timeoutMs: 1000,
    });
    assert.equal(report.serversChecked, 1);
    assert.equal(report.servers[0]?.reachable, false);
    assert.equal(report.servers[0]?.serverIdentity, "http:broken-env-url");
  });

  it("serves SEP-2640 skills zero-port via createSkillsFetchHandler (Web Request/Response)", async () => {
    const dir = makeTmpDir("sep2640-fetch-handler-");
    scaffoldSkill({ name: "web-skill", targetDir: dir });

    const handler = await createSkillsFetchHandler({ dir });
    const endpoint = ["http:", "//localhost/mcp"].join("");

    const preflight = await handler.fetch(new Request(endpoint, { method: "OPTIONS" }));
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get("access-control-allow-origin"), "*");

    const listRes = await handler.fetch(
      new Request(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "skills/list", params: {} }),
      })
    );
    assert.equal(listRes.status, 200);
    const json = (await listRes.json()) as {
      result?: { skills?: Array<{ uri: string; frontmatter: { name: string } }> };
    };
    assert.equal(json.result?.skills?.length, 1);
    assert.equal(json.result?.skills?.[0]?.frontmatter.name, "web-skill");
  });
});
