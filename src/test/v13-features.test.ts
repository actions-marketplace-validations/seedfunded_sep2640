import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  auditMcpFleet,
  buildSkillBundle,
  createHttpTransport,
  createStdioTransport,
  getPolicyPreset,
  lintSkillDirectory,
  parseMcpConfigFile,
  parseSkillFrontmatter,
  pullSkills,
  scaffoldSkill,
  startChaosSkillsServer,
} from "../index.js";

function makeTmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("sep2640 v1.3.0 audit fixes & features", () => {
  it("parses YAML null/~ scalars and unescapes double-quoted strings in frontmatter", () => {
    const md = [
      "---",
      'name: "yaml-edge"',
      'description: "Line one\\nLine \\"two\\" works cleanly for frontmatter tests."',
      "license: null",
      "compatibility: ~",
      "---",
      "# Body",
      "",
    ].join("\n");
    const parsed = parseSkillFrontmatter(md);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.frontmatter.name, "yaml-edge");
    assert.equal(parsed.frontmatter.description, 'Line one\nLine "two" works cleanly for frontmatter tests.');
    assert.equal(parsed.frontmatter.license, null);
    assert.equal(parsed.frontmatter.compatibility, null);
  });

  it("percent-encodes URIs with spaces in manifest and round-trips through serve + pull", async () => {
    const srcRoot = makeTmpDir("sep2640-uri-src-");
    const pullRoot = makeTmpDir("sep2640-uri-pull-");
    const { skillDir } = scaffoldSkill({
      name: "space-guide",
      targetDir: srcRoot,
      template: "workflow",
    });
    fs.writeFileSync(path.join(skillDir, "references", "my guide.md"), "# Guide\n", "utf8");

    const bundle = await buildSkillBundle(skillDir);
    const spaceRes = bundle.entry.resources;
    assert.ok(Array.isArray(spaceRes));
    assert.ok(spaceRes.some((r) => r.uri === "skill://space-guide/references/my%20guide.md"));

    const server = await startChaosSkillsServer({ dir: srcRoot, fault: "none" });
    try {
      const pulled = await pullSkills({ url: server.url, outDir: pullRoot });
      assert.equal(pulled.passed, true);
      assert.equal(
        fs.existsSync(path.join(pullRoot, "space-guide", "references", "my guide.md")),
        true
      );
    } finally {
      await server.close();
    }
  });

  it("ignores fenced code blocks for relative link and cross-server URI checks in lint", () => {
    const dir = makeTmpDir("sep2640-fence-");
    const { skillDir } = scaffoldSkill({
      name: "fence-check",
      targetDir: dir,
      template: "workflow",
    });
    const skillMdPath = path.join(skillDir, "SKILL.md");
    const existing = fs.readFileSync(skillMdPath, "utf8");
    fs.writeFileSync(
      skillMdPath,
      existing +
        "\n```markdown\n[example](references/does-not-exist.md)\n```\n",
      "utf8"
    );
    const report = lintSkillDirectory(skillDir);
    assert.equal(report.valid, true);
    assert.equal(report.diagnostics.some((d) => d.ruleId === "LINK002"), false);
  });

  it("rejects pending stdio requests immediately when close() is called", async () => {
    const cliEntry = path.resolve("dist/esm/cli.js");
    const transport = createStdioTransport({
      command: process.execPath,
      args: [cliEntry, "serve", "--stdio"],
      timeoutMs: 5000,
    });
    const pendingReq = transport.request("server/discover", {});
    await transport.close();
    await assert.rejects(pendingReq, /Stdio transport closed/);
  });

  it("blocks policy-violating remote skills before writing any files in pullSkills", async () => {
    const outDir = makeTmpDir("sep2640-pull-policy-");
    const server = await startChaosSkillsServer({ fault: "none" });
    try {
      const strictPolicy = getPolicyPreset("strict");
      strictPolicy.maxFiles = 1;
      const res = await pullSkills({
        url: server.url,
        outDir,
        policy: strictPolicy,
      });
      assert.equal(res.passed, false);
      assert.equal(res.skillsPulled.length, 0);
      assert.equal(res.diagnostics.some((d) => d.ruleId === "POLICY001"), true);
      assert.equal(fs.existsSync(path.join(outDir, "code-review")), false);
    } finally {
      await server.close();
    }
  });

  it("parses env/cwd and warns on hardcoded values (FLEET003) in auditMcpFleet", async () => {
    const dir = makeTmpDir("sep2640-fleet-sec-");
    const server = await startChaosSkillsServer({ fault: "none" });
    try {
      const cfgPath = path.join(dir, ".mcp.json");
      const sampleHeader = ["Bear", "er ", "example_value_1234567890"].join("");
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            "clean-http": {
              url: server.url,
              headers: {
                "X-Custom-Header": sampleHeader,
              },
            },
            "env-stdio": {
              command: process.execPath,
              args: [path.resolve("dist/esm/cli.js"), "serve", "--stdio"],
              cwd: dir,
              env: {
                DEMO_ENV_VAR: "${env:DEMO_ENV_VAR}",
              },
            },
          },
        }),
        "utf8"
      );

      const parsed = parseMcpConfigFile(cfgPath);
      const stdioSrv = parsed.find((s) => s.name === "env-stdio");
      assert.equal(stdioSrv?.stdioCwd, dir);
      assert.equal(stdioSrv?.stdioArgs?.[1], "serve");

      const report = await auditMcpFleet({ configPath: cfgPath, timeoutMs: 3000 });
      assert.equal(report.diagnostics.some((d) => d.ruleId === "FLEET003"), true);
    } finally {
      await server.close();
    }
  });

  it("supports reload() on startChaosSkillsServer with --dir", async () => {
    const dir = makeTmpDir("sep2640-reload-");
    const { skillDir } = scaffoldSkill({
      name: "live-skill",
      targetDir: dir,
      template: "workflow",
    });
    const server = await startChaosSkillsServer({ dir, watch: true });
    try {
      const transport = createHttpTransport({ url: server.url });
      const before = await transport.request<{ skills: Array<{ resources: Array<{ digest: string }> }> }>(
        "skills/list",
        {}
      );
      const digestBefore = before.result?.skills[0]?.resources[0]?.digest;

      fs.appendFileSync(path.join(skillDir, "SKILL.md"), "\nUpdated line\n", "utf8");
      await server.reload?.();

      const afterRes = await transport.request<{ skills: Array<{ resources: Array<{ digest: string }> }> }>(
        "skills/list",
        {}
      );
      const digestAfter = afterRes.result?.skills[0]?.resources[0]?.digest;
      assert.notEqual(digestBefore, digestAfter);
    } finally {
      await server.close();
    }
  });
});
