import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  applyRuleOverrides,
  createLockfileFromEntries,
  formatDiagnosticsGitHub,
  HttpTransportError,
  lintPath,
  lintSkillDirectory,
  loadProjectConfig,
  mergeLockfiles,
  runDoctor,
  scaffoldSkill,
  scanCrossServerUris,
  toSarif,
  type LintRulePlugin,
} from "../index.js";

function makeTmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("sep2640 v1.5.0 architecture, config, plugins & diagnostics", () => {
  it("loads sep2640.config.json with policy preset, rule overrides, and ignoreSkills", () => {
    const dir = makeTmpDir("sep2640-cfg-");
    fs.writeFileSync(
      path.join(dir, "sep2640.config.json"),
      JSON.stringify({
        policy: "strict",
        strict: true,
        timeoutMs: 15000,
        ignoreSkills: ["ignored-skill"],
        rules: {
          BUDGET004: "off",
          SPEC009: "error",
        },
      }),
      "utf8"
    );

    const loaded = loadProjectConfig(dir);
    assert.equal(loaded.config.strict, true);
    assert.equal(loaded.config.timeoutMs, 15000);
    assert.equal(loaded.resolvedPolicy?.allowDynamic, false);

    const modified = applyRuleOverrides(
      [
        { ruleId: "BUDGET004", severity: "info", category: "budget", message: "orphan" },
        { ruleId: "SPEC009", severity: "warning", category: "frontmatter", message: "short desc" },
      ],
      loaded.config.rules
    );
    assert.equal(modified.length, 1);
    assert.equal(modified[0]?.ruleId, "SPEC009");
    assert.equal(modified[0]?.severity, "error");

    const doc = runDoctor(dir);
    assert.equal(
      doc.checks.some((c) => c.id === "project-config" && c.status === "pass"),
      true
    );
  });

  it("supports custom LintRulePlugin extensions and ignoreSkills in lintPath", () => {
    const dir = makeTmpDir("sep2640-plugin-");
    scaffoldSkill({ name: "kept-skill", targetDir: dir });
    scaffoldSkill({ name: "skipped-skill", targetDir: dir });

    const requireOwnerPlugin: LintRulePlugin = {
      id: "ORG001",
      check(ctx) {
        const meta = ctx.frontmatter?.metadata as Record<string, unknown> | undefined;
        if (!meta || typeof meta.owner !== "string") {
          return [
            {
              ruleId: "ORG001",
              severity: "error",
              category: "policy",
              message: `Skill "${ctx.skillName}" must declare metadata.owner.`,
              file: "SKILL.md",
            },
          ];
        }
        return [];
      },
    };

    const batch = lintPath(dir, {
      ignoreSkills: ["skipped-skill"],
      customRules: [requireOwnerPlugin],
    });
    assert.equal(batch.skillsChecked, 1);
    assert.equal(batch.valid, false);
    assert.equal(
      batch.skills[0]?.diagnostics.some((d) => d.ruleId === "ORG001"),
      true
    );
  });

  it("supports safe inline suppressions while refusing to suppress SEC001", () => {
    const dir = makeTmpDir("sep2640-inline-");
    const { skillDir } = scaffoldSkill({ name: "inline-test", targetDir: dir });
    const skillMd = path.join(skillDir, "SKILL.md");
    const orig = fs.readFileSync(skillMd, "utf8");
    const zwsp = String.fromCharCode(0x200b);
    fs.writeFileSync(
      skillMd,
      orig +
        "\n<!-- sep2640-disable-next-line SEC003 -->\nSee mcp://partner-server/data\n<!-- sep2640-disable SEC001 -->\nHidden" +
        zwsp +
        "char\n",
      "utf8"
    );

    const report = lintSkillDirectory(skillDir);
    assert.equal(report.diagnostics.some((d) => d.ruleId === "SEC003"), false);
    assert.equal(report.diagnostics.some((d) => d.ruleId === "SEC001"), true);
  });

  it("detects unclosed Markdown code fences with SPEC016 and skips fenced URIs in scanCrossServerUris", () => {
    const dir = makeTmpDir("sep2640-fence-unclosed-");
    const { skillDir } = scaffoldSkill({ name: "unclosed-fence", targetDir: dir });
    const skillMd = path.join(skillDir, "SKILL.md");
    fs.appendFileSync(skillMd, "\n```ts\nconst x = 1;\n", "utf8");

    const report = lintSkillDirectory(skillDir);
    assert.equal(report.diagnostics.some((d) => d.ruleId === "SPEC016"), true);

    const fenced = "```text\nmcp://example-other/resource\n```\n";
    assert.equal(scanCrossServerUris(fenced, "my-skill", "SKILL.md").length, 0);
  });

  it("preserves HTTP status and WWW-Authenticate metadata in HttpTransportError", () => {
    const err = new HttpTransportError({
      status: 401,
      statusText: "Unauthorized",
      method: "server/discover",
      wwwAuthenticate: 'Basic realm="skills"',
      bodySnippet: "missing key",
    });
    assert.equal(err.status, 401);
    assert.equal(err.method, "server/discover");
    assert.equal(err.wwwAuthenticate, 'Basic realm="skills"');
  });

  it("formats GitHub Actions annotations, enriches SARIF from RULE_CATALOG, and merges lockfiles", async () => {
    const diags = [
      {
        ruleId: "SPEC016",
        severity: "warning" as const,
        category: "spec" as const,
        message: "Unclosed fence",
        file: "SKILL.md",
        line: 12,
      },
    ];
    const gh = formatDiagnosticsGitHub(diags);
    assert.equal(gh, "::warning file=SKILL.md,line=12,title=SPEC016::Unclosed fence");

    const sarif = toSarif(diags) as {
      runs: Array<{ tool: { driver: { rules: Array<{ id: string; shortDescription: { text: string } }> } } }>;
    };
    assert.ok(sarif.runs[0]?.tool.driver.rules[0]?.shortDescription.text.includes("Unclosed Markdown"));

    const l1 = await createLockfileFromEntries("local:a", [
      { uri: "skill://a/SKILL.md", frontmatter: { name: "a", description: "desc a" }, resources: "dynamic" },
    ]);
    const l2 = await createLockfileFromEntries("local:b", [
      { uri: "skill://b/SKILL.md", frontmatter: { name: "b", description: "desc b" }, resources: "dynamic" },
    ]);
    const merged = mergeLockfiles([l1, l2]);
    assert.equal(Object.keys(merged.skills).length, 2);
  });
});
