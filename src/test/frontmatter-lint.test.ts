import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  diagnosticsToJunitXml,
  lintPath,
  lintSkillDirectory,
  parseSkillFrontmatter,
  scaffoldSkill,
  toSarif,
} from "../index.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("YAML frontmatter parser", () => {
  it("parses scalars, nested metadata, allowed-tools, and block scalars", () => {
    const md = [
      "---",
      "name: pdf-processing",
      "description: >-",
      "  Extract PDF text and tables.",
      "  Use when handling PDFs.",
      "license: Apache-2.0",
      "allowed-tools: Bash(git:*) Read",
      "metadata:",
      '  author: "example-org"',
      '  version: "1.0.0"',
      "---",
      "",
      "# PDF Processing",
      "Step 1.",
    ].join("\n");

    const parsed = parseSkillFrontmatter(md);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.frontmatter.name, "pdf-processing");
    assert.equal(
      parsed.frontmatter.description,
      "Extract PDF text and tables. Use when handling PDFs."
    );
    assert.equal(parsed.frontmatter.license, "Apache-2.0");
    assert.equal(parsed.frontmatter["allowed-tools"], "Bash(git:*) Read");
    assert.deepEqual(parsed.frontmatter.metadata, {
      author: "example-org",
      version: "1.0.0",
    });
    assert.ok(parsed.body.includes("# PDF Processing"));
  });

  it("rejects missing frontmatter delimiter", () => {
    const parsed = parseSkillFrontmatter("# Just markdown\n");
    assert.equal(parsed.ok, false);
    assert.equal(parsed.errorLine, 1);
  });
});

describe("Offline Agent Skills & SEP-2640 linter", () => {
  it("passes cleanly on a scaffolded skill", () => {
    const tmp = makeTempDir("sep2640-lint-clean-");
    try {
      const { skillDir } = scaffoldSkill({
        name: "release-check",
        targetDir: tmp,
        template: "code-review",
      });
      const report = lintSkillDirectory(skillDir, { strict: true });
      assert.equal(report.valid, true);
      assert.equal(report.errorCount, 0);
      assert.equal(report.warningCount, 0);
      assert.equal(report.metrics.fileCount, 2);
      assert.deepEqual(report.metrics.referencedFiles, ["references/REFERENCE.md"]);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("catches invalid name, directory mismatch, broken link, hidden unicode, broad allowed-tools, cross-server URI, and nested SKILL.md", () => {
    const tmp = makeTempDir("sep2640-lint-bad-");
    const skillDir = path.join(tmp, "my-skill");
    fs.mkdirSync(path.join(skillDir, "sub"), { recursive: true });
    try {
      fs.writeFileSync(
        path.join(skillDir, "SKILL.md"),
        [
          "---",
          "name: Bad--Name",
          "description: Short.",
          "allowed-tools: Bash(*) Read",
          "---",
          "",
          "# Broken Skill",
          "See [missing](references/missing.md) and [escape](../outside.md).",
          "Also call skill://other-server/SKILL.md and \u200Bhidden text.",
        ].join("\n"),
        "utf8"
      );
      fs.writeFileSync(
        path.join(skillDir, "sub", "SKILL.md"),
        "---\nname: nested\ndescription: Nested skill.\n---\n",
        "utf8"
      );

      const report = lintSkillDirectory(skillDir);
      assert.equal(report.valid, false);
      const ids = new Set(report.diagnostics.map((d) => d.ruleId));
      assert.ok(ids.has("SPEC005"), "expected SPEC005 invalid name");
      assert.ok(ids.has("SPEC006"), "expected SPEC006 dir mismatch");
      assert.ok(ids.has("SPEC009"), "expected SPEC009 short description");
      assert.ok(ids.has("SEC001"), "expected SEC001 hidden unicode");
      assert.ok(ids.has("SEC002"), "expected SEC002 broad allowed-tools");
      assert.ok(ids.has("SEC003"), "expected SEC003 cross-server URI");
      assert.ok(ids.has("SEC004"), "expected SEC004 nested SKILL.md");
      assert.ok(ids.has("LINK001"), "expected LINK001 path traversal");
      assert.ok(ids.has("LINK002"), "expected LINK002 broken relative link");

      // Verify SARIF 2.1.0 & JUnit XML reporters
      const sarif = toSarif(report.diagnostics);
      assert.equal(sarif.version, "2.1.0");
      const runs = sarif.runs as { results: unknown[] }[];
      assert.ok(runs[0]!.results.length >= 9);

      const junit = diagnosticsToJunitXml("sep2640-lint", report.diagnostics);
      assert.ok(junit.includes("<testsuite "));
      assert.ok(junit.includes("<failure "));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("lints a parent directory containing multiple skills", () => {
    const tmp = makeTempDir("sep2640-batch-");
    try {
      scaffoldSkill({ name: "skill-alpha", targetDir: tmp });
      scaffoldSkill({ name: "skill-beta", targetDir: tmp, template: "api-guide" });
      const batch = lintPath(tmp);
      assert.equal(batch.valid, true);
      assert.equal(batch.skillsChecked, 2);
      assert.equal(batch.errorCount, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
