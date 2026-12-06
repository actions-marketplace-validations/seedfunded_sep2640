/**
 * CI Reporters: SARIF 2.1.0, JUnit XML, and Terminal formatter.
 */

import { lookupRule } from "./rules.js";
import { SEP2640_CLI_VERSION, type Diagnostic, type ProbeCheck } from "./types.js";

function xmlEscape(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function sarifLevel(severity: Diagnostic["severity"]): "error" | "warning" | "note" {
  if (severity === "error") return "error";
  if (severity === "warning") return "warning";
  return "note";
}

function sarifScore(d: Diagnostic): number {
  if (d.category === "security" || d.category === "lockfile") {
    return d.severity === "error" ? 8.5 : 5.5;
  }
  return d.severity === "error" ? 6.0 : 3.0;
}

export function toSarif(
  diagnostics: Diagnostic[],
  toolVersion: string = SEP2640_CLI_VERSION
): Record<string, unknown> {
  const rulesMap = new Map<string, Record<string, unknown>>();
  for (const d of diagnostics) {
    const existing = rulesMap.get(d.ruleId);
    const score = sarifScore(d);
    const catalogDoc = lookupRule(d.ruleId);
    if (!existing) {
      rulesMap.set(d.ruleId, {
        id: d.ruleId,
        name: d.ruleId,
        shortDescription: { text: catalogDoc?.summary ?? d.message },
        ...(catalogDoc?.remediation || d.hint
          ? { fullDescription: { text: catalogDoc?.remediation ?? d.hint } }
          : {}),
        defaultConfiguration: { level: sarifLevel(d.severity) },
        properties: {
          tags: ["sep-2640", "mcp", "agent-skills", d.category],
          "security-severity": score.toFixed(1),
        },
      });
    } else {
      const props = existing.properties as Record<string, string>;
      if (score > Number(props["security-severity"])) {
        props["security-severity"] = score.toFixed(1);
      }
    }
  }

  return {
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "sep2640",
            version: toolVersion,
            rules: [...rulesMap.values()],
          },
        },
        results: diagnostics.map((d) => ({
          ruleId: d.ruleId,
          level: sarifLevel(d.severity),
          message: { text: d.hint ? `${d.message} Hint: ${d.hint}` : d.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: d.file ?? "SKILL.md" },
                region: {
                  startLine: d.line ?? 1,
                  ...(d.column ? { startColumn: d.column } : {}),
                },
              },
            },
          ],
        })),
      },
    ],
  };
}

export function diagnosticsToJunitXml(
  suiteName: string,
  diagnostics: Diagnostic[],
  checks?: ProbeCheck[]
): string {
  const cases: string[] = [];
  let failures = 0;

  if (checks && checks.length > 0) {
    for (const c of checks) {
      if (c.passed) {
        cases.push(
          `    <testcase classname="${xmlEscape(suiteName)}" name="${xmlEscape(c.name)}" />`
        );
      } else {
        failures++;
        cases.push(
          `    <testcase classname="${xmlEscape(suiteName)}" name="${xmlEscape(c.name)}">\n      <failure message="${xmlEscape(c.detail)}">${xmlEscape(c.detail)}</failure>\n    </testcase>`
        );
      }
    }
  } else if (diagnostics.length === 0) {
    cases.push(
      `    <testcase classname="${xmlEscape(suiteName)}" name="all-checks-passed" />`
    );
  } else {
    for (const d of diagnostics) {
      if (d.severity === "error") {
        failures++;
        cases.push(
          `    <testcase classname="${xmlEscape(suiteName)}" name="${xmlEscape(`${d.ruleId}:${d.file ?? "SKILL.md"}`)}">\n      <failure message="${xmlEscape(d.message)}">${xmlEscape(d.hint ? `${d.message}\nHint: ${d.hint}` : d.message)}</failure>\n    </testcase>`
        );
      } else {
        cases.push(
          `    <testcase classname="${xmlEscape(suiteName)}" name="${xmlEscape(`${d.ruleId}:${d.file ?? "SKILL.md"}`)}" />`
        );
      }
    }
  }

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuite name="${xmlEscape(suiteName)}" tests="${cases.length}" failures="${failures}">`,
    ...cases,
    "</testsuite>",
    "",
  ].join("\n");
}

function escapeGitHubAnnotation(value: string): string {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

/**
 * Formats diagnostics as native GitHub Actions workflow commands (`::error`, `::warning`, `::notice`)
 * so PR diffs display inline annotations directly on offending SKILL.md lines.
 */
export function formatDiagnosticsGitHub(diagnostics: Diagnostic[]): string {
  return diagnostics
    .map((d) => {
      const cmd = d.severity === "error" ? "error" : d.severity === "warning" ? "warning" : "notice";
      const props: string[] = [];
      if (d.file) props.push(`file=${escapeGitHubAnnotation(d.file)}`);
      if (d.line) props.push(`line=${d.line}`);
      if (d.column) props.push(`col=${d.column}`);
      props.push(`title=${escapeGitHubAnnotation(d.ruleId)}`);
      const msg = escapeGitHubAnnotation(d.hint ? `${d.message} (${d.hint})` : d.message);
      return `::${cmd} ${props.join(",")}::${msg}`;
    })
    .join("\n");
}

export function formatDiagnosticsTerminal(diagnostics: Diagnostic[]): string {
  if (diagnostics.length === 0) return "  ✓ No issues found.";
  return diagnostics
    .map((d) => {
      const icon = d.severity === "error" ? "✗" : d.severity === "warning" ? "⚠" : "ℹ";
      const loc = d.file ? `${d.file}${d.line ? `:${d.line}` : ""}` : "wire";
      const hintLine = d.hint ? `\n      ↳ ${d.hint}` : "";
      return `  ${icon} [${d.ruleId}] (${d.severity}) ${loc} — ${d.message}${hintLine}`;
    })
    .join("\n");
}
