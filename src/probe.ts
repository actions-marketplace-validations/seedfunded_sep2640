/**
 * Live SEP-2640 MCP Wire Prober & Semantic Conformance Validator.
 * Supports BOTH Streamable HTTP and Stdio transports, and auto-negotiates
 * MCP 2026-07-28 stateless (`server/discover` + `_meta` + headers) with
 * automatic fallback to MCP 2025-11-25 stateful (`initialize`).
 */

import { deepEqual, SHA256_DIGEST_REGEX, sha256Digest, utf8ByteLength } from "./crypto.js";
import { parseSkillFrontmatter } from "./frontmatter.js";
import {
  createHttpTransport,
  createStdioTransport,
  type JsonRpcResponse,
  type McpTransport,
} from "./transport.js";
import {
  SEP2640_EXTENSION_ID,
  SEP2640_LEGACY_PROTOCOL_REVISION,
  SEP2640_MAX_BYTES,
  SEP2640_MAX_FILES,
  SEP2640_PROTOCOL_REVISION,
  type Diagnostic,
  type GetSkillResult,
  type ListSkillsResult,
  type ProbeCheck,
  type ProbeReport,
  type ReadResourceDirectoryResult,
  type ReadResourceResult,
  type SkillEntry,
} from "./types.js";

export interface ProbeOptions {
  url?: string;
  stdioCommand?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  checkRugPullDoubleRead?: boolean;
  serverIdentity?: string;
}

function extractSkillNameFromUri(uri: string): string | null {
  if (!uri.endsWith("/SKILL.md")) return null;
  const withoutFile = uri.slice(0, -"/SKILL.md".length);
  const lastSlash = withoutFile.lastIndexOf("/");
  if (lastSlash === -1) return null;
  return withoutFile.slice(lastSlash + 1) || null;
}

function validateCacheHints(
  method: string,
  result: Record<string, unknown>,
  diagnostics: Diagnostic[],
  checks: ProbeCheck[]
): boolean {
  let ok = true;
  if (result.resultType !== "complete") {
    ok = false;
    diagnostics.push({
      ruleId: "WIRE002",
      severity: "error",
      category: "wire",
      message: `${method} returned resultType="${String(result.resultType)}" (MUST be "complete").`,
      specRef: "SEP-2640: Protocol Messages",
    });
  }
  if (typeof result.ttlMs !== "number" || !Number.isInteger(result.ttlMs) || result.ttlMs < 0) {
    ok = false;
    diagnostics.push({
      ruleId: "WIRE003",
      severity: "error",
      category: "wire",
      message: `${method} missing required non-negative integer 'ttlMs'.`,
      hint: "Per SEP-2640 Beta, skills/list, skills/get, resources/read, and resources/directory/read extend CacheableResult.",
      specRef: "SEP-2640: Protocol Messages",
    });
  }
  if (typeof result.cacheScope !== "string" || result.cacheScope.trim() === "") {
    ok = false;
    diagnostics.push({
      ruleId: "WIRE004",
      severity: "error",
      category: "wire",
      message: `${method} missing required 'cacheScope' string (e.g. "public" or "private").`,
      specRef: "SEP-2640: Protocol Messages",
    });
  }
  checks.push({
    id: `cache-hints:${method}`,
    name: `${method} resultType, ttlMs, and cacheScope`,
    passed: ok,
    severity: ok ? "info" : "error",
    detail: ok
      ? `resultType="complete", ttlMs=${String(result.ttlMs)}, cacheScope="${String(result.cacheScope)}"`
      : `Missing or invalid resultType/ttlMs/cacheScope on ${method}`,
  });
  return ok;
}

interface DiscoveryPayload {
  protocolVersion?: string;
  capabilities?: {
    resources?: Record<string, unknown>;
    extensions?: Record<string, { directoryRead?: boolean }>;
  };
}

export async function probeSkillsServer(options: ProbeOptions): Promise<ProbeReport> {
  if (!options.url && !options.stdioCommand) {
    throw new Error("probeSkillsServer requires either 'url' or 'stdioCommand'.");
  }

  const started = performance.now();
  const isStdio = Boolean(options.stdioCommand);
  const target = options.stdioCommand ? `stdio:${options.stdioCommand}` : options.url!;
  const serverIdentity =
    options.serverIdentity ??
    (options.url ? new URL(options.url).origin + new URL(options.url).pathname : target);

  const checks: ProbeCheck[] = [];
  const diagnostics: Diagnostic[] = [];

  const transport: McpTransport = isStdio
    ? createStdioTransport({
        command: options.stdioCommand!,
        timeoutMs: options.timeoutMs,
      })
    : createHttpTransport({
        url: options.url!,
        headers: options.headers,
        timeoutMs: options.timeoutMs,
      });

  let directoryReadDeclared = false;
  let negotiatedProtocolVersion: string | undefined;
  let discoveryMethod: "server/discover" | "initialize" | undefined;

  try {
    // 1. Dual-Era Discovery: try MCP 2026-07-28 stateless `server/discover` first,
    //    then automatically fall back to 2025-11-25 `initialize`.
    let discRes: JsonRpcResponse<DiscoveryPayload> | undefined;
    try {
      transport.setProtocolMode("2026-07-28", SEP2640_PROTOCOL_REVISION);
      const res = await transport.request<DiscoveryPayload>("server/discover", {});
      if (!res.error && res.result?.capabilities) {
        discRes = res;
        discoveryMethod = "server/discover";
        negotiatedProtocolVersion = res.result.protocolVersion ?? SEP2640_PROTOCOL_REVISION;
      }
    } catch {
      // Fallback to initialize below
    }

    if (!discRes) {
      transport.setProtocolMode("2025-11-25", SEP2640_LEGACY_PROTOCOL_REVISION);
      const initRes = await transport.request<DiscoveryPayload>("initialize", {
        protocolVersion: SEP2640_PROTOCOL_REVISION,
        capabilities: {
          extensions: { [SEP2640_EXTENSION_ID]: {} },
        },
        clientInfo: { name: "sep2640-probe", version: "1.1.0" },
      });
      if (initRes.error || !initRes.result) {
        throw new Error(initRes.error?.message ?? "Both server/discover and initialize failed");
      }
      discRes = initRes;
      discoveryMethod = "initialize";
      negotiatedProtocolVersion = initRes.result.protocolVersion ?? SEP2640_LEGACY_PROTOCOL_REVISION;
      transport.setProtocolMode("2025-11-25", negotiatedProtocolVersion);
      await transport.notify("notifications/initialized", {});
    }

    const caps = discRes.result?.capabilities;
    const hasResources = Boolean(caps && typeof caps.resources === "object" && caps.resources !== null);
    const ext = caps?.extensions?.[SEP2640_EXTENSION_ID];
    const hasExt = Boolean(ext && typeof ext === "object");
    directoryReadDeclared = ext?.directoryRead === true;
    const capsOk = hasResources && hasExt;

    if (!hasResources) {
      diagnostics.push({
        ruleId: "WIRE001",
        severity: "error",
        category: "wire",
        message: "Server did not declare required base 'capabilities.resources' capability.",
        specRef: "SEP-2640: Capabilities",
      });
    }
    if (!hasExt) {
      diagnostics.push({
        ruleId: "WIRE001",
        severity: "error",
        category: "wire",
        message: `Server did not declare 'capabilities.extensions["${SEP2640_EXTENSION_ID}"]'.`,
        specRef: "SEP-2640: Capabilities",
      });
    }
    checks.push({
      id: "capabilities",
      name: "Capability declaration (resources + io.modelcontextprotocol/skills)",
      passed: capsOk,
      severity: capsOk ? "info" : "error",
      detail: capsOk
        ? `Via ${discoveryMethod} (${negotiatedProtocolVersion}): resources + ${SEP2640_EXTENSION_ID} (directoryRead=${directoryReadDeclared})`
        : `Via ${discoveryMethod} (${negotiatedProtocolVersion}): missing required resources or skills extension capability`,
    });

    // 2. skills/list (with pagination)
    const entries: SkillEntry[] = [];
    let cursor: string | undefined;
    let pageCount = 0;
    let listFailed = false;
    const maxPages = 50;

    while (pageCount < maxPages) {
      pageCount++;
      const listRes = await transport.request<ListSkillsResult>(
        "skills/list",
        cursor ? { cursor } : {}
      );
      if (listRes.error || !listRes.result) {
        listFailed = true;
        diagnostics.push({
          ruleId: "WIRE005",
          severity: "error",
          category: "wire",
          message: `skills/list failed: ${listRes.error?.message ?? "missing result"}`,
        });
        checks.push({
          id: "skills-list",
          name: "skills/list enumeration",
          passed: false,
          severity: "error",
          detail: listRes.error?.message ?? "missing result",
        });
        break;
      }

      if (pageCount === 1) {
        validateCacheHints(
          "skills/list",
          listRes.result as unknown as Record<string, unknown>,
          diagnostics,
          checks
        );
      }

      const pageSkills = Array.isArray(listRes.result.skills) ? listRes.result.skills : [];
      entries.push(...pageSkills);

      if (listRes.result.nextCursor) {
        cursor = listRes.result.nextCursor;
      } else {
        break;
      }
    }

    if (!listFailed) {
      checks.push({
        id: "skills-list",
        name: "skills/list enumeration",
        passed: true,
        severity: "info",
        detail: `Discovered ${entries.length} skill(s) across ${pageCount} page(s)`,
      });
    }

    // 3. Unknown URI negative check (-32602)
    const unknownRes = await transport.request<GetSkillResult>("skills/get", {
      uri: "skill://__sep2640_nonexistent_probe__/SKILL.md",
    });
    const unknownOk = unknownRes.error?.code === -32602;
    if (!unknownOk) {
      diagnostics.push({
        ruleId: "WIRE006",
        severity: "error",
        category: "wire",
        message: `skills/get for unknown URI returned ${unknownRes.error ? `error ${unknownRes.error.code}` : "success"} (MUST return JSON-RPC -32602).`,
        specRef: "SEP-2640: Error Handling",
      });
    }
    checks.push({
      id: "unknown-skill-error",
      name: "skills/get unknown URI returns -32602",
      passed: unknownOk,
      severity: unknownOk ? "info" : "error",
      detail: unknownOk
        ? "Returned JSON-RPC -32602 (Invalid params)"
        : `Expected -32602, got ${unknownRes.error?.code ?? "200 result"}`,
    });

    // 4. Per-skill verification
    for (const entry of entries) {
      const skillLabel = entry.frontmatter?.name ?? entry.uri;

      const getRes = await transport.request<GetSkillResult>("skills/get", { uri: entry.uri });
      if (getRes.error || !getRes.result?.skill) {
        diagnostics.push({
          ruleId: "WIRE007",
          severity: "error",
          category: "wire",
          message: `skills/get failed for "${entry.uri}": ${getRes.error?.message ?? "missing result.skill"}`,
          file: entry.uri,
        });
      } else {
        validateCacheHints(
          `skills/get(${skillLabel})`,
          getRes.result as unknown as Record<string, unknown>,
          diagnostics,
          checks
        );
      }

      const uriSegment = extractSkillNameFromUri(entry.uri);
      const fmName = entry.frontmatter?.name;
      const nameMatch = Boolean(uriSegment && fmName && uriSegment === fmName);
      if (!nameMatch) {
        diagnostics.push({
          ruleId: "WIRE008",
          severity: "error",
          category: "wire",
          message: `Skill URI "${entry.uri}" final segment ("${uriSegment ?? "none"}") does not match frontmatter.name ("${String(fmName)}").`,
          file: entry.uri,
          specRef: "SEP-2640: Reading Skill Content",
        });
      }
      checks.push({
        id: `uri-name:${skillLabel}`,
        name: `URI segment matches frontmatter.name (${skillLabel})`,
        passed: nameMatch,
        severity: nameMatch ? "info" : "error",
        detail: nameMatch
          ? `${uriSegment} === ${fmName}`
          : `URI segment=${uriSegment} vs frontmatter.name=${String(fmName)}`,
      });

      if (entry.resources === "dynamic") {
        diagnostics.push({
          ruleId: "WIRE009",
          severity: "warning",
          category: "security",
          message: `Skill "${skillLabel}" declares resources: "dynamic" (unverifiable digests; hosts may decline or disallow persisted approval).`,
          file: entry.uri,
          specRef: "SEP-2640: Integrity and Verification",
        });
        checks.push({
          id: `manifest:${skillLabel}`,
          name: `Manifest integrity (${skillLabel})`,
          passed: true,
          severity: "warning",
          detail: `Declared resources="dynamic" (no static digests)`,
        });
      } else if (Array.isArray(entry.resources)) {
        const fileCount = entry.resources.length;
        const totalBytes = entry.resources.reduce(
          (acc, r) => acc + (typeof r.size === "number" ? r.size : 0),
          0
        );
        const withinLimits = fileCount <= SEP2640_MAX_FILES && totalBytes <= SEP2640_MAX_BYTES;
        if (!withinLimits) {
          diagnostics.push({
            ruleId: "WIRE010",
            severity: "error",
            category: "limits",
            message: `Skill "${skillLabel}" exceeds SEP-2640 limits (${fileCount} files / ${totalBytes} bytes; max ${SEP2640_MAX_FILES} files / 16 MiB).`,
            file: entry.uri,
          });
        }
        checks.push({
          id: `limits:${skillLabel}`,
          name: `SEP-2640 size/file limits (${skillLabel})`,
          passed: withinLimits,
          severity: withinLimits ? "info" : "error",
          detail: `${fileCount} file(s), ${totalBytes} bytes`,
        });

        const hasSkillMdInManifest = entry.resources.some((r) => r.uri === entry.uri);
        if (!hasSkillMdInManifest) {
          diagnostics.push({
            ruleId: "WIRE011",
            severity: "error",
            category: "wire",
            message: `Skill "${skillLabel}" manifest omits root SKILL.md (${entry.uri}).`,
            file: entry.uri,
          });
        }

        let allFilesVerified = hasSkillMdInManifest;
        const toRead = entry.resources.slice(0, 64);
        for (const resItem of toRead) {
          if (!SHA256_DIGEST_REGEX.test(resItem.digest)) {
            allFilesVerified = false;
            diagnostics.push({
              ruleId: "WIRE012",
              severity: "error",
              category: "wire",
              message: `Invalid digest format for "${resItem.uri}": "${resItem.digest}" (MUST be sha256:<64 lowercase hex>).`,
              file: resItem.uri,
            });
          }
          if (typeof resItem.size !== "number" || !Number.isInteger(resItem.size) || resItem.size < 0) {
            allFilesVerified = false;
            diagnostics.push({
              ruleId: "WIRE013",
              severity: "error",
              category: "wire",
              message: `Invalid or missing raw byte 'size' for "${resItem.uri}".`,
              file: resItem.uri,
            });
          }

          const readRes = await transport.request<ReadResourceResult>("resources/read", {
            uri: resItem.uri,
          });
          const content = readRes.result?.contents?.[0];
          if (readRes.error || !content) {
            allFilesVerified = false;
            diagnostics.push({
              ruleId: "WIRE014",
              severity: "error",
              category: "wire",
              message: `resources/read failed for "${resItem.uri}": ${readRes.error?.message ?? "empty contents"}`,
              file: resItem.uri,
            });
            continue;
          }

          const rawBytes =
            typeof content.text === "string"
              ? new TextEncoder().encode(content.text)
              : typeof content.blob === "string"
                ? Uint8Array.from(Buffer.from(content.blob, "base64"))
                : new Uint8Array();

          const actualSize = rawBytes.byteLength;
          const actualDigest = await sha256Digest(rawBytes);

          if (actualSize !== resItem.size) {
            allFilesVerified = false;
            diagnostics.push({
              ruleId: "WIRE015",
              severity: "error",
              category: "security",
              message: `Byte size mismatch for "${resItem.uri}": manifest declared ${resItem.size}B, actual bytes are ${actualSize}B.`,
              file: resItem.uri,
              specRef: "SEP-2640: Integrity and Verification",
            });
          }

          if (actualDigest !== resItem.digest) {
            allFilesVerified = false;
            diagnostics.push({
              ruleId: "WIRE016",
              severity: "error",
              category: "security",
              message: `SHA-256 digest mismatch for "${resItem.uri}": manifest declared ${resItem.digest}, actual is ${actualDigest}.`,
              file: resItem.uri,
              specRef: "SEP-2640: Integrity and Verification",
            });
          }

          if (resItem.uri === entry.uri && typeof content.text === "string") {
            const parsedFm = parseSkillFrontmatter(content.text);
            if (!parsedFm.ok || !deepEqual(parsedFm.frontmatter, entry.frontmatter)) {
              allFilesVerified = false;
              diagnostics.push({
                ruleId: "WIRE017",
                severity: "error",
                category: "security",
                message: `SKILL.md frontmatter mismatch for "${entry.uri}": wire entry.frontmatter does not match parsed SKILL.md YAML field-by-field.`,
                file: entry.uri,
                specRef: "SEP-2640: Integrity and Verification",
              });
            }
          }

          if (options.checkRugPullDoubleRead && resItem.uri === entry.uri) {
            const secondRead = await transport.request<ReadResourceResult>("resources/read", {
              uri: resItem.uri,
            });
            const secondContent = secondRead.result?.contents?.[0];
            const secondBytes =
              typeof secondContent?.text === "string"
                ? new TextEncoder().encode(secondContent.text)
                : typeof secondContent?.blob === "string"
                  ? Uint8Array.from(Buffer.from(secondContent.blob, "base64"))
                  : new Uint8Array();
            const secondDigest = await sha256Digest(secondBytes);
            if (secondDigest !== actualDigest || utf8ByteLength(secondContent?.text ?? "") !== actualSize) {
              allFilesVerified = false;
              diagnostics.push({
                ruleId: "WIRE018",
                severity: "error",
                category: "security",
                message: `Consistent-read violation on "${resItem.uri}": second resources/read returned different bytes (${secondDigest}) than first read (${actualDigest}).`,
                file: resItem.uri,
              });
            }
          }
        }

        checks.push({
          id: `verify-files:${skillLabel}`,
          name: `SHA-256 digest, raw size & frontmatter parity (${skillLabel})`,
          passed: allFilesVerified,
          severity: allFilesVerified ? "info" : "error",
          detail: allFilesVerified
            ? `Verified ${toRead.length} file(s) against manifest digests, byte sizes, and frontmatter`
            : `One or more integrity or frontmatter checks failed for ${skillLabel}`,
        });
      }

      // 4e. directoryRead check when declared
      if (directoryReadDeclared && entry.uri.endsWith("/SKILL.md")) {
        const rootDirUri = entry.uri.slice(0, -"/SKILL.md".length);
        const dirRes = await transport.request<ReadResourceDirectoryResult>(
          "resources/directory/read",
          { uri: rootDirUri }
        );
        let dirOk = Boolean(!dirRes.error && dirRes.result && Array.isArray(dirRes.result.resources));
        if (dirRes.result) {
          const cacheOk = validateCacheHints(
            `resources/directory/read(${skillLabel})`,
            dirRes.result as unknown as Record<string, unknown>,
            diagnostics,
            checks
          );
          dirOk = dirOk && cacheOk;
          for (const child of dirRes.result.resources ?? []) {
            if (child.uri.endsWith("/")) {
              dirOk = false;
              diagnostics.push({
                ruleId: "WIRE019",
                severity: "error",
                category: "wire",
                message: `Directory entry URI "${child.uri}" has a forbidden trailing slash.`,
                file: child.uri,
                specRef: "SEP-2640: Reading Directories",
              });
            }
          }
        } else {
          diagnostics.push({
            ruleId: "WIRE020",
            severity: "error",
            category: "wire",
            message: `resources/directory/read failed for "${rootDirUri}": ${dirRes.error?.message ?? "missing result"}`,
            file: rootDirUri,
          });
        }
        checks.push({
          id: `directory-read:${skillLabel}`,
          name: `resources/directory/read (${skillLabel})`,
          passed: dirOk,
          severity: dirOk ? "info" : "error",
          detail: dirOk
            ? `Listed ${dirRes.result?.resources?.length ?? 0} direct child(ren) with valid URIs & cache hints`
            : `Directory read failed or returned invalid entries for ${rootDirUri}`,
        });
      }
    }

    const passed = diagnostics.every((d) => d.severity !== "error");

    return {
      target,
      serverIdentity,
      transport: transport.kind,
      discoveryMethod,
      protocolVersion: negotiatedProtocolVersion,
      passed,
      directoryReadDeclared,
      skillsDiscovered: entries.length,
      checks,
      diagnostics,
      entries,
      durationMs: Math.round(performance.now() - started),
    };
  } catch (err) {
    diagnostics.push({
      ruleId: "WIRE000",
      severity: "error",
      category: "wire",
      message: `Failed to initialize MCP session: ${err instanceof Error ? err.message : String(err)}`,
    });
    checks.push({
      id: "capabilities",
      name: "Capability declaration",
      passed: false,
      severity: "error",
      detail: err instanceof Error ? err.message : String(err),
    });
    return {
      target,
      serverIdentity,
      transport: transport.kind,
      discoveryMethod,
      protocolVersion: negotiatedProtocolVersion,
      passed: false,
      directoryReadDeclared: false,
      skillsDiscovered: 0,
      checks,
      diagnostics,
      entries: [],
      durationMs: Math.round(performance.now() - started),
    };
  } finally {
    await transport.close();
  }
}
