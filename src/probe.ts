/**
 * Live SEP-2640 MCP Wire Prober, Conformance Suite & In-Flight Security Scanner.
 * Supports BOTH Streamable HTTP and Stdio transports, auto-negotiates MCP
 * 2026-07-28 stateless (`server/discover`) with 2025-11-25 (`initialize`) fallback,
 * enforces deep SEP-2640 conformance checks (skills/list vs skills/get parity,
 * duplicate URIs, unknown resource -32602, directoryRead negative & recursion
 * checks, SKILL.md text/markdown MIME), and runs zero-disk static security +
 * token-budget scanning directly on fetched wire bytes.
 */

import { deepEqual, SHA256_DIGEST_REGEX, sha256Digest, utf8ByteLength } from "./crypto.js";
import { parseSkillFrontmatter } from "./frontmatter.js";
import { scanRemoteSkillInMemory } from "./security.js";
import {
  createHttpTransport,
  createStdioTransport,
  HttpTransportError,
  type JsonRpcResponse,
  type McpTransport,
} from "./transport.js";
import {
  SEP2640_CLI_VERSION,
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
  stdioArgs?: string[];
  stdioEnv?: Record<string, string | undefined>;
  stdioCwd?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  maxFilesToVerify?: number;
  checkRugPullDoubleRead?: boolean;
  skipContentSecurityScan?: boolean;
  serverIdentity?: string;
}

function extractSkillNameFromUri(uri: string): string | null {
  if (!uri.endsWith("/SKILL.md")) return null;
  const withoutFile = uri.slice(0, -"/SKILL.md".length);
  const lastSlash = withoutFile.lastIndexOf("/");
  if (lastSlash === -1) return null;
  const rawSeg = withoutFile.slice(lastSlash + 1);
  if (!rawSeg) return null;
  try {
    return decodeURIComponent(rawSeg);
  } catch {
    return rawSeg;
  }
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
        args: options.stdioArgs,
        env: options.stdioEnv,
        cwd: options.stdioCwd,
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
        clientInfo: { name: "sep2640-probe", version: SEP2640_CLI_VERSION },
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

    // 2. skills/list (with pagination & duplicate URI detection)
    const entries: SkillEntry[] = [];
    const seenSkillUris = new Set<string>();
    const seenCursors = new Set<string>();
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
      for (const s of pageSkills) {
        if (seenSkillUris.has(s.uri)) {
          diagnostics.push({
            ruleId: "WIRE022",
            severity: "error",
            category: "wire",
            message: `Duplicate skill URI "${s.uri}" returned by skills/list.`,
            file: s.uri,
          });
        } else {
          seenSkillUris.add(s.uri);
          entries.push(s);
        }
      }

      if (listRes.result.nextCursor) {
        if (seenCursors.has(listRes.result.nextCursor)) {
          diagnostics.push({
            ruleId: "WIRE022",
            severity: "error",
            category: "wire",
            message: `skills/list returned repeated pagination cursor "${listRes.result.nextCursor}" (infinite loop).`,
          });
          break;
        }
        seenCursors.add(listRes.result.nextCursor);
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

    // 3. Unknown URI negative checks (-32602 for skills/get AND resources/read)
    const unknownUri = "skill://__sep2640_nonexistent_probe__/SKILL.md";
    const unknownGetRes = await transport.request<GetSkillResult>("skills/get", { uri: unknownUri });
    const unknownGetOk = unknownGetRes.error?.code === -32602;
    if (!unknownGetOk) {
      diagnostics.push({
        ruleId: "WIRE006",
        severity: "error",
        category: "wire",
        message: `skills/get for unknown URI returned ${unknownGetRes.error ? `error ${unknownGetRes.error.code}` : "success"} (MUST return JSON-RPC -32602).`,
        specRef: "SEP-2640: Error Handling",
      });
    }
    checks.push({
      id: "unknown-skill-error",
      name: "skills/get unknown URI returns -32602",
      passed: unknownGetOk,
      severity: unknownGetOk ? "info" : "error",
      detail: unknownGetOk
        ? "Returned JSON-RPC -32602 (Invalid params)"
        : `Expected -32602, got ${unknownGetRes.error?.code ?? "200 result"}`,
    });

    const unknownReadRes = await transport.request<ReadResourceResult>("resources/read", {
      uri: unknownUri,
    });
    const unknownReadOk = unknownReadRes.error?.code === -32602;
    if (!unknownReadOk) {
      diagnostics.push({
        ruleId: "WIRE023",
        severity: "error",
        category: "wire",
        message: `resources/read for unknown URI returned ${unknownReadRes.error ? `error ${unknownReadRes.error.code}` : "success"} (MUST return JSON-RPC -32602).`,
        specRef: "SEP-2640: Error Handling",
      });
    }
    checks.push({
      id: "unknown-resource-error",
      name: "resources/read unknown URI returns -32602",
      passed: unknownReadOk,
      severity: unknownReadOk ? "info" : "error",
      detail: unknownReadOk
        ? "Returned JSON-RPC -32602 (Invalid params)"
        : `Expected -32602, got ${unknownReadRes.error?.code ?? "200 result"}`,
    });

    // 4. Per-skill verification
    for (const entry of entries) {
      const skillLabel = entry.frontmatter?.name ?? entry.uri;

      // 4a. skills/get + parity with skills/list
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
        const entryParity = deepEqual(getRes.result.skill, entry);
        if (!entryParity) {
          diagnostics.push({
            ruleId: "WIRE021",
            severity: "error",
            category: "wire",
            message: `skills/get("${entry.uri}") returned a different skill entry than skills/list.`,
            file: entry.uri,
            specRef: "SEP-2640: Getting a Skill",
          });
        }
        checks.push({
          id: `list-get-parity:${skillLabel}`,
          name: `skills/list & skills/get entry parity (${skillLabel})`,
          passed: entryParity,
          severity: entryParity ? "info" : "error",
          detail: entryParity
            ? "skills/get matches skills/list entry verbatim"
            : "Mismatch between skills/list and skills/get entry",
        });
      }

      // 4b. URI final segment === frontmatter.name + required non-empty frontmatter.description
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

      const fmDesc = entry.frontmatter?.description;
      if (typeof fmDesc !== "string" || fmDesc.trim() === "") {
        diagnostics.push({
          ruleId: "WIRE029",
          severity: "error",
          category: "wire",
          message: `Skill "${skillLabel}" wire frontmatter is missing required non-empty 'description' string.`,
          file: entry.uri,
          specRef: "SEP-2640: Skill Schema",
        });
      }

      let fetchedSkillMdText: string | undefined;
      const fetchedSupportingTexts: Array<{ uri: string; text: string }> = [];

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
        const verifyLimit = options.maxFilesToVerify ?? SEP2640_MAX_FILES;
        const toRead = entry.resources.slice(0, verifyLimit);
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

          if (resItem.uri === entry.uri && content.mimeType && content.mimeType !== "text/markdown") {
            diagnostics.push({
              ruleId: "WIRE028",
              severity: "warning",
              category: "wire",
              message: `SKILL.md returned mimeType="${content.mimeType}" (SHOULD be "text/markdown").`,
              file: resItem.uri,
              specRef: "SEP-2640: Resource Metadata",
            });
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

          if (resItem.uri === entry.uri) {
            const skillText =
              typeof content.text === "string"
                ? content.text
                : typeof content.blob === "string"
                  ? new TextDecoder().decode(rawBytes)
                  : undefined;
            if (skillText !== undefined) {
              fetchedSkillMdText = skillText;
              const parsedFm = parseSkillFrontmatter(skillText);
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
          } else if (typeof content.text === "string") {
            fetchedSupportingTexts.push({ uri: resItem.uri, text: content.text });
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
            if (secondDigest !== actualDigest || secondBytes.byteLength !== actualSize) {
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

      // 4d. In-flight zero-disk security & token-budget scan on fetched wire content
      if (!options.skipContentSecurityScan) {
        const secDiags = scanRemoteSkillInMemory(entry, fetchedSkillMdText, fetchedSupportingTexts);
        diagnostics.push(...secDiags);
        const secErrors = secDiags.filter((d) => d.severity === "error").length;
        checks.push({
          id: `remote-security:${skillLabel}`,
          name: `In-flight content security scan (${skillLabel})`,
          passed: secErrors === 0,
          severity: secErrors === 0 ? "info" : "error",
          detail:
            secDiags.length === 0
              ? "No hidden Unicode, broad allowed-tools, cross-server URIs, or nested SKILL.md issues"
              : `${secErrors} error(s), ${secDiags.length - secErrors} warning(s)`,
        });
      }

      // 4e. directoryRead conformance & negative edge-case checks when declared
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

          // Descend into first inode/directory child to verify nested directory reading
          const firstSubdir = (dirRes.result.resources ?? []).find(
            (c) => c.mimeType === "inode/directory" && !c.uri.endsWith("/")
          );
          if (firstSubdir) {
            const subRes = await transport.request<ReadResourceDirectoryResult>(
              "resources/directory/read",
              { uri: firstSubdir.uri }
            );
            if (subRes.error || !subRes.result || !Array.isArray(subRes.result.resources)) {
              dirOk = false;
              diagnostics.push({
                ruleId: "WIRE027",
                severity: "error",
                category: "wire",
                message: `resources/directory/read failed on child directory "${firstSubdir.uri}": ${subRes.error?.message ?? "missing resources"}`,
                file: firstSubdir.uri,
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

        // Negative directoryRead checks: trailing slash, file URI, invalid cursor -> all MUST return -32602
        const slashRes = await transport.request<ReadResourceDirectoryResult>(
          "resources/directory/read",
          { uri: `${rootDirUri}/` }
        );
        if (slashRes.error?.code !== -32602) {
          dirOk = false;
          diagnostics.push({
            ruleId: "WIRE024",
            severity: "error",
            category: "wire",
            message: `resources/directory/read with trailing slash ("${rootDirUri}/") MUST return -32602 (got ${slashRes.error?.code ?? "success"}).`,
            file: `${rootDirUri}/`,
            specRef: "SEP-2640: Reading Directories",
          });
        }

        const fileUriRes = await transport.request<ReadResourceDirectoryResult>(
          "resources/directory/read",
          { uri: entry.uri }
        );
        if (fileUriRes.error?.code !== -32602) {
          dirOk = false;
          diagnostics.push({
            ruleId: "WIRE025",
            severity: "error",
            category: "wire",
            message: `resources/directory/read on non-directory file URI ("${entry.uri}") MUST return -32602 (got ${fileUriRes.error?.code ?? "success"}).`,
            file: entry.uri,
            specRef: "SEP-2640: Reading Directories",
          });
        }

        const badCursorRes = await transport.request<ReadResourceDirectoryResult>(
          "resources/directory/read",
          { uri: rootDirUri, cursor: "__sep2640_invalid_cursor__" }
        );
        if (badCursorRes.error?.code !== -32602) {
          diagnostics.push({
            ruleId: "WIRE026",
            severity: "warning",
            category: "wire",
            message: `resources/directory/read with invalid cursor did not return -32602 (got ${badCursorRes.error?.code ?? "success"}).`,
            file: rootDirUri,
            specRef: "SEP-2640: Reading Directories",
          });
        }

        checks.push({
          id: `directory-read:${skillLabel}`,
          name: `resources/directory/read & negative edge cases (${skillLabel})`,
          passed: dirOk,
          severity: dirOk ? "info" : "error",
          detail: dirOk
            ? `Listed ${dirRes.result?.resources?.length ?? 0} direct child(ren), verified subdirectory descent and -32602 on trailing-slash/file URIs`
            : `Directory read failed conformance or negative URI checks for ${rootDirUri}`,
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
    let hint: string | undefined;
    if (err instanceof HttpTransportError) {
      if (err.status === 401 || err.status === 403) {
        hint = err.wwwAuthenticate
          ? `Server returned HTTP ${err.status} (WWW-Authenticate: ${err.wwwAuthenticate}). Pass credentials via --header "Authorization: Bearer <token>" or configure OAuth.`
          : `Server returned HTTP ${err.status}. Pass an API key or bearer token via --header "Authorization: Bearer <token>".`;
      } else if (err.status === 404) {
        hint = "Endpoint returned 404 Not Found. Verify the MCP Streamable HTTP path (often ends in /mcp).";
      } else if (err.status === 405) {
        hint = "Endpoint returned 405 Method Not Allowed for POST. Confirm the URL supports MCP Streamable HTTP POST requests.";
      }
    }
    diagnostics.push({
      ruleId: "WIRE000",
      severity: "error",
      category: "wire",
      message: `Failed to initialize MCP session: ${err instanceof Error ? err.message : String(err)}`,
      hint,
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
