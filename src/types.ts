/**
 * Canonical types for SEP-2640 (io.modelcontextprotocol/skills),
 * Agent Skills specification, anti-rug-pull lockfiles, dual-era HTTP/stdio
 * wire probing, adversarial chaos testing, verified pull, org policy gates,
 * and CI diagnostics.
 */

export const SEP2640_CLI_VERSION = "1.6.0";
export const SEP2640_EXTENSION_ID = "io.modelcontextprotocol/skills";
export const SEP2640_PROTOCOL_REVISION = "2026-07-28";
export const SEP2640_LEGACY_PROTOCOL_REVISION = "2025-11-25";
export const SEP2640_MAX_FILES = 512;
export const SEP2640_MAX_BYTES = 16 * 1024 * 1024; // 16 MiB
export const AGENT_SKILL_MAX_NAME_LENGTH = 64;
export const AGENT_SKILL_MAX_DESCRIPTION_LENGTH = 1024;
export const AGENT_SKILL_MAX_COMPATIBILITY_LENGTH = 500;
export const AGENT_SKILL_RECOMMENDED_MAX_LINES = 500;
export const AGENT_SKILL_RECOMMENDED_MAX_BODY_TOKENS = 5000;
export const AGENT_SKILL_RECOMMENDED_MAX_META_TOKENS = 150;

export type DiagnosticSeverity = "error" | "warning" | "info";

export type DiagnosticCategory =
  | "frontmatter"
  | "spec"
  | "limits"
  | "budget"
  | "links"
  | "security"
  | "wire"
  | "lockfile"
  | "policy"
  | "fleet";

export interface Diagnostic {
  ruleId: string;
  severity: DiagnosticSeverity;
  category: DiagnosticCategory;
  message: string;
  file?: string;
  line?: number;
  column?: number;
  hint?: string;
  specRef?: string;
}

export type CacheScope = "public" | "private" | "none" | (string & {});

export interface SkillFrontmatter {
  name?: string;
  description?: string;
  license?: string;
  compatibility?: string;
  metadata?: Record<string, string>;
  "allowed-tools"?: string;
  [key: string]: unknown;
}

export interface SkillResource {
  uri: string;
  digest: string; // sha256:<64 lowercase hex>
  size: number;   // exact raw byte length
}

export interface SkillEntry {
  uri: string;
  frontmatter: SkillFrontmatter;
  resources: SkillResource[] | "dynamic";
}

export interface ListSkillsResult {
  resultType: "complete" | (string & {});
  skills: SkillEntry[];
  ttlMs: number;
  cacheScope: CacheScope;
  nextCursor?: string;
}

export interface GetSkillResult {
  resultType: "complete" | (string & {});
  skill: SkillEntry;
  ttlMs: number;
  cacheScope: CacheScope;
}

export interface ResourceContent {
  uri: string;
  mimeType?: string;
  text?: string;
  blob?: string;
}

export interface ReadResourceResult {
  resultType: "complete" | (string & {});
  contents: ResourceContent[];
  ttlMs?: number;
  cacheScope?: CacheScope;
}

export interface DirectoryEntry {
  uri: string;
  name: string;
  mimeType?: string;
}

export interface ReadResourceDirectoryResult {
  resultType: "complete" | (string & {});
  resources: DirectoryEntry[];
  ttlMs: number;
  cacheScope: CacheScope;
  nextCursor?: string;
}

export interface SkillMetrics {
  fileCount: number;
  totalBytes: number;
  skillMdLines: number;
  estimatedMetadataTokens: number;
  estimatedBodyTokens: number;
  referencedFiles: string[];
  orphanFiles: string[];
}

export interface LintSkillReport {
  skillDir: string;
  skillName: string;
  valid: boolean;
  errorCount: number;
  warningCount: number;
  infoCount: number;
  diagnostics: Diagnostic[];
  metrics: SkillMetrics;
  frontmatter?: SkillFrontmatter;
}

export interface LintBatchReport {
  target: string;
  valid: boolean;
  skillsChecked: number;
  errorCount: number;
  warningCount: number;
  infoCount: number;
  skills: LintSkillReport[];
}

export interface LockfileResourceEntry {
  uri: string;
  digest: string;
  size: number;
}

export interface LockfileSkillRecord {
  serverIdentity: string;
  uri: string;
  name: string;
  resourcesMode: "manifest" | "dynamic";
  frontmatterHash: string;
  allowedTools: string[];
  resources: LockfileResourceEntry[];
  pinnedAt: string;
}

export interface SkillsLockfile {
  lockfileVersion: 1;
  spec: "io.modelcontextprotocol/skills";
  protocolRevision: string;
  generatedAt: string;
  skills: Record<string, LockfileSkillRecord>; // key: `${serverIdentity}::${uri}`
}

export interface LockfileDriftItem {
  key: string;
  serverIdentity: string;
  uri: string;
  kind:
    | "skill-added"
    | "skill-removed"
    | "dynamic-downgrade"
    | "frontmatter-changed"
    | "allowed-tools-expanded"
    | "allowed-tools-changed"
    | "file-added"
    | "file-removed"
    | "file-modified";
  severity: DiagnosticSeverity;
  detail: string;
  fileUri?: string;
  expectedDigest?: string;
  actualDigest?: string;
  expectedSize?: number;
  actualSize?: number;
  addedTools?: string[];
  removedTools?: string[];
}

export interface LockfileDiffReport {
  clean: boolean;
  hasSecurityEscalation: boolean;
  drifts: LockfileDriftItem[];
  diagnostics: Diagnostic[];
}

export type ChaosFaultMode =
  | "none"
  | "digest-mismatch"
  | "size-lie"
  | "frontmatter-spoof"
  | "name-uri-mismatch"
  | "missing-cache-hints"
  | "dynamic-resources"
  | "limit-exceeded"
  | "nested-skill-bait"
  | "bad-directory-uri"
  | "rug-pull-on-second-read";

export interface ProbeCheck {
  id: string;
  name: string;
  passed: boolean;
  severity: DiagnosticSeverity;
  detail: string;
}

export interface ProbeReport {
  target: string;
  serverIdentity: string;
  transport: "http" | "stdio";
  discoveryMethod?: "server/discover" | "initialize";
  protocolVersion?: string;
  passed: boolean;
  directoryReadDeclared: boolean;
  skillsDiscovered: number;
  checks: ProbeCheck[];
  diagnostics: Diagnostic[];
  entries: SkillEntry[];
  durationMs: number;
}

export interface ScaffoldOptions {
  name: string;
  targetDir: string;
  template?: "workflow" | "api-guide" | "code-review";
  description?: string;
  license?: string;
  withMcpServerSnippet?: boolean;
  overwrite?: boolean;
}

export interface ScaffoldResult {
  skillDir: string;
  filesCreated: string[];
}

export interface Sep2640Policy {
  allowDynamic?: boolean;
  denyAllowedTools?: string[];
  maxFiles?: number;
  maxBytes?: number;
  maxBodyTokens?: number;
  maxMetadataTokens?: number;
  allowNestedSkills?: boolean;
  allowCrossServerUris?: boolean;
  requireDirectoryRead?: boolean;
  requireLicense?: boolean;
}

export interface PolicyEvaluationReport {
  passed: boolean;
  diagnostics: Diagnostic[];
}

export interface PulledSkillSummary {
  name: string;
  uri: string;
  dir: string;
  filesWritten: number;
  bytesWritten: number;
}

export interface PullSkillsReport {
  target: string;
  serverIdentity: string;
  outDir: string;
  passed: boolean;
  skillsPulled: PulledSkillSummary[];
  diagnostics: Diagnostic[];
  lintReport?: LintBatchReport;
}
