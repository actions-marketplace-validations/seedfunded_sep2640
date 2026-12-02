/**
 * SEP-2640 wire manifest builder and directory tree generator.
 * Compiles any local Agent Skill directory (or parent directory of skills)
 * into spec-compliant SkillEntry objects with exact raw byte sizes,
 * sha256:{64-hex} digests, verbatim frontmatter, and directoryRead listings.
 */

import fs from "node:fs";
import path from "node:path";
import { sha256Digest } from "./crypto.js";
import { parseSkillFrontmatter } from "./frontmatter.js";
import type {
  CacheScope,
  DirectoryEntry,
  ListSkillsResult,
  SkillEntry,
  SkillResource,
} from "./types.js";

const IGNORED_NAMES = new Set([
  ".DS_Store",
  "Thumbs.db",
  ".git",
  "node_modules",
]);

export function inferMimeType(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  switch (ext) {
    case ".md":
    case ".mdx":
      return "text/markdown";
    case ".json":
      return "application/json";
    case ".yaml":
    case ".yml":
      return "application/yaml";
    case ".ts":
    case ".mts":
    case ".cts":
      return "text/typescript";
    case ".js":
    case ".mjs":
    case ".cjs":
      return "text/javascript";
    case ".py":
      return "text/x-python";
    case ".sh":
    case ".bash":
      return "text/x-shellscript";
    case ".txt":
      return "text/plain";
    case ".html":
    case ".htm":
      return "text/html";
    case ".css":
      return "text/css";
    case ".svg":
      return "image/svg+xml";
    case ".png":
      return "image/png";
    case ".jpg":
    case ".jpeg":
      return "image/jpeg";
    case ".webp":
      return "image/webp";
    case ".pdf":
      return "application/pdf";
    case ".csv":
      return "text/csv";
    default:
      return "application/octet-stream";
  }
}

export interface BuildManifestOptions {
  scheme?: string;
  uriPrefix?: string;
  ttlMs?: number;
  cacheScope?: CacheScope;
  includeHidden?: boolean;
}

export interface CompiledSkillBundle {
  skillDir: string;
  entry: SkillEntry;
  files: Map<string, { absPath: string; bytes: Uint8Array; mimeType: string }>;
  directories: Map<string, DirectoryEntry[]>;
}

function toPosix(p: string): string {
  return p.split(path.sep).join("/");
}

function encodeUriPath(posixRel: string): string {
  return posixRel
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
}

export function discoverSkillDirectories(rootPath: string): string[] {
  const resolved = path.resolve(rootPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Path does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if (!stat.isDirectory()) {
    throw new Error(`Expected a directory: ${resolved}`);
  }
  if (fs.existsSync(path.join(resolved, "SKILL.md"))) {
    return [resolved];
  }
  const found: string[] = [];
  for (const entry of fs.readdirSync(resolved, { withFileTypes: true })) {
    if (!entry.isDirectory() || IGNORED_NAMES.has(entry.name)) continue;
    const candidate = path.join(resolved, entry.name);
    if (fs.existsSync(path.join(candidate, "SKILL.md"))) {
      found.push(candidate);
    }
  }
  return found.sort();
}

export async function buildSkillBundle(
  skillDir: string,
  options: BuildManifestOptions = {}
): Promise<CompiledSkillBundle> {
  const resolvedRoot = fs.realpathSync(path.resolve(skillDir));
  const skillMdPath = path.join(resolvedRoot, "SKILL.md");
  if (!fs.existsSync(skillMdPath)) {
    throw new Error(`Missing required SKILL.md in ${resolvedRoot}`);
  }

  const skillMdText = fs.readFileSync(skillMdPath, "utf8");
  const parsed = parseSkillFrontmatter(skillMdText);
  if (!parsed.ok) {
    throw new Error(`Invalid SKILL.md frontmatter in ${resolvedRoot}: ${parsed.error}`);
  }

  const dirName = path.basename(resolvedRoot);
  const skillName =
    typeof parsed.frontmatter.name === "string" && parsed.frontmatter.name.length > 0
      ? parsed.frontmatter.name
      : dirName;

  const scheme = options.scheme ?? "skill";
  const prefix = options.uriPrefix ? `${options.uriPrefix.replace(/^\/+|\/+$/g, "")}/` : "";
  const rootUri = `${scheme}://${prefix}${encodeURIComponent(skillName)}`;

  const resources: SkillResource[] = [];
  const files = new Map<string, { absPath: string; bytes: Uint8Array; mimeType: string }>();
  const directories = new Map<string, DirectoryEntry[]>();

  async function walk(currentDir: string, relDir: string): Promise<void> {
    const dirUri = relDir ? `${rootUri}/${encodeUriPath(relDir)}` : rootUri;
    const directChildren: DirectoryEntry[] = [];
    const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    );

    for (const dirent of entries) {
      if (IGNORED_NAMES.has(dirent.name)) continue;
      if (!options.includeHidden && dirent.name.startsWith(".")) continue;

      const absPath = path.join(currentDir, dirent.name);
      const realPath = fs.realpathSync(absPath);
      if (
        realPath !== resolvedRoot &&
        !realPath.startsWith(resolvedRoot + path.sep)
      ) {
        throw new Error(
          `Symlink escapes skill root: ${absPath} -> ${realPath}`
        );
      }

      const relPath = relDir ? `${relDir}/${dirent.name}` : dirent.name;
      const posixRel = toPosix(relPath);
      const entryUri = `${rootUri}/${encodeUriPath(posixRel)}`;

      const stat = fs.statSync(realPath);
      if (stat.isDirectory()) {
        directChildren.push({
          uri: entryUri,
          name: dirent.name,
          mimeType: "inode/directory",
        });
        await walk(realPath, posixRel);
      } else if (stat.isFile()) {
        const buf = fs.readFileSync(realPath);
        const bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
        const digest = await sha256Digest(bytes);
        const mimeType = inferMimeType(realPath);
        resources.push({
          uri: entryUri,
          digest,
          size: bytes.byteLength,
        });
        files.set(entryUri, { absPath: realPath, bytes, mimeType });
        directChildren.push({
          uri: entryUri,
          name: dirent.name,
          mimeType,
        });
      }
    }

    directories.set(dirUri, directChildren);
  }

  await walk(resolvedRoot, "");

  // Ensure SKILL.md is listed first, then remaining files deterministically sorted by URI
  resources.sort((a, b) => {
    const aIsSkill = a.uri === `${rootUri}/SKILL.md`;
    const bIsSkill = b.uri === `${rootUri}/SKILL.md`;
    if (aIsSkill && !bIsSkill) return -1;
    if (!aIsSkill && bIsSkill) return 1;
    return a.uri.localeCompare(b.uri);
  });

  const entry: SkillEntry = {
    uri: `${rootUri}/SKILL.md`,
    frontmatter: parsed.frontmatter,
    resources,
  };

  return {
    skillDir: resolvedRoot,
    entry,
    files,
    directories,
  };
}

export async function buildListSkillsManifest(
  targetDir: string,
  options: BuildManifestOptions = {}
): Promise<ListSkillsResult> {
  const dirs = discoverSkillDirectories(targetDir);
  const skills: SkillEntry[] = [];
  for (const dir of dirs) {
    const bundle = await buildSkillBundle(dir, options);
    skills.push(bundle.entry);
  }
  return {
    resultType: "complete",
    skills,
    ttlMs: options.ttlMs ?? 300_000,
    cacheScope: options.cacheScope ?? "public",
  };
}
