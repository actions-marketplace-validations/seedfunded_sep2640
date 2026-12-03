/**
 * Cross-OS filesystem helpers (macOS, Linux, Windows).
 * Handles Windows drive-letter casing, Windows-reserved filename checks,
 * and portable recursive directory watching with Linux fallback.
 */

import fs from "node:fs";
import path from "node:path";

const WINDOWS_RESERVED_NAME_REGEX = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const WINDOWS_ILLEGAL_CHARS_REGEX = /[<>:"|?*\x00-\x1f]/;

/**
 * Returns true if `target` is equal to `root` or strictly inside `root`.
 * Normalizes casing on Windows so `C:\...` vs `c:\...` never produces false positives.
 */
export function isPathInside(
  root: string,
  target: string,
  platform: NodeJS.Platform = process.platform
): boolean {
  const normRoot = path.resolve(root);
  const normTarget = path.resolve(target);
  if (platform === "win32") {
    const r = normRoot.toLowerCase();
    const t = normTarget.toLowerCase();
    if (t === r) return true;
    const sep = r.endsWith("\\") || r.endsWith("/") ? "" : path.sep;
    return t.startsWith(r + sep);
  }
  const rel = path.relative(normRoot, normTarget);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Validates that a single relative path segment is safe to write on macOS, Linux, and Windows.
 */
export function isSafeFilenameSegment(seg: string): boolean {
  if (!seg || seg === "." || seg === "..") return false;
  if (seg.includes("/") || seg.includes("\\") || seg.includes("\0")) return false;
  if (WINDOWS_ILLEGAL_CHARS_REGEX.test(seg)) return false;
  if (WINDOWS_RESERVED_NAME_REGEX.test(seg)) return false;
  if (seg.endsWith(" ") || seg.endsWith(".")) return false;
  return true;
}

/**
 * Watches a directory recursively across macOS, Windows, and Linux.
 * Falls back to watching root + subdirectories individually on platforms where
 * `fs.watch(..., { recursive: true })` is unavailable (e.g. older Linux/Node 20 kernels).
 */
export function watchDirectoryRecursive(
  rootDir: string,
  onChange: () => void
): { close: () => void } {
  const resolved = path.resolve(rootDir);
  try {
    const watcher = fs.watch(resolved, { recursive: true }, onChange);
    return { close: () => watcher.close() };
  } catch {
    const watchers: fs.FSWatcher[] = [];
    const addDir = (dir: string) => {
      try {
        watchers.push(fs.watch(dir, onChange));
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          if (entry.isDirectory() && !entry.name.startsWith(".") && entry.name !== "node_modules") {
            addDir(path.join(dir, entry.name));
          }
        }
      } catch {
        // Ignore unreadable subdirectories
      }
    };
    addDir(resolved);
    return {
      close: () => {
        for (const w of watchers) {
          try {
            w.close();
          } catch {
            // ignore
          }
        }
      },
    };
  }
}
