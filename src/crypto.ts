/**
 * Zero-dependency Web Crypto SHA-256 hashing and canonical JSON comparison.
 * Runs identically in Node 20+, Bun, Deno, Cloudflare Workers, and Edge runtimes.
 */

const textEncoder = new TextEncoder();

export const SHA256_DIGEST_REGEX = /^sha256:[0-9a-f]{64}$/;

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const hashBuffer = await globalThis.crypto.subtle.digest("SHA-256", copy);
  const hashBytes = new Uint8Array(hashBuffer);
  let hex = "";
  for (let i = 0; i < hashBytes.length; i++) {
    hex += hashBytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export async function sha256Digest(input: Uint8Array | string): Promise<string> {
  const bytes = typeof input === "string" ? textEncoder.encode(input) : input;
  return `sha256:${await sha256Hex(bytes)}`;
}

export function utf8ByteLength(text: string): number {
  return textEncoder.encode(text).byteLength;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs: string[] = [];
  for (const key of keys) {
    if (obj[key] !== undefined) {
      pairs.push(`${JSON.stringify(key)}:${canonicalJson(obj[key])}`);
    }
  }
  return `{${pairs.join(",")}}`;
}

export async function canonicalObjectDigest(obj: unknown): Promise<string> {
  return sha256Digest(canonicalJson(obj));
}

export function deepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) {
      return false;
    }
    for (let i = 0; i < a.length; i++) {
      if (!deepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  if (typeof a === "object" && typeof b === "object") {
    const aObj = a as Record<string, unknown>;
    const bObj = b as Record<string, unknown>;
    const aKeys = Object.keys(aObj).filter((k) => aObj[k] !== undefined);
    const bKeys = Object.keys(bObj).filter((k) => bObj[k] !== undefined);
    if (aKeys.length !== bKeys.length) return false;
    for (const key of aKeys) {
      if (!Object.prototype.hasOwnProperty.call(bObj, key)) return false;
      if (!deepEqual(aObj[key], bObj[key])) return false;
    }
    return true;
  }
  return false;
}
