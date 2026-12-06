/**
 * Zero-dependency MCP JSON-RPC 2.0 Transport Layer.
 * Supports:
 *  - Streamable HTTP (MCP 2026-07-28 stateless _meta + headers & 2025-11-25 stateful fallback)
 *  - Stdio NDJSON (local Claude Code / desktop MCP servers via child_process)
 */

import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import readline from "node:readline";
import { SEP2640_CLI_VERSION, SEP2640_EXTENSION_ID, SEP2640_PROTOCOL_REVISION } from "./types.js";

export interface JsonRpcResponse<T = unknown> {
  jsonrpc: string;
  id: number | string | null;
  result?: T;
  error?: { code: number; message: string; data?: unknown };
}

export class HttpTransportError extends Error {
  readonly status: number;
  readonly statusText: string;
  readonly method: string;
  readonly wwwAuthenticate?: string;
  readonly bodySnippet?: string;

  constructor(params: {
    status: number;
    statusText: string;
    method: string;
    wwwAuthenticate?: string;
    bodySnippet?: string;
  }) {
    super(`HTTP ${params.status} ${params.statusText} from ${params.method}`);
    this.name = "HttpTransportError";
    this.status = params.status;
    this.statusText = params.statusText;
    this.method = params.method;
    this.wwwAuthenticate = params.wwwAuthenticate;
    this.bodySnippet = params.bodySnippet;
  }
}

export interface McpTransport {
  readonly kind: "http" | "stdio";
  setProtocolMode(mode: "2026-07-28" | "2025-11-25", negotiatedVersion?: string): void;
  request<T>(method: string, params?: Record<string, unknown>): Promise<JsonRpcResponse<T>>;
  notify(method: string, params?: Record<string, unknown>): Promise<void>;
  close(): Promise<void>;
}

const CLIENT_INFO = { name: "sep2640", version: SEP2640_CLI_VERSION };
const CLIENT_CAPABILITIES = {
  extensions: {
    [SEP2640_EXTENSION_ID]: {},
  },
};

function attachStatelessMeta(
  params: Record<string, unknown>,
  protocolVersion: string
): Record<string, unknown> {
  const existingMeta =
    params._meta && typeof params._meta === "object"
      ? (params._meta as Record<string, unknown>)
      : {};
  return {
    ...params,
    _meta: {
      ...existingMeta,
      "io.modelcontextprotocol/protocolVersion": protocolVersion,
      "io.modelcontextprotocol/clientInfo": CLIENT_INFO,
      "io.modelcontextprotocol/clientCapabilities": CLIENT_CAPABILITIES,
    },
  };
}

export function createHttpTransport(options: {
  url: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
}): McpTransport {
  const timeoutMs = options.timeoutMs ?? 10_000;
  let reqId = 1;
  let sessionId: string | undefined;
  let mode: "2026-07-28" | "2025-11-25" = "2026-07-28";
  let protocolVersion = SEP2640_PROTOCOL_REVISION;

  async function sendRpc<T>(
    method: string,
    params: Record<string, unknown> = {},
    isNotification = false
  ): Promise<JsonRpcResponse<T>> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers: Record<string, string> = {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...options.headers,
      };
      if (sessionId) headers["mcp-session-id"] = sessionId;
      if (mode === "2026-07-28") {
        headers["mcp-protocol-version"] = protocolVersion;
        headers["mcp-method"] = method;
        if (method === "resources/read" && typeof params.uri === "string") {
          headers["mcp-name"] = params.uri;
        }
      } else if (protocolVersion) {
        headers["mcp-protocol-version"] = protocolVersion;
      }

      const wireParams =
        mode === "2026-07-28" && !isNotification
          ? attachStatelessMeta(params, protocolVersion)
          : params;

      const payload: Record<string, unknown> = {
        jsonrpc: "2.0",
        method,
        params: wireParams,
      };
      if (!isNotification) {
        payload.id = reqId++;
      }

      const res = await fetch(options.url, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      const sid = res.headers.get("mcp-session-id");
      if (sid) sessionId = sid;

      if (isNotification) {
        return { jsonrpc: "2.0", id: null };
      }

      if (!res.ok) {
        const errBody = await res.text().catch(() => "");
        throw new HttpTransportError({
          status: res.status,
          statusText: res.statusText,
          method,
          wwwAuthenticate: res.headers.get("www-authenticate") ?? undefined,
          bodySnippet: errBody.trim().slice(0, 240) || undefined,
        });
      }

      const contentType = res.headers.get("content-type") ?? "";
      const rawText = await res.text();
      if (contentType.includes("text/event-stream")) {
        const events = rawText
          .split(/\r?\n\r?\n/)
          .map((block) =>
            block
              .split(/\r?\n/)
              .filter((l) => l.startsWith("data:"))
              .map((l) => l.slice(5).trimStart())
              .join("\n")
              .trim()
          )
          .filter(Boolean);
        for (let idx = events.length - 1; idx >= 0; idx--) {
          try {
            const parsed = JSON.parse(events[idx]!) as JsonRpcResponse<T>;
            if (parsed.id === payload.id || idx === events.length - 1) {
              return parsed;
            }
          } catch {
            // Ignore non-JSON SSE keepalive/comment frames
          }
        }
        throw new Error(`Empty or invalid SSE response for ${method}`);
      }
      return JSON.parse(rawText) as JsonRpcResponse<T>;
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    kind: "http",
    setProtocolMode(nextMode, negotiatedVersion) {
      mode = nextMode;
      if (negotiatedVersion) protocolVersion = negotiatedVersion;
    },
    request<T>(method: string, params: Record<string, unknown> = {}) {
      return sendRpc<T>(method, params, false);
    },
    async notify(method: string, params: Record<string, unknown> = {}) {
      await sendRpc(method, params, true).catch(() => undefined);
    },
    async close() {
      // HTTP transport is stateless per call
    },
  };
}

export function splitCommandArgs(command: string): string[] {
  const args: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        args.push(current);
        current = "";
      }
    } else {
      current += ch;
    }
  }
  if (current.length > 0) args.push(current);
  return args;
}

export function createStdioTransport(options: {
  command: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string | undefined>;
  timeoutMs?: number;
}): McpTransport {
  const timeoutMs = options.timeoutMs ?? 10_000;
  let exe: string;
  let args: string[];
  if (options.args) {
    exe = options.command.trim();
    args = options.args;
  } else {
    const tokens = splitCommandArgs(options.command);
    if (tokens.length === 0) {
      throw new Error("Empty stdio command");
    }
    exe = tokens[0]!;
    args = tokens.slice(1);
  }
  if (!exe) {
    throw new Error("Empty stdio executable");
  }
  const isWin = process.platform === "win32";
  const needsWinShell =
    isWin && !exe.includes("\\") && !exe.includes("/") && !exe.toLowerCase().endsWith(".exe");
  const child: ChildProcessWithoutNullStreams = spawn(exe, args, {
    cwd: options.cwd,
    env: options.env ? { ...process.env, ...options.env } : process.env,
    stdio: ["pipe", "pipe", "pipe"],
    shell: needsWinShell,
    windowsHide: true,
  });

  let reqId = 1;
  let mode: "2026-07-28" | "2025-11-25" = "2026-07-28";
  let protocolVersion = SEP2640_PROTOCOL_REVISION;
  let closed = false;
  let stderrBuffer = "";

  const pending = new Map<
    number,
    {
      resolve: (res: JsonRpcResponse<unknown>) => void;
      reject: (err: Error) => void;
      timer: NodeJS.Timeout;
    }
  >();

  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk: string) => {
    stderrBuffer += chunk;
    if (stderrBuffer.length > 4096) stderrBuffer = stderrBuffer.slice(-4096);
  });

  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed) as JsonRpcResponse<unknown>;
      if (typeof msg.id === "number") {
        const entry = pending.get(msg.id);
        if (entry) {
          clearTimeout(entry.timer);
          pending.delete(msg.id);
          entry.resolve(msg);
        }
      }
    } catch {
      // Ignore non-JSON log lines on stdout
    }
  });

  function rejectAll(err: Error) {
    for (const [id, entry] of pending) {
      clearTimeout(entry.timer);
      entry.reject(err);
      pending.delete(id);
    }
  }

  child.on("error", (err) => rejectAll(err));
  child.on("exit", (code) => {
    if (!closed && pending.size > 0) {
      rejectAll(
        new Error(
          `Stdio MCP server exited prematurely (code=${String(code)})${stderrBuffer ? `: ${stderrBuffer.trim()}` : ""}`
        )
      );
    }
  });

  return {
    kind: "stdio",
    setProtocolMode(nextMode, negotiatedVersion) {
      mode = nextMode;
      if (negotiatedVersion) protocolVersion = negotiatedVersion;
    },
    request<T>(method: string, params: Record<string, unknown> = {}): Promise<JsonRpcResponse<T>> {
      if (closed) return Promise.reject(new Error("Stdio transport is closed"));
      const id = reqId++;
      const wireParams =
        mode === "2026-07-28" ? attachStatelessMeta(params, protocolVersion) : params;
      return new Promise<JsonRpcResponse<T>>((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`Stdio request "${method}" timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        pending.set(id, {
          resolve: resolve as (res: JsonRpcResponse<unknown>) => void,
          reject,
          timer,
        });
        child.stdin.write(
          JSON.stringify({ jsonrpc: "2.0", id, method, params: wireParams }) + "\n",
          "utf8"
        );
      });
    },
    async notify(method: string, params: Record<string, unknown> = {}) {
      if (closed) return;
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n", "utf8");
    },
    async close() {
      if (closed) return;
      closed = true;
      rejectAll(new Error("Stdio transport closed"));
      rl.close();
      try {
        child.stdin.end();
      } catch {
        // ignore
      }
      if (!child.killed) {
        if (process.platform === "win32") child.kill();
        else child.kill("SIGTERM");
      }
    },
  };
}
