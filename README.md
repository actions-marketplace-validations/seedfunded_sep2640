# sep2640

Zero-dependency **Skills over MCP (SEP-2640 / `io.modelcontextprotocol/skills`)** semantic spec linter, SHA-256 anti-rug-pull lockfile, dual-era HTTP/stdio wire prober, verified remote skill puller, org security policy gate, local/chaos skill server, SARIF 2.1.0 auditor, and scaffolder.

Built strictly on Web Crypto (`crypto.subtle`) and Node built-ins — **0 runtime dependencies**, strict TypeScript, dual ESM + CommonJS, running on **Node 20+**.

## Why `sep2640`?

1. **Enforces what JSON Schema cannot:** Validates SHA-256 digest integrity, raw byte `size`, URI-segment vs. `frontmatter.name` agreement, `resultType: "complete"`, required `ttlMs` / `cacheScope` cache hints, and the 512-file / 16 MiB SEP-2640 limits.
2. **Dual-era HTTP + Stdio transport:** Auto-negotiates MCP `2026-07-28` stateless (`server/discover` + `_meta` + headers) and falls back seamlessly to `2025-11-25` (`initialize`) over both Streamable HTTP and `--stdio`.
3. **Closes SEP-2640 unsigned-digest trust gap:** Pins `(serverIdentity, skillUri)`, per-file SHA-256 digests, raw byte sizes, frontmatter hash, and `allowed-tools` in `skills-mcp.lock.json` to catch silent remote rug-pulls, `"dynamic"` downgrades, and permission escalations in CI.
4. **Verified pull & org policy gates:** `pull` verifies every byte, digest, and frontmatter field in memory before writing to disk; `--policy` enforces org security rules (`allowDynamic`, `denyAllowedTools`, `requireDirectoryRead`, custom limits) with SARIF 2.1.0 & JUnit XML output.
5. **Serve local skills or adversarial chaos fixtures:** `serve --dir ./skills` exposes any local skills folder over HTTP or stdio in 1 command, or injects 10 deterministic spec-violation faults (`digest-mismatch`, `size-lie`, `frontmatter-spoof`, `rug-pull-on-second-read`, etc.).

## Install

```bash
npm install sep2640
```

Or run directly with zero install:

```bash
npx sep2640 --help
```

## CLI Usage (`npx sep2640`)

```bash
# Scaffold a spec-compliant Agent Skill
npx sep2640 init code-review --template code-review --with-server-snippet

# Lint local skills with org policy & SARIF 2.1.0 output
npx sep2640 lint ./skills --strict --policy sep2640.policy.json --sarif sep2640.sarif

# Serve any local skills folder over SEP-2640 (HTTP or stdio)
npx sep2640 serve --dir ./skills --port 4050
npx sep2640 serve --dir ./skills --stdio

# Probe any HTTP or stdio SEP-2640 server (2026-07-28 + 2025-11-25 auto-negotiation)
npx sep2640 probe http://127.0.0.1:4050/mcp --double-read --junit probe.xml
npx sep2640 probe --stdio "node my-mcp-server.js" --double-read

# Pull remote skills safely (verified in memory before disk write + security lint)
npx sep2640 pull http://127.0.0.1:4050/mcp --out ./audited-skills --lockfile skills-mcp.lock.json

# Pin & verify anti-rug-pull lockfile in CI
npx sep2640 lock http://127.0.0.1:4050/mcp --out skills-mcp.lock.json
npx sep2640 verify http://127.0.0.1:4050/mcp --lockfile skills-mcp.lock.json --frozen --markdown

# Start an adversarial chaos fixture server for host/client conformance testing
npx sep2640 serve --port 4050 --fault rug-pull-on-second-read
```

## Reusable GitHub Action

```yaml
- name: SEP-2640 Skills over MCP Check
  uses: seedfunded/sep2640@v1
  with:
    command: lint
    target: ./skills
    policy: sep2640.policy.json
    sarif: sep2640.sarif
    strict: "true"
```

## Benchmarks

Measured with `npm run bench` (Node v26.13.1, Apple M5):

| Operation | Throughput | Latency |
| :--- | :--- | :--- |
| **lintSkillDirectory (full static + security)** | 9,851 ops/s | 0.102 ms/op |
| **buildListSkillsManifest (Web Crypto SHA-256)** | 6,890 ops/s | 0.145 ms/op |
| **diffLockfiles (frozen verify)** | 2,873,408 ops/s | 0.000 ms/op |
| **probeSkillsServer (live HTTP + double-read)** | 1,308 ops/s | 0.765 ms/op |

## License

MIT © 2026 ([@seedfunded](https://github.com/seedfunded))
