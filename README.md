# sep2640

Zero-dependency **Skills over MCP (SEP-2640 / `io.modelcontextprotocol/skills`)** semantic spec linter, SHA-256 anti-rug-pull lockfile, live wire prober, adversarial chaos fixture server, SARIF 2.1.0 security auditor, and skill scaffolder.

Built strictly on Web Crypto (`crypto.subtle`) and Node built-ins — **0 runtime dependencies**, strict TypeScript, dual ESM + CommonJS, running on **Node 20+**.

## Why `sep2640`?

1. **Enforces what JSON Schema cannot:** Validates SHA-256 digest integrity, raw byte `size`, URI-segment vs. `frontmatter.name` agreement, `resultType: "complete"`, required `ttlMs` / `cacheScope` cache hints, and the 512-file / 16 MiB SEP-2640 limits.
2. **Closes SEP-2640 unsigned-digest trust gap:** Pins `(serverIdentity, skillUri)`, per-file SHA-256 digests, raw byte sizes, frontmatter hash, and `allowed-tools` in `skills-mcp.lock.json` to catch silent remote rug-pulls, `"dynamic"` downgrades, and permission escalations in CI.
3. **Adversarial chaos fixture server for host/client teams:** Spins up a local SEP-2640 MCP server with 10 deterministic spec-violation faults (`digest-mismatch`, `size-lie`, `frontmatter-spoof`, `rug-pull-on-second-read`, `missing-cache-hints`, `limit-exceeded`, etc.).

## Install

```bash
npm install sep2640
```

Or run the CLI directly with zero install:

```bash
npx sep2640 --help
```

## CLI Usage (`npx sep2640`)

```bash
# Scaffold a spec-compliant Agent Skill
npx sep2640 init code-review --template code-review --with-server-snippet

# Lint local skills (Agent Skills + SEP-2640 limits + security + SARIF 2.1.0)
npx sep2640 lint ./skills --strict --sarif sep2640.sarif --junit sep2640.xml

# Compile an exact SEP-2640 skills/list JSON manifest from disk
npx sep2640 manifest ./skills --out skills-manifest.json

# Pin local skills OR a live remote MCP server into skills-mcp.lock.json
npx sep2640 lock http://127.0.0.1:4050/mcp --out skills-mcp.lock.json

# Verify in CI (exits 1 on drift, dynamic downgrade, or allowed-tools expansion)
npx sep2640 verify http://127.0.0.1:4050/mcp --lockfile skills-mcp.lock.json --frozen --markdown

# Probe a live SEP-2640 MCP server (with double-read rug-pull consistency check)
npx sep2640 probe http://127.0.0.1:4050/mcp --double-read --junit probe.xml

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
    sarif: sep2640.sarif
    strict: "true"
```

## Benchmarks

Measured with `npm run bench` (Node v26.13.1, Apple M5):

| Operation | Throughput | Latency |
| :--- | :--- | :--- |
| **lintSkillDirectory (full static + security)** | 9,912 ops/s | 0.101 ms/op |
| **buildListSkillsManifest (Web Crypto SHA-256)** | 6,687 ops/s | 0.150 ms/op |
| **diffLockfiles (frozen verify)** | 2,941,879 ops/s | 0.000 ms/op |
| **probeSkillsServer (live HTTP + double-read)** | 1,341 ops/s | 0.745 ms/op |

## License

MIT © 2026 ([@seedfunded](https://github.com/seedfunded))
