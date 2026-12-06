# Known Issues & Tracked Limitations

## Active Limitations

1. **YAML Frontmatter Parser Subset (`src/frontmatter.ts`):**
   - **Impact:** Supports standard Agent Skills frontmatter (scalars, `null`/`~`, quoted escapes, multi-line plain scalars, `|`/`>` block scalars, flow arrays/objects, and 1-level nested maps/lists). Does not support YAML anchors/aliases (`&anchor`/`*alias`), tags (`!!str`), or 3+ level nested block maps.
   - **Workaround:** Keep `SKILL.md` frontmatter within standard Agent Skills YAML structures.
   - **Next step:** Add targeted parser support only if real-world skills require deeper nesting.

2. **Dynamic Skills Cannot Be Cryptographically Pinned (`resources: "dynamic"`):**
   - **Impact:** Per SEP-2640, servers declaring `resources: "dynamic"` do not publish static SHA-256 manifests. `sep2640 probe` emits `WIRE009`, `pull` refuses to materialize them (`PULL002`), and `strict`/`enterprise` policies reject them (`POLICY003`).
   - **Workaround:** Publish static manifests whenever possible, or explicitly set `"allowDynamic": true` in org policy when reviewing dynamic servers.

3. **Sandbox Network Restriction During Local Agent Testing:**
   - **Impact:** In sandboxed agent runners that block binding `127.0.0.1`, live localhost HTTP/stdio integration suites (`chaos-probe-cli`, `v11`, `v12`, `v13`, `v14`) cannot bind ports locally and must be verified in a standard developer terminal or GitHub Actions CI.
   - **Workaround:** Run offline suites in sandbox and full `npm test` in developer terminal / CI matrix.
