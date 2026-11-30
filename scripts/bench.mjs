import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import {
  buildListSkillsManifest,
  createLockfileFromEntries,
  diffLockfiles,
  lintSkillDirectory,
  probeSkillsServer,
  scaffoldSkill,
  startChaosSkillsServer,
} from "../dist/esm/index.js";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sep2640-bench-"));
const { skillDir } = scaffoldSkill({
  name: "bench-skill",
  targetDir: tmp,
  template: "code-review",
});

async function bench(label, iterations, fn) {
  for (let i = 0; i < Math.min(20, iterations); i++) await fn();
  const start = performance.now();
  for (let i = 0; i < iterations; i++) await fn();
  const elapsedMs = performance.now() - start;
  const opsPerSec = Math.round((iterations / elapsedMs) * 1000);
  const avgMs = (elapsedMs / iterations).toFixed(3);
  console.log(
    `${label.padEnd(36)} | ${String(opsPerSec).padStart(9)} ops/s | ${avgMs.padStart(7)} ms/op`
  );
}

try {
  console.log(`sep2640 benchmark (Node ${process.version}, ${process.arch})`);
  console.log("-".repeat(62));

  await bench("lintSkillDirectory (full static)", 1000, () => {
    lintSkillDirectory(skillDir);
  });

  await bench("buildListSkillsManifest (SHA-256)", 1000, async () => {
    await buildListSkillsManifest(tmp);
  });

  const manifest = await buildListSkillsManifest(tmp);
  const lock = await createLockfileFromEntries("local:bench", manifest.skills);
  await bench("diffLockfiles (frozen verify)", 20000, () => {
    diffLockfiles(lock, lock);
  });

  const server = await startChaosSkillsServer({ fault: "none" });
  try {
    await bench("probeSkillsServer (live HTTP)", 200, async () => {
      await probeSkillsServer({ url: server.url, checkRugPullDoubleRead: true });
    });
  } finally {
    await server.close();
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
