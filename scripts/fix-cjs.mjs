import fs from "node:fs";
import path from "node:path";

const cjsDir = path.resolve("dist/cjs");

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
    } else if (entry.isFile() && entry.name.endsWith(".js")) {
      const content = fs
        .readFileSync(full, "utf8")
        .replace(/require\("(\.[^"]+)\.js"\)/g, 'require("$1.cjs")')
        .replace(/require\('(\.[^']+)\.js'\)/g, "require('$1.cjs')");
      const target = full.slice(0, -3) + ".cjs";
      fs.writeFileSync(target, content, "utf8");
      fs.unlinkSync(full);
    }
  }
}

if (fs.existsSync(cjsDir)) {
  walk(cjsDir);
}

const cliPath = path.resolve("dist/esm/cli.js");
if (fs.existsSync(cliPath) && process.platform !== "win32") {
  fs.chmodSync(cliPath, 0o755);
}
