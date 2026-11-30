import fs from "node:fs";
import path from "node:path";

const distDir = path.resolve(process.cwd(), "dist");
if (!fs.existsSync(distDir)) {
  console.error("ERROR: dist/ not found. Run vite build first.");
  process.exit(1);
}

const forbidden = [
  /NOCTUA_API_TOKEN/,
  /X-Noctua-Token/,
  /AIza[0-9A-Za-z_-]{35}/,
  /sk-ant-[0-9A-Za-z_-]{20,}/,
];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
    } else if (/\.(js|css|html)$/.test(entry.name)) {
      const content = fs.readFileSync(full, "utf8");
      for (const re of forbidden) {
        if (re.test(content)) {
          console.error(`ERROR: Forbidden token/secret pattern ${re} found in ${full}`);
          process.exit(1);
        }
      }
    }
  }
}

walk(distDir);
console.log("Bundle secret scan passed: 0 tokens/secrets found in dist/.");
