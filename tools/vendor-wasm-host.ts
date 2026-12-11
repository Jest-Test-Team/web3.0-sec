// Copies packages/wasm-host/src/host.ts into every package listed in tools/wasm-consumers.json and
// embeds each package's .wasm as a base64 module, so published packages have zero runtime deps.
// `--check` fails if any vendored file is stale (used by CI).
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";

const check = process.argv.includes("--check");
const host = readFileSync("packages/wasm-host/src/host.ts", "utf8");
const consumers: { package: string; wasm: string }[] = JSON.parse(readFileSync("tools/wasm-consumers.json", "utf8"));
let stale = 0;

function put(path: string, content: string) {
  const current = existsSync(path) ? readFileSync(path, "utf8") : null;
  if (current === content) return;
  if (check) {
    console.error(`stale: ${path}`);
    stale++;
    return;
  }
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
  console.log(`wrote ${path}`);
}

for (const c of consumers) {
  const gen = join(c.package, "src", "_generated");
  put(join(gen, "host.ts"), `// GENERATED: vendored from packages/wasm-host/src/host.ts. Do not edit.\n${host}`);
  const b64 = readFileSync(c.wasm).toString("base64");
  put(join(gen, "module.wasm.ts"), `// GENERATED from ${c.wasm}. Do not edit.\nexport const WASM_BASE64 =\n  "${b64}";\n`);
}
if (stale) process.exit(1);
