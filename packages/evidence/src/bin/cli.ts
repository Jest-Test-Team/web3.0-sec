#!/usr/bin/env node
// ceg-evidence-js: verify / digest / export-case for ceg-evidence/1 bundles (offline).
import { readFileSync } from "node:fs";
import { EvidenceEngine } from "../engine.ts";
import type { Anchor, KeyFile } from "../types.ts";

const usage = `usage:
  ceg-evidence-js verify <bundle.json> [--anchor chain_id:0xhash]... [--trust-key key.pub.json]... [--tsa-cert cert.pem]... [--require-anchor] [--require-signature] [--require-timestamp] [--json]
  ceg-evidence-js digest <bundle.json>
  ceg-evidence-js export-case <bundle.json>`;

function main(argv: string[]): number {
  const [cmd, file, ...rest] = argv;
  if (!cmd || !file || cmd === "--help") {
    console.error(usage);
    return 2;
  }
  const text = readFileSync(file, "utf8");
  const eng = new EvidenceEngine();
  if (cmd === "digest") {
    console.log(eng.digest(JSON.parse(text)));
    return 0;
  }
  if (cmd === "export-case") {
    console.log(JSON.stringify(eng.exportCase(JSON.parse(text)), null, 2));
    return 0;
  }
  if (cmd !== "verify") {
    console.error(usage);
    return 2;
  }
  const anchors: Anchor[] = [];
  const trustKeys: KeyFile[] = [];
  const tsaCerts: Uint8Array[] = [];
  const flags = new Set<string>();
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    const next = () => {
      const v = rest[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      return v;
    };
    if (a === "--anchor") {
      const [id, hash, source] = next().split(":");
      anchors.push({ chain_id: Number(id), block_hash: (hash ?? "").toLowerCase(), source: source ?? "cli" });
    } else if (a === "--trust-key") trustKeys.push(JSON.parse(readFileSync(next(), "utf8")) as KeyFile);
    else if (a === "--tsa-cert") tsaCerts.push(readFileSync(next()));
    else flags.add(a);
  }
  const r = eng.verify({
    bundle: text,
    anchors,
    trustKeys,
    tsaCerts,
    requireAnchor: flags.has("--require-anchor"),
    requireSignature: flags.has("--require-signature"),
    requireTimestamp: flags.has("--require-timestamp"),
  });
  if (flags.has("--json")) console.log(JSON.stringify(r, null, 2));
  else {
    for (const c of r.checks) console.log(`${c.status.toUpperCase().padEnd(4)}  ${c.check.padEnd(18)} ${c.detail}`);
    console.log(`\n${r.valid ? "VALID" : "INVALID"}: anchored=${r.anchored} signed=${r.signed} timestamped=${r.timestamped}`);
  }
  return r.valid ? 0 : 1;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (e) {
  console.error(`error: ${(e as Error).message}`);
  process.exitCode = 2;
}
