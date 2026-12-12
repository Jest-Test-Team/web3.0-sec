#!/usr/bin/env node
// ceg-intent-js: verify transactions and EIP-712 payloads against an intent; lint ERC-7730.
import { readFileSync } from "node:fs";
import { IntentVerifier, Rpc } from "../verifier.ts";
import { serveIntentMcp } from "../mcp.ts";
import type { VerifyRequest } from "../types.ts";

const USAGE = `usage:
  ceg-intent-js verify <request.json> [--rpc URL] [--descriptor d.json]... [--json]   exit 0 approved, 2 review, 3 rejected
  ceg-intent-js hash-typed <typed-data.json>
  ceg-intent-js decode <0xcalldata> [--to ADDR]
  ceg-intent-js lint <descriptor.json>...                                            exit 1 on errors
  ceg-intent-js mcp                                                                   MCP server on stdio (CEG_EVM_RPC_URL optional)`;

const read = (p: string): unknown => JSON.parse(readFileSync(p, "utf8"));

async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  const opt = (name: string): string[] => rest.flatMap((a, i) => (a === name && rest[i + 1] ? [rest[i + 1]!] : []));
  const positional = rest.filter((a, i) => !a.startsWith("--") && !(i > 0 && rest[i - 1]!.startsWith("--") && rest[i - 1] !== "--json"));
  if (cmd === "mcp") {
    await serveIntentMcp();
    return 0;
  }
  const v = new IntentVerifier();
  switch (cmd) {
    case "verify": {
      if (!positional[0]) break;
      const req = read(positional[0]) as VerifyRequest;
      req.descriptors = [...(req.descriptors ?? []), ...opt("--descriptor").map(read)];
      const rpc = opt("--rpc")[0];
      const verdict = rpc ? await v.verifyOnline(new Rpc(rpc), req) : v.verify(req);
      if (rest.includes("--json")) console.log(JSON.stringify(verdict, null, 2));
      else {
        console.log(`decision: ${verdict.decision.toUpperCase()}\nsummary:  ${verdict.summary}\npayload:  ${verdict.payload_hash}`);
        for (const r of verdict.reasons) console.log(`  [${r.severity}] ${r.code}: ${r.message}`);
        for (const f of verdict.clear_sign?.fields ?? []) console.log(`  ${f.label}: ${f.value}`);
      }
      return { approved: 0, review: 2, rejected: 3 }[verdict.decision];
    }
    case "hash-typed":
      if (!positional[0]) break;
      console.log(JSON.stringify(v.hashTypedData(read(positional[0]) as never), null, 2));
      return 0;
    case "decode":
      if (!positional[0]) break;
      console.log(JSON.stringify(v.decode(positional[0], opt("--to")[0]), null, 2));
      return 0;
    case "lint": {
      if (!positional.length) break;
      let bad = false;
      for (const f of positional) {
        const ds = v.lint(read(f));
        if (!ds.length) console.log(`${f}: ok`);
        for (const d of ds) {
          console.log(`${f}:${d.pointer}: ${d.severity}: ${d.message}`);
          bad ||= d.severity === "error";
        }
      }
      return bad ? 1 : 0;
    }
  }
  console.error(USAGE);
  return 64;
}

main(process.argv.slice(2)).then(
  (code) => {
    if (process.argv[2] !== "mcp") process.exit(code);
  },
  (e: unknown) => {
    console.error(`ceg-intent-js: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(4);
  },
);
