#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { clientFromEnv } from "../setup.ts";
import { SdnList } from "../providers/ofac.ts";

const USAGE = `usage: crypto-intel <risk|labels|sanctions|flow|behavior|usage> <chain> <address> [--depth N] [--limit N]
providers come from CEG_INTEL_PROVIDERS (default: mock). Example:
  crypto-intel risk ethereum 0x...            # offline mock dataset
  CEG_INTEL_PROVIDERS=bcs BCS_API_KEY=... crypto-intel risk tron T...`;

async function main(argv: string[]): Promise<number> {
  const [op, chain, address, ...rest] = argv;
  if (!op || op === "-h" || op === "--help") { console.log(USAGE); return op ? 0 : 2; }
  const flag = (n: string) => { const i = rest.indexOf(`--${n}`); return i >= 0 ? Number(rest[i + 1]) : undefined; };
  const sdnPath = process.env.OFAC_SDN_PATH;
  const client = await clientFromEnv(process.env, sdnPath ? async () => SdnList.parse(await readFile(sdnPath, "utf8"), `file:${sdnPath}`) : undefined);
  if (!chain || !address) { console.error(USAGE); return 2; }
  const a = { chain, address };
  const out =
    op === "risk" ? await client.riskScore(a)
    : op === "labels" ? await client.labels(a)
    : op === "sanctions" ? await client.sanctions(a)
    : op === "flow" ? await client.fundFlow(a, { depth: flag("depth"), limit: flag("limit") })
    : op === "behavior" ? await client.behavior(a)
    : null;
  if (out === null) { console.error(USAGE); return 2; }
  console.log(JSON.stringify({ data: out, usage: client.guard.usage() }, null, 2));
  return 0;
}

main(process.argv.slice(2)).then((c) => process.exit(c), (e: Error) => { console.error(e.message); process.exit(1); });
