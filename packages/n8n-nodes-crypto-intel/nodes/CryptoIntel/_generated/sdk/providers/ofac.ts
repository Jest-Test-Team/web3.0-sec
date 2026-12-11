// GENERATED: vendored from packages/sdk-typescript/src/providers/ofac.ts. Do not edit.
import type { Address, CallOptions, Chain, Op, Provider, SanctionsScreening } from "../types";
import { BaseProvider, provenance } from "../util";

export const OFAC_SDN_URL = "https://www.treasury.gov/ofac/downloads/sdn.csv";

export interface SdnEntry { entNum: string; name: string; program: string; currency: string; address: string }

/** Minimal RFC 4180 CSV row parser (quoted fields, escaped quotes, CRLF). */
function* csvRows(text: string): Generator<string[]> {
  let row: string[] = [], field = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (q) {
      if (c === '"') { if (text[i + 1] === '"') { field += '"'; i++; } else q = false; }
      else field += c;
    } else if (c === '"') q = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field); field = "";
      yield row; row = [];
    } else field += c;
  }
  if (field || row.length) { row.push(field); yield row; }
}

const norm = (a: string) => (/^0x/i.test(a) ? a.toLowerCase() : a);

function chainsFor(code: string): Chain[] | null {
  switch (code) {
    case "XBT": return ["bitcoin"];
    case "ETH": case "ETC": return ["ethereum"];
    case "TRX": return ["tron"];
    case "USDT": case "USDC": return ["ethereum", "tron", "polygon", "arbitrum", "optimism", "base", "bsc"];
    case "BSC": return ["bsc"];
    case "ARB": return ["arbitrum"];
    case "SOL": return ["solana"];
    default: return null;
  }
}

/** Parsed SDN digital-currency index (remarks column of SDN.CSV). */
export class SdnList {
  readonly entries: SdnEntry[] = [];
  private readonly index = new Map<string, number[]>();
  readonly version: string;
  constructor(version: string) { this.version = version; }

  static parse(csv: string, version: string): SdnList {
    const l = new SdnList(version);
    const re = /Digital Currency Address - ([A-Z0-9]+)\s+([A-Za-z0-9]+)/g;
    for (const rec of csvRows(csv)) {
      if (rec.length < 12) continue;
      for (const m of rec[11]!.matchAll(re)) {
        const e: SdnEntry = { entNum: rec[0]!.trim(), name: rec[1]!.trim(), program: rec[3]!.trim(), currency: m[1]!, address: m[2]! };
        const k = norm(e.address);
        l.index.set(k, [...(l.index.get(k) ?? []), l.entries.length]);
        l.entries.push(e);
      }
    }
    return l;
  }

  static async fetch(url = OFAC_SDN_URL, f: typeof fetch = fetch): Promise<SdnList> {
    const r = await f(url);
    if (!r.ok) throw new Error(`ofac: download: HTTP ${r.status}`);
    const lm = r.headers.get("last-modified");
    return SdnList.parse(await r.text(), lm ? new Date(lm).toISOString().slice(0, 10) : "unknown");
  }

  lookup(a: Address): SdnEntry[] {
    return (this.index.get(norm(a.address)) ?? []).map((i) => this.entries[i]!).filter((e) => {
      const chains = chainsFor(e.currency);
      return chains === null || chains.includes(a.chain);
    });
  }
}

/** Sanctions-only provider over an SdnList. */
export class OfacProvider extends BaseProvider implements Provider {
  readonly name = "ofac";
  readonly list: SdnList;
  constructor(list: SdnList) { super(); this.list = list; }
  supports(op: Op): boolean { return op === "sanctions"; }
  override async sanctions(a: Address, o: CallOptions): Promise<SanctionsScreening> {
    const hits = this.list.lookup(a).map((e) => ({ list: "OFAC-SDN", entry_id: e.entNum, name: `${e.name} [${e.program}]`, list_version: this.list.version }));
    return { subject: a, sanctioned: hits.length > 0, hits, provenance: provenance("ofac", "sdn.csv lookup", o.requestId) };
  }
}
