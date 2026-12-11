// GENERATED: vendored from packages/sdk-typescript/src/providers/chains.ts. Do not edit.
import { ProviderError } from "../errors";
import { request, decode, type HttpOptions } from "../http";
import type { Address, CallOptions, Chain, FlowEdge, FlowQuery, FundFlow, Op, Provider } from "../types";
import { BaseProvider, formatUnits, provenance } from "../util";

export const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const topicAddr = (a: string) => "0x" + "0".repeat(24) + a.toLowerCase().replace(/^0x/, "");
const addrFromTopic = (t: string) => "0x" + t.replace(/^0x/, "").slice(-40);

/** ERC-20 Transfer logs over EVM JSON-RPC (native-coin transfers are not visible in logs). */
export class EvmProvider extends BaseProvider implements Provider {
  readonly name: string;
  private id = 0;
  private readonly decimals = new Map<string, number>();
  private readonly blockTs = new Map<string, number>();
  private readonly opts: { rpcUrl: string; chain?: Chain; lookback?: number; fetch?: typeof fetch };
  constructor(opts: { rpcUrl: string; chain?: Chain; lookback?: number; fetch?: typeof fetch }) {
    super();
    this.opts = opts;
    this.name = `evm:${opts.chain ?? "ethereum"}`;
  }
  supports(op: Op, chain: Chain): boolean { return op === "fund_flow" && chain === (this.opts.chain ?? "ethereum"); }

  async rpc<T>(method: string, params: unknown[] = []): Promise<T> {
    const r = await (this.opts.fetch ?? fetch)(this.opts.rpcUrl, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++this.id, method, params }) });
    const j = (await r.json()) as { result?: T; error?: { code: number; message: string } };
    if (j.error) throw new ProviderError({ provider: this.name, code: "rpc_error", message: `${j.error.code}: ${j.error.message}` });
    return j.result as T;
  }

  private async tokenDecimals(token: string): Promise<number> {
    if (!this.decimals.has(token)) {
      let d = 0;
      try {
        const res = await this.rpc<string>("eth_call", [{ to: token, data: "0x313ce567" }, "latest"]);
        if (res && res.length > 2) { const v = Number(BigInt(res)); if (v <= 77) d = v; }
      } catch { /* not an ERC-20 with decimals() */ }
      this.decimals.set(token, d);
    }
    return this.decimals.get(token)!;
  }

  private async timestamp(block: string): Promise<number | undefined> {
    if (!this.blockTs.has(block)) {
      const b = await this.rpc<{ timestamp?: string } | null>("eth_getBlockByNumber", [block, false]);
      if (!b?.timestamp) return undefined;
      this.blockTs.set(block, Number(BigInt(b.timestamp)));
    }
    return this.blockTs.get(block);
  }

  override async fundFlow(a: Address, q: FlowQuery, o: CallOptions): Promise<FundFlow> {
    const head = Number(BigInt(await this.rpc<string>("eth_blockNumber")));
    const from = Math.max(0, head - (this.opts.lookback ?? 50_000));
    const range = { fromBlock: "0x" + from.toString(16), toBlock: "0x" + head.toString(16) };
    type Log = { address: string; topics: string[]; data: string; blockNumber: string; transactionHash: string; logIndex: string; removed?: boolean };
    const logs = (await Promise.all([[TRANSFER_TOPIC, topicAddr(a.address)], [TRANSFER_TOPIC, null, topicAddr(a.address)]].map((topics) => this.rpc<Log[]>("eth_getLogs", [{ ...range, topics }])))).flat();
    const seen = new Set<string>();
    const edges: FlowEdge[] = [];
    for (const l of logs) {
      if (l.removed || l.topics.length !== 3) continue;
      const id = `${l.transactionHash}:${l.logIndex}`;
      if (seen.has(id)) continue;
      seen.add(id);
      const ts = await this.timestamp(l.blockNumber);
      if (ts != null && ((q.from_ts != null && ts < q.from_ts) || (q.to_ts != null && ts > q.to_ts))) continue;
      const token = l.address.toLowerCase();
      edges.push({ from: addrFromTopic(l.topics[1]!), to: addrFromTopic(l.topics[2]!), asset: token, amount: formatUnits(BigInt(l.data === "0x" ? 0 : l.data), await this.tokenDecimals(token)), tx_hash: l.transactionHash, ...(ts != null ? { timestamp: ts } : {}), hop: 1 });
    }
    edges.sort((x, y) => (x.timestamp ?? 0) - (y.timestamp ?? 0));
    return { subject: a, edges: q.limit != null ? edges.slice(0, q.limit) : edges, provenance: provenance(this.name, "eth_getLogs(Transfer)", o.requestId) };
  }
}

export const satsToBtc = (sats: number | bigint): string => formatUnits(BigInt(sats), 8);

/** Bitcoin fund flow from an Esplora-compatible API. */
export class EsploraProvider extends BaseProvider implements Provider {
  readonly name = "esplora";
  private readonly http: HttpOptions;
  constructor(opts: { baseUrl?: string; fetch?: typeof fetch } = {}) {
    super();
    this.http = { provider: "esplora", baseUrl: opts.baseUrl ?? "https://blockstream.info/api", fetch: opts.fetch, parseError: (b) => ({ code: "esplora_error", message: b.trim() }) };
  }
  supports(op: Op, chain: Chain): boolean { return op === "fund_flow" && chain === "bitcoin"; }
  override async fundFlow(a: Address, q: FlowQuery, o: CallOptions): Promise<FundFlow> {
    const r = await request(this.http, "GET", `/address/${encodeURIComponent(a.address)}/txs`, { requestId: o.requestId, signal: o.signal });
    type Out = { scriptpubkey_address?: string; value: number };
    const txs = JSON.parse(r.text) as { txid: string; vin: { prevout?: Out }[]; vout: Out[]; status: { confirmed: boolean; block_time?: number } }[];
    const edges: FlowEdge[] = [];
    for (const x of txs) {
      const ts = x.status.confirmed ? x.status.block_time : undefined;
      if (ts != null && ((q.from_ts != null && ts < q.from_ts) || (q.to_ts != null && ts > q.to_ts))) continue;
      const ins = x.vin.map((v) => v.prevout?.scriptpubkey_address).filter((s): s is string => !!s);
      const spends = ins.includes(a.address);
      for (const out of x.vout) {
        const base = { asset: "BTC", amount: satsToBtc(out.value), tx_hash: x.txid, ...(ts != null ? { timestamp: ts } : {}), hop: 1 };
        if (spends && out.scriptpubkey_address && out.scriptpubkey_address !== a.address) edges.push({ from: a.address, to: out.scriptpubkey_address, ...base });
        else if (!spends && out.scriptpubkey_address === a.address) edges.push({ from: ins[0] ?? "coinbase", to: a.address, ...base });
      }
    }
    return { subject: a, edges: q.limit != null ? edges.slice(0, q.limit) : edges, provenance: provenance("esplora", "GET /address/{a}/txs", o.requestId, { response_sha256: r.sha256 }) };
  }
}

/** Tron TRC-20 fund flow from TronGrid v1. */
export class TronGridProvider extends BaseProvider implements Provider {
  readonly name = "trongrid";
  private readonly http: HttpOptions;
  constructor(opts: { baseUrl?: string; apiKey?: string; fetch?: typeof fetch } = {}) {
    super();
    this.http = { provider: "trongrid", baseUrl: opts.baseUrl ?? "https://api.trongrid.io", fetch: opts.fetch, headers: opts.apiKey ? { "TRON-PRO-API-KEY": opts.apiKey } : {} };
  }
  supports(op: Op, chain: Chain): boolean { return op === "fund_flow" && chain === "tron"; }
  override async fundFlow(a: Address, q: FlowQuery, o: CallOptions): Promise<FundFlow> {
    const r = await request(this.http, "GET", `/v1/accounts/${encodeURIComponent(a.address)}/transactions/trc20`, {
      query: { limit: q.limit ?? 200, only_confirmed: "true", min_timestamp: q.from_ts != null ? q.from_ts * 1000 : undefined, max_timestamp: q.to_ts != null ? q.to_ts * 1000 : undefined },
      requestId: o.requestId, signal: o.signal,
    });
    const env = decode<{ transaction_id: string; from: string; to: string; value: string; block_timestamp: number; token_info: { symbol?: string; address?: string; decimals?: number } }[]>(r);
    const edges = env.data.filter((x) => /^\d+$/.test(x.value)).map((x) => ({
      from: x.from, to: x.to, asset: x.token_info.symbol || x.token_info.address || "unknown",
      amount: formatUnits(BigInt(x.value), x.token_info.decimals ?? 0), tx_hash: x.transaction_id, timestamp: Math.floor(x.block_timestamp / 1000), hop: 1,
    }));
    return { subject: a, edges, provenance: provenance("trongrid", "GET /v1/accounts/{a}/transactions/trc20", o.requestId, { response_sha256: r.sha256 }) };
  }
}
