// GENERATED: vendored from packages/sdk-typescript/src/providers/bcs.ts. Do not edit.
// UNOFFICIAL client for the BlockChain Security (BCS) Intelligence API, written from its public
// documentation (https://docs.blockchainsecurity.asia). Not affiliated with or endorsed by BCS.
import { ProviderError } from "../errors";
import { decode, request, type Envelope, type HttpOptions, type HttpResponse } from "../http";
import type { Address, AddressLabels, CallOptions, Chain, FlowQuery, FundFlow, Label, Op, Provider, RiskAssessment, RiskLevel, SanctionsScreening, SourceProvenance, TxBehavior } from "../types";
import { provenance } from "../util";

export const BCS_DEFAULT_BASE_URL = "https://api.blockchainsecurity.asia";

interface RiskResult { address: string; chain: string; risk_level: string; score?: number; categories?: string[]; reasons?: string[] }
interface RiskData { rule_version?: string; results: RiskResult[] }

/** Documented bands: low 0-30, moderate 31-70, high 71-90, severe 91-100. */
export function levelFromBcs(level: string): [RiskLevel, number] {
  switch (level) {
    case "severe": return ["severe", 95];
    case "high": return ["high", 80];
    case "moderate": case "medium": return ["medium", 50];
    case "low": return ["low", 15];
    default: return ["none", 0];
  }
}

const own = (cats: string[] = []) => cats.filter((c) => !c.startsWith("exposure:"));

export class BcsProvider implements Provider {
  readonly name = "bcs";
  private readonly http: HttpOptions;

  constructor(opts: { apiKey: string; baseUrl?: string; fetch?: typeof fetch }) {
    if (!opts.apiKey) throw new Error("bcs: API key required");
    this.http = { provider: "bcs", baseUrl: opts.baseUrl ?? BCS_DEFAULT_BASE_URL, fetch: opts.fetch, headers: { "x-api-key": opts.apiKey } };
  }

  supports(op: Op, chain: Chain): boolean {
    if (op === "behavior") return chain === "ethereum" || chain === "tron";
    return chain === "ethereum" || chain === "tron" || chain === "bitcoin";
  }

  private prov<T>(method: string, r: HttpResponse, env: Envelope<T>): SourceProvenance {
    return provenance("bcs", method, env.meta.request_id, {
      response_sha256: r.sha256,
      ...(env.meta.credit_cost != null ? { credit_cost: env.meta.credit_cost } : {}),
      ...(env.meta.credit_remaining != null ? { credit_remaining: env.meta.credit_remaining } : {}),
    });
  }

  private async risk(a: Address, o: CallOptions) {
    const r = await request(this.http, "POST", "/v1/address/risk-score", { body: { blockchain: a.chain, address: a.address, detail: "full" }, requestId: o.requestId, signal: o.signal });
    const env = decode<RiskData>(r);
    const res = env.data.results?.[0];
    if (!res) throw new ProviderError({ provider: "bcs", code: "empty_result", requestId: env.meta.request_id });
    return { res, data: env.data, prov: this.prov("POST /v1/address/risk-score", r, env) };
  }

  async riskScore(a: Address, o: CallOptions): Promise<RiskAssessment> {
    const { res, data, prov } = await this.risk(a, o);
    const [level, mid] = levelFromBcs(res.risk_level);
    const cats = own(res.categories);
    const labels: Label[] = cats.map((c) => ({ name: c, category: c, ...(data.rule_version ? { version: data.rule_version } : {}) }));
    return { subject: a, score: res.score ?? mid, level, labels, sanctioned: res.risk_level === "severe" || cats.includes("sanctions"), provenance: prov };
  }

  async labels(a: Address, o: CallOptions): Promise<AddressLabels> {
    const r = await request(this.http, "GET", "/v1/labels", { query: { chain: a.chain, address: a.address }, requestId: o.requestId, signal: o.signal });
    const env = decode<{ label: { confidence?: number; entity_name?: string; labels?: string[] } }>(r);
    const l = env.data.label ?? {};
    return {
      subject: a,
      labels: (l.labels ?? []).map((name) => ({ name, category: ["exchange", "mixer", "sanction", "phishing", "gambling", "defi", "bridge"].find((p) => name.startsWith(p)) ?? name, ...(l.entity_name ? { entity: l.entity_name } : {}) })),
      ...(l.confidence != null ? { confidence: l.confidence } : {}),
      provenance: this.prov("GET /v1/labels", r, env),
    };
  }

  /** Derived from risk-score; the API has no dedicated screening endpoint. */
  async sanctions(a: Address, o: CallOptions): Promise<SanctionsScreening> {
    const { res, data, prov } = await this.risk(a, o);
    prov.method = "POST /v1/address/risk-score (sanctions)";
    const listed = res.risk_level === "severe" || own(res.categories).includes("sanctions");
    return {
      subject: a,
      sanctioned: listed,
      hits: listed ? [{ list: "bcs:sanctions", entry_id: res.address, name: (res.reasons ?? []).join("; "), ...(data.rule_version ? { list_version: data.rule_version } : {}) }] : [],
      provenance: prov,
    };
  }

  /** Direct (hop 1) transfers from POST /v1/transactions. */
  async fundFlow(a: Address, q: FlowQuery, o: CallOptions): Promise<FundFlow> {
    const body: Record<string, unknown> = { blockchain: a.chain, address: a.address };
    if (q.from_ts != null) body.start_time = q.from_ts;
    if (q.to_ts != null) body.end_time = q.to_ts;
    if (q.limit != null) body.limit = q.limit;
    const r = await request(this.http, "POST", "/v1/transactions", { body, requestId: o.requestId, signal: o.signal });
    const env = decode<{ transactions?: { from: { address: string }; to: { address: string }; symbol: string; value: string; tx_hash: string; timestamp: number; success?: boolean }[] }>(r);
    const edges = (env.data.transactions ?? []).filter((t) => t.success !== false).map((t) => ({ from: t.from.address, to: t.to.address, asset: t.symbol, amount: t.value, tx_hash: t.tx_hash, timestamp: t.timestamp, hop: 1 }));
    return { subject: a, edges, provenance: this.prov("POST /v1/transactions", r, env) };
  }

  async behavior(a: Address, o: CallOptions): Promise<TxBehavior> {
    const r = await request(this.http, "POST", "/v1/address/behavior", { body: { blockchain: a.chain, address: a.address }, requestId: o.requestId, signal: o.signal });
    const env = decode<{ dimensions?: { behavior?: { behaviors?: { code: string; severity: string; ever_detected?: boolean; occurrence_count?: number }[] } | null } }>(r);
    const patterns = (env.data.dimensions?.behavior?.behaviors ?? [])
      .filter((b) => b.ever_detected)
      .map((b) => ({ code: b.code, severity: levelFromBcs(b.severity)[0], description: `${b.code} detected ${b.occurrence_count ?? 0} time(s)` }));
    return { subject: a, patterns, provenance: this.prov("POST /v1/address/behavior", r, env) };
  }
}
