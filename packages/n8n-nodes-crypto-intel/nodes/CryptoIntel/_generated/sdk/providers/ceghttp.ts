// GENERATED: vendored from packages/sdk-typescript/src/providers/ceghttp.ts. Do not edit.
import { ProviderError, UnsupportedError } from "../errors";
import { decode, request, type HttpOptions } from "../http";
import type { Address, AddressLabels, CallOptions, FlowQuery, FundFlow, Provider, RiskAssessment, SanctionsScreening, TxBehavior } from "../types";

/** Calls any server implementing the ChainEvidence Guard Intelligence API (mock server or gateway). */
export class CegHttpProvider implements Provider {
  readonly name = "ceghttp";
  private readonly http: HttpOptions;

  constructor(opts: { baseUrl: string; apiKey?: string; fetch?: typeof fetch }) {
    this.http = { provider: "ceghttp", baseUrl: opts.baseUrl, fetch: opts.fetch, headers: opts.apiKey ? { "x-api-key": opts.apiKey } : {} };
  }

  supports(): boolean {
    return true;
  }

  private async get<T>(a: Address, op: string, o: CallOptions, query?: Record<string, number | undefined>): Promise<T> {
    const r = await request(this.http, "GET", `/v1/addresses/${encodeURIComponent(a.chain)}/${encodeURIComponent(a.address)}/${op}`, { query, requestId: o.requestId, signal: o.signal }).catch((e: unknown) => {
      // 422 means the gateway cannot answer this op for this chain: surface it as unsupported.
      return Promise.reject(e instanceof ProviderError && e.status === 422 ? new UnsupportedError(e.message) : e);
    });
    return decode<T>(r).data;
  }

  riskScore(a: Address, o: CallOptions): Promise<RiskAssessment> { return this.get(a, "risk", o); }
  labels(a: Address, o: CallOptions): Promise<AddressLabels> { return this.get(a, "labels", o); }
  sanctions(a: Address, o: CallOptions): Promise<SanctionsScreening> { return this.get(a, "sanctions", o); }
  behavior(a: Address, o: CallOptions): Promise<TxBehavior> { return this.get(a, "behavior", o); }
  fundFlow(a: Address, q: FlowQuery, o: CallOptions): Promise<FundFlow> {
    return this.get(a, "fund-flow", o, { from_ts: q.from_ts ?? undefined, to_ts: q.to_ts ?? undefined, depth: q.depth ?? undefined, limit: q.limit ?? undefined });
  }
}
