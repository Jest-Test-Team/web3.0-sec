// GENERATED: vendored from packages/sdk-typescript/src/client.ts. Do not edit.
import { BudgetExceededError, ProviderError, UnsupportedError } from "./errors";
import { CreditGuard } from "./guard";
import type { Address, AddressLabels, CallOptions, FlowQuery, FundFlow, Op, Provider, RiskAssessment, SanctionsScreening, TxBehavior } from "./types";
import { newRequestId, normalizeAddress } from "./util";

export interface ClientOptions {
  guard?: CreditGuard;
  /** Try the next supporting provider when one fails retryably. */
  fallback?: boolean;
}

/** Routes each operation to the first provider that supports it, under one Credit Guard. */
export class IntelClient {
  readonly providers: readonly Provider[];
  readonly guard: CreditGuard;
  private readonly fallback: boolean;

  constructor(providers: Provider[], opts: ClientOptions = {}) {
    if (providers.length === 0) throw new Error("intel: at least one provider is required");
    this.providers = providers;
    this.guard = opts.guard ?? new CreditGuard();
    this.fallback = opts.fallback ?? false;
  }

  private async run<T>(op: Op, raw: Address, extra: string, o: CallOptions, call: (p: Provider, a: Address, o: CallOptions) => Promise<T>): Promise<T> {
    if (!raw?.address || !raw?.chain) throw new Error("intel: address and chain are required");
    const a = normalizeAddress(raw);
    const opts: CallOptions = { ...o, requestId: o.requestId ?? newRequestId() };
    let last: unknown = new UnsupportedError(`intel: no provider supports ${op} on ${a.chain}`);
    for (const p of this.providers) {
      if (!p.supports(op, a.chain)) continue;
      const key = [p.name, op, a.chain, a.address, extra].join("|");
      const r = await this.guard.run(op, key, () => call(p, a, opts)).then(
        (value) => ({ ok: true as const, value }),
        (error: unknown) => ({ ok: false as const, error }),
      );
      if (r.ok) return r.value;
      last = r.error;
      const retryable = r.error instanceof ProviderError && r.error.retryable;
      if (!this.fallback || r.error instanceof BudgetExceededError || !retryable) break;
    }
    throw last;
  }

  riskScore(a: Address, o: CallOptions = {}): Promise<RiskAssessment> {
    return this.run("risk_score", a, "", o, (p, a, o) => p.riskScore(a, o));
  }
  labels(a: Address, o: CallOptions = {}): Promise<AddressLabels> {
    return this.run("labels", a, "", o, (p, a, o) => p.labels(a, o));
  }
  sanctions(a: Address, o: CallOptions = {}): Promise<SanctionsScreening> {
    return this.run("sanctions", a, "", o, (p, a, o) => p.sanctions(a, o));
  }
  fundFlow(a: Address, q: FlowQuery = {}, o: CallOptions = {}): Promise<FundFlow> {
    const extra = [q.from_ts, q.to_ts, q.depth, q.limit].map((x) => x ?? "").join("/");
    return this.run("fund_flow", a, extra, o, (p, a, o) => p.fundFlow(a, q, o));
  }
  behavior(a: Address, o: CallOptions = {}): Promise<TxBehavior> {
    return this.run("behavior", a, "", o, (p, a, o) => p.behavior(a, o));
  }
}
