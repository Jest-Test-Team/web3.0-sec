// GENERATED: vendored from packages/sdk-typescript/src/types.ts. Do not edit.
export type * from "./_generated/types";
import type { Address, Chain, FlowQuery, RiskAssessment, AddressLabels, SanctionsScreening, FundFlow, TxBehavior } from "./_generated/types";

/** Intelligence operations; also credit-cost keys. */
export type Op = "risk_score" | "labels" | "sanctions" | "fund_flow" | "behavior";
export const ALL_OPS: readonly Op[] = ["risk_score", "labels", "sanctions", "fund_flow", "behavior"];

/** Call options shared by every operation. */
export interface CallOptions {
  /** Request ID forwarded upstream (X-Request-Id); generated when absent. */
  requestId?: string;
  signal?: AbortSignal;
}

/** Implemented by every intelligence source. Unsupported operations throw UnsupportedError. */
export interface Provider {
  readonly name: string;
  supports(op: Op, chain: Chain): boolean;
  riskScore(a: Address, o: CallOptions): Promise<RiskAssessment>;
  labels(a: Address, o: CallOptions): Promise<AddressLabels>;
  sanctions(a: Address, o: CallOptions): Promise<SanctionsScreening>;
  fundFlow(a: Address, q: FlowQuery, o: CallOptions): Promise<FundFlow>;
  behavior(a: Address, o: CallOptions): Promise<TxBehavior>;
}
