// GENERATED: vendored from packages/sdk-typescript/src/providers/mock.ts. Do not edit.
import datasetText from "../_generated/dataset";
import type { Address, AddressLabels, BehaviorPattern, CallOptions, Chain, FlowEdge, FlowQuery, FundFlow, Label, Op, Provider, RiskAssessment, SanctionsScreening, TxBehavior } from "../types";
import { provenance } from "../util";

export interface MockEntity {
  tag: string;
  chain: Chain;
  address: string;
  score: number;
  entity: string | null;
  labels: { name: string; category: string }[];
  sanctioned: boolean;
  behaviors: BehaviorPattern[];
}
export interface MockFlow { chain: Chain; from: string; to: string; asset: string; amount: string; timestamp: number; tx_hash: string }
export interface MockDataset { version: string; description: string; entities: MockEntity[]; flows: MockFlow[] }

/** The synthetic dataset shared with the Go SDK (fictional, SHA-256-derived addresses). */
export const MOCK_DATASET: MockDataset = JSON.parse(datasetText);

const levelFromScore = (s: number): RiskAssessment["level"] => (s >= 90 ? "severe" : s >= 70 ? "high" : s >= 40 ? "medium" : s > 0 ? "low" : "none");
const key = (c: Chain, a: string) => `${c}|${a.toLowerCase()}`;

/** Deterministic offline provider; unknown addresses are reported clean. */
export class MockProvider implements Provider {
  readonly name = "mock";
  readonly dataset: MockDataset;
  creditCost = 5;
  private remaining = 1_000_000;
  private readonly byKey = new Map<string, MockEntity>();

  constructor(dataset: MockDataset = MOCK_DATASET) {
    this.dataset = dataset;
    for (const e of dataset.entities) this.byKey.set(key(e.chain, e.address), e);
  }

  find(tag: string): MockEntity | undefined {
    return this.dataset.entities.find((e) => e.tag === tag);
  }

  supports(_op: Op, chain: Chain): boolean {
    return chain === "ethereum" || chain === "tron" || chain === "bitcoin";
  }

  private prov(method: string, o: CallOptions) {
    this.remaining = Math.max(0, this.remaining - this.creditCost);
    return provenance("mock", method, o.requestId, { credit_cost: this.creditCost, credit_remaining: this.remaining });
  }

  private labelsOf(e: MockEntity): Label[] {
    return e.labels.map((l) => ({ ...l, ...(e.entity ? { entity: e.entity } : {}), version: this.dataset.version }));
  }

  async riskScore(a: Address, o: CallOptions): Promise<RiskAssessment> {
    const e = this.byKey.get(key(a.chain, a.address));
    return { subject: a, score: e?.score ?? 0, level: levelFromScore(e?.score ?? 0), labels: e ? this.labelsOf(e) : [], sanctioned: e?.sanctioned ?? false, provenance: this.prov("mock.risk_score", o) };
  }

  async labels(a: Address, o: CallOptions): Promise<AddressLabels> {
    const e = this.byKey.get(key(a.chain, a.address));
    return { subject: a, labels: e ? this.labelsOf(e) : [], ...(e ? { confidence: 0.95 } : {}), provenance: this.prov("mock.labels", o) };
  }

  async sanctions(a: Address, o: CallOptions): Promise<SanctionsScreening> {
    const e = this.byKey.get(key(a.chain, a.address));
    const hits = e?.sanctioned ? [{ list: "MOCK-SDN", entry_id: e.tag, name: e.entity ?? e.tag, list_version: this.dataset.version }] : [];
    return { subject: a, sanctioned: hits.length > 0, hits, provenance: this.prov("mock.sanctions", o) };
  }

  /** Breadth-first walk in both directions up to q.depth hops (default 1); same semantics as Go. */
  async fundFlow(a: Address, q: FlowQuery, o: CallOptions): Promise<FundFlow> {
    const depth = q.depth && q.depth > 0 ? q.depth : 1;
    const edges: FlowEdge[] = [];
    const seen = new Set([a.address.toLowerCase()]);
    const used = new Set<number>();
    let frontier = [a.address.toLowerCase()];
    for (let hop = 1; hop <= depth && frontier.length; hop++) {
      const next: string[] = [];
      for (const addr of frontier) {
        this.dataset.flows.forEach((f, i) => {
          if (used.has(i) || f.chain !== a.chain) return;
          if ((q.from_ts != null && f.timestamp < q.from_ts) || (q.to_ts != null && f.timestamp > q.to_ts)) return;
          const from = f.from.toLowerCase(), to = f.to.toLowerCase();
          if (from !== addr && to !== addr) return;
          used.add(i);
          edges.push({ from: f.from, to: f.to, asset: f.asset, amount: f.amount, tx_hash: f.tx_hash, timestamp: f.timestamp, hop });
          for (const other of [from, to]) if (!seen.has(other)) { seen.add(other); next.push(other); }
        });
      }
      frontier = next;
    }
    return { subject: a, edges: q.limit != null ? edges.slice(0, q.limit) : edges, provenance: this.prov("mock.fund_flow", o) };
  }

  async behavior(a: Address, o: CallOptions): Promise<TxBehavior> {
    const e = this.byKey.get(key(a.chain, a.address));
    return { subject: a, patterns: e?.behaviors ?? [], provenance: this.prov("mock.behavior", o) };
  }
}
