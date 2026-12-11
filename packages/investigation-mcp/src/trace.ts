import { BudgetExceededError, type Address, type CallOptions, type FlowEdge, type IntelClient, type Label, type SourceProvenance } from "crypto-intel-sdk";

export interface TraceQuery {
  direction: "out" | "in" | "both";
  maxHops: number;
  maxNodes: number;
  fromTs?: number;
  toTs?: number;
  minAmount?: number;
  /** Stop expanding at addresses whose label category equals, or label name contains, one of these terms. */
  stopCategories: string[];
  labelEndpoints: boolean;
}

export interface TraceNode {
  address: string;
  hop: number;
  labels?: Label[];
  stop_reason?: "category" | "max_hops" | "max_nodes" | "no_flows";
}

export interface TraceResult {
  subject: Address;
  query: Record<string, unknown>;
  nodes: TraceNode[];
  edges: (FlowEdge & { hop: number })[];
  endpoints: TraceNode[];
  /** Per-asset sums of value that reached each endpoint (decimal strings, as reported). */
  reached: { address: string; asset: string; amount: string }[];
  truncated: boolean;
  /** Set when tracing ended early because the credit budget ran out. */
  stopped?: "budget_exceeded";
  provider_calls: number;
  provenance: SourceProvenance[];
}

function addDecimal(a: string, b: string): string {
  const [ai = "0", af = ""] = a.split(".");
  const [bi = "0", bf = ""] = b.split(".");
  const scale = Math.max(af.length, bf.length);
  const n = BigInt(ai + af.padEnd(scale, "0")) + BigInt(bi + bf.padEnd(scale, "0"));
  if (scale === 0) return n.toString();
  const s = n.toString().padStart(scale + 1, "0");
  return `${s.slice(0, -scale)}.${s.slice(-scale)}`.replace(/\.?0+$/, "");
}

/**
 * Breadth-first fund tracing over one-hop fund-flow queries. Each expanded address costs one
 * provider call through the client's credit guard; tracing stops at service addresses
 * (exchanges, mixers, bridges), at the hop and node limits, or when the budget runs out.
 */
export async function traceFunds(client: IntelClient, subject: Address, q: TraceQuery, o: CallOptions = {}): Promise<TraceResult> {
  const lc = (s: string) => (/^0x/i.test(s) ? s.toLowerCase() : s);
  const root = lc(subject.address);
  const nodes = new Map<string, TraceNode>([[root, { address: subject.address, hop: 0 }]]);
  const edges: TraceResult["edges"] = [];
  const seenEdge = new Set<string>();
  const provenance: SourceProvenance[] = [];
  const labelCache = new Map<string, Label[]>();
  let calls = 0;
  let truncated = false;
  let budgetHit = false;

  const labelsOf = async (addr: string) => {
    if (!labelCache.has(addr)) {
      calls++;
      try {
        const l = await client.labels({ chain: subject.chain, address: addr }, o);
        provenance.push(l.provenance);
        labelCache.set(addr, l.labels);
      } catch (e) {
        if (e instanceof BudgetExceededError) budgetHit = true;
        labelCache.set(addr, []);
      }
    }
    return labelCache.get(addr)!;
  };

  let frontier = [root];
  for (let hop = 1; hop <= q.maxHops && frontier.length; hop++) {
    const next: string[] = [];
    for (const addr of frontier) {
      if (budgetHit) break;
      const node = nodes.get(addr)!;
      if (addr !== root && q.stopCategories.length) {
        const labels = await labelsOf(addr);
        const hit = labels.some((l) => {
          const cat = String(l.category ?? "").toLowerCase();
          const name = String(l.name ?? "").toLowerCase();
          return q.stopCategories.some((t) => cat === t || name.includes(t));
        });
        if (hit) {
          node.stop_reason = "category";
          continue;
        }
      }
      if (budgetHit) break;
      calls++;
      let flow;
      try {
        flow = await client.fundFlow({ chain: subject.chain, address: node.address }, { depth: 1, limit: 200, from_ts: q.fromTs ?? null, to_ts: q.toTs ?? null }, o);
      } catch (e) {
        if (!(e instanceof BudgetExceededError) || addr === root) throw e;
        budgetHit = true;
        break;
      }
      provenance.push(flow.provenance);
      let expanded = 0;
      for (const e of flow.edges) {
        const from = lc(e.from), to = lc(e.to);
        const outgoing = from === addr;
        if (!outgoing && to !== addr) continue;
        if (q.direction === "out" && !outgoing) continue;
        if (q.direction === "in" && outgoing) continue;
        if (q.minAmount !== undefined && Number(e.amount) < q.minAmount) continue;
        const key = `${e.tx_hash ?? ""}|${from}|${to}|${e.asset}|${e.amount}`;
        if (seenEdge.has(key)) continue;
        seenEdge.add(key);
        edges.push({ ...e, hop });
        expanded++;
        const other = outgoing ? to : from;
        if (!nodes.has(other)) {
          if (nodes.size >= q.maxNodes) {
            truncated = true;
            node.stop_reason = "max_nodes";
            continue;
          }
          nodes.set(other, { address: outgoing ? e.to : e.from, hop });
          next.push(other);
        }
      }
      if (expanded === 0 && addr !== root) node.stop_reason = "no_flows";
    }
    frontier = budgetHit ? [...frontier, ...next] : next;
    if (budgetHit) break;
  }
  for (const a of frontier) {
    const n = nodes.get(a)!;
    n.stop_reason ??= "max_hops";
    if (frontier.length) truncated = true;
  }

  // Endpoints: nodes where tracing stopped. Optionally label them (cached lookups are free).
  const endpoints = [...nodes.entries()].filter(([a, n]) => a !== root && n.stop_reason);
  if (q.labelEndpoints && !budgetHit) for (const [a, n] of endpoints) n.labels = await labelsOf(a);
  for (const [a, n] of nodes) if (labelCache.has(a) && labelCache.get(a)!.length) n.labels = labelCache.get(a);

  const reachedMap = new Map<string, string>();
  const endpointSet = new Set(endpoints.map(([a]) => a));
  for (const e of edges) {
    const target = q.direction === "in" ? lc(e.from) : lc(e.to);
    if (!endpointSet.has(target)) continue;
    const k = `${target}|${e.asset}`;
    reachedMap.set(k, addDecimal(reachedMap.get(k) ?? "0", e.amount));
  }
  return {
    subject,
    query: { direction: q.direction, max_hops: q.maxHops, max_nodes: q.maxNodes, from_ts: q.fromTs ?? null, to_ts: q.toTs ?? null, min_amount: q.minAmount ?? null, stop_categories: q.stopCategories },
    nodes: [...nodes.values()],
    edges,
    endpoints: endpoints.map(([, n]) => n),
    reached: [...reachedMap.entries()].map(([k, amount]) => {
      const [address, asset] = k.split("|") as [string, string];
      return { address: nodes.get(address)?.address ?? address, asset, amount };
    }),
    truncated: truncated || budgetHit,
    ...(budgetHit ? { stopped: "budget_exceeded" as const } : {}),
    provider_calls: calls,
    provenance,
  };
}

export { addDecimal as _addDecimal };
