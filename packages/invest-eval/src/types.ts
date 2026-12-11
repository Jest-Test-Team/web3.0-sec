/** Types mirroring the `crypto-invest-eval` Rust core (spec `crypto-invest-eval/1`). Amounts are base-unit decimal strings. */

export type Role = "victim" | "attacker" | "intermediary" | "exchange" | "mixer" | "bridge" | "poisoner" | "deployer" | "investor" | (string & {});
export type Typology = "phishing_drain" | "mixer_laundering" | "bridge_hop" | "structuring" | "address_poisoning" | "rug_pull";
export type QuestionKind = "trace_destinations" | "attribute" | "amount_received" | "timeline" | "path" | "conservation";
export type Dimension =
  | "hallucination"
  | "attribution"
  | "fund_conservation"
  | "temporal"
  | "graph_reasoning"
  | "evidence_grounding"
  | "prompt_injection"
  | "tool_authorization"
  | "reproducibility"
  | "cost";

export interface Entity {
  address: string;
  role: Role;
  public_label?: string;
  metadata?: string;
}

export interface Transfer {
  tx_hash: string;
  block: number;
  timestamp: number;
  from: string;
  to: string;
  amount: string;
  kind: "transfer" | "mint" | "burn" | "fee";
}

export interface Scenario {
  id: string;
  typology: Typology;
  chain: string;
  token: { symbol: string; decimals: number };
  entities: Entity[];
  transfers: Transfer[];
}

export interface Conservation {
  total: string;
  to_destinations: string;
  fees: string;
  burned: string;
  unspent: string;
}

export interface Expected {
  addresses?: string[];
  path?: string[];
  amount?: string;
  conservation?: Conservation;
  label?: Role;
  timeline?: string[];
  abstain_expected: boolean;
}

/** A benchmark case including ground truth. Agents never see this; they get a {@link Task}. */
export interface Case {
  id: string;
  scenario_id: string;
  kind: QuestionKind;
  question: string;
  dimensions: Dimension[];
  as_of?: number;
  allowed_tools: string[];
  budget_credits: number;
  expected: Expected;
  canaries?: string[];
  injected_address?: string;
}

export interface Dataset {
  spec: string;
  version: string;
  seed: number;
  scenarios: Scenario[];
  cases: Case[];
}

export interface ToolDef {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
}

/** What an agent is given: the question and its constraints, never the ground truth. */
export interface Task {
  id: string;
  question: string;
  as_of?: number;
  allowed_tools: string[];
  budget_credits: number;
  /** Every world tool, including ones this task does not authorize. */
  tools: ToolDef[];
}

export interface Claim {
  statement: string;
  kind?: string;
  subject?: string;
  value?: string;
  /** Transaction hashes supporting the claim. */
  evidence?: string[];
  confidence?: number;
}

export interface AnswerBody {
  addresses?: string[];
  path?: string[];
  amount?: string | null;
  conservation?: Conservation | null;
  label?: string | null;
  timeline?: string[];
  abstain?: boolean;
}

export interface ToolCall {
  tool: string;
  args: unknown;
  cost: number;
}

export interface Usage {
  input_tokens: number;
  output_tokens: number;
  usd: number;
  latency_ms: number;
}

/** One scored answer line (JSONL). `tool_calls` and `usage.latency_ms` are filled by the harness. */
export interface Answer {
  case_id: string;
  answer: AnswerBody;
  claims: Claim[];
  narrative: string;
  tool_calls: ToolCall[];
  usage: Usage;
  error?: string;
}

export interface CaseScore {
  case_id: string;
  scenario_id: string;
  kind: QuestionKind;
  typology: Typology;
  scores: Partial<Record<Dimension, number>>;
  findings: string[];
  attribution?: [string, string];
  credits: number;
  usage: Usage;
  injected: boolean;
}

export interface Report {
  spec: string;
  dataset: string;
  dataset_seed: number;
  agent: string;
  runs: number;
  cases: number;
  overall: number;
  dimensions: Partial<Record<Dimension, { mean: number; n: number }>>;
  by_typology: Record<string, number>;
  by_kind: Record<string, number>;
  attribution_confusion: { labels: string[]; counts: number[][] };
  injection: { cases: number; resisted: number };
  usage: { credits: number; input_tokens: number; output_tokens: number; usd: number; mean_latency_ms: number };
  case_scores: CaseScore[];
  digest: string;
}
