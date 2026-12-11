import { ToolError, type CallContext } from "./_generated/mcp-server.ts";

/** Per-tool rule. `principals` restricts a tool to named callers (HTTP tokens; "stdio" locally). */
export interface ToolRule {
  allow?: boolean;
  /** Calls per principal for this tool (0 = unlimited). */
  max_calls?: number;
  principals?: string[];
}

/**
 * Authorization and query-budget policy. Credit budgets (provider cost) are enforced separately by
 * the SDK's CreditGuard (CEG_INTEL_BUDGET).
 */
export interface Policy {
  default?: ToolRule;
  tools?: Record<string, ToolRule>;
  /** Total tool calls per principal (0 = unlimited). */
  max_queries?: number;
  /** Allowed chains (default: any chain a provider supports). */
  chains?: string[];
  /** Addresses that may not be queried (e.g. internal wallets), compared case-insensitively. */
  deny_addresses?: string[];
}

export const DEFAULT_POLICY: Policy = { default: { allow: true, max_calls: 0 }, max_queries: 500 };

// Input hygiene, not checksum validation: rejects malformed or oversized input before it reaches a
// provider. Providers validate further.
const PATTERNS: Record<string, RegExp> = {
  evm: /^0x[0-9a-fA-F]{40}$/,
  bitcoin: /^((bc1|tb1|bcrt1)[0-9a-z]{8,87}|[123mn][1-9A-HJ-NP-Za-km-z]{25,34})$/i,
  tron: /^T[1-9A-HJ-NP-Za-km-z]{25,34}$/,
  solana: /^[1-9A-HJ-NP-Za-km-z]{32,44}$/,
};
const EVM = new Set(["ethereum", "polygon", "arbitrum", "optimism", "base", "bsc", "avalanche", "linea", "scroll", "zksync", "sepolia", "anvil"]);

/** Charset and length check per chain family; unknown chains get a generic sanity check. */
export function validAddress(chain: string, address: string): boolean {
  const c = chain.toLowerCase();
  const re = EVM.has(c) ? PATTERNS.evm : PATTERNS[c];
  return re ? re.test(address) : /^[0-9A-Za-z:_-]{8,128}$/.test(address);
}

export class Enforcer {
  readonly policy: Policy;
  readonly #counts = new Map<string, { total: number; tools: Map<string, number> }>();
  readonly #deny: Set<string>;

  constructor(policy: Policy = DEFAULT_POLICY) {
    this.policy = policy;
    this.#deny = new Set((policy.deny_addresses ?? []).map((a) => a.toLowerCase()));
  }

  rule(tool: string): ToolRule {
    return { ...{ allow: true }, ...this.policy.default, ...this.policy.tools?.[tool] };
  }

  /** Whether a principal may see a tool at all. */
  visible(tool: string, principal: string): boolean {
    const r = this.rule(tool);
    return r.allow !== false && (!r.principals || r.principals.includes(principal));
  }

  /** Check and count one call. Throws ToolError("denied_*") when the policy forbids it. */
  admit(tool: string, args: Record<string, unknown>, ctx: CallContext): void {
    if (!this.visible(tool, ctx.principal)) throw new ToolError("denied_tool", `tool ${tool} is not authorized for ${ctx.principal}`);
    const chain = typeof args.chain === "string" ? args.chain.toLowerCase() : undefined;
    const address = typeof args.address === "string" ? args.address : undefined;
    if (chain && this.policy.chains && !this.policy.chains.includes(chain)) throw new ToolError("denied_chain", `chain ${chain} is not allowed by policy`);
    if (chain && address !== undefined && !validAddress(chain, address)) throw new ToolError("invalid_address", `not a valid ${chain} address`);
    if (address && this.#deny.has(address.toLowerCase())) throw new ToolError("denied_address", "this address may not be queried");
    const c = this.#counts.get(ctx.principal) ?? { total: 0, tools: new Map() };
    const max = this.policy.max_queries ?? 0;
    if (max > 0 && c.total >= max) throw new ToolError("denied_query_budget", `query budget of ${max} calls exhausted`);
    const per = this.rule(tool).max_calls ?? 0;
    const used = c.tools.get(tool) ?? 0;
    if (per > 0 && used >= per) throw new ToolError("denied_tool_budget", `${tool} is limited to ${per} calls`);
    c.total++;
    c.tools.set(tool, used + 1);
    this.#counts.set(ctx.principal, c);
  }

  usage(principal: string) {
    const c = this.#counts.get(principal);
    return { queries: c?.total ?? 0, max_queries: this.policy.max_queries ?? 0, per_tool: Object.fromEntries(c?.tools ?? []) };
  }
}

/** Parse and sanity-check a policy document. */
export function parsePolicy(text: string): Policy {
  const p = JSON.parse(text) as Policy;
  if (!p || typeof p !== "object" || Array.isArray(p)) throw new Error("policy must be a JSON object");
  const known = new Set(["default", "tools", "max_queries", "chains", "deny_addresses", "$schema", "description"]);
  for (const k of Object.keys(p)) if (!known.has(k)) throw new Error(`policy: unknown key "${k}"`);
  return p;
}
