// GENERATED: vendored from packages/sdk-typescript/src/_generated/types.ts. Do not edit.
// GENERATED (vendored) by tools/gen-ts-types.ts from schemas/common. Do not edit.
export interface AbiError {
code: string
message: string
}
export type Chain = (("ethereum" | "bitcoin" | "tron" | "polygon" | "arbitrum" | "optimism" | "base" | "bsc" | "solana") | string)

/**
 * Labels attached to an address.
 */
export interface AddressLabels {
subject: Address
labels: Label[]
/**
 * Provider confidence 0.0-1.0, when reported.
 */
confidence?: (number | null)
provenance: SourceProvenance
}
/**
 * A chain-qualified address.
 */
export interface Address {
chain: Chain
address: string
}
/**
 * A risk label attached to an address by a provider.
 */
export interface Label {
name: string
category: string
entity?: (string | null)
/**
 * Provider's label-set version at retrieval time.
 */
version?: (string | null)
}
/**
 * Where a piece of data came from and how it was obtained (provenance).
 */
export interface SourceProvenance {
/**
 * Provider identifier, e.g. `mock`, `ethereum-rpc`, `bcs`.
 */
provider: string
/**
 * Endpoint or method used, e.g. `eth_getTransactionReceipt`.
 */
method: string
/**
 * Provider request ID, when the provider returns one.
 */
request_id?: (string | null)
/**
 * RFC 3339 time the data was retrieved.
 */
retrieved_at: string
/**
 * SHA-256 (hex) of the raw response body, when available.
 */
response_sha256?: (string | null)
/**
 * API credits charged for this request, when the provider meters usage.
 */
credit_cost?: (number | null)
/**
 * Credits remaining after this request, when the provider reports it.
 */
credit_remaining?: (number | null)
}
export type Verdict = ("allow" | "deny" | "review" | "step_up")

/**
 * A decision with machine-readable reasons; produced by firewall, intent and policy engines.
 */
export interface Decision {
verdict: Verdict
reasons: Reason[]
/**
 * Version of the policy or rule set that produced the decision.
 */
policy_version: string
decided_at: string
}
export interface Reason {
code: string
message: string
}
export interface FlowQuery {
from_ts?: (number | null)
to_ts?: (number | null)
/**
 * Maximum hop depth (default 1).
 */
depth?: (number | null)
limit?: (number | null)
}
export interface FundFlow {
subject: Address
edges: FlowEdge[]
provenance: SourceProvenance
}
/**
 * A chain-qualified address.
 */
export interface FlowEdge {
from: string
to: string
/**
 * Asset symbol or contract address; `native` for the chain's native coin.
 */
asset: string
amount: string
tx_hash?: (string | null)
/**
 * Unix seconds.
 */
timestamp?: (number | null)
/**
 * Hop distance from the subject (1 = direct counterparty).
 */
hop: number
}
/**
 * Where a piece of data came from and how it was obtained (provenance).
 */
export type RiskLevel = ("none" | "low" | "medium" | "high" | "severe")

/**
 * Normalized result of an address risk lookup.
 */
export interface RiskAssessment {
subject: Address
/**
 * Normalized score 0-100.
 */
score: number
level: RiskLevel
labels: Label[]
sanctioned?: boolean
provenance: SourceProvenance
}
/**
 * A chain-qualified address.
 */
export interface SanctionsScreening {
subject: Address
sanctioned: boolean
hits: SanctionsHit[]
provenance: SourceProvenance
}
/**
 * A chain-qualified address.
 */
export interface SanctionsHit {
/**
 * List identifier, e.g. `OFAC-SDN`.
 */
list: string
/**
 * Entry identifier within the list.
 */
entry_id: string
name: string
/**
 * List publication or retrieval version, e.g. the SDN publish date.
 */
list_version?: (string | null)
}
/**
 * Where a piece of data came from and how it was obtained (provenance).
 */
export interface TxBehavior {
subject: Address
patterns: BehaviorPattern[]
provenance: SourceProvenance
}
/**
 * A chain-qualified address.
 */
export interface BehaviorPattern {
code: string
severity: RiskLevel
description: string
}
/**
 * Where a piece of data came from and how it was obtained (provenance).
 */
