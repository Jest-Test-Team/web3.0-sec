/** A serialized ceg-evidence/1 bundle (kept as parsed JSON; the Rust core owns the schema). */
export type Bundle = Record<string, unknown> & { spec: string; id: string; digest?: string };

export interface Provenance {
  provider: string;
  method: string;
  request_id?: string;
  retrieved_at: string;
  response_sha256?: string;
  credit_cost?: number;
  credit_remaining?: number;
}

export interface Case {
  case_id: string;
  title: string;
  examiner?: string;
  organization?: string;
}

export interface BlockInput {
  chain: string;
  chain_id: number;
  /** eth_getBlockByHash(hash, false) result. */
  block: Record<string, unknown>;
  head?: number;
  safe?: number;
  finalized?: number;
  provenance?: Provenance[];
}

export interface TxInput {
  chain: string;
  chain_id: number;
  block_hash: string;
  tx_hash: string;
  /** All raw transactions of the block, in order. */
  raw_txs: string[];
  /** All receipts of the block (eth_getBlockReceipts). */
  receipts: unknown[];
  provenance?: Provenance[];
}

export interface AccountInput {
  chain: string;
  chain_id: number;
  block_hash: string;
  /** eth_getProof result. */
  proof: Record<string, unknown>;
  provenance?: Provenance[];
}

export interface IntelInput {
  op: string;
  data: unknown;
  provenance?: Provenance[];
}

export interface FileInput {
  name: string;
  media_type: string;
  content: Uint8Array;
  uri?: string;
}

export interface AssertionInput {
  statement: string;
  basis: "fact" | "inference";
  confidence: number;
  supports: string[];
  method?: string;
}

export interface BuildInput {
  id: string;
  case: Case;
  /** RFC 3339; defaults to now. */
  at?: string;
  actor: string;
  blocks?: BlockInput[];
  transactions?: TxInput[];
  accounts?: AccountInput[];
  intel?: IntelInput[];
  files?: FileInput[];
  assertions?: AssertionInput[];
  collected_note?: string;
}

export interface KeyFile {
  alg: string;
  kid: string;
  public: string;
  secret?: string;
}

export interface Anchor {
  chain_id: number;
  block_hash: string;
  source?: string;
}

export interface VerifyInput {
  bundle: Bundle | string;
  anchors?: Anchor[];
  trustKeys?: KeyFile[];
  minSignatures?: number;
  /** DER bytes or PEM text of pinned TSA certificates. */
  tsaCerts?: (Uint8Array | string)[];
  files?: Record<string, Uint8Array>;
  requireAnchor?: boolean;
  requireSignature?: boolean;
  requireTimestamp?: boolean;
}

export type CheckStatus = "pass" | "warn" | "fail";

export interface Check {
  subject: string;
  check: string;
  status: CheckStatus;
  detail: string;
}

export interface Report {
  bundle_id: string;
  digest: string | null;
  valid: boolean;
  anchored: boolean;
  signed: boolean;
  timestamped: boolean;
  facts: number;
  inferences: number;
  observed_claims: number;
  checks: Check[];
}

export type CustodyAction = "transferred" | "accessed" | "exported" | "verified";
