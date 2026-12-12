/** Token amount bound for swaps. `amount` is in whole units (needs `decimals`); `amount_raw` in base units. */
export interface AssetAmount {
  token: string;
  decimals?: number;
  amount?: string;
  amount_raw?: string;
}

/** What the user means to do. */
export interface Intent {
  action: "transfer" | "approve" | "revoke" | "swap" | "contract_call" | "sign_typed";
  chain_id?: number;
  from?: string;
  /** Token contract or "native". */
  token?: string;
  decimals?: number;
  amount?: string;
  amount_raw?: string;
  recipient?: string;
  spender?: string;
  allow_unlimited?: boolean;
  contract?: string;
  function?: string;
  expected_implementation?: string;
  max_spend?: AssetAmount;
  min_receive?: AssetAmount;
  max_native?: string;
  primary_type?: string;
  max_validity_secs?: number;
  allow_delegatecall?: boolean;
  allow_privileged?: boolean;
  allow_eip7702?: boolean;
  require_clear_signing?: boolean;
  note?: string;
}

export interface Tx {
  chainId?: number | string;
  from?: string;
  to?: string;
  value?: string;
  data?: string;
  nonce?: number | string;
  gas?: number | string;
  [k: string]: unknown;
}

export type TypedData = { types: Record<string, { name: string; type: string }[]>; primaryType: string; domain: Record<string, unknown>; message: unknown };

/** `{tx}` or `{typed_data}`; a bare tx or typed-data object is accepted too. */
export type Payload = { tx: Tx } | { typed_data: TypedData } | Tx | TypedData;

export interface Registry {
  tokens?: Record<string, { symbol: string; decimals: number }>;
  address_book?: Record<string, string>;
}

export interface Hop {
  address: string;
  kind: string;
  implementation?: string;
  admin?: string;
  beacon?: string;
  code_size: number;
  code_hash: string;
}

export interface Resolution {
  address: string;
  is_proxy: boolean;
  implementation: string;
  chain: Hop[];
  warnings: string[];
}

export interface Delta {
  holder: string;
  asset: { token: string; standard: string; token_id?: string };
  delta: string;
}

export interface Effects {
  success: boolean;
  source: string;
  revert_reason?: string;
  gas_used?: string;
  deltas: Delta[];
  approvals: { token: string; owner: string; spender: string; amount: string; kind: string }[];
  privileged: string[];
  log_count: number;
}

export interface VerifyRequest {
  intent: Intent;
  payload: Payload;
  abi?: unknown[];
  descriptors?: unknown[];
  registry?: Registry;
  proxy?: Resolution;
  simulation?: Effects;
  /** Unix seconds; defaults to now. */
  now?: number;
}

export interface Reason {
  code: string;
  severity: "review" | "reject";
  message: string;
}

export interface ClearSign {
  matched: boolean;
  format_key?: string;
  intent?: string;
  fields: { label: string; value: string; path: string; format: string }[];
  hidden: string[];
  warnings: string[];
}

export interface Verdict {
  decision: "approved" | "review" | "rejected";
  reasons: Reason[];
  payload_hash: string;
  intent_hash: string;
  decoded?: DecodedCall;
  typed_data?: TypedDataHash;
  clear_sign?: ClearSign;
  simulation?: Effects;
  summary: string;
}

export interface DecodedCall {
  selector: string;
  signature: string;
  name: string;
  args: { name: string; type: string; value: unknown }[];
  inner?: { to: string; value: string; operation: number; data: string; decoded?: DecodedCall }[];
}

export interface TypedDataHash {
  domain_separator: string;
  message_hash: string;
  digest: string;
  encode_type: string;
}

export interface Diagnostic {
  severity: "info" | "warning" | "error";
  pointer: string;
  message: string;
}

/** ceg-signing key file. */
export interface KeyFile {
  alg: "ed25519" | "ecdsa-p256-sha256";
  kid: string;
  public: string;
  secret?: string;
}

export interface ApprovalRecord {
  spec: string;
  payload_hash: string;
  intent_hash: string;
  decision: "approved" | "review";
  acknowledged: string[];
  approved_at: number;
  expires_at: number;
  approver?: string;
  chain_id?: number;
  nonce?: string;
}

export interface SignedApproval {
  record: ApprovalRecord;
  signatures: { alg: string; kid: string; sig: string }[];
}

export interface BindingCheck {
  ok: boolean;
  payload_hash: string;
  failures: string[];
  signatures: unknown;
}
