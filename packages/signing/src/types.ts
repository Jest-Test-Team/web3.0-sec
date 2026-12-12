/** Wire names of the registered algorithms. */
export type Algorithm = "ed25519" | "ecdsa-p256-sha256" | "ml-dsa-65" | "ml-dsa-65+ed25519";

/** Migration stage: which signatures verifiers accept. */
export type Stage = "classical" | "hybrid" | "post-quantum";

export interface AlgorithmInfo {
  algorithm: Algorithm;
  name: string;
  standard: string;
  quantum_safe: boolean;
  status: "recommended" | "acceptable" | "deprecated";
  public_key_bytes: number;
  signature_bytes: number;
}

/** Portable key file. `secret` (a 32-byte seed or scalar, base64url) is present only for private keys. */
export interface KeyFile {
  alg: Algorithm;
  kid: string;
  public: string;
  secret?: string;
}

export interface Signature {
  alg: Algorithm;
  kid: string;
  sig: string;
}

export interface TrustedKey {
  key: KeyFile;
  name?: string;
  not_before?: string;
  not_after?: string;
  revoked?: boolean;
  contexts?: string[];
}

export interface TrustStore {
  keys: Record<string, TrustedKey>;
}

export interface VerifyPolicy {
  min_signatures: number;
  required_algorithms?: Algorithm[];
  allowed_algorithms?: Algorithm[];
  at?: string;
  require_quantum_safe?: boolean;
  require_classical?: boolean;
}

export interface SignatureCheck {
  kid: string;
  alg: Algorithm;
  valid: boolean;
  signer?: string;
  error?: string;
}

export interface VerifyReport {
  ok: boolean;
  valid_signatures: number;
  checks: SignatureCheck[];
  policy_failures?: string[];
}

/** A migration timeline: `[startsAt (RFC 3339 UTC), stage]` pairs. */
export interface Plan {
  stages: [string, Stage][];
}

export interface FileEntry {
  path: string;
  sha256: string;
  size: number;
}

export interface Manifest {
  version: number;
  subject: string;
  created_at: string;
  files: FileEntry[];
}

export interface SignedManifest {
  manifest: Manifest;
  signatures: Signature[];
}

export interface ManifestDiff {
  modified: string[];
  missing: string[];
  unexpected: string[];
}

export interface ManifestReport {
  ok: boolean;
  signatures: VerifyReport;
  files: ManifestDiff | null;
}

/** Bytes, or a JSON value signed in RFC 8785 canonical form. */
export type Payload = Uint8Array | { json: unknown };
