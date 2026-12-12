import { fromBase64, loadWasm, type WasmModule } from "./_generated/host.ts";
import { WASM_BASE64 } from "./_generated/module.wasm.ts";
import type { Algorithm, AlgorithmInfo, FileEntry, KeyFile, ManifestReport, Payload, Plan, Signature, SignedManifest, Stage, TrustStore, VerifyPolicy, VerifyReport } from "./types.ts";

let shared: WasmModule | undefined;

const b64url = (b: Uint8Array): string => {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const wirePayload = (p: Payload) => (p instanceof Uint8Array ? { b64: b64url(p) } : { json: p.json });

/**
 * Signing backed by the embedded Rust core (`ceg-signing`). Every signature covers
 * `"CEG-SIG-v1" 0 context 0 SHA-256(payload)`, so a signature made for one context never
 * verifies for another.
 */
export class Signer {
  readonly #m: WasmModule;

  constructor(module?: WasmModule) {
    this.#m = module ?? (shared ??= loadWasm(fromBase64(WASM_BASE64)));
  }

  get version(): string {
    return this.#m.version;
  }

  algorithms(): AlgorithmInfo[] {
    return this.#m.call<AlgorithmInfo[]>("signing.algorithms", null);
  }

  /** New key from 32 bytes of CSPRNG output (`crypto.getRandomValues`) or a given seed. */
  keygen(alg: Algorithm = "ml-dsa-65+ed25519", seed?: Uint8Array): KeyFile {
    const s = seed ?? crypto.getRandomValues(new Uint8Array(32));
    if (s.length !== 32) throw new RangeError("seed must be 32 bytes");
    return this.#m.call<KeyFile>("signing.keygen", { alg, seed: b64url(s) });
  }

  /** Public part of a key file (checks that the kid matches). */
  publicKey(key: KeyFile): KeyFile {
    return this.#m.call<KeyFile>("signing.public_key", key);
  }

  sign(key: KeyFile, context: string, payload: Payload): Signature {
    return this.#m.call<Signature>("signing.sign", { key, context, payload: wirePayload(payload) });
  }

  verify(trust: TrustStore, context: string, payload: Payload, signatures: Signature[], policy?: VerifyPolicy): VerifyReport {
    return this.#m.call<VerifyReport>("signing.verify_set", { trust, context, payload: wirePayload(payload), signatures, ...(policy ? { policy } : {}) });
  }

  /** Policy for a migration stage, or for the stage a plan puts in force at `at`. */
  stagePolicy(stageOrPlan: Stage | Plan, at?: string): VerifyPolicy {
    const sel = typeof stageOrPlan === "string" ? { stage: stageOrPlan } : { plan: stageOrPlan };
    return this.#m.call<VerifyPolicy>("signing.stage_policy", { ...sel, ...(at ? { at } : {}) });
  }

  manifestSign(subject: string, files: FileEntry[], keys: KeyFile[], createdAt = new Date().toISOString().replace(/\.\d+Z$/, "Z")): SignedManifest {
    return this.#m.call<SignedManifest>("signing.manifest_sign", { subject, created_at: createdAt, files, keys });
  }

  manifestVerify(signed: SignedManifest, trust: TrustStore, opts: { policy?: VerifyPolicy; observed?: FileEntry[] } = {}): ManifestReport {
    return this.#m.call<ManifestReport>("signing.manifest_verify", { signed, trust, ...opts });
  }

  /** RFC 8785 canonical JSON. */
  canonicalize(value: unknown): string {
    return this.#m.call<string>("jcs.canonicalize", value);
  }
}

/** Build a trust store from public key files. Secrets are refused. */
export function trustStore(keys: { key: KeyFile; name?: string; contexts?: string[] }[]): TrustStore {
  const out: TrustStore = { keys: {} };
  for (const k of keys) {
    if (k.key.secret) throw new Error(`trust store entry ${k.key.kid} contains a secret key`);
    out.keys[k.key.kid] = { key: k.key, name: k.name ?? "", ...(k.contexts ? { contexts: k.contexts } : {}) };
  }
  return out;
}
