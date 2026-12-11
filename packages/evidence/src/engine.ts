import { fromBase64, loadWasm, type WasmModule } from "./_generated/host.ts";
import { WASM_BASE64 } from "./_generated/module.wasm.ts";
import type { Anchor, Bundle, BuildInput, CustodyAction, KeyFile, Report, VerifyInput } from "./types.ts";

const now = (): string => new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

function b64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

function b64url(bytes: Uint8Array): string {
  return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

let shared: WasmModule | undefined;

/**
 * Evidence engine backed by the embedded Rust core. Instantiation compiles ~0.9 MB of WASM
 * synchronously; in browsers, create it inside a Web Worker.
 */
export class EvidenceEngine {
  readonly #m: WasmModule;

  constructor(module?: WasmModule) {
    this.#m = module ?? (shared ??= loadWasm(fromBase64(WASM_BASE64)));
  }

  /** Core crate version. */
  get version(): string {
    return this.#m.version;
  }

  /** Validate every proof against its header and return a sealed (unsigned) bundle. */
  build(input: BuildInput): Bundle {
    const files = input.files?.map((f) => ({ ...f, content: b64(f.content) }));
    return this.#m.call<Bundle>("evidence.build", { ...input, at: input.at ?? now(), files });
  }

  /** Add a signature plus a signed custody event. */
  sign(bundle: Bundle, key: KeyFile, actor: string): Bundle {
    return this.#m.call<Bundle>("evidence.sign", { bundle, key, actor, at: now() });
  }

  /** Append a chain-of-custody event, optionally signed. */
  custody(bundle: Bundle, actor: string, action: CustodyAction, note?: string, key?: KeyFile): Bundle {
    return this.#m.call<Bundle>("evidence.custody", { bundle, actor, action, at: now(), note, key });
  }

  /** Verify offline. Malformed bundles produce a failed report rather than an exception. */
  verify(input: VerifyInput): Report {
    const bundle = typeof input.bundle === "string" ? safeParse(input.bundle) : input.bundle;
    return this.#m.call<Report>("evidence.verify", {
      bundle,
      anchors: input.anchors ?? [],
      trust_keys: input.trustKeys ?? [],
      policy: input.minSignatures ? { min_signatures: input.minSignatures } : undefined,
      tsa_certs: (input.tsaCerts ?? []).map((c) => (typeof c === "string" ? c : b64(c))),
      files: Object.fromEntries(Object.entries(input.files ?? {}).map(([k, v]) => [k, b64(v)])),
      require_anchor: input.requireAnchor ?? false,
      require_signature: input.requireSignature ?? false,
      require_timestamp: input.requireTimestamp ?? false,
    });
  }

  digest(bundle: Bundle): string {
    return this.#m.call<string>("evidence.digest", bundle);
  }

  exportCase(bundle: Bundle): Record<string, unknown> {
    return this.#m.call("evidence.export_case", bundle);
  }

  /** keccak256(RLP(header)) of an eth_getBlockBy* result. */
  headerHash(block: Record<string, unknown>): string {
    return this.#m.call<{ hash: string }>("evidence.header", block).hash;
  }

  /** Verify a Merkle-Patricia proof; returns the value (hex) or null when the proof shows absence. */
  trieVerify(root: string, key: string, proof: string[]): string | null {
    return this.#m.call<string | null>("evidence.trie_verify", { root, key, proof });
  }

  /** Generate a signing key from a 32-byte seed (use crypto.getRandomValues). */
  keygen(seed: Uint8Array, alg: "ed25519" | "ecdsa-p256-sha256" = "ed25519"): KeyFile {
    if (seed.length !== 32) throw new Error("seed must be 32 bytes");
    return this.#m.call<KeyFile>("signing.keygen", { alg, seed: b64url(seed) });
  }
}

function safeParse(s: string): Bundle {
  try {
    return JSON.parse(s) as Bundle;
  } catch {
    return { spec: "", id: "", __unparseable: true } as Bundle;
  }
}

export type { Anchor };
