import { fromBase64, loadWasm, type WasmModule } from "./_generated/host.ts";
import { WASM_BASE64 } from "./_generated/module.wasm.ts";
import type { BindingCheck, ClearSign, DecodedCall, Diagnostic, Effects, Intent, KeyFile, Payload, Registry, Resolution, SignedApproval, Tx, TypedData, TypedDataHash, Verdict, VerifyRequest } from "./types.ts";

let shared: WasmModule | undefined;

/** Anything that can run an Ethereum JSON-RPC method. */
export interface Caller {
  call<T = unknown>(method: string, params: unknown[]): Promise<T>;
}

/** Minimal fetch-based JSON-RPC client. */
export class Rpc implements Caller {
  #id = 0;
  readonly url: string;
  readonly timeoutMs: number;
  constructor(url: string, timeoutMs = 30_000) {
    this.url = url;
    this.timeoutMs = timeoutMs;
  }
  async call<T = unknown>(method: string, params: unknown[]): Promise<T> {
    const res = await fetch(this.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++this.#id, method, params }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const body = (await res.json()) as { result?: T; error?: { message: string; code: number } };
    if (body.error) throw new Error(`${method}: ${body.error.message} (${body.error.code})`);
    if (!("result" in body)) throw new Error(`${method}: HTTP ${res.status}, no result`);
    return body.result as T;
  }
}

const nowSecs = () => Math.floor(Date.now() / 1000);

/**
 * Transaction intent verifier backed by the embedded Rust core. Construction compiles ~0.8 MB of
 * WASM synchronously; in browsers, create it inside a Web Worker.
 */
export class IntentVerifier {
  readonly #m: WasmModule;

  constructor(module?: WasmModule) {
    this.#m = module ?? (shared ??= loadWasm(fromBase64(WASM_BASE64)));
  }

  get version(): string {
    return this.#m.version;
  }

  /** Compare a payload with an intent using whatever proxy/simulation data the request carries. */
  verify(req: VerifyRequest): Verdict {
    return this.#m.call<Verdict>("intent.verify", { ...req, now: req.now ?? nowSecs() });
  }

  /** Validate EIP-712 typed data; `digest` is what the wallet signs. */
  hashTypedData(td: TypedData): TypedDataHash {
    return this.#m.call<TypedDataHash>("intent.hash_typed_data", td);
  }

  /** `sha256:…` (canonical transaction) or `eip712:…` (typed-data digest). */
  payloadHash(p: Payload): string {
    return this.#m.call<string>("intent.payload_hash", p);
  }

  decode(data: string, to?: string, abi?: unknown[]): DecodedCall {
    return this.#m.call<DecodedCall>("intent.decode_calldata", { data, ...(to ? { to } : {}), ...(abi ? { abi } : {}) });
  }

  render(payload: Payload, descriptors: unknown[], opts: { abi?: unknown[]; registry?: Registry } = {}): ClearSign {
    return this.#m.call<ClearSign>("intent.render", { payload, descriptors, ...opts });
  }

  lint(descriptor: unknown): Diagnostic[] {
    return this.#m.call<Diagnostic[]>("intent.lint", descriptor);
  }

  scaffold(chainId: number, address: string, abi: unknown[]): unknown {
    return this.#m.call("intent.scaffold", { chain_id: chainId, address, abi });
  }

  /** Follow a proxy chain; the core plans each JSON-RPC call, `rpc` executes it. */
  async resolveProxy(rpc: Caller, address: string, block = "latest"): Promise<Resolution> {
    const results: Record<string, unknown> = {};
    for (let i = 0; i < 16; i++) {
      const st = this.#m.call<{ status: "need" | "done"; requests?: { id: string; method: string; params: unknown[] }[]; resolution?: Resolution }>("intent.proxy_step", { address, block, results });
      if (st.status === "done") return st.resolution!;
      for (const r of st.requests ?? []) {
        try {
          results[r.id] = await rpc.call(r.method, r.params);
        } catch (e) {
          if (r.method !== "eth_call") throw e;
          results[r.id] = { error: e instanceof Error ? e.message : String(e) };
        }
      }
    }
    throw new Error(`proxy resolution of ${address} did not converge`);
  }

  /** Simulate with eth_simulateV1, falling back to debug_traceCall (callTracer, withLog). */
  async simulate(rpc: Caller, tx: Tx, block = "latest"): Promise<Effects> {
    const plan = this.#m.call<{ primary: { method: string; params: unknown[] }; fallback: { method: string; params: unknown[] } }>("intent.simulate_plan", { tx, block });
    let method = plan.primary.method;
    let result: unknown;
    try {
      result = await rpc.call(method, plan.primary.params);
    } catch (e1) {
      method = plan.fallback.method;
      try {
        result = await rpc.call(method, plan.fallback.params);
      } catch (e2) {
        throw new Error(`simulation unavailable: ${String(e1)}; ${String(e2)}`);
      }
    }
    return this.#m.call<Effects>("intent.simulate_analyze", { method, result });
  }

  /** Fill in proxy resolution and simulation for transaction payloads, then verify. */
  async verifyOnline(rpc: Caller, req: VerifyRequest): Promise<Verdict> {
    return this.verify(await this.prepare(rpc, req));
  }

  async prepare(rpc: Caller, req: VerifyRequest): Promise<VerifyRequest> {
    const p = req.payload as Record<string, unknown>;
    if ("typed_data" in p || "primaryType" in p) return req;
    const tx = ("tx" in p ? p.tx : p) as Tx;
    const out = { ...req };
    if (!out.proxy && tx.to) out.proxy = await this.resolveProxy(rpc, tx.to);
    if (!out.simulation) out.simulation = await this.simulate(rpc, { ...tx, from: tx.from ?? req.intent.from });
    return out;
  }

  /** Verify, then sign an approval record bound to the payload hash. */
  bind(req: VerifyRequest, key: KeyFile, opts: { ttl?: number; acknowledged?: string[]; approver?: string; nonce?: string; now?: number } = {}): SignedApproval {
    const now = opts.now ?? req.now ?? nowSecs();
    return this.#m.call<SignedApproval>("intent.bind", { request: { ...req, now }, key, now, ttl: opts.ttl ?? 300, acknowledged: opts.acknowledged ?? [], approver: opts.approver, nonce: opts.nonce });
  }

  /** Check that `payload` is exactly what `approval` signed, unexpired, by trusted keys. */
  checkBinding(approval: SignedApproval, payload: Payload, trustKeys: KeyFile[], opts: { intent?: Intent; minSignatures?: number; now?: number } = {}): BindingCheck {
    const trust = { keys: Object.fromEntries(trustKeys.map((k) => [k.kid, { key: { ...k, secret: undefined }, name: k.kid }])) };
    return this.#m.call<BindingCheck>("intent.check_binding", {
      approval,
      payload,
      intent: opts.intent,
      trust,
      policy: { min_signatures: opts.minSignatures ?? 1 },
      now: opts.now ?? nowSecs(),
    });
  }
}
