/** Outcome of a payment decision. */
export type Outcome = "approved" | "denied" | "step_up_required" | "duplicate";

export interface Reason {
  code: string;
  severity: "deny" | "review" | "info";
  source: string;
  message: string;
}

export interface PaymentRequirements {
  scheme: string;
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra?: Record<string, unknown>;
}

export interface Decision {
  outcome: Outcome;
  agent: string;
  payment_id?: string;
  binding?: string;
  requirement?: PaymentRequirements;
  payer?: string;
  authorization?: { from: string; to: string; value: string; validAfter: string; validBefore: string; nonce: string };
  /** Header to attach (PAYMENT-SIGNATURE or X-PAYMENT) and the signed payment; only from evaluate. */
  header?: string;
  value?: string;
  summary?: string;
  reasons?: Reason[];
  injection?: { score: number; findings?: { code: string; field: string; evidence: string; weight: number }[] };
  kyt?: { sanctioned: boolean; score: number; level: string; labels?: string[]; provider?: string };
  mandate_scope?: string;
  step_up?: { id: string; owner: string; summary: string; expires_at: string };
  settlement?: unknown;
  log_seq?: number;
}

/** Intent the agent declares before paying; the gateway refuses payments that do not match. */
export interface DeclaredIntent {
  recipient?: string;
  network?: string;
  asset?: string;
  max_amount?: string;
}

export interface PayOptions {
  purpose?: string;
  intent?: DeclaredIntent;
  /** AP2 mandate (open~~closed SD-JWT chain). */
  mandate?: string;
  /** Approved passkey step-up id from a previous step_up_required decision. */
  stepUpId?: string;
  idempotencyKey?: string;
}

export interface FetchInit extends PayOptions {
  method?: string;
  headers?: Record<string, string | string[]>;
  /** Request body bytes. */
  body?: Uint8Array | string;
}

export interface FetchResult {
  status: number;
  header: Record<string, string[]>;
  body: Uint8Array;
  paid: boolean;
  decision?: Decision;
  settlement?: { success: boolean; transaction?: string; network?: string; errorReason?: string; payer?: string };
  /** Body decoded as UTF-8. */
  text(): string;
}

export interface Budget {
  agent: string;
  window_seconds: number;
  assets: { network: string; asset: string; symbol?: string; decimals: number; used: string; payments: number; window_max: string; per_payment_max: string; window_start: string }[];
}

export class GatewayError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(`payment gateway: ${code}: ${message}`);
    this.name = "GatewayError";
    this.status = status;
    this.code = code;
  }
}

export interface GatewayClientOptions {
  /** Gateway base URL, e.g. http://127.0.0.1:8402 */
  url: string;
  /** Agent bearer token. */
  token?: string;
  /** Agent id; only for a token-less loopback gateway (development). */
  agent?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");

/**
 * Client for the Agent Payment Firewall HTTP API. The gateway holds the wallet key; the agent only
 * holds a bearer token, so a compromised or prompt-injected agent can at most spend within policy.
 */
export class GatewayClient {
  readonly url: string;
  readonly #o: GatewayClientOptions;

  constructor(o: GatewayClientOptions) {
    const u = new URL(o.url);
    if (u.protocol !== "https:" && !["127.0.0.1", "localhost", "[::1]"].includes(u.hostname)) {
      throw new Error("payment gateway URL must be https unless it is loopback");
    }
    this.url = u.origin + u.pathname.replace(/\/$/, "");
    this.#o = o;
  }

  async #call<T>(method: string, path: string, body?: unknown, idem?: string): Promise<{ status: number; data: T }> {
    const headers: Record<string, string> = { accept: "application/json" };
    if (body !== undefined) headers["content-type"] = "application/json";
    if (this.#o.token) headers.authorization = `Bearer ${this.#o.token}`;
    else if (this.#o.agent) headers["x-agent-id"] = this.#o.agent;
    if (idem) headers["idempotency-key"] = idem;
    const f = this.#o.fetch ?? fetch;
    const res = await f(this.url + path, {
      method,
      headers,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      signal: AbortSignal.timeout(this.#o.timeoutMs ?? 120_000),
      redirect: "error",
    });
    const text = await res.text();
    let data: any;
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      throw new GatewayError(res.status, "bad_response", text.slice(0, 200));
    }
    // evaluate uses 403 (denied) and 202 (step-up) with a Decision body.
    const isDecision = path === "/v1/evaluate" && data && typeof data.outcome === "string";
    if (!res.ok && !isDecision) throw new GatewayError(res.status, data?.error ?? "http_" + res.status, data?.message ?? text.slice(0, 200));
    return { status: res.status, data: data as T };
  }

  /** Make a request through the gateway; it pays an x402 challenge if policy allows. */
  async fetch(url: string, init: FetchInit = {}): Promise<FetchResult> {
    const body = typeof init.body === "string" ? new TextEncoder().encode(init.body) : init.body;
    const headers = init.headers ? Object.fromEntries(Object.entries(init.headers).map(([k, v]) => [k, Array.isArray(v) ? v : [v]])) : undefined;
    const { data } = await this.#call<any>("POST", "/v1/fetch", {
      url,
      ...(init.method ? { method: init.method } : {}),
      ...(headers ? { header: headers } : {}),
      ...(body ? { body: b64(body) } : {}),
      ...payFields(init),
    });
    const bytes = data.body ? new Uint8Array(Buffer.from(data.body, "base64")) : new Uint8Array();
    return {
      status: data.status,
      header: data.header ?? {},
      body: bytes,
      paid: !!data.paid,
      ...(data.decision ? { decision: data.decision } : {}),
      ...(data.settlement ? { settlement: data.settlement } : {}),
      text: () => new TextDecoder().decode(bytes),
    };
  }

  /**
   * Sidecar mode: decide on a 402 challenge you received yourself. `paymentRequired` is the
   * PAYMENT-REQUIRED header value (x402 v2); for v1 pass the 402 body as `body402`.
   */
  async evaluate(o: PayOptions & { url: string; paymentRequired?: string; body402?: unknown; dryRun?: boolean }): Promise<Decision> {
    const { data } = await this.#call<Decision>("POST", "/v1/evaluate", {
      url: o.url,
      ...(o.paymentRequired ? { payment_required: o.paymentRequired } : {}),
      ...(o.body402 !== undefined ? { body_402: o.body402 } : {}),
      ...(o.dryRun ? { dry_run: true } : {}),
      ...payFields(o),
    });
    return data;
  }

  /** Report the outcome of a paid request (PAYMENT-RESPONSE header value and HTTP status). */
  async settle(paymentId: string, status: number, paymentResponse?: string): Promise<{ payment_id: string; status: string }> {
    return (await this.#call<{ payment_id: string; status: string }>("POST", "/v1/settle", { payment_id: paymentId, status, ...(paymentResponse ? { payment_response: paymentResponse } : {}) })).data;
  }

  async budget(): Promise<Budget> {
    return (await this.#call<Budget>("GET", "/v1/budget")).data;
  }

  async payment(id: string): Promise<{ id: string; status: string; amount: string; created_at: string; decision: Decision }> {
    return (await this.#call<any>("GET", "/v1/payments/" + encodeURIComponent(id))).data;
  }

  async stepUpStatus(id: string): Promise<{ id: string; approved: boolean; used: boolean; expires_at: string; summary: string }> {
    return (await this.#call<any>("GET", "/v1/stepup/" + encodeURIComponent(id))).data;
  }

  /**
   * A fetch() that pays x402 challenges through the gateway in sidecar mode: requests go straight
   * to the server; on 402 the gateway decides and signs, the request is retried once with the
   * payment header and the settlement is reported back.
   */
  wrapFetch(base: typeof fetch = fetch, opts: PayOptions = {}): typeof fetch {
    return (async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = new Request(input, init);
      const first = await base(req.clone());
      if (first.status !== 402) return first;
      let body402: unknown;
      try {
        body402 = await first.clone().json();
      } catch {
        body402 = undefined;
      }
      const pr = first.headers.get("payment-required") ?? undefined;
      const d = await this.evaluate({ ...opts, url: req.url, ...(pr ? { paymentRequired: pr } : {}), ...(body402 !== undefined && !pr ? { body402 } : {}) });
      if (d.outcome !== "approved" || !d.header || !d.value) return first;
      const paid = new Request(req.clone(), { headers: new Headers(req.headers) });
      paid.headers.set(d.header, d.value);
      const res = await base(paid);
      const pres = res.headers.get("payment-response") ?? res.headers.get("x-payment-response") ?? undefined;
      await this.settle(d.payment_id!, res.status, pres).catch(() => undefined);
      return res;
    }) as typeof fetch;
  }
}

function payFields(o: PayOptions): Record<string, unknown> {
  return {
    ...(o.purpose ? { purpose: o.purpose } : {}),
    ...(o.intent ? { intent: o.intent } : {}),
    ...(o.mandate ? { mandate: o.mandate } : {}),
    ...(o.stepUpId ? { step_up_id: o.stepUpId } : {}),
    ...(o.idempotencyKey ? { idempotency_key: o.idempotencyKey } : {}),
  };
}
