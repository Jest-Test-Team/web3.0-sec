// GENERATED: vendored from packages/sdk-typescript/src/http.ts. Do not edit.
import { ProviderError } from "./errors";
import { sha256Hex } from "./util";

export interface HttpOptions {
  provider: string;
  baseUrl: string;
  headers?: Record<string, string>;
  fetch?: typeof fetch;
  timeoutMs?: number;
  parseError?: (body: string) => { code?: string; message?: string };
}

export interface HttpResponse {
  status: number;
  text: string;
  sha256: string;
  requestId?: string;
  creditCost?: number;
  creditRemaining?: number;
}

const MAX_BODY = 16 << 20;

export function defaultParseError(body: string): { code?: string; message?: string } {
  try {
    const e = JSON.parse(body) as { error?: { code?: string; message?: string } };
    return { code: e.error?.code, message: e.error?.message };
  } catch {
    return { message: body.slice(0, 200) };
  }
}

const num = (v: string | null): number | undefined => (v && /^\d+$/.test(v) ? Number(v) : undefined);

/** JSON request with request-ID propagation, response hashing and error normalization. */
export async function request(o: HttpOptions, method: string, path: string, init: { query?: Record<string, string | number | undefined>; body?: unknown; requestId?: string; signal?: AbortSignal } = {}): Promise<HttpResponse> {
  const url = new URL(o.baseUrl.replace(/\/+$/, "") + path);
  for (const [k, v] of Object.entries(init.query ?? {})) if (v !== undefined) url.searchParams.set(k, String(v));
  const headers: Record<string, string> = { accept: "application/json", "user-agent": "crypto-intel-sdk/0.1", ...o.headers };
  if (init.body !== undefined) headers["content-type"] = "application/json";
  if (init.requestId) headers["x-request-id"] = init.requestId;
  const signals = [AbortSignal.timeout(o.timeoutMs ?? 30_000), ...(init.signal ? [init.signal] : [])];
  const res = await (o.fetch ?? fetch)(url, { method, headers, body: init.body === undefined ? undefined : JSON.stringify(init.body), signal: AbortSignal.any(signals) }).catch((e: unknown) => e as Error);
  if (res instanceof Error) throw new ProviderError({ provider: o.provider, code: "transport_error", message: res.message, requestId: init.requestId });
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.length > MAX_BODY) throw new ProviderError({ provider: o.provider, status: res.status, code: "response_too_large" });
  const text = new TextDecoder().decode(buf);
  const out: HttpResponse = {
    status: res.status,
    text,
    sha256: await sha256Hex(buf),
    requestId: res.headers.get("x-request-id") ?? init.requestId,
    creditCost: num(res.headers.get("x-credit-cost")),
    creditRemaining: num(res.headers.get("x-credit-remaining")),
  };
  if (!res.ok) {
    const { code, message } = (o.parseError ?? defaultParseError)(text);
    throw new ProviderError({ provider: o.provider, status: res.status, code: code || res.statusText || "http_error", message, requestId: out.requestId, retryAfterSeconds: num(res.headers.get("retry-after")) });
  }
  return out;
}

export interface Envelope<T> {
  data: T;
  meta: { request_id?: string; credit_cost?: number; credit_remaining?: number };
}

/** Decode {"data", "meta"}; body meta wins over headers. */
export function decode<T>(r: HttpResponse): Envelope<T> {
  const env = JSON.parse(r.text) as Envelope<T>;
  env.meta ??= {};
  env.meta.request_id ??= r.requestId;
  env.meta.credit_cost ??= r.creditCost;
  env.meta.credit_remaining ??= r.creditRemaining;
  return env;
}
