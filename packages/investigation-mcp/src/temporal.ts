import type { Address, Label } from "crypto-intel-sdk";

/** Labels that were known for an address at a point in (transaction) time. */
export interface LabelsAsOf {
  subject: Address;
  as_of: string;
  labels: (Label & { valid_from?: string; valid_to?: string | null; recorded_at?: string })[];
  source: string;
}

/**
 * Bitemporal label history (Temporal Intelligence, N4). `labelsAsOf` must return only what was
 * recorded at or before `asOf`, so investigations and backtests are free of look-ahead bias.
 */
export interface TemporalSource {
  readonly name: string;
  labelsAsOf(a: Address, asOf: string, signal?: AbortSignal): Promise<LabelsAsOf>;
}

/**
 * HTTP client for a temporal-intel service:
 * GET {base}/v1/labels/{chain}/{address}?as_of={RFC3339} -> LabelsAsOf
 */
export class HttpTemporalSource implements TemporalSource {
  readonly name = "temporal-http";
  readonly #base: string;
  readonly #key: string | undefined;
  readonly #fetch: typeof fetch;

  constructor(o: { baseUrl: string; apiKey?: string; fetch?: typeof fetch }) {
    this.#base = o.baseUrl.replace(/\/+$/, "");
    this.#key = o.apiKey;
    this.#fetch = o.fetch ?? fetch;
  }

  async labelsAsOf(a: Address, asOf: string, signal?: AbortSignal): Promise<LabelsAsOf> {
    const url = `${this.#base}/v1/labels/${encodeURIComponent(a.chain)}/${encodeURIComponent(a.address)}?as_of=${encodeURIComponent(asOf)}`;
    const res = await this.#fetch(url, { headers: { accept: "application/json", ...(this.#key ? { authorization: `Bearer ${this.#key}` } : {}) }, ...(signal ? { signal } : {}) });
    if (!res.ok) throw new Error(`temporal source: HTTP ${res.status}`);
    return (await res.json()) as LabelsAsOf;
  }
}

/** Parse an RFC 3339 time or unix seconds into both forms. */
export function parseAsOf(v: unknown): { iso: string; unix: number } {
  const ms = typeof v === "number" ? v * 1000 : typeof v === "string" && /^\d+$/.test(v) ? Number(v) * 1000 : typeof v === "string" ? Date.parse(v) : NaN;
  if (!Number.isFinite(ms)) throw new Error("as_of must be RFC 3339 or unix seconds");
  return { iso: new Date(ms).toISOString(), unix: Math.floor(ms / 1000) };
}
