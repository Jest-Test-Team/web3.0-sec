import { UnsupportedError } from "./errors.ts";
import type { Address, AddressLabels, CallOptions, FlowQuery, FundFlow, RiskAssessment, SanctionsScreening, SourceProvenance, TxBehavior } from "./types.ts";

export const now = { fn: (): Date => new Date() };
export const timestamp = (): string => now.fn().toISOString().replace(/\.\d{3}Z$/, "Z");

export function newRequestId(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", data as BufferSource);
  return Array.from(new Uint8Array(d), (x) => x.toString(16).padStart(2, "0")).join("");
}

export function normalizeAddress(a: Address): Address {
  const address = /^0x/i.test(a.address) ? a.address.toLowerCase() : a.address;
  return { chain: String(a.chain).toLowerCase(), address };
}

export function provenance(provider: string, method: string, requestId?: string, extra: Partial<SourceProvenance> = {}): SourceProvenance {
  const p: SourceProvenance = { provider, method, retrieved_at: timestamp(), ...extra };
  if (requestId) p.request_id = requestId;
  return p;
}

/** Base class: every operation unsupported unless overridden. */
export abstract class BaseProvider {
  abstract readonly name: string;
  async riskScore(_a: Address, _o: CallOptions): Promise<RiskAssessment> { throw new UnsupportedError(); }
  async labels(_a: Address, _o: CallOptions): Promise<AddressLabels> { throw new UnsupportedError(); }
  async sanctions(_a: Address, _o: CallOptions): Promise<SanctionsScreening> { throw new UnsupportedError(); }
  async fundFlow(_a: Address, _q: FlowQuery, _o: CallOptions): Promise<FundFlow> { throw new UnsupportedError(); }
  async behavior(_a: Address, _o: CallOptions): Promise<TxBehavior> { throw new UnsupportedError(); }
}

/** Render raw / 10^dec as a decimal string without float rounding. */
export function formatUnits(raw: bigint, dec: number): string {
  if (dec <= 0) return raw.toString();
  const neg = raw < 0n;
  let s = (neg ? -raw : raw).toString();
  if (s.length <= dec) s = "0".repeat(dec - s.length + 1) + s;
  const whole = s.slice(0, s.length - dec);
  const frac = s.slice(s.length - dec).replace(/0+$/, "");
  return (neg ? "-" : "") + whole + (frac ? `.${frac}` : "");
}
