import { createHash } from "node:crypto";

/** Go's encoding/json escapes these; match it byte for byte. */
const goEscape = (s: string) => s.replace(/[<>&\u2028\u2029]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));

/**
 * AP2 `transaction_id` for an x402 payment under the gateway's `ceg-x402-binding-v1` profile:
 * base64url(SHA-256(JSON {amount, asset, network, payTo, resource})) with addresses lower-cased.
 * Put it in the closed Payment Mandate so it can only authorize this one payment.
 */
export function transactionId(p: { network: string; asset: string; payTo: string; amount: string; resource: string }): string {
  const json = goEscape(JSON.stringify({ amount: p.amount, asset: p.asset.toLowerCase(), network: p.network, payTo: p.payTo.toLowerCase(), resource: p.resource }));
  return createHash("sha256").update(json).digest("base64url");
}

/** Decode an x402 header value (base64 JSON). */
export function decodeHeader<T = unknown>(value: string): T {
  return JSON.parse(Buffer.from(value, "base64").toString("utf8")) as T;
}
