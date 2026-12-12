import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { IntentVerifier, intentMcpServer, WasmCallError, type Caller, type KeyFile } from "../src/index.ts";

const v = new IntentVerifier();
const read = (p: string) => JSON.parse(readFileSync(new URL(p, import.meta.url), "utf8"));
const transferReq = read("../../../go/intent/examples/transfer-request.json");
const erc20 = read("../../../crates/intent-verifier/testdata/erc20-descriptor.json");

test("EIP-712 spec vector", () => {
  const mail = {
    types: {
      EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "chainId", type: "uint256" }, { name: "verifyingContract", type: "address" }],
      Person: [{ name: "name", type: "string" }, { name: "wallet", type: "address" }],
      Mail: [{ name: "from", type: "Person" }, { name: "to", type: "Person" }, { name: "contents", type: "string" }],
    },
    primaryType: "Mail",
    domain: { name: "Ether Mail", version: "1", chainId: 1, verifyingContract: "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC" },
    message: { from: { name: "Cow", wallet: "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826" }, to: { name: "Bob", wallet: "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB" }, contents: "Hello, Bob!" },
  };
  assert.equal(v.hashTypedData(mail).digest, "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
});

test("verify: approved with clear signing, rejected when swapped", () => {
  const ok = v.verify({ ...transferReq, descriptors: [erc20] });
  assert.equal(ok.decision, "approved");
  assert.equal(ok.clear_sign?.fields[1]?.value, "100 USDC");
  const bad = v.verify(read("../../../go/intent/examples/swapped-recipient-request.json"));
  assert.equal(bad.decision, "rejected");
  assert.ok(bad.reasons.some((r) => r.code === "RECIPIENT_MISMATCH"));
  const phish = v.verify(read("../../../go/intent/examples/permit-phishing-request.json"));
  assert.ok(phish.reasons.some((r) => r.code === "PERMIT_SIGNATURE"));
});

test("errors are structured", () => {
  assert.throws(() => v.decode("0xdeadbeef"), (e: unknown) => e instanceof WasmCallError && e.code === "decode_failed");
});

/** ceg-signing Ed25519 key file from a fixed seed; the WASM side re-derives and checks the kid. */
function testKey(): KeyFile {
  const seed = Buffer.alloc(32);
  seed[0] = 9;
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  const x = createPublicKey(priv).export({ format: "jwk" }).x!;
  const pub = Buffer.from(x, "base64url");
  const kid = createHash("sha256").update(Buffer.concat([Buffer.from("ed25519\0"), pub])).digest("hex").slice(0, 32);
  return { alg: "ed25519", kid, public: x, secret: seed.toString("base64url") };
}

test("bind and check", () => {
  const key = testKey();
  const signed = v.bind(transferReq, key, { now: 1000, ttl: 60, approver: "ops" });
  assert.equal(signed.record.decision, "approved");
  const { secret: _s, ...pub } = key;
  assert.equal(v.checkBinding(signed, transferReq.payload, [pub], { now: 1010 }).ok, true);
  const swapped = read("../../../go/intent/examples/swapped-recipient-request.json").payload;
  assert.equal(v.checkBinding(signed, swapped, [pub], { now: 1010 }).ok, false);
  assert.equal(v.checkBinding(signed, transferReq.payload, [pub], { now: 2000 }).ok, false);
});

test("proxy and simulation drivers with a fake RPC", async () => {
  const fake: Caller = {
    async call<T>(method: string, params: unknown[]): Promise<T> {
      const a = String(params[0]);
      if (method === "eth_getCode") return (a.includes("2222") ? "0x6001" : "0x6080") as T;
      if (method === "eth_getStorageAt") return (a.includes("1111") && String(params[1]).includes("360894a1") ? "0x" + "2".repeat(40).padStart(64, "0") : "0x0") as T;
      if (method === "eth_simulateV1") throw new Error("method not found");
      if (method === "debug_traceCall") return { type: "CALL", from: "0x" + "a".repeat(40), to: "0x" + "b".repeat(40), value: "0x10" } as T;
      throw new Error(method);
    },
  };
  const r = await v.resolveProxy(fake, "0x" + "1".repeat(40));
  assert.equal(r.implementation, "0x" + "2".repeat(40));
  const e = await v.simulate(fake, { from: "0x" + "a".repeat(40), to: "0x" + "b".repeat(40), value: "16" });
  assert.equal(e.source, "debug_traceCall");
  assert.equal(e.deltas.length, 2);
});

test("MCP server lists read-only tools and verifies", async () => {
  const s = intentMcpServer({ verifier: v });
  const list = (await s.handle({ jsonrpc: "2.0", id: 1, method: "tools/list" })) as { result: { tools: { name: string; annotations: { readOnlyHint: boolean } }[] } };
  assert.ok(list.result.tools.length >= 7);
  assert.ok(list.result.tools.every((t) => t.annotations.readOnlyHint));
  const res = (await s.handle({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "verify_intent", arguments: { intent: transferReq.intent, payload: transferReq.payload } } })) as { result: { isError?: boolean; structuredContent?: { decision: string }; content: { text: string }[] } };
  assert.ok(!res.result.isError);
  assert.match(res.result.content[0]!.text, /"approved"/);
  const noRpc = (await s.handle({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "resolve_proxy", arguments: { address: "0x" + "1".repeat(40) } } })) as { result: { isError: boolean; content: { text: string }[] } };
  assert.equal(noRpc.result.isError, true);
});
