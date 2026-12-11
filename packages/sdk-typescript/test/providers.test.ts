import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { IntelClient, MockProvider, BcsProvider, OfacProvider, SdnList, EvmProvider, EsploraProvider, TronGridProvider, ProviderError, UnsupportedError, CreditGuard, TRANSFER_TOPIC, formatUnits, CegHttpProvider } from "../src/index.ts";

async function serve(handler: (req: IncomingMessage, body: string, res: ServerResponse) => void): Promise<{ url: string; close: () => void }> {
  const srv = createServer((req, res) => { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => handler(req, b, res)); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, close: () => srv.close() };
}
const json = (res: ServerResponse, status: number, v: unknown, headers: Record<string, string> = {}) => { res.writeHead(status, { "content-type": "application/json", ...headers }); res.end(JSON.stringify(v)); };

test("mock provider matches Go SDK semantics", async () => {
  const m = new MockProvider();
  const c = new IntelClient([m], { guard: new CreditGuard({ defaultCost: 5, budget: 1000 }) });
  const s = m.find("sanctioned-entity")!;
  const r = await c.riskScore({ chain: s.chain, address: s.address.toUpperCase().replace("0X", "0x") }, { requestId: "rid-1" });
  assert.equal(r.level, "severe");
  assert.equal(r.sanctioned, true);
  assert.equal(r.provenance.request_id, "rid-1");
  const d = m.find("phishing-drainer")!;
  const one = await c.fundFlow({ chain: d.chain, address: d.address });
  assert.equal(one.edges.length, 4); // same expectation as the Go test
  const three = await c.fundFlow({ chain: d.chain, address: d.address }, { depth: 3 });
  assert.equal(Math.max(...three.edges.map((e) => e.hop)), 3);
  assert.equal((await c.behavior({ chain: d.chain, address: d.address })).patterns.length, 2);
  await assert.rejects(c.riskScore({ chain: "solana", address: "x" }), UnsupportedError);
});

test("BCS provider maps the documented API shapes", async () => {
  const srv = await serve((req, body, res) => {
    if (req.headers["x-api-key"] !== "test-key") return json(res, 401, { error: { code: "unauthorized", message: "unauthorized: missing api key" } });
    const rid = String(req.headers["x-request-id"] ?? "");
    const h = { "x-request-id": rid, "x-credit-cost": "5", "x-credit-remaining": "995" };
    const url = new URL(req.url!, "http://x");
    if (url.pathname === "/v1/address/risk-score") {
      assert.equal(JSON.parse(body).detail, "full");
      return json(res, 200, { data: { rule_version: "r1", results: [{ address: "TS1", chain: "trx", risk_level: "severe", score: 99, categories: ["sanctions", "exposure:sanctions"], reasons: ["listed on OFAC SDN"] }] }, meta: { request_id: rid, credit_cost: 5, credit_remaining: 990 } }, h);
    }
    if (url.pathname === "/v1/labels") return json(res, 200, { data: { label: { confidence: 0.9, entity_name: "Example Exchange", labels: ["exchange", "exchange_hot_wallet"] } }, meta: { request_id: "l1" } }, h);
    if (url.pathname === "/v1/transactions") return json(res, 200, { data: { transactions: [
      { from: { address: "TA" }, to: { address: "TS1" }, symbol: "usdt", value: "12.5", tx_hash: "aa", timestamp: 1, success: true },
      { from: { address: "TS1" }, to: { address: "TB" }, symbol: "trx", value: "1", tx_hash: "bb", timestamp: 2, success: false }] }, meta: {} }, h);
    if (url.pathname === "/v1/address/behavior") return json(res, 200, { data: { dimensions: { behavior: { behaviors: [
      { code: "rapid_in_out", severity: "high", ever_detected: true, occurrence_count: 3 }, { code: "burner_wallet", severity: "medium", ever_detected: false }] } } }, meta: {} }, h);
    json(res, 429, { error: { code: "rate_limited", message: "slow down" } }, { "retry-after": "7" });
  });
  try {
    const p = new BcsProvider({ apiKey: "test-key", baseUrl: srv.url });
    const tron = { chain: "tron", address: "TS1" };
    const r = await p.riskScore(tron, { requestId: "rid-42" });
    assert.deepEqual([r.level, r.score, r.sanctioned, r.provenance.request_id, r.provenance.credit_remaining], ["severe", 99, true, "rid-42", 990]);
    assert.equal(r.provenance.response_sha256?.length, 64);
    assert.deepEqual(r.labels.map((l) => l.name), ["sanctions"]);
    assert.equal((await p.sanctions(tron, {})).hits[0]?.list, "bcs:sanctions");
    const l = await p.labels({ chain: "ethereum", address: "0xabc" }, {});
    assert.deepEqual([l.labels.length, l.labels[0]?.entity, l.labels[1]?.category], [2, "Example Exchange", "exchange"]);
    assert.equal((await p.fundFlow(tron, {}, {})).edges.length, 1);
    const b = await p.behavior({ chain: "ethereum", address: "0xabc" }, {});
    assert.deepEqual(b.patterns.map((x) => x.severity), ["high"]);
    await assert.rejects(new BcsProvider({ apiKey: "wrong", baseUrl: srv.url }).labels(tron, {}), (e: unknown) => e instanceof ProviderError && e.status === 401 && !e.retryable);
    await assert.rejects(new BcsProvider({ apiKey: "test-key", baseUrl: srv.url + "/x" }).labels(tron, {}), (e: unknown) => e instanceof ProviderError && e.status === 429 && e.retryAfterSeconds === 7 && e.retryable);
    assert.throws(() => new BcsProvider({ apiKey: "" }));
  } finally {
    srv.close();
  }
});

test("OFAC SDN parsing is chain-aware", async () => {
  const csv = readFileSync(new URL("../../../go/intel-sdk/providers/ofac/testdata/sdn_sample.csv", import.meta.url), "utf8");
  const l = SdnList.parse(csv, "2026-01-01");
  assert.equal(l.entries.length, 4);
  assert.equal(l.lookup({ chain: "ethereum", address: "0x00000000000000000000000000000000000dead1" }).length, 1);
  assert.equal(l.lookup({ chain: "ethereum", address: "TExampleSyntheticTronAddress000001" }).length, 0);
  assert.equal(l.lookup({ chain: "polygon", address: "0x00000000000000000000000000000000000DEAD2" }).length, 1);
  const s = await new OfacProvider(l).sanctions({ chain: "bitcoin", address: "bc1qexamplesyntheticaddress000000000000" }, {});
  assert.equal(s.hits[0]?.entry_id, "99901");
});

test("chain providers: EVM logs, Esplora, TronGrid", async () => {
  const subject = "0x1111111111111111111111111111111111111111";
  const topic = (a: string) => "0x" + "0".repeat(24) + a.slice(2);
  const rpc = await serve((_req, body, res) => {
    const { id, method, params } = JSON.parse(body);
    let result: unknown;
    if (method === "eth_blockNumber") result = "0x64";
    if (method === "eth_getLogs") result = params[0].topics[1] === null
      ? [{ address: "0xToken", topics: [TRANSFER_TOPIC, topic("0x2222222222222222222222222222222222222222"), topic(subject)], data: "0x16e360", blockNumber: "0x10", transactionHash: "0xin", logIndex: "0x0" }]
      : [{ address: "0xToken", topics: [TRANSFER_TOPIC, topic(subject), topic("0x3333333333333333333333333333333333333333")], data: "0x01", blockNumber: "0x20", transactionHash: "0xout", logIndex: "0x1" },
         { address: "0xNFT", topics: [TRANSFER_TOPIC, topic(subject), topic(subject), "0x01"], data: "0x", blockNumber: "0x20", transactionHash: "0xnft", logIndex: "0x2" }];
    if (method === "eth_call") result = "0x" + "0".repeat(63) + "6";
    if (method === "eth_getBlockByNumber") result = { timestamp: params[0] === "0x10" ? "0x64" : "0xc8" };
    json(res, 200, { jsonrpc: "2.0", id, result });
  });
  const esplora = await serve((_req, _b, res) => json(res, 200, [
    { txid: "t1", vin: [{ prevout: { scriptpubkey_address: "bc1qs", value: 100000 } }], vout: [{ scriptpubkey_address: "bc1qp", value: 60000 }, { scriptpubkey_address: "bc1qs", value: 39000 }], status: { confirmed: true, block_time: 200 } },
    { txid: "t2", vin: [{ prevout: { scriptpubkey_address: "bc1qx", value: 1 } }], vout: [{ scriptpubkey_address: "bc1qs", value: 123456789 }], status: { confirmed: false } }]));
  const tron = await serve((req, _b, res) => { assert.equal(req.headers["tron-pro-api-key"], "k"); json(res, 200, { data: [{ transaction_id: "abc", from: "TA", to: "TS", value: "2500000", block_timestamp: 1767225600000, token_info: { symbol: "USDT", decimals: 6 } }], meta: {} }); });
  try {
    const f = await new EvmProvider({ rpcUrl: rpc.url }).fundFlow({ chain: "ethereum", address: subject }, {}, {});
    assert.deepEqual(f.edges.map((e) => [e.amount, e.timestamp, e.asset]), [["1.5", 100, "0xtoken"], ["0.000001", 200, "0xtoken"]]);
    const b = await new EsploraProvider({ baseUrl: esplora.url }).fundFlow({ chain: "bitcoin", address: "bc1qs" }, {}, {});
    assert.deepEqual(b.edges.map((e) => [e.from, e.to, e.amount]), [["bc1qs", "bc1qp", "0.0006"], ["bc1qx", "bc1qs", "1.23456789"]]);
    const t = await new TronGridProvider({ baseUrl: tron.url, apiKey: "k" }).fundFlow({ chain: "tron", address: "TS" }, {}, {});
    assert.deepEqual(t.edges.map((e) => [e.amount, e.timestamp]), [["2.5", 1767225600]]);
    assert.equal(formatUnits(12000000000000000000n, 18), "12");
  } finally {
    rpc.close(); esplora.close(); tron.close();
  }
});

test("ceghttp provider maps 422 to UnsupportedError", async () => {
  const srv = await serve((req, _b, res) => {
    if (req.url!.includes("/solana/")) return json(res, 422, { error: { code: "unsupported", message: "no" } });
    json(res, 200, { data: { subject: { chain: "ethereum", address: "0x1" }, score: 0, level: "none", labels: [], sanctioned: false, provenance: { provider: "mock", method: "m", retrieved_at: "t" } }, meta: { request_id: "r" } });
  });
  try {
    const p = new CegHttpProvider({ baseUrl: srv.url });
    assert.equal((await p.riskScore({ chain: "ethereum", address: "0x1" }, {})).level, "none");
    await assert.rejects(p.labels({ chain: "solana", address: "x" }, {}), UnsupportedError);
  } finally {
    srv.close();
  }
});
