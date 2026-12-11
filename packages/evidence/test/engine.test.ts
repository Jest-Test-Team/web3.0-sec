import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { EvidenceEngine, anchorFrom, collect, Rpc, WasmCallError } from "../src/index.ts";

const fx = JSON.parse(readFileSync(new URL("../../../crates/evidence-core/testdata/anvil-block.json", import.meta.url), "utf8"));
const hash: string = fx.block.hash;
const eng = new EvidenceEngine();

function sample() {
  return eng.build({
    id: "ts-1",
    case: { case_id: "C-TS", title: "TS binding" },
    actor: "Analyst",
    blocks: [{ chain: "ethereum", chain_id: 31337, block: fx.block, finalized: 1e9 }],
    transactions: [{ chain: "ethereum", chain_id: 31337, block_hash: hash, tx_hash: fx.tx_hashes[0], raw_txs: fx.raw_txs, receipts: fx.receipts }],
    accounts: [{ chain: "ethereum", chain_id: 31337, block_hash: hash, proof: fx.account_proof }],
    intel: [{ op: "risk_score", data: { level: "high" }, provenance: [{ provider: "mock", method: "risk_score", retrieved_at: "2026-12-01T00:00:00Z" }] }],
    files: [{ name: "notes.txt", media_type: "text/plain", content: new TextEncoder().encode("notes") }],
    assertions: [{ statement: "included", basis: "fact", confidence: 1, supports: [`tx:${fx.tx_hashes[0]}`] }],
  });
}

test("build, sign, custody, verify", () => {
  const key = eng.keygen(new Uint8Array(32).fill(9));
  let b = eng.sign(sample(), key, "Analyst");
  b = eng.custody(b, "Lab B", "transferred", "courier", key);
  const { secret: _s, ...pub } = key;
  const r = eng.verify({
    bundle: b,
    anchors: [{ chain_id: 31337, block_hash: hash }],
    trustKeys: [pub],
    files: { "notes.txt": new TextEncoder().encode("notes") },
    requireAnchor: true,
    requireSignature: true,
  });
  assert.equal(r.valid, true, JSON.stringify(r.checks.filter((c) => c.status === "fail")));
  assert.equal(r.anchored, true);
  assert.equal(r.signed, true);
  assert.equal(r.facts, 1);
  assert.equal(r.observed_claims, 1);
  assert.equal(eng.digest(b), b.digest);
  assert.ok(JSON.stringify(eng.exportCase(b)).includes("case-investigation:Investigation"));
});

test("tampering and malformed input fail verification", () => {
  const b = sample();
  const forged = JSON.stringify(b).replace('"TS binding"', '"Forged"');
  assert.equal(eng.verify({ bundle: forged }).valid, false);
  assert.equal(eng.verify({ bundle: "{not json" }).valid, false);
});

test("inconsistent inputs are rejected at build time", () => {
  assert.throws(
    () =>
      eng.build({
        id: "x",
        case: { case_id: "c", title: "t" },
        actor: "a",
        blocks: [{ chain: "ethereum", chain_id: 31337, block: { ...fx.block, hash: `0x${"00".repeat(32)}` } }],
      }),
    (e: unknown) => e instanceof WasmCallError && e.code === "invalid_input",
  );
});

test("header hash and trie helpers", () => {
  assert.equal(eng.headerHash(fx.block), hash);
  assert.throws(() => eng.trieVerify(`0x${"11".repeat(32)}`, "0x80", []));
});

test("collect via a stubbed JSON-RPC endpoint", async () => {
  const table: Record<string, (p: unknown[]) => unknown> = {
    eth_chainId: () => "0x7a69",
    eth_getBlockByNumber: () => fx.block,
    eth_getTransactionReceipt: () => fx.receipts[0],
    eth_getBlockByHash: () => fx.block,
    eth_getRawTransactionByHash: (p) => fx.raw_txs[fx.tx_hashes.indexOf(p[0])],
    eth_getBlockReceipts: () => fx.receipts,
    eth_getProof: () => fx.account_proof,
  };
  const stub = (async (_url: string, init: RequestInit) => {
    const req = JSON.parse(init.body as string);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: table[req.method]!(req.params) }));
  }) as typeof fetch;
  const rpc = new Rpc("https://user:secret@rpc.example/v1/APIKEY?x=1", stub);
  const input = await collect(rpc, { case: { case_id: "C", title: "t" }, actor: "a", txs: [fx.tx_hashes[0]], accounts: [fx.account_proof.address] });
  assert.equal(input.blocks!.length, 1);
  assert.equal(input.blocks![0]!.provenance![0]!.provider, "rpc:rpc.example", "no credentials or key in provenance");
  const b = eng.build(input);
  const anchor = await anchorFrom([rpc, rpc], 31337, Number.parseInt(fx.block.number, 16));
  assert.equal(eng.verify({ bundle: b, anchors: [anchor], requireAnchor: true }).valid, true);
});
