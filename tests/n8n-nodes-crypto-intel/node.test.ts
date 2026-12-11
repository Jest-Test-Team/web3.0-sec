import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";

const require = createRequire(import.meta.url);
const dist = "../../packages/n8n-nodes-crypto-intel/dist";
const { CryptoIntel } = require(`${dist}/nodes/CryptoIntel/CryptoIntel.node.js`);
const { MockProvider } = require(`${dist}/nodes/CryptoIntel/_generated/sdk/index.js`);
const { CryptoIntelGatewayApi } = require(`${dist}/credentials/CryptoIntelGatewayApi.credentials.js`);
const { CryptoIntelBcsApi } = require(`${dist}/credentials/CryptoIntelBcsApi.credentials.js`);
const pkg = JSON.parse(readFileSync(new URL("../../packages/n8n-nodes-crypto-intel/package.json", import.meta.url), "utf8"));

type Json = Record<string, any>;
interface Item { json: Json; pairedItem?: unknown }
interface HttpCall { cred?: string; method: string; url: string; headers: Record<string, string>; body?: string }

const mock = new MockProvider();
const addr = (t: string) => mock.find(t).address as string;

function run(params: Json, input: Item[] = [{ json: {} }], o: { continueOnFail?: boolean; http?: (c: HttpCall) => { status: number; body: string; headers?: Record<string, string> }; creds?: Json } = {}) {
  const calls: HttpCall[] = [];
  const defaults: Json = { provider: "mock", resource: "address", operation: "screen", chain: "ethereum", options: {}, flowOptions: {}, screenOptions: {}, sdnUrl: "", esploraUrl: "https://esplora.test/api", tronGridUrl: "https://trongrid.test" };
  const respond = async (cred: string | undefined, opts: Json) => {
    const c: HttpCall = { cred, method: opts.method, url: opts.url, headers: opts.headers, body: opts.body };
    calls.push(c);
    const r = o.http!(c);
    return { statusCode: r.status, headers: r.headers ?? {}, body: Buffer.from(r.body) };
  };
  const ctx = {
    getInputData: () => input,
    getNodeParameter: (name: string, i: number, fallback?: unknown) => {
      const v = { ...defaults, ...params }[name];
      if (v === undefined) {
        if (fallback !== undefined) return fallback;
        throw new Error(`no parameter ${name}`);
      }
      return typeof v === "function" ? v(i) : v;
    },
    getNode: () => ({ name: "Crypto Intel", type: "cryptoIntel", typeVersion: 1 }),
    getCredentials: async (name: string) => {
      const c = o.creds?.[name];
      if (!c) throw new Error(`no credentials ${name}`);
      return c;
    },
    continueOnFail: () => o.continueOnFail ?? false,
    helpers: {
      httpRequest: (opts: Json) => respond(undefined, opts),
      httpRequestWithAuthentication: function (this: unknown, cred: string, opts: Json) {
        return respond(cred, opts);
      },
    },
  };
  return new CryptoIntel().execute.call(ctx).then((r: Item[][]) => ({ out: r[0]!, calls }));
}

test("package metadata meets n8n community and verification rules", () => {
  assert.match(pkg.name, /^n8n-nodes-/);
  assert.ok(pkg.keywords.includes("n8n-community-node-package"));
  assert.equal(Object.keys(pkg.dependencies ?? {}).length, 0, "no runtime dependencies");
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.n8n.strict, true);
  assert.equal(pkg.publishConfig.provenance, true);
  assert.equal(pkg.n8n.credentials.length, 3);
  const d = new CryptoIntel().description;
  assert.equal(d.usableAsTool, true);
  const ops = d.properties.find((p: Json) => p.name === "operation").options;
  assert.ok(ops.every((op: Json) => typeof op.action === "string"));
  assert.match(new CryptoIntelBcsApi().displayName, /Unofficial/);
  assert.equal(new CryptoIntelGatewayApi().test.request.url, "/v1/usage");
});

test("mock provider: every operation, per item, with paired items", async () => {
  const items = [{ json: { a: "sanctioned-entity" } }, { json: { a: "clean-merchant" } }, { json: { a: "mixer-pool" } }];
  const address = (i: number) => addr(items[i]!.json.a);
  const { out } = await run({ address }, items);
  assert.deepEqual(out.map((o) => o.json.decision), ["block", "allow", "block"]);
  assert.deepEqual(out.map((o) => o.pairedItem), [{ item: 0 }, { item: 1 }, { item: 2 }]);
  assert.equal(out[0]!.json.sanctioned, true);
  assert.ok(out[0]!.json.reasons.includes("sanctioned"));

  const strict = await run({ address: addr("gambling-site"), screenOptions: { reviewLevel: "low", blockLevel: "severe" } });
  assert.equal(strict.out[0]!.json.decision, "review");

  for (const [operation, key] of [["getRiskScore", "score"], ["getLabels", "labels"], ["screenSanctions", "sanctioned"], ["getBehavior", "subject"], ["getFundFlow", "edges"]] as const) {
    const { out: o } = await run({ operation, address: addr("phishing-drainer") });
    assert.ok(key in o[0]!.json, operation);
  }
  const flow = await run({ operation: "getFundFlow", address: addr("phishing-drainer"), flowOptions: { to: "2026-01-01T00:15:00Z" } });
  assert.equal(flow.out[0]!.json.edges.length, 2, "time window filters flows");
});

test("credit budget, cache and usage within one execution", async () => {
  const a = addr("victim-1");
  const items = [{ json: {} }, { json: {} }, { json: {} }];
  const { out } = await run({ operation: "getRiskScore", address: (i: number) => (i < 2 ? a : addr("victim-2")), options: { budget: 1, includeUsage: true } }, items, { continueOnFail: true });
  assert.equal(out[0]!.json._usage.spent, 1);
  assert.equal(out[1]!.json._usage.cacheHits, 1, "identical lookup is cached");
  assert.equal(out[2]!.json.code, "budget_exceeded");
  await assert.rejects(run({ operation: "getRiskScore", address: "", options: {} }), /Address is empty/);
});

test("gateway provider goes through n8n's authenticated HTTP helper", async () => {
  const a = addr("exchange-hot");
  const risk = await mock.riskScore({ chain: "ethereum", address: a }, {});
  const { out, calls } = await run(
    { provider: "gateway", operation: "getRiskScore", address: a },
    [{ json: {} }],
    {
      creds: { cryptoIntelGatewayApi: { baseUrl: "http://gw.test/", apiKey: "k" } },
      http: () => ({ status: 200, body: JSON.stringify({ data: risk }), headers: { "x-request-id": "req-1", "x-credit-cost": "2" } }),
    },
  );
  assert.equal(out[0]!.json.score, risk.score);
  assert.equal(calls[0]!.cred, "cryptoIntelGatewayApi", "auth injected by n8n, not by the SDK");
  assert.equal(calls[0]!.url, `http://gw.test/v1/addresses/ethereum/${a}/risk`);
  assert.equal(calls[0]!.headers["x-api-key"], undefined);
  assert.match(calls[0]!.headers["x-request-id"]!, /.+/);

  const failed = await run({ provider: "gateway", operation: "getRiskScore", address: a }, [{ json: {} }], {
    continueOnFail: true,
    creds: { cryptoIntelGatewayApi: { baseUrl: "http://gw.test", apiKey: "k" } },
    http: () => ({ status: 503, body: JSON.stringify({ error: { code: "unavailable", message: "down" } }) }),
  });
  assert.equal(failed.out[0]!.json.code, "unavailable");
  const unsupported = await run({ provider: "gateway", operation: "getBehavior", address: a }, [{ json: {} }], {
    continueOnFail: true,
    creds: { cryptoIntelGatewayApi: { baseUrl: "http://gw.test", apiKey: "k" } },
    http: () => ({ status: 422, body: JSON.stringify({ error: { code: "unsupported", message: "no" } }) }),
  });
  assert.equal(unsupported.out[0]!.json.code, "unsupported");
});

test("OFAC provider screens against a downloaded SDN list; screen notes unscored risk", async () => {
  const sanctioned = "0x1da5821544e25c636c1417ba96ade4cf6d2f9b5a";
  const row = ['"36216"', '"EXAMPLE, Entity"', '"-0-"', '"CYBER2"', '"-0-"', '"-0-"', '"-0-"', '"-0-"', '"-0-"', '"-0-"', '"-0-"', `"Digital Currency Address - ETH ${sanctioned};"`].join(",");
  let downloads = 0;
  const http = (c: HttpCall) => {
    downloads++;
    assert.equal(c.url, "https://sdn.test/sdn.csv");
    return { status: 200, body: row + "\r\n", headers: { "last-modified": "Wed, 02 Dec 2026 00:00:00 GMT" } };
  };
  const { out } = await run({ provider: "ofac", sdnUrl: "https://sdn.test/sdn.csv", address: sanctioned }, [{ json: {} }], { http });
  assert.equal(out[0]!.json.decision, "block");
  assert.ok(out[0]!.json.reasons.includes("risk not scored by this provider"));
  assert.equal(out[0]!.json.sanctions.provenance.provider, "ofac");
  const again = await run({ provider: "ofac", sdnUrl: "https://sdn.test/sdn.csv", operation: "screenSanctions", address: addr("clean-merchant") }, [{ json: {} }], { http });
  assert.equal(again.out[0]!.json.sanctioned, false);
  assert.equal(downloads, 1, "SDN list cached between executions");
});

test("EVM RPC provider uses the credential's URL; screen fails cleanly when nothing applies", async () => {
  const seen: string[] = [];
  const http = (c: HttpCall) => {
    const req = JSON.parse(c.body!);
    seen.push(req.method);
    assert.equal(c.url, "https://rpc.test/v3/secret");
    const result: Json = { eth_blockNumber: "0x10", eth_getLogs: [] };
    return { status: 200, body: JSON.stringify({ jsonrpc: "2.0", id: req.id, result: result[req.method] ?? null }) };
  };
  const creds = { cryptoIntelEvmRpcApi: { rpcUrlSecret: "https://rpc.test/v3/secret", chain: "ethereum" } };
  const { out } = await run({ provider: "evm", operation: "getFundFlow", address: addr("clean-merchant") }, [{ json: {} }], { http, creds });
  assert.deepEqual(out[0]!.json.edges, []);
  assert.ok(seen.includes("eth_getLogs"));
  const unsupported = await run({ provider: "evm", operation: "getBehavior", address: addr("clean-merchant") }, [{ json: {} }], { http, creds, continueOnFail: true });
  assert.equal(unsupported.out[0]!.json.code, "unsupported");
  await assert.rejects(run({ provider: "evm", operation: "screen", address: addr("clean-merchant") }, [{ json: {} }], { http, creds }), /neither sanctions screening nor risk scoring/);
});
