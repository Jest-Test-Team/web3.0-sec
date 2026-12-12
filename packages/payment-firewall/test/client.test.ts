import { test } from "node:test";
import assert from "node:assert/strict";
import { GatewayClient, GatewayError, createPaymentMcp, transactionId, decodeHeader } from "../src/index.ts";

test("transactionId matches the Go gateway (ceg-x402-binding-v1), including Go's HTML escaping", () => {
  assert.equal(
    transactionId({
      network: "eip155:84532",
      asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
      payTo: "0xE18537dde53124d77dc9311a7dead4a12a7d8480",
      amount: "10000",
      resource: "https://api.example/report?a=1&b=<2>",
    }),
    "tBHk-UYAzBIeA7P7QB6DdODC1aCI7xTrvuTQSErz5Is",
  );
  assert.deepEqual(decodeHeader(Buffer.from('{"a":1}').toString("base64")), { a: 1 });
});

test("refuses a plain-http gateway that is not loopback", () => {
  assert.throws(() => new GatewayClient({ url: "http://gateway.example:8402", token: "t" }), /https/);
  new GatewayClient({ url: "http://127.0.0.1:8402", token: "t" });
  new GatewayClient({ url: "https://gateway.example", token: "t" });
});

function fakeGateway(handler: (path: string, body: any, headers: Headers) => { status: number; body: unknown }) {
  const calls: { path: string; body: any; headers: Headers }[] = [];
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const u = new URL(String(input));
    const headers = new Headers(init?.headers);
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ path: u.pathname, body, headers });
    const r = handler(u.pathname, body, headers);
    return new Response(JSON.stringify(r.body), { status: r.status, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { f, calls };
}

test("client sends bearer token and maps errors", async () => {
  const { f, calls } = fakeGateway((p) => (p === "/v1/budget" ? { status: 200, body: { agent: "bot", window_seconds: 86400, assets: [] } } : { status: 401, body: { error: "unauthorized", message: "nope" } }));
  const c = new GatewayClient({ url: "http://127.0.0.1:8402/", token: "secret-token", fetch: f });
  assert.equal((await c.budget()).agent, "bot");
  assert.equal(calls[0]!.headers.get("authorization"), "Bearer secret-token");
  await assert.rejects(c.payment("x"), (e: unknown) => e instanceof GatewayError && e.status === 401 && e.code === "unauthorized");
});

test("evaluate returns denied and step-up decisions instead of throwing", async () => {
  const { f } = fakeGateway(() => ({ status: 403, body: { outcome: "denied", agent: "bot", reasons: [{ code: "PAYEE_SANCTIONED", severity: "deny", source: "kyt", message: "x" }] } }));
  const c = new GatewayClient({ url: "http://127.0.0.1:8402", token: "t", fetch: f });
  const d = await c.evaluate({ url: "https://m.example/x", paymentRequired: "e30=" });
  assert.equal(d.outcome, "denied");
});

test("MCP paid_fetch never exposes the signed payment and points step-ups at the approval page", async () => {
  const { f, calls } = fakeGateway(() => ({
    status: 200,
    body: {
      status: 402,
      header: {},
      body: "",
      paid: false,
      decision: { outcome: "step_up_required", agent: "bot", value: "SECRET-SIGNED-PAYMENT", header: "PAYMENT-SIGNATURE", step_up: { id: "su1", owner: "alice", summary: "pay", expires_at: "2026-12-12T00:00:00Z" } },
    },
  }));
  const c = new GatewayClient({ url: "http://127.0.0.1:8402", token: "t", fetch: f });
  const { server } = createPaymentMcp({ client: c, mandate: "open~~closed" });
  const r = (await server.handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "paid_fetch", arguments: { url: "https://m.example/r", purpose: "report", max_amount: "500000" } } })) as any;
  const txt = JSON.stringify(r);
  assert.ok(!txt.includes("SECRET-SIGNED-PAYMENT"));
  assert.equal(r.result.structuredContent.decision.step_up.approve_url, "http://127.0.0.1:8402/approve/su1");
  assert.equal(calls[0]!.body.mandate, "open~~closed");
  assert.deepEqual(calls[0]!.body.intent, { max_amount: "500000" });
  const bad = (await server.handle({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "paid_fetch", arguments: { url: "https://m.example/r", purpose: "x", max_amount: "1.5" } } })) as any;
  assert.equal(bad.result.isError, true);
});

test("wrapFetch pays a 402 once through the gateway and settles", async () => {
  let paidHeader: string | null = null;
  const merchant = (async (input: RequestInfo | URL) => {
    const req = input instanceof Request ? input : new Request(input);
    if (req.headers.get("payment-signature")) {
      paidHeader = req.headers.get("payment-signature");
      return new Response("ok", { status: 200, headers: { "payment-response": "cmVzcA==" } });
    }
    return new Response("{}", { status: 402, headers: { "payment-required": "cHI=" } });
  }) as typeof fetch;
  const { f, calls } = fakeGateway((p) =>
    p === "/v1/evaluate" ? { status: 200, body: { outcome: "approved", agent: "bot", payment_id: "p1", header: "PAYMENT-SIGNATURE", value: "signed" } } : { status: 200, body: { payment_id: "p1", status: "settled" } },
  );
  const c = new GatewayClient({ url: "http://127.0.0.1:8402", token: "t", fetch: f });
  const res = await c.wrapFetch(merchant, { purpose: "weather" })("https://m.example/weather");
  assert.equal(res.status, 200);
  assert.equal(paidHeader, "signed");
  assert.deepEqual(calls.map((c) => c.path), ["/v1/evaluate", "/v1/settle"]);
  assert.equal(calls[0]!.body.payment_required, "cHI=");
  assert.deepEqual(calls[1]!.body, { payment_id: "p1", status: 200, payment_response: "cmVzcA==" });
});
