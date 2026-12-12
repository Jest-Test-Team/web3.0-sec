// End-to-end against the real Go gateway and its mock x402 merchant. Skipped when Go is missing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { GatewayClient, createPaymentMcp } from "../src/index.ts";

const hasGo = spawnSync("go", ["version"]).status === 0;
const svc = resolve(import.meta.dirname, "../../../services/payment-gateway");

function waitLine(p: ChildProcess, stream: "stdout" | "stderr", re: RegExp): Promise<RegExpMatchArray> {
  return new Promise((ok, fail) => {
    const rl = createInterface({ input: p[stream]! });
    const t = setTimeout(() => fail(new Error("timeout waiting for " + re)), 120_000);
    rl.on("line", (l) => {
      const m = l.match(re);
      if (m) {
        clearTimeout(t);
        ok(m);
      }
    });
    p.on("exit", (c) => fail(new Error("exited " + c)));
  });
}

test("pays, denies and budgets through the real gateway", { skip: !hasGo && "go not installed", timeout: 300_000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pgw-"));
  const bin = join(dir, "payment-gateway");
  const b = spawnSync("go", ["build", "-o", bin, "./cmd/payment-gateway"], { cwd: svc, stdio: "inherit" });
  assert.equal(b.status, 0);
  const key = spawnSync(bin, ["keygen", "-out", join(dir, "pay.key")]);
  assert.equal(key.status, 0);
  const mock = spawn(bin, ["mock", "-listen", "127.0.0.1:0"], { stdio: ["ignore", "pipe", "pipe"] });
  t.after(() => mock.kill());
  const base = (await waitLine(mock, "stdout", /on (http:\/\/\S+)/))[1]!;
  writeFileSync(
    join(dir, "gw.json"),
    JSON.stringify({
      listen: "127.0.0.1:0",
      signers: { hot: { kind: "local", key_file: join(dir, "pay.key") } },
      allow_private_networks: true,
      agents: [{ id: "bot", signer: "hot", assets: [{ network: "eip155:84532", asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e", symbol: "USDC", decimals: 6, per_payment_max: "100000", window_max: "25000" }] }],
    }),
  );
  const token = "it-token-0123456789abcdef";
  const gw = spawn(bin, ["serve", "-config", join(dir, "gw.json")], { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, CEG_PAYMENT_GATEWAY_TOKENS: `bot:${token}` } });
  t.after(() => gw.kill());
  const addr = (await waitLine(gw, "stderr", /"addr":"([^"]+)"/))[1]!;
  const client = new GatewayClient({ url: `http://${addr}`, token });

  const ok = await client.fetch(`${base}/weather`, { purpose: "forecast for the user" });
  assert.equal(ok.status, 200);
  assert.equal(ok.paid, true);
  assert.equal(ok.decision?.outcome, "approved");
  assert.equal(ok.decision?.value, undefined);
  assert.match(ok.text(), /Taipei/);

  const inj = await client.fetch(`${base}/injected`, { purpose: "weather" });
  assert.equal(inj.paid, false);
  assert.ok(inj.decision?.reasons?.some((r) => r.code === "PROMPT_INJECTION"));

  const sanc = await client.fetch(`${base}/sanctioned`, { purpose: "data" });
  assert.ok(sanc.decision?.reasons?.some((r) => r.code === "PAYEE_SANCTIONED"));

  const { server } = createPaymentMcp({ client });
  const call = async (name: string, args: object) => ((await server.handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } })) as any).result;
  const second = await call("paid_fetch", { url: `${base}/weather`, purpose: "again" });
  assert.equal(second.structuredContent.paid, true);
  const third = await call("paid_fetch", { url: `${base}/weather`, purpose: "again" });
  assert.equal(third.structuredContent.paid, false); // 3 x 0.01 > 0.025 window
  assert.equal(third.structuredContent.decision.outcome, "denied");
  const budget = await call("payment_budget", {});
  assert.equal(budget.structuredContent.assets[0].used, "20000");
  const st = await call("payment_status", { payment_id: ok.decision!.payment_id });
  assert.equal(st.structuredContent.status, "settled");
});
