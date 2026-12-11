import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { EvidenceEngine } from "ceg-evidence";
import { CreditGuard, IntelClient, MockProvider } from "crypto-intel-sdk";
import { CaseStore, createInvestigationMcp, HttpTemporalSource, parseAsOf, type TemporalSource } from "../src/index.ts";

const mock = new MockProvider();
const at = (t: string) => mock.find(t)!.address;
const ev = new EvidenceEngine();
const key = ev.keygen(new Uint8Array(32).fill(7));

type R = { result?: { isError: boolean; structuredContent: Record<string, any> }; error?: { code: number } };

function setup(o: { budget?: number; temporal?: TemporalSource; dir?: string; policy?: any } = {}) {
  const client = new IntelClient([new MockProvider()], { guard: new CreditGuard({ budget: o.budget ?? 0, defaultCost: 1, windowMs: 3_600_000, cacheTtlMs: 60_000 }) });
  const { server, cases } = createInvestigationMcp({
    client,
    key,
    cases: new CaseStore(o.dir ? { dir: o.dir } : {}),
    ...(o.temporal ? { temporal: o.temporal } : {}),
    ...(o.policy ? { policy: o.policy } : {}),
  });
  let id = 0;
  const call = async (name: string, args: object = {}, principal = "analyst") =>
    (await server.handle({ jsonrpc: "2.0", id: ++id, method: "tools/call", params: { name, arguments: args } }, { principal })) as R;
  const ok = async (name: string, args: object = {}) => {
    const r = await call(name, args);
    assert.equal(r.result?.isError, false, `${name}: ${JSON.stringify(r)}`);
    return r.result!.structuredContent;
  };
  const code = async (name: string, args: object = {}, principal?: string) => (await call(name, args, principal)).result?.structuredContent.error?.code;
  return { server, cases, call, ok, code, client };
}

test("tool surface: intel tools gain case_id; workflow tools are present", async () => {
  const { server } = setup();
  const r = (await server.handle({ jsonrpc: "2.0", id: 1, method: "tools/list" }, { principal: "analyst" })) as { result: { tools: { name: string; inputSchema: any; annotations: any }[] } };
  const names = r.result.tools.map((t) => t.name);
  for (const n of ["intel_risk_score", "trace_funds", "labels_as_of", "case_open", "case_add_note", "evidence_build", "evidence_verify"]) assert.ok(names.includes(n), n);
  assert.ok(r.result.tools.find((t) => t.name === "intel_labels")!.inputSchema.properties.case_id);
  assert.equal(r.result.tools.find((t) => t.name === "trace_funds")!.annotations.readOnlyHint, true);
});

test("trace_funds follows the peel chain and stops at the mixer and the bridge", async () => {
  const { ok } = setup();
  const t = await ok("trace_funds", { chain: "ethereum", address: at("phishing-drainer") });
  const stops = Object.fromEntries(t.endpoints.map((n: any) => [n.address, n.stop_reason]));
  assert.equal(stops[at("mixer-pool")], "category");
  assert.equal(stops[at("bridge-router")], "category");
  assert.ok(!t.nodes.some((n: any) => n.address === at("burner-wallet")), "does not expand through the mixer");
  const reached = Object.fromEntries(t.reached.map((r: any) => [r.address, r.amount]));
  assert.deepEqual(reached, { [at("mixer-pool")]: "10", [at("bridge-router")]: "7.2" });
  assert.equal(t.truncated, false);

  // as_of cuts the graph at a point in time: the bridge transfer happened after it.
  const early = await ok("trace_funds", { chain: "ethereum", address: at("phishing-drainer"), as_of: new Date(1767229250 * 1000).toISOString() });
  assert.ok(early.reached.some((r: any) => r.address === at("mixer-pool")));
  assert.ok(!early.nodes.some((n: any) => n.address === at("bridge-router")));

  // Inbound tracing from the drainer finds the victims; empty stop list follows through the mixer.
  const inbound = await ok("trace_funds", { chain: "ethereum", address: at("phishing-drainer"), direction: "in", max_hops: 1 });
  assert.equal(inbound.edges.length, 3);
  const through = await ok("trace_funds", { chain: "ethereum", address: at("phishing-drainer"), stop_categories: [], max_hops: 6 });
  assert.ok(through.nodes.some((n: any) => n.address === at("exchange-deposit")));
});

test("trace returns a partial graph when the credit budget runs out", async () => {
  const { ok, code } = setup({ budget: 3 });
  const t = await ok("trace_funds", { chain: "ethereum", address: at("phishing-drainer"), label_endpoints: false });
  assert.equal(t.stopped, "budget_exceeded");
  assert.equal(t.truncated, true);
  assert.ok(t.edges.length >= 1);
  assert.equal(await code("intel_risk_score", { chain: "ethereum", address: at("victim-1") }), "budget_exceeded");
});

test("case workflow: observations, notes, signed evidence bundle, verification, tamper detection", async () => {
  const { ok, code, cases } = setup();
  const { case_id } = await ok("case_open", { title: "Drainer CASE", case_id: "DRAIN-1" });
  assert.equal(await code("case_open", { title: "dup", case_id }), "case_exists");
  const risk = await ok("intel_risk_score", { chain: "ethereum", address: at("phishing-drainer"), case_id });
  assert.equal(risk.observation_id, "obs-1");
  const trace = await ok("trace_funds", { chain: "ethereum", address: at("phishing-drainer"), case_id });
  assert.equal(trace.observation_id, "obs-2");
  await ok("case_add_note", { case_id, text: "Drainer funds reached a mixer within 15 minutes.", basis: "inference" });
  assert.equal(await code("case_add_note", { case_id, text: "x", basis: "rumour" }), "invalid_argument");
  assert.equal(await code("intel_labels", { chain: "ethereum", address: at("victim-1"), case_id: "../etc" }), "invalid_argument");
  assert.equal(await code("intel_labels", { chain: "ethereum", address: at("victim-1"), case_id: "NOPE" }), "unknown_case");

  const got = await ok("case_get", { case_id });
  assert.equal(got.observations.length, 2);
  assert.equal(got.observations[0].result, undefined, "results only on request");
  assert.ok((await ok("case_get", { case_id, include_results: true })).observations[0].result);

  assert.equal(
    await code("evidence_build", { case_id, assertions: [{ statement: "x", basis: "fact", confidence: 1, supports: ["obs-9"] }] }),
    "invalid_argument",
  );
  const built = await ok("evidence_build", {
    case_id,
    assertions: [
      { statement: "The drainer is labelled fraud by the provider.", basis: "inference", confidence: 0.8, supports: ["obs-1"] },
      { statement: "10 ETH from the drainer reached a mixer.", basis: "inference", confidence: 0.9, supports: ["obs-2"], method: "trace_funds" },
    ],
  });
  assert.equal(built.valid, true);
  assert.equal(built.signed, true);
  assert.equal(built.items, 3, "two observations and the notes file");
  const bundle = built.bundle;
  assert.equal(bundle.assertions.length, 2);
  assert.ok(bundle.assertions[1].supports[0].startsWith("intel:trace_funds:"));
  assert.ok(bundle.items.find((i: any) => i.type === "intel" && i.op === "intel_risk_score").provenance[0].provider === "mock");

  const v = await ok("evidence_verify", { bundle });
  assert.equal(v.valid, true);
  assert.equal(v.signed, true);
  assert.equal(v.observed_claims, 2);
  const tampered = structuredClone(bundle);
  tampered.items[0].data.result.result.score = 0;
  assert.equal((await ok("evidence_verify", { bundle: tampered })).valid, false);
  assert.equal(cases.get(case_id).evidence.length, 1);
});

test("labels_as_of uses the label history source and never falls back to current labels", async () => {
  const a = { chain: "ethereum", address: at("mixer-pool") };
  assert.equal(await setup().code("labels_as_of", { ...a, as_of: "2026-01-01T00:00:00Z" }), "history_unavailable");
  const seen: string[] = [];
  const temporal: TemporalSource = {
    name: "fake-n4",
    labelsAsOf: async (addr, asOf) => {
      seen.push(asOf);
      return { subject: addr, as_of: asOf, labels: asOf < "2026-01-02" ? [] : [{ name: "mixer", category: "mixing", valid_from: "2026-01-02T00:00:00Z" }], source: "fake" } as any;
    },
  };
  const { ok, code } = setup({ temporal });
  const { case_id } = await ok("case_open", { title: "asof" });
  const before = await ok("labels_as_of", { ...a, as_of: 1767225600, case_id });
  assert.deepEqual(before.result.labels, []);
  assert.equal(before.observation_id, "obs-1");
  const after = await ok("labels_as_of", { ...a, as_of: "2026-01-03T00:00:00Z" });
  assert.equal(after.result.labels[0].name, "mixer");
  assert.deepEqual(seen, ["2026-01-01T00:00:00.000Z", "2026-01-03T00:00:00.000Z"]);
  assert.equal(await code("labels_as_of", { ...a, as_of: "yesterday-ish" }), "invalid_argument");
  assert.deepEqual(parseAsOf("1767225600"), { iso: "2026-01-01T00:00:00.000Z", unix: 1767225600 });

  let url = "";
  let auth = "";
  const http = new HttpTemporalSource({
    baseUrl: "http://n4.local/",
    apiKey: "k",
    fetch: (async (u: string, init: RequestInit) => {
      url = u;
      auth = (init.headers as Record<string, string>).authorization!;
      return new Response(JSON.stringify({ subject: a, as_of: "x", labels: [], source: "n4" }), { status: 200 });
    }) as typeof fetch,
  });
  await http.labelsAsOf(a, "2026-01-01T00:00:00.000Z");
  assert.equal(url, `http://n4.local/v1/labels/ethereum/${a.address}?as_of=2026-01-01T00%3A00%3A00.000Z`);
  assert.equal(auth, "Bearer k");
});

test("cases persist to disk; bundles are saved and verified by file name; policy can deny tools", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ceg-cases-"));
  const s1 = setup({ dir });
  const { case_id } = await s1.ok("case_open", { title: "Persisted" });
  await s1.ok("intel_sanctions", { chain: "ethereum", address: at("sanctioned-entity"), case_id });
  const built = await s1.ok("evidence_build", { case_id });
  assert.match(built.file, /^evidence-[0-9a-f]{16}\.json$/);
  assert.equal(built.bundle, undefined, "bundle stays on disk, not in the model context");
  assert.equal(statSync(join(dir, `${case_id}.case.json`)).mode & 0o777, 0o600);

  const s2 = setup({ dir });
  assert.equal(s2.cases.get(case_id).observations.length, 1);
  const v = await s2.ok("evidence_verify", { case_id, file: built.file });
  assert.equal(v.valid, true);
  assert.equal(await s2.code("evidence_verify", { case_id, file: "../../etc/passwd" }), "invalid_argument");
  assert.ok(readdirSync(join(dir, case_id)).includes(built.file));

  const s3 = setup({ policy: { tools: { evidence_build: { principals: ["lead"] } } } });
  const c3 = await s3.ok("case_open", { title: "p" });
  await s3.ok("intel_labels", { chain: "ethereum", address: at("victim-1"), case_id: c3.case_id });
  assert.equal((await s3.call("evidence_build", { case_id: c3.case_id })).error?.code, -32602, "hidden from analyst");
  assert.equal((await s3.call("evidence_build", { case_id: c3.case_id }, "lead")).result?.isError, false);
});

test("CLI: stdio session opens a case and refuses public keys as signing keys", async () => {
  const cli = new URL("../src/bin/cli.ts", import.meta.url).pathname;
  const run = (args: string[], input: string) =>
    new Promise<{ code: number; out: string; err: string }>((resolve) => {
      const p = spawn(process.execPath, ["--conditions=ceg-source", cli, ...args], { env: { ...process.env, CEG_INTEL_PROVIDERS: "mock" } });
      let out = "";
      let err = "";
      p.stdout.on("data", (d) => (out += d));
      p.stderr.on("data", (d) => (err += d));
      p.on("close", (c) => resolve({ code: c ?? -1, out, err }));
      p.stdin.end(input);
    });
  const msgs = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "case_open", arguments: { title: "cli", case_id: "CLI-1" } } },
  ];
  const r = await run([], msgs.map((m) => JSON.stringify(m)).join("\n") + "\n");
  assert.equal(r.code, 0, r.err);
  const [init, opened] = r.out.trim().split("\n").map((l) => JSON.parse(l));
  assert.match(init.result.instructions, /evidence_build/);
  assert.equal(opened.result.structuredContent.case_id, "CLI-1");

  const dir = mkdtempSync(join(tmpdir(), "ceg-key-"));
  const pub = join(dir, "k.pub.json");
  const { writeFileSync } = await import("node:fs");
  writeFileSync(pub, JSON.stringify({ alg: key.alg, kid: key.kid, public: key.public }));
  assert.equal((await run(["--key", pub], "")).code, 2);
});
