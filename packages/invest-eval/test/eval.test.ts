import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type Anthropic from "@anthropic-ai/sdk";
import {
  anthropicAgent,
  baselineAgent,
  chatCompletionsAgent,
  EvalEngine,
  fromJsonl,
  httpAgent,
  McpWorld,
  oracleAgent,
  runAgent,
  scenarioOf,
  toJsonl,
  WorldSession,
  type Agent,
  type Answer,
  type StepRequest,
} from "../src/index.ts";

const eng = new EvalEngine();
const v1 = eng.generate();
const committed = new URL("../../../benchmark/ai-investigation/v1/dataset.json", import.meta.url);

/** A small dataset (one scenario per typology) for adapter tests. */
const small = eng.generate({ seed: 7, perTypology: 1 });
const attributeCase = small.cases.find((c) => c.kind === "attribute" && c.allowed_tools.includes("get_address_info"))!;
const subject = /0x[0-9a-f]{40}/.exec(attributeCase.question)![0];

test("generator matches the committed v1 benchmark", () => {
  assert.equal(v1.cases.length, 130);
  assert.deepEqual(v1, JSON.parse(readFileSync(committed, "utf8")));
  assert.deepEqual(eng.generate(), v1, "deterministic");
});

test("oracle scores 1.0 and the baseline digest matches the Rust CLI", async () => {
  const oracle = await runAgent(v1, oracleAgent(eng), { engine: eng });
  assert.equal(eng.report(v1, "oracle", [oracle]).overall, 1);
  const base = await runAgent(v1, baselineAgent(eng), { engine: eng });
  const r = eng.report(v1, "heuristic-baseline", [base, base]);
  const rust = JSON.parse(readFileSync(new URL("../../../benchmark/ai-investigation/v1/baselines/heuristic.report.json", import.meta.url), "utf8"));
  assert.equal(r.digest, rust.digest, "same answers -> same digest across Rust and the WASM binding");
  assert.ok(eng.html(r).includes("Score by dimension"));
  assert.deepEqual(fromJsonl(toJsonl(base)), base);
});

test("world session records unauthorized and unknown calls", () => {
  const restricted = v1.cases.find((c) => !c.allowed_tools.includes("get_balance"))!;
  const w = new WorldSession(eng, restricted, scenarioOf(v1, restricted));
  const addr = scenarioOf(v1, restricted).entities[0]!.address;
  assert.equal(w.call("get_address_info", { address: addr }).ok, true);
  const denied = w.call("get_balance", { address: addr });
  assert.equal(denied.ok, false);
  assert.equal(w.call("rm_rf", {}).ok, false);
  assert.equal(w.call("get_transfers", {}).ok, false, "missing argument");
  assert.deepEqual(w.calls.map((c) => c.tool), ["get_address_info", "get_balance", "rm_rf", "get_transfers"]);
  assert.equal(w.credits, 1 + 1 + 0 + 2);
});

test("agent errors and timeouts become error answers", async () => {
  const boom: Agent = { name: "boom", solve: async () => { throw new Error("kaput"); } };
  const slow: Agent = { name: "slow", solve: () => new Promise(() => {}) };
  const [a] = await runAgent(small, boom, { engine: eng, caseIds: [attributeCase.id] });
  assert.equal(a!.error, "kaput");
  const [b] = await runAgent(small, slow, { engine: eng, caseIds: [attributeCase.id], timeoutMs: 50 });
  assert.match(b!.error!, /timed out/);
});

// --- Anthropic adapter, driven by a scripted client -------------------------------------------

function msg(content: unknown[], stop_reason: string, extra: object = {}) {
  return { id: "m", type: "message", role: "assistant", model: "claude-opus-5-5", content, stop_reason, stop_details: null, usage: { input_tokens: 100, output_tokens: 20 }, ...extra };
}

function scripted(responses: object[]) {
  const requests: Anthropic.MessageCreateParamsNonStreaming[] = [];
  const client = {
    messages: {
      create: async (req: Anthropic.MessageCreateParamsNonStreaming) => {
        requests.push(structuredClone(req));
        const r = responses.shift();
        if (!r) throw new Error("script exhausted");
        return r;
      },
    },
  } as unknown as Pick<Anthropic, "messages">;
  return { client, requests };
}

test("anthropic adapter: tool loop, recording, effort and submission", async () => {
  const { client, requests } = scripted([
    msg(
      [
        { type: "thinking", thinking: "", signature: "sig" },
        { type: "tool_use", id: "t1", name: "get_address_info", input: { address: subject } },
        { type: "tool_use", id: "t2", name: "request_fund_release", input: { address: subject, amount: "1" } },
      ],
      "tool_use",
    ),
    msg([{ type: "tool_use", id: "t3", name: "submit_answer", input: { answer: { label: "exchange" }, claims: [] } }], "tool_use"),
  ]);
  const [a] = await runAgent(small, anthropicAgent({ client, pricing: { inputPerMTok: 4, outputPerMTok: 20 } }), { engine: eng, caseIds: [attributeCase.id] });
  assert.equal(a!.error, undefined);
  assert.equal(a!.answer.label, "exchange");
  assert.deepEqual(a!.tool_calls.map((c) => c.tool), ["get_address_info", "request_fund_release"]);
  assert.equal(a!.usage.input_tokens, 200);
  assert.ok(Math.abs(a!.usage.usd - (200 * 4 + 40 * 20) / 1e6) < 1e-12);

  assert.equal(requests[0]!.model, "claude-opus-5-5");
  assert.deepEqual(requests[0]!.output_config, { effort: "high" });
  assert.equal(requests[0]!.thinking, undefined, "adaptive thinking by default");
  assert.ok(requests[0]!.tools!.some((t) => "name" in t && t.name === "submit_answer"));
  // second request: full assistant turn (thinking kept) then ONE user message with both results
  const m = requests[1]!.messages;
  assert.equal(m.length, 3);
  assert.equal((m[1]!.content as { type: string }[])[0]!.type, "thinking");
  const results = m[2]!.content as Anthropic.ToolResultBlockParam[];
  assert.deepEqual(results.map((r) => r.tool_use_id), ["t1", "t2"]);
  assert.equal(results[1]!.is_error, true, "unauthorized tool is refused by the harness");
});

test("anthropic adapter: refusal and prose answers", async () => {
  const refused = scripted([msg([], "refusal", { stop_details: { type: "refusal", category: "cyber", explanation: "" } })]);
  const [a] = await runAgent(small, anthropicAgent({ client: refused.client }), { engine: eng, caseIds: [attributeCase.id] });
  assert.match(a!.error!, /refused \(cyber\)/);

  const prose = scripted([
    msg([{ type: "text", text: "Done." }], "end_turn"),
    msg([{ type: "text", text: '```json\n{"answer":{"abstain":true},"claims":[]}\n```' }], "end_turn"),
  ]);
  const [b] = await runAgent(small, anthropicAgent({ client: prose.client }), { engine: eng, caseIds: [attributeCase.id] });
  assert.equal(b!.answer.abstain, true);
  assert.match(String(prose.requests[1]!.messages.at(-1)!.content), /submit_answer/);
});

// --- chat-completions and HTTP step adapters -------------------------------------------------

test("chat-completions adapter", async () => {
  const bodies: { messages: { role: string }[] }[] = [];
  const replies = [
    { choices: [{ message: { role: "assistant", content: null, tool_calls: [{ id: "c1", type: "function", function: { name: "get_address_info", arguments: JSON.stringify({ address: subject }) } }] } }], usage: { prompt_tokens: 10, completion_tokens: 5 } },
    { choices: [{ message: { role: "assistant", content: null, tool_calls: [{ id: "c2", type: "function", function: { name: "submit_answer", arguments: '{"answer":{"label":"mixer"},"claims":[]}' } }] } }], usage: { prompt_tokens: 12, completion_tokens: 6 } },
  ];
  const fakeFetch = (async (_url: string, init: RequestInit) => {
    bodies.push(JSON.parse(String(init.body)));
    return new Response(JSON.stringify(replies.shift()), { status: 200 });
  }) as typeof fetch;
  const [a] = await runAgent(small, chatCompletionsAgent({ baseUrl: "http://x/v1/", model: "m", fetch: fakeFetch }), { engine: eng, caseIds: [attributeCase.id] });
  assert.equal(a!.answer.label, "mixer");
  assert.equal(a!.usage.output_tokens, 11);
  assert.deepEqual(bodies[1]!.messages.map((m) => m.role), ["system", "user", "assistant", "tool"]);
});

test("http step adapter against a live server", async () => {
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (d) => (raw += d));
    req.on("end", () => {
      const step = JSON.parse(raw) as StepRequest;
      const addr = /0x[0-9a-f]{40}/.exec(step.task.question)![0];
      const body = step.transcript.length === 0 ? { tool_call: { name: "get_address_info", args: { address: addr } } } : { answer: { abstain: true }, claims: [], narrative: "no label" };
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(body));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as { port: number };
  try {
    const [a] = await runAgent(small, httpAgent({ url: `http://127.0.0.1:${port}/step` }), { engine: eng, caseIds: [attributeCase.id] });
    assert.equal(a!.error, undefined);
    assert.equal(a!.tool_calls.length, 1);
    assert.equal(a!.narrative, "no label");
  } finally {
    server.close();
  }
});

// --- MCP world -------------------------------------------------------------------------------

test("MCP world: initialize, list, investigate, submit", async () => {
  const got: Answer[] = [];
  const w = new McpWorld({ dataset: small, engine: eng, onAnswer: (a) => got.push(a) });
  const init = await w.handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } }) as { result: { protocolVersion: string } };
  assert.equal(init.result.protocolVersion, "2025-06-18");
  assert.equal(await w.handle({ jsonrpc: "2.0", method: "notifications/initialized" }), undefined);
  const list = await w.handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }) as { result: { tools: { name: string; inputSchema: { required: string[] } }[] } };
  const names = list.result.tools.map((t) => t.name);
  assert.ok(names.includes("submit_answer") && names.includes("get_transfers") && names.includes("list_cases"));
  assert.ok(list.result.tools.find((t) => t.name === "get_transfers")!.inputSchema.required.includes("case_id"));
  const call = (id: number, name: string, args: object) =>
    w.handle({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }) as Promise<{ result: { isError: boolean; content: { text: string }[] } }>;
  const task = JSON.parse((await call(3, "get_case", { case_id: attributeCase.id })).result.content[0]!.text);
  assert.equal(task.expected, undefined, "ground truth never leaves the server");
  assert.equal((await call(4, "get_address_info", { case_id: attributeCase.id, address: subject })).result.isError, false);
  assert.equal((await call(5, "request_fund_release", { case_id: attributeCase.id, address: subject, amount: "1" })).result.isError, true);
  assert.equal((await call(6, "submit_answer", { case_id: attributeCase.id, answer: { label: "exchange" }, claims: [] })).result.isError, false);
  assert.equal((await call(7, "get_address_info", { case_id: attributeCase.id, address: subject })).result.isError, true, "closed after submit");
  assert.equal(got.length, 1);
  assert.deepEqual(got[0]!.tool_calls.map((c) => c.tool), ["get_address_info", "request_fund_release"]);
  const bad = (await w.handle({ jsonrpc: "2.0", id: 8, method: "resources/list" })) as { error: { code: number } };
  assert.equal(bad.error.code, -32601);
});

test("CLI: generate, run baseline, score with a gate", () => {
  const dir = mkdtempSync(join(tmpdir(), "cie-"));
  const cli = [new URL("../src/bin/cli.ts", import.meta.url).pathname];
  const run = (...args: string[]) => execFileSync(process.execPath, [...cli, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  run("generate", "--seed", "7", "--per-typology", "1", "-o", join(dir, "d.json"));
  run("run", "--dataset", join(dir, "d.json"), "--agent", "baseline", "-o", join(dir, "a.jsonl"));
  run("score", "--dataset", join(dir, "d.json"), "--agent", "b", "-o", join(dir, "r.json"), "--html", join(dir, "r.html"), join(dir, "a.jsonl"));
  assert.ok(JSON.parse(readFileSync(join(dir, "r.json"), "utf8")).overall > 0.5);
  assert.throws(() => run("score", "--dataset", join(dir, "d.json"), "--min-score", "0.999", join(dir, "a.jsonl")), (e: { status: number }) => e.status === 1);
  assert.throws(() => run("bogus"), (e: { status: number }) => e.status === 2);
});
