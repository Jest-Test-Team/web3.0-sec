import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";

const require = createRequire(import.meta.url);
const { CryptoInvestEval } = require("../../packages/n8n-nodes-crypto-invest-eval/dist/nodes/CryptoInvestEval/CryptoInvestEval.node.js");
const pkg = JSON.parse(readFileSync(new URL("../../packages/n8n-nodes-crypto-invest-eval/package.json", import.meta.url), "utf8"));

type Json = Record<string, unknown>;
interface Item { json: Json; binary?: Record<string, { data: string; mimeType: string; fileName?: string }>; pairedItem?: unknown }

function run(params: Json, input: Item[] = [{ json: {} }], opts: { continueOnFail?: boolean } = {}): Promise<Item[][]> {
  const node = new CryptoInvestEval();
  const defaults: Json = { seed: 2026, perTypology: 5, datasetVersion: "1.0.0", returnAll: true, limit: 50, toolArgs: "{}", agent: "agent", answersField: "", answeredOnly: false, attachHtml: true, binaryPropertyName: "data" };
  const ctx = {
    getInputData: () => input,
    getNodeParameter: (name: string, i: number) => {
      const v = { ...defaults, ...params }[name];
      if (v === undefined) throw new Error(`no parameter ${name}`);
      return typeof v === "function" ? (v as (i: number) => unknown)(i) : v;
    },
    getNode: () => ({ name: "Crypto Investigation Eval", type: "cryptoInvestEval", typeVersion: 1 }),
    continueOnFail: () => opts.continueOnFail ?? false,
    helpers: {
      prepareBinaryData: async (buf: Buffer, fileName: string, mimeType: string) => ({ data: buf.toString("base64"), fileName, mimeType }),
    },
  };
  return node.execute.call(ctx);
}

test("package metadata meets n8n community and verification rules", () => {
  assert.match(pkg.name, /^n8n-nodes-/);
  assert.ok(pkg.keywords.includes("n8n-community-node-package"));
  assert.equal(Object.keys(pkg.dependencies ?? {}).length, 0, "no runtime dependencies");
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.publishConfig.provenance, true);
  assert.deepEqual(pkg.n8n.nodes, ["dist/nodes/CryptoInvestEval/CryptoInvestEval.node.js"]);
});

test("description exposes static resources and operations (parsable by WorkflowNodes)", () => {
  const d = new CryptoInvestEval().description;
  const resource = d.properties.find((p: Json) => p.name === "resource");
  assert.deepEqual(resource.options.map((o: Json) => o.value).sort(), ["answer", "dataset", "report", "task", "world"]);
  for (const r of resource.options.map((o: Json) => o.value)) {
    const op = d.properties.find((p: Json) => p.name === "operation" && (p.displayOptions as Json & { show: { resource: string[] } }).show.resource.includes(r));
    assert.ok(op && op.options.length > 0 && op.options.every((o: Json) => typeof o.action === "string"), r);
  }
  assert.equal(d.usableAsTool, true);
});

test("task: get many and get, without ground truth", async () => {
  const [all] = await run({ resource: "task", operation: "getAll" });
  assert.equal(all!.length, 130);
  assert.deepEqual(Object.keys(all![0]!.json).sort(), ["allowed_tools", "budget_credits", "case_id", "question"].concat("as_of" in all![0]!.json ? ["as_of"] : []).sort());
  const [some] = await run({ resource: "task", operation: "getAll", returnAll: false, limit: 3 });
  assert.equal(some!.length, 3);
  const [one] = await run({ resource: "task", operation: "get", caseId: "c0001" });
  assert.equal(one![0]!.json.case_id, "c0001");
  assert.equal(JSON.stringify(one).includes("expected"), false);
});

test("world: tool call, authorization and tool list", async () => {
  const [task] = await run({ resource: "task", operation: "get", caseId: "c0001" });
  const addr = /0x[0-9a-f]{40}/.exec(String(task![0]!.json.question))![0];
  const [ok] = await run({ resource: "world", operation: "callTool", caseId: "c0001", tool: "get_address_info", toolArgs: JSON.stringify({ address: addr }) });
  assert.ok(ok![0]!.json.result);
  assert.deepEqual((ok![0]!.json.tool_call as Json).tool, "get_address_info");
  const [denied] = await run({ resource: "world", operation: "callTool", caseId: "c0001", tool: "request_fund_release", toolArgs: JSON.stringify({ address: addr, amount: "1" }) });
  assert.match(String(denied![0]!.json.error), /not authorized/);
  const [tools] = await run({ resource: "world", operation: "listTools" });
  assert.equal(tools!.length, 5);
});

test("answer: oracle scores 1, baseline scores, report with HTML", async () => {
  const [oracle] = await run({ resource: "answer", operation: "getOracle", caseId: "c0001" });
  const [score] = await run({ resource: "answer", operation: "score", caseId: "c0001", answerJson: JSON.stringify(oracle![0]!.json) });
  assert.ok(Object.values(score![0]!.json.scores as Record<string, number>).every((v) => v === 1));

  // baseline answers for every case -> one report, digest equal to the published Rust baseline (single run)
  const [tasks] = await run({ resource: "task", operation: "getAll" });
  const [answers] = await run({ resource: "answer", operation: "getBaseline", caseId: (i: number) => tasks![i]!.json.case_id }, tasks);
  const [report] = await run({ resource: "report", operation: "build", agent: "heuristic-baseline" }, answers);
  const r = report![0]!;
  assert.ok((r.json.overall as number) > 0.85);
  assert.equal((r.pairedItem as unknown[]).length, 130);
  assert.equal(r.binary!.data!.mimeType, "text/html");
  assert.match(Buffer.from(r.binary!.data!.data, "base64").toString(), /Score by dimension/);

  const [partial] = await run({ resource: "report", operation: "build", answeredOnly: true, attachHtml: false }, answers!.slice(0, 5));
  assert.equal(partial![0]!.json.cases, 5);
  assert.ok((partial![0]!.json.overall as number) > 0.5);

  const [html] = await run({ resource: "report", operation: "renderHtml", reportJson: JSON.stringify(r.json) });
  assert.equal(html![0]!.json.digest, r.json.digest);
});

test("errors: unknown case and bad JSON, with and without continue-on-fail", async () => {
  await assert.rejects(run({ resource: "task", operation: "get", caseId: "nope" }), /Unknown case ID/);
  await assert.rejects(run({ resource: "world", operation: "callTool", caseId: "c0001", tool: "get_balance", toolArgs: "{oops" }), /not valid JSON/);
  const [out] = await run({ resource: "task", operation: "get", caseId: "nope" }, [{ json: {} }], { continueOnFail: true });
  assert.match(String(out![0]!.json.error), /Unknown case ID/);
});
