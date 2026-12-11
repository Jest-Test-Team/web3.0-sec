#!/usr/bin/env node
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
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
  toJsonl,
  type Agent,
  type Dataset,
  type DirectAgent,
  type Effort,
  type Report,
} from "../index.ts";

const USAGE = `crypto-invest-eval-js: benchmark AI agents on crypto investigations

  generate [--seed 2026] [--per-typology 5] [--version 1.0.0] -o dataset.json
  tools                                       print the world tool definitions
  run --agent <anthropic|chat|http|baseline|oracle> -o answers.jsonl
      [--dataset d.json] [--cases id,id] [--limit n] [--concurrency 4] [--timeout-ms 300000]
      anthropic: [--model claude-opus-5-5] [--effort high]     (needs: npm i @anthropic-ai/sdk)
      chat:      --base-url URL --model M [--api-key-env CHAT_COMPLETIONS_API_KEY]
      http:      --url URL                                      (step protocol, see README)
  score [--dataset d.json] [--agent name] [-o report.json] [--html r.html] [--min-score 0.8] run1.jsonl [run2.jsonl ...]
  html report.json -o report.html
  mcp [--dataset d.json] -o answers.jsonl     serve the world over MCP stdio

Without --dataset, the published v1 dataset (seed 2026) is generated in memory.
Exit codes: 0 ok, 1 score below --min-score, 2 usage or runtime error.`;

const { values: v, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    out: { type: "string", short: "o" },
    dataset: { type: "string" },
    seed: { type: "string" },
    "per-typology": { type: "string" },
    version: { type: "string" },
    agent: { type: "string" },
    model: { type: "string" },
    effort: { type: "string" },
    "base-url": { type: "string" },
    "api-key-env": { type: "string" },
    url: { type: "string" },
    cases: { type: "string" },
    limit: { type: "string" },
    concurrency: { type: "string" },
    "timeout-ms": { type: "string" },
    html: { type: "string" },
    "min-score": { type: "string" },
    help: { type: "boolean", short: "h" },
  },
});

const engine = new EvalEngine();
const num = (s: string | undefined, d: number) => (s === undefined ? d : Number.parseInt(s, 10));
const need = (k: keyof typeof v): string => {
  const x = v[k];
  if (typeof x !== "string" || !x) throw new UsageError(`--${k} is required`);
  return x;
};
class UsageError extends Error {}

function dataset(): Dataset {
  return v.dataset ? (JSON.parse(readFileSync(v.dataset, "utf8")) as Dataset) : engine.generate();
}

function agentFor(name: string): Agent | DirectAgent {
  switch (name) {
    case "baseline":
      return baselineAgent(engine);
    case "oracle":
      return oracleAgent(engine);
    case "anthropic":
      return anthropicAgent({ model: v.model, effort: v.effort as Effort | undefined });
    case "chat": {
      const env = v["api-key-env"] ?? "CHAT_COMPLETIONS_API_KEY";
      return chatCompletionsAgent({ baseUrl: need("base-url"), model: need("model"), apiKey: process.env[env] });
    }
    case "http":
      return httpAgent({ url: need("url") });
    default:
      throw new UsageError(`unknown agent '${name}'`);
  }
}

async function main(): Promise<number> {
  const [cmd, ...rest] = positionals;
  if (v.help || !cmd) {
    console.log(USAGE);
    return cmd ? 0 : 2;
  }
  switch (cmd) {
    case "generate": {
      const d = engine.generate({ seed: num(v.seed, 2026), perTypology: num(v["per-typology"], 5), version: v.version });
      writeFileSync(need("out"), JSON.stringify(d, null, 2) + "\n");
      console.error(`${d.scenarios.length} scenarios, ${d.cases.length} cases -> ${v.out}`);
      return 0;
    }
    case "tools":
      console.log(JSON.stringify(engine.tools(), null, 2));
      return 0;
    case "run": {
      const d = dataset();
      const out = need("out");
      let ids = v.cases?.split(",").map((s) => s.trim());
      if (v.limit) ids = (ids ?? d.cases.map((c) => c.id)).slice(0, num(v.limit, 0));
      const agent = agentFor(need("agent"));
      writeFileSync(out, "");
      const answers = await runAgent(d, agent, {
        engine,
        caseIds: ids,
        concurrency: num(v.concurrency, 4),
        timeoutMs: num(v["timeout-ms"], 300_000),
        onAnswer: (a, done, total) => console.error(`[${done}/${total}] ${a.case_id}${a.error ? ` error: ${a.error}` : ""}`),
      });
      writeFileSync(out, toJsonl(answers));
      console.error(`${agent.name}: ${answers.length} answers -> ${out}`);
      return 0;
    }
    case "score": {
      if (rest.length === 0) throw new UsageError("score needs at least one answers file");
      const r = engine.report(dataset(), v.agent ?? "agent", rest.map((p) => fromJsonl(readFileSync(p, "utf8"))));
      const json = JSON.stringify(r, null, 2) + "\n";
      if (v.out) writeFileSync(v.out, json);
      else process.stdout.write(json);
      if (v.html) writeFileSync(v.html, engine.html(r));
      console.error(`overall ${r.overall.toFixed(3)} over ${r.cases} cases x ${r.runs} run(s); digest ${r.digest}`);
      for (const [k, s] of Object.entries(r.dimensions)) console.error(`  ${k.padEnd(20)} ${s!.mean.toFixed(3)}`);
      const min = v["min-score"] === undefined ? undefined : Number(v["min-score"]);
      if (min !== undefined && r.overall < min) {
        console.error(`FAIL: overall ${r.overall.toFixed(3)} below --min-score ${min}`);
        return 1;
      }
      return 0;
    }
    case "html": {
      const r = JSON.parse(readFileSync(rest[0] ?? need("dataset"), "utf8")) as Report;
      writeFileSync(need("out"), engine.html(r));
      return 0;
    }
    case "mcp": {
      const out = need("out");
      const world = new McpWorld({ dataset: dataset(), engine, onAnswer: (a) => appendFileSync(out, JSON.stringify(a) + "\n") });
      await world.serve();
      return 0;
    }
    default:
      throw new UsageError(`unknown command '${cmd}'`);
  }
}

main().then(
  (code) => process.exit(code),
  (e: unknown) => {
    console.error(`error: ${e instanceof Error ? e.message : String(e)}`);
    if (e instanceof UsageError) console.error(`\n${USAGE}`);
    process.exit(2);
  },
);
