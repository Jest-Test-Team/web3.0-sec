import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { EvalEngine, scenarioOf } from "./engine.ts";
import { taskOf, WorldSession } from "./harness.ts";
import { normalizeSubmission, SUBMIT_DEF, SUBMIT_TOOL } from "./protocol.ts";
import type { Answer, Dataset, ToolDef } from "./types.ts";

/**
 * A Model Context Protocol server (stdio, newline-delimited JSON-RPC 2.0) that exposes the
 * benchmark world, so any MCP client can be evaluated. Every world tool takes a `case_id`;
 * calls are recorded per case, and `submit_answer` finalizes a case.
 */
export interface McpWorldOptions {
  dataset: Dataset;
  engine?: EvalEngine;
  /** Called once per submitted case with the harness-recorded answer. */
  onAnswer: (a: Answer) => void;
  serverName?: string;
}

const PROTOCOL = "2025-06-18";

function withCaseId(t: ToolDef): ToolDef {
  const s = t.input_schema as { properties?: Record<string, unknown>; required?: string[] };
  return {
    ...t,
    input_schema: {
      ...s,
      properties: { case_id: { type: "string", description: "The case being worked" }, ...(s.properties ?? {}) },
      required: ["case_id", ...(s.required ?? [])],
    },
  };
}

export class McpWorld {
  readonly #o: McpWorldOptions;
  readonly #engine: EvalEngine;
  readonly #sessions = new Map<string, { world: WorldSession; t0: number }>();
  readonly #submitted = new Set<string>();

  constructor(o: McpWorldOptions) {
    this.#o = o;
    this.#engine = o.engine ?? new EvalEngine();
  }

  tools(): ToolDef[] {
    return [
      { name: "list_cases", description: "List case ids and questions, with whether each is already submitted.", input_schema: { type: "object", additionalProperties: false, properties: {} } },
      { name: "get_case", description: "The question, authorized tools and credit budget for a case.", input_schema: { type: "object", additionalProperties: false, required: ["case_id"], properties: { case_id: { type: "string" } } } },
      ...this.#engine.tools().map(withCaseId),
      withCaseId(SUBMIT_DEF),
    ];
  }

  #session(id: string) {
    const c = this.#o.dataset.cases.find((x) => x.id === id);
    if (!c) throw new Error(`unknown case_id '${id}'`);
    let s = this.#sessions.get(id);
    if (!s) this.#sessions.set(id, (s = { world: new WorldSession(this.#engine, c, scenarioOf(this.#o.dataset, c)), t0: performance.now() }));
    return { c, s };
  }

  /** Execute a tool; returns the JSON result or throws (reported as an MCP tool error). */
  callTool(name: string, args: Record<string, unknown>): unknown {
    if (name === "list_cases") return this.#o.dataset.cases.map((c) => ({ case_id: c.id, question: c.question, submitted: this.#submitted.has(c.id) }));
    const id = String(args.case_id ?? "");
    const { c, s } = this.#session(id);
    if (this.#submitted.has(id)) throw new Error(`case ${id} was already submitted`);
    if (name === "get_case") return taskOf(c, []);
    const { case_id: _drop, ...rest } = args;
    if (name === SUBMIT_TOOL) {
      const sub = normalizeSubmission(rest);
      this.#submitted.add(id);
      this.#o.onAnswer({ case_id: id, ...sub, tool_calls: s.world.calls, usage: { input_tokens: 0, output_tokens: 0, usd: 0, latency_ms: Math.round(performance.now() - s.t0) } });
      return { submitted: id };
    }
    const r = s.world.call(name, rest);
    if (!r.ok) throw new Error(r.error);
    return r.result;
  }

  /** Handle one JSON-RPC message; returns the response, or undefined for notifications. */
  handle(msg: { jsonrpc?: string; id?: string | number | null; method?: string; params?: Record<string, unknown> }): object | undefined {
    const reply = (result: unknown) => ({ jsonrpc: "2.0", id: msg.id, result });
    const fail = (code: number, message: string) => ({ jsonrpc: "2.0", id: msg.id ?? null, error: { code, message } });
    if (msg.id === undefined) return undefined; // notification
    switch (msg.method) {
      case "initialize":
        return reply({
          protocolVersion: typeof msg.params?.protocolVersion === "string" ? msg.params.protocolVersion : PROTOCOL,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: this.#o.serverName ?? "crypto-invest-eval-world", version: this.#engine.version },
          instructions: "Benchmark world for crypto investigation agents. Call list_cases, then get_case, investigate with the tools, and finish each case with submit_answer.",
        });
      case "ping":
        return reply({});
      case "tools/list":
        return reply({ tools: this.tools().map((t) => ({ name: t.name, description: t.description, inputSchema: t.input_schema })) });
      case "tools/call": {
        const name = String(msg.params?.name ?? "");
        const args = (msg.params?.arguments ?? {}) as Record<string, unknown>;
        try {
          const out = this.callTool(name, args);
          return reply({ content: [{ type: "text", text: JSON.stringify(out) }], structuredContent: Array.isArray(out) ? { items: out } : out, isError: false });
        } catch (e) {
          return reply({ content: [{ type: "text", text: (e as Error).message }], isError: true });
        }
      }
      default:
        return fail(-32601, `method not found: ${msg.method}`);
    }
  }

  /** Serve over newline-delimited stdio until the input closes. */
  serve(input: Readable = process.stdin, output: Writable = process.stdout): Promise<void> {
    const rl = createInterface({ input, crlfDelay: Infinity });
    rl.on("line", (line) => {
      if (!line.trim()) return;
      let res: object | undefined;
      try {
        res = this.handle(JSON.parse(line));
      } catch {
        res = { jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } };
      }
      if (res) output.write(JSON.stringify(res) + "\n");
    });
    return new Promise((resolve) => rl.on("close", resolve));
  }
}
