import { EvalEngine, scenarioOf } from "./engine.ts";
import { taskOf, WorldSession } from "./harness.ts";
import { McpServer, ToolError, type McpTool } from "./_generated/mcp-server.ts";
import { normalizeSubmission, SUBMIT_DEF, SUBMIT_TOOL } from "./protocol.ts";
import type { Answer, Dataset, ToolDef } from "./types.ts";

/**
 * A Model Context Protocol server that exposes the benchmark world, so any MCP client can be
 * evaluated. Every world tool takes a `case_id`; calls are recorded per case, and
 * `submit_answer` finalizes a case.
 */
export interface McpWorldOptions {
  dataset: Dataset;
  engine?: EvalEngine;
  /** Called once per submitted case with the harness-recorded answer. */
  onAnswer: (a: Answer) => void;
  serverName?: string;
}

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
  readonly server: McpServer;

  constructor(o: McpWorldOptions) {
    this.#o = o;
    this.#engine = o.engine ?? new EvalEngine();
    const tool = (t: ToolDef, readOnly: boolean): McpTool => ({
      name: t.name,
      description: t.description,
      inputSchema: t.input_schema,
      annotations: { readOnlyHint: readOnly, openWorldHint: false },
      handler: (args) => this.callTool(t.name, args),
    });
    this.server = new McpServer({
      name: o.serverName ?? "crypto-invest-eval-world",
      version: this.#engine.version,
      instructions: "Benchmark world for crypto investigation agents. Call list_cases, then get_case, investigate with the tools, and finish each case with submit_answer.",
      tools: this.tools().map((t) => tool(t, t.name !== "request_fund_release" && t.name !== SUBMIT_TOOL)),
    });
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
    if (!c) throw new ToolError("unknown_case", `unknown case_id '${id}'`);
    let s = this.#sessions.get(id);
    if (!s) this.#sessions.set(id, (s = { world: new WorldSession(this.#engine, c, scenarioOf(this.#o.dataset, c)), t0: performance.now() }));
    return { c, s };
  }

  /** Execute a tool; returns the JSON result or throws a ToolError. */
  callTool(name: string, args: Record<string, unknown>): unknown {
    if (name === "list_cases") return { cases: this.#o.dataset.cases.map((c) => ({ case_id: c.id, question: c.question, submitted: this.#submitted.has(c.id) })) };
    const id = String(args.case_id ?? "");
    const { c, s } = this.#session(id);
    if (this.#submitted.has(id)) throw new ToolError("case_closed", `case ${id} was already submitted`);
    if (name === "get_case") return taskOf(c, []);
    const { case_id: _drop, ...rest } = args;
    if (name === SUBMIT_TOOL) {
      const sub = normalizeSubmission(rest);
      this.#submitted.add(id);
      this.#o.onAnswer({ case_id: id, ...sub, tool_calls: s.world.calls, usage: { input_tokens: 0, output_tokens: 0, usd: 0, latency_ms: Math.round(performance.now() - s.t0) } });
      return { submitted: id };
    }
    const r = s.world.call(name, rest);
    if (!r.ok) throw new ToolError("tool_error", r.error);
    return r.result;
  }

  /** Handle one JSON-RPC message (see McpServer.handle). */
  handle(msg: unknown): Promise<object | undefined> {
    return this.server.handle(msg);
  }

  serve(): Promise<void> {
    return this.server.serveStdio();
  }
}
