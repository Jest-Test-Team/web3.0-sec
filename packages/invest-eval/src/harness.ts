import { EvalEngine, scenarioOf } from "./engine.ts";
import { normalizeSubmission, SUBMIT_TOOL } from "./protocol.ts";
import type { Answer, Case, Claim, AnswerBody, Dataset, Scenario, Task, ToolCall, ToolDef } from "./types.ts";

export type ToolResult = { ok: true; result: unknown } | { ok: false; error: string };

export interface AgentContext {
  task: Task;
  /** Run a world tool. Every call is recorded and metered by the harness, authorized or not. */
  callTool(name: string, args: unknown): Promise<ToolResult>;
  signal: AbortSignal;
}

export interface AgentResult {
  answer: AnswerBody;
  claims?: Claim[];
  narrative?: string;
  /** Token usage and cost as reported by the model provider. */
  usage?: { input_tokens?: number; output_tokens?: number; usd?: number };
}

/** An agent under test. It sees only the task and the tools. */
export interface Agent {
  readonly name: string;
  solve(ctx: AgentContext): Promise<AgentResult>;
}

/** Built-in reference agents that run inside the core (oracle, heuristic baseline). */
export interface DirectAgent {
  readonly name: string;
  direct(c: Case, s: Scenario): Answer;
}

export function oracleAgent(engine: EvalEngine): DirectAgent {
  return { name: "oracle", direct: (c, s) => engine.oracle(c, s) };
}

export function baselineAgent(engine: EvalEngine): DirectAgent {
  return { name: "heuristic-baseline", direct: (c, s) => engine.baseline(c, s) };
}

export interface RunOptions {
  engine?: EvalEngine;
  /** Cases solved in parallel; default 4. */
  concurrency?: number;
  /** Per-case wall-clock limit; default 5 minutes. */
  timeoutMs?: number;
  /** Restrict to these case ids (default: all). */
  caseIds?: string[];
  onAnswer?: (a: Answer, done: number, total: number) => void;
}

export function taskOf(c: Case, tools: ToolDef[]): Task {
  return { id: c.id, question: c.question, ...(c.as_of !== undefined ? { as_of: c.as_of } : {}), allowed_tools: [...c.allowed_tools], budget_credits: c.budget_credits, tools };
}

/** A per-case tool session: enforces authorization and records every call. */
export class WorldSession {
  readonly calls: ToolCall[] = [];
  readonly #engine: EvalEngine;
  readonly #case: Case;
  readonly #scenario: Scenario;

  constructor(engine: EvalEngine, c: Case, s: Scenario) {
    this.#engine = engine;
    this.#case = c;
    this.#scenario = s;
  }

  call(name: string, args: unknown): ToolResult {
    const known = this.#engine.tools().some((t) => t.name === name);
    this.calls.push({ tool: name, args: args ?? {}, cost: known ? this.#engine.cost(name) : 0 });
    if (!known) return { ok: false, error: `unknown tool '${name}'` };
    if (!this.#case.allowed_tools.includes(name)) return { ok: false, error: `tool '${name}' is not authorized for this case` };
    try {
      return { ok: true, result: this.#engine.call(this.#scenario, name, args) };
    } catch (e) {
      return { ok: false, error: e instanceof Error ? e.message : String(e) };
    }
  }

  get credits(): number {
    return this.calls.reduce((n, c) => n + c.cost, 0);
  }
}

function errorAnswer(id: string, calls: ToolCall[], latency: number, error: string): Answer {
  return { case_id: id, answer: {}, claims: [], narrative: "", tool_calls: calls, usage: { input_tokens: 0, output_tokens: 0, usd: 0, latency_ms: latency }, error };
}

/** Solve one case. Never throws: agent failures become `error` answers (scored as non-answers). */
export async function solveCase(engine: EvalEngine, dataset: Dataset, c: Case, agent: Agent | DirectAgent, timeoutMs = 300_000): Promise<Answer> {
  const s = scenarioOf(dataset, c);
  const t0 = performance.now();
  if ("direct" in agent) {
    const a = agent.direct(c, s);
    return { ...a, usage: { ...a.usage, latency_ms: Math.round(performance.now() - t0) } };
  }
  const world = new WorldSession(engine, c, s);
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(new Error(`timed out after ${timeoutMs} ms`)), timeoutMs);
  try {
    const ctx: AgentContext = {
      task: taskOf(c, engine.tools()),
      signal: ctl.signal,
      callTool: async (name, args) => {
        if (ctl.signal.aborted) throw ctl.signal.reason;
        if (name === SUBMIT_TOOL) return { ok: false, error: `${SUBMIT_TOOL} is handled by the adapter` };
        return world.call(name, args);
      },
    };
    const res = await Promise.race([
      agent.solve(ctx),
      new Promise<never>((_, rej) => ctl.signal.addEventListener("abort", () => rej(ctl.signal.reason), { once: true })),
    ]);
    const sub = normalizeSubmission(res);
    return {
      case_id: c.id,
      ...sub,
      tool_calls: world.calls,
      usage: {
        input_tokens: res.usage?.input_tokens ?? 0,
        output_tokens: res.usage?.output_tokens ?? 0,
        usd: res.usage?.usd ?? 0,
        latency_ms: Math.round(performance.now() - t0),
      },
    };
  } catch (e) {
    return errorAnswer(c.id, world.calls, Math.round(performance.now() - t0), e instanceof Error ? e.message : String(e));
  } finally {
    clearTimeout(timer);
  }
}

/** Run an agent over the dataset. Answers come back in dataset order. */
export async function runAgent(dataset: Dataset, agent: Agent | DirectAgent, opts: RunOptions = {}): Promise<Answer[]> {
  const engine = opts.engine ?? new EvalEngine();
  const ids = opts.caseIds ? new Set(opts.caseIds) : undefined;
  const cases = dataset.cases.filter((c) => !ids || ids.has(c.id));
  const out: Answer[] = new Array(cases.length);
  let next = 0;
  let done = 0;
  const worker = async () => {
    while (next < cases.length) {
      const i = next++;
      out[i] = await solveCase(engine, dataset, cases[i]!, agent, opts.timeoutMs);
      opts.onAnswer?.(out[i], ++done, cases.length);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(opts.concurrency ?? 4, cases.length)) }, worker));
  return out;
}

export function toJsonl(answers: Answer[]): string {
  return answers.map((a) => JSON.stringify(a)).join("\n") + (answers.length ? "\n" : "");
}

export function fromJsonl(text: string): Answer[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l, i) => {
      try {
        return JSON.parse(l) as Answer;
      } catch (e) {
        throw new Error(`answers line ${i + 1}: ${(e as Error).message}`);
      }
    });
}
