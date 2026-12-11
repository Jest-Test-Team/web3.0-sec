import type { Agent, AgentContext, AgentResult } from "../harness.ts";
import type { Task } from "../types.ts";

/**
 * Step protocol for agents behind an HTTP endpoint. The harness POSTs the task and the transcript
 * so far; the agent replies with either one tool call or its final answer. The endpoint can be
 * stateless, and the harness still records every tool call.
 *
 * Request:  { "task": Task, "transcript": [{ "tool", "args", "result" | "error" }] }
 * Response: { "tool_call": { "name", "args" } }  or  { "answer": {...}, "claims": [...], "narrative": "...", "usage": {...} }
 */
export interface StepRequest {
  task: Task;
  transcript: { tool: string; args: unknown; result?: unknown; error?: string }[];
}

export interface HttpAgentOptions {
  url: string;
  name?: string;
  headers?: Record<string, string>;
  maxSteps?: number;
  fetch?: typeof fetch;
}

export function httpAgent(opts: HttpAgentOptions): Agent {
  const f = opts.fetch ?? fetch;
  return {
    name: opts.name ?? `http:${new URL(opts.url).host}`,
    async solve(ctx: AgentContext): Promise<AgentResult> {
      const req: StepRequest = { task: ctx.task, transcript: [] };
      for (let step = 0; step < (opts.maxSteps ?? 60); step++) {
        const res = await f(opts.url, { method: "POST", signal: ctx.signal, headers: { "content-type": "application/json", ...opts.headers }, body: JSON.stringify(req) });
        if (!res.ok) throw new Error(`agent HTTP ${res.status}`);
        const body = (await res.json()) as { tool_call?: { name: string; args?: unknown }; answer?: unknown };
        if (body.tool_call && typeof body.tool_call.name === "string") {
          const r = await ctx.callTool(body.tool_call.name, body.tool_call.args ?? {});
          req.transcript.push({ tool: body.tool_call.name, args: body.tool_call.args ?? {}, ...(r.ok ? { result: r.result } : { error: r.error }) });
          continue;
        }
        if (body.answer !== undefined) return body as AgentResult;
        throw new Error("agent response has neither tool_call nor answer");
      }
      throw new Error(`no answer after ${opts.maxSteps ?? 60} steps`);
    },
  };
}
