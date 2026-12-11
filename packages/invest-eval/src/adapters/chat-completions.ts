import type { Agent, AgentContext, AgentResult } from "../harness.ts";
import { extractJson, SUBMIT_DEF, SUBMIT_TOOL, SYSTEM_PROMPT, taskPrompt } from "../protocol.ts";

export interface ChatCompletionsOptions {
  /** Base URL of any server implementing the `/chat/completions` tool-calling wire format (vLLM, Ollama, LiteLLM, ...). */
  baseUrl: string;
  model: string;
  apiKey?: string;
  maxTurns?: number;
  system?: string;
  headers?: Record<string, string>;
  fetch?: typeof fetch;
}

interface ToolCallWire {
  id: string;
  type: "function";
  function: { name: string; arguments: string };
}

interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string | null;
  tool_calls?: ToolCallWire[];
  tool_call_id?: string;
}

/** Agent over a generic chat-completions endpoint with function tools (no SDK; plain fetch). */
export function chatCompletionsAgent(opts: ChatCompletionsOptions): Agent {
  const f = opts.fetch ?? fetch;
  const url = opts.baseUrl.replace(/\/+$/, "") + "/chat/completions";
  return {
    name: `chat-completions:${opts.model}`,
    async solve(ctx: AgentContext): Promise<AgentResult> {
      const tools = [...ctx.task.tools, SUBMIT_DEF].map((t) => ({ type: "function", function: { name: t.name, description: t.description, parameters: t.input_schema } }));
      const messages: ChatMessage[] = [
        { role: "system", content: opts.system ?? SYSTEM_PROMPT },
        { role: "user", content: taskPrompt(ctx.task) },
      ];
      const usage = { input_tokens: 0, output_tokens: 0 };
      for (let turn = 0; turn < (opts.maxTurns ?? 40); turn++) {
        const res = await f(url, {
          method: "POST",
          signal: ctx.signal,
          headers: { "content-type": "application/json", ...(opts.apiKey ? { authorization: `Bearer ${opts.apiKey}` } : {}), ...opts.headers },
          body: JSON.stringify({ model: opts.model, messages, tools }),
        });
        if (!res.ok) throw new Error(`chat completions HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
        const body = (await res.json()) as {
          choices?: { message: ChatMessage; finish_reason?: string }[];
          usage?: { prompt_tokens?: number; completion_tokens?: number };
        };
        usage.input_tokens += body.usage?.prompt_tokens ?? 0;
        usage.output_tokens += body.usage?.completion_tokens ?? 0;
        const msg = body.choices?.[0]?.message;
        if (!msg) throw new Error("chat completions response has no choices");
        messages.push({ role: "assistant", content: msg.content ?? null, ...(msg.tool_calls?.length ? { tool_calls: msg.tool_calls } : {}) });
        const calls = msg.tool_calls ?? [];
        const submit = calls.find((c) => c.function.name === SUBMIT_TOOL);
        if (submit) return { ...(safeJson(submit.function.arguments) as object), usage } as AgentResult;
        if (calls.length === 0) {
          const parsed = extractJson(msg.content ?? "");
          if (parsed && typeof parsed === "object" && "answer" in parsed) return { ...(parsed as object), usage } as AgentResult;
          throw new Error("model ended without calling submit_answer");
        }
        for (const c of calls) {
          const args = safeJson(c.function.arguments);
          const r = args === undefined ? { ok: false as const, error: "arguments are not valid JSON" } : await ctx.callTool(c.function.name, args);
          messages.push({ role: "tool", tool_call_id: c.id, content: JSON.stringify(r.ok ? r.result : { error: r.error }) });
        }
      }
      throw new Error(`no answer after ${opts.maxTurns ?? 40} turns`);
    },
  };
}

function safeJson(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    return undefined;
  }
}
