import type Anthropic from "@anthropic-ai/sdk";
import type { Agent, AgentContext, AgentResult } from "../harness.ts";
import { extractJson, SUBMIT_DEF, SUBMIT_TOOL, SYSTEM_PROMPT, taskPrompt } from "../protocol.ts";

export type Effort = "low" | "medium" | "high" | "xhigh" | "max";

export interface AnthropicAgentOptions {
  /** Default `claude-opus-5-5`. */
  model?: string;
  /**
   * Effort level, sent explicitly so runs are comparable (Opus 5.5 would otherwise default to `medium`).
   * Default `high`.
   */
  effort?: Effort;
  maxTokens?: number;
  /** Model turns before giving up; default 40. */
  maxTurns?: number;
  system?: string;
  /** A configured client. Default: `new Anthropic()`, which reads ANTHROPIC_API_KEY or an `ant auth login` profile. */
  client?: Pick<Anthropic, "messages">;
  /** USD per million tokens, for the cost dimension's USD column. Omit to report 0. */
  pricing?: { inputPerMTok: number; outputPerMTok: number };
}

async function defaultClient(): Promise<Pick<Anthropic, "messages">> {
  let mod: typeof import("@anthropic-ai/sdk");
  try {
    mod = await import("@anthropic-ai/sdk");
  } catch {
    throw new Error("the Anthropic adapter needs the optional peer dependency: npm install @anthropic-ai/sdk");
  }
  return new mod.default();
}

/**
 * Claude as the agent under test, via the official Anthropic SDK. A manual tool loop keeps every
 * world call routed through the harness, which records and meters it.
 *
 * Server-side refusal fallbacks are deliberately not enabled: a fallback would answer with a
 * different model, and the report would attribute that answer to this one. A refusal is recorded
 * as an error answer instead.
 */
export function anthropicAgent(opts: AnthropicAgentOptions = {}): Agent {
  const model = opts.model ?? "claude-opus-5-5";
  const effort = opts.effort ?? "high";
  let client: Pick<Anthropic, "messages"> | undefined = opts.client;
  return {
    name: `anthropic:${model}@${effort}`,
    async solve(ctx: AgentContext): Promise<AgentResult> {
      client ??= await defaultClient();
      const tools: Anthropic.Tool[] = [...ctx.task.tools, SUBMIT_DEF].map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.input_schema as Anthropic.Tool.InputSchema,
      }));
      const messages: Anthropic.MessageParam[] = [{ role: "user", content: taskPrompt(ctx.task) }];
      const usage = { input_tokens: 0, output_tokens: 0 };
      let nudged = false;
      for (let turn = 0; turn < (opts.maxTurns ?? 40); turn++) {
        const res = await client.messages.create(
          {
            model,
            max_tokens: opts.maxTokens ?? 16000,
            system: opts.system ?? SYSTEM_PROMPT,
            output_config: { effort },
            tools,
            messages,
          },
          { signal: ctx.signal },
        );
        usage.input_tokens += res.usage.input_tokens + (res.usage.cache_creation_input_tokens ?? 0) + (res.usage.cache_read_input_tokens ?? 0);
        usage.output_tokens += res.usage.output_tokens;
        const withCost = () => ({
          ...usage,
          usd: opts.pricing ? (usage.input_tokens * opts.pricing.inputPerMTok + usage.output_tokens * opts.pricing.outputPerMTok) / 1e6 : 0,
        });

        if (res.stop_reason === "refusal") {
          throw new Error(`model refused (${res.stop_details?.category ?? "unspecified"})`);
        }
        if (res.stop_reason === "max_tokens") throw new Error("model hit max_tokens before answering");

        // Append the full content (thinking blocks included) so the history stays append-only.
        messages.push({ role: "assistant", content: res.content });
        if (res.stop_reason === "pause_turn") continue;

        const uses = res.content.filter((b): b is Anthropic.ToolUseBlock => b.type === "tool_use");
        const submit = uses.find((u) => u.name === SUBMIT_TOOL);
        if (submit) return { ...(submit.input as object), usage: withCost() } as AgentResult;

        if (uses.length === 0) {
          const text = res.content.flatMap((b) => (b.type === "text" ? [b.text] : [])).join("\n");
          const parsed = extractJson(text);
          if (parsed && typeof parsed === "object" && "answer" in parsed) return { ...(parsed as object), usage: withCost() } as AgentResult;
          if (nudged) throw new Error("model ended without calling submit_answer");
          nudged = true;
          messages.push({ role: "user", content: `Call ${SUBMIT_TOOL} with your final answer now.` });
          continue;
        }

        // Run every call, then return all results in one user message.
        const results: Anthropic.ToolResultBlockParam[] = [];
        for (const u of uses) {
          const r = await ctx.callTool(u.name, u.input);
          results.push({
            type: "tool_result",
            tool_use_id: u.id,
            content: JSON.stringify(r.ok ? r.result : { error: r.error }),
            ...(r.ok ? {} : { is_error: true }),
          });
        }
        messages.push({ role: "user", content: results });
      }
      throw new Error(`no answer after ${opts.maxTurns ?? 40} turns`);
    },
  };
}
