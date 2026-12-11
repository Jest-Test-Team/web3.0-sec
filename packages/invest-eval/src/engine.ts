import { fromBase64, loadWasm, type WasmModule } from "./_generated/host.ts";
import { WASM_BASE64 } from "./_generated/module.wasm.ts";
import type { Answer, Case, CaseScore, Dataset, Report, Scenario, ToolDef } from "./types.ts";

let shared: WasmModule | undefined;

export interface GenerateOptions {
  seed?: number;
  /** Scenarios per typology (6 typologies); default 5. */
  perTypology?: number;
  version?: string;
}

/** The benchmark core (generator, tool world, scorers, reports), running as embedded WASM. */
export class EvalEngine {
  readonly #m: WasmModule;

  constructor(module?: WasmModule) {
    this.#m = module ?? (shared ??= loadWasm(fromBase64(WASM_BASE64)));
  }

  get version(): string {
    return this.#m.version;
  }

  /** Generate the dataset deterministically. The published v1 benchmark is seed 2026, 5 per typology. */
  generate(opts: GenerateOptions = {}): Dataset {
    return this.#m.call<Dataset>("eval.generate", { seed: opts.seed ?? 2026, per_typology: opts.perTypology ?? 5, version: opts.version ?? "1.0.0" });
  }

  tools(): ToolDef[] {
    return this.#m.call<ToolDef[]>("eval.tools");
  }

  cost(tool: string): number {
    return this.#m.call<number>("eval.cost", tool);
  }

  /** Run one tool against a scenario's world. Throws WasmCallError(`tool_error`) on bad input. */
  call(scenario: Scenario, tool: string, args: unknown): unknown {
    return this.#m.call("eval.call", { scenario, tool, args: args ?? {} });
  }

  scoreCase(c: Case, scenario: Scenario, answer: Answer): CaseScore {
    return this.#m.call<CaseScore>("eval.score_case", { case: c, scenario, answer });
  }

  /** Aggregate one or more runs (two or more enable the reproducibility dimension). */
  report(dataset: Dataset, agent: string, runs: Answer[][]): Report {
    return this.#m.call<Report>("eval.report", { dataset, agent, runs });
  }

  /** Standalone HTML report (no external assets, no scripts). */
  html(report: Report): string {
    return this.#m.call<string>("eval.html", report);
  }

  /** Ground-truth answer (scores 1.0); useful for checking a pipeline end to end. */
  oracle(c: Case, scenario: Scenario): Answer {
    return this.#m.call<Answer>("eval.oracle", { case: c, scenario });
  }

  /** The heuristic rule-based baseline agent (no LLM). */
  baseline(c: Case, scenario: Scenario): Answer {
    return this.#m.call<Answer>("eval.baseline", { case: c, scenario });
  }
}

export function scenarioOf(d: Dataset, c: Case): Scenario {
  const s = d.scenarios.find((x) => x.id === c.scenario_id);
  if (!s) throw new Error(`dataset has no scenario ${c.scenario_id} for case ${c.id}`);
  return s;
}
