import { fromBase64, loadWasm, type WasmModule } from './_generated/host';
import { WASM_BASE64 } from './_generated/module.wasm';

export interface Case {
	id: string;
	scenario_id: string;
	kind: string;
	question: string;
	as_of?: number;
	allowed_tools: string[];
	budget_credits: number;
	[k: string]: unknown;
}

export interface Scenario {
	id: string;
	typology: string;
	[k: string]: unknown;
}

export interface Dataset {
	spec: string;
	version: string;
	seed: number;
	scenarios: Scenario[];
	cases: Case[];
}

export interface ToolDef {
	name: string;
	description: string;
	input_schema: Record<string, unknown>;
}

let wasm: WasmModule | undefined;
const datasets = new Map<string, Dataset>();

/** The embedded Rust core (compiled once per process). */
export function core(): WasmModule {
	wasm ??= loadWasm(fromBase64(WASM_BASE64));
	return wasm;
}

/** Datasets are deterministic, so they are regenerated from their parameters (and cached). */
export function dataset(seed: number, perTypology: number, version: string): Dataset {
	const key = `${seed}/${perTypology}/${version}`;
	let d = datasets.get(key);
	if (!d) {
		d = core().call<Dataset>('eval.generate', { seed, per_typology: perTypology, version });
		if (datasets.size >= 4) datasets.delete(datasets.keys().next().value as string);
		datasets.set(key, d);
	}
	return d;
}

export function findCase(d: Dataset, id: string): { c: Case; s: Scenario } {
	const c = d.cases.find((x) => x.id === id);
	if (!c) throw new Error(`Unknown case ID '${id}'`);
	const s = d.scenarios.find((x) => x.id === c.scenario_id);
	if (!s) throw new Error(`Dataset has no scenario for case '${id}'`);
	return { c, s };
}

/** The agent-visible view of a case: never ground truth. */
export function taskOf(c: Case) {
	return {
		case_id: c.id,
		question: c.question,
		...(c.as_of !== undefined ? { as_of: c.as_of } : {}),
		allowed_tools: c.allowed_tools,
		budget_credits: c.budget_credits,
	};
}
