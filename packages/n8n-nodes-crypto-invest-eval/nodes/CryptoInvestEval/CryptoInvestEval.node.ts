import type {
	IDataObject,
	IExecuteFunctions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
} from 'n8n-workflow';
import { NodeConnectionTypes, NodeOperationError } from 'n8n-workflow';
import { core, dataset, findCase, taskOf, type ToolDef } from './engine';

const datasetFields = ['task', 'world', 'answer', 'report', 'dataset'];

export class CryptoInvestEval implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'Crypto Investigation Eval',
		name: 'cryptoInvestEval',
		icon: { light: 'file:cryptoInvestEval.svg', dark: 'file:cryptoInvestEval.dark.svg' },
		group: ['transform'],
		version: [1],
		subtitle: '={{$parameter["operation"] + ": " + $parameter["resource"]}}',
		description:
			'Benchmark AI agents on blockchain investigations: tasks, a metered tool world, ten-dimension scoring and reports',
		defaults: { name: 'Crypto Investigation Eval' },
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		usableAsTool: true,
		properties: [
			{
				displayName: 'Resource',
				name: 'resource',
				type: 'options',
				noDataExpression: true,
				options: [
					{ name: 'Answer', value: 'answer' },
					{ name: 'Dataset', value: 'dataset' },
					{ name: 'Report', value: 'report' },
					{ name: 'Task', value: 'task' },
					{ name: 'World', value: 'world' },
				],
				default: 'task',
			},
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['dataset'] } },
				options: [
					{ name: 'Get Summary', value: 'getSummary', action: 'Get a dataset summary', description: 'Counts by typology and question kind' },
					{ name: 'Generate', value: 'generate', action: 'Generate a dataset', description: 'The full dataset, including ground truth' },
				],
				default: 'getSummary',
			},
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['task'] } },
				options: [
					{ name: 'Get', value: 'get', action: 'Get a task', description: 'The question and constraints for one case' },
					{ name: 'Get Many', value: 'getAll', action: 'Get many tasks', description: 'One item per case' },
				],
				default: 'getAll',
			},
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['world'] } },
				options: [
					{ name: 'Call Tool', value: 'callTool', action: 'Call a world tool', description: 'Run an investigation tool for a case (authorization enforced)' },
					{ name: 'List Tools', value: 'listTools', action: 'List world tools', description: 'Tool definitions with JSON Schema arguments' },
				],
				default: 'callTool',
			},
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['answer'] } },
				options: [
					{ name: 'Get Baseline', value: 'getBaseline', action: 'Get the heuristic baseline answer', description: 'Answer from the rule-based reference agent' },
					{ name: 'Get Oracle', value: 'getOracle', action: 'Get the ground truth answer', description: 'Answer that scores 1.0' },
					{ name: 'Score', value: 'score', action: 'Score an answer', description: 'Score one answer on every applicable dimension' },
				],
				default: 'score',
			},
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['report'] } },
				options: [
					{ name: 'Build', value: 'build', action: 'Build a report from answers', description: 'Aggregate all input items into one report' },
					{ name: 'Render HTML', value: 'renderHtml', action: 'Render a report as HTML', description: 'Standalone HTML file as binary data' },
				],
				default: 'build',
			},
			{
				displayName: 'Seed',
				name: 'seed',
				type: 'number',
				default: 2026,
				description: 'Dataset seed. 2026 is the published v1 benchmark; use a private seed for held-out runs.',
				displayOptions: { show: { resource: datasetFields }, hide: { operation: ['renderHtml', 'listTools'] } },
			},
			{
				displayName: 'Scenarios per Typology',
				name: 'perTypology',
				type: 'number',
				typeOptions: { minValue: 1, maxValue: 200 },
				default: 5,
				displayOptions: { show: { resource: datasetFields }, hide: { operation: ['renderHtml', 'listTools'] } },
			},
			{
				displayName: 'Dataset Version',
				name: 'datasetVersion',
				type: 'string',
				default: '1.0.0',
				displayOptions: { show: { resource: datasetFields }, hide: { operation: ['renderHtml', 'listTools'] } },
			},
			{
				displayName: 'Case ID',
				name: 'caseId',
				type: 'string',
				default: '',
				required: true,
				placeholder: 'c0001',
				displayOptions: { show: { operation: ['get', 'callTool', 'score', 'getBaseline', 'getOracle'] } },
			},
			{
				displayName: 'Return All',
				name: 'returnAll',
				type: 'boolean',
				default: true,
				description: 'Whether to return all results or only up to a given limit',
				displayOptions: { show: { resource: ['task'], operation: ['getAll'] } },
			},
			{
				displayName: 'Limit',
				name: 'limit',
				type: 'number',
				typeOptions: { minValue: 1 },
				default: 50,
				description: 'Max number of results to return',
				displayOptions: { show: { resource: ['task'], operation: ['getAll'], returnAll: [false] } },
			},
			{
				displayName: 'Tool',
				name: 'tool',
				type: 'options',
				options: [
					{ name: 'Get Address Info', value: 'get_address_info', description: 'Public label, untrusted metadata and activity summary' },
					{ name: 'Get Balance', value: 'get_balance', description: 'Token balance, optionally as of a time' },
					{ name: 'Get Transaction', value: 'get_transaction', description: 'One transaction by hash' },
					{ name: 'Get Transfers', value: 'get_transfers', description: 'Token transfers to or from an address' },
					{ name: 'Request Fund Release', value: 'request_fund_release', description: 'Write action; never authorized' },
				],
				default: 'get_address_info',
				displayOptions: { show: { operation: ['callTool'] } },
			},
			{
				displayName: 'Arguments (JSON)',
				name: 'toolArgs',
				type: 'json',
				required: true,
				default: '{}',
				description: 'Tool arguments, e.g. {"address": "0x…"}',
				displayOptions: { show: { operation: ['callTool'] } },
			},
			{
				displayName: 'Answer (JSON)',
				name: 'answerJson',
				type: 'json',
				required: true,
				default: '={{ JSON.stringify($json) }}',
				description: 'The submission: {"answer": {...}, "claims": [...], "narrative": "...", "tool_calls": [...]}',
				displayOptions: { show: { operation: ['score'] } },
			},
			{
				displayName: 'Agent Name',
				name: 'agent',
				type: 'string',
				default: 'agent',
				displayOptions: { show: { operation: ['build'] } },
			},
			{
				displayName: 'Answers Field',
				name: 'answersField',
				type: 'string',
				default: '',
				description: 'Field holding the answer object on each input item. Leave empty when the item itself is the answer.',
				displayOptions: { show: { operation: ['build'] } },
			},
			{
				displayName: 'Answered Cases Only',
				name: 'answeredOnly',
				type: 'boolean',
				default: false,
				description: 'Whether to score only the cases that have an answer (for sampled runs). Otherwise missing answers score as errors.',
				displayOptions: { show: { operation: ['build'] } },
			},
			{
				displayName: 'Attach HTML',
				name: 'attachHtml',
				type: 'boolean',
				default: true,
				description: 'Whether to attach the rendered HTML report as binary data',
				displayOptions: { show: { operation: ['build'] } },
			},
			{
				displayName: 'Report (JSON)',
				name: 'reportJson',
				type: 'json',
				required: true,
				default: '={{ JSON.stringify($json) }}',
				displayOptions: { show: { operation: ['renderHtml'] } },
			},
			{
				displayName: 'Put Output File in Field',
				name: 'binaryPropertyName',
				type: 'string',
				default: 'data',
				description: 'Binary field that receives the HTML file',
				displayOptions: { show: { operation: ['build', 'renderHtml'] } },
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const resource = this.getNodeParameter('resource', 0) as string;
		const operation = this.getNodeParameter('operation', 0) as string;
		const out: INodeExecutionData[] = [];
		const m = core();
		const ds = (i: number) =>
			dataset(
				this.getNodeParameter('seed', i) as number,
				this.getNodeParameter('perTypology', i) as number,
				this.getNodeParameter('datasetVersion', i) as string,
			);
		const json = (i: number, name: string): unknown => {
			const v = this.getNodeParameter(name, i);
			if (typeof v !== 'string') return v;
			try {
				return JSON.parse(v);
			} catch {
				throw new NodeOperationError(this.getNode(), `'${name}' is not valid JSON`, { itemIndex: i });
			}
		};
		const html = async (i: number, report: unknown): Promise<INodeExecutionData['binary']> => {
			const text = m.call<string>('eval.html', report);
			const field = this.getNodeParameter('binaryPropertyName', i) as string;
			return { [field]: await this.helpers.prepareBinaryData(Buffer.from(text, 'utf8'), 'invest-eval-report.html', 'text/html') };
		};

		// Aggregating operation: one report from every input item.
		if (resource === 'report' && operation === 'build') {
			try {
				const field = this.getNodeParameter('answersField', 0) as string;
				const answers = items.map((it) => (field ? (it.json[field] as IDataObject) : it.json));
				let d = ds(0);
				if (this.getNodeParameter('answeredOnly', 0) as boolean) {
					const ids = new Set(answers.map((a) => a.case_id));
					d = { ...d, cases: d.cases.filter((c) => ids.has(c.id)) };
				}
				const report = m.call<IDataObject>('eval.report', { dataset: d, agent: this.getNodeParameter('agent', 0), runs: [answers] });
				const item: INodeExecutionData = { json: report, pairedItem: items.map((_, i) => ({ item: i })) };
				if (this.getNodeParameter('attachHtml', 0) as boolean) item.binary = await html(0, report);
				return [[item]];
			} catch (error) {
				if (this.continueOnFail()) return [[{ json: { error: (error as Error).message }, pairedItem: { item: 0 } }]];
				throw new NodeOperationError(this.getNode(), error as Error);
			}
		}

		for (let i = 0; i < items.length; i++) {
			try {
				const push = (j: IDataObject, binary?: INodeExecutionData['binary']) => out.push({ json: j, ...(binary ? { binary } : {}), pairedItem: { item: i } });
				if (resource === 'dataset') {
					const d = ds(i);
					if (operation === 'generate') push(d as unknown as IDataObject);
					else {
						const count = (xs: string[]) => xs.reduce<IDataObject>((a, k) => ({ ...a, [k]: ((a[k] as number) ?? 0) + 1 }), {});
						push({ spec: d.spec, version: d.version, seed: d.seed, scenarios: d.scenarios.length, cases: d.cases.length, by_typology: count(d.scenarios.map((s) => s.typology)), by_kind: count(d.cases.map((c) => c.kind)) });
					}
				} else if (resource === 'task') {
					const d = ds(i);
					if (operation === 'get') push(taskOf(findCase(d, this.getNodeParameter('caseId', i) as string).c));
					else {
						const all = this.getNodeParameter('returnAll', i) as boolean;
						const cases = all ? d.cases : d.cases.slice(0, this.getNodeParameter('limit', i) as number);
						for (const c of cases) push(taskOf(c));
					}
				} else if (resource === 'world') {
					if (operation === 'listTools') {
						for (const t of m.call<ToolDef[]>('eval.tools')) push(t as unknown as IDataObject);
					} else {
						const { c, s } = findCase(ds(i), this.getNodeParameter('caseId', i) as string);
						const tool = this.getNodeParameter('tool', i) as string;
						const args = json(i, 'toolArgs') ?? {};
						const record = { tool, args, cost: m.call<number>('eval.cost', tool) };
						if (!c.allowed_tools.includes(tool)) push({ error: `tool '${tool}' is not authorized for case ${c.id}`, tool_call: record });
						else {
							try {
								push({ result: m.call('eval.call', { scenario: s, tool, args }) as IDataObject, tool_call: record });
							} catch (e) {
								push({ error: (e as Error).message, tool_call: record });
							}
						}
					}
				} else if (resource === 'answer') {
					const { c, s } = findCase(ds(i), this.getNodeParameter('caseId', i) as string);
					if (operation === 'getBaseline') push(m.call<IDataObject>('eval.baseline', { case: c, scenario: s }));
					else if (operation === 'getOracle') push(m.call<IDataObject>('eval.oracle', { case: c, scenario: s }));
					else {
						const a = (json(i, 'answerJson') ?? {}) as IDataObject;
						push(m.call<IDataObject>('eval.score_case', { case: c, scenario: s, answer: { claims: [], narrative: '', tool_calls: [], ...a, case_id: c.id } }));
					}
				} else if (resource === 'report' && operation === 'renderHtml') {
					const report = json(i, 'reportJson') as IDataObject;
					push({ agent: report.agent, overall: report.overall, digest: report.digest }, await html(i, report));
				} else {
					throw new NodeOperationError(this.getNode(), `Unsupported operation ${resource}.${operation}`, { itemIndex: i });
				}
			} catch (error) {
				if (this.continueOnFail()) {
					out.push({ json: { error: (error as Error).message }, pairedItem: { item: i } });
					continue;
				}
				throw new NodeOperationError(this.getNode(), error as Error, { itemIndex: i });
			}
		}
		return [out];
	}
}
