import type {
	IDataObject,
	IExecuteFunctions,
	INodeExecutionData,
	INodeProperties,
	INodeType,
	INodeTypeDescription,
} from 'n8n-workflow';
import { NodeConnectionTypes, NodeOperationError } from 'n8n-workflow';
import {
	BudgetExceededError,
	CreditGuard,
	IntelClient,
	ProviderError,
	UnsupportedError,
	type Address,
	type FlowQuery,
	type RiskLevel,
} from './_generated/sdk';
import { providerFor, type ProviderName } from './providers';

const LEVELS: RiskLevel[] = ['none', 'low', 'medium', 'high', 'severe'];
const CHAINS = ['ethereum', 'bitcoin', 'tron', 'polygon', 'arbitrum', 'optimism', 'base', 'bsc', 'solana'];

const addressFields: INodeProperties[] = [
	{
		displayName: 'Chain',
		name: 'chain',
		type: 'options',
		options: CHAINS.map((c) => ({ name: c[0]!.toUpperCase() + c.slice(1), value: c })).sort((a, b) => a.name.localeCompare(b.name)),
		default: 'ethereum',
		description: 'Blockchain the address belongs to. Use an expression for other chains.',
	},
	{
		displayName: 'Address',
		name: 'address',
		type: 'string',
		required: true,
		default: '',
		placeholder: '0x8e301e91e25068d91864f743fe650695b64133ca',
		description: 'Address to look up',
	},
];

export class CryptoIntel implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'Crypto Intel',
		name: 'cryptoIntel',
		icon: { light: 'file:cryptoIntel.svg', dark: 'file:cryptoIntel.dark.svg' },
		group: ['transform'],
		version: [1],
		subtitle: '={{$parameter["operation"] + " (" + $parameter["provider"] + ")"}}',
		description: 'Address risk, labels, sanctions screening, fund flow and behaviour from crypto intelligence providers',
		defaults: { name: 'Crypto Intel' },
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		usableAsTool: true,
		credentials: [
			{ name: 'cryptoIntelGatewayApi', required: true, displayOptions: { show: { provider: ['gateway'] } } },
			{ name: 'cryptoIntelBcsApi', required: true, displayOptions: { show: { provider: ['bcs'] } } },
			{ name: 'cryptoIntelEvmRpcApi', required: true, displayOptions: { show: { provider: ['evm'] } } },
		],
		properties: [
			{
				displayName: 'Provider',
				name: 'provider',
				type: 'options',
				noDataExpression: true,
				options: [
					{ name: 'BCS (Unofficial)', value: 'bcs', description: 'Not affiliated with BlockChain Security; built from public API docs' },
					{ name: 'Esplora (Bitcoin)', value: 'esplora', description: 'Public Bitcoin chain data (behaviour, fund flow)' },
					{ name: 'EVM RPC', value: 'evm', description: 'Raw chain data from your JSON-RPC endpoint' },
					{ name: 'Intel Gateway', value: 'gateway', description: 'ChainEvidence Guard gateway or the crypto-intel mock server' },
					{ name: 'Mock (No API Key)', value: 'mock', description: 'Seeded fixtures for building and testing workflows' },
					{ name: 'OFAC SDN List', value: 'ofac', description: 'Sanctions screening against the published SDN list' },
					{ name: 'TronGrid (TRON)', value: 'trongrid', description: 'Public TRON chain data' },
				],
				default: 'mock',
			},
			{
				displayName: 'Esplora URL',
				name: 'esploraUrl',
				type: 'string',
				default: 'https://blockstream.info/api',
				displayOptions: { show: { provider: ['esplora'] } },
			},
			{
				displayName: 'TronGrid URL',
				name: 'tronGridUrl',
				type: 'string',
				default: 'https://api.trongrid.io',
				displayOptions: { show: { provider: ['trongrid'] } },
			},
			{
				displayName: 'SDN List URL',
				name: 'sdnUrl',
				type: 'string',
				default: 'https://www.treasury.gov/ofac/downloads/sdn.csv',
				description: 'CSV of the SDN list. Cached for six hours.',
				displayOptions: { show: { provider: ['ofac'] } },
			},
			{
				displayName: 'Resource',
				name: 'resource',
				type: 'options',
				noDataExpression: true,
				options: [{ name: 'Address', value: 'address' }],
				default: 'address',
			},
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['address'] } },
				options: [
					{ name: 'Get Behavior', value: 'getBehavior', action: 'Get address behavior', description: 'Activity profile: first and last seen, counts, volumes and flags' },
					{ name: 'Get Fund Flow', value: 'getFundFlow', action: 'Get address fund flow', description: 'Counterparty flows in and out of an address' },
					{ name: 'Get Labels', value: 'getLabels', action: 'Get address labels', description: 'Attribution labels for an address' },
					{ name: 'Get Risk Score', value: 'getRiskScore', action: 'Get address risk score', description: 'Risk level and score 0-100 with reasons' },
					{ name: 'Screen', value: 'screen', action: 'Screen an address', description: 'Sanctions and risk in one step, with an allow / review / block decision' },
					{ name: 'Screen Sanctions', value: 'screenSanctions', action: 'Screen an address for sanctions', description: 'Check an address against sanctions lists' },
				],
				default: 'screen',
			},
			...addressFields.map((f) => ({ ...f, displayOptions: { show: { resource: ['address'] } } })),
			{
				displayName: 'Flow Options',
				name: 'flowOptions',
				type: 'collection',
				placeholder: 'Add Option',
				default: {},
				displayOptions: { show: { operation: ['getFundFlow'] } },
				options: [
					{ displayName: 'Depth', name: 'depth', type: 'number', typeOptions: { minValue: 1, maxValue: 3 }, default: 1, description: 'Maximum hop depth' },
					{ displayName: 'From', name: 'from', type: 'dateTime', default: '', description: 'Only flows at or after this time' },
					{ displayName: 'Limit', name: 'limit', type: 'number', typeOptions: { minValue: 1 }, default: 50, description: 'Max number of results to return' },
					{ displayName: 'To', name: 'to', type: 'dateTime', default: '', description: 'Only flows at or before this time' },
				],
			},
			{
				displayName: 'Screening Options',
				name: 'screenOptions',
				type: 'collection',
				placeholder: 'Add Option',
				default: {},
				displayOptions: { show: { operation: ['screen'] } },
				options: [
					{
						displayName: 'Block At Level',
						name: 'blockLevel',
						type: 'options',
						options: LEVELS.map((l) => ({ name: l[0]!.toUpperCase() + l.slice(1), value: l })),
						default: 'severe',
						description: 'Risk level at or above which the decision is block (sanctioned addresses are always blocked)',
					},
					{
						displayName: 'Review At Level',
						name: 'reviewLevel',
						type: 'options',
						options: LEVELS.map((l) => ({ name: l[0]!.toUpperCase() + l.slice(1), value: l })),
						default: 'medium',
						description: 'Risk level at or above which the decision is review',
					},
				],
			},
			{
				displayName: 'Options',
				name: 'options',
				type: 'collection',
				placeholder: 'Add Option',
				default: {},
				options: [
					{ displayName: 'Cache TTL (Seconds)', name: 'cacheTtl', type: 'number', typeOptions: { minValue: 0 }, default: 300, description: 'Identical lookups within one execution are served from cache for this long' },
					{ displayName: 'Credit Budget', name: 'budget', type: 'number', typeOptions: { minValue: 0 }, default: 0, description: 'Maximum credits this execution may spend (0 = unlimited). Lookups beyond it fail with budget_exceeded.' },
					{ displayName: 'Credit Cost per Call', name: 'cost', type: 'number', typeOptions: { minValue: 0 }, default: 1, description: 'Credits charged per uncached provider call' },
					{ displayName: 'Include Usage', name: 'includeUsage', type: 'boolean', default: false, description: 'Whether to add the credit usage (spent, cache hits, rejected) to each output item' },
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const provider = this.getNodeParameter('provider', 0) as ProviderName;
		const operation = this.getNodeParameter('operation', 0) as string;
		const opts = this.getNodeParameter('options', 0, {}) as { budget?: number; cost?: number; cacheTtl?: number; includeUsage?: boolean };
		const guard = new CreditGuard({ budget: opts.budget ?? 0, defaultCost: opts.cost ?? 1, cacheTtlMs: (opts.cacheTtl ?? 300) * 1000 });
		let client: IntelClient;
		try {
			client = new IntelClient([await providerFor(this, provider)], { guard });
		} catch (error) {
			throw new NodeOperationError(this.getNode(), error as Error, { description: 'Could not set up the provider' });
		}
		const out: INodeExecutionData[] = [];
		for (let i = 0; i < items.length; i++) {
			try {
				const a: Address = { chain: (this.getNodeParameter('chain', i) as string).trim().toLowerCase(), address: (this.getNodeParameter('address', i) as string).trim() };
				if (!a.address) throw new NodeOperationError(this.getNode(), 'Address is empty', { itemIndex: i });
				let json: IDataObject;
				switch (operation) {
					case 'getRiskScore':
						json = (await client.riskScore(a)) as unknown as IDataObject;
						break;
					case 'getLabels':
						json = (await client.labels(a)) as unknown as IDataObject;
						break;
					case 'screenSanctions':
						json = (await client.sanctions(a)) as unknown as IDataObject;
						break;
					case 'getBehavior':
						json = (await client.behavior(a)) as unknown as IDataObject;
						break;
					case 'getFundFlow': {
						const f = this.getNodeParameter('flowOptions', i, {}) as { depth?: number; limit?: number; from?: string; to?: string };
						const ts = (v?: string) => (v ? Math.floor(Date.parse(v) / 1000) : null);
						const q: FlowQuery = { depth: f.depth ?? 1, limit: f.limit ?? 50, from_ts: ts(f.from), to_ts: ts(f.to) };
						json = (await client.fundFlow(a, q)) as unknown as IDataObject;
						break;
					}
					case 'screen':
						json = await screen(this, client, a, this.getNodeParameter('screenOptions', i, {}) as { blockLevel?: RiskLevel; reviewLevel?: RiskLevel });
						break;
					default:
						throw new NodeOperationError(this.getNode(), `Unknown operation ${operation}`, { itemIndex: i });
				}
				if (opts.includeUsage) json._usage = client.guard.usage() as unknown as IDataObject;
				out.push({ json, pairedItem: { item: i } });
			} catch (error) {
				const code = error instanceof ProviderError ? error.code : error instanceof BudgetExceededError ? 'budget_exceeded' : error instanceof UnsupportedError ? 'unsupported' : 'error';
				if (this.continueOnFail()) {
					out.push({ json: { error: (error as Error).message, code }, pairedItem: { item: i } });
					continue;
				}
				throw new NodeOperationError(this.getNode(), error as Error, { itemIndex: i, description: `Provider error code: ${code}` });
			}
		}
		return [out];
	}
}

/** Sanctions first (when the provider supports it), then risk; combined into one decision. */
async function screen(ctx: IExecuteFunctions, client: IntelClient, a: Address, o: { blockLevel?: RiskLevel; reviewLevel?: RiskLevel }): Promise<IDataObject> {
	const rank = (l: RiskLevel) => LEVELS.indexOf(l);
	let sanctioned: boolean | null = null;
	let sanctionsSource: unknown = null;
	try {
		const s = await client.sanctions(a);
		sanctioned = s.sanctioned;
		sanctionsSource = s;
	} catch (e) {
		if (!(e instanceof UnsupportedError)) throw new NodeOperationError(ctx.getNode(), e as Error);
	}
	let risk = null;
	try {
		risk = await client.riskScore(a);
	} catch (e) {
		if (!(e instanceof UnsupportedError)) throw new NodeOperationError(ctx.getNode(), e as Error);
	}
	if (sanctioned === null && risk === null) throw new NodeOperationError(ctx.getNode(), 'This provider supports neither sanctions screening nor risk scoring');
	const level = risk?.level ?? null;
	const decision =
		sanctioned === true || risk?.sanctioned === true || (level && rank(level) >= rank(o.blockLevel ?? 'severe'))
			? 'block'
			: level && rank(level) >= rank(o.reviewLevel ?? 'medium')
				? 'review'
				: 'allow';
	const reasons: string[] = [];
	if (sanctioned || risk?.sanctioned) reasons.push('sanctioned');
	if (level) reasons.push(`risk level ${level}${risk ? ` (score ${risk.score})` : ''}`);
	if (sanctioned === null) reasons.push('sanctions not checked by this provider');
	if (risk === null) reasons.push('risk not scored by this provider');
	return {
		subject: a as unknown as IDataObject,
		decision,
		reasons,
		sanctioned,
		risk_level: level,
		risk_score: risk?.score ?? null,
		labels: (risk?.labels ?? []) as unknown as IDataObject[],
		sanctions: sanctionsSource as IDataObject,
		risk: risk as unknown as IDataObject,
	};
}
