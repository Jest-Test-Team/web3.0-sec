import type { IExecuteFunctions } from 'n8n-workflow';
import {
	BcsProvider,
	CegHttpProvider,
	EsploraProvider,
	EvmProvider,
	MockProvider,
	OfacProvider,
	SdnList,
	TronGridProvider,
	OFAC_SDN_URL,
	type Provider,
} from './_generated/sdk';
import { n8nFetch } from './transport';

export type ProviderName = 'mock' | 'gateway' | 'bcs' | 'evm' | 'esplora' | 'trongrid' | 'ofac';

export const CREDENTIAL_OF: Partial<Record<ProviderName, string>> = {
	gateway: 'cryptoIntelGatewayApi',
	bcs: 'cryptoIntelBcsApi',
	evm: 'cryptoIntelEvmRpcApi',
};

const SDN_TTL_MS = 6 * 60 * 60 * 1000;
const sdnCache = new Map<string, { list: SdnList; at: number }>();

async function sdnList(ctx: IExecuteFunctions, url: string): Promise<SdnList> {
	const hit = sdnCache.get(url);
	if (hit && Date.now() - hit.at < SDN_TTL_MS) return hit.list;
	const list = await SdnList.fetch(url, n8nFetch(ctx));
	sdnCache.set(url, { list, at: Date.now() });
	return list;
}

/** Build the provider chosen on the node. Credentials are injected by n8n, never read into the SDK. */
export async function providerFor(ctx: IExecuteFunctions, name: ProviderName): Promise<Provider> {
	switch (name) {
		case 'mock':
			return new MockProvider();
		case 'gateway': {
			const c = await ctx.getCredentials<{ baseUrl: string }>('cryptoIntelGatewayApi');
			return new CegHttpProvider({ baseUrl: c.baseUrl, fetch: n8nFetch(ctx, 'cryptoIntelGatewayApi') });
		}
		case 'bcs': {
			const c = await ctx.getCredentials<{ baseUrl: string }>('cryptoIntelBcsApi');
			return new BcsProvider({ apiKey: '', baseUrl: c.baseUrl, fetch: n8nFetch(ctx, 'cryptoIntelBcsApi') });
		}
		case 'evm': {
			const c = await ctx.getCredentials<{ rpcUrlSecret: string; chain?: string }>('cryptoIntelEvmRpcApi');
			return new EvmProvider({ rpcUrl: c.rpcUrlSecret, chain: c.chain || 'ethereum', fetch: n8nFetch(ctx) });
		}
		case 'esplora':
			return new EsploraProvider({ baseUrl: ctx.getNodeParameter('esploraUrl', 0) as string, fetch: n8nFetch(ctx) });
		case 'trongrid':
			return new TronGridProvider({ baseUrl: ctx.getNodeParameter('tronGridUrl', 0) as string, fetch: n8nFetch(ctx) });
		case 'ofac':
			return new OfacProvider(await sdnList(ctx, (ctx.getNodeParameter('sdnUrl', 0, OFAC_SDN_URL) as string) || OFAC_SDN_URL));
	}
}
