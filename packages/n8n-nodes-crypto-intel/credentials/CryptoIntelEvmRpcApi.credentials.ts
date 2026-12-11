import type { Icon, ICredentialTestRequest, ICredentialType, INodeProperties } from 'n8n-workflow';

/** EVM JSON-RPC endpoint. Kept as a credential because hosted RPC URLs usually embed an API key. */
export class CryptoIntelEvmRpcApi implements ICredentialType {
	name = 'cryptoIntelEvmRpcApi';

	displayName = 'Crypto Intel EVM RPC';

	icon: Icon = { light: 'file:../nodes/CryptoIntel/cryptoIntel.svg', dark: 'file:../nodes/CryptoIntel/cryptoIntel.dark.svg' };

	documentationUrl = 'https://github.com/Jest-Test-Team/web3.0-sec/tree/main/packages/n8n-nodes-crypto-intel#credentials';

	properties: INodeProperties[] = [
		{
			displayName: 'RPC URL',
			description: 'Kept secret because hosted RPC URLs usually embed an API key',
			name: 'rpcUrlSecret',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			placeholder: 'https://mainnet.example/v3/your-key',
		},
		{
			displayName: 'Chain',
			name: 'chain',
			type: 'string',
			default: 'ethereum',
			description: 'Chain name this endpoint serves (ethereum, polygon, base, ...)',
		},
	];

	test: ICredentialTestRequest = {
		request: {
			method: 'POST',
			url: '={{$credentials.rpcUrlSecret}}',
			body: { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] },
			json: true,
		},
	};
}
