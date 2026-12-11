import type { IAuthenticateGeneric, Icon, ICredentialTestRequest, ICredentialType, INodeProperties } from 'n8n-workflow';

/** Unofficial provider built from public API documentation; not affiliated with BlockChain Security. */
export class CryptoIntelBcsApi implements ICredentialType {
	name = 'cryptoIntelBcsApi';

	displayName = 'Crypto Intel BCS API (Unofficial)';

	icon: Icon = { light: 'file:../nodes/CryptoIntel/cryptoIntel.svg', dark: 'file:../nodes/CryptoIntel/cryptoIntel.dark.svg' };

	documentationUrl = 'https://github.com/Jest-Test-Team/web3.0-sec/tree/main/packages/n8n-nodes-crypto-intel#credentials';

	properties: INodeProperties[] = [
		{
			displayName: 'This provider is unofficial and not affiliated with BlockChain Security. It follows public API documentation.',
			name: 'notice',
			type: 'notice',
			default: '',
		},
		{
			displayName: 'API Key',
			name: 'apiKey',
			type: 'string',
			typeOptions: { password: true },
			default: '',
		},
		{
			displayName: 'Base URL',
			name: 'baseUrl',
			type: 'string',
			default: 'https://api.blockchainsecurity.asia',
			description: 'API base URL from your provider account',
		},
	];

	authenticate: IAuthenticateGeneric = {
		type: 'generic',
		properties: { headers: { 'x-api-key': '={{$credentials.apiKey}}' } },
	};

	// Label lookup for the zero address: the cheapest authenticated call the public docs describe.
	test: ICredentialTestRequest = {
		request: {
			baseURL: '={{$credentials.baseUrl.replace(/\\/+$/, "")}}',
			url: '/v1/labels',
			qs: { chain: 'ethereum', address: '0x0000000000000000000000000000000000000000' },
		},
	};
}
