import type { IAuthenticateGeneric, Icon, ICredentialTestRequest, ICredentialType, INodeProperties } from 'n8n-workflow';

export class CryptoIntelGatewayApi implements ICredentialType {
	name = 'cryptoIntelGatewayApi';

	displayName = 'Crypto Intel Gateway API';

	icon: Icon = { light: 'file:../nodes/CryptoIntel/cryptoIntel.svg', dark: 'file:../nodes/CryptoIntel/cryptoIntel.dark.svg' };

	documentationUrl = 'https://github.com/Jest-Test-Team/web3.0-sec/tree/main/packages/n8n-nodes-crypto-intel#credentials';

	properties: INodeProperties[] = [
		{
			displayName: 'Base URL',
			name: 'baseUrl',
			type: 'string',
			default: 'http://localhost:8080',
			placeholder: 'https://intel.example.com',
			description: 'A ChainEvidence Guard intelligence gateway, or the crypto-intel mock server',
		},
		{
			displayName: 'API Key',
			name: 'apiKey',
			type: 'string',
			typeOptions: { password: true },
			default: '',
		},
	];

	authenticate: IAuthenticateGeneric = {
		type: 'generic',
		properties: { headers: { 'x-api-key': '={{$credentials.apiKey}}' } },
	};

	test: ICredentialTestRequest = {
		request: { baseURL: '={{$credentials.baseUrl.replace(/\\/+$/, "")}}', url: '/v1/usage' },
	};
}
