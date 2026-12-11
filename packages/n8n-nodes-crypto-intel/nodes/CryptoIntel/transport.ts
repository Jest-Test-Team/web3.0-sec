import type { IExecuteFunctions, IHttpRequestMethods, IHttpRequestOptions } from 'n8n-workflow';

const NULL_BODY = new Set([101, 204, 205, 304]);

/**
 * A fetch-compatible function backed by n8n's HTTP helpers, so the SDK's providers use n8n's
 * proxy settings, TLS options and credential injection (`authenticate`) instead of global fetch.
 */
export function n8nFetch(ctx: IExecuteFunctions, credentialType?: string): typeof fetch {
	return (async (input: string | URL | Request, init?: RequestInit) => {
		const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
		const headers: Record<string, string> = {};
		new Headers(init?.headers).forEach((v, k) => {
			headers[k] = v;
		});
		const opts: IHttpRequestOptions = {
			method: (init?.method ?? 'GET') as IHttpRequestMethods,
			url,
			headers,
			returnFullResponse: true,
			ignoreHttpStatusErrors: true,
			encoding: 'arraybuffer',
			json: false,
			timeout: 30_000,
			...(typeof init?.body === 'string' ? { body: init.body } : {}),
			...(init?.signal ? { abortSignal: init.signal } : {}),
		};
		const res = (credentialType
			? await ctx.helpers.httpRequestWithAuthentication.call(ctx, credentialType, opts)
			: await ctx.helpers.httpRequest(opts)) as { body: ArrayBuffer | Uint8Array | string; statusCode: number; headers: Record<string, string | string[] | undefined> };
		const out = new Headers();
		for (const [k, v] of Object.entries(res.headers ?? {})) {
			if (v !== undefined) out.set(k, Array.isArray(v) ? v.join(', ') : String(v));
		}
		const body = NULL_BODY.has(res.statusCode) ? null : typeof res.body === 'string' ? res.body : new Uint8Array(res.body as ArrayBuffer);
		return new Response(body, { status: res.statusCode, headers: out });
	}) as typeof fetch;
}
