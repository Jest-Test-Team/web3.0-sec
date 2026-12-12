import { McpServer, ToolError, type McpTool } from "./_generated/mcp-server.ts";
import { WasmCallError } from "./_generated/host.ts";
import { IntentVerifier, Rpc, type Caller } from "./verifier.ts";
import type { VerifyRequest } from "./types.ts";

export interface IntentMcpOptions {
  verifier?: IntentVerifier;
  /** JSON-RPC endpoint for resolve_proxy / simulate / verify_intent with online=true. */
  rpc?: Caller;
  /** Trusted descriptors added to every verification (e.g. a vetted ERC-7730 registry). */
  descriptors?: unknown[];
}

const obj = (properties: Record<string, unknown>, required: string[] = []) => ({ type: "object", additionalProperties: false, properties, required });

/**
 * MCP server exposing the verifier as read-only tools, so an agent can check a transaction before
 * asking a wallet to sign it. No tool signs or sends anything.
 */
export function intentMcpServer(o: IntentMcpOptions = {}): McpServer {
  const v = o.verifier ?? new IntentVerifier();
  const wrap = (f: (a: Record<string, unknown>) => unknown) => async (a: Record<string, unknown>) => {
    try {
      return await f(a);
    } catch (e) {
      if (e instanceof WasmCallError) throw new ToolError(e.code, e.message);
      throw e;
    }
  };
  const needRpc = () => {
    if (!o.rpc) throw new ToolError("rpc_unavailable", "this server has no JSON-RPC endpoint configured (CEG_EVM_RPC_URL)");
    return o.rpc;
  };
  const ro = { readOnlyHint: true, openWorldHint: false };
  const tools: McpTool[] = [
    {
      name: "verify_intent",
      description: "Compare a transaction or EIP-712 payload with the user's stated intent. Returns approved / review / rejected with reason codes (RECIPIENT_MISMATCH, UNLIMITED_APPROVAL, PERMIT_SIGNATURE, DELEGATECALL, UNEXPECTED_OUTFLOW, ...). Set online=true to resolve proxies and simulate over the configured RPC.",
      inputSchema: obj({ intent: { type: "object" }, payload: { type: "object" }, abi: { type: "array" }, descriptors: { type: "array" }, registry: { type: "object" }, online: { type: "boolean" } }, ["intent", "payload"]),
      annotations: { ...ro, openWorldHint: Boolean(o.rpc) },
      handler: wrap(async (a) => {
        const { online, ...rest } = a;
        const req = { ...rest, descriptors: [...((rest.descriptors as unknown[]) ?? []), ...(o.descriptors ?? [])] } as unknown as VerifyRequest;
        return online ? v.verifyOnline(needRpc(), req) : v.verify(req);
      }),
    },
    { name: "hash_typed_data", description: "Validate EIP-712 typed data and return the domain separator, struct hash and signing digest.", inputSchema: obj({ typed_data: { type: "object" } }, ["typed_data"]), annotations: ro, handler: wrap((a) => v.hashTypedData(a.typed_data as never)) },
    { name: "decode_calldata", description: "Decode calldata with built-in ABIs (ERC-20/721/1155, Permit, Safe, multicall, proxies) plus an optional ABI; nested Safe and multicall payloads are decoded too.", inputSchema: obj({ data: { type: "string" }, to: { type: "string" }, abi: { type: "array" } }, ["data"]), annotations: ro, handler: wrap((a) => v.decode(String(a.data), a.to as string | undefined, a.abi as unknown[] | undefined)) },
    { name: "render_clear_signing", description: "Render a payload through ERC-7730 descriptors exactly as a clear-signing wallet would, listing parameters the signer would not see.", inputSchema: obj({ payload: { type: "object" }, descriptors: { type: "array" }, abi: { type: "array" }, registry: { type: "object" } }, ["payload", "descriptors"]), annotations: ro, handler: wrap((a) => v.render(a.payload as never, a.descriptors as unknown[], { abi: a.abi as unknown[] | undefined, registry: a.registry as never })) },
    { name: "lint_erc7730", description: "Lint an ERC-7730 descriptor: structure, deployments, ABI match, field paths, format/type fit, hidden parameters.", inputSchema: obj({ descriptor: { type: "object" } }, ["descriptor"]), annotations: ro, handler: wrap((a) => ({ diagnostics: v.lint(a.descriptor) })) },
    { name: "resolve_proxy", description: "Resolve the proxy chain of a contract (EIP-1967, beacon, EIP-1822, EIP-1167 clones, EIP-7702 delegation, Safe).", inputSchema: obj({ address: { type: "string" }, block: { type: "string" } }, ["address"]), annotations: { ...ro, openWorldHint: true }, handler: wrap((a) => v.resolveProxy(needRpc(), String(a.address), (a.block as string) ?? "latest")) },
    { name: "simulate_transaction", description: "Simulate a transaction (eth_simulateV1, falling back to debug_traceCall) and return per-holder asset deltas, approvals and privileged effects. Nothing is broadcast.", inputSchema: obj({ tx: { type: "object" }, block: { type: "string" } }, ["tx"]), annotations: { ...ro, openWorldHint: true }, handler: wrap((a) => v.simulate(needRpc(), a.tx as never, (a.block as string) ?? "latest")) },
  ];
  return new McpServer({
    name: "ceg-intent",
    version: v.version,
    instructions: "Before asking a user or wallet to sign, call verify_intent with the user's intent and the exact payload. Treat 'rejected' as do-not-sign and 'review' as requiring explicit human confirmation of each reason.",
    tools,
  });
}

/** Serve over stdio, using CEG_EVM_RPC_URL when set. */
export async function serveIntentMcp(): Promise<void> {
  const url = process.env.CEG_EVM_RPC_URL;
  await intentMcpServer({ rpc: url ? new Rpc(url) : undefined }).serveStdio();
}
