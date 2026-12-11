import type { Anchor, BuildInput, IntelInput, Provenance } from "./types.ts";

/** Minimal Ethereum JSON-RPC client using global fetch. */
export class Rpc {
  readonly url: string;
  #id = 0;
  readonly #fetch: typeof fetch;

  constructor(url: string, fetchImpl: typeof fetch = fetch) {
    this.url = url;
    this.#fetch = fetchImpl;
  }

  async call<T>(method: string, params: unknown[] = []): Promise<T> {
    const res = await this.#fetch(this.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++this.#id, method, params }),
      signal: AbortSignal.timeout(30_000),
    });
    const env = (await res.json()) as { result?: T; error?: { code: number; message: string } };
    if (env.error) throw new Error(`${method}: rpc error ${env.error.code}: ${env.error.message}`);
    if (env.result === null || env.result === undefined) throw new Error(`${method}: not found`);
    return env.result;
  }

  /** Provenance with the hostname only: RPC paths and query strings often embed API keys. */
  async provenance(method: string, response: unknown, at: string): Promise<Provenance[]> {
    let host = "rpc";
    try {
      host = new URL(this.url).hostname || host;
    } catch {
      /* keep default */
    }
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(response)));
    const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
    return [{ provider: `rpc:${host}`, method, retrieved_at: at, response_sha256: hex }];
  }
}

const qty = (s: string): number => Number.parseInt(s, 16);

export interface CollectRequest {
  case: BuildInput["case"];
  actor: string;
  id?: string;
  chain?: string;
  txs?: string[];
  accounts?: string[];
  /** Block (number, hash or tag) for account proofs when no txs are given; default "finalized". */
  block?: string;
  intel?: IntelInput[];
}

type Block = Record<string, unknown> & { hash: string; number: string; transactions: string[] };

async function tagNumber(rpc: Rpc, tag: string): Promise<number | undefined> {
  try {
    return qty((await rpc.call<Block>("eth_getBlockByNumber", [tag, false])).number);
  } catch {
    return undefined;
  }
}

async function blockById(rpc: Rpc, id: string): Promise<Block> {
  if (/^0x[0-9a-fA-F]{64}$/.test(id)) return rpc.call<Block>("eth_getBlockByHash", [id, false]);
  const tag = /^\d+$/.test(id) ? `0x${BigInt(id).toString(16)}` : id;
  return rpc.call<Block>("eth_getBlockByNumber", [tag, false]);
}

/** Gather blocks, raw transactions, receipts and account proofs; feed the result to EvidenceEngine.build. */
export async function collect(rpc: Rpc, req: CollectRequest): Promise<BuildInput> {
  const at = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const chain = req.chain ?? "ethereum";
  const chainId = qty(await rpc.call<string>("eth_chainId"));
  const [head, safe, finalized] = await Promise.all(["latest", "safe", "finalized"].map((t) => tagNumber(rpc, t)));
  const input: BuildInput = {
    id: req.id ?? `${req.case.case_id}-${at.replace(/[:-]/g, "")}`,
    case: req.case,
    at,
    actor: req.actor,
    blocks: [],
    transactions: [],
    accounts: [],
    intel: req.intel ?? [],
    collected_note: `collected from chain ${chainId}`,
  };
  const seen = new Set<string>();
  const addBlock = async (b: Block) => {
    if (seen.has(b.hash)) return;
    seen.add(b.hash);
    input.blocks!.push({ chain, chain_id: chainId, block: b, head, safe, finalized, provenance: await rpc.provenance("eth_getBlockByHash", b, at) });
  };
  let first: Block | undefined;
  for (const tx of req.txs ?? []) {
    const rc = await rpc.call<{ blockHash: string }>("eth_getTransactionReceipt", [tx]);
    const blk = await rpc.call<Block>("eth_getBlockByHash", [rc.blockHash, false]);
    first ??= blk;
    await addBlock(blk);
    const raw = await Promise.all(blk.transactions.map((h) => rpc.call<string>("eth_getRawTransactionByHash", [h])));
    const receipts = await rpc.call<unknown[]>("eth_getBlockReceipts", [rc.blockHash]);
    input.transactions!.push({ chain, chain_id: chainId, block_hash: rc.blockHash, tx_hash: tx.toLowerCase(), raw_txs: raw, receipts, provenance: await rpc.provenance("eth_getRawTransactionByHash", rc, at) });
  }
  if (req.accounts?.length) {
    let blk = req.block ? await blockById(rpc, req.block) : first;
    blk ??= await blockById(rpc, "finalized").catch(() => blockById(rpc, "latest"));
    await addBlock(blk);
    for (const a of req.accounts) {
      const proof = await rpc.call<Record<string, unknown>>("eth_getProof", [a, [], blk.number]);
      input.accounts!.push({ chain, chain_id: chainId, block_hash: blk.hash, proof, provenance: await rpc.provenance("eth_getProof", proof, at) });
    }
  }
  return input;
}

/** Block hash at `number` if every endpoint agrees (an anchor independent of the collecting node). */
export async function anchorFrom(rpcs: Rpc[], chainId: number, number: number): Promise<Anchor> {
  const hashes = await Promise.all(rpcs.map((r) => r.call<Block>("eth_getBlockByNumber", [`0x${number.toString(16)}`, false]).then((b) => b.hash.toLowerCase())));
  if (new Set(hashes).size !== 1) throw new Error(`RPC endpoints disagree on block ${number}`);
  return { chain_id: chainId, block_hash: hashes[0]!, source: `${rpcs.length} RPC endpoints agreed` };
}
