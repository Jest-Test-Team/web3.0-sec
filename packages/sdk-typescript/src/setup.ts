import { CreditGuard } from "./guard.ts";
import { IntelClient } from "./client.ts";
import type { Provider } from "./types.ts";
import { MockProvider } from "./providers/mock.ts";
import { BcsProvider } from "./providers/bcs.ts";
import { CegHttpProvider } from "./providers/ceghttp.ts";
import { OfacProvider, SdnList } from "./providers/ofac.ts";
import { EsploraProvider, EvmProvider, TronGridProvider } from "./providers/chains.ts";

/**
 * Build a client from environment variables (same names as the Go SDK's setup.FromEnv):
 * CEG_INTEL_PROVIDERS=mock,ofac,bcs,evm,esplora,trongrid,ceghttp  BCS_API_KEY  BCS_BASE_URL
 * CEG_EVM_RPC_URL  OFAC_SDN_CSV (file contents loader is up to the caller)  ESPLORA_URL
 * TRONGRID_URL  TRONGRID_API_KEY  CEG_INTEL_URL  CEG_INTEL_API_KEY  CEG_INTEL_BUDGET
 * CEG_INTEL_WINDOW_MS  CEG_INTEL_CACHE_TTL_MS  CEG_INTEL_COST  CEG_INTEL_FALLBACK=1
 */
export async function clientFromEnv(env: Record<string, string | undefined> = process.env, loadSdn?: () => Promise<SdnList>): Promise<IntelClient> {
  const names = (env.CEG_INTEL_PROVIDERS ?? "mock").split(",").map((s) => s.trim()).filter(Boolean);
  const providers: Provider[] = [];
  for (const n of names) {
    switch (n) {
      case "mock": providers.push(new MockProvider()); break;
      case "bcs": providers.push(new BcsProvider({ apiKey: env.BCS_API_KEY ?? "", baseUrl: env.BCS_BASE_URL })); break;
      case "ofac": providers.push(new OfacProvider(loadSdn ? await loadSdn() : await SdnList.fetch())); break;
      case "evm":
        if (!env.CEG_EVM_RPC_URL) throw new Error("setup: evm provider needs CEG_EVM_RPC_URL");
        providers.push(new EvmProvider({ rpcUrl: env.CEG_EVM_RPC_URL })); break;
      case "esplora": providers.push(new EsploraProvider({ baseUrl: env.ESPLORA_URL })); break;
      case "trongrid": providers.push(new TronGridProvider({ baseUrl: env.TRONGRID_URL, apiKey: env.TRONGRID_API_KEY })); break;
      case "ceghttp": providers.push(new CegHttpProvider({ baseUrl: env.CEG_INTEL_URL ?? "http://localhost:8080", apiKey: env.CEG_INTEL_API_KEY })); break;
      default: throw new Error(`setup: unknown provider "${n}"`);
    }
  }
  const guard = new CreditGuard({
    budget: Number(env.CEG_INTEL_BUDGET ?? 0),
    windowMs: Number(env.CEG_INTEL_WINDOW_MS ?? 3_600_000),
    defaultCost: Number(env.CEG_INTEL_COST ?? 5),
    cacheTtlMs: Number(env.CEG_INTEL_CACHE_TTL_MS ?? 300_000),
  });
  return new IntelClient(providers, { guard, fallback: env.CEG_INTEL_FALLBACK === "1" });
}
