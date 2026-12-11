import { EvidenceEngine, type Bundle, type IntelInput, type KeyFile, type Provenance } from "ceg-evidence";
import type { Address, IntelClient, SourceProvenance } from "crypto-intel-sdk";
import { ToolError, validAddress, type CallContext, type McpTool } from "crypto-intel-mcp";
import type { CaseStore, NoteBasis, Observation } from "./cases.ts";
import { parseAsOf, type TemporalSource } from "./temporal.ts";
import { traceFunds } from "./trace.ts";

export interface InvestigationDeps {
  client: IntelClient;
  cases: CaseStore;
  temporal?: TemporalSource;
  /** Signing key for evidence bundles (from `ceg evidence keygen`). */
  key?: KeyFile;
  evidence?: EvidenceEngine;
  /** Extra public keys trusted by evidence_verify (the signing key's public part is always trusted). */
  trustKeys?: KeyFile[];
  /** Tool version recorded in bundles. */
  version: string;
}

const local = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false };
const ro = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const caseId = { type: "string", description: "Case identifier (from case_open)" };
export const DEFAULT_STOP = ["exchange", "mixing", "mixer", "bridge"];
const empty = { type: "object", additionalProperties: false, properties: {} };

function str(args: Record<string, unknown>, k: string, required = true): string | undefined {
  const v = args[k];
  if (v === undefined && !required) return undefined;
  if (typeof v !== "string" || !v) throw new ToolError("invalid_argument", `${k} is required and must be a string`);
  return v;
}

function int(args: Record<string, unknown>, k: string, lo: number, hi: number, dflt?: number): number | undefined {
  const v = args[k];
  if (v === undefined || v === null) return dflt;
  if (typeof v !== "number" || !Number.isInteger(v) || v < lo || v > hi) throw new ToolError("invalid_argument", `${k} must be an integer in [${lo}, ${hi}]`);
  return v;
}

function address(args: Record<string, unknown>): Address {
  const chain = str(args, "chain")!.toLowerCase();
  const addr = str(args, "address")!;
  if (!validAddress(chain, addr)) throw new ToolError("invalid_address", `not a valid ${chain} address`);
  return { chain, address: addr };
}

function toProvenance(p: SourceProvenance): Provenance {
  return { provider: p.provider, method: p.method, retrieved_at: p.retrieved_at, ...(p.request_id ? { request_id: p.request_id } : {}) };
}

/** Provider provenance found in a recorded result (single object or list). */
function provenanceOf(result: unknown): Provenance[] {
  const r = result as { result?: { provenance?: SourceProvenance }; provenance?: SourceProvenance[] | SourceProvenance } | null;
  const raw = r?.result?.provenance ?? r?.provenance;
  const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
  return list.filter((p) => p && typeof p.provider === "string" && typeof p.retrieved_at === "string").map(toProvenance);
}

/** Wrap an intel tool so an optional `case_id` records the result as a case observation. */
export function recordable(tool: McpTool, cases: CaseStore): McpTool {
  const s = tool.inputSchema as { properties?: Record<string, unknown> };
  return {
    ...tool,
    description: `${tool.description} Pass case_id to record the result in a case.`,
    inputSchema: { ...tool.inputSchema, properties: { ...(s.properties ?? {}), case_id: caseId } },
    handler: async (args, ctx) => {
      const { case_id, ...rest } = args;
      if (case_id !== undefined) cases.get(case_id); // fail before spending credits
      const result = await tool.handler(rest, ctx);
      if (case_id === undefined) return result;
      const ob = cases.observe(case_id, { principal: ctx.principal, tool: tool.name, args: rest, result });
      return { ...(result as object), observation_id: ob.id };
    },
  };
}

export function investigationTools(d: InvestigationDeps): McpTool[] {
  const ev = () => (d.evidence ??= new EvidenceEngine());
  const trustKeys = [...(d.key ? [{ alg: d.key.alg, kid: d.key.kid, public: d.key.public }] : []), ...(d.trustKeys ?? [])];
  const record = (args: Record<string, unknown>, ctx: CallContext, tool: string, result: unknown) => {
    if (args.case_id === undefined) return result;
    const { case_id, ...rest } = args;
    const ob = d.cases.observe(case_id, { principal: ctx.principal, tool, args: rest, result });
    return { ...(result as object), observation_id: ob.id };
  };
  return [
    {
      name: "case_open",
      title: "Open a case",
      description: "Open a new investigation case. Observations, notes and evidence bundles are kept per case.",
      inputSchema: { type: "object", additionalProperties: false, required: ["title"], properties: { title: { type: "string", maxLength: 200 }, case_id: { type: "string", description: "optional; generated when omitted" } } },
      annotations: local,
      handler: (args, ctx) => {
        const c = d.cases.open(str(args, "title")!, ctx.principal, str(args, "case_id", false));
        return { case_id: c.case_id, title: c.title, created_at: c.created_at };
      },
    },
    {
      name: "case_list",
      title: "List cases",
      description: "List cases with their counts of observations, notes and evidence bundles.",
      inputSchema: empty,
      annotations: ro,
      handler: () => ({
        cases: d.cases.list().map((c) => ({ case_id: c.case_id, title: c.title, created_at: c.created_at, observations: c.observations.length, notes: c.notes.length, evidence: c.evidence.length })),
      }),
    },
    {
      name: "case_get",
      title: "Get a case",
      description: "A case's notes, evidence bundles and observation index. Pass include_results to get full tool results.",
      inputSchema: { type: "object", additionalProperties: false, required: ["case_id"], properties: { case_id: caseId, include_results: { type: "boolean", default: false } } },
      annotations: ro,
      handler: (args) => {
        const c = d.cases.get(args.case_id);
        const obs = (o: Observation) => (args.include_results === true ? o : { id: o.id, at: o.at, tool: o.tool, args: o.args, principal: o.principal });
        return { ...c, observations: c.observations.map(obs) };
      },
    },
    {
      name: "case_add_note",
      title: "Add a case note",
      description: "Append a note to a case. Mark it fact (directly observed), inference (reasoned from observations) or hypothesis (to be tested). Notes are append-only.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["case_id", "text"],
        properties: { case_id: caseId, text: { type: "string", maxLength: 10000 }, basis: { type: "string", enum: ["fact", "inference", "hypothesis"], default: "inference" } },
      },
      annotations: local,
      handler: (args, ctx) => {
        const basis = (args.basis ?? "inference") as NoteBasis;
        if (!["fact", "inference", "hypothesis"].includes(basis)) throw new ToolError("invalid_argument", "basis must be fact, inference or hypothesis");
        return d.cases.addNote(args.case_id, ctx.principal, str(args, "text")!, basis);
      },
    },
    {
      name: "trace_funds",
      title: "Trace funds",
      description:
        "Follow funds hop by hop from an address. Tracing stops at exchanges, mixers and bridges (configurable), at max_hops/max_nodes, or when the credit budget runs out. Use from_ts/to_ts (or as_of) to trace only within a time window. Returns the flow graph, the endpoints and the value that reached each endpoint.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["chain", "address"],
        properties: {
          chain: { type: "string" },
          address: { type: "string" },
          direction: { type: "string", enum: ["out", "in", "both"], default: "out" },
          max_hops: { type: "integer", minimum: 1, maximum: 6, default: 4 },
          max_nodes: { type: "integer", minimum: 2, maximum: 200, default: 60 },
          from_ts: { type: "integer", description: "unix seconds" },
          to_ts: { type: "integer", description: "unix seconds" },
          as_of: { type: "string", description: "RFC 3339 or unix seconds; same as to_ts" },
          min_amount: { type: "number", minimum: 0 },
          stop_categories: { type: "array", items: { type: "string" }, default: DEFAULT_STOP, description: "stop at a label whose category equals, or whose name contains, a term" },
          label_endpoints: { type: "boolean", default: true },
          case_id: caseId,
        },
      },
      annotations: { ...ro, openWorldHint: true, idempotentHint: true },
      handler: async (args, ctx) => {
        if (args.case_id !== undefined) d.cases.get(args.case_id);
        const subject = address(args);
        const direction = (args.direction ?? "out") as "out" | "in" | "both";
        if (!["out", "in", "both"].includes(direction)) throw new ToolError("invalid_argument", "direction must be out, in or both");
        let toTs = int(args, "to_ts", 0, 2 ** 40);
        if (args.as_of !== undefined) {
          try {
            toTs = parseAsOf(args.as_of).unix;
          } catch (e) {
            throw new ToolError("invalid_argument", (e as Error).message);
          }
        }
        const stop = args.stop_categories === undefined ? DEFAULT_STOP : args.stop_categories;
        if (!Array.isArray(stop) || stop.some((s) => typeof s !== "string")) throw new ToolError("invalid_argument", "stop_categories must be a list of strings");
        const minAmount = args.min_amount;
        if (minAmount !== undefined && (typeof minAmount !== "number" || minAmount < 0)) throw new ToolError("invalid_argument", "min_amount must be a non-negative number");
        const fromTs = int(args, "from_ts", 0, 2 ** 40);
        const result = await traceFunds(
          d.client,
          subject,
          {
            direction,
            maxHops: int(args, "max_hops", 1, 6, 4)!,
            maxNodes: int(args, "max_nodes", 2, 200, 60)!,
            ...(fromTs !== undefined ? { fromTs } : {}),
            ...(toTs !== undefined ? { toTs } : {}),
            ...(minAmount !== undefined ? { minAmount } : {}),
            stopCategories: (stop as string[]).map((s) => s.toLowerCase()),
            labelEndpoints: args.label_endpoints !== false,
          },
          ctx.signal ? { signal: ctx.signal } : {},
        );
        return record(args, ctx, "trace_funds", result);
      },
    },
    {
      name: "labels_as_of",
      title: "Labels as of a time",
      description:
        "Labels known for an address at a past time, from the bitemporal label history (Temporal Intelligence). Use it to judge what an investigator could have known then, without look-ahead bias. Fails with history_unavailable when no history source is configured; it never substitutes today's labels.",
      inputSchema: { type: "object", additionalProperties: false, required: ["chain", "address", "as_of"], properties: { chain: { type: "string" }, address: { type: "string" }, as_of: { type: "string" }, case_id: caseId } },
      annotations: { ...ro, openWorldHint: true },
      handler: async (args, ctx) => {
        if (args.case_id !== undefined) d.cases.get(args.case_id);
        const a = address(args);
        let asOf: string;
        try {
          asOf = parseAsOf(args.as_of).iso;
        } catch (e) {
          throw new ToolError("invalid_argument", (e as Error).message);
        }
        if (!d.temporal) throw new ToolError("history_unavailable", "no label history source configured (set CEG_TEMPORAL_URL)");
        let result;
        try {
          result = await d.temporal.labelsAsOf(a, asOf, ctx.signal);
        } catch (e) {
          throw new ToolError("provider_unavailable", (e as Error).message);
        }
        return record(args, ctx, "labels_as_of", { result: { ...result, provenance: { provider: d.temporal.name, method: "labels_as_of", retrieved_at: new Date().toISOString() } } });
      },
    },
    {
      name: "evidence_build",
      title: "Build an evidence bundle",
      description:
        "Seal a case's observations into a verifiable evidence bundle (sealed digest, chain of custody, optional signature). Observations become provider-reported claims with their provenance; notes are attached as a file. Assertions must cite the observations that support them and say whether they are fact or inference.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["case_id"],
        properties: {
          case_id: caseId,
          observations: { type: "array", items: { type: "string" }, description: "observation ids to include (default: all)" },
          assertions: {
            type: "array",
            items: {
              type: "object",
              additionalProperties: false,
              required: ["statement", "basis", "confidence", "supports"],
              properties: {
                statement: { type: "string" },
                basis: { type: "string", enum: ["fact", "inference"] },
                confidence: { type: "number", minimum: 0, maximum: 1 },
                supports: { type: "array", items: { type: "string" }, minItems: 1, description: "observation ids" },
                method: { type: "string" },
              },
            },
          },
          sign: { type: "boolean", default: true, description: "sign with the server's key, when one is configured" },
        },
      },
      annotations: local,
      handler: (args, ctx) => {
        const c = d.cases.get(args.case_id);
        const wanted = args.observations === undefined ? c.observations : (args.observations as unknown[]).map((id) => {
          const o = c.observations.find((x) => x.id === id);
          if (!o) throw new ToolError("invalid_argument", `unknown observation ${String(id)}`);
          return o;
        });
        if (!wanted.length) throw new ToolError("invalid_argument", "the case has no observations to seal yet");
        const intel: IntelInput[] = wanted.map((o) => ({ op: o.tool, data: { observation_id: o.id, observed_at: o.at, principal: o.principal, args: o.args, result: o.result }, provenance: provenanceOf(o.result) }));
        const files = c.notes.length ? [{ name: "case-notes.json", media_type: "application/json", content: new TextEncoder().encode(JSON.stringify(c.notes, null, 2)) }] : [];
        const at = new Date().toISOString();
        const base = { id: `${c.case_id}-${at.replace(/[^0-9]/g, "").slice(0, 14)}`, case: { case_id: c.case_id, title: c.title, examiner: ctx.principal }, at, actor: ctx.principal, intel, files, collected_note: `crypto-investigation-mcp ${d.version}` };
        let bundle: Bundle;
        try {
          // Pass 1 assigns item ids; pass 2 adds assertions that cite them (same input, same ids).
          const first = ev().build(base);
          const items = first.items as { id: string; type: string; data?: { observation_id?: string } }[];
          const byObs = new Map(items.filter((i) => i.type === "intel").map((i) => [i.data?.observation_id, i.id]));
          const assertions = ((args.assertions ?? []) as { statement: string; basis: "fact" | "inference"; confidence: number; supports: string[]; method?: string }[]).map((a) => ({
            ...a,
            supports: a.supports.map((s) => {
              const id = byObs.get(s);
              if (!id) throw new ToolError("invalid_argument", `assertion cites ${s}, which is not an included observation`);
              return id;
            }),
          }));
          bundle = assertions.length ? ev().build({ ...base, assertions }) : first;
          if (args.sign !== false && d.key) bundle = ev().sign(bundle, d.key, ctx.principal);
        } catch (e) {
          if (e instanceof ToolError) throw e;
          throw new ToolError("evidence_error", (e as Error).message);
        }
        const report = ev().verify({ bundle, trustKeys });
        const digest = String(bundle.digest);
        const file = d.cases.writeCaseFile(c.case_id, `evidence-${digest.replace(/^sha256:/, "").slice(0, 16)}.json`, JSON.stringify(bundle, null, 2) + "\n");
        d.cases.addEvidence(c.case_id, { at, digest, signed: report.signed, ...(file ? { file: file.split(/[\\/]/).pop()! } : {}) });
        return {
          bundle_id: bundle.id,
          digest,
          items: (bundle.items as unknown[]).length,
          signed: report.signed,
          valid: report.valid,
          ...(file ? { file: file.split(/[\\/]/).pop() } : { bundle }),
          note: "Provider labels and risk scores are recorded as observed claims with provenance, not as provable facts.",
        };
      },
    },
    {
      name: "evidence_verify",
      title: "Verify an evidence bundle",
      description: "Verify an evidence bundle offline: digest, chain of custody, signatures and fact/inference accounting. Pass a bundle, or case_id plus file for a bundle saved in the case.",
      inputSchema: { type: "object", additionalProperties: false, properties: { bundle: { type: "object" }, case_id: caseId, file: { type: "string" } } },
      annotations: ro,
      handler: (args) => {
        let bundle = args.bundle as Bundle | undefined;
        if (!bundle) {
          if (args.case_id === undefined || typeof args.file !== "string") throw new ToolError("invalid_argument", "pass bundle, or case_id and file");
          bundle = JSON.parse(d.cases.readCaseFile(checkId(args.case_id), args.file)) as Bundle;
        }
        try {
          return ev().verify({ bundle, trustKeys });
        } catch (e) {
          throw new ToolError("evidence_error", (e as Error).message);
        }
      },
    },
  ];
}

function checkId(v: unknown): string {
  if (typeof v !== "string") throw new ToolError("invalid_argument", "case_id must be a string");
  return v;
}
