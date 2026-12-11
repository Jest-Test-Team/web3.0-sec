import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { ToolError } from "crypto-intel-mcp";

export type NoteBasis = "fact" | "inference" | "hypothesis";

export interface Note {
  at: string;
  author: string;
  text: string;
  basis: NoteBasis;
}

/** A recorded tool result: what the investigator saw, with provider provenance. */
export interface Observation {
  id: string;
  at: string;
  principal: string;
  tool: string;
  args: Record<string, unknown>;
  result: unknown;
}

export interface EvidenceRef {
  at: string;
  digest: string;
  file?: string;
  signed: boolean;
}

export interface Case {
  case_id: string;
  title: string;
  created_at: string;
  created_by: string;
  notes: Note[];
  observations: Observation[];
  evidence: EvidenceRef[];
}

const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function checkCaseId(id: unknown): string {
  if (typeof id !== "string" || !ID.test(id)) throw new ToolError("invalid_argument", "case_id must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}");
  return id;
}

/**
 * Case store: in memory, optionally persisted as one JSON file per case under `dir` (written
 * atomically, owner-only). Case ids are validated, so they never escape `dir`.
 */
export class CaseStore {
  readonly dir: string | undefined;
  readonly #cases = new Map<string, Case>();
  readonly maxObservations: number;

  constructor(o: { dir?: string; maxObservations?: number } = {}) {
    this.dir = o.dir;
    this.maxObservations = o.maxObservations ?? 1000;
    if (this.dir) {
      mkdirSync(this.dir, { recursive: true, mode: 0o700 });
      for (const f of readdirSync(this.dir)) {
        const m = /^(.+)\.case\.json$/.exec(f);
        if (m && ID.test(m[1]!)) this.#cases.set(m[1]!, JSON.parse(readFileSync(join(this.dir, f), "utf8")) as Case);
      }
    }
  }

  caseDir(id: string): string | undefined {
    return this.dir ? join(this.dir, checkCaseId(id)) : undefined;
  }

  open(title: string, by: string, id?: string): Case {
    const case_id = id === undefined ? `CASE-${randomBytes(4).toString("hex").toUpperCase()}` : checkCaseId(id);
    if (this.#cases.has(case_id)) throw new ToolError("case_exists", `case ${case_id} already exists`);
    if (!title.trim() || title.length > 200) throw new ToolError("invalid_argument", "title must be 1-200 characters");
    const c: Case = { case_id, title, created_at: new Date().toISOString(), created_by: by, notes: [], observations: [], evidence: [] };
    this.#cases.set(case_id, c);
    this.#save(c);
    return c;
  }

  get(id: unknown): Case {
    const c = this.#cases.get(checkCaseId(id));
    if (!c) throw new ToolError("unknown_case", `unknown case ${String(id)}`);
    return c;
  }

  list(): Case[] {
    return [...this.#cases.values()];
  }

  addNote(id: unknown, author: string, text: string, basis: NoteBasis): Note {
    const c = this.get(id);
    if (!text.trim() || text.length > 10_000) throw new ToolError("invalid_argument", "note must be 1-10000 characters");
    const n: Note = { at: new Date().toISOString(), author, text, basis };
    c.notes.push(n);
    this.#save(c);
    return n;
  }

  observe(id: unknown, o: Omit<Observation, "id" | "at">): Observation {
    const c = this.get(id);
    if (c.observations.length >= this.maxObservations) throw new ToolError("case_full", `case ${c.case_id} reached ${this.maxObservations} observations`);
    const ob: Observation = { id: `obs-${c.observations.length + 1}`, at: new Date().toISOString(), ...o };
    c.observations.push(ob);
    this.#save(c);
    return ob;
  }

  addEvidence(id: unknown, ref: EvidenceRef): void {
    const c = this.get(id);
    c.evidence.push(ref);
    this.#save(c);
  }

  #save(c: Case): void {
    if (!this.dir) return;
    const path = join(this.dir, `${c.case_id}.case.json`);
    const tmp = `${path}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(c, null, 2) + "\n", { mode: 0o600 });
    renameSync(tmp, path);
  }

  /** Write a file inside the case directory (created owner-only). */
  writeCaseFile(id: string, name: string, data: string): string | undefined {
    const d = this.caseDir(id);
    if (!d) return undefined;
    if (!existsSync(d)) mkdirSync(d, { recursive: true, mode: 0o700 });
    const p = join(d, name);
    writeFileSync(p, data, { mode: 0o600 });
    return p;
  }

  readCaseFile(id: string, name: string): string {
    const d = this.caseDir(id);
    if (!d) throw new ToolError("unavailable", "no case directory configured (--cases-dir)");
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(name)) throw new ToolError("invalid_argument", "invalid file name");
    const p = join(d, name);
    if (!existsSync(p)) throw new ToolError("not_found", `no file ${name} in case ${id}`);
    return readFileSync(p, "utf8");
  }
}
