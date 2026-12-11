// GENERATED: vendored from packages/sdk-typescript/src/guard.ts. Do not edit.
import { BudgetExceededError } from "./errors";
import type { Op } from "./types";
import { now } from "./util";

export interface GuardConfig {
  /** Maximum credits per window; 0/undefined = unlimited. */
  budget?: number;
  /** Window length in ms; 0/undefined = never resets. */
  windowMs?: number;
  costs?: Partial<Record<Op, number>>;
  defaultCost?: number;
  /** Cache TTL in ms for successful results; 0/undefined disables caching. */
  cacheTtlMs?: number;
  maxCacheEntries?: number;
}

export interface Usage {
  spent: number;
  reserved: number;
  budget: number;
  calls: number;
  cacheHits: number;
  deduped: number;
  rejected: number;
  windowEnds?: string;
}

/**
 * API Credit Guard: reserves credits before each upstream call (so concurrent callers can never
 * overspend), refunds failed calls, caches results and collapses identical in-flight calls.
 */
export class CreditGuard {
  private readonly cfg: Required<Omit<GuardConfig, "costs">> & { costs: Partial<Record<Op, number>> };
  private spent = 0;
  private reserved = 0;
  private winEnd = 0;
  private readonly cache = new Map<string, { v: unknown; exp: number }>();
  private readonly flights = new Map<string, Promise<unknown>>();
  private readonly stats = { calls: 0, cacheHits: 0, deduped: 0, rejected: 0 };

  constructor(cfg: GuardConfig = {}) {
    this.cfg = {
      budget: cfg.budget ?? 0,
      windowMs: cfg.windowMs ?? 0,
      costs: cfg.costs ?? {},
      defaultCost: cfg.defaultCost ?? 0,
      cacheTtlMs: cfg.cacheTtlMs ?? 0,
      maxCacheEntries: cfg.maxCacheEntries ?? 10_000,
    };
    if (this.cfg.windowMs > 0) this.winEnd = now.fn().getTime() + this.cfg.windowMs;
  }

  cost(op: Op): number {
    return this.cfg.costs[op] ?? this.cfg.defaultCost;
  }

  private roll(): void {
    if (this.cfg.windowMs > 0 && now.fn().getTime() >= this.winEnd) {
      this.spent = 0;
      this.winEnd = now.fn().getTime() + this.cfg.windowMs;
    }
  }

  usage(): Usage {
    this.roll();
    const u: Usage = { spent: this.spent, reserved: this.reserved, budget: this.cfg.budget, ...this.stats };
    if (this.winEnd) u.windowEnds = new Date(this.winEnd).toISOString();
    return u;
  }

  async run<T>(op: Op, key: string, fn: () => Promise<T>): Promise<T> {
    const t = now.fn().getTime();
    if (this.cfg.cacheTtlMs > 0) {
      const e = this.cache.get(key);
      if (e && t < e.exp) {
        this.stats.cacheHits++;
        return e.v as T;
      }
    }
    const inflight = this.flights.get(key);
    if (inflight) {
      this.stats.deduped++;
      return inflight as Promise<T>;
    }
    const cost = this.cost(op);
    this.roll();
    if (this.cfg.budget > 0 && this.spent + this.reserved + cost > this.cfg.budget) {
      this.stats.rejected++;
      throw new BudgetExceededError(`intel: credit budget exceeded: need ${cost}, ${this.spent + this.reserved} of ${this.cfg.budget} spent or reserved`);
    }
    this.reserved += cost;
    this.stats.calls++;
    const p = (async () => {
      try {
        const v = await fn();
        this.spent += cost;
        if (this.cfg.cacheTtlMs > 0) {
          if (this.cache.size >= this.cfg.maxCacheEntries) this.cache.delete(this.cache.keys().next().value as string);
          this.cache.set(key, { v, exp: now.fn().getTime() + this.cfg.cacheTtlMs });
        }
        return v;
      } finally {
        this.reserved -= cost;
        this.flights.delete(key);
      }
    })();
    this.flights.set(key, p);
    return p;
  }
}
