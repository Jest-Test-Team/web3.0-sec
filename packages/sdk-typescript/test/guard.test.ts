import { test } from "node:test";
import assert from "node:assert/strict";
import { CreditGuard, BudgetExceededError } from "../src/index.ts";
import { now } from "../src/util.ts";

test("budget is never exceeded under concurrency", async () => {
  const g = new CreditGuard({ budget: 100, defaultCost: 5 });
  const results = await Promise.allSettled(Array.from({ length: 200 }, (_, i) => g.run("risk_score", `k${i}`, async () => { await new Promise((r) => setTimeout(r, 1)); return i; })));
  const ok = results.filter((r) => r.status === "fulfilled").length;
  assert.equal(ok, 20);
  assert.ok(results.filter((r) => r.status === "rejected").every((r) => (r as PromiseRejectedResult).reason instanceof BudgetExceededError));
  assert.equal(g.usage().spent, 100);
});

test("failed calls are refunded", async () => {
  const g = new CreditGuard({ budget: 10, defaultCost: 5 });
  for (let i = 0; i < 5; i++) await assert.rejects(g.run("labels", "k", async () => { throw new Error("boom"); }), /boom/);
  assert.deepEqual([g.usage().spent, g.usage().reserved], [0, 0]);
});

test("single-flight and cache", async () => {
  const g = new CreditGuard({ defaultCost: 1, cacheTtlMs: 60_000 });
  let calls = 0;
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const all = Promise.all(Array.from({ length: 50 }, () => g.run("risk_score", "same", async () => { calls++; await gate; return 42; })));
  release();
  assert.ok((await all).every((v) => v === 42));
  assert.equal(await g.run("risk_score", "same", async () => { calls++; return 0; }), 42);
  assert.equal(calls, 1);
  const u = g.usage();
  assert.deepEqual([u.spent, u.cacheHits, u.deduped], [1, 1, 49]);
});

test("window resets", async () => {
  let t = Date.UTC(2026, 0, 1);
  const orig = now.fn;
  now.fn = () => new Date(t);
  try {
    const g = new CreditGuard({ budget: 5, defaultCost: 5, windowMs: 3_600_000 });
    await g.run("labels", "a", async () => 1);
    await assert.rejects(g.run("labels", "b", async () => 1), BudgetExceededError);
    t += 3_600_000;
    assert.equal(await g.run("labels", "c", async () => 1), 1);
  } finally {
    now.fn = orig;
  }
});
