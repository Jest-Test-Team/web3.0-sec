import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import type { RiskAssessment, Decision, Address } from "../src/index.ts";

const load = (f: string): unknown => JSON.parse(readFileSync(new URL(`../../../schemas/fixtures/${f}`, import.meta.url), "utf8"));

test("fixtures match the generated types (checked by tsc in typecheck)", () => {
  const risk = load("risk-assessment.json") as RiskAssessment;
  const decision = load("decision.json") as Decision;
  const other = load("address-other-chain.json") as Address;
  assert.equal(risk.level, "high");
  assert.equal(decision.verdict, "step_up");
  assert.equal(other.chain, "sui");
});
