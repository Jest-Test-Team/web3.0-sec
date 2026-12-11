import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadWasm, WasmCallError, fromBase64 } from "../src/host.ts";

const bytes = readFileSync(new URL("./core.wasm", import.meta.url));

test("calls an operation", () => {
  const m = loadWasm(bytes);
  assert.equal(m.call<string>("types.risk_level_from_score", 75), "high");
  assert.ok(m.call<string[]>("abi.ops").includes("abi.version"));
});

test("maps error envelopes to WasmCallError", () => {
  const m = loadWasm(bytes);
  assert.throws(() => m.call("missing"), (e: unknown) => e instanceof WasmCallError && e.code === "unknown_op");
  assert.throws(() => m.call("types.risk_level_from_score", "x"), (e: unknown) => e instanceof WasmCallError && e.code === "invalid_input");
});

test("does not leak guest memory across many calls", () => {
  const m = loadWasm(bytes);
  for (let i = 0; i < 20000; i++) m.call("types.risk_level_from_score", i % 100);
  // reaching here without a RangeError/OOM is the assertion; the Go test checks growth bounds
});

test("base64 loader", () => {
  const b64 = Buffer.from(bytes).toString("base64");
  assert.equal(loadWasm(fromBase64(b64)).call("types.risk_level_from_score", 95), "severe");
});
