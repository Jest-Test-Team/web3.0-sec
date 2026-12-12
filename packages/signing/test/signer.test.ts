import { strict as assert } from "node:assert";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Signer, trustStore, WasmCallError, type Algorithm } from "../src/index.ts";
import { scanDir } from "../src/node.ts";

const s = new Signer();
const seed = (b: number) => new Uint8Array(32).fill(b);
const data = new TextEncoder().encode("release artifact");

test("every algorithm signs and verifies; sizes match the registry", () => {
  for (const info of s.algorithms()) {
    const k = s.keygen(info.algorithm, seed(1));
    const pub = s.publicKey(k);
    assert.equal(pub.secret, undefined);
    const sig = s.sign(k, "release", data);
    assert.equal(Buffer.from(sig.sig, "base64url").length, info.signature_bytes, info.algorithm);
    const trust = trustStore([{ key: pub, name: "ci" }]);
    assert.ok(s.verify(trust, "release", data, [sig]).ok);
    assert.ok(!s.verify(trust, "evidence-bundle", data, [sig]).ok, "domain separation");
    assert.ok(!s.verify(trust, "release", new TextEncoder().encode("release artifacT"), [sig]).ok);
  }
});

test("deterministic: same seed, same key and signature", () => {
  const a = s.keygen("ml-dsa-65", seed(2));
  const b = s.keygen("ml-dsa-65", seed(2));
  assert.equal(a.kid, b.kid);
  assert.deepEqual(s.sign(a, "c", { json: { b: 1, a: 2 } }), s.sign(b, "c", { json: { a: 2, b: 1 } }), "JCS canonical JSON");
});

test("staged migration", () => {
  const ed = s.keygen("ed25519", seed(3));
  const ml = s.keygen("ml-dsa-65", seed(4));
  const comp = s.keygen("ml-dsa-65+ed25519", seed(5));
  const trust = trustStore([ed, ml, comp].map((k) => ({ key: s.publicKey(k) })));
  const sig = (k: typeof ed) => s.sign(k, "release", data);
  const ok = (sigs: ReturnType<typeof sig>[], stage: "classical" | "hybrid" | "post-quantum") => s.verify(trust, "release", data, sigs, s.stagePolicy(stage)).ok;
  assert.ok(ok([sig(ed)], "classical"));
  assert.ok(!ok([sig(ed)], "hybrid"));
  assert.ok(ok([sig(ed), sig(ml)], "hybrid"));
  assert.ok(ok([sig(comp)], "hybrid"));
  assert.ok(!ok([sig(ed)], "post-quantum"));
  assert.ok(ok([sig(comp)], "post-quantum"));
  const plan = { stages: [["2027-01-01T00:00:00Z", "hybrid"], ["2029-01-01T00:00:00Z", "post-quantum"]] as [string, "hybrid" | "post-quantum"][] };
  assert.equal(s.stagePolicy(plan, "2026-01-01T00:00:00Z").require_quantum_safe, undefined);
  assert.equal(s.stagePolicy(plan, "2028-01-01T00:00:00Z").require_quantum_safe, true);
});

test("manifest sign and verify against a directory", () => {
  const dir = mkdtempSync(join(tmpdir(), "ceg-sign-"));
  mkdirSync(join(dir, "bin"));
  writeFileSync(join(dir, "bin", "agent"), "ELF");
  writeFileSync(join(dir, "README"), "hi");
  const k = s.keygen("ml-dsa-65+ed25519", seed(6));
  const sm = s.manifestSign("agent v1", scanDir(dir), [k], "2026-12-12T00:00:00Z");
  assert.deepEqual(sm.manifest.files.map((f) => f.path), ["README", "bin/agent"]);
  const trust = trustStore([{ key: s.publicKey(k) }]);
  assert.ok(s.manifestVerify(sm, trust, { observed: scanDir(dir), policy: s.stagePolicy("post-quantum") }).ok);
  writeFileSync(join(dir, "bin", "agent"), "ELF!");
  const r = s.manifestVerify(sm, trust, { observed: scanDir(dir) });
  assert.ok(!r.ok);
  assert.deepEqual(r.files?.modified, ["bin/agent"]);
});

test("errors are typed; secrets never enter a trust store", () => {
  assert.throws(() => s.keygen("ml-dsa-65", new Uint8Array(31)), RangeError);
  assert.throws(() => s.keygen("rsa" as Algorithm, seed(1)), WasmCallError);
  const k = s.keygen("ed25519", seed(7));
  assert.throws(() => trustStore([{ key: k }]), /secret/);
});
