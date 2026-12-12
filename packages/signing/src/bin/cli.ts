#!/usr/bin/env node
// ceg-sign-js: post-quantum-ready signing for files and release manifests.
import { readFileSync, writeFileSync } from "node:fs";
import { Signer, trustStore } from "../signer.ts";
import { scanDir } from "../node.ts";
import type { Algorithm, KeyFile, Signature, SignedManifest, Stage, VerifyPolicy } from "../types.ts";

const USAGE = `usage:
  ceg-sign-js keygen [--alg ml-dsa-65+ed25519] --out key.json          prints the kid; the file holds the secret (mode 600)
  ceg-sign-js pubkey key.json
  ceg-sign-js sign --key key.json... --context C --out sig.json FILE
  ceg-sign-js verify --trust pub.json... --context C --sig sig.json [--stage hybrid] [--min N] FILE     exit 1 if invalid
  ceg-sign-js manifest-sign DIR --subject S --key key.json... --out manifest.json
  ceg-sign-js manifest-verify DIR --manifest manifest.json --trust pub.json... [--stage hybrid]       exit 1 if invalid
  ceg-sign-js algorithms`;

const readJson = <T>(p: string): T => JSON.parse(readFileSync(p, "utf8")) as T;

function main(argv: string[]): number {
  const [cmd, ...rest] = argv;
  const opts = (name: string): string[] => rest.flatMap((a, i) => (a === name && rest[i + 1] !== undefined ? [rest[i + 1]!] : []));
  const opt = (name: string) => opts(name)[0];
  const positional = rest.filter((a, i) => !a.startsWith("--") && !(i > 0 && rest[i - 1]!.startsWith("--")));
  const s = new Signer();
  const policy = (): VerifyPolicy => {
    const stage = opt("--stage") as Stage | undefined;
    const base = stage ? s.stagePolicy(stage) : { min_signatures: 1 };
    const min = opt("--min");
    return min ? { ...base, min_signatures: Number(min) } : base;
  };
  const trust = () => trustStore(opts("--trust").map((p) => ({ key: readJson<KeyFile>(p), name: p })));
  switch (cmd) {
    case "keygen": {
      const out = opt("--out");
      if (!out) break;
      const k = s.keygen((opt("--alg") ?? "ml-dsa-65+ed25519") as Algorithm);
      writeFileSync(out, JSON.stringify(k, null, 2) + "\n", { mode: 0o600, flag: "wx" });
      console.log(k.kid);
      return 0;
    }
    case "pubkey": {
      if (!positional[0]) break;
      console.log(JSON.stringify(s.publicKey(readJson<KeyFile>(positional[0])), null, 2));
      return 0;
    }
    case "sign": {
      const [file] = positional;
      const ctx = opt("--context"), out = opt("--out");
      if (!file || !ctx || !out || opts("--key").length === 0) break;
      const data = new Uint8Array(readFileSync(file));
      const sigs = opts("--key").map((k) => s.sign(readJson<KeyFile>(k), ctx, data));
      writeFileSync(out, JSON.stringify(sigs, null, 2) + "\n");
      return 0;
    }
    case "verify": {
      const [file] = positional;
      const ctx = opt("--context"), sig = opt("--sig");
      if (!file || !ctx || !sig) break;
      const r = s.verify(trust(), ctx, new Uint8Array(readFileSync(file)), readJson<Signature[]>(sig), policy());
      console.log(JSON.stringify(r, null, 2));
      return r.ok ? 0 : 1;
    }
    case "manifest-sign": {
      const [dir] = positional;
      const subject = opt("--subject"), out = opt("--out");
      if (!dir || !subject || !out) break;
      const sm = s.manifestSign(subject, scanDir(dir), opts("--key").map((k) => readJson<KeyFile>(k)));
      writeFileSync(out, JSON.stringify(sm, null, 2) + "\n");
      console.log(`${sm.manifest.files.length} files signed by ${sm.signatures.length} key(s)`);
      return 0;
    }
    case "manifest-verify": {
      const [dir] = positional;
      const m = opt("--manifest");
      if (!dir || !m) break;
      const r = s.manifestVerify(readJson<SignedManifest>(m), trust(), { policy: policy(), observed: scanDir(dir) });
      console.log(JSON.stringify(r, null, 2));
      return r.ok ? 0 : 1;
    }
    case "algorithms":
      console.log(JSON.stringify(s.algorithms(), null, 2));
      return 0;
  }
  console.error(USAGE);
  return 64;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (e) {
  console.error(`ceg-sign-js: ${(e as Error).message}`);
  process.exitCode = 1;
}
