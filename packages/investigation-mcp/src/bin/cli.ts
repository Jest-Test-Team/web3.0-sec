#!/usr/bin/env node
import { appendFileSync, readFileSync } from "node:fs";
import type { KeyFile } from "ceg-evidence";
import { clientFromEnv } from "crypto-intel-sdk";
import { parsePolicy, type CallEvent } from "crypto-intel-mcp";
import { CaseStore } from "../cases.ts";
import { createInvestigationMcp, VERSION } from "../server.ts";
import { HttpTemporalSource } from "../temporal.ts";

const HELP = `crypto-investigation-mcp ${VERSION}: blockchain investigation workflow over MCP

usage:
  crypto-investigation-mcp [--cases-dir DIR] [--key analyst.json] [--trust-key k.pub.json]...
                           [--policy policy.json] [--audit audit.jsonl|-]
  crypto-investigation-mcp --http 8788 --tokens tokens.json [--host 127.0.0.1] [--origin URL]... [same flags]

Providers and credits: CEG_INTEL_PROVIDERS (mock default), CEG_INTEL_BUDGET, ... (see crypto-intel-sdk)
Label history (as-of lookups): CEG_TEMPORAL_URL, CEG_TEMPORAL_API_KEY
Signing key: from 'ceg evidence keygen' (secret file, keep it 0600).`;

const flag = (args: string[], name: string) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const flags = (args: string[], name: string) => args.flatMap((a, i) => (a === name && args[i + 1] ? [args[i + 1]!] : []));
const readKey = (p: string) => JSON.parse(readFileSync(p, "utf8")) as KeyFile;

async function main(args: string[]): Promise<number> {
  if (args.includes("-h") || args.includes("--help")) {
    process.stdout.write(HELP + "\n");
    return 0;
  }
  if (args[0] === "--version") {
    process.stdout.write(VERSION + "\n");
    return 0;
  }
  const auditPath = flag(args, "--audit");
  const audit = auditPath
    ? (e: CallEvent) => {
        const line = JSON.stringify(e) + "\n";
        if (auditPath === "-") process.stderr.write(line);
        else appendFileSync(auditPath, line, { mode: 0o600 });
      }
    : undefined;
  const policyPath = flag(args, "--policy");
  const keyPath = flag(args, "--key");
  const casesDir = flag(args, "--cases-dir");
  const key = keyPath ? readKey(keyPath) : undefined;
  if (key && !key.secret) return usage("--key must be a secret key file (use --trust-key for public keys)");
  const env = process.env;
  const { server } = createInvestigationMcp({
    client: await clientFromEnv(),
    cases: new CaseStore(casesDir ? { dir: casesDir } : {}),
    ...(env.CEG_TEMPORAL_URL ? { temporal: new HttpTemporalSource({ baseUrl: env.CEG_TEMPORAL_URL, ...(env.CEG_TEMPORAL_API_KEY ? { apiKey: env.CEG_TEMPORAL_API_KEY } : {}) }) } : {}),
    ...(key ? { key } : {}),
    trustKeys: flags(args, "--trust-key").map(readKey),
    ...(policyPath ? { policy: parsePolicy(readFileSync(policyPath, "utf8")) } : {}),
    ...(audit ? { audit } : {}),
  });
  const http = flag(args, "--http");
  if (http) {
    const tokensPath = flag(args, "--tokens");
    if (!tokensPath) return usage("--http needs --tokens (HTTP is never unauthenticated)");
    const principals = JSON.parse(readFileSync(tokensPath, "utf8")) as Record<string, string>;
    if (Object.keys(principals).some((k) => !/^[0-9a-f]{64}$/.test(k))) return usage("tokens.json keys must be SHA-256 hex (crypto-intel-mcp hash-token)");
    const host = flag(args, "--host") ?? "127.0.0.1";
    const srv = await server.serveHttp({ port: Number(http), host, principals, allowedOrigins: flags(args, "--origin") });
    process.stderr.write(`crypto-investigation-mcp listening on http://${host}:${(srv.address() as { port: number }).port}/mcp\n`);
    await new Promise<void>((resolve) => process.once("SIGINT", () => srv.close(() => resolve())));
    return 0;
  }
  await server.serveStdio();
  return 0;
}

function usage(msg: string): number {
  process.stderr.write(`error: ${msg}\n\n${HELP}\n`);
  return 2;
}

main(process.argv.slice(2)).then(
  (code) => (process.exitCode = code),
  (e: unknown) => {
    process.stderr.write(`error: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exitCode = 1;
  },
);
