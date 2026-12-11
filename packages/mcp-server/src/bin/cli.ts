#!/usr/bin/env node
import { appendFileSync, readFileSync } from "node:fs";
import { clientFromEnv } from "crypto-intel-sdk";
import { createIntelMcp, VERSION } from "../server.ts";
import { parsePolicy } from "../policy.ts";
import { sha256Hex, type CallEvent } from "../_generated/mcp-server.ts";

const HELP = `crypto-intel-mcp ${VERSION}: read-only blockchain intelligence over MCP

usage:
  crypto-intel-mcp [--policy policy.json] [--audit audit.jsonl]                 stdio (default)
  crypto-intel-mcp --http 8787 --tokens tokens.json [--host 127.0.0.1] [--origin URL]...
  crypto-intel-mcp hash-token <token>      print the SHA-256 to put in tokens.json

Providers and the credit budget come from the environment (mock by default):
  CEG_INTEL_PROVIDERS=mock,ofac,bcs,evm,esplora,trongrid,ceghttp  CEG_INTEL_BUDGET  CEG_INTEL_COST ...
tokens.json maps SHA-256(token) hex to a principal name: {"<sha256>": "analyst"}.
Audit events (one JSON line per call) go to --audit, or to stderr with --audit -.`;

function flag(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

async function main(args: string[]): Promise<number> {
  if (args.includes("-h") || args.includes("--help")) {
    process.stdout.write(HELP + "\n");
    return 0;
  }
  if (args[0] === "--version") {
    process.stdout.write(VERSION + "\n");
    return 0;
  }
  if (args[0] === "hash-token") {
    if (!args[1]) return usage("hash-token needs a token");
    process.stdout.write((await sha256Hex(args[1])) + "\n");
    return 0;
  }
  const policyPath = flag(args, "--policy");
  const auditPath = flag(args, "--audit");
  const audit = auditPath
    ? (e: CallEvent) => {
        const line = JSON.stringify(e) + "\n";
        if (auditPath === "-") process.stderr.write(line);
        else appendFileSync(auditPath, line, { mode: 0o600 });
      }
    : undefined;
  const client = await clientFromEnv();
  const { server } = createIntelMcp({ client, ...(policyPath ? { policy: parsePolicy(readFileSync(policyPath, "utf8")) } : {}), ...(audit ? { audit } : {}) });
  const http = flag(args, "--http");
  if (http) {
    const tokensPath = flag(args, "--tokens");
    if (!tokensPath) return usage("--http needs --tokens (HTTP is never unauthenticated)");
    const principals = JSON.parse(readFileSync(tokensPath, "utf8")) as Record<string, string>;
    if (Object.keys(principals).some((k) => !/^[0-9a-f]{64}$/.test(k))) return usage("tokens.json keys must be SHA-256 hex (see hash-token)");
    const origins = args.flatMap((a, i) => (a === "--origin" && args[i + 1] ? [args[i + 1]!] : []));
    const host = flag(args, "--host") ?? "127.0.0.1";
    const srv = await server.serveHttp({ port: Number(http), host, principals, allowedOrigins: origins });
    const addr = srv.address() as { port: number };
    process.stderr.write(`crypto-intel-mcp listening on http://${host}:${addr.port}/mcp\n`);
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
