#!/usr/bin/env node
import { appendFileSync, readFileSync } from "node:fs";
import { GatewayClient } from "../client.ts";
import { createPaymentMcp, VERSION } from "../mcp.ts";
import type { CallEvent } from "../_generated/mcp-server.ts";

const HELP = `ceg-payment-firewall-mcp ${VERSION}: MCP payment proxy for the Agent Payment Firewall (x402 / AP2)

usage: ceg-payment-firewall-mcp [--mandate mandate.txt] [--audit audit.jsonl | -]     (stdio)

environment:
  CEG_PAYMENT_GATEWAY_URL     gateway base URL (default http://127.0.0.1:8402; https unless loopback)
  CEG_PAYMENT_GATEWAY_TOKEN   this agent's bearer token
  CEG_PAYMENT_GATEWAY_AGENT   agent id, only for a token-less loopback gateway (development)

Tools: paid_fetch, payment_quote, payment_budget, payment_status. The agent never holds a wallet key.`;

const flag = (args: string[], name: string) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

async function main(args: string[]): Promise<number> {
  if (args.includes("-h") || args.includes("--help")) {
    process.stdout.write(HELP + "\n");
    return 0;
  }
  if (args[0] === "--version") {
    process.stdout.write(VERSION + "\n");
    return 0;
  }
  const token = process.env.CEG_PAYMENT_GATEWAY_TOKEN;
  const agent = process.env.CEG_PAYMENT_GATEWAY_AGENT;
  if (!token && !agent) {
    process.stderr.write("set CEG_PAYMENT_GATEWAY_TOKEN (or CEG_PAYMENT_GATEWAY_AGENT for a token-less loopback gateway)\n");
    return 2;
  }
  const client = new GatewayClient({ url: process.env.CEG_PAYMENT_GATEWAY_URL ?? "http://127.0.0.1:8402", ...(token ? { token } : { agent: agent! }) });
  const mandatePath = flag(args, "--mandate");
  const auditPath = flag(args, "--audit");
  const audit = auditPath
    ? (e: CallEvent) => {
        const line = JSON.stringify(e) + "\n";
        if (auditPath === "-") process.stderr.write(line);
        else appendFileSync(auditPath, line, { mode: 0o600 });
      }
    : undefined;
  const { server } = createPaymentMcp({ client, ...(mandatePath ? { mandate: readFileSync(mandatePath, "utf8").trim() } : {}), ...(audit ? { audit } : {}) });
  await server.serveStdio();
  return 0;
}

main(process.argv.slice(2)).then(
  (c) => {
    process.exitCode = c;
  },
  (e) => {
    process.stderr.write(`ceg-payment-firewall-mcp: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exitCode = 1;
  },
);
