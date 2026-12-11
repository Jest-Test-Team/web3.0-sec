// GENERATED: vendored from packages/mcp-core/src/server.ts. Do not edit.
// Minimal, dependency-free Model Context Protocol server (tools only), shared by ChainEvidence Guard
// packages. Transports: newline-delimited stdio and Streamable HTTP (POST, JSON responses).
// This file is vendored into packages that need it; edit it here and run `node tools/vendor-wasm-host.ts`.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";

export const MCP_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"] as const;

export interface ToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

/** Who is calling (set by the transport) and the request's abort signal. */
export interface CallContext {
  /** Authenticated principal for HTTP (from the token map); "stdio" for local stdio. */
  principal: string;
  sessionId?: string;
  signal?: AbortSignal;
}

export interface McpTool {
  name: string;
  title?: string;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: ToolAnnotations;
  /** Return a JSON value; throw to report a tool error (isError result). */
  handler(args: Record<string, unknown>, ctx: CallContext): unknown | Promise<unknown>;
}

/** Thrown by handlers or `authorize` to produce an isError result with a stable code. */
export class ToolError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "ToolError";
    this.code = code;
  }
}

export interface McpServerOptions {
  name: string;
  version: string;
  instructions?: string;
  tools: McpTool[] | (() => McpTool[]);
  /** Return a ToolError (or throw one) to deny a call before it runs. */
  authorize?: (tool: McpTool, args: Record<string, unknown>, ctx: CallContext) => ToolError | undefined | Promise<ToolError | undefined>;
  /** Called after every tools/call with the outcome (audit logging). */
  onCall?: (event: CallEvent) => void;
  /** Tools visible to a principal (default: all). */
  visible?: (tool: McpTool, ctx: CallContext) => boolean;
}

export interface CallEvent {
  at: string;
  principal: string;
  tool: string;
  args: Record<string, unknown>;
  outcome: "ok" | "denied" | "error" | "unknown_tool";
  code?: string;
  ms: number;
}

type Rpc = { jsonrpc?: string; id?: string | number | null; method?: string; params?: Record<string, unknown> };

export class McpServer {
  readonly #o: McpServerOptions;

  constructor(o: McpServerOptions) {
    this.#o = o;
  }

  tools(): McpTool[] {
    return typeof this.#o.tools === "function" ? this.#o.tools() : this.#o.tools;
  }

  /** Handle one JSON-RPC message. Resolves to the response, or undefined for notifications. */
  async handle(msg: unknown, ctx: CallContext = { principal: "stdio" }): Promise<object | undefined> {
    if (Array.isArray(msg)) return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "batching is not supported" } };
    const m = (msg ?? {}) as Rpc;
    if (m.id === undefined) return undefined; // notification
    const reply = (result: unknown) => ({ jsonrpc: "2.0", id: m.id, result });
    const fail = (code: number, message: string) => ({ jsonrpc: "2.0", id: m.id ?? null, error: { code, message } });
    const visible = this.tools().filter((t) => this.#o.visible?.(t, ctx) ?? true);
    switch (m.method) {
      case "initialize": {
        const asked = m.params?.protocolVersion;
        const protocolVersion = (MCP_PROTOCOL_VERSIONS as readonly unknown[]).includes(asked) ? asked : MCP_PROTOCOL_VERSIONS[0];
        return reply({
          protocolVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: this.#o.name, version: this.#o.version },
          ...(this.#o.instructions ? { instructions: this.#o.instructions } : {}),
        });
      }
      case "ping":
        return reply({});
      case "tools/list":
        return reply({
          tools: visible.map((t) => ({
            name: t.name,
            ...(t.title ? { title: t.title } : {}),
            description: t.description,
            inputSchema: t.inputSchema,
            ...(t.outputSchema ? { outputSchema: t.outputSchema } : {}),
            ...(t.annotations ? { annotations: t.annotations } : {}),
          })),
        });
      case "tools/call": {
        const name = String(m.params?.name ?? "");
        const raw = m.params?.arguments;
        const args = raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
        const t0 = performance.now();
        const event = (outcome: CallEvent["outcome"], code?: string) =>
          this.#o.onCall?.({ at: new Date().toISOString(), principal: ctx.principal, tool: name, args, outcome, ...(code ? { code } : {}), ms: Math.round(performance.now() - t0) });
        const tool = visible.find((t) => t.name === name);
        if (!tool) {
          event("unknown_tool");
          return fail(-32602, `unknown tool: ${name}`);
        }
        const err = (e: unknown) => {
          const code = e instanceof ToolError ? e.code : "tool_error";
          const message = e instanceof Error ? e.message : String(e);
          return reply({ content: [{ type: "text", text: `${code}: ${message}` }], structuredContent: { error: { code, message } }, isError: true });
        };
        try {
          const denied = await this.#o.authorize?.(tool, args, ctx);
          if (denied) {
            event("denied", denied.code);
            return err(denied);
          }
          const out = await tool.handler(args, ctx);
          event("ok");
          const structured = out !== null && typeof out === "object" && !Array.isArray(out) ? out : { result: out };
          return reply({ content: [{ type: "text", text: JSON.stringify(out) }], structuredContent: structured, isError: false });
        } catch (e) {
          event(e instanceof ToolError && e.code.startsWith("denied") ? "denied" : "error", e instanceof ToolError ? e.code : undefined);
          return err(e);
        }
      }
      default:
        return fail(-32601, `method not found: ${m.method}`);
    }
  }

  /** Serve newline-delimited JSON-RPC over stdio until input closes. Logs go to stderr only. */
  serveStdio(input: Readable = process.stdin, output: Writable = process.stdout): Promise<void> {
    const rl = createInterface({ input, crlfDelay: Infinity });
    let chain = Promise.resolve();
    rl.on("line", (line) => {
      if (!line.trim()) return;
      // Responses keep request order.
      chain = chain.then(async () => {
        let res: object | undefined;
        try {
          res = await this.handle(JSON.parse(line));
        } catch {
          res = { jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } };
        }
        if (res) output.write(JSON.stringify(res) + "\n");
      });
    });
    return new Promise((resolve) => rl.on("close", () => void chain.then(resolve)));
  }

  /**
   * Streamable HTTP transport (POST only, application/json responses). Requests must carry
   * `Authorization: Bearer <token>`; `principals` maps SHA-256(token) hex to a principal name.
   * Binds to loopback by default and rejects cross-origin browser requests (DNS rebinding).
   */
  async serveHttp(o: HttpOptions): Promise<Server> {
    const path = o.path ?? "/mcp";
    const maxBody = o.maxBodyBytes ?? 1 << 20;
    const server = createServer((req, res) => {
      void this.#http(req, res, path, maxBody, o).catch(() => {
        if (!res.headersSent) res.writeHead(500).end();
      });
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(o.port, o.host ?? "127.0.0.1", () => resolve());
    });
    return server;
  }

  async #http(req: IncomingMessage, res: ServerResponse, path: string, maxBody: number, o: HttpOptions) {
    const send = (status: number, body?: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { ...(body !== undefined ? { "content-type": "application/json" } : {}), ...headers });
      res.end(body !== undefined ? JSON.stringify(body) : undefined);
    };
    if (new URL(req.url ?? "/", "http://x").pathname !== path) return send(404, { error: "not found" });
    const origin = req.headers.origin;
    if (origin && !(o.allowedOrigins ?? []).includes(origin)) return send(403, { error: "origin not allowed" });
    if (req.method !== "POST") return send(405, { error: "only POST is supported" }, { allow: "POST" });
    const token = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
    const principal = token ? o.principals[await sha256Hex(token)] : undefined;
    if (!principal) return send(401, { error: "unauthorized" }, { "www-authenticate": "Bearer" });
    let size = 0;
    const chunks: Buffer[] = [];
    for await (const c of req) {
      size += (c as Buffer).length;
      if (size > maxBody) return send(413, { error: "request too large" });
      chunks.push(c as Buffer);
    }
    let msg: unknown;
    try {
      msg = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch {
      return send(400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } });
    }
    const ac = new AbortController();
    res.on("close", () => ac.abort());
    const sessionId = typeof req.headers["mcp-session-id"] === "string" ? req.headers["mcp-session-id"] : undefined;
    const out = await this.handle(msg, { principal, ...(sessionId ? { sessionId } : {}), signal: ac.signal });
    if (!out) return send(202);
    send(200, out);
  }
}

export interface HttpOptions {
  port: number;
  host?: string;
  path?: string;
  /** SHA-256 hex of each accepted bearer token -> principal name. Plain tokens are never stored. */
  principals: Record<string, string>;
  allowedOrigins?: string[];
  maxBodyBytes?: number;
}

export async function sha256Hex(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
