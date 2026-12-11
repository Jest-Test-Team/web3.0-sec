import { test } from "node:test";
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { McpServer, ToolError, sha256Hex, type CallEvent } from "../src/server.ts";

const events: CallEvent[] = [];
const srv = new McpServer({
  name: "t",
  version: "1",
  instructions: "hi",
  tools: [
    { name: "echo", description: "echo", inputSchema: { type: "object" }, annotations: { readOnlyHint: true }, handler: async (a) => ({ echo: a.v }) },
    { name: "list", description: "array", inputSchema: { type: "object" }, handler: () => [1, 2] },
    { name: "boom", description: "fails", inputSchema: { type: "object" }, handler: () => { throw new ToolError("bad_input", "nope"); } },
    { name: "secret", description: "admin only", inputSchema: { type: "object" }, handler: () => "s" },
  ],
  authorize: (t, _a, ctx) => (t.name === "secret" && ctx.principal !== "admin" ? new ToolError("denied", "admin only") : undefined),
  visible: (t, ctx) => t.name !== "secret" || ctx.principal !== "hidden",
  onCall: (e) => events.push(e),
});

const call = (id: number, name: string, args: object = {}, principal = "stdio") =>
  srv.handle({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }, { principal }) as Promise<{ result: { isError: boolean; structuredContent: Record<string, unknown> }; error?: { code: number } }>;

test("initialize negotiates versions; list honours visibility", async () => {
  const a = (await srv.handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } })) as { result: Record<string, unknown> };
  assert.equal(a.result.protocolVersion, "2025-03-26");
  assert.equal(a.result.instructions, "hi");
  const b = (await srv.handle({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } })) as { result: Record<string, unknown> };
  assert.equal(b.result.protocolVersion, "2025-06-18");
  assert.equal(await srv.handle({ jsonrpc: "2.0", method: "notifications/initialized" }), undefined);
  const l = (await srv.handle({ jsonrpc: "2.0", id: 3, method: "tools/list" }, { principal: "hidden" })) as { result: { tools: { name: string }[] } };
  assert.deepEqual(l.result.tools.map((t) => t.name), ["echo", "list", "boom"]);
});

test("tools/call: results, errors, authorization, unknown tools, audit events", async () => {
  events.length = 0;
  assert.deepEqual((await call(1, "echo", { v: 5 })).result.structuredContent, { echo: 5 });
  assert.deepEqual((await call(2, "list")).result.structuredContent, { result: [1, 2] });
  const boom = await call(3, "boom");
  assert.equal(boom.result.isError, true);
  assert.deepEqual(boom.result.structuredContent, { error: { code: "bad_input", message: "nope" } });
  assert.equal((await call(4, "secret")).result.isError, true);
  assert.equal((await call(5, "secret", {}, "admin")).result.isError, false);
  assert.equal((await call(6, "missing")).error!.code, -32602);
  assert.deepEqual(events.map((e) => e.outcome), ["ok", "ok", "error", "denied", "ok", "unknown_tool"]);
  const bad = (await srv.handle([{ jsonrpc: "2.0", id: 1, method: "ping" }])) as { error: { code: number } };
  assert.equal(bad.error.code, -32600);
  assert.equal(((await srv.handle({ jsonrpc: "2.0", id: 9, method: "nope" })) as { error: { code: number } }).error.code, -32601);
});

test("stdio keeps response order and reports parse errors", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const done = srv.serveStdio(input, output);
  input.write('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"v":1}}}\n');
  input.write("not json\n");
  input.write('{"jsonrpc":"2.0","id":3,"method":"ping"}\n');
  input.end();
  await done;
  const lines = output.read().toString().trim().split("\n").map((l: string) => JSON.parse(l));
  assert.deepEqual(lines.map((l: { id: unknown }) => l.id), [1, null, 3]);
  assert.equal(lines[1].error.code, -32700);
});

test("streamable HTTP: auth, origin, method, notifications", async () => {
  const token = "s3cret-token";
  const server = await srv.serveHttp({ port: 0, principals: { [await sha256Hex(token)]: "admin" }, allowedOrigins: ["http://ok.example"] });
  const { port } = server.address() as { port: number };
  const url = `http://127.0.0.1:${port}/mcp`;
  const post = (body: unknown, headers: Record<string, string> = {}) =>
    fetch(url, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}`, ...headers }, body: JSON.stringify(body) });
  try {
    const ok = await post({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "secret", arguments: {} } });
    assert.equal(ok.status, 200);
    assert.equal(((await ok.json()) as { result: { isError: boolean } }).result.isError, false, "principal from token");
    assert.equal((await post({ jsonrpc: "2.0", method: "notifications/initialized" })).status, 202);
    assert.equal((await post({}, { authorization: "Bearer wrong" })).status, 401);
    assert.equal((await post({}, { origin: "http://evil.example" })).status, 403);
    assert.equal((await post({ jsonrpc: "2.0", id: 2, method: "ping" }, { origin: "http://ok.example" })).status, 200);
    assert.equal((await fetch(url)).status, 405);
    assert.equal((await fetch(`http://127.0.0.1:${port}/other`, { method: "POST" })).status, 404);
    const big = await fetch(url, { method: "POST", headers: { authorization: `Bearer ${token}` }, body: "x".repeat((1 << 20) + 10) }).catch(() => ({ status: 413 }));
    assert.equal(big.status, 413);
  } finally {
    server.close();
  }
});
