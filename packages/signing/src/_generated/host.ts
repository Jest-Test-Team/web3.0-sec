// GENERATED: vendored from packages/wasm-host/src/host.ts. Do not edit.
// Zero-dependency host for ChainEvidence Guard WASM modules (JSON ABI, see crates/ceg-wasm-abi).
// This file is vendored into packages that need it; edit it here and run `node tools/vendor-wasm-host.ts`.

export const ABI_MAJOR = "1";

export class WasmCallError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = "WasmCallError";
    this.code = code;
  }
}

interface Exports {
  memory: WebAssembly.Memory;
  ceg_alloc(len: number): number;
  ceg_free(ptr: number, len: number): void;
  ceg_call(opPtr: number, opLen: number, inPtr: number, inLen: number): bigint;
}

export interface WasmModule {
  /** Module crate version reported by `abi.version`. */
  readonly version: string;
  /** Call an operation with a JSON-serializable input; resolves the `ok` value or throws WasmCallError. */
  call<T = unknown>(op: string, input?: unknown): T;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

/** Decode a base64 string to bytes (works in Node and browsers, no Buffer needed). */
export function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Instantiate a module synchronously (module sizes here are small). */
export function loadWasm(bytes: Uint8Array): WasmModule {
  const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes as BufferSource), {});
  const x = instance.exports as unknown as Exports;
  if (typeof x.ceg_call !== "function") throw new Error("module does not export the ceg ABI");

  const write = (data: Uint8Array): number => {
    const ptr = x.ceg_alloc(data.length);
    new Uint8Array(x.memory.buffer, ptr, data.length).set(data);
    return ptr;
  };

  const call = <T>(op: string, input: unknown = null): T => {
    const opBytes = enc.encode(op);
    const inBytes = enc.encode(JSON.stringify(input ?? null));
    const opPtr = write(opBytes);
    const inPtr = write(inBytes);
    let packed: bigint;
    try {
      packed = x.ceg_call(opPtr, opBytes.length, inPtr, inBytes.length);
    } finally {
      x.ceg_free(opPtr, opBytes.length);
      x.ceg_free(inPtr, inBytes.length);
    }
    const ptr = Number(packed >> 32n);
    const len = Number(packed & 0xffffffffn);
    const text = dec.decode(new Uint8Array(x.memory.buffer, ptr, len).slice());
    x.ceg_free(ptr, len);
    const env = JSON.parse(text) as { ok?: T; err?: { code: string; message: string } };
    if (env.err) throw new WasmCallError(env.err.code, env.err.message);
    return env.ok as T;
  };

  const v = call<{ abi: string; module: string }>("abi.version");
  if (!v.abi.startsWith(`${ABI_MAJOR}.`)) throw new Error(`unsupported ABI ${v.abi}`);
  return { version: v.module, call };
}
