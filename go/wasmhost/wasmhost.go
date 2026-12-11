// Package wasmhost runs ChainEvidence Guard WebAssembly modules from Go with wazero (pure Go, no cgo).
//
// Every module speaks the JSON ABI documented in crates/ceg-wasm-abi: Call marshals the input to
// JSON, invokes the named operation and unmarshals {"ok": ...} into out or returns an *Error.
package wasmhost

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// ABIMajor is the ABI major revision this host understands.
const ABIMajor = "1"

// Error is an operation error returned by the module.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Module is a loaded WASM module. It is safe for concurrent use; calls are serialized
// because a module instance has a single linear memory.
type Module struct {
	mu      sync.Mutex
	rt      wazero.Runtime
	mod     api.Module
	alloc   api.Function
	free    api.Function
	call    api.Function
	Version string
}

// Load compiles and instantiates a module and checks its ABI version.
func Load(ctx context.Context, wasm []byte) (*Module, error) {
	rt := wazero.NewRuntime(ctx)
	mod, err := rt.Instantiate(ctx, wasm)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("wasmhost: instantiate: %w", err)
	}
	m := &Module{rt: rt, mod: mod, alloc: mod.ExportedFunction("ceg_alloc"), free: mod.ExportedFunction("ceg_free"), call: mod.ExportedFunction("ceg_call")}
	if m.alloc == nil || m.free == nil || m.call == nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("wasmhost: module does not export the ceg ABI")
	}
	var v struct {
		ABI    string `json:"abi"`
		Module string `json:"module"`
	}
	if err := m.Call(ctx, "abi.version", nil, &v); err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	if !strings.HasPrefix(v.ABI, ABIMajor+".") {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("wasmhost: unsupported ABI %q", v.ABI)
	}
	m.Version = v.Module
	return m, nil
}

// Close releases the runtime.
func (m *Module) Close(ctx context.Context) error { return m.rt.Close(ctx) }

func (m *Module) write(ctx context.Context, b []byte) (uint32, error) {
	res, err := m.alloc.Call(ctx, uint64(len(b)))
	if err != nil {
		return 0, err
	}
	ptr := uint32(res[0])
	if len(b) > 0 && !m.mod.Memory().Write(ptr, b) {
		return 0, fmt.Errorf("wasmhost: write out of range")
	}
	return ptr, nil
}

// CallRaw invokes op with raw JSON input and returns the raw response envelope.
func (m *Module) CallRaw(ctx context.Context, op string, input []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	opPtr, err := m.write(ctx, []byte(op))
	if err != nil {
		return nil, err
	}
	defer m.free.Call(ctx, uint64(opPtr), uint64(len(op))) //nolint:errcheck
	inPtr, err := m.write(ctx, input)
	if err != nil {
		return nil, err
	}
	defer m.free.Call(ctx, uint64(inPtr), uint64(len(input))) //nolint:errcheck
	res, err := m.call.Call(ctx, uint64(opPtr), uint64(len(op)), uint64(inPtr), uint64(len(input)))
	if err != nil {
		return nil, fmt.Errorf("wasmhost: call %s: %w", op, err)
	}
	ptr, n := uint32(res[0]>>32), uint32(res[0])
	buf, ok := m.mod.Memory().Read(ptr, n)
	if !ok {
		return nil, fmt.Errorf("wasmhost: read out of range")
	}
	out := append([]byte(nil), buf...)
	_, _ = m.free.Call(ctx, uint64(ptr), uint64(n))
	return out, nil
}

// Call invokes op with in marshaled as JSON and unmarshals the result into out (may be nil).
func (m *Module) Call(ctx context.Context, op string, in, out any) error {
	input, err := json.Marshal(in)
	if err != nil {
		return err
	}
	raw, err := m.CallRaw(ctx, op, input)
	if err != nil {
		return err
	}
	var env struct {
		OK  json.RawMessage `json:"ok"`
		Err *Error          `json:"err"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("wasmhost: bad envelope: %w", err)
	}
	if env.Err != nil {
		return env.Err
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.OK, out)
}
