package wasmhost

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
)

func load(t *testing.T) *Module {
	t.Helper()
	b, err := os.ReadFile("testdata/core.wasm")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Load(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close(context.Background()) })
	return m
}

func TestCall(t *testing.T) {
	m := load(t)
	var lvl string
	if err := m.Call(context.Background(), "types.risk_level_from_score", 75, &lvl); err != nil {
		t.Fatal(err)
	}
	if lvl != "high" {
		t.Fatalf("got %q", lvl)
	}
	var ops []string
	if err := m.Call(context.Background(), "abi.ops", nil, &ops); err != nil || len(ops) < 3 {
		t.Fatalf("ops %v %v", ops, err)
	}
}

func TestErrors(t *testing.T) {
	m := load(t)
	var e *Error
	if err := m.Call(context.Background(), "missing", nil, nil); !errors.As(err, &e) || e.Code != "unknown_op" {
		t.Fatalf("want unknown_op, got %v", err)
	}
	if err := m.Call(context.Background(), "types.risk_level_from_score", "x", nil); !errors.As(err, &e) || e.Code != "invalid_input" {
		t.Fatalf("want invalid_input, got %v", err)
	}
	if _, err := Load(context.Background(), []byte("not wasm")); err == nil {
		t.Fatal("expected load error")
	}
}

func TestConcurrentCallsDoNotLeak(t *testing.T) {
	m := load(t)
	before := m.mod.Memory().Size()
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				var s string
				if err := m.Call(context.Background(), "types.risk_level_from_score", j%100, &s); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if after := m.mod.Memory().Size(); after > before+65536*4 {
		t.Fatalf("memory grew from %d to %d: leak", before, after)
	}
}
