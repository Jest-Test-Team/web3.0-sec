package faults

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSwitchModes(t *testing.T) {
	ctx := context.Background()
	s := NewSwitch("dep", 7)
	if err := s.Trip(ctx); err != nil {
		t.Fatal("inactive switch failed")
	}
	s.Set(Spec{Mode: Down})
	if err := s.Trip(ctx); !errors.Is(err, ErrInjected) {
		t.Fatal(err)
	}
	s.Set(Spec{Mode: Timeout})
	tctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	start := time.Now()
	err := s.Trip(tctx)
	cancel()
	if !errors.Is(err, ErrInjected) || time.Since(start) < 15*time.Millisecond {
		t.Fatalf("timeout: %v after %v", err, time.Since(start))
	}
	s.Set(Spec{Mode: Latency, Latency: 10 * time.Millisecond})
	if err := s.Trip(ctx); err != nil {
		t.Fatal(err)
	}
	s.Clear()
	if s.Count() != 3 {
		t.Fatalf("hits %d", s.Count())
	}
}

func TestFlakyIsDeterministic(t *testing.T) {
	run := func() (n int) {
		s := NewSwitch("dep", 42)
		s.Set(Spec{Mode: Flaky, Probability: 0.3})
		for range 1000 {
			if s.Trip(context.Background()) != nil {
				n++
			}
		}
		return n
	}
	a, b := run(), run()
	if a != b || a < 220 || a > 380 {
		t.Fatalf("%d %d", a, b)
	}
}

func TestRegistry(t *testing.T) {
	if len(Registry) != 10 {
		t.Fatalf("%d injectors", len(Registry))
	}
	for _, in := range Registry {
		if got, ok := Lookup(in.Name); !ok || got.Name != in.Name {
			t.Fatal(in.Name)
		}
	}
	if _, ok := Lookup("meteor"); ok {
		t.Fatal("unknown injector")
	}
}
