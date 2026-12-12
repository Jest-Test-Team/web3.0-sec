package store

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

func req(agent, key string, amount int64, now time.Time, b ...Budget) ReserveRequest {
	return ReserveRequest{Agent: agent, Key: key, RequestHash: "h-" + key, Amount: big.NewInt(amount), Budgets: b, Now: now}
}

// suite runs the behaviour every Store must have.
func suite(t *testing.T, s Store, ns string) {
	ctx := context.Background()
	agent := ns + "agent"
	day := Budget{Scope: ns + "asset", Limit: big.NewInt(1000), Since: t0.Add(-time.Hour)}

	t.Run("budget_and_release", func(t *testing.T) {
		a, err := s.Reserve(ctx, req(agent, "k1", 600, t0, day))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Reserve(ctx, req(agent, "k2", 500, t0, day)); !errors.Is(err, ErrBudget) {
			t.Fatalf("over budget: %v", err)
		}
		if err := s.Finish(ctx, a.ID, Released, nil); err != nil {
			t.Fatal(err)
		}
		b, err := s.Reserve(ctx, req(agent, "k2", 500, t0, day))
		if err != nil {
			t.Fatalf("after release: %v", err)
		}
		if err := s.Finish(ctx, b.ID, Settled, []byte(`{"tx":"0x1"}`)); err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, b.ID, Released, nil); !errors.Is(err, ErrState) {
			t.Fatalf("settled payment released: %v", err)
		}
		used, n, _ := s.Usage(ctx, day.Scope, day.Since)
		if used.Int64() != 500 || n != 1 {
			t.Fatalf("usage %s %d", used, n)
		}
		// Payments before the window do not count.
		if used, _, _ := s.Usage(ctx, day.Scope, t0.Add(time.Second)); used.Sign() != 0 {
			t.Fatalf("window %s", used)
		}
	})

	t.Run("idempotency", func(t *testing.T) {
		a, err := s.Reserve(ctx, req(agent, "idem", 1, t0))
		if err != nil {
			t.Fatal(err)
		}
		s.Attach(ctx, a.ID, []byte(`{"header":"x"}`))
		var dup *DuplicateError
		if _, err := s.Reserve(ctx, req(agent, "idem", 1, t0)); !errors.As(err, &dup) || dup.Record.ID != a.ID || string(dup.Record.Result) != `{"header": "x"}` && string(dup.Record.Result) != `{"header":"x"}` {
			t.Fatalf("replay: %v", err)
		}
		other := req(agent, "idem", 2, t0)
		other.RequestHash = "different"
		if _, err := s.Reserve(ctx, other); !errors.Is(err, ErrConflict) {
			t.Fatalf("conflict: %v", err)
		}
		// Another agent may use the same key.
		if _, err := s.Reserve(ctx, req(agent+"2", "idem", 1, t0)); err != nil {
			t.Fatal(err)
		}
		if r, err := s.Get(ctx, agent, "idem", ""); err != nil || r.ID != a.ID {
			t.Fatal(err)
		}
		if _, err := s.Get(ctx, agent+"2", "", a.ID); !errors.Is(err, ErrNotFound) {
			t.Fatal("record visible to another agent")
		}
	})

	t.Run("rate_and_count", func(t *testing.T) {
		ag := ns + "rate"
		for i := range 3 {
			r := req(ag, fmt.Sprint("r", i), 1, t0)
			r.RatePerMinute = 3
			if _, err := s.Reserve(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
		r := req(ag, "r3", 1, t0)
		r.RatePerMinute = 3
		if _, err := s.Reserve(ctx, r); !errors.Is(err, ErrRate) {
			t.Fatalf("rate: %v", err)
		}
		r.Now = t0.Add(61 * time.Second)
		if _, err := s.Reserve(ctx, r); err != nil {
			t.Fatalf("next minute: %v", err)
		}
		cnt := Budget{Scope: ns + "mandate", MaxCount: 2}
		s.Reserve(ctx, req(ag, "c1", 0, t0, cnt))
		s.Reserve(ctx, req(ag, "c2", 0, t0, cnt))
		if _, err := s.Reserve(ctx, req(ag, "c3", 0, t0, cnt)); !errors.Is(err, ErrBudget) {
			t.Fatalf("count: %v", err)
		}
	})

	t.Run("pending", func(t *testing.T) {
		old, _ := s.Reserve(ctx, req(agent+"-p", "p1", 1, t0.Add(-2*time.Hour)))
		fresh, _ := s.Reserve(ctx, req(agent+"-p", "p2", 1, t0))
		done, _ := s.Reserve(ctx, req(agent+"-p", "p3", 1, t0.Add(-3*time.Hour)))
		s.Finish(ctx, done.ID, Settled, nil)
		ps, err := s.Pending(ctx, t0.Add(-time.Hour), 100)
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{}
		for _, p := range ps {
			found[p.ID] = true
		}
		if !found[old.ID] || found[fresh.ID] || found[done.ID] {
			t.Fatalf("pending %v", found)
		}
	})

	t.Run("nonce", func(t *testing.T) {
		if err := s.UseNonce(ctx, ns+"ap2", "n1", t0.Add(24*365*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := s.UseNonce(ctx, ns+"ap2", "n1", t0.Add(24*365*time.Hour)); !errors.Is(err, ErrReplay) {
			t.Fatal(err)
		}
	})

	t.Run("parallel_no_overspend", func(t *testing.T) {
		// 1000 concurrent payments of 7 against a limit of 2000 (shared by two agents and a
		// mandate scope): exactly floor(2000/7) = 285 may succeed, never more.
		limit := big.NewInt(2000)
		shared := Budget{Scope: ns + "shared", Limit: limit}
		var ok, budget atomic.Int64
		var wg sync.WaitGroup
		for i := range 1000 {
			wg.Go(func() {
				ag := ns + "p" + fmt.Sprint(i%2)
				_, err := s.Reserve(ctx, req(ag, fmt.Sprint("p", i), 7, t0, shared, Budget{Scope: ag + "-day", Limit: big.NewInt(1 << 40)}))
				switch {
				case err == nil:
					ok.Add(1)
				case errors.Is(err, ErrBudget):
					budget.Add(1)
				default:
					t.Error(err)
				}
			})
		}
		wg.Wait()
		used, n, _ := s.Usage(ctx, shared.Scope, time.Time{})
		if ok.Load() != 285 || budget.Load() != 715 || used.Int64() != 285*7 || n != 285 {
			t.Fatalf("ok=%d refused=%d used=%s n=%d", ok.Load(), budget.Load(), used, n)
		}
	})
}

func TestMemory(t *testing.T) { suite(t, NewMemory(), "") }
