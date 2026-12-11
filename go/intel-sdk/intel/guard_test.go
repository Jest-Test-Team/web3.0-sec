package intel

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBudgetIsNeverExceededUnderConcurrency(t *testing.T) {
	g := NewGuard(GuardConfig{Budget: 100, DefaultCost: 5})
	var ok, rejected atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := g.Do(context.Background(), OpRiskScore, string(rune('a'+i%26))+time.Now().String(), func(context.Context) (any, error) {
				time.Sleep(time.Millisecond)
				return 1, nil
			})
			if errors.Is(err, ErrBudgetExceeded) {
				rejected.Add(1)
			} else if err == nil {
				ok.Add(1)
			}
		}(i)
	}
	wg.Wait()
	u := g.Usage()
	if u.Spent > 100 || ok.Load() != 20 || u.Spent != 100 {
		t.Fatalf("spent=%d ok=%d rejected=%d", u.Spent, ok.Load(), rejected.Load())
	}
}

func TestFailedCallsAreRefunded(t *testing.T) {
	g := NewGuard(GuardConfig{Budget: 10, DefaultCost: 5})
	boom := errors.New("boom")
	for i := 0; i < 5; i++ {
		if _, err := g.Do(context.Background(), OpLabels, "k", func(context.Context) (any, error) { return nil, boom }); !errors.Is(err, boom) {
			t.Fatal(err)
		}
	}
	if u := g.Usage(); u.Spent != 0 || u.Reserved != 0 {
		t.Fatalf("usage %+v", u)
	}
}

func TestSingleFlightAndCache(t *testing.T) {
	g := NewGuard(GuardConfig{DefaultCost: 1, CacheTTL: time.Minute})
	var calls atomic.Int64
	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := g.Do(context.Background(), OpRiskScore, "same", func(context.Context) (any, error) {
				calls.Add(1)
				<-release
				return 42, nil
			})
			if err != nil || v.(int) != 42 {
				t.Error(v, err)
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls.Load())
	}
	if _, err := g.Do(context.Background(), OpRiskScore, "same", func(context.Context) (any, error) { calls.Add(1); return 0, nil }); err != nil || calls.Load() != 1 {
		t.Fatal("expected cache hit")
	}
	u := g.Usage()
	if u.Spent != 1 || u.CacheHits != 1 || u.Deduped != 49 {
		t.Fatalf("usage %+v", u)
	}
}

func TestWindowResets(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base
	Now = func() time.Time { return now }
	defer func() { Now = func() time.Time { return time.Now().UTC() } }()
	g := NewGuard(GuardConfig{Budget: 5, DefaultCost: 5, Window: time.Hour})
	f := func(context.Context) (any, error) { return 1, nil }
	if _, err := g.Do(context.Background(), OpLabels, "a", f); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Do(context.Background(), OpLabels, "b", f); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatal("expected budget error")
	}
	now = base.Add(time.Hour)
	if _, err := g.Do(context.Background(), OpLabels, "c", f); err != nil {
		t.Fatal(err)
	}
}
