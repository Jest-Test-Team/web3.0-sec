package intel

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// GuardConfig configures the API Credit Guard.
type GuardConfig struct {
	// Budget is the maximum credits that may be spent per Window. 0 means unlimited.
	Budget uint64
	// Window is the budget period. 0 means the budget never resets.
	Window time.Duration
	// Costs maps an operation to its credit cost; DefaultCost applies to unlisted operations.
	Costs       map[Op]uint64
	DefaultCost uint64
	// CacheTTL caches successful results per (provider, op, key). 0 disables caching.
	CacheTTL time.Duration
	// MaxCacheEntries bounds the cache (default 10000).
	MaxCacheEntries int
}

// Usage is a snapshot of guard accounting.
type Usage struct {
	Spent      uint64 `json:"spent"`
	Reserved   uint64 `json:"reserved"`
	Budget     uint64 `json:"budget"`
	Calls      uint64 `json:"calls"`
	CacheHits  uint64 `json:"cache_hits"`
	Deduped    uint64 `json:"deduped"`
	Rejected   uint64 `json:"rejected"`
	WindowEnds string `json:"window_ends,omitempty"`
}

type cacheEntry struct {
	v   any
	exp time.Time
}

type flight struct {
	done chan struct{}
	v    any
	err  error
}

// Guard enforces credit budgets atomically under concurrency, caches results and collapses
// identical in-flight queries into one upstream call (single-flight).
type Guard struct {
	cfg      GuardConfig
	mu       sync.Mutex
	spent    uint64
	reserved uint64
	winEnd   time.Time
	cache    map[string]cacheEntry
	flights  map[string]*flight
	stats    Usage
}

// NewGuard returns a guard; a zero config means unlimited budget and no caching.
func NewGuard(cfg GuardConfig) *Guard {
	if cfg.MaxCacheEntries == 0 {
		cfg.MaxCacheEntries = 10000
	}
	g := &Guard{cfg: cfg, cache: map[string]cacheEntry{}, flights: map[string]*flight{}}
	if cfg.Window > 0 {
		g.winEnd = Now().Add(cfg.Window)
	}
	return g
}

// Cost returns the configured cost of op.
func (g *Guard) Cost(op Op) uint64 {
	if c, ok := g.cfg.Costs[op]; ok {
		return c
	}
	return g.cfg.DefaultCost
}

func (g *Guard) rollWindowLocked() {
	if g.cfg.Window > 0 && !Now().Before(g.winEnd) {
		g.spent = 0
		g.winEnd = Now().Add(g.cfg.Window)
	}
}

// reserve atomically sets aside credits; it fails if spent+reserved+cost exceeds the budget.
func (g *Guard) reserve(cost uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rollWindowLocked()
	if g.cfg.Budget > 0 && g.spent+g.reserved+cost > g.cfg.Budget {
		g.stats.Rejected++
		return fmt.Errorf("%w: need %d, %d of %d spent or reserved", ErrBudgetExceeded, cost, g.spent+g.reserved, g.cfg.Budget)
	}
	g.reserved += cost
	return nil
}

// settle converts a reservation into spend (charged=true) or releases it. Providers only charge
// for successful calls, so failed calls are refunded.
func (g *Guard) settle(cost uint64, charged bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reserved -= cost
	if charged {
		g.spent += cost
	}
}

// Usage returns current accounting.
func (g *Guard) Usage() Usage {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rollWindowLocked()
	u := g.stats
	u.Spent, u.Reserved, u.Budget = g.spent, g.reserved, g.cfg.Budget
	if !g.winEnd.IsZero() {
		u.WindowEnds = g.winEnd.Format(time.RFC3339)
	}
	return u
}

// Do runs fn under the guard for the given cache key: cache lookup, single-flight, budget.
func (g *Guard) Do(ctx context.Context, op Op, key string, fn func(context.Context) (any, error)) (any, error) {
	g.mu.Lock()
	if g.cfg.CacheTTL > 0 {
		if e, ok := g.cache[key]; ok && Now().Before(e.exp) {
			g.stats.CacheHits++
			g.mu.Unlock()
			return e.v, nil
		}
	}
	if f, ok := g.flights[key]; ok {
		g.stats.Deduped++
		g.mu.Unlock()
		select {
		case <-f.done:
			return f.v, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	g.flights[key] = f
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		delete(g.flights, key)
		if f.err == nil && g.cfg.CacheTTL > 0 {
			if len(g.cache) >= g.cfg.MaxCacheEntries {
				g.evictLocked()
			}
			g.cache[key] = cacheEntry{v: f.v, exp: Now().Add(g.cfg.CacheTTL)}
		}
		g.mu.Unlock()
		close(f.done)
	}()

	cost := g.Cost(op)
	if f.err = g.reserve(cost); f.err != nil {
		return nil, f.err
	}
	g.mu.Lock()
	g.stats.Calls++
	g.mu.Unlock()
	f.v, f.err = fn(ctx)
	g.settle(cost, f.err == nil)
	return f.v, f.err
}

func (g *Guard) evictLocked() {
	now := Now()
	for k, e := range g.cache {
		if !now.Before(e.exp) {
			delete(g.cache, k)
		}
	}
	for k := range g.cache { // still full: drop arbitrary entries
		if len(g.cache) < g.cfg.MaxCacheEntries {
			break
		}
		delete(g.cache, k)
	}
}
