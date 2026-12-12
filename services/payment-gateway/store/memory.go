package store

import (
	"context"
	"encoding/json"
	"math/big"
	"slices"
	"sync"
	"time"
)

// Memory is a single-process store.
type Memory struct {
	mu     sync.Mutex
	byID   map[string]*Record
	byKey  map[string]string // agent \x00 key -> id
	nonces map[string]time.Time
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{byID: map[string]*Record{}, byKey: map[string]string{}, nonces: map[string]time.Time{}}
}

func cp(r *Record) *Record {
	c := *r
	c.Amount = new(big.Int).Set(r.Amount)
	c.Scopes = slices.Clone(r.Scopes)
	return &c
}

func (m *Memory) usage(scope string, since time.Time) (*big.Int, int64) {
	sum, n := new(big.Int), int64(0)
	for _, r := range m.byID {
		if r.Status != Released && !r.CreatedAt.Before(since) && slices.Contains(r.Scopes, scope) {
			sum.Add(sum, r.Amount)
			n++
		}
	}
	return sum, n
}

func (m *Memory) Reserve(_ context.Context, r ReserveRequest) (*Record, error) {
	if err := validate(r); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := r.Agent + "\x00" + r.Key
	if id, ok := m.byKey[k]; ok {
		old := m.byID[id]
		if old.RequestHash != r.RequestHash {
			return nil, ErrConflict
		}
		if old.Status != Released {
			return nil, &DuplicateError{cp(old)}
		}
		delete(m.byID, id) // a refused payment may be retried under its key
		delete(m.byKey, k)
	}
	if r.RatePerMinute > 0 {
		n := 0
		for _, x := range m.byID {
			if x.Agent == r.Agent && x.CreatedAt.After(r.Now.Add(-time.Minute)) {
				n++
			}
		}
		if n >= r.RatePerMinute {
			return nil, ErrRate
		}
	}
	for _, b := range r.Budgets {
		used, n := m.usage(b.Scope, b.Since)
		if err := check(b, used, n, r.Amount); err != nil {
			return nil, err
		}
	}
	rec := &Record{ID: newID(), Agent: r.Agent, Key: r.Key, RequestHash: r.RequestHash, Amount: new(big.Int).Set(r.Amount),
		Scopes: scopes(r.Budgets), Status: Pending, CreatedAt: r.Now}
	m.byID[rec.ID] = rec
	m.byKey[k] = rec.ID
	return cp(rec), nil
}

func (m *Memory) Attach(_ context.Context, id string, result json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.byID[id]
	if !ok {
		return ErrNotFound
	}
	if r.Status != Pending {
		return ErrState
	}
	r.Result = slices.Clone(result)
	return nil
}

func (m *Memory) Finish(_ context.Context, id string, st Status, result json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.byID[id]
	if !ok {
		return ErrNotFound
	}
	if r.Status != Pending || (st != Settled && st != Released) {
		return ErrState
	}
	r.Status = st
	if result != nil {
		r.Result = slices.Clone(result)
	}
	return nil
}

func (m *Memory) Get(_ context.Context, agent, key, id string) (*Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key != "" {
		id = m.byKey[agent+"\x00"+key]
	}
	r, ok := m.byID[id]
	if !ok || (agent != "" && r.Agent != agent) {
		return nil, ErrNotFound
	}
	return cp(r), nil
}

func (m *Memory) Usage(_ context.Context, scope string, since time.Time) (*big.Int, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, n := m.usage(scope, since)
	return s, n, nil
}

func (m *Memory) UseNonce(_ context.Context, scope, nonce string, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for k, e := range m.nonces {
		if e.Before(now) {
			delete(m.nonces, k)
		}
	}
	k := scope + "\x00" + nonce
	if _, ok := m.nonces[k]; ok {
		return ErrReplay
	}
	m.nonces[k] = expires
	return nil
}

func (m *Memory) Pending(_ context.Context, before time.Time, limit int) ([]*Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Record
	for _, r := range m.byID {
		if r.Status == Pending && r.CreatedAt.Before(before) {
			out = append(out, cp(r))
		}
	}
	slices.SortFunc(out, func(a, b *Record) int { return a.CreatedAt.Compare(b.CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) Close() {}
