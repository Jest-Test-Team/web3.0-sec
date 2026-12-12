package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Source produces events. Poll is called once per collection cycle; it reads its cursor from
// state, emits new events and stores its new cursor. Poll must not block for long.
type Source interface {
	Name() string
	Poll(ctx context.Context, st *State, emit func(Event)) error
}

// Sink receives batches of events. A failed Write is retried on the next cycle with the same
// events, so sinks should be idempotent on Event.ID.
type Sink interface {
	Write(ctx context.Context, events []Event) error
}

// SinkFunc adapts a function to Sink.
type SinkFunc func(ctx context.Context, events []Event) error

func (f SinkFunc) Write(ctx context.Context, events []Event) error { return f(ctx, events) }

// State holds per-source cursors and the recently emitted event IDs. It is saved atomically
// after each cycle whose events the sink accepted, so a restart resumes without gaps or repeats.
type State struct {
	mu      sync.Mutex
	Cursors map[string]json.RawMessage `json:"cursors"`
	Seen    []string                   `json:"seen"` // ring of recent event IDs, oldest first
	seen    map[string]struct{}
	max     int
}

// NewState returns an empty state remembering up to maxSeen event IDs (default 50000).
func NewState(maxSeen int) *State {
	if maxSeen <= 0 {
		maxSeen = 50000
	}
	return &State{Cursors: map[string]json.RawMessage{}, seen: map[string]struct{}{}, max: maxSeen}
}

// LoadState reads a state file; a missing file gives an empty state.
func LoadState(path string, maxSeen int) (*State, error) {
	st := NewState(maxSeen)
	if path == "" {
		return st, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, fmt.Errorf("collector: state %s: %w", path, err)
	}
	if st.Cursors == nil {
		st.Cursors = map[string]json.RawMessage{}
	}
	for _, id := range st.Seen {
		st.seen[id] = struct{}{}
	}
	return st, nil
}

// Save writes the state atomically with owner-only permissions.
func (s *State) Save(path string) error {
	if path == "" {
		return nil
	}
	s.mu.Lock()
	b, err := json.Marshal(s)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".collector-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Cursor decodes a source's cursor into v; it reports false when none is stored.
func (s *State) Cursor(source string, v any) (bool, error) {
	s.mu.Lock()
	raw, ok := s.Cursors[source]
	s.mu.Unlock()
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(raw, v)
}

// SetCursor stores a source's cursor.
func (s *State) SetCursor(source string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.Cursors[source] = b
	s.mu.Unlock()
	return nil
}

// HasSeen reports whether an event ID was already emitted.
func (s *State) HasSeen(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.seen[id]
	return ok
}

func (s *State) markSeen(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[id]; ok {
		return
	}
	s.seen[id] = struct{}{}
	s.Seen = append(s.Seen, id)
	if over := len(s.Seen) - s.max; over > 0 {
		for _, old := range s.Seen[:over] {
			delete(s.seen, old)
		}
		s.Seen = append([]string(nil), s.Seen[over:]...)
	}
}

func (s *State) clone() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s)
}

func (s *State) restore(b []byte) {
	fresh := NewState(s.max)
	_ = json.Unmarshal(b, fresh)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Cursors, s.Seen, s.seen = fresh.Cursors, fresh.Seen, map[string]struct{}{}
	if s.Cursors == nil {
		s.Cursors = map[string]json.RawMessage{}
	}
	for _, id := range s.Seen {
		s.seen[id] = struct{}{}
	}
}

// Stats counts what the collector has done.
type Stats struct {
	Cycles       uint64         `json:"cycles"`
	Emitted      uint64         `json:"emitted"`
	Duplicates   uint64         `json:"duplicates"`
	SourceErrors map[string]int `json:"source_errors"`
	SinkErrors   uint64         `json:"sink_errors"`
	ByKind       map[Kind]int   `json:"by_kind"`
}

// Collector runs sources on an interval and delivers their events to a sink.
type Collector struct {
	Sources   []Source
	Sink      Sink
	State     *State
	StatePath string
	Interval  time.Duration
	Log       *slog.Logger

	mu    sync.Mutex
	stats Stats
}

// Stats returns a copy of the counters.
func (c *Collector) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.SourceErrors = map[string]int{}
	for k, v := range c.stats.SourceErrors {
		s.SourceErrors[k] = v
	}
	s.ByKind = map[Kind]int{}
	for k, v := range c.stats.ByKind {
		s.ByKind[k] = v
	}
	return s
}

func (c *Collector) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.New(slog.DiscardHandler)
}

// Once runs one collection cycle: polls every source, drops already-seen events and writes the
// rest to the sink. If the sink fails, cursors roll back so the same events are produced again
// next cycle. A failing source does not stop the others; its error is returned joined.
func (c *Collector) Once(ctx context.Context) ([]Event, error) {
	if c.State == nil {
		c.State = NewState(0)
	}
	snapshot, err := c.State.clone()
	if err != nil {
		return nil, err
	}
	var batch []Event
	batchIDs := map[string]bool{}
	var errs []error
	dups := 0
	for _, src := range c.Sources {
		err := src.Poll(ctx, c.State, func(e Event) {
			if c.State.HasSeen(e.ID) || batchIDs[e.ID] {
				dups++
				return
			}
			batchIDs[e.ID] = true
			batch = append(batch, e)
		})
		if err != nil {
			c.log().Warn("source poll failed", "source", src.Name(), "err", err)
			c.mu.Lock()
			if c.stats.SourceErrors == nil {
				c.stats.SourceErrors = map[string]int{}
			}
			c.stats.SourceErrors[src.Name()]++
			c.mu.Unlock()
			errs = append(errs, fmt.Errorf("%s: %w", src.Name(), err))
		}
	}
	if len(batch) > 0 && c.Sink != nil {
		if err := c.Sink.Write(ctx, batch); err != nil {
			c.State.restore(snapshot)
			c.mu.Lock()
			c.stats.SinkErrors++
			c.mu.Unlock()
			return nil, errors.Join(append(errs, fmt.Errorf("sink: %w", err))...)
		}
	}
	for _, e := range batch {
		c.State.markSeen(e.ID)
	}
	if err := c.State.Save(c.StatePath); err != nil {
		errs = append(errs, fmt.Errorf("save state: %w", err))
	}
	c.mu.Lock()
	c.stats.Cycles++
	c.stats.Emitted += uint64(len(batch))
	c.stats.Duplicates += uint64(dups)
	if c.stats.ByKind == nil {
		c.stats.ByKind = map[Kind]int{}
	}
	for _, e := range batch {
		c.stats.ByKind[e.Kind]++
	}
	c.mu.Unlock()
	return batch, errors.Join(errs...)
}

// Run collects until ctx is cancelled, once immediately and then every Interval (default 30s).
func (c *Collector) Run(ctx context.Context) error {
	iv := c.Interval
	if iv <= 0 {
		iv = 30 * time.Second
	}
	tk := time.NewTicker(iv)
	defer tk.Stop()
	for {
		evs, err := c.Once(ctx)
		if err != nil {
			c.log().Warn("collection cycle had errors", "err", err)
		}
		c.log().Debug("collection cycle", "events", len(evs))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tk.C:
		}
	}
}
