package collector

import (
	"context"
	"encoding/json"
	"io"
	"sync"
)

// JSONLSink writes one JSON event per line.
type JSONLSink struct {
	mu sync.Mutex
	W  io.Writer
}

func (s *JSONLSink) Write(_ context.Context, events []Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	enc := json.NewEncoder(s.W)
	enc.SetEscapeHTML(false)
	for i := range events {
		if err := enc.Encode(&events[i]); err != nil {
			return err
		}
	}
	return nil
}

// MultiSink writes to every sink; the batch fails if any sink fails.
type MultiSink []Sink

func (m MultiSink) Write(ctx context.Context, events []Event) error {
	for _, s := range m {
		if err := s.Write(ctx, events); err != nil {
			return err
		}
	}
	return nil
}

// MemorySink keeps events in memory (tests, embedding).
type MemorySink struct {
	mu     sync.Mutex
	Events []Event
}

func (m *MemorySink) Write(_ context.Context, events []Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Events = append(m.Events, events...)
	return nil
}

// All returns a copy of the collected events.
func (m *MemorySink) All() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.Events...)
}
