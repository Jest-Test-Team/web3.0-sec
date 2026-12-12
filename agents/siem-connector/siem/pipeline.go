package siem

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
)

// Pipeline is a collector.Sink: it runs the rule engine over each batch of events and delivers
// the alerts (and, where configured, the events) to every output.
//
// Delivery is at-least-once. If any output fails, the rule engine's memory is rolled back and
// the error is returned, so the collector replays the same batch next cycle; outputs that had
// already succeeded see the alerts again, keyed by the same alert ID (OpenSearch _id, the
// webhook X-CEG-Delivery header), so receivers can de-duplicate.
type Pipeline struct {
	Engine  *Engine
	Outputs []Output
	// StatePath persists the engine memory after each delivered batch (optional).
	StatePath string
	// OnAlert is called for each delivered alert (metrics, tests).
	OnAlert func(Alert)

	mu sync.Mutex
}

// Write implements collector.Sink.
func (p *Pipeline) Write(ctx context.Context, events []collector.Event) error {
	_, err := p.Process(ctx, events)
	return err
}

// Process evaluates and delivers a batch, returning the alerts.
func (p *Pipeline) Process(ctx context.Context, events []collector.Event) ([]Alert, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	snapshot, err := p.Engine.SaveState()
	if err != nil {
		return nil, err
	}
	fired := map[string]int{}
	for k, v := range p.Engine.Fired {
		fired[k] = v
	}
	var alerts []Alert
	for _, ev := range events {
		alerts = append(alerts, p.Engine.Evaluate(ctx, ev)...)
	}
	var errs []error
	for _, o := range p.Outputs {
		if err := o.Send(ctx, alerts, events); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", o.Name(), err))
		}
	}
	if len(errs) > 0 {
		_ = p.Engine.LoadState(snapshot)
		p.Engine.Fired = fired
		return nil, errors.Join(errs...)
	}
	if p.OnAlert != nil {
		for _, a := range alerts {
			p.OnAlert(a)
		}
	}
	if p.StatePath != "" {
		if err := p.saveState(); err != nil {
			return alerts, err
		}
	}
	return alerts, nil
}

func (p *Pipeline) saveState() error {
	b, err := p.Engine.SaveState()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p.StatePath), ".siem-state-*")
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
	return os.Rename(tmp.Name(), p.StatePath)
}

// LoadStateFile restores engine memory from StatePath if it exists.
func (p *Pipeline) LoadStateFile() error {
	if p.StatePath == "" {
		return nil
	}
	b, err := os.ReadFile(p.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return p.Engine.LoadState(b)
}

// Close closes every output.
func (p *Pipeline) Close() error {
	var errs []error
	for _, o := range p.Outputs {
		errs = append(errs, o.Close())
	}
	return errors.Join(errs...)
}
