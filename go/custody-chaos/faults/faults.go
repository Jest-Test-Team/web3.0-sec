// Package faults injects dependency failures into a custody system: a Switch per dependency,
// wrappers that consult it, the registry of the ten fault injectors, and a Toxiproxy client for
// network-level faults against real nodes.
package faults

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"
)

// Mode is how a dependency fails.
type Mode string

const (
	Down      Mode = "down"                 // fails immediately (connection refused)
	Timeout   Mode = "timeout"              // hangs until the caller's deadline
	Latency   Mode = "latency"              // slow but succeeds
	Flaky     Mode = "flaky"                // fails with a probability
	Delivered Mode = "deliver_then_timeout" // broadcast: the node accepts the transaction, the caller sees a timeout
	Corrupt   Mode = "corrupt"              // signer: returns a signature from the wrong key
	Depleted  Mode = "depleted"             // gas station: no reserve
)

// Spec configures an active fault.
type Spec struct {
	Mode        Mode          `yaml:"mode" json:"mode"`
	Latency     time.Duration `yaml:"latency,omitempty" json:"latency,omitempty"`
	Probability float64       `yaml:"probability,omitempty" json:"probability,omitempty"`
}

// ErrInjected marks an injected failure.
var ErrInjected = errors.New("injected fault")

// Switch is the control point for one dependency.
type Switch struct {
	Name string
	mu   sync.Mutex
	spec *Spec
	rng  *rand.Rand
	// Hits counts calls that were failed or delayed.
	Hits int
}

// NewSwitch creates a switch with a deterministic random source.
func NewSwitch(name string, seed uint64) *Switch {
	return &Switch{Name: name, rng: rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15))}
}

// Set activates a fault.
func (s *Switch) Set(sp Spec) {
	s.mu.Lock()
	s.spec = &sp
	s.mu.Unlock()
}

// Clear deactivates it.
func (s *Switch) Clear() {
	s.mu.Lock()
	s.spec = nil
	s.mu.Unlock()
}

// Active returns the current spec.
func (s *Switch) Active() (Spec, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.spec == nil {
		return Spec{}, false
	}
	return *s.spec, true
}

// Hit counts an injected failure.
func (s *Switch) Hit() {
	s.mu.Lock()
	s.Hits++
	s.mu.Unlock()
}

// Count returns the number of injected failures.
func (s *Switch) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Hits
}

// Trip applies the generic modes: it returns an error to fail the call, or nil to proceed
// (after any injected latency). Modes it does not know are left to the wrapper.
func (s *Switch) Trip(ctx context.Context) error {
	sp, ok := s.Active()
	if !ok {
		return nil
	}
	fail := func() error {
		s.mu.Lock()
		s.Hits++
		s.mu.Unlock()
		return fmt.Errorf("%s: %w (%s)", s.Name, ErrInjected, sp.Mode)
	}
	switch sp.Mode {
	case Down:
		return fail()
	case Timeout:
		s.Hit()
		<-ctx.Done()
		return fmt.Errorf("%s: %w: %v", s.Name, ErrInjected, context.DeadlineExceeded)
	case Latency:
		s.mu.Lock()
		s.Hits++
		s.mu.Unlock()
		select {
		case <-time.After(sp.Latency):
		case <-ctx.Done():
			return ctx.Err()
		}
	case Flaky:
		s.mu.Lock()
		hit := s.rng.Float64() < sp.Probability
		s.mu.Unlock()
		if hit {
			return fail()
		}
	}
	return nil
}

// Injector describes one fault type.
type Injector struct {
	Name       string `json:"name"`
	Dependency string `json:"dependency"`
	Verifies   string `json:"verifies"`
	Modes      []Mode `json:"modes"`
	Action     bool   `json:"action,omitempty"` // an event (reorg, burst) rather than a switch
}

// Registry is the ten fault injectors.
var Registry = []Injector{
	{"rpc_unavailable", "rpc", "failover and availability", []Mode{Down, Timeout, Latency, Flaky}, false},
	{"hsm_unavailable", "hsm", "safe stop and recovery of signing", []Mode{Down, Timeout, Latency, Flaky, Corrupt}, false},
	{"quorum_unavailable", "approvers", "behaviour when multi-party approval cannot be reached", []Mode{Down, Timeout, Flaky}, false},
	{"broadcast_timeout", "broadcast", "no duplicate payment after an ambiguous broadcast", []Mode{Delivered, Timeout, Down}, false},
	{"chain_reorg", "chain", "ledger rollback and re-confirmation", nil, true},
	{"kyt_timeout", "kyt", "fail-open / fail-closed policy", []Mode{Timeout, Down, Latency, Flaky}, false},
	{"travel_rule_unavailable", "travel_rule", "pending transfers are held, not sent", []Mode{Down, Timeout, Flaky}, false},
	{"gas_station_depleted", "gas", "availability and alerting when fees cannot be funded", []Mode{Depleted, Down}, false},
	{"audit_unavailable", "audit", "critical operations still leave evidence", []Mode{Down, Timeout, Flaky}, false},
	{"concurrent_requests", "workload", "atomic budget deduction under parallel and duplicate requests", nil, true},
}

// Lookup finds an injector.
func Lookup(name string) (Injector, bool) {
	for _, i := range Registry {
		if i.Name == name {
			return i, true
		}
	}
	return Injector{}, false
}
