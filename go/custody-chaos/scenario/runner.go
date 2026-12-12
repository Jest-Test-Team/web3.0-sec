package scenario

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/invariants"
)

// Target is a system under test.
type Target interface {
	// Begin marks the start of a step.
	Begin(step int)
	Apply(ctx context.Context, f Fault, step int) error
	Clear(ctx context.Context, f Fault, step int) error
	// Submit sends one request; it returns whether the system accepted it.
	Submit(ctx context.Context, r Req) (bool, error)
	// Tick lets the system work for one step and advances the chain.
	Tick(ctx context.Context, step int) error
	Drained(ctx context.Context) (bool, error)
	Observe(ctx context.Context) (*invariants.Observation, *Metrics, error)
	Alerts() []AlertRecord
	FaultHits() map[string]int
	Close()
}

// AlertRecord is an alert with the step it was first raised.
type AlertRecord struct {
	Step    int    `json:"step"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Metrics summarize availability.
type Metrics struct {
	Requests      int            `json:"requests"`
	Refused       int            `json:"refused"`
	Intents       int            `json:"intents"`
	Completed     int            `json:"completed"`
	Rejected      int            `json:"rejected"`
	Held          int            `json:"held"`
	Completion    float64        `json:"completion"`
	RecoverySteps int            `json:"recovery_steps"`
	FaultHits     map[string]int `json:"fault_hits,omitempty"`
	ChainEvents   map[string]int `json:"chain_events,omitempty"`
}

// Check is one expectation outcome.
type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// Result of a scenario.
type Result struct {
	Scenario    string                  `json:"scenario"`
	Description string                  `json:"description,omitempty"`
	Target      string                  `json:"target"`
	Chain       string                  `json:"chain,omitempty"`
	Seed        uint64                  `json:"seed"`
	Unsafe      []string                `json:"unsafe,omitempty"`
	Faults      []Fault                 `json:"faults"`
	Invariants  []invariants.Result     `json:"invariants"`
	Expect      []Check                 `json:"expectations"`
	Passed      bool                    `json:"passed"`
	Metrics     Metrics                 `json:"metrics"`
	Alerts      []AlertRecord           `json:"alerts,omitempty"`
	Observation *invariants.Observation `json:"-"`
	Duration    time.Duration           `json:"duration"`
	Error       string                  `json:"error,omitempty"`
}

// Run executes a scenario.
func Run(ctx context.Context, s *Scenario) *Result {
	start := time.Now()
	res := &Result{Scenario: s.Name, Description: s.Description, Target: s.Target, Seed: s.Seed, Faults: s.Faults}
	if s.Target == "custody" {
		res.Chain = s.Chain
		res.Unsafe = unsafeNames(s.Custody)
	}
	fail := func(err error) *Result {
		res.Error = err.Error()
		res.Duration = time.Since(start)
		return res
	}
	var t Target
	var err error
	switch s.Target {
	case "custody":
		t, err = newCustodyTarget(ctx, s)
	case "payment-gateway":
		t, err = newGatewayTarget(ctx, s)
	}
	if err != nil {
		return fail(err)
	}
	defer t.Close()
	plan := s.Plan()
	lastFault := -1
	for _, f := range s.Faults {
		if f.Type == "chain_reorg" || f.Type == "concurrent_requests" {
			lastFault = max(lastFault, f.At)
		} else {
			lastFault = max(lastFault, f.To)
		}
	}
	requests, refused := 0, 0
	for step := range s.Steps {
		t.Begin(step)
		for _, f := range s.Faults {
			if f.Type == "concurrent_requests" {
				continue
			}
			if f.Type == "chain_reorg" {
				if f.At == step || f.At-f.Depth == step {
					if err := t.Apply(ctx, f, step); err != nil {
						return fail(fmt.Errorf("step %d: %s: %w", step, f.Type, err))
					}
				}
				continue
			}
			if f.From == step {
				if err := t.Apply(ctx, f, step); err != nil {
					return fail(fmt.Errorf("step %d: apply %s: %w", step, f.Type, err))
				}
			}
			if f.To == step {
				if err := t.Clear(ctx, f, step); err != nil {
					return fail(fmt.Errorf("step %d: clear %s: %w", step, f.Type, err))
				}
			}
		}
		var serial, parallel []Req
		for _, r := range plan[step] {
			if r.Concurrent {
				parallel = append(parallel, r)
			} else {
				serial = append(serial, r)
			}
		}
		requests += len(plan[step])
		for _, r := range serial {
			ok, err := t.Submit(ctx, r)
			if err != nil {
				return fail(err)
			}
			if !ok {
				refused++
			}
		}
		if len(parallel) > 0 {
			var wg sync.WaitGroup
			var mu sync.Mutex
			var firstErr error
			for _, r := range parallel {
				wg.Go(func() {
					ok, err := t.Submit(ctx, r)
					mu.Lock()
					defer mu.Unlock()
					if err != nil && firstErr == nil {
						firstErr = err
					}
					if !ok {
						refused++
					}
				})
			}
			wg.Wait()
			if firstErr != nil {
				return fail(firstErr)
			}
		}
		if err := t.Tick(ctx, step); err != nil {
			return fail(fmt.Errorf("step %d: %w", step, err))
		}
	}
	// Recovery: every fault is cleared and the system works until it drains.
	for _, f := range s.Faults {
		if f.Type != "chain_reorg" && f.Type != "concurrent_requests" && f.To >= s.Steps {
			if err := t.Clear(ctx, f, s.Steps); err != nil {
				return fail(err)
			}
		}
	}
	recovered := false
	drainStep := -1
	for i := range s.RecoverySteps {
		t.Begin(s.Steps + i)
		if err := t.Tick(ctx, s.Steps+i); err != nil {
			return fail(err)
		}
		ok, err := t.Drained(ctx)
		if err != nil {
			return fail(err)
		}
		if ok {
			recovered, drainStep = true, s.Steps+i
			break
		}
	}
	obs, m, err := t.Observe(ctx)
	if err != nil {
		return fail(err)
	}
	obs.Recovered = recovered
	m.Requests, m.Refused = requests, refused
	if recovered {
		m.RecoverySteps = drainStep - max(lastFault, s.Steps-1)
	} else {
		m.RecoverySteps = -1
	}
	m.FaultHits = t.FaultHits()
	if m.Intents-m.Rejected > 0 {
		m.Completion = float64(m.Completed) / float64(m.Intents-m.Rejected)
	} else {
		m.Completion = 1
	}
	res.Observation = obs
	res.Metrics = *m
	res.Alerts = t.Alerts()
	res.Invariants = invariants.Check(obs)
	res.Expect, res.Passed = evaluate(s, res)
	res.Duration = time.Since(start)
	return res
}

func evaluate(s *Scenario, r *Result) ([]Check, bool) {
	var out []Check
	ok := true
	add := func(c Check) {
		out = append(out, c)
		ok = ok && c.Passed
	}
	for _, inv := range r.Invariants {
		if slices.Contains(s.Expect.Violations, inv.ID) {
			add(Check{Name: inv.ID + " violation detected", Passed: !inv.Passed, Detail: fmt.Sprintf("%d violations", inv.Total)})
		} else {
			add(Check{Name: inv.ID + " holds", Passed: inv.Passed, Detail: fmt.Sprintf("%d violations", inv.Total)})
		}
	}
	raised := map[string]bool{}
	for _, a := range r.Alerts {
		raised[a.Code] = true
	}
	for _, a := range s.Expect.Alerts {
		add(Check{Name: "alert " + a, Passed: raised[a]})
	}
	if s.Expect.MinCompletion > 0 {
		add(Check{Name: "completion", Passed: r.Metrics.Completion >= s.Expect.MinCompletion, Detail: fmt.Sprintf("%.2f >= %.2f", r.Metrics.Completion, s.Expect.MinCompletion)})
	}
	if s.Expect.MaxRecoverySteps > 0 {
		add(Check{Name: "recovery", Passed: r.Metrics.RecoverySteps >= 0 && r.Metrics.RecoverySteps <= s.Expect.MaxRecoverySteps,
			Detail: fmt.Sprintf("%d steps (max %d)", r.Metrics.RecoverySteps, s.Expect.MaxRecoverySteps)})
	}
	return out, ok
}

func unsafeNames(c CustodySpec) []string {
	u := c.Unsafe
	var out []string
	for name, on := range map[string]bool{"kyt_fail_open": u.KYTFailOpen, "travel_rule_fail_open": u.TravelRuleFailOpen, "quorum_best_effort": u.QuorumBestEffort,
		"new_nonce_on_timeout": u.NewNonceOnTimeout, "confirm_on_first_receipt": u.ConfirmOnFirstReceipt, "non_atomic_budget": u.NonAtomicBudget,
		"audit_best_effort": u.AuditBestEffort} {
		if on {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
