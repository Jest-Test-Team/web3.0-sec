// Package scenario runs custody chaos experiments: a YAML scenario describes the system under
// test, a workload and a fault timeline; the runner drives them step by step, lets the system
// recover, then checks the financial invariants and the scenario's expectations.
package scenario

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/custody"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/faults"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/invariants"
	"go.yaml.in/yaml/v3"
)

// Scenario is one experiment.
type Scenario struct {
	Name          string        `yaml:"name"`
	Description   string        `yaml:"description"`
	Seed          uint64        `yaml:"seed"`
	Target        string        `yaml:"target"` // custody | payment-gateway
	Chain         string        `yaml:"chain"`  // sim | anvil (custody)
	Steps         int           `yaml:"steps"`
	RecoverySteps int           `yaml:"recovery_steps"`
	DepTimeout    time.Duration `yaml:"dep_timeout"`
	Custody       CustodySpec   `yaml:"custody"`
	Gateway       GatewaySpec   `yaml:"gateway"`
	Anvil         AnvilSpec     `yaml:"anvil"`
	Workload      Workload      `yaml:"workload"`
	Faults        []Fault       `yaml:"faults"`
	Expect        Expect        `yaml:"expect"`
	path          string
}

// CustodySpec configures the reference custody service.
type CustodySpec struct {
	Approvers           int               `yaml:"approvers"`
	Quorum              int               `yaml:"quorum"`
	Confirmations       uint64            `yaml:"confirmations"`
	ReorgWatch          uint64            `yaml:"reorg_watch"`
	PerTxMax            uint64            `yaml:"per_tx_max"`
	WindowMax           uint64            `yaml:"window_max"`
	TravelRuleThreshold uint64            `yaml:"travel_rule_threshold"`
	Accounts            map[string]uint64 `yaml:"accounts"`
	GasReserve          uint64            `yaml:"gas_reserve"`
	Unsafe              custody.Unsafe    `yaml:"unsafe"`
	// HSM signs with a PKCS#11 key (SoftHSM2 in the lab) instead of a derived local key.
	// Needs a binary built with -tags pkcs11 (the benchmark's Docker image).
	HSM *HSMSpec `yaml:"hsm"`
}

// HSMSpec locates the hot wallet key in a PKCS#11 token.
type HSMSpec struct {
	Module     string `yaml:"module"`
	TokenLabel string `yaml:"token_label"`
	PINEnv     string `yaml:"pin_env"`
	KeyLabel   string `yaml:"key_label"`
	// Generate creates the key pair in the token if it does not exist yet.
	Generate bool `yaml:"generate"`
}

// GatewaySpec configures the payment-gateway (H1) target.
type GatewaySpec struct {
	Agents        []string `yaml:"agents"`
	PerPaymentMax string   `yaml:"per_payment_max"`
	WindowMax     string   `yaml:"window_max"`
}

// AnvilSpec locates the lab chain and, optionally, Toxiproxy in front of it.
type AnvilSpec struct {
	RPC           string `yaml:"rpc"`
	BackupRPC     string `yaml:"backup_rpc"`
	Toxiproxy     string `yaml:"toxiproxy"`
	ProxyListen   string `yaml:"proxy_listen"`
	ProxyUpstream string `yaml:"proxy_upstream"`
	ProxyURL      string `yaml:"proxy_url"`
}

// Destination is a payee in the workload.
type Destination struct {
	Address    string `yaml:"address"`
	KYT        string `yaml:"kyt"` // low (default), medium, high, severe
	TravelRule string `yaml:"travel_rule"`
	Weight     int    `yaml:"weight"`
}

// Workload generates client requests.
type Workload struct {
	Rate         int           `yaml:"rate"` // requests per step
	Duplicates   float64       `yaml:"duplicates"`
	AmountMin    uint64        `yaml:"amount_min"`
	AmountMax    uint64        `yaml:"amount_max"`
	Destinations []Destination `yaml:"destinations"`
}

// Fault is one entry of the fault timeline.
type Fault struct {
	Type        string        `yaml:"type"`
	From        int           `yaml:"from"`
	To          int           `yaml:"to"`
	At          int           `yaml:"at"`
	Mode        faults.Mode   `yaml:"mode"`
	Latency     time.Duration `yaml:"latency"`
	Probability float64       `yaml:"probability"`
	Endpoints   string        `yaml:"endpoints"` // rpc: primary (default) | backup | all
	Count       int           `yaml:"count"`     // quorum: approvers down
	Depth       int           `yaml:"depth"`     // reorg
	Burst       int           `yaml:"burst"`     // concurrent_requests
	SameID      int           `yaml:"same_id"`   // concurrent_requests: copies of one id
}

func (f Fault) spec() faults.Spec {
	return faults.Spec{Mode: f.Mode, Latency: f.Latency, Probability: f.Probability}
}

// Expect states what must hold.
type Expect struct {
	// Violations lists invariants that MUST be violated (negative controls for unsafe builds);
	// every other invariant must hold.
	Violations []string `yaml:"violations"`
	// Alerts that must have been raised.
	Alerts []string `yaml:"alerts"`
	// MinCompletion is the least fraction of accepted, policy-compliant intents completed after
	// recovery.
	MinCompletion float64 `yaml:"min_completion"`
	// MaxRecoverySteps bounds the steps needed to drain after the last fault cleared.
	MaxRecoverySteps int `yaml:"max_recovery_steps"`
}

// Load reads and validates a scenario file.
func Load(path string) (*Scenario, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s.path = path
	return s, nil
}

// LoadDir loads every *.yaml in dir, sorted.
func LoadDir(dir string) ([]*Scenario, error) {
	m, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	sort.Strings(m)
	var out []*Scenario
	for _, p := range m {
		s, err := Load(p)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no scenarios in %s", dir)
	}
	return out, nil
}

var gatewayFaults = map[string]bool{"hsm_unavailable": true, "kyt_timeout": true, "audit_unavailable": true, "broadcast_timeout": true, "concurrent_requests": true}

// Parse decodes and validates a scenario.
func Parse(b []byte) (*Scenario, error) {
	var s Scenario
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(&s); err != nil {
		return nil, err
	}
	if s.Name == "" {
		return nil, fmt.Errorf("scenario needs a name")
	}
	if s.Target == "" {
		s.Target = "custody"
	}
	if s.Chain == "" {
		s.Chain = "sim"
	}
	if s.Steps == 0 {
		s.Steps = 30
	}
	if s.RecoverySteps == 0 {
		s.RecoverySteps = 60
	}
	if s.DepTimeout == 0 {
		s.DepTimeout = 25 * time.Millisecond
		if s.Chain == "anvil" {
			s.DepTimeout = 2 * time.Second
		}
	}
	if s.Workload.Rate == 0 {
		s.Workload.Rate = 2
	}
	switch s.Target {
	case "custody":
		c := &s.Custody
		if c.Approvers == 0 {
			c.Approvers = 3
		}
		if c.Quorum == 0 {
			c.Quorum = 2
		}
		if c.Confirmations == 0 {
			c.Confirmations = 3
		}
		if c.ReorgWatch == 0 {
			c.ReorgWatch = 12
		}
		if c.PerTxMax == 0 {
			c.PerTxMax = 1e17
		}
		if c.WindowMax == 0 {
			c.WindowMax = 5e18
		}
		if c.TravelRuleThreshold == 0 {
			c.TravelRuleThreshold = 3e16
		}
		if len(c.Accounts) == 0 {
			c.Accounts = map[string]uint64{"alice": 5e18, "bob": 5e18, "carol": 5e18}
		}
		if c.GasReserve == 0 {
			c.GasReserve = 1e18
		}
		if s.Workload.AmountMin == 0 {
			s.Workload.AmountMin = 1e15
		}
		if s.Workload.AmountMax == 0 {
			s.Workload.AmountMax = 5e16
		}
		if s.Chain != "sim" && s.Chain != "anvil" {
			return nil, fmt.Errorf("chain must be sim or anvil")
		}
	case "payment-gateway":
		g := &s.Gateway
		if len(g.Agents) == 0 {
			g.Agents = []string{"agent-1", "agent-2"}
		}
		if g.PerPaymentMax == "" {
			g.PerPaymentMax = "1000000"
		}
		if g.WindowMax == "" {
			g.WindowMax = "50000000"
		}
		if s.Workload.AmountMin == 0 {
			s.Workload.AmountMin = 10000
		}
		if s.Workload.AmountMax == 0 {
			s.Workload.AmountMax = 500000
		}
	default:
		return nil, fmt.Errorf("target must be custody or payment-gateway")
	}
	if s.Workload.AmountMax < s.Workload.AmountMin {
		return nil, fmt.Errorf("workload amount_max < amount_min")
	}
	if len(s.Workload.Destinations) == 0 {
		s.Workload.Destinations = []Destination{
			{Address: "0x1111111111111111111111111111111111111111", Weight: 6},
			{Address: "0x2222222222222222222222222222222222222222", Weight: 3},
			{Address: "0x8e301e91e25068d91864f743fe650695b64133ca", KYT: "severe", Weight: 1},
		}
	}
	for i, f := range s.Faults {
		inj, ok := faults.Lookup(f.Type)
		if !ok {
			return nil, fmt.Errorf("fault %d: unknown type %q", i, f.Type)
		}
		if s.Target == "payment-gateway" && !gatewayFaults[f.Type] {
			return nil, fmt.Errorf("fault %s does not apply to the payment-gateway target", f.Type)
		}
		if inj.Action {
			if f.At < 0 || f.At >= s.Steps {
				return nil, fmt.Errorf("fault %s: at must be within the workload steps", f.Type)
			}
			if f.Type == "chain_reorg" && (f.Depth <= 0 || f.Depth > f.At) {
				return nil, fmt.Errorf("chain_reorg: depth must be between 1 and at")
			}
			if f.Type == "concurrent_requests" && f.Burst <= 0 {
				return nil, fmt.Errorf("concurrent_requests: burst must be positive")
			}
			continue
		}
		if f.To <= f.From || f.From < 0 {
			return nil, fmt.Errorf("fault %s: needs 0 <= from < to", f.Type)
		}
		ok = false
		for _, m := range inj.Modes {
			ok = ok || m == f.Mode
		}
		if !ok {
			return nil, fmt.Errorf("fault %s: mode %q not one of %v", f.Type, f.Mode, inj.Modes)
		}
		if f.Type == "quorum_unavailable" && f.Count == 0 {
			s.Faults[i].Count = 1
		}
	}
	for _, v := range s.Expect.Violations {
		found := false
		for _, d := range invariants.All {
			found = found || d.ID == v
		}
		if !found {
			return nil, fmt.Errorf("expect.violations: unknown invariant %q", v)
		}
	}
	return &s, nil
}

// Req is one planned client request.
type Req struct {
	Step       int    `json:"step"`
	ID         string `json:"id"`
	Account    string `json:"account"`
	To         string `json:"to"`
	Amount     uint64 `json:"amount"`
	Concurrent bool   `json:"concurrent,omitempty"`
}

// Plan generates the deterministic request plan for the scenario.
func (s *Scenario) Plan() [][]Req {
	r := rand.New(rand.NewPCG(s.Seed, 0xc0ffee))
	accounts := s.accounts()
	total := 0
	for _, d := range s.Workload.Destinations {
		total += max(d.Weight, 1)
	}
	pick := func() Destination {
		n := r.IntN(total)
		for _, d := range s.Workload.Destinations {
			if n -= max(d.Weight, 1); n < 0 {
				return d
			}
		}
		return s.Workload.Destinations[0]
	}
	amount := func() uint64 {
		span := s.Workload.AmountMax - s.Workload.AmountMin
		if span == 0 {
			return s.Workload.AmountMin
		}
		return s.Workload.AmountMin + r.Uint64N(span+1)
	}
	plan := make([][]Req, s.Steps)
	var issued []Req
	seq := 0
	mk := func(step int) Req {
		seq++
		d := pick()
		q := Req{Step: step, ID: fmt.Sprintf("%s-%04d", s.Name, seq), Account: accounts[r.IntN(len(accounts))], To: d.Address, Amount: amount()}
		issued = append(issued, q)
		return q
	}
	for step := range s.Steps {
		for range s.Workload.Rate {
			if len(issued) > 0 && r.Float64() < s.Workload.Duplicates {
				q := issued[r.IntN(len(issued))]
				q.Step = step
				plan[step] = append(plan[step], q)
				continue
			}
			plan[step] = append(plan[step], mk(step))
		}
		for _, f := range s.Faults {
			if f.Type != "concurrent_requests" || f.At != step {
				continue
			}
			var burst []Req
			for range f.Burst {
				q := mk(step)
				q.Concurrent = true
				burst = append(burst, q)
			}
			if f.SameID > 0 {
				q := mk(step)
				q.Concurrent = true
				for range f.SameID {
					burst = append(burst, q)
				}
			}
			plan[step] = append(plan[step], burst...)
		}
	}
	return plan
}

func (s *Scenario) accounts() []string {
	if s.Target == "payment-gateway" {
		return s.Gateway.Agents
	}
	var a []string
	for k := range s.Custody.Accounts {
		a = append(a, k)
	}
	sort.Strings(a)
	return a
}
