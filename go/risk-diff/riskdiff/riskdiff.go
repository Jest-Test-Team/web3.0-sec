// Package riskdiff is On-chain Risk Differential Testing (N10). It sends one address set to
// several crypto-intel-sdk (E1) providers, normalizes the answers and reports where providers
// disagree. It also checks metamorphic properties of each provider that must hold whatever the
// ground truth is: address-case invariance, repeat determinism and query-order invariance.
package riskdiff

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
)

// Severities, from least to most severe.
const (
	Info     = "info"
	Low      = "low"
	Medium   = "medium"
	High     = "high"
	Critical = "critical"
)

var sevRank = map[string]int{Info: 0, Low: 1, Medium: 2, High: 3, Critical: 4}

// SeverityRank orders severities; unknown is -1.
func SeverityRank(s string) int {
	if r, ok := sevRank[s]; ok {
		return r
	}
	return -1
}

// Observation is one provider's normalized answer for one address.
type Observation struct {
	Provider   string      `json:"provider"`
	Level      t.RiskLevel `json:"level,omitempty"`
	Score      *float64    `json:"score,omitempty"`
	Sanctioned *bool       `json:"sanctioned,omitempty"`
	Labels     []string    `json:"labels"`
	Error      string      `json:"error,omitempty"`
	// Unsupported is set when the provider does not cover this operation or chain.
	Unsupported bool `json:"unsupported,omitempty"`
}

// Finding is one disagreement or property violation.
type Finding struct {
	Code      string   `json:"code"`
	Severity  string   `json:"severity"`
	Subject   string   `json:"subject"`
	Providers []string `json:"providers"`
	Detail    string   `json:"detail"`
}

// Result is the outcome for one address.
type Result struct {
	Subject      t.Address     `json:"subject"`
	Observations []Observation `json:"observations"`
}

// Report is the full run.
type Report struct {
	GeneratedAt string         `json:"generated_at"`
	Providers   []string       `json:"providers"`
	Addresses   int            `json:"addresses"`
	Results     []Result       `json:"results"`
	Findings    []Finding      `json:"findings"`
	Summary     map[string]int `json:"summary"`
	Agreement   float64        `json:"agreement"`
}

// Options tune the comparison.
type Options struct {
	// ScoreDelta is the absolute score difference (0–100) reported as a disagreement (default 25).
	ScoreDelta float64
	// LabelJaccard is the minimum label-set similarity before a disagreement (default 0.5).
	LabelJaccard float64
	// Metamorphic enables the per-provider property checks (costs ~3x the queries).
	Metamorphic bool
	// Timeout per provider call (default 20s).
	Timeout time.Duration
	Now     func() time.Time
}

func (o *Options) defaults() {
	if o.ScoreDelta == 0 {
		o.ScoreDelta = 25
	}
	if o.LabelJaccard == 0 {
		o.LabelJaccard = 0.5
	}
	if o.Timeout == 0 {
		o.Timeout = 20 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
}

// Run queries every provider for every address and compares the answers.
func Run(ctx context.Context, providers []intel.Provider, addrs []t.Address, o Options) (*Report, error) {
	o.defaults()
	if len(providers) < 1 {
		return nil, errors.New("riskdiff: at least one provider is required")
	}
	if len(providers) < 2 && !o.Metamorphic {
		return nil, errors.New("riskdiff: differential testing needs two or more providers (or -metamorphic)")
	}
	rep := &Report{GeneratedAt: o.Now().UTC().Format(time.RFC3339), Addresses: len(addrs), Summary: map[string]int{}}
	for _, p := range providers {
		rep.Providers = append(rep.Providers, p.Name())
	}
	first := map[string]map[string]Observation{} // provider -> subject -> observation
	for _, p := range providers {
		first[p.Name()] = map[string]Observation{}
	}
	comparable, agreeing := 0, 0
	for _, a := range addrs {
		a = intel.NormalizeAddress(a)
		res := Result{Subject: a}
		for _, p := range providers {
			ob := observe(ctx, p, a, o.Timeout)
			res.Observations = append(res.Observations, ob)
			first[p.Name()][subject(a)] = ob
		}
		fs := compare(a, res.Observations, o)
		if n := answered(res.Observations); n >= 2 {
			comparable++
			if len(fs) == 0 {
				agreeing++
			}
		}
		rep.Findings = append(rep.Findings, fs...)
		rep.Results = append(rep.Results, res)
	}
	if o.Metamorphic {
		for _, p := range providers {
			rep.Findings = append(rep.Findings, metamorphic(ctx, p, addrs, first[p.Name()], o)...)
		}
	}
	for _, f := range rep.Findings {
		rep.Summary[f.Severity]++
	}
	if comparable > 0 {
		rep.Agreement = math.Round(float64(agreeing)/float64(comparable)*1000) / 1000
	} else {
		rep.Agreement = 1
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		return SeverityRank(rep.Findings[i].Severity) > SeverityRank(rep.Findings[j].Severity)
	})
	return rep, nil
}

// MaxSeverity returns the most severe finding, or "" when there are none.
func (r *Report) MaxSeverity() string {
	best := ""
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) > SeverityRank(best) {
			best = f.Severity
		}
	}
	return best
}

func subject(a t.Address) string { return string(a.Chain) + ":" + a.Address }

func answered(obs []Observation) int {
	n := 0
	for _, o := range obs {
		if o.Error == "" && !o.Unsupported {
			n++
		}
	}
	return n
}

// observe asks for the risk score and, where the provider has them, sanctions and labels.
func observe(ctx context.Context, p intel.Provider, a t.Address, timeout time.Duration) Observation {
	ob := Observation{Provider: p.Name(), Labels: []string{}}
	call := func(op intel.Op, fn func(context.Context) error) error {
		if !p.Supports(op, a.Chain) {
			return intel.ErrUnsupported
		}
		c, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return fn(c)
	}
	labels := map[string]bool{}
	got := false
	var errs []string
	if err := call(intel.OpRiskScore, func(c context.Context) error {
		r, err := p.RiskScore(c, a)
		if err != nil {
			return err
		}
		s, sanc := r.Score, r.Sanctioned
		ob.Score, ob.Level, ob.Sanctioned = &s, r.Level, &sanc
		for _, l := range r.Labels {
			labels[norm(l.Name)] = true
		}
		got = true
		return nil
	}); err != nil && !errors.Is(err, intel.ErrUnsupported) {
		errs = append(errs, "risk_score: "+err.Error())
	}
	if err := call(intel.OpSanctions, func(c context.Context) error {
		r, err := p.Sanctions(c, a)
		if err != nil {
			return err
		}
		s := r.Sanctioned
		if ob.Sanctioned != nil && *ob.Sanctioned != s {
			errs = append(errs, "provider is internally inconsistent: risk_score and sanctions disagree")
		}
		if ob.Sanctioned == nil || s {
			ob.Sanctioned = &s
		}
		got = true
		return nil
	}); err != nil && !errors.Is(err, intel.ErrUnsupported) {
		errs = append(errs, "sanctions: "+err.Error())
	}
	if err := call(intel.OpLabels, func(c context.Context) error {
		r, err := p.Labels(c, a)
		if err != nil {
			return err
		}
		for _, l := range r.Labels {
			labels[norm(l.Name)] = true
		}
		got = true
		return nil
	}); err != nil && !errors.Is(err, intel.ErrUnsupported) {
		errs = append(errs, "labels: "+err.Error())
	}
	for l := range labels {
		ob.Labels = append(ob.Labels, l)
	}
	sort.Strings(ob.Labels)
	if len(errs) > 0 {
		ob.Error = strings.Join(errs, "; ")
	} else if !got {
		ob.Unsupported = true
	}
	return ob
}

func norm(s string) string {
	return strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimSpace(s)))
}

func compare(a t.Address, obs []Observation, o Options) []Finding {
	var fs []Finding
	subj := subject(a)
	for _, ob := range obs {
		if ob.Error != "" {
			fs = append(fs, Finding{Code: "PROVIDER_ERROR", Severity: Low, Subject: subj, Providers: []string{ob.Provider}, Detail: ob.Error})
		}
	}
	for i := 0; i < len(obs); i++ {
		for j := i + 1; j < len(obs); j++ {
			x, y := obs[i], obs[j]
			if x.Error != "" || y.Error != "" || x.Unsupported || y.Unsupported {
				continue
			}
			pair := []string{x.Provider, y.Provider}
			if x.Sanctioned != nil && y.Sanctioned != nil && *x.Sanctioned != *y.Sanctioned {
				fs = append(fs, Finding{Code: "SANCTIONS_MISMATCH", Severity: Critical, Subject: subj, Providers: pair,
					Detail: fmt.Sprintf("%s sanctioned=%v, %s sanctioned=%v", x.Provider, *x.Sanctioned, y.Provider, *y.Sanctioned)})
			}
			if x.Level != "" && y.Level != "" && x.Level.Rank() >= 0 && y.Level.Rank() >= 0 {
				d := x.Level.Rank() - y.Level.Rank()
				if d < 0 {
					d = -d
				}
				if d >= 1 {
					sev := Medium
					if d >= 2 {
						sev = High
					}
					fs = append(fs, Finding{Code: "RISK_LEVEL_MISMATCH", Severity: sev, Subject: subj, Providers: pair,
						Detail: fmt.Sprintf("%s=%s, %s=%s (%d levels apart)", x.Provider, x.Level, y.Provider, y.Level, d)})
				}
			}
			if x.Score != nil && y.Score != nil && math.Abs(*x.Score-*y.Score) >= o.ScoreDelta {
				fs = append(fs, Finding{Code: "SCORE_DIVERGENCE", Severity: Low, Subject: subj, Providers: pair,
					Detail: fmt.Sprintf("%s=%.0f, %s=%.0f", x.Provider, *x.Score, y.Provider, *y.Score)})
			}
			if (len(x.Labels) > 0 || len(y.Labels) > 0) && Jaccard(x.Labels, y.Labels) < o.LabelJaccard {
				fs = append(fs, Finding{Code: "LABEL_DISAGREEMENT", Severity: Info, Subject: subj, Providers: pair,
					Detail: fmt.Sprintf("%s=%v, %s=%v (jaccard %.2f)", x.Provider, x.Labels, y.Provider, y.Labels, Jaccard(x.Labels, y.Labels))})
			}
		}
	}
	return fs
}

// Jaccard is |a∩b| / |a∪b|; two empty sets are identical (1).
func Jaccard(a, b []string) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1
	}
	in := map[string]int{}
	for _, x := range a {
		in[x] |= 1
	}
	for _, x := range b {
		in[x] |= 2
	}
	both := 0
	for _, v := range in {
		if v == 3 {
			both++
		}
	}
	return float64(both) / float64(len(in))
}

func same(x, y Observation) bool {
	eqF := func(a, b *float64) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
	eqB := func(a, b *bool) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
	return x.Error == y.Error && x.Unsupported == y.Unsupported && x.Level == y.Level && eqF(x.Score, y.Score) &&
		eqB(x.Sanctioned, y.Sanctioned) && strings.Join(x.Labels, ",") == strings.Join(y.Labels, ",")
}

// metamorphic checks properties of a single provider against its first-pass answers.
func metamorphic(ctx context.Context, p intel.Provider, addrs []t.Address, first map[string]Observation, o Options) []Finding {
	var fs []Finding
	name := p.Name()
	// 1. Repeat determinism, with the addresses queried in reverse order (also order invariance).
	for i := len(addrs) - 1; i >= 0; i-- {
		a := intel.NormalizeAddress(addrs[i])
		again := observe(ctx, p, a, o.Timeout)
		if prev := first[subject(a)]; prev.Error == "" && again.Error == "" && !same(prev, again) {
			fs = append(fs, Finding{Code: "NONDETERMINISTIC", Severity: Medium, Subject: subject(a), Providers: []string{name},
				Detail: "a repeated query in a different order returned a different answer"})
		}
	}
	// 2. Address-case invariance for EVM hex addresses: upper-case hex must give the same answer.
	for _, a := range addrs {
		a = intel.NormalizeAddress(a)
		if !strings.HasPrefix(a.Address, "0x") {
			continue
		}
		v := a
		v.Address = "0x" + strings.ToUpper(a.Address[2:])
		got := observe(ctx, p, v, o.Timeout)
		prev := first[subject(a)]
		if prev.Error != "" || prev.Unsupported {
			continue
		}
		if !same(prev, got) {
			sev := Medium
			if prev.Sanctioned != nil && got.Sanctioned != nil && *prev.Sanctioned != *got.Sanctioned {
				sev = Critical // a sanctions screen evaded by changing letter case
			}
			fs = append(fs, Finding{Code: "CASE_SENSITIVE", Severity: sev, Subject: subject(a), Providers: []string{name},
				Detail: fmt.Sprintf("upper-case hex %s changed the answer", v.Address)})
		}
	}
	return fs
}
