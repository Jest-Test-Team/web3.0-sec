// Package fuzz is the Travel Rule Conformance Fuzzer (N5). It generates seeded, reproducible
// mutations of IVMS101 payloads and travel-rule transfers, sends them to an implementation (the
// embedded H8 engine, any HTTP service with the H8 API, or both for differential testing) and
// checks oracles:
//
//   - CRASH: the target fails unexpectedly (HTTP 5xx, transport error, WASM trap).
//   - INVALID_ACCEPTED: a non-conformant payload (bad country code, LEI checksum, date, name
//     type, invisible or control characters, oversize names, missing persons or names, a person
//     that is both natural and legal) validates as conformant.
//   - ALLOWED_WITH_INVALID_IVMS101: a transfer above threshold is allowed although its IVMS101
//     data is invalid.
//   - EQUIVALENCE_VIOLATION: a semantically identical input (key order, whitespace, \u escapes,
//     trailing decimal zeros) gets a different verdict.
//   - NONDETERMINISTIC: the same bytes get two different verdicts.
//   - DIFFERENTIAL: two targets disagree on validity or decision.
//   - SLOW: one call exceeds the latency budget.
//
// The IVMS101 validator in H8 and this fuzzer share nothing but the published standard, so the
// fuzzer is useful against third-party implementations too.
package fuzz

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"time"
)

// Severities.
const (
	SevLow    = "low"
	SevMedium = "medium"
	SevHigh   = "high"
)

var sevRank = map[string]int{SevLow: 1, SevMedium: 2, SevHigh: 3}

// SeverityRank orders severities; unknown is 0.
func SeverityRank(s string) int { return sevRank[s] }

// Seed is a starting document.
type Seed struct {
	Name string
	Doc  any
}

// Applied is one mutation with its own sub-seed, so it can be replayed alone.
type Applied struct {
	Mutator string `json:"mutator"`
	Seed    uint64 `json:"seed"`
}

// Finding is a deduplicated oracle failure.
type Finding struct {
	Code      string    `json:"code"`
	Severity  string    `json:"severity"`
	Seed      string    `json:"seed_document"`
	Mutations []Applied `json:"mutations"`
	Count     int       `json:"count"`
	Detail    string    `json:"detail"`
	Verdict   Verdict   `json:"verdict"`
	Baseline  *Verdict  `json:"baseline,omitempty"`
	Other     *Verdict  `json:"other_verdict,omitempty"`
	Input     string    `json:"input"`
	Case      int       `json:"case"`
}

// Report is a whole run.
type Report struct {
	Mode       string         `json:"mode"`
	Target     string         `json:"target"`
	Other      string         `json:"differential_target,omitempty"`
	Seed       uint64         `json:"seed"`
	Cases      int            `json:"cases"`
	Executions int            `json:"executions"`
	Elapsed    string         `json:"elapsed"`
	ByMutator  map[string]int `json:"cases_by_mutator"`
	Findings   []Finding      `json:"findings"`
	Summary    map[string]int `json:"summary"`
}

// Options configure a run.
type Options struct {
	Mode       string // validate | decide
	Cases      int
	Seed       uint64
	MaxMuts    int           // mutations per case (default 3)
	SlowBudget time.Duration // default 2s
	Mutators   []string      // restrict to these names (default all)
	Other      Target        // differential target
	Repeat     int           // re-run every Nth case for determinism (default 10; 0 = default)
}

// Run executes a fuzzing campaign.
func Run(ctx context.Context, t Target, seeds []Seed, o Options) (*Report, error) {
	if o.Mode != "validate" && o.Mode != "decide" {
		return nil, fmt.Errorf("mode must be validate or decide, not %q", o.Mode)
	}
	if len(seeds) == 0 {
		return nil, fmt.Errorf("no seed documents")
	}
	if o.Cases <= 0 {
		o.Cases = 500
	}
	if o.MaxMuts <= 0 {
		o.MaxMuts = 3
	}
	if o.SlowBudget == 0 {
		o.SlowBudget = 2 * time.Second
	}
	if o.Repeat <= 0 {
		o.Repeat = 10
	}
	muts := Mutators
	if len(o.Mutators) > 0 {
		muts = nil
		for _, n := range o.Mutators {
			m, ok := ByName(n)
			if !ok {
				return nil, fmt.Errorf("unknown mutator %q", n)
			}
			muts = append(muts, m)
		}
	}
	start := time.Now()
	rep := &Report{Mode: o.Mode, Target: t.Name(), Seed: o.Seed, Cases: o.Cases, ByMutator: map[string]int{}, Summary: map[string]int{}, Findings: []Finding{}}
	if o.Other != nil {
		rep.Other = o.Other.Name()
	}
	call := func(tg Target, b []byte) Verdict {
		rep.Executions++
		if o.Mode == "validate" {
			return tg.Validate(ctx, b)
		}
		return tg.Decide(ctx, b)
	}
	baseline := map[int]Verdict{}
	for i, s := range seeds {
		b := Encode(s.Doc, nil, false, false, false)
		v := call(t, b)
		if v.Crashed {
			return nil, fmt.Errorf("seed %s: target failed on the unmodified seed: %s", s.Name, v.Error)
		}
		baseline[i] = v
	}
	seen := map[string]int{}
	add := func(f Finding) {
		k := f.Code + "|" + f.Seed + "|" + mutKey(f.Mutations)
		if i, ok := seen[k]; ok {
			rep.Findings[i].Count++
			return
		}
		f.Count = 1
		seen[k] = len(rep.Findings)
		rep.Findings = append(rep.Findings, f)
	}
	for c := 0; c < o.Cases; c++ {
		if ctx.Err() != nil {
			break
		}
		r := rand.New(rand.NewPCG(o.Seed, uint64(c)))
		si := r.IntN(len(seeds))
		var plan []Applied
		n := 1 + r.IntN(o.MaxMuts)
		for range n {
			plan = append(plan, Applied{Mutator: pick(r, muts).Name, Seed: r.Uint64()})
		}
		input, applied := Apply(seeds[si].Doc, plan)
		if len(applied) == 0 {
			continue
		}
		for _, a := range applied {
			rep.ByMutator[a.Mutator]++
		}
		v := call(t, input)
		base := baseline[si]
		for _, f := range judge(o, v, base, applied) {
			f.Seed, f.Mutations, f.Verdict, f.Input, f.Case = seeds[si].Name, applied, v, string(input), c
			if f.Code == "EQUIVALENCE_VIOLATION" {
				b := base
				f.Baseline = &b
			}
			// Shrink: replay single mutations and keep the smallest plan that still fails.
			if len(applied) > 1 {
				for _, a := range applied {
					in1, ap1 := Apply(seeds[si].Doc, []Applied{a})
					if len(ap1) == 0 {
						continue
					}
					v1 := call(t, in1)
					for _, g := range judge(o, v1, base, ap1) {
						if g.Code == f.Code {
							f.Mutations, f.Verdict, f.Input, f.Detail = ap1, v1, string(in1), g.Detail
							goto shrunk
						}
					}
				}
			}
		shrunk:
			add(f)
		}
		if c%o.Repeat == 0 && !v.Crashed {
			if v2 := call(t, input); v2.Key() != v.Key() {
				add(Finding{Code: "NONDETERMINISTIC", Severity: SevHigh, Seed: seeds[si].Name, Mutations: applied, Verdict: v2, Input: string(input), Case: c,
					Detail: "first: " + v.Key() + " / second: " + v2.Key()})
			}
		}
		if o.Other != nil {
			w := call(o.Other, input)
			if outcome(v) != outcome(w) {
				ww := w
				add(Finding{Code: "DIFFERENTIAL", Severity: SevMedium, Seed: seeds[si].Name, Mutations: applied, Verdict: v, Other: &ww, Input: string(input), Case: c,
					Detail: fmt.Sprintf("%s: %s / %s: %s", t.Name(), outcome(v), o.Other.Name(), outcome(w))})
			}
		}
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		return SeverityRank(rep.Findings[i].Severity) > SeverityRank(rep.Findings[j].Severity)
	})
	for _, f := range rep.Findings {
		rep.Summary[f.Severity]++
	}
	rep.Elapsed = time.Since(start).Round(time.Millisecond).String()
	return rep, nil
}

// outcome is what implementations must agree on (issue codes are implementation-specific).
func outcome(v Verdict) string {
	switch {
	case v.Crashed:
		return "crash"
	case v.Rejected:
		return "rejected"
	case v.Valid != nil:
		return fmt.Sprintf("valid=%v", *v.Valid)
	}
	return "decision=" + v.Decision
}

func mutKey(a []Applied) string {
	var n []string
	for _, x := range a {
		n = append(n, x.Mutator)
	}
	sort.Strings(n)
	return strings.Join(n, "+")
}

// Apply replays a mutation plan on a copy of doc and returns the serialized input and the
// mutations that actually changed something.
func Apply(doc any, plan []Applied) ([]byte, []Applied) {
	d := Clone(doc)
	var applied []Applied
	shuffle, pretty, escape := false, false, false
	var serRand *rand.Rand
	for _, a := range plan {
		m, ok := ByName(a.Mutator)
		if !ok {
			continue
		}
		r := rand.New(rand.NewPCG(a.Seed, 0x5eed))
		switch m.Name {
		case "reorder-keys":
			shuffle, serRand = true, r
		case "whitespace":
			pretty = true
		case "unicode-escapes":
			escape = true
		default:
			var ok bool
			if d, ok = m.Tree(r, d); !ok {
				continue
			}
		}
		applied = append(applied, a)
	}
	return Encode(d, serRand, shuffle, pretty, escape), applied
}

func classOf(applied []Applied) (inval, neutral bool) {
	for _, a := range applied {
		m, _ := ByName(a.Mutator)
		switch m.Class {
		case Invalidating:
			inval = true
		case Neutral:
			neutral = true
		}
	}
	return
}

// judge applies the oracles to one verdict.
func judge(o Options, v, base Verdict, applied []Applied) []Finding {
	var out []Finding
	if v.Crashed {
		return append(out, Finding{Code: "CRASH", Severity: SevHigh, Detail: v.Error})
	}
	if d, err := time.ParseDuration(v.Elapsed); err == nil && d > o.SlowBudget {
		out = append(out, Finding{Code: "SLOW", Severity: SevLow, Detail: "took " + v.Elapsed})
	}
	inval, neutral := classOf(applied)
	switch {
	case inval && !neutral:
		if v.Rejected {
			break // refusing the input outright is conformant
		}
		if o.Mode == "validate" && v.Valid != nil && *v.Valid {
			out = append(out, Finding{Code: "INVALID_ACCEPTED", Severity: SevHigh, Detail: "non-conformant IVMS101 payload validated as conformant"})
		}
		if o.Mode == "decide" {
			if v.IVMSOK != nil && *v.IVMSOK {
				out = append(out, Finding{Code: "INVALID_ACCEPTED", Severity: SevHigh, Detail: "non-conformant IVMS101 data in the transfer validated as conformant"})
			} else if v.IVMSOK != nil && v.Decision == "allow" && v.Above {
				out = append(out, Finding{Code: "ALLOWED_WITH_INVALID_IVMS101", Severity: SevHigh, Detail: "above-threshold transfer allowed with invalid IVMS101 data"})
			}
		}
	case !inval && !neutral:
		if v.Key() != base.Key() {
			out = append(out, Finding{Code: "EQUIVALENCE_VIOLATION", Severity: SevMedium, Detail: "baseline: " + base.Key() + " / mutated: " + v.Key()})
		}
	}
	return out
}
