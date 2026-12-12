package scenario

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseValidates(t *testing.T) {
	bad := map[string]string{
		"unknown fault":     "name: x\nfaults: [{type: meteor, from: 1, to: 2, mode: down}]",
		"bad mode":          "name: x\nfaults: [{type: hsm_unavailable, from: 1, to: 2, mode: depleted}]",
		"gateway rpc":       "name: x\ntarget: payment-gateway\nfaults: [{type: rpc_unavailable, from: 1, to: 2, mode: down}]",
		"reorg depth":       "name: x\nfaults: [{type: chain_reorg, at: 2, depth: 5}]",
		"window":            "name: x\nfaults: [{type: kyt_timeout, from: 5, to: 5, mode: down}]",
		"unknown invariant": "name: x\nexpect: {violations: [INV-99]}",
		"unknown field":     "name: x\nstepz: 3",
		"amounts":           "name: x\nworkload: {amount_min: 10, amount_max: 5}",
		"missing name":      "steps: 3",
	}
	for what, y := range bad {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s accepted", what)
		}
	}
	s, err := Parse([]byte("name: ok\nseed: 3\nfaults: [{type: concurrent_requests, at: 2, burst: 10, same_id: 4}]"))
	if err != nil {
		t.Fatal(err)
	}
	p1, p2 := s.Plan(), s.Plan()
	n := 0
	for i := range p1 {
		n += len(p1[i])
		for j := range p1[i] {
			if p1[i][j] != p2[i][j] {
				t.Fatal("plan is not deterministic")
			}
		}
	}
	if n != s.Steps*s.Workload.Rate+14 {
		t.Fatalf("plan has %d requests", n)
	}
}

// TestBenchmarkSuite runs every simulated scenario of benchmark/custody-resilience: safe ones
// must keep all invariants, negative controls must be caught.
func TestBenchmarkSuite(t *testing.T) {
	dir := "../../../benchmark/custody-resilience/scenarios"
	if _, err := os.Stat(dir); err != nil {
		t.Skip("benchmark scenarios not present (standalone module)")
	}
	ss, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, s := range ss {
		if s.Chain != "sim" || testing.Short() && s.Target != "custody" {
			continue
		}
		t.Run(s.Name, func(t *testing.T) {
			r := Run(context.Background(), s)
			if r.Error != "" {
				t.Fatal(r.Error)
			}
			if !r.Passed {
				var why []string
				for _, c := range r.Expect {
					if !c.Passed {
						why = append(why, c.Name+" "+c.Detail)
					}
				}
				for _, i := range r.Invariants {
					why = append(why, i.Violations...)
				}
				t.Fatalf("%s: %s", filepath.Base(s.path), strings.Join(why, "; "))
			}
		})
		ran++
	}
	if ran < 20 {
		t.Fatalf("only %d scenarios ran", ran)
	}
}
