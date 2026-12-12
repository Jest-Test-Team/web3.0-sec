package scenario

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/faults"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/invariants"
)

// Suite is a set of results.
type Suite struct {
	Version   string    `json:"version"`
	Generated time.Time `json:"generated"`
	Results   []*Result `json:"results"`
	Passed    int       `json:"passed"`
	Failed    int       `json:"failed"`
	// Score is the share of scenarios that met every expectation.
	Score float64 `json:"resilience_score"`
}

// Summarize builds a suite.
func Summarize(version string, rs []*Result) *Suite {
	s := &Suite{Version: version, Generated: time.Now().UTC(), Results: rs}
	for _, r := range rs {
		if r.Passed {
			s.Passed++
		} else {
			s.Failed++
		}
	}
	if len(rs) > 0 {
		s.Score = float64(s.Passed) / float64(len(rs))
	}
	return s
}

// WriteFiles writes report.json, REPORT.md and one observation file per scenario into dir.
func (s *Suite) WriteFiles(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "observations"), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "report.json"), append(b, '\n'), 0o644); err != nil {
		return err
	}
	for _, r := range s.Results {
		if r.Observation == nil {
			continue
		}
		ob, _ := json.MarshalIndent(r.Observation, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "observations", r.Scenario+".json"), append(ob, '\n'), 0o644); err != nil {
			return err
		}
	}
	f, err := os.Create(filepath.Join(dir, "REPORT.md"))
	if err != nil {
		return err
	}
	defer f.Close()
	s.Markdown(f)
	return nil
}

func mark(ok bool) string {
	if ok {
		return "pass"
	}
	return "**FAIL**"
}

func faultList(fs []Fault) string {
	var out []string
	for _, f := range fs {
		switch {
		case f.Type == "chain_reorg":
			out = append(out, fmt.Sprintf("%s(depth %d @%d)", f.Type, f.Depth, f.At))
		case f.Type == "concurrent_requests":
			out = append(out, fmt.Sprintf("%s(%d @%d)", f.Type, f.Burst+f.SameID, f.At))
		default:
			out = append(out, fmt.Sprintf("%s:%s[%d,%d)", f.Type, f.Mode, f.From, f.To))
		}
	}
	if len(out) == 0 {
		return "none (baseline)"
	}
	return strings.Join(out, ", ")
}

// Markdown renders the resilience report.
func (s *Suite) Markdown(w io.Writer) {
	fmt.Fprintf(w, "# Custody resilience report\n\n")
	fmt.Fprintf(w, "custody-chaos %s. %d scenarios, %d met every expectation, %d did not. Resilience score **%.0f%%**.\n\n",
		s.Version, len(s.Results), s.Passed, s.Failed, s.Score*100)
	fmt.Fprintf(w, "Every scenario is deterministic: its seed fixes the workload, fault timeline and keys. Negative controls run the\n")
	fmt.Fprintf(w, "reference service with one safeguard switched off (`unsafe`) and pass only when the checkers *detect* the\n")
	fmt.Fprintf(w, "resulting violation.\n\n")
	fmt.Fprintf(w, "| Invariant | Statement |\n|---|---|\n")
	for _, d := range invariants.All {
		fmt.Fprintf(w, "| %s | %s |\n", d.ID, d.Statement)
	}
	fmt.Fprintf(w, "\n## Summary\n\n| Scenario | Target | Unsafe | Faults | INV-01 | INV-02 | INV-03 | INV-04 | INV-05 | Completion | Recovery | Result |\n")
	fmt.Fprintf(w, "|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range s.Results {
		inv := make([]string, 5)
		for i := range inv {
			inv[i] = "-"
		}
		for i, x := range r.Invariants {
			inv[i] = map[bool]string{true: "holds", false: fmt.Sprintf("violated (%d)", x.Total)}[x.Passed]
		}
		target := r.Target
		if r.Chain != "" {
			target += "/" + r.Chain
		}
		rec := "-"
		if r.Metrics.RecoverySteps >= 0 && r.Error == "" {
			rec = fmt.Sprintf("%d steps", r.Metrics.RecoverySteps)
		} else if r.Error == "" {
			rec = "did not drain"
		}
		unsafe := strings.Join(r.Unsafe, ", ")
		if unsafe == "" {
			unsafe = "-"
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %.0f%% | %s | %s |\n", r.Scenario, target, unsafe, faultList(r.Faults),
			inv[0], inv[1], inv[2], inv[3], inv[4], r.Metrics.Completion*100, rec, mark(r.Passed))
	}
	fmt.Fprintf(w, "\n## Fault injectors\n\n| Injector | Dependency | Verifies |\n|---|---|---|\n")
	for _, i := range faults.Registry {
		fmt.Fprintf(w, "| `%s` | %s | %s |\n", i.Name, i.Dependency, i.Verifies)
	}
	fmt.Fprintf(w, "\n## Scenarios\n")
	for _, r := range s.Results {
		fmt.Fprintf(w, "\n### %s: %s\n\n", r.Scenario, mark(r.Passed))
		if r.Description != "" {
			fmt.Fprintf(w, "%s\n\n", r.Description)
		}
		if r.Error != "" {
			fmt.Fprintf(w, "Error: `%s`\n", r.Error)
			continue
		}
		m := r.Metrics
		fmt.Fprintf(w, "- requests %d (refused while degraded %d), intents %d, completed %d, rejected by policy %d, held %d\n",
			m.Requests, m.Refused, m.Intents, m.Completed, m.Rejected, m.Held)
		if len(m.FaultHits) > 0 {
			fmt.Fprintf(w, "- injected failures: %s\n", kv(m.FaultHits))
		}
		if len(m.ChainEvents) > 0 {
			fmt.Fprintf(w, "- chain: %s\n", kv(m.ChainEvents))
		}
		if len(r.Alerts) > 0 {
			var a []string
			for _, x := range r.Alerts {
				a = append(a, fmt.Sprintf("%s@%d", x.Code, x.Step))
			}
			fmt.Fprintf(w, "- alerts: %s\n", strings.Join(a, ", "))
		}
		for _, c := range r.Expect {
			if !c.Passed {
				fmt.Fprintf(w, "- expectation failed: %s (%s)\n", c.Name, c.Detail)
			}
		}
		for _, x := range r.Invariants {
			for _, v := range x.Violations[:min(len(x.Violations), 3)] {
				fmt.Fprintf(w, "- %s: %s\n", x.ID, v)
			}
			if x.Total > 3 {
				fmt.Fprintf(w, "- %s: ... %d more\n", x.ID, x.Total-3)
			}
		}
	}
}

func kv(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		out = append(out, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(out, " ")
}
