package demo

import (
	"context"
	"testing"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/agents/siem-connector/siem"
)

func TestDemoFiresEveryRule(t *testing.T) {
	res, err := Run(context.Background(), time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC), nil)
	if err != nil {
		t.Fatal(err)
	}
	fired := map[string]int{}
	for _, a := range res.Alerts {
		fired[a.Rule]++
		t.Logf("%-26s %-8s %s", a.Rule, a.Severity, a.Description)
	}
	for _, r := range siem.RuleNames {
		if fired[r] == 0 {
			t.Errorf("rule %s did not fire", r)
		}
	}
	// Deterministic for a fixed start time.
	again, err := Run(context.Background(), time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Alerts) != len(res.Alerts) || again.Alerts[0].ID != res.Alerts[0].ID {
		t.Fatal("demo is not reproducible")
	}
}
