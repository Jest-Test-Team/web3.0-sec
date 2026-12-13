package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), "stablecoin-risk", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestAssess(t *testing.T) {
	if code, out, e := run("assess", "../examples/healthy.json"); code != ExitOK || !strings.Contains(out, `"level": "none"`) {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if code, out, _ := run("assess", "-format", "text", "../examples/stressed.json"); code != ExitRisk || !strings.Contains(out, "UNDERCOLLATERALIZED") {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := run("assess", "-fail-on", "none", "../examples/stressed.json"); code != ExitOK {
		t.Fatal("fail-on none")
	}
	if code, out, _ := run("assess", "-fail-on", "medium", "-events", "../examples/collector-events.jsonl", "../examples/healthy.json"); code != ExitRisk || !strings.Contains(out, "CONTRACT_PAUSED") {
		t.Fatalf("events: %d %s", code, out)
	}
	if code, _, _ := run("serve", "-addr", "0.0.0.0:0"); code != ExitError {
		t.Fatal("public listener without key must be refused")
	}
	if code, _, _ := run("x"); code != ExitUsage {
		t.Fatal("usage")
	}
}
