package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), "crosschain-monitor", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCheckExample(t *testing.T) {
	code, out, e := run("check", "-config", "../examples/config.json", "../examples/bridge-events.jsonl")
	if code != ExitAlerts {
		t.Fatalf("%d %s %s", code, out, e)
	}
	for _, want := range []string{"UNBACKED_MINT", "SUPPLY_INVARIANT", "REPLAYED_MESSAGE", "AMOUNT_INFLATED", "RECIPIENT_MISMATCH", "STUCK_TRANSFER", "LARGE_TRANSFER", "VALIDATOR_SET_CHANGED"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(out, `"transfer_id":"t1"`) {
		t.Error("t1 is a clean transfer (fee within tolerance)")
	}
	if code, out, _ := run("sources", "-config", "../examples/config.json"); code != 0 || strings.Count(out, "0x") != 3 {
		t.Fatalf("sources: %s", out)
	}
	if code, _, _ := run("check", "-fail-on", "none", "../examples/bridge-events.jsonl"); code != ExitOK {
		t.Fatal("fail-on none")
	}
	if code, _, _ := run("nope"); code != ExitUsage {
		t.Fatal("usage")
	}
}
