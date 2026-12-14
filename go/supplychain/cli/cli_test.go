package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const examples = "../../../crates/supply-chain-scanner/examples/"

func invoke(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), "ceg supplychain", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestScan(t *testing.T) {
	code, out, errs := invoke("scan", "-advisories", examples+"osv-advisories.json", examples+"risky-project")
	if code != ExitFindings {
		t.Fatalf("code %d: %s", code, errs)
	}
	var rep struct {
		Findings []struct{ Rule string }
		Summary  map[string]int
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 14 || rep.Summary["high"] != 5 {
		t.Fatalf("got %d findings %v (the Rust binary gives 14, 5 high)", len(rep.Findings), rep.Summary)
	}
	if code, out, _ := invoke("scan", "-format", "text", examples+"clean-project"); code != ExitOK || !strings.Contains(out, "0 findings") {
		t.Fatal(code, out)
	}
	if code, out, _ := invoke("scan", "-format", "sarif", "-fail-on", "none", examples+"risky-project"); code != ExitOK || !strings.Contains(out, `"version": "2.1.0"`) {
		t.Fatal(code, out[:200])
	}
	if code, _, _ := invoke("scan", "-fail-on", "bogus"); code != ExitUsage {
		t.Fatal("bad fail-on")
	}
}
