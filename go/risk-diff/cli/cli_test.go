package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), "risk-diff", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestExample(t *testing.T) {
	dir := t.TempDir()
	h := filepath.Join(dir, "r.html")
	code, out, e := run("run", "-provider", "mock", "-provider", "dataset:../examples/vendor-b.json", "-addresses", "../examples/addresses.txt", "-metamorphic", "-html", h)
	if code != ExitFindings || !strings.Contains(out, "SANCTIONS_MISMATCH") || !strings.Contains(out, "RISK_LEVEL_MISMATCH") {
		t.Fatalf("%d\n%s\n%s", code, out, e)
	}
	if b, err := os.ReadFile(h); err != nil || !strings.Contains(string(b), "<table>") {
		t.Fatal("html report", err)
	}
	if code, _, _ := run("run", "-fail-on", "none", "-provider", "mock", "-provider", "dataset:../examples/vendor-b.json", "-addresses", "../examples/addresses.txt"); code != ExitOK {
		t.Fatalf("fail-on none: %d", code)
	}
	if code, _, _ := run("run", "-provider", "mock", "-provider", "mock", "ethereum", "0x1"); code != ExitError {
		t.Fatalf("duplicate provider: %d", code)
	}
	if code, _, _ := run("bogus"); code != ExitUsage {
		t.Fatal("usage")
	}
}
