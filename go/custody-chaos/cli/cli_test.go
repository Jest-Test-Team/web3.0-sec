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
	var o, e bytes.Buffer
	c := Run(context.Background(), "custody-chaos", args, &o, &e)
	return c, o.String(), e.String()
}

func TestCLI(t *testing.T) {
	if c, o, _ := run("faults"); c != 0 || strings.Count(o, "\n") != 10 {
		t.Fatalf("%d %s", c, o)
	}
	if c, o, _ := run("invariants"); c != 0 || !strings.Contains(o, "INV-05") {
		t.Fatal(o)
	}
	dir := t.TempDir()
	sc := filepath.Join(dir, "s.yaml")
	os.WriteFile(sc, []byte("name: cli\nsteps: 8\nfaults: [{type: hsm_unavailable, from: 2, to: 5, mode: down}]\nexpect: {alerts: [HSM_UNAVAILABLE]}\n"), 0o644)
	out := filepath.Join(dir, "out")
	if c, o, e := run("run", "-out", out, sc); c != 0 || !strings.Contains(o, "Custody resilience report") {
		t.Fatalf("%d %s %s", c, o, e)
	}
	if c, o, _ := run("check", "-observation", filepath.Join(out, "observations", "cli.json")); c != 0 || !strings.Contains(o, "INV-05") {
		t.Fatalf("%d %s", c, o)
	}
	os.WriteFile(sc, []byte("name: cli\nsteps: 8\nexpect: {alerts: [NEVER_RAISED]}\n"), 0o644)
	if c, _, _ := run("run", sc); c != 3 {
		t.Fatalf("unmet expectation exit %d", c)
	}
	if c, _, _ := run("bogus"); c != 2 {
		t.Fatal("bogus command")
	}
}
