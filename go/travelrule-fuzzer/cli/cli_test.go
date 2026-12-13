package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invoke(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), "travelrule-fuzzer", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	code, out, e := invoke("run", "-mode", "validate", "-cases", "100", "-today", "2026-12-13", "-out", dir)
	if code != ExitOK || !strings.Contains(out, `"findings": []`) {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if code, out, _ := invoke("mutators"); code != 0 || !strings.Contains(out, "lei-checksum") {
		t.Fatal(out)
	}
	p := filepath.Join(dir, "in.json")
	_ = os.WriteFile(p, []byte(`{"originator":{}}`), 0o644)
	if code, out, _ := invoke("replay", p); code != 0 || !strings.Contains(out, `"valid": false`) {
		t.Fatalf("replay: %d %s", code, out)
	}
	if code, _, _ := invoke("run", "-target", "ftp://x"); code != ExitError {
		t.Fatal("bad target")
	}
	if code, _, _ := invoke("run", "-mutators", "nope"); code != ExitError {
		t.Fatal("bad mutator")
	}
}
