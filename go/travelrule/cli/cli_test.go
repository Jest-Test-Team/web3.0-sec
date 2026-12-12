package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), "travelrule", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func ex(name string) string { return filepath.Join("..", "examples", name) }

func TestDecideExitCodes(t *testing.T) {
	for name, want := range map[string]int{"transfer-eu-hosted.json": ExitAllow, "transfer-unhosted-unverified.json": ExitHold, "transfer-sanctioned.json": ExitReject} {
		code, out, errOut := run("decide", ex(name))
		if code != want {
			t.Errorf("%s: exit %d want %d\n%s%s", name, code, want, out, errOut)
		}
	}
	code, out, _ := run("decide", "-format", "json", ex("transfer-sanctioned.json"))
	if code != ExitReject || !strings.Contains(out, `"sanctioned-counterparty"`) {
		t.Fatalf("json: %d %s", code, out)
	}
}

func TestValidateLintAndAudit(t *testing.T) {
	if code, _, _ := run("validate", "-complete", "-today", "2026-12-10", ex("ivms101-complete.json")); code != 0 {
		t.Fatalf("complete payload: %d", code)
	}
	if code, out, _ := run("validate", ex("ivms101-broken.json")); code != 1 || !strings.Contains(out, "INVALID_LEI") {
		t.Fatalf("broken payload: %d %s", code, out)
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "a.jsonl")
	for _, n := range []string{"transfer-eu-hosted.json", "transfer-sanctioned.json"} {
		run("decide", "-audit", log, ex(n))
	}
	if code, out, _ := run("audit-verify", log); code != 0 || !strings.Contains(out, `"records": 2`) {
		t.Fatalf("audit-verify: %d %s", code, out)
	}
	if code, _, _ := run("nope"); code != ExitUsage {
		t.Fatal("unknown command should be a usage error")
	}
}
