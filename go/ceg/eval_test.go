package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvalCLIWithSignedEvidence(t *testing.T) {
	dir := t.TempDir()
	p := func(n string) string { return filepath.Join(dir, n) }

	if code, _, e := ceg(t, "eval", "generate", "-seed", "7", "-per-typology", "1", "-o", p("d.json")); code != 0 {
		t.Fatal(e)
	}
	if code, _, e := ceg(t, "eval", "run", "-agent", "baseline", "-dataset", p("d.json"), "-o", p("a.jsonl")); code != 0 {
		t.Fatal(e)
	}
	if code, _, e := ceg(t, "evidence", "keygen", "-o", p("k.json")); code != 0 {
		t.Fatal(e)
	}
	code, _, e := ceg(t, "eval", "score", "-dataset", p("d.json"), "-agent", "baseline", "-o", p("r.json"), "-html", p("r.html"),
		"-evidence", p("b.json"), "-key", p("k.json"), p("a.jsonl"), p("a.jsonl"))
	if code != 0 || !strings.Contains(e, "overall") || !strings.Contains(e, "reproducibility") {
		t.Fatalf("score: %d %s", code, e)
	}
	if h, _ := os.ReadFile(p("r.html")); !strings.Contains(string(h), "Score by dimension") {
		t.Fatal("html report missing")
	}
	// the sealed, signed report verifies offline with the N1 verifier, including the file content
	code, out, e := ceg(t, "evidence", "verify", p("b.json"), "-require-signature", "-trust-key", p("k.pub.json"), "-file", "report.json="+p("r.json"))
	if code != 0 {
		t.Fatalf("verify: %d %s %s", code, out, e)
	}
	// tampering with the report breaks verification
	raw, _ := os.ReadFile(p("r.json"))
	_ = os.WriteFile(p("r2.json"), []byte(strings.Replace(string(raw), `"overall"`, `"overall" `, 1)), 0o644)
	if code, _, _ := ceg(t, "evidence", "verify", p("b.json"), "-file", "report.json="+p("r2.json")); code != 1 {
		t.Fatalf("tampered report accepted: %d", code)
	}
	if code, _, _ := ceg(t, "eval", "score", "-dataset", p("d.json"), "-min-score", "0.999", p("a.jsonl")); code != 1 {
		t.Fatal("min-score gate")
	}
	if code, _, _ := ceg(t, "eval", "run", "-agent", "nope", "-o", p("x")); code != 2 {
		t.Fatal("unknown agent")
	}
}
