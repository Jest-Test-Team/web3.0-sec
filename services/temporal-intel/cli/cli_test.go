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
	code := Run(context.Background(), "temporal-intel", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestIngestQuery(t *testing.T) {
	store := filepath.Join(t.TempDir(), "s.jsonl")
	if code, out, e := run("ingest", "-store", store, "-backfill", filepath.Join("..", "examples", "labels.jsonl")); code != 0 || !strings.Contains(out, `"ingested": 4`) {
		t.Fatalf("ingest: %d %s %s", code, out, e)
	}
	a := "0x000000000000000000000000000000000000AAAA"
	code, out, _ := run("query", "-store", store, "-as-of", "2026-04-01T00:00:00Z", "ethereum", a)
	if code != 0 || strings.Contains(out, "mixer-deposit") {
		t.Fatalf("look-ahead leak: %s", out)
	}
	code, out, _ = run("query", "-store", store, "-as-of", "2026-06-01T00:00:00Z", "ethereum", a)
	if code != 0 || !strings.Contains(out, "mixer-deposit") {
		t.Fatalf("query: %s", out)
	}
	if code, out, _ := run("history", "-store", store, "ethereum", a); code != 0 || strings.Count(out, `"name"`) != 2 {
		t.Fatalf("history: %s", out)
	}
	if code, _, _ := run("nope"); code != ExitUsage {
		t.Fatal("usage")
	}
}

func TestServeRefusesPublicWithoutKeys(t *testing.T) {
	code, _, e := run("serve", "-addr", "0.0.0.0:0", "-store", filepath.Join(t.TempDir(), "s.jsonl"))
	if code != ExitError || !strings.Contains(e, "without API keys") {
		t.Fatalf("%d %s", code, e)
	}
}
