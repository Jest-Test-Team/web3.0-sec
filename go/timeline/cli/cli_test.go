package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/go/evidence"
)

func run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), "timeline", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestBuildAndSeal(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	ev, err := evidence.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer ev.Close(ctx)
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	k, err := ev.Keygen(ctx, "ed25519", base64.RawURLEncoding.EncodeToString(seed))
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := jsonMarshal(k)
	keyPath := filepath.Join(dir, "k.json")
	_ = os.WriteFile(keyPath, kb, 0o600)
	bundle := filepath.Join(dir, "b.json")
	code, out, e := run("build", "-window", "1h", "-i", "../examples/collector-events.jsonl", "-i", "alerts:../examples/siem-alerts.jsonl",
		"-i", "../examples/exchange-log.csv@-90s", "-html", filepath.Join(dir, "t.html"), "-csv", filepath.Join(dir, "t.csv"),
		"-seal", bundle, "-key", keyPath)
	if code != 0 || !strings.Contains(out, `"INC-001"`) {
		t.Fatalf("%d %s %s", code, out, e)
	}
	raw, _ := os.ReadFile(bundle)
	rep, err := ev.Verify(ctx, evidence.VerifyInput{Bundle: raw, TrustKeys: []evidence.KeyFile{{Alg: k.Alg, Kid: k.Kid, Public: k.Public}}, RequireSignature: true})
	if err != nil || !rep.Valid || rep.Inferences != 1 {
		t.Fatalf("verify: %v %+v", err, rep)
	}
	// The sealed timeline can itself be an input (custody + collected file events).
	if code, out, _ := run("build", bundle); code != 0 || !strings.Contains(out, `"evidence.file"`) {
		t.Fatalf("bundle input: %d %s", code, out)
	}
	if code, _, _ := run("build", "-i", "pdf:../examples/x"); code != ExitUsage {
		t.Fatal("bad spec should be usage")
	}
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
