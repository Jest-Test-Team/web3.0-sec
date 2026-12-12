package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), "intent-verifier", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestVerifyExitCodes(t *testing.T) {
	code, out, _ := run(t, "verify", "-descriptor", "../testdata/erc20-descriptor.json", "../examples/transfer-request.json")
	if code != ExitApproved || !strings.Contains(out, "APPROVED") || !strings.Contains(out, "100 USDC") || !strings.Contains(out, "Bob") {
		t.Fatalf("code %d\n%s", code, out)
	}
	code, out, _ = run(t, "verify", "../examples/swapped-recipient-request.json")
	if code != ExitRejected || !strings.Contains(out, "RECIPIENT_MISMATCH") {
		t.Fatalf("code %d\n%s", code, out)
	}
	code, out, _ = run(t, "verify", "-format", "json", "../examples/permit-phishing-request.json")
	if code != ExitRejected || !strings.Contains(out, `"PERMIT_SIGNATURE"`) {
		t.Fatalf("code %d\n%s", code, out)
	}
}

func TestLintAndHash(t *testing.T) {
	if code, out, _ := run(t, "lint", "../testdata/bad-descriptor.json"); code != ExitError || !strings.Contains(out, "error") {
		t.Fatalf("lint bad: %d %s", code, out)
	}
	if code, _, _ := run(t, "lint", "../testdata/erc20-descriptor.json"); code != 0 {
		t.Fatalf("lint good: %d", code)
	}
	dir := t.TempDir()
	var req map[string]json.RawMessage
	b, _ := os.ReadFile("../examples/permit-phishing-request.json")
	_ = json.Unmarshal(b, &req)
	var p map[string]json.RawMessage
	_ = json.Unmarshal(req["payload"], &p)
	td := filepath.Join(dir, "td.json")
	_ = os.WriteFile(td, p["typed_data"], 0o600)
	if code, out, _ := run(t, "hash-typed", td); code != 0 || !strings.Contains(out, `"digest": "0x`) {
		t.Fatalf("hash-typed: %d %s", code, out)
	}
}

func TestApproveAndCheck(t *testing.T) {
	dir := t.TempDir()
	seed := make([]byte, 32)
	seed[1] = 3
	pk := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	h := sha256.Sum256(append([]byte("ed25519\x00"), pk...))
	kid := hex.EncodeToString(h[:16])
	enc := base64.RawURLEncoding.EncodeToString
	priv, _ := json.Marshal(map[string]string{"alg": "ed25519", "kid": kid, "public": enc(pk), "secret": enc(seed)})
	pub, _ := json.Marshal(map[string]string{"alg": "ed25519", "kid": kid, "public": enc(pk)})
	keyPath, pubPath := filepath.Join(dir, "k.json"), filepath.Join(dir, "pub.json")
	_ = os.WriteFile(keyPath, priv, 0o600)
	_ = os.WriteFile(pubPath, pub, 0o600)
	appPath := filepath.Join(dir, "approval.json")
	if code, _, e := run(t, "approve", "-key", keyPath, "-ttl", "120", "-approver", "ops", "-o", appPath, "../examples/transfer-request.json"); code != 0 {
		t.Fatalf("approve: %d %s", code, e)
	}
	var req map[string]json.RawMessage
	b, _ := os.ReadFile("../examples/transfer-request.json")
	_ = json.Unmarshal(b, &req)
	payloadPath := filepath.Join(dir, "payload.json")
	_ = os.WriteFile(payloadPath, req["payload"], 0o600)
	if code, out, e := run(t, "check", "-approval", appPath, "-payload", payloadPath, "-trust", pubPath); code != 0 || !strings.Contains(out, `"ok": true`) {
		t.Fatalf("check: %d %s %s", code, out, e)
	}
	var bad map[string]json.RawMessage
	b, _ = os.ReadFile("../examples/swapped-recipient-request.json")
	_ = json.Unmarshal(b, &bad)
	badPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badPath, bad["payload"], 0o600)
	if code, _, _ := run(t, "check", "-approval", appPath, "-payload", badPath, "-trust", pubPath); code != ExitError {
		t.Fatalf("swapped payload must fail check, got %d", code)
	}
	if code, _, e := run(t, "approve", "-key", keyPath, "../examples/swapped-recipient-request.json"); code == 0 || !strings.Contains(e, "not_approvable") {
		t.Fatalf("rejected request must not be approvable: %d %s", code, e)
	}
}
