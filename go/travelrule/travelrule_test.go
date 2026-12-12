package travelrule

import (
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

func engine(t *testing.T) *Engine {
	t.Helper()
	e, err := New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close(context.Background()) })
	return e
}

func example(t *testing.T, name string) json.RawMessage {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func transfer(t *testing.T, name string) Transfer {
	t.Helper()
	var tr Transfer
	if err := json.Unmarshal(example(t, name), &tr); err != nil {
		t.Fatal(err)
	}
	return tr
}

// testKey builds a ceg-signing Ed25519 key file natively; the WASM side re-derives and checks the kid.
func testKey(b byte) (priv, pub, trust json.RawMessage) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = b
	pk := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	h := sha256.Sum256(append([]byte("ed25519\x00"), pk...))
	kid := hex.EncodeToString(h[:16])
	b64 := base64.RawURLEncoding.EncodeToString
	priv, _ = json.Marshal(map[string]string{"alg": "ed25519", "kid": kid, "public": b64(pk), "secret": b64(seed)})
	pub, _ = json.Marshal(map[string]string{"alg": "ed25519", "kid": kid, "public": b64(pk)})
	trust, _ = json.Marshal(map[string]any{"keys": map[string]any{kid: map[string]any{"key": json.RawMessage(pub), "name": "policy-owner"}}})
	return priv, pub, trust
}

func TestValidateIVMS101(t *testing.T) {
	e := engine(t)
	ctx := context.Background()
	opts := ValidateOptions{RequireOriginator: true, RequireBeneficiary: true, RequireVASPs: true, Today: "2026-12-10"}
	r, err := e.ValidateIVMS101(ctx, example(t, "ivms101-complete.json"), opts)
	if err != nil || !r.Valid {
		t.Fatalf("complete payload: %v %+v", err, r)
	}
	r, err = e.ValidateIVMS101(ctx, example(t, "ivms101-broken.json"), opts)
	if err != nil || r.Valid || r.Errors < 5 {
		t.Fatalf("broken payload: %v %+v", err, r)
	}
	found := false
	for _, i := range r.Issues {
		if i.Code == "INVALID_LEI" && strings.HasSuffix(i.Pointer, "/nationalIdentifier") {
			found = true
		}
	}
	if !found {
		t.Fatalf("INVALID_LEI not reported: %+v", r.Issues)
	}
	red, err := e.RedactIVMS101(ctx, example(t, "ivms101-complete.json"))
	if err != nil || strings.Contains(string(red), "Müller") || !strings.Contains(string(red), "sha256:") {
		t.Fatalf("redact: %v %s", err, red)
	}
}

func TestDecisions(t *testing.T) {
	e := engine(t)
	ctx := context.Background()
	p, err := e.Baseline(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"transfer-eu-hosted.json":           Allow,
		"transfer-unhosted-unverified.json": Hold,
		"transfer-sanctioned.json":          Reject,
	}
	for name, want := range cases {
		d, err := e.Decide(ctx, p, transfer(t, name), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if d.Decision != want {
			t.Errorf("%s: got %s want %s: %+v", name, d.Decision, want, d.Reasons)
		}
		if strings.Contains(mustJSON(d), "Müller") {
			t.Errorf("%s: decision carries PII", name)
		}
	}
	tr := transfer(t, "transfer-eu-hosted.json")
	tr.At = "not-a-time"
	if _, err := e.Decide(ctx, p, tr, nil); err == nil {
		t.Fatal("expected an error for a bad timestamp")
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestSignedPolicyAndDiff(t *testing.T) {
	e := engine(t)
	ctx := context.Background()
	p, _ := e.Baseline(ctx)
	priv, _, trust := testKey(7)
	signed, err := e.Sign(ctx, p, priv)
	if err != nil {
		t.Fatal(err)
	}
	ok, _, err := e.VerifyPolicy(ctx, signed, trust)
	if err != nil || !ok {
		t.Fatalf("verify: %v %v", ok, err)
	}
	d, err := e.Decide(ctx, signed, transfer(t, "transfer-eu-hosted.json"), trust)
	if err != nil || d.Decision != Allow {
		t.Fatalf("signed decide: %v %+v", err, d)
	}
	// Tamper: relax the EU incomplete-data action.
	tampered := strings.Replace(string(signed), `"incomplete_action": "hold"`, `"incomplete_action": "allow"`, 1)
	if tampered == string(signed) {
		var m map[string]any
		_ = json.Unmarshal(signed, &m)
		m["bundle"].(map[string]any)["version"] = "9.9.9"
		b, _ := json.Marshal(m)
		tampered = string(b)
	}
	if ok, _, _ := e.VerifyPolicy(ctx, json.RawMessage(tampered), trust); ok {
		t.Fatal("tampered policy verified")
	}
	if _, err := e.Decide(ctx, json.RawMessage(tampered), transfer(t, "transfer-eu-hosted.json"), trust); err == nil || !strings.Contains(err.Error(), "policy_signature_invalid") {
		t.Fatalf("expected policy_signature_invalid, got %v", err)
	}
	if _, err := e.Decide(ctx, p, transfer(t, "transfer-eu-hosted.json"), trust); err == nil || !strings.Contains(err.Error(), "policy_unsigned") {
		t.Fatalf("expected policy_unsigned, got %v", err)
	}

	var m map[string]any
	_ = json.Unmarshal(p, &m)
	m["version"] = "2027.01.0"
	m["effective_from"] = "2027-01-01T00:00:00Z"
	m["jurisdictions"].(map[string]any)["US"].(map[string]any)["threshold"] = map[string]any{"amount": "250", "currency": "USD"}
	p2, _ := json.Marshal(m)
	lines, err := e.Diff(ctx, p, p2)
	if err != nil || !strings.Contains(strings.Join(lines, "\n"), "US threshold 3000 USD -> 250 USD") {
		t.Fatalf("diff: %v %v", err, lines)
	}
	sel, err := e.Select(ctx, []json.RawMessage{p, p2}, "", "2027-03-01T00:00:00Z")
	if err != nil || !strings.Contains(string(sel), "2027.01.0") {
		t.Fatalf("select: %v %s", err, sel)
	}
	sel, err = e.Select(ctx, []json.RawMessage{p, p2}, "", "2020-01-01T00:00:00Z")
	if err != nil || sel != nil {
		t.Fatalf("select before any policy: %v %s", err, sel)
	}
	lr, err := e.Lint(ctx, p)
	if err != nil || lr.Hash == "" {
		t.Fatalf("lint: %v %+v", err, lr)
	}
	v, err := e.Eval(ctx, "transfer.value_usd >= 1000 and wallet.type == 'unhosted'", map[string]any{"transfer": map[string]any{"value_usd": 1500}, "wallet": map[string]any{"type": "unhosted"}})
	if err != nil || string(v) != "true" {
		t.Fatalf("eval: %v %s", err, v)
	}
}

func TestAuditLog(t *testing.T) {
	e := engine(t)
	ctx := context.Background()
	p, _ := e.Baseline(ctx)
	priv, _, trust := testKey(8)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := OpenAuditLog(ctx, e, path, priv, "ops")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"transfer-eu-hosted.json", "transfer-sanctioned.json"} {
		d, err := e.Decide(ctx, p, transfer(t, n), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Append(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := e.AuditVerify(ctx, l.Records(0), trust)
	if err != nil || !rep.OK || rep.Records != 2 {
		t.Fatalf("verify: %v %+v", err, rep)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "Müller") {
		t.Fatal("audit log holds PII")
	}
	// Reopen continues the chain.
	l2, err := OpenAuditLog(ctx, e, path, priv, "ops")
	if err != nil || len(l2.Records(0)) != 2 {
		t.Fatalf("reopen: %v", err)
	}
	// Edit a record on disk: opening must refuse the broken chain.
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), `"decision":"reject"`, `"decision":"allow"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAuditLog(ctx, e, path, nil, ""); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("expected broken chain, got %v", err)
	}
}
