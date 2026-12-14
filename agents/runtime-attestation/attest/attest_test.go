package attest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T) (*Manifest, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "signer"), []byte("binary v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "signer.toml"), []byte("chain_id = 1"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &Manifest{PCR: 16, Base: dir, Files: []string{"signer", "*.toml"}}, dir
}

func TestSoftwareRoundTrip(t *testing.T) {
	ctx := context.Background()
	m, dir := fixture(t)
	events, err := Measure(m)
	if err != nil || len(events) != 2 || events[0].Name != "signer" || events[1].Name != "signer.toml" {
		t.Fatalf("%v %+v", err, events)
	}
	sw, err := GenerateKey(filepath.Join(dir, "ak.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "ak.pem")); fi.Mode().Perm() != 0o600 {
		t.Fatal("key file mode", fi.Mode())
	}
	if _, err := GenerateKey(filepath.Join(dir, "ak.pem")); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	nonce := []byte("0123456789abcdef")
	ev, err := sw.Quote(nonce, events)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close(ctx)
	golden := PolicyFrom(ev, false)
	got, err := v.Verify(ctx, ev, nonce, golden)
	if err != nil || !got.Trusted {
		t.Fatalf("%v %+v", err, got)
	}
	if len(got.Warnings) != 1 {
		t.Fatalf("want SOFTWARE_ROOT_OF_TRUST warning, got %v", got.Warnings)
	}
	// Policy requiring a TPM refuses software evidence.
	strict := PolicyFrom(ev, true)
	if got, _ := v.Verify(ctx, ev, nonce, strict); got.Trusted {
		t.Fatal("require_tpm accepted software evidence")
	}
	// Tamper with the binary: re-measure and quote → measurement differs from the golden policy.
	_ = os.WriteFile(filepath.Join(dir, "signer"), []byte("binary v1 + implant"), 0o755)
	events2, _ := Measure(m)
	ev2, _ := sw.Quote(nonce, events2)
	got, _ = v.Verify(ctx, ev2, nonce, golden)
	if got.Trusted {
		t.Fatal("modified binary was trusted")
	}
	// Replay with another nonce fails.
	if got, _ := v.Verify(ctx, ev, []byte("other"), golden); got.Trusted {
		t.Fatal("replayed quote trusted")
	}
	// Missing files must fail loudly.
	if _, err := Measure(&Manifest{PCR: 16, Base: dir, Files: []string{"nope"}}); err == nil {
		t.Fatal("missing file measured")
	}
}

func TestServerNonceSingleUse(t *testing.T) {
	ctx := context.Background()
	m, dir := fixture(t)
	events, _ := Measure(m)
	sw, _ := GenerateKey(filepath.Join(dir, "ak.pem"))
	v, _ := NewVerifier(ctx)
	defer v.Close(ctx)
	probe, _ := sw.Quote([]byte("x"), events)
	s := &Server{V: v, Policy: PolicyFrom(probe, false), Keys: HashKeys([]string{"k1"})}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	post := func(path, key string, body any) (*http.Response, map[string]any) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", ts.URL+path, bytes.NewReader(b))
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		return resp, out
	}
	if r, _ := post("/v1/nonce", "", nil); r.StatusCode != 401 {
		t.Fatal("no auth", r.StatusCode)
	}
	_, n := post("/v1/nonce", "k1", nil)
	nonce, _ := hex.DecodeString(n["nonce"].(string))
	ev, _ := sw.Quote(nonce, events)
	r, verdict := post("/v1/verify", "k1", map[string]any{"evidence": ev, "nonce": n["nonce"]})
	if r.StatusCode != 200 || verdict["trusted"] != true {
		t.Fatal(r.StatusCode, verdict)
	}
	if r, _ := post("/v1/verify", "k1", map[string]any{"evidence": ev, "nonce": n["nonce"]}); r.StatusCode != 409 {
		t.Fatal("nonce reused", r.StatusCode)
	}
	if err := Serve(ctx, "0.0.0.0:0", &Server{V: v, Policy: &Policy{}}); err != ErrNoKeys {
		t.Fatal("served publicly without keys", err)
	}
}
