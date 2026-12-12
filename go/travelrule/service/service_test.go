package service

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule"
)

func setup(t *testing.T, cfgJSON string) (*Server, *httptest.Server) {
	t.Helper()
	ctx := context.Background()
	e, err := travelrule.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close(ctx) })
	cfg, err := ParseConfig([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(ctx, e, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

func post(t *testing.T, url, token string, body []byte) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func example(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecideAuditAndAuth(t *testing.T) {
	t.Setenv("TR_TEST_TOKENS", "s3cret, other")
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	_, ts := setup(t, `{"tokens_env":"TR_TEST_TOKENS","audit":{"path":"`+audit+`","actor":"svc"}}`)

	if code, _ := post(t, ts.URL+"/v1/decide", "", example(t, "transfer-eu-hosted.json")); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := post(t, ts.URL+"/v1/decide", "wrong", example(t, "transfer-eu-hosted.json")); code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", code)
	}
	code, out := post(t, ts.URL+"/v1/decide", "s3cret", example(t, "transfer-sanctioned.json"))
	if code != 200 || out["decision"].(map[string]any)["decision"] != "reject" {
		t.Fatalf("decide: %d %v", code, out)
	}
	if out["audit"].(map[string]any)["seq"].(float64) != 0 {
		t.Fatalf("audit record: %v", out["audit"])
	}
	code, out = post(t, ts.URL+"/v1/decide", "other", example(t, "transfer-eu-hosted.json"))
	if code != 200 || out["decision"].(map[string]any)["decision"] != "allow" {
		t.Fatalf("decide 2: %d %v", code, out)
	}
	code, _ = post(t, ts.URL+"/v1/decide", "s3cret", []byte(`{"id":"x","unknown_field":1}`))
	if code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", code)
	}
	var early map[string]any
	_ = json.Unmarshal(example(t, "transfer-eu-hosted.json"), &early)
	early["at"] = "2020-01-01T00:00:00Z"
	b, _ := json.Marshal(early)
	if code, out := post(t, ts.URL+"/v1/decide", "s3cret", b); code != http.StatusConflict {
		t.Fatalf("no policy in effect: %d %v", code, out)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/audit/verify", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var rep travelrule.ChainReport
	_ = json.NewDecoder(resp.Body).Decode(&rep)
	resp.Body.Close()
	if !rep.OK || rep.Records != 2 {
		t.Fatalf("audit verify: %+v", rep)
	}
	raw, _ := os.ReadFile(audit)
	if strings.Contains(string(raw), "Müller") || strings.Count(string(raw), "\n") != 2 {
		t.Fatalf("audit file: %s", raw)
	}

	code, out = post(t, ts.URL+"/v1/ivms101/validate", "s3cret", []byte(`{"payload":`+string(example(t, "ivms101-broken.json"))+`,"options":{"today":"2026-12-10"}}`))
	if code != 200 || out["valid"] != false {
		t.Fatalf("validate: %d %v", code, out)
	}
	resp, err = http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz: %v", err)
	}
	resp.Body.Close()
}

func TestRefusesExposedListenWithoutTokens(t *testing.T) {
	ctx := context.Background()
	e, err := travelrule.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(ctx)
	t.Setenv("TR_NONE", "")
	cfg, _ := ParseConfig([]byte(`{"listen":"0.0.0.0:8088","tokens_env":"TR_NONE"}`))
	if _, err := New(ctx, e, cfg, nil); err == nil {
		t.Fatal("expected refusal to listen on 0.0.0.0 without tokens")
	}
}

func TestPolicyTrustRejectsUnsigned(t *testing.T) {
	ctx := context.Background()
	e, err := travelrule.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(ctx)
	dir := t.TempDir()
	base, _ := e.Baseline(ctx)
	pol := filepath.Join(dir, "p.json")
	_ = os.WriteFile(pol, base, 0o600)
	pub := filepath.Join(dir, "pub.json")
	_ = os.WriteFile(pub, []byte(`{"alg":"ed25519","kid":"00","public":"AA"}`), 0o600)
	cfg, _ := ParseConfig([]byte(`{"policies":["` + pol + `"],"policy_trust":["` + pub + `"]}`))
	if _, err := New(ctx, e, cfg, nil); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("expected unsigned refusal, got %v", err)
	}
}
