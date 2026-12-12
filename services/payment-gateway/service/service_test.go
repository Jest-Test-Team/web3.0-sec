package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/go/intent"
	"github.com/Jest-Test-Team/web3.0-sec/go/signing"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/declog"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/firewall"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/mock"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/signer"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/x402"
)

const payTo = "0xe18537dde53124d77dc9311a7dead4a12a7d8480"

const cfgJSON = `{
 "listen": "127.0.0.1:0",
 "signers": {"hot": {"kind": "local", "key_env": "PGW_SVC_TEST_KEY"}},
 "kyt": {"disabled": true},
 "allow_private_networks": true,
 "agents": [{"id": "bot", "signer": "hot", "assets": [{"network": "eip155:84532", "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
   "symbol": "USDC", "decimals": 6, "per_payment_max": "1000000", "window_max": "150000"}]}]
}`

func setup(t *testing.T) (*httptest.Server, string) {
	ctx := context.Background()
	_, secret, _ := signer.GenerateLocal()
	t.Setenv("PGW_SVC_TEST_KEY", secret)
	t.Setenv("CEG_PAYMENT_GATEWAY_TOKENS", "bot:agent-token-0123456789")
	t.Setenv("CEG_PAYMENT_GATEWAY_ADMIN_TOKENS", "admin-token-0123456789")
	cfg, err := ParseConfig([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := signer.Open(cfg.Signers["hot"])
	iv, _ := intent.New(ctx)
	sg, _ := signing.New(ctx)
	key, _ := sg.Keygen(ctx, signing.Ed25519)
	lg, _ := declog.Open(ctx, sg, key, "")
	fw, err := firewall.New(&cfg.Config, firewall.Deps{Signers: map[string]signer.Signer{"hot": s}, Intent: iv, Log: lg})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(fw, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(srv.Handler())
	t.Cleanup(api.Close)
	f := mock.NewFacilitator()
	res := &mock.Resource{F: f, Routes: map[string]*mock.Route{"/data": {Path: "/data", Description: "data", Body: `{"ok":true}`,
		Accepts: []x402.PaymentRequirements{mock.USDC("100000", payTo)}}}}
	merchant := httptest.NewServer(res)
	res.BaseURL = merchant.URL
	t.Cleanup(merchant.Close)
	return api, merchant.URL
}

func call(t *testing.T, method, url, token string, body any) (int, map[string]any) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestAPI(t *testing.T) {
	api, merchant := setup(t)
	const tok = "agent-token-0123456789"
	if st, _ := call(t, "POST", api.URL+"/v1/fetch", "", map[string]any{"url": merchant + "/data"}); st != 401 {
		t.Fatalf("unauthenticated: %d", st)
	}
	if st, _ := call(t, "POST", api.URL+"/v1/fetch", "wrong-token-0123456789", map[string]any{"url": merchant + "/data"}); st != 401 {
		t.Fatalf("bad token: %d", st)
	}
	st, out := call(t, "POST", api.URL+"/v1/fetch", tok, map[string]any{"url": merchant + "/data", "purpose": "test"})
	if st != 200 || out["paid"] != true || out["status"].(float64) != 200 {
		t.Fatalf("%d %v", st, out)
	}
	if d := out["decision"].(map[string]any); d["value"] != nil {
		t.Fatal("signed payment leaked in fetch response")
	}
	// Second payment exceeds the 0.15 window budget: the merchant is not paid.
	st, out = call(t, "POST", api.URL+"/v1/fetch", tok, map[string]any{"url": merchant + "/data"})
	if st != 200 || out["paid"] != false || out["decision"].(map[string]any)["outcome"] != "denied" {
		t.Fatalf("%d %v", st, out)
	}
	_, b := call(t, "GET", api.URL+"/v1/budget", tok, nil)
	if b["assets"].([]any)[0].(map[string]any)["used"] != "100000" {
		t.Fatalf("%v", b)
	}
	// evaluate + settle (sidecar mode) with a raw PAYMENT-REQUIRED header.
	hdr, _ := x402.Encode(x402.PaymentRequired{X402Version: 2, Resource: &x402.ResourceInfo{URL: merchant + "/x"}, Accepts: []x402.PaymentRequirements{mock.USDC("10000", payTo)}})
	st, d := call(t, "POST", api.URL+"/v1/evaluate", tok, map[string]any{"payment_required": hdr, "url": merchant + "/x", "idempotency_key": "k1"})
	if st != 200 || d["outcome"] != "approved" || d["header"] != "PAYMENT-SIGNATURE" || d["value"] == "" {
		t.Fatalf("%d %v", st, d)
	}
	resp, _ := x402.Encode(x402.SettlementResponse{Success: true, Transaction: "0x1", Network: "eip155:84532"})
	if st, s := call(t, "POST", api.URL+"/v1/settle", tok, map[string]any{"payment_id": d["payment_id"], "payment_response": resp, "status": 200}); st != 200 || s["status"] != "settled" {
		t.Fatalf("%d %v", st, s)
	}
	if st, _ := call(t, "POST", api.URL+"/v1/settle", tok, map[string]any{"payment_id": d["payment_id"], "status": 200}); st != 409 {
		t.Fatalf("double settle: %d", st)
	}
	// Admin log requires the admin token.
	if st, _ := call(t, "GET", api.URL+"/v1/admin/log", tok, nil); st != 401 {
		t.Fatal("agent read admin log")
	}
	if st, l := call(t, "GET", api.URL+"/v1/admin/log?n=10", "admin-token-0123456789", nil); st != 200 || len(l["records"].([]any)) < 3 {
		t.Fatalf("%d %v", st, l)
	}
}

func TestRefusesPublicListenWithoutTokens(t *testing.T) {
	cfg, _ := ParseConfig([]byte(cfgJSON))
	cfg.Listen = "0.0.0.0:8402"
	t.Setenv("CEG_PAYMENT_GATEWAY_TOKENS", "")
	t.Setenv("PGW_SVC_TEST_KEY", "11"+string(bytes.Repeat([]byte("22"), 31)))
	s, _ := signer.Open(cfg.Signers["hot"])
	iv, _ := intent.New(context.Background())
	fw, _ := firewall.New(&cfg.Config, firewall.Deps{Signers: map[string]signer.Signer{"hot": s}, Intent: iv})
	if _, err := New(fw, cfg, slog.Default()); err == nil {
		t.Fatal("public listener without tokens accepted")
	}
}
