package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/ceghttp"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/mock"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/server"
)

func TestRoundTripThroughHTTP(tb *testing.T) {
	m := mock.New()
	backend := intel.New([]intel.Provider{m}, intel.WithGuard(intel.NewGuard(intel.GuardConfig{DefaultCost: 5, Budget: 20})))
	srv := httptest.NewServer(server.New(server.Config{Client: backend, APIKeys: []string{"k1"}}))
	defer srv.Close()

	remote := intel.New([]intel.Provider{ceghttp.New(srv.URL, "k1", nil)})
	e := m.Find("sanctioned-entity")
	a := t.Address{Chain: e.Chain, Address: e.Address}
	ctx := intel.WithRequestID(context.Background(), "client-rid")
	r, err := remote.RiskScore(ctx, a)
	if err != nil || r.Level != t.RiskSevere || *r.Provenance.RequestID != "client-rid" {
		tb.Fatalf("%+v %v", r, err)
	}
	d := uint32(2)
	f, err := remote.FundFlow(ctx, a, t.FlowQuery{Depth: &d})
	if err != nil || len(f.Edges) < 2 {
		tb.Fatalf("%+v %v", f, err)
	}
	// unsupported chain -> 422 -> ErrUnsupported
	if _, err := remote.Labels(ctx, t.Address{Chain: "solana", Address: "x"}); !errors.Is(err, intel.ErrUnsupported) {
		tb.Fatalf("want unsupported, got %v", err)
	}
	// budget: 20 credits / 5 = 4 calls; two used above, two more succeed, the fifth is 402
	_, _ = remote.Labels(ctx, a)
	_, _ = remote.Behavior(ctx, a)
	_, err = remote.Sanctions(ctx, a)
	var pe *intel.ProviderError
	if !errors.As(err, &pe) || pe.Status != 402 || pe.Code != "insufficient_credit" {
		tb.Fatalf("want 402, got %v", err)
	}
}

func TestAuthAndValidation(tb *testing.T) {
	srv := httptest.NewServer(server.New(server.Config{Client: intel.New([]intel.Provider{mock.New()}), APIKeys: []string{"k1"}}))
	defer srv.Close()
	resp, _ := http.Get(srv.URL + "/v1/addresses/ethereum/0x1/risk")
	if resp.StatusCode != 401 || resp.Header.Get("X-Request-Id") == "" {
		tb.Fatalf("status %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", srv.URL+"/v1/addresses/ethereum/0x1/fund-flow?depth=99", nil)
	req.Header.Set("Authorization", "Bearer k1")
	resp, _ = http.DefaultClient.Do(req)
	var body struct {
		Error struct{ Code string } `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if resp.StatusCode != 400 || body.Error.Code != "bad_request" {
		tb.Fatalf("status %d %+v", resp.StatusCode, body)
	}
	resp, _ = http.Get(srv.URL + "/openapi.yaml")
	if resp.StatusCode != 200 {
		tb.Fatal("openapi not served")
	}
}
