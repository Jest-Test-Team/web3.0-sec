package bcs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
)

// fake implements the documented request/response shapes with synthetic values.
func fake(tb testing.TB) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "test-key" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"unauthorized: missing api key"}}`))
			return
		}
		rid := r.Header.Get("X-Request-Id")
		w.Header().Set("X-Request-Id", rid)
		w.Header().Set("X-Credit-Cost", "5")
		w.Header().Set("X-Credit-Remaining", "995")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/address/risk-score":
			if body["detail"] != "full" || body["blockchain"] != "tron" {
				tb.Errorf("unexpected body %v", body)
			}
			_, _ = w.Write([]byte(`{"data":{"screened_at":"2026-01-01T00:00:00Z","exposure_hops":1,"rule_version":"r-2026.1","results":[
				{"address":"TSYNTHETIC1","chain":"trx","risk_level":"severe","score":99,"categories":["sanctions","exposure:sanctions"],"reasons":["listed on OFAC SDN"],"evidence":[]}]},
				"meta":{"request_id":"` + rid + `","credit_cost":5,"credit_remaining":990}}`))
		case "/v1/labels":
			if r.URL.Query().Get("chain") != "ethereum" {
				tb.Errorf("query %v", r.URL.Query())
			}
			_, _ = w.Write([]byte(`{"data":{"address":"0xabc","chain":"ethereum","fetched_at":1767225600,"label":{"confidence":0.9,"entity_name":"Example Exchange","labels":["exchange","exchange_hot_wallet"]}},"meta":{"request_id":"lab-1"}}`))
		case "/v1/transactions":
			_, _ = w.Write([]byte(`{"data":{"address":"TSYNTHETIC1","chain":"tron","transactions":[
				{"from":{"address":"TA"},"to":{"address":"TSYNTHETIC1"},"symbol":"usdt","value":"12.5","tx_hash":"aa","timestamp":1767225600,"success":true},
				{"from":{"address":"TSYNTHETIC1"},"to":{"address":"TB"},"symbol":"trx","value":"1","tx_hash":"bb","timestamp":1767225700,"success":false}]},"meta":{"request_id":"tx-1"}}`))
		case "/v1/address/behavior":
			_, _ = w.Write([]byte(`{"data":{"address":"0xabc","chain":"ethereum","composite_score":40,"risk_level":"medium","dimensions":{"behavior":{"behaviors":[
				{"code":"rapid_in_out","severity":"high","ever_detected":true,"occurrence_count":3},
				{"code":"burner_wallet","severity":"medium","ever_detected":false,"occurrence_count":0}]},"graph":null,"intel":null},"factors":[],"meta":{}},"meta":{"request_id":"b-1"}}`))
		case "/v1/limited":
		default:
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(429)
			_, _ = w.Write([]byte(`{"error":{"code":"rate_limited","message":"slow down"}}`))
		}
	}))
}

func TestBCSProvider(tb *testing.T) {
	srv := fake(tb)
	defer srv.Close()
	p, err := New(Config{APIKey: "test-key", BaseURL: srv.URL})
	if err != nil {
		tb.Fatal(err)
	}
	ctx := intel.WithRequestID(context.Background(), "rid-42")
	tron := t.Address{Chain: t.ChainTron, Address: "TSYNTHETIC1"}

	r, err := p.RiskScore(ctx, tron)
	if err != nil {
		tb.Fatal(err)
	}
	if r.Level != t.RiskSevere || r.Score != 99 || !r.Sanctioned || *r.Provenance.RequestID != "rid-42" || *r.Provenance.CreditCost != 5 || *r.Provenance.CreditRemaining != 990 {
		tb.Fatalf("risk %+v prov %+v", r, r.Provenance)
	}
	if r.Provenance.ResponseSHA256 == nil || len(*r.Provenance.ResponseSHA256) != 64 {
		tb.Fatal("missing response hash")
	}
	if len(r.Labels) != 1 || r.Labels[0].Name != "sanctions" {
		tb.Fatalf("exposure categories must not become own labels: %+v", r.Labels)
	}
	s, _ := p.Sanctions(ctx, tron)
	if !s.Sanctioned || s.Hits[0].List != "bcs:sanctions" {
		tb.Fatalf("%+v", s)
	}
	l, err := p.Labels(ctx, t.Address{Chain: t.ChainEthereum, Address: "0xabc"})
	if err != nil || len(l.Labels) != 2 || *l.Labels[0].Entity != "Example Exchange" || l.Labels[1].Category != "exchange" {
		tb.Fatalf("%+v %v", l, err)
	}
	f, _ := p.FundFlow(ctx, tron, t.FlowQuery{})
	if len(f.Edges) != 1 || f.Edges[0].Amount != "12.5" {
		tb.Fatalf("failed txs must be dropped: %+v", f.Edges)
	}
	b, _ := p.Behavior(ctx, t.Address{Chain: t.ChainEthereum, Address: "0xabc"})
	if len(b.Patterns) != 1 || b.Patterns[0].Severity != t.RiskHigh {
		tb.Fatalf("%+v", b)
	}
	if p.Supports(intel.OpBehavior, t.ChainBitcoin) {
		tb.Fatal("behavior is ethereum/tron only")
	}
}

func TestBCSErrors(tb *testing.T) {
	srv := fake(tb)
	defer srv.Close()
	bad, _ := New(Config{APIKey: "wrong", BaseURL: srv.URL})
	_, err := bad.Labels(context.Background(), t.Address{Chain: t.ChainEthereum, Address: "0x1"})
	var pe *intel.ProviderError
	if !errors.As(err, &pe) || pe.Status != 401 || pe.Code != "unauthorized" || pe.Retryable() {
		tb.Fatalf("%v", err)
	}
	p, _ := New(Config{APIKey: "test-key", BaseURL: srv.URL + "/ratelimited"})
	_, err = p.Labels(context.Background(), t.Address{Chain: t.ChainEthereum, Address: "0x1"})
	if !errors.As(err, &pe) || pe.Status != 429 || pe.RetryAfter != 7*time.Second || !pe.Retryable() {
		tb.Fatalf("%v", err)
	}
	if _, err := New(Config{}); err == nil {
		tb.Fatal("expected missing key error")
	}
}
