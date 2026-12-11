package trongrid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
)

func TestFundFlow(tb *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("TRON-PRO-API-KEY") != "k" || r.URL.Query().Get("min_timestamp") != "100000" {
			tb.Errorf("headers/query: %v %v", r.Header, r.URL.Query())
		}
		_, _ = w.Write([]byte(`{"data":[{"transaction_id":"abc","from":"TA","to":"TSUBJ","value":"2500000","block_timestamp":1767225600000,"token_info":{"symbol":"USDT","address":"TR7","decimals":6}}],"success":true,"meta":{}}`))
	}))
	defer srv.Close()
	from := int64(100)
	f, err := New(srv.URL, "k", nil).FundFlow(context.Background(), t.Address{Chain: t.ChainTron, Address: "TSUBJ"}, t.FlowQuery{FromTS: &from})
	if err != nil {
		tb.Fatal(err)
	}
	if len(f.Edges) != 1 || f.Edges[0].Amount != "2.5" || f.Edges[0].Asset != "USDT" || *f.Edges[0].Timestamp != 1767225600 {
		tb.Fatalf("%+v", f.Edges)
	}
}
