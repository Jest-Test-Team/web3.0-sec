package esplora

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
)

func TestFundFlow(tb *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/address/bc1qsubject/txs" {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(`[
		 {"txid":"t1","vin":[{"prevout":{"scriptpubkey_address":"bc1qsubject","value":100000}}],"vout":[{"scriptpubkey_address":"bc1qpayee","value":60000},{"scriptpubkey_address":"bc1qsubject","value":39000}],"status":{"confirmed":true,"block_time":200}},
		 {"txid":"t2","vin":[{"prevout":{"scriptpubkey_address":"bc1qsender","value":5000000}}],"vout":[{"scriptpubkey_address":"bc1qsubject","value":123456789}],"status":{"confirmed":false}}]`))
	}))
	defer srv.Close()
	f, err := New(srv.URL, nil).FundFlow(context.Background(), t.Address{Chain: t.ChainBitcoin, Address: "bc1qsubject"}, t.FlowQuery{})
	if err != nil {
		tb.Fatal(err)
	}
	if len(f.Edges) != 2 {
		tb.Fatalf("change output must be excluded: %+v", f.Edges)
	}
	if f.Edges[0].To != "bc1qpayee" || f.Edges[0].Amount != "0.0006" || *f.Edges[0].Timestamp != 200 {
		tb.Fatalf("%+v", f.Edges[0])
	}
	if f.Edges[1].From != "bc1qsender" || f.Edges[1].Amount != "1.23456789" || f.Edges[1].Timestamp != nil {
		tb.Fatalf("%+v", f.Edges[1])
	}
	if SatsToBTC(100000000) != "1" {
		tb.Fatal(SatsToBTC(100000000))
	}
}
