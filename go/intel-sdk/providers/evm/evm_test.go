package evm

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
)

func TestFormatUnits(tb *testing.T) {
	cases := map[string]struct {
		raw string
		dec int
	}{"1.5": {"1500000", 6}, "0.000001": {"1", 6}, "12": {"12000000000000000000", 18}, "7": {"7", 0}}
	for want, c := range cases {
		n, _ := new(big.Int).SetString(c.raw, 10)
		if got := FormatUnits(n, c.dec); got != want {
			tb.Errorf("%s/%d: got %s want %s", c.raw, c.dec, got, want)
		}
	}
}

func TestFundFlowFromLogs(tb *testing.T) {
	subject := "0x1111111111111111111111111111111111111111"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "eth_blockNumber":
			result = "0x64"
		case "eth_getLogs":
			if strings.Contains(string(req.Params), `null`) { // incoming filter
				result = []map[string]any{{"address": "0xToken", "topics": []string{TransferTopic, topicAddr("0x2222222222222222222222222222222222222222"), topicAddr(subject)}, "data": "0x16e360", "blockNumber": "0x10", "transactionHash": "0xin", "logIndex": "0x0"}}
			} else {
				result = []map[string]any{
					{"address": "0xToken", "topics": []string{TransferTopic, topicAddr(subject), topicAddr("0x3333333333333333333333333333333333333333")}, "data": "0x01", "blockNumber": "0x20", "transactionHash": "0xout", "logIndex": "0x1"},
					{"address": "0xNFT", "topics": []string{TransferTopic, topicAddr(subject), topicAddr("0x3333333333333333333333333333333333333333"), "0x01"}, "data": "0x", "blockNumber": "0x20", "transactionHash": "0xnft", "logIndex": "0x2"},
				}
			}
		case "eth_call":
			result = "0x0000000000000000000000000000000000000000000000000000000000000006"
		case "eth_getBlockByNumber":
			if strings.Contains(string(req.Params), "0x10") {
				result = map[string]string{"timestamp": "0x64"}
			} else {
				result = map[string]string{"timestamp": "0xc8"}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	defer srv.Close()
	p := New(Config{RPCURL: srv.URL})
	f, err := p.FundFlow(context.Background(), t.Address{Chain: t.ChainEthereum, Address: subject}, t.FlowQuery{})
	if err != nil {
		tb.Fatal(err)
	}
	if len(f.Edges) != 2 {
		tb.Fatalf("NFT transfers must be skipped: %+v", f.Edges)
	}
	in, out := f.Edges[0], f.Edges[1]
	if in.Amount != "1.5" || *in.Timestamp != 100 || in.To != subject || out.Amount != "0.000001" || out.Asset != "0xtoken" {
		tb.Fatalf("%+v %+v", in, out)
	}
}
