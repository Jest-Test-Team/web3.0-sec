//go:build integration

package evm

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
)

// Deploys init code that emits one ERC-20 Transfer(from, to, 1_500_000) log on anvil, then reads it back.
func TestAnvilTransferLog(tb *testing.T) {
	url := os.Getenv("CEG_ANVIL_URL")
	if url == "" {
		url = "http://127.0.0.1:8545"
	}
	p := New(Config{RPCURL: url, Lookback: 1000})
	ctx := context.Background()
	var accounts []string
	if err := p.RPC().Call(ctx, &accounts, "eth_accounts"); err != nil || len(accounts) == 0 {
		tb.Skipf("anvil not reachable: %v", err)
	}
	from := "000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	to := "000000000000000000000000bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	// PUSH32 amount PUSH1 0 MSTORE PUSH32 to PUSH32 from PUSH32 topic PUSH1 32 PUSH1 0 LOG3 STOP
	code := "0x7f" + strings.Repeat("0", 58) + "16e360" + "600052" + "7f" + to + "7f" + from + "7f" + strings.TrimPrefix(TransferTopic, "0x") + "60206000a300"
	var hash string
	if err := p.RPC().Call(ctx, &hash, "eth_sendTransaction", map[string]string{"from": accounts[0], "data": code}); err != nil {
		tb.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		f, err := p.FundFlow(ctx, t.Address{Chain: t.ChainEthereum, Address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, t.FlowQuery{})
		if err != nil {
			tb.Fatal(err)
		}
		for _, e := range f.Edges {
			if *e.TxHash == hash {
				if e.From != "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || e.Amount != "1500000" || e.Timestamp == nil {
					tb.Fatalf("%+v", e)
				}
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	tb.Fatal("transfer log not found")
}
