//go:build integration

package collector_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/evm"
)

// Against anvil (make infra-up): a native transfer shows up as a balance change, and a
// snapshot/revert that replaces mined blocks is reported as chain.reorg.
func TestAnvilBalanceAndReorg(t *testing.T) {
	url := os.Getenv("CEG_EVM_RPC_URL")
	if url == "" {
		url = "http://127.0.0.1:8545"
	}
	ctx := context.Background()
	rpc := &evm.RPC{URL: url}
	var accts []string
	if err := rpc.Call(ctx, &accts, "eth_accounts"); err != nil {
		t.Skip("anvil not reachable:", err)
	}
	// Stop interval mining so the test controls blocks.
	if err := rpc.Call(ctx, nil, "evm_setAutomine", false); err != nil {
		t.Fatal(err)
	}
	if err := rpc.Call(ctx, nil, "evm_setIntervalMining", 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = rpc.Call(context.Background(), nil, "evm_setAutomine", true)
		_ = rpc.Call(context.Background(), nil, "evm_setIntervalMining", 1)
	})
	watched := accts[9]
	src := &collector.EVMSource{RPC: rpc, Watch: []collector.Watch{{Address: watched}}}
	c := &collector.Collector{Sources: []collector.Source{src}, Sink: &collector.MemorySink{}}
	if _, err := c.Once(ctx); err != nil { // initial balance
		t.Fatal(err)
	}
	var snap string
	if err := rpc.Call(ctx, &snap, "evm_snapshot"); err != nil {
		t.Fatal(err)
	}
	var tx string
	if err := rpc.Call(ctx, &tx, "eth_sendTransaction", map[string]string{"from": accts[0], "to": watched, "value": "0xde0b6b3a7640000"}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := rpc.Call(ctx, nil, "evm_mine"); err != nil {
			t.Fatal(err)
		}
	}
	evs, err := c.Once(ctx)
	if err != nil {
		t.Fatal(err)
	}
	k := byKind(evs)
	if len(k[collector.KindBalance]) != 1 {
		t.Fatalf("balance change not seen: %v", evs)
	}
	b, _ := collector.Payload[collector.Balance](k[collector.KindBalance][0])
	if b.Delta != "1" {
		t.Fatalf("delta %+v", b)
	}
	var ok bool
	if err := rpc.Call(ctx, &ok, "evm_revert", snap); err != nil || !ok {
		t.Fatal("revert failed", err)
	}
	time.Sleep(1100 * time.Millisecond) // new blocks get a different timestamp, hence different hashes
	for range 4 {
		if err := rpc.Call(ctx, nil, "evm_mine"); err != nil {
			t.Fatal(err)
		}
	}
	evs, err = c.Once(ctx)
	if err != nil {
		t.Fatal(err)
	}
	k = byKind(evs)
	if len(k[collector.KindReorg]) != 1 {
		t.Fatalf("reorg not detected: %v", evs)
	}
	r, _ := collector.Payload[collector.Reorg](k[collector.KindReorg][0])
	if r.Depth < 3 {
		t.Fatalf("reorg %+v", r)
	}
	// The transfer was reverted, so the balance went back down.
	b, _ = collector.Payload[collector.Balance](k[collector.KindBalance][0])
	if b.Delta != "-1" {
		t.Fatalf("balance after reorg %+v", b)
	}
}
