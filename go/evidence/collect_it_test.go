//go:build integration

package evidence

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// Requires anvil (make infra-up). Collects a fresh transfer and verifies it against an anchor
// fetched from the same node.
func TestCollectFromAnvil(t *testing.T) {
	ctx := context.Background()
	url := os.Getenv("CEG_EVM_RPC_URL")
	if url == "" {
		url = "http://127.0.0.1:8545"
	}
	rpc := NewRPC(url)
	var accts []string
	if err := rpc.Call(ctx, "eth_accounts", nil, &accts); err != nil {
		t.Skip("anvil not reachable:", err)
	}
	var tx string
	if err := rpc.Call(ctx, "eth_sendTransaction", []any{map[string]string{"from": accts[0], "to": accts[1], "value": "0x10"}}, &tx); err != nil {
		t.Fatal(err)
	}
	var mined map[string]any
	for i := 0; i < 100 && mined == nil; i++ {
		if rpc.Call(ctx, "eth_getTransactionReceipt", []any{tx}, &mined) != nil {
			time.Sleep(100 * time.Millisecond)
		}
	}
	e, err := New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(ctx)
	in, err := Collect(ctx, rpc, CollectRequest{Case: Case{CaseID: "IT", Title: "anvil"}, Actor: "it", Txs: []string{tx}, Accounts: []string{accts[1]}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.Build(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	var hdr struct {
		Number string `json:"number"`
	}
	if err := json.Unmarshal(in.Blocks[0].Block, &hdr); err != nil {
		t.Fatal(err)
	}
	h, _ := parseQty(hdr.Number)
	anchor, err := AnchorFrom(ctx, []*RPC{rpc, NewRPC(url)}, 31337, h)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Verify(ctx, VerifyInput{Bundle: b, Anchors: []Anchor{anchor}, RequireAnchor: true})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Valid || !r.Anchored {
		t.Fatalf("%+v", r.Failures())
	}
}
