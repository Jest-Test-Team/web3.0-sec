//go:build integration

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/evidence"
)

// E1 + N1 against anvil: collect a transfer with intel claims, sign, verify with an RPC anchor.
func TestCollectWithIntelOnAnvil(t *testing.T) {
	url := os.Getenv("CEG_EVM_RPC_URL")
	if url == "" {
		url = "http://127.0.0.1:8545"
	}
	ctx := context.Background()
	rpc := evidence.NewRPC(url)
	var accts []string
	if err := rpc.Call(ctx, "eth_accounts", nil, &accts); err != nil {
		t.Skip("anvil not reachable:", err)
	}
	var tx string
	if err := rpc.Call(ctx, "eth_sendTransaction", []any{map[string]string{"from": accts[0], "to": accts[1], "value": "0x99"}}, &tx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		var r map[string]any
		if rpc.Call(ctx, "eth_getTransactionReceipt", []any{tx}, &r) == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Setenv("CEG_INTEL_PROVIDERS", "mock")
	dir := t.TempDir()
	key := filepath.Join(dir, "k.json")
	bundle := filepath.Join(dir, "b.json")
	if code, _, e := ceg(t, "evidence", "keygen", "-o", key); code != 0 {
		t.Fatal(e)
	}
	if code, _, e := ceg(t, "evidence", "collect", "-rpc", url, "-tx", tx, "-account", accts[1], "-with-intel", "-case-id", "IT", "-title", "anvil", "-key", key, "-o", bundle); code != 0 {
		t.Fatal(e)
	}
	code, out, e := ceg(t, "evidence", "verify", bundle, "-anchor-rpc", url, "-trust-key", filepath.Join(dir, "k.pub.json"), "-require-anchor", "-require-signature")
	if code != 0 {
		t.Fatalf("%s\n%s", out, e)
	}
	if !strings.Contains(out, "observed claim 'risk_score'") {
		t.Fatalf("intel claim missing:\n%s", out)
	}
}
