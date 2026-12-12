//go:build integration

package intent

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

func TestAnvilProxyAndSimulation(t *testing.T) {
	if os.Getenv("CEG_IT") != "1" {
		t.Skip("set CEG_IT=1 with anvil running")
	}
	url := os.Getenv("CEG_ANVIL_URL")
	if url == "" {
		url = "http://127.0.0.1:8545"
	}
	ctx := context.Background()
	rpc := NewRPC(url)
	v := verifier(t)
	proxy, impl := "0x00000000000000000000000000000000c0ffee11", "0x00000000000000000000000000000000c0ffee12"
	var ignore json.RawMessage
	for _, c := range [][]any{
		{"anvil_setCode", proxy, "0x363d3d373d3d3d363d7f"},
		{"anvil_setCode", impl, "0x600160005260206000f3"},
		{"anvil_setStorageAt", proxy, "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc", "0x00000000000000000000000000000000000000000000000000000000c0ffee12"},
	} {
		if err := rpc.Call(ctx, c[0].(string), c[1:], &ignore); err != nil {
			t.Fatal(err)
		}
	}
	r, err := v.ResolveProxy(ctx, rpc, proxy, "latest")
	if err != nil {
		t.Fatal(err)
	}
	if r.Implementation != impl || r.Chain[0].Kind != "eip1967" {
		t.Fatalf("resolution %+v", r)
	}
	// A native transfer from anvil account 0, verified end to end with simulation.
	from := "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
	to := "0x00000000000000000000000000000000c0ffee13"
	req := Request{
		Intent:  Intent{Action: "transfer", Token: "native", Amount: "0.5", Recipient: to, From: from},
		Payload: json.RawMessage(`{"tx":{"from":"` + from + `","to":"` + to + `","value":"500000000000000000"}}`),
	}
	vd, err := v.VerifyOnline(ctx, rpc, req)
	if err != nil {
		t.Fatal(err)
	}
	if vd.Decision != Approved || vd.Simulation == nil || !vd.Simulation.Success {
		t.Fatalf("verdict %+v", vd)
	}
}
