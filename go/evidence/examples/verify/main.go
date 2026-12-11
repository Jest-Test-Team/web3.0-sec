// Command verify collects a transaction from an EVM node into a sealed bundle and verifies it
// against an anchor agreed by the given RPC endpoints.
//
//	go run ./examples/verify -rpc http://127.0.0.1:8545 -tx 0x...
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/Jest-Test-Team/web3.0-sec/go/evidence"
)

func main() {
	rpcURL := flag.String("rpc", "http://127.0.0.1:8545", "EVM JSON-RPC URL")
	tx := flag.String("tx", "", "transaction hash")
	flag.Parse()
	if *tx == "" {
		log.Fatal("-tx is required")
	}
	ctx := context.Background()
	eng, err := evidence.New(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer eng.Close(ctx)
	rpc := evidence.NewRPC(*rpcURL)
	in, err := evidence.Collect(ctx, rpc, evidence.CollectRequest{Case: evidence.Case{CaseID: "EXAMPLE-1", Title: "Example"}, Actor: "example", Txs: []string{*tx}})
	if err != nil {
		log.Fatal(err)
	}
	bundle, err := eng.Build(ctx, in)
	if err != nil {
		log.Fatal(err)
	}
	var hdr struct {
		Number string `json:"number"`
	}
	_ = json.Unmarshal(in.Blocks[0].Block, &hdr)
	n, _ := strconv.ParseUint(strings.TrimPrefix(hdr.Number, "0x"), 16, 64)
	anchor, err := evidence.AnchorFrom(ctx, []*evidence.RPC{rpc}, in.Blocks[0].ChainID, n)
	if err != nil {
		log.Fatal(err)
	}
	report, err := eng.Verify(ctx, evidence.VerifyInput{Bundle: bundle, Anchors: []evidence.Anchor{anchor}, RequireAnchor: true})
	if err != nil {
		log.Fatal(err)
	}
	for _, c := range report.Checks {
		fmt.Printf("%-4s %-18s %s\n", strings.ToUpper(c.Status), c.Check, c.Detail)
	}
	fmt.Printf("valid=%v anchored=%v\n", report.Valid, report.Anchored)
}
