// Quickstart: screen an address with the offline mock provider plus the OFAC list, under a
// 100-credit budget. Run: go run ./examples/quickstart
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/mock"
)

func main() {
	m := mock.New()
	client := intel.New(
		[]intel.Provider{m},
		intel.WithGuard(intel.NewGuard(intel.GuardConfig{Budget: 100, DefaultCost: 5, CacheTTL: time.Minute})),
	)
	ctx := context.Background()
	for _, tag := range []string{"phishing-drainer", "exchange-hot", "sanctioned-entity"} {
		e := m.Find(tag)
		a := t.Address{Chain: e.Chain, Address: e.Address}
		risk, err := client.RiskScore(ctx, a)
		if err != nil {
			log.Fatal(err)
		}
		flow, err := client.FundFlow(ctx, a, t.FlowQuery{})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%-18s level=%-7s score=%5.1f sanctioned=%-5v direct_flows=%d\n", tag, risk.Level, risk.Score, risk.Sanctioned, len(flow.Edges))
	}
	u := client.Guard().Usage()
	fmt.Printf("credits spent %d/%d, upstream calls %d\n", u.Spent, u.Budget, u.Calls)
}
