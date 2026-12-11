package mock

import (
	"context"
	"testing"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
)

func addr(p *Provider, tag string) t.Address {
	e := p.Find(tag)
	return t.Address{Chain: e.Chain, Address: e.Address}
}

func TestDatasetIntegrity(t2 *testing.T) {
	p := New()
	seen := map[string]bool{}
	for _, e := range p.Dataset().Entities {
		if seen[e.Address] {
			t2.Fatalf("duplicate address %s", e.Address)
		}
		seen[e.Address] = true
	}
	for _, f := range p.Dataset().Flows {
		if !seen[f.From] || !seen[f.To] {
			t2.Fatalf("flow references unknown address: %+v", f)
		}
	}
}

func TestProviderThroughClient(t2 *testing.T) {
	p := New()
	c := intel.New([]intel.Provider{p}, intel.WithGuard(intel.NewGuard(intel.GuardConfig{DefaultCost: 5, Budget: 1000})))
	ctx := intel.WithRequestID(context.Background(), "rid-1")

	r, err := c.RiskScore(ctx, addr(p, "sanctioned-entity"))
	if err != nil || r.Level != t.RiskSevere || !r.Sanctioned || *r.Provenance.RequestID != "rid-1" {
		t2.Fatalf("%+v %v", r, err)
	}
	s, _ := c.Sanctions(ctx, addr(p, "sanctioned-entity"))
	if !s.Sanctioned || len(s.Hits) != 1 {
		t2.Fatalf("%+v", s)
	}
	clean, _ := c.RiskScore(ctx, t.Address{Chain: "ethereum", Address: "0x0000000000000000000000000000000000000001"})
	if clean.Level != t.RiskNone {
		t2.Fatalf("%+v", clean)
	}
	b, _ := c.Behavior(ctx, addr(p, "phishing-drainer"))
	if len(b.Patterns) != 2 {
		t2.Fatalf("%+v", b)
	}
	if _, err := c.RiskScore(ctx, t.Address{Chain: "solana", Address: "x"}); err == nil {
		t2.Fatal("expected unsupported chain error")
	}
}

func TestFundFlowDepth(t2 *testing.T) {
	p := New()
	ctx := context.Background()
	one, _ := p.FundFlow(ctx, addr(p, "phishing-drainer"), t.FlowQuery{})
	if len(one.Edges) != 4 { // 3 victims in, 1 out
		t2.Fatalf("depth1 edges = %d", len(one.Edges))
	}
	d := uint32(3)
	three, _ := p.FundFlow(ctx, addr(p, "phishing-drainer"), t.FlowQuery{Depth: &d})
	if len(three.Edges) <= len(one.Edges) {
		t2.Fatalf("depth3 edges = %d", len(three.Edges))
	}
	maxHop := uint32(0)
	for _, e := range three.Edges {
		if e.Hop > maxHop {
			maxHop = e.Hop
		}
	}
	if maxHop != 3 {
		t2.Fatalf("max hop %d", maxHop)
	}
}
