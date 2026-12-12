package collector_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	t2 "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/mock"
)

// relabel wraps the mock provider and lets a test change an address's labels.
type relabel struct {
	*mock.Provider
	extra []t2.Label
}

func (r *relabel) Labels(ctx context.Context, a t2.Address) (*t2.AddressLabels, error) {
	l, err := r.Provider.Labels(ctx, a)
	if err != nil {
		return nil, err
	}
	cp := *l
	cp.Labels = append(append([]t2.Label(nil), l.Labels...), r.extra...)
	return &cp, nil
}

func TestIntelSourceEmitsOnChange(t *testing.T) {
	p := &relabel{Provider: mock.New()}
	burner := p.Find("burner-wallet")
	src := &collector.IntelSource{
		Client: intel.New([]intel.Provider{p}),
		Watch:  []collector.Watch{{Chain: burner.Chain, Address: burner.Address, Tags: []string{"counterparty"}}},
		Ops:    []intel.Op{intel.OpRiskScore, intel.OpLabels, intel.OpSanctions, intel.OpFundFlow},
	}
	c := &collector.Collector{Sources: []collector.Source{src}, Sink: &collector.MemorySink{}}
	first, err := c.Once(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	k := byKind(first)
	if len(k[collector.KindIntelRisk]) != 1 || len(k[collector.KindIntelLabels]) != 1 || len(k[collector.KindIntelSanctions]) != 1 {
		t.Fatalf("first poll: %v", k)
	}
	if len(k[collector.KindTransfer]) == 0 {
		t.Fatal("no fund-flow transfers")
	}
	for _, e := range first {
		if err := e.Validate(); err != nil {
			t.Fatal(err)
		}
		if e.Provenance == nil || e.Provenance.Provider != "mock" || e.Tags[0] != "counterparty" {
			t.Fatalf("envelope %+v", e)
		}
	}
	lab, _ := collector.Payload[collector.IntelLabels](k[collector.KindIntelLabels][0])
	if !lab.Initial {
		t.Fatal("first label event should be initial")
	}
	if again, _ := c.Once(context.Background()); len(again) != 0 {
		t.Fatalf("unchanged poll emitted %d", len(again))
	}
	p.extra = []t2.Label{{Name: "Drainer kit", Category: "phishing"}}
	changed, err := c.Once(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	k = byKind(changed)
	if len(k[collector.KindIntelLabels]) != 1 || len(changed) != 1 {
		t.Fatalf("after relabel: %v", changed)
	}
	lab, _ = collector.Payload[collector.IntelLabels](k[collector.KindIntelLabels][0])
	if lab.Initial || len(lab.Added) != 1 || lab.Added[0].Category != "phishing" || len(lab.Removed) != 0 {
		t.Fatalf("labels %+v", lab)
	}
}

func TestIntelSourceStopsAtBudget(t *testing.T) {
	m := mock.New()
	e := m.Find("clean-merchant")
	g := intel.NewGuard(intel.GuardConfig{Budget: 2, DefaultCost: 1})
	src := &collector.IntelSource{Client: intel.New([]intel.Provider{m}, intel.WithGuard(g)),
		Watch: []collector.Watch{{Chain: e.Chain, Address: e.Address}, {Chain: e.Chain, Address: e.Address}}}
	c := &collector.Collector{Sources: []collector.Source{src}, Sink: &collector.MemorySink{}}
	evs, err := c.Once(context.Background())
	if err == nil || len(evs) != 2 {
		t.Fatalf("want budget error after 2 events, got %d %v", len(evs), err)
	}
	if u := g.Usage(); u.Spent > 2 {
		t.Fatalf("overspent %+v", u)
	}
}

func TestStatePersistsAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	m := mock.New()
	e := m.Find("mixer-pool")
	mk := func() *collector.Collector {
		st, err := collector.LoadState(path, 0)
		if err != nil {
			t.Fatal(err)
		}
		return &collector.Collector{Sources: []collector.Source{&collector.IntelSource{Client: intel.New([]intel.Provider{m}),
			Watch: []collector.Watch{{Chain: e.Chain, Address: e.Address}}}}, Sink: &collector.MemorySink{}, State: st, StatePath: path}
	}
	if evs, err := mk().Once(context.Background()); err != nil || len(evs) != 3 {
		t.Fatalf("first run %d %v", len(evs), err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file %v %v", fi, err)
	}
	if evs, _ := mk().Once(context.Background()); len(evs) != 0 {
		t.Fatalf("restart re-emitted %d", len(evs))
	}
}

func TestEventValidateRejects(t *testing.T) {
	ev, _ := collector.NewEvent(collector.KindTransfer, "x", collector.Now(), "k", map[string]string{"from": "a", "to": "b", "asset": "ETH"})
	if ev.Validate() == nil {
		t.Fatal("missing amount accepted")
	}
	ev, _ = collector.NewEvent(collector.KindTransfer, "x", collector.Now(), "k", map[string]string{"from": "a", "to": "b", "asset": "ETH", "amount": "1", "junk": "x"})
	if ev.Validate() == nil {
		t.Fatal("unknown field accepted")
	}
	ev.Kind = "nope"
	if ev.Validate() == nil {
		t.Fatal("unknown kind accepted")
	}
	a, _ := collector.NewEvent(collector.KindBlock, "s", collector.Now(), "k", collector.Block{Hash: "0x1"})
	b, _ := collector.NewEvent(collector.KindBlock, "s", collector.Now(), "k", collector.Block{Hash: "0x2"})
	if a.ID != b.ID || len(a.ID) != 32 {
		t.Fatal("IDs should depend only on source, kind and key")
	}
}
