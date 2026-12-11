// Package mock is a deterministic, offline intelligence provider backed by a synthetic dataset.
// It needs no API key and is the default provider for tests, demos and the mock server.
package mock

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
)

//go:embed dataset.json
var datasetJSON []byte

// Entity is a synthetic address record.
type Entity struct {
	Tag        string              `json:"tag"`
	Chain      t.Chain             `json:"chain"`
	Address    string              `json:"address"`
	Score      float64             `json:"score"`
	Entity     *string             `json:"entity"`
	Labels     []t.Label           `json:"labels"`
	Sanctioned bool                `json:"sanctioned"`
	Behaviors  []t.BehaviorPattern `json:"behaviors"`
}

// Flow is a synthetic transfer.
type Flow struct {
	Chain     t.Chain `json:"chain"`
	From      string  `json:"from"`
	To        string  `json:"to"`
	Asset     string  `json:"asset"`
	Amount    string  `json:"amount"`
	Timestamp int64   `json:"timestamp"`
	TxHash    string  `json:"tx_hash"`
}

// Dataset is the full synthetic dataset.
type Dataset struct {
	Version     string   `json:"version"`
	Description string   `json:"description"`
	Entities    []Entity `json:"entities"`
	Flows       []Flow   `json:"flows"`
}

// LoadDataset parses the embedded dataset.
func LoadDataset() (*Dataset, error) {
	var d Dataset
	if err := json.Unmarshal(datasetJSON, &d); err != nil {
		return nil, fmt.Errorf("mock: dataset: %w", err)
	}
	return &d, nil
}

// DatasetJSON returns the raw embedded dataset.
func DatasetJSON() []byte { return datasetJSON }

// Provider serves the dataset. Unknown addresses are reported as clean.
type Provider struct {
	ds    *Dataset
	byKey map[string]*Entity
	// CreditCost is reported in provenance to exercise credit accounting (default 5).
	CreditCost uint64
	remaining  atomic.Int64
}

// New returns a mock provider over the embedded dataset.
func New() *Provider {
	ds, err := LoadDataset()
	if err != nil {
		panic(err) // embedded data is validated by tests
	}
	return NewWithDataset(ds)
}

// NewWithDataset returns a mock provider over ds.
func NewWithDataset(ds *Dataset) *Provider {
	p := &Provider{ds: ds, byKey: map[string]*Entity{}, CreditCost: 5}
	p.remaining.Store(1_000_000)
	for i := range ds.Entities {
		e := &ds.Entities[i]
		p.byKey[key(e.Chain, e.Address)] = e
	}
	return p
}

// Dataset returns the provider's dataset.
func (p *Provider) Dataset() *Dataset { return p.ds }

func key(c t.Chain, a string) string { return string(c) + "|" + strings.ToLower(a) }

func (p *Provider) Name() string { return "mock" }

func (p *Provider) Supports(op intel.Op, c t.Chain) bool {
	switch c {
	case t.ChainEthereum, t.ChainTron, t.ChainBitcoin:
		return true
	}
	return false
}

func (p *Provider) prov(ctx context.Context, method string) t.SourceProvenance {
	rid := intel.RequestID(ctx)
	cost := p.CreditCost
	left := p.remaining.Add(-int64(cost))
	if left < 0 {
		left = 0
	}
	rem := uint64(left)
	pr := t.SourceProvenance{Provider: "mock", Method: method, RetrievedAt: intel.Timestamp(), CreditCost: &cost, CreditRemaining: &rem}
	if rid != "" {
		pr.RequestID = &rid
	}
	return pr
}

func (p *Provider) labels(e *Entity) []t.Label {
	out := make([]t.Label, 0, len(e.Labels))
	ver := p.ds.Version
	for _, l := range e.Labels {
		l.Entity = e.Entity
		l.Version = &ver
		out = append(out, l)
	}
	return out
}

func (p *Provider) RiskScore(ctx context.Context, a t.Address) (*t.RiskAssessment, error) {
	r := &t.RiskAssessment{Subject: a, Labels: []t.Label{}, Level: t.RiskNone, Provenance: p.prov(ctx, "mock.risk_score")}
	if e := p.byKey[key(a.Chain, a.Address)]; e != nil {
		r.Score, r.Level, r.Labels, r.Sanctioned = e.Score, t.RiskLevelFromScore(e.Score), p.labels(e), e.Sanctioned
	}
	return r, nil
}

func (p *Provider) Labels(ctx context.Context, a t.Address) (*t.AddressLabels, error) {
	r := &t.AddressLabels{Subject: a, Labels: []t.Label{}, Provenance: p.prov(ctx, "mock.labels")}
	if e := p.byKey[key(a.Chain, a.Address)]; e != nil {
		r.Labels = p.labels(e)
		c := 0.95
		r.Confidence = &c
	}
	return r, nil
}

func (p *Provider) Sanctions(ctx context.Context, a t.Address) (*t.SanctionsScreening, error) {
	r := &t.SanctionsScreening{Subject: a, Hits: []t.SanctionsHit{}, Provenance: p.prov(ctx, "mock.sanctions")}
	if e := p.byKey[key(a.Chain, a.Address)]; e != nil && e.Sanctioned {
		name := e.Tag
		if e.Entity != nil {
			name = *e.Entity
		}
		ver := p.ds.Version
		r.Sanctioned = true
		r.Hits = append(r.Hits, t.SanctionsHit{List: "MOCK-SDN", EntryID: e.Tag, Name: name, ListVersion: &ver})
	}
	return r, nil
}

// FundFlow walks the flow graph breadth-first in both directions up to q.Depth hops (default 1).
func (p *Provider) FundFlow(ctx context.Context, a t.Address, q t.FlowQuery) (*t.FundFlow, error) {
	depth := uint32(1)
	if q.Depth != nil && *q.Depth > 0 {
		depth = *q.Depth
	}
	limit := -1
	if q.Limit != nil {
		limit = int(*q.Limit)
	}
	r := &t.FundFlow{Subject: a, Edges: []t.FlowEdge{}, Provenance: p.prov(ctx, "mock.fund_flow")}
	seen := map[string]bool{strings.ToLower(a.Address): true}
	used := map[int]bool{}
	frontier := []string{strings.ToLower(a.Address)}
	for hop := uint32(1); hop <= depth && len(frontier) > 0; hop++ {
		var next []string
		for _, addr := range frontier {
			for i, f := range p.ds.Flows {
				if used[i] || f.Chain != a.Chain {
					continue
				}
				if q.FromTS != nil && f.Timestamp < *q.FromTS || q.ToTS != nil && f.Timestamp > *q.ToTS {
					continue
				}
				from, to := strings.ToLower(f.From), strings.ToLower(f.To)
				if from != addr && to != addr {
					continue
				}
				used[i] = true
				ts, h := f.Timestamp, f.TxHash
				r.Edges = append(r.Edges, t.FlowEdge{From: f.From, To: f.To, Asset: f.Asset, Amount: f.Amount, TxHash: &h, Timestamp: &ts, Hop: hop})
				if limit >= 0 && len(r.Edges) >= limit {
					return r, nil
				}
				for _, other := range []string{from, to} {
					if !seen[other] {
						seen[other] = true
						next = append(next, other)
					}
				}
			}
		}
		frontier = next
	}
	return r, nil
}

func (p *Provider) Behavior(ctx context.Context, a t.Address) (*t.TxBehavior, error) {
	r := &t.TxBehavior{Subject: a, Patterns: []t.BehaviorPattern{}, Provenance: p.prov(ctx, "mock.behavior")}
	if e := p.byKey[key(a.Chain, a.Address)]; e != nil && e.Behaviors != nil {
		r.Patterns = e.Behaviors
	}
	return r, nil
}

// Find returns the entity with the given tag, for tests and examples.
func (p *Provider) Find(tag string) *Entity {
	for i := range p.ds.Entities {
		if p.ds.Entities[i].Tag == tag {
			return &p.ds.Entities[i]
		}
	}
	return nil
}
