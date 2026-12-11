// Package bcs is an UNOFFICIAL client for the BlockChain Security (BCS) Intelligence API,
// written from its public documentation (https://docs.blockchainsecurity.asia) and OpenAPI spec.
// It is not affiliated with, endorsed by or supported by BCS. Requires your own API key.
package bcs

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel/httpx"
)

// DefaultBaseURL is the public API endpoint.
const DefaultBaseURL = "https://api.blockchainsecurity.asia"

// Config configures the provider.
type Config struct {
	APIKey  string
	BaseURL string
	HTTP    *http.Client
}

// Provider implements intel.Provider over the BCS API.
type Provider struct {
	c *httpx.Client
}

// New returns a BCS provider.
func New(cfg Config) (*Provider, error) {
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("bcs: API key required")
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	return &Provider{c: &httpx.Client{
		Provider: "bcs",
		BaseURL:  strings.TrimRight(cfg.BaseURL, "/"),
		HTTP:     cfg.HTTP,
		Headers:  map[string]string{"X-API-Key": cfg.APIKey},
	}}, nil
}

func (p *Provider) Name() string { return "bcs" }

// Supports reflects the documented chain coverage: behaviour/graph analysis is Ethereum and Tron only.
func (p *Provider) Supports(op intel.Op, c t.Chain) bool {
	switch op {
	case intel.OpBehavior:
		return c == t.ChainEthereum || c == t.ChainTron
	default:
		return c == t.ChainEthereum || c == t.ChainTron || c == t.ChainBitcoin
	}
}

func (p *Provider) prov(method string, r *httpx.Response, m httpx.Meta) t.SourceProvenance {
	pr := t.SourceProvenance{Provider: "bcs", Method: method, RetrievedAt: intel.Timestamp(), CreditCost: m.CreditCost, CreditRemaining: m.CreditRemaining}
	if m.RequestID != "" {
		rid := m.RequestID
		pr.RequestID = &rid
	}
	sum := r.SHA256
	pr.ResponseSHA256 = &sum
	return pr
}

type riskResult struct {
	Address    string   `json:"address"`
	Chain      string   `json:"chain"`
	RiskLevel  string   `json:"risk_level"`
	Score      *float64 `json:"score"`
	Categories []string `json:"categories"`
	Reasons    []string `json:"reasons"`
}

type riskData struct {
	ScreenedAt  string       `json:"screened_at"`
	RuleVersion string       `json:"rule_version"`
	Results     []riskResult `json:"results"`
}

func (p *Provider) riskScore(ctx context.Context, a t.Address) (*riskResult, *riskData, t.SourceProvenance, error) {
	r, err := p.c.Do(ctx, http.MethodPost, "/v1/address/risk-score", nil, map[string]any{"blockchain": string(a.Chain), "address": a.Address, "detail": "full"})
	if err != nil {
		return nil, nil, t.SourceProvenance{}, err
	}
	env, err := httpx.Decode[riskData](r)
	if err != nil {
		return nil, nil, t.SourceProvenance{}, err
	}
	if len(env.Data.Results) == 0 {
		return nil, nil, t.SourceProvenance{}, &intel.ProviderError{Provider: "bcs", Code: "empty_result", RequestID: env.Meta.RequestID}
	}
	return &env.Data.Results[0], &env.Data, p.prov("POST /v1/address/risk-score", r, env.Meta), nil
}

// levelFromBCS maps the documented bands: low 0-30, moderate 31-70, high 71-90, severe 91-100.
func levelFromBCS(level string) (t.RiskLevel, float64) {
	switch level {
	case "severe":
		return t.RiskSevere, 95
	case "high":
		return t.RiskHigh, 80
	case "moderate", "medium":
		return t.RiskMedium, 50
	case "low":
		return t.RiskLow, 15
	}
	return t.RiskNone, 0
}

func ownCategories(cats []string) (own []string, exposure []string) {
	for _, c := range cats {
		if strings.HasPrefix(c, "exposure:") {
			exposure = append(exposure, strings.TrimPrefix(c, "exposure:"))
		} else {
			own = append(own, c)
		}
	}
	return
}

func (p *Provider) RiskScore(ctx context.Context, a t.Address) (*t.RiskAssessment, error) {
	res, data, pr, err := p.riskScore(ctx, a)
	if err != nil {
		return nil, err
	}
	level, mid := levelFromBCS(res.RiskLevel)
	score := mid
	if res.Score != nil {
		score = *res.Score
	}
	own, _ := ownCategories(res.Categories)
	labels := make([]t.Label, 0, len(own))
	sanctioned := res.RiskLevel == "severe" // documented: severe means the address itself is listed
	ver := data.RuleVersion
	for _, c := range own {
		labels = append(labels, t.Label{Name: c, Category: c, Version: &ver})
		if c == "sanctions" {
			sanctioned = true
		}
	}
	return &t.RiskAssessment{Subject: a, Score: score, Level: level, Labels: labels, Sanctioned: sanctioned, Provenance: pr}, nil
}

func (p *Provider) Labels(ctx context.Context, a t.Address) (*t.AddressLabels, error) {
	q := url.Values{"chain": {string(a.Chain)}, "address": {a.Address}}
	r, err := p.c.Do(ctx, http.MethodGet, "/v1/labels", q, nil)
	if err != nil {
		return nil, err
	}
	env, err := httpx.Decode[struct {
		Label struct {
			Confidence *float64 `json:"confidence"`
			EntityName *string  `json:"entity_name"`
			Labels     []string `json:"labels"`
		} `json:"label"`
	}](r)
	if err != nil {
		return nil, err
	}
	out := &t.AddressLabels{Subject: a, Labels: []t.Label{}, Confidence: env.Data.Label.Confidence, Provenance: p.prov("GET /v1/labels", r, env.Meta)}
	for _, l := range env.Data.Label.Labels {
		out.Labels = append(out.Labels, t.Label{Name: l, Category: categoryOf(l), Entity: env.Data.Label.EntityName})
	}
	return out, nil
}

func categoryOf(label string) string {
	for _, pre := range []string{"exchange", "mixer", "sanction", "phishing", "gambling", "defi", "bridge"} {
		if strings.HasPrefix(label, pre) {
			return pre
		}
	}
	return label
}

// Sanctions is derived from the risk-score endpoint; the API has no dedicated screening endpoint.
func (p *Provider) Sanctions(ctx context.Context, a t.Address) (*t.SanctionsScreening, error) {
	res, data, pr, err := p.riskScore(ctx, a)
	if err != nil {
		return nil, err
	}
	pr.Method = "POST /v1/address/risk-score (sanctions)"
	out := &t.SanctionsScreening{Subject: a, Hits: []t.SanctionsHit{}, Provenance: pr}
	own, _ := ownCategories(res.Categories)
	listed := res.RiskLevel == "severe"
	for _, c := range own {
		if c == "sanctions" {
			listed = true
		}
	}
	if listed {
		out.Sanctioned = true
		ver := data.RuleVersion
		name := strings.Join(res.Reasons, "; ")
		out.Hits = append(out.Hits, t.SanctionsHit{List: "bcs:sanctions", EntryID: res.Address, Name: name, ListVersion: &ver})
	}
	return out, nil
}

type party struct {
	Address string `json:"address"`
}

type txRecord struct {
	From      party  `json:"from"`
	To        party  `json:"to"`
	Symbol    string `json:"symbol"`
	Value     string `json:"value"`
	TxHash    string `json:"tx_hash"`
	Timestamp int64  `json:"timestamp"`
	Success   *bool  `json:"success"`
}

// FundFlow returns direct (hop 1) transfers from POST /v1/transactions. Deeper traces would spend
// one credit-bearing call per address; compose them with the Credit Guard instead.
func (p *Provider) FundFlow(ctx context.Context, a t.Address, q t.FlowQuery) (*t.FundFlow, error) {
	body := map[string]any{"blockchain": string(a.Chain), "address": a.Address}
	if q.FromTS != nil {
		body["start_time"] = *q.FromTS
	}
	if q.ToTS != nil {
		body["end_time"] = *q.ToTS
	}
	if q.Limit != nil {
		body["limit"] = *q.Limit
	}
	r, err := p.c.Do(ctx, http.MethodPost, "/v1/transactions", nil, body)
	if err != nil {
		return nil, err
	}
	env, err := httpx.Decode[struct {
		Transactions []txRecord `json:"transactions"`
	}](r)
	if err != nil {
		return nil, err
	}
	out := &t.FundFlow{Subject: a, Edges: []t.FlowEdge{}, Provenance: p.prov("POST /v1/transactions", r, env.Meta)}
	for _, tx := range env.Data.Transactions {
		if tx.Success != nil && !*tx.Success {
			continue
		}
		ts, h := tx.Timestamp, tx.TxHash
		out.Edges = append(out.Edges, t.FlowEdge{From: tx.From.Address, To: tx.To.Address, Asset: tx.Symbol, Amount: tx.Value, TxHash: &h, Timestamp: &ts, Hop: 1})
	}
	return out, nil
}

func (p *Provider) Behavior(ctx context.Context, a t.Address) (*t.TxBehavior, error) {
	r, err := p.c.Do(ctx, http.MethodPost, "/v1/address/behavior", nil, map[string]any{"blockchain": string(a.Chain), "address": a.Address})
	if err != nil {
		return nil, err
	}
	env, err := httpx.Decode[struct {
		Dimensions struct {
			Behavior *struct {
				Behaviors []struct {
					Code         string `json:"code"`
					Severity     string `json:"severity"`
					EverDetected bool   `json:"ever_detected"`
					Occurrences  int    `json:"occurrence_count"`
				} `json:"behaviors"`
			} `json:"behavior"`
		} `json:"dimensions"`
	}](r)
	if err != nil {
		return nil, err
	}
	out := &t.TxBehavior{Subject: a, Patterns: []t.BehaviorPattern{}, Provenance: p.prov("POST /v1/address/behavior", r, env.Meta)}
	if b := env.Data.Dimensions.Behavior; b != nil {
		for _, x := range b.Behaviors {
			if !x.EverDetected {
				continue
			}
			lvl, _ := levelFromBCS(x.Severity)
			out.Patterns = append(out.Patterns, t.BehaviorPattern{Code: x.Code, Severity: lvl, Description: fmt.Sprintf("%s detected %d time(s)", x.Code, x.Occurrences)})
		}
	}
	return out, nil
}
