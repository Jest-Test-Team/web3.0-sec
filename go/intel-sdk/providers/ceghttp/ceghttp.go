// Package ceghttp is a provider that calls any server implementing the ChainEvidence Guard
// Intelligence API (the mock server or the intelligence gateway).
package ceghttp

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel/httpx"
)

// Provider calls a remote Intelligence API.
type Provider struct {
	c *httpx.Client
}

// New returns a provider for baseURL; apiKey may be empty.
func New(baseURL, apiKey string, hc *http.Client) *Provider {
	h := map[string]string{}
	if apiKey != "" {
		h["X-API-Key"] = apiKey
	}
	return &Provider{c: &httpx.Client{Provider: "ceghttp", BaseURL: strings.TrimRight(baseURL, "/"), HTTP: hc, Headers: h}}
}

func (p *Provider) Name() string { return "ceghttp" }

// Supports returns true; the remote server answers 422 for unsupported combinations.
func (p *Provider) Supports(intel.Op, t.Chain) bool { return true }

func get[T any](ctx context.Context, p *Provider, a t.Address, op string, q url.Values) (*T, error) {
	r, err := p.c.Do(ctx, http.MethodGet, "/v1/addresses/"+url.PathEscape(string(a.Chain))+"/"+url.PathEscape(a.Address)+"/"+op, q, nil)
	if err != nil {
		if pe, ok := err.(*intel.ProviderError); ok && pe.Status == 422 {
			return nil, intel.ErrUnsupported
		}
		return nil, err
	}
	env, err := httpx.Decode[T](r)
	if err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func (p *Provider) RiskScore(ctx context.Context, a t.Address) (*t.RiskAssessment, error) {
	return get[t.RiskAssessment](ctx, p, a, "risk", nil)
}
func (p *Provider) Labels(ctx context.Context, a t.Address) (*t.AddressLabels, error) {
	return get[t.AddressLabels](ctx, p, a, "labels", nil)
}
func (p *Provider) Sanctions(ctx context.Context, a t.Address) (*t.SanctionsScreening, error) {
	return get[t.SanctionsScreening](ctx, p, a, "sanctions", nil)
}
func (p *Provider) Behavior(ctx context.Context, a t.Address) (*t.TxBehavior, error) {
	return get[t.TxBehavior](ctx, p, a, "behavior", nil)
}
func (p *Provider) FundFlow(ctx context.Context, a t.Address, q t.FlowQuery) (*t.FundFlow, error) {
	v := url.Values{}
	if q.FromTS != nil {
		v.Set("from_ts", strconv.FormatInt(*q.FromTS, 10))
	}
	if q.ToTS != nil {
		v.Set("to_ts", strconv.FormatInt(*q.ToTS, 10))
	}
	if q.Depth != nil {
		v.Set("depth", strconv.Itoa(int(*q.Depth)))
	}
	if q.Limit != nil {
		v.Set("limit", strconv.Itoa(int(*q.Limit)))
	}
	return get[t.FundFlow](ctx, p, a, "fund-flow", v)
}
