// Package trongrid derives Tron TRC-20 fund flows from the TronGrid v1 REST API.
package trongrid

import (
	"context"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel/httpx"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/evm"
)

// DefaultBaseURL is the public TronGrid endpoint.
const DefaultBaseURL = "https://api.trongrid.io"

// Provider implements TRC-20 fund flow for Tron.
type Provider struct {
	intel.Unimplemented
	c *httpx.Client
}

// New returns a provider. apiKey is optional (TRON-PRO-API-KEY raises rate limits).
func New(baseURL, apiKey string, hc *http.Client) *Provider {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	h := map[string]string{}
	if apiKey != "" {
		h["TRON-PRO-API-KEY"] = apiKey
	}
	return &Provider{c: &httpx.Client{Provider: "trongrid", BaseURL: strings.TrimRight(baseURL, "/"), HTTP: hc, Headers: h}}
}

func (p *Provider) Name() string { return "trongrid" }

func (p *Provider) Supports(op intel.Op, c t.Chain) bool {
	return op == intel.OpFundFlow && c == t.ChainTron
}

type trc20 struct {
	TxID      string `json:"transaction_id"`
	From      string `json:"from"`
	To        string `json:"to"`
	Value     string `json:"value"`
	BlockTS   int64  `json:"block_timestamp"` // milliseconds
	TokenInfo struct {
		Symbol   string `json:"symbol"`
		Address  string `json:"address"`
		Decimals int    `json:"decimals"`
	} `json:"token_info"`
}

func (p *Provider) FundFlow(ctx context.Context, a t.Address, q t.FlowQuery) (*t.FundFlow, error) {
	v := url.Values{"limit": {"200"}, "only_confirmed": {"true"}}
	if q.Limit != nil {
		v.Set("limit", strconv.Itoa(int(*q.Limit)))
	}
	if q.FromTS != nil {
		v.Set("min_timestamp", strconv.FormatInt(*q.FromTS*1000, 10))
	}
	if q.ToTS != nil {
		v.Set("max_timestamp", strconv.FormatInt(*q.ToTS*1000, 10))
	}
	r, err := p.c.Do(ctx, http.MethodGet, "/v1/accounts/"+url.PathEscape(a.Address)+"/transactions/trc20", v, nil)
	if err != nil {
		return nil, err
	}
	env, err := httpx.Decode[[]trc20](r)
	if err != nil {
		return nil, err
	}
	sum := r.SHA256
	out := &t.FundFlow{Subject: a, Edges: []t.FlowEdge{}, Provenance: t.SourceProvenance{Provider: "trongrid", Method: "GET /v1/accounts/{a}/transactions/trc20", RetrievedAt: intel.Timestamp(), ResponseSHA256: &sum}}
	for _, x := range env.Data {
		raw, ok := new(big.Int).SetString(x.Value, 10)
		if !ok {
			continue
		}
		ts, h := x.BlockTS/1000, x.TxID
		asset := x.TokenInfo.Symbol
		if asset == "" {
			asset = x.TokenInfo.Address
		}
		out.Edges = append(out.Edges, t.FlowEdge{From: x.From, To: x.To, Asset: asset, Amount: evm.FormatUnits(raw, x.TokenInfo.Decimals), TxHash: &h, Timestamp: &ts, Hop: 1})
	}
	return out, nil
}
