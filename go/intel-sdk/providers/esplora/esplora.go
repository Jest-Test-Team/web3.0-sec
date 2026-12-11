// Package esplora derives Bitcoin fund flows from an Esplora-compatible REST API
// (self-hosted electrs/esplora, or public instances such as blockstream.info/api).
package esplora

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"strings"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel/httpx"
)

// Provider implements fund flow for Bitcoin.
type Provider struct {
	intel.Unimplemented
	c *httpx.Client
}

// New returns a provider; baseURL is e.g. "https://blockstream.info/api".
func New(baseURL string, hc *http.Client) *Provider {
	return &Provider{c: &httpx.Client{Provider: "esplora", BaseURL: strings.TrimRight(baseURL, "/"), HTTP: hc,
		ParseError: func(b []byte) (string, string) { return "esplora_error", strings.TrimSpace(string(b)) }}}
}

func (p *Provider) Name() string { return "esplora" }

func (p *Provider) Supports(op intel.Op, c t.Chain) bool {
	return op == intel.OpFundFlow && c == t.ChainBitcoin
}

type out struct {
	Address string `json:"scriptpubkey_address"`
	Value   int64  `json:"value"`
}

type tx struct {
	TxID string `json:"txid"`
	Vin  []struct {
		Prevout *out `json:"prevout"`
	} `json:"vin"`
	Vout   []out `json:"vout"`
	Status struct {
		Confirmed bool  `json:"confirmed"`
		BlockTime int64 `json:"block_time"`
	} `json:"status"`
}

// SatsToBTC renders satoshis as a BTC decimal string.
func SatsToBTC(sats int64) string {
	r := new(big.Rat).SetFrac(big.NewInt(sats), big.NewInt(100_000_000))
	s := r.FloatString(8)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	return s
}

// FundFlow models each transaction as edges: when the subject spends, one edge to every other
// output (change back to the subject is excluded); when it receives, one edge per output paid to
// it, attributed to the transaction's first input address (Bitcoin has no per-output sender).
func (p *Provider) FundFlow(ctx context.Context, a t.Address, q t.FlowQuery) (*t.FundFlow, error) {
	r, err := p.c.Do(ctx, http.MethodGet, "/address/"+url.PathEscape(a.Address)+"/txs", nil, nil)
	if err != nil {
		return nil, err
	}
	var txs []tx
	if err := json.Unmarshal(r.Body, &txs); err != nil {
		return nil, err
	}
	sum := r.SHA256
	res := &t.FundFlow{Subject: a, Edges: []t.FlowEdge{}, Provenance: t.SourceProvenance{Provider: "esplora", Method: "GET /address/{a}/txs", RetrievedAt: intel.Timestamp(), ResponseSHA256: &sum}}
	for _, x := range txs {
		var ts *int64
		if x.Status.Confirmed {
			v := x.Status.BlockTime
			ts = &v
			if q.FromTS != nil && v < *q.FromTS || q.ToTS != nil && v > *q.ToTS {
				continue
			}
		}
		spends, firstIn := false, ""
		for _, in := range x.Vin {
			if in.Prevout == nil {
				continue
			}
			if firstIn == "" {
				firstIn = in.Prevout.Address
			}
			if in.Prevout.Address == a.Address {
				spends = true
			}
		}
		h := x.TxID
		for _, o := range x.Vout {
			switch {
			case spends && o.Address != a.Address && o.Address != "":
				res.Edges = append(res.Edges, t.FlowEdge{From: a.Address, To: o.Address, Asset: "BTC", Amount: SatsToBTC(o.Value), TxHash: &h, Timestamp: ts, Hop: 1})
			case !spends && o.Address == a.Address:
				from := firstIn
				if from == "" {
					from = "coinbase"
				}
				res.Edges = append(res.Edges, t.FlowEdge{From: from, To: a.Address, Asset: "BTC", Amount: SatsToBTC(o.Value), TxHash: &h, Timestamp: ts, Hop: 1})
			}
		}
		if q.Limit != nil && len(res.Edges) >= int(*q.Limit) {
			res.Edges = res.Edges[:*q.Limit]
			break
		}
	}
	return res, nil
}
