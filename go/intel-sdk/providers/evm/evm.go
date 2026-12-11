// Package evm derives fund flows directly from an EVM chain over JSON-RPC: ERC-20 Transfer logs
// to and from an address, with token decimals and block timestamps. No third-party API needed.
// Native-coin transfers are not visible in logs; use a trace-capable node or an indexer for those.
package evm

import (
	"context"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
)

// TransferTopic is keccak256("Transfer(address,address,uint256)").
const TransferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

// Config configures the provider.
type Config struct {
	RPCURL string
	Chain  t.Chain // default ethereum
	// Lookback is the block window scanned when the query has no time bounds (default 50000).
	Lookback uint64
}

// Provider implements fund flow for one EVM chain.
type Provider struct {
	intel.Unimplemented
	rpc      *RPC
	chain    t.Chain
	lookback uint64
	mu       sync.Mutex
	decimals map[string]int
	blockTS  map[string]int64
}

// New returns an EVM provider.
func New(cfg Config) *Provider {
	if cfg.Chain == "" {
		cfg.Chain = t.ChainEthereum
	}
	if cfg.Lookback == 0 {
		cfg.Lookback = 50000
	}
	return &Provider{rpc: &RPC{URL: cfg.RPCURL}, chain: cfg.Chain, lookback: cfg.Lookback, decimals: map[string]int{}, blockTS: map[string]int64{}}
}

// RPC exposes the underlying client.
func (p *Provider) RPC() *RPC { return p.rpc }

func (p *Provider) Name() string { return "evm:" + string(p.chain) }

func (p *Provider) Supports(op intel.Op, c t.Chain) bool {
	return op == intel.OpFundFlow && c == p.chain
}

type rpcLog struct {
	Address     string   `json:"address"`
	Topics      []string `json:"topics"`
	Data        string   `json:"data"`
	BlockNumber string   `json:"blockNumber"`
	TxHash      string   `json:"transactionHash"`
	LogIndex    string   `json:"logIndex"`
	Removed     bool     `json:"removed"`
}

func topicAddr(a string) string {
	return "0x" + strings.Repeat("0", 24) + strings.TrimPrefix(strings.ToLower(a), "0x")
}

func addrFromTopic(tp string) string {
	tp = strings.TrimPrefix(tp, "0x")
	if len(tp) < 40 {
		return "0x" + tp
	}
	return "0x" + tp[len(tp)-40:]
}

func hexToBig(s string) *big.Int {
	n, _ := new(big.Int).SetString(strings.TrimPrefix(s, "0x"), 16)
	if n == nil {
		return new(big.Int)
	}
	return n
}

// FormatUnits renders raw/10^dec as a decimal string without float rounding.
func FormatUnits(raw *big.Int, dec int) string {
	if dec <= 0 {
		return raw.String()
	}
	neg := raw.Sign() < 0
	s := new(big.Int).Abs(raw).String()
	if len(s) <= dec {
		s = strings.Repeat("0", dec-len(s)+1) + s
	}
	whole, frac := s[:len(s)-dec], strings.TrimRight(s[len(s)-dec:], "0")
	if neg {
		whole = "-" + whole
	}
	if frac == "" {
		return whole
	}
	return whole + "." + frac
}

func (p *Provider) tokenDecimals(ctx context.Context, token string) int {
	p.mu.Lock()
	d, ok := p.decimals[token]
	p.mu.Unlock()
	if ok {
		return d
	}
	var res string
	d = 0
	if err := p.rpc.Call(ctx, &res, "eth_call", map[string]string{"to": token, "data": "0x313ce567"}, "latest"); err == nil && len(res) > 2 {
		if v := hexToBig(res); v.IsInt64() && v.Int64() <= 77 {
			d = int(v.Int64())
		}
	}
	p.mu.Lock()
	p.decimals[token] = d
	p.mu.Unlock()
	return d
}

func (p *Provider) timestamp(ctx context.Context, block string) *int64 {
	p.mu.Lock()
	ts, ok := p.blockTS[block]
	p.mu.Unlock()
	if !ok {
		var b struct {
			Timestamp string `json:"timestamp"`
		}
		if err := p.rpc.Call(ctx, &b, "eth_getBlockByNumber", block, false); err != nil || b.Timestamp == "" {
			return nil
		}
		ts = hexToBig(b.Timestamp).Int64()
		p.mu.Lock()
		p.blockTS[block] = ts
		p.mu.Unlock()
	}
	return &ts
}

func (p *Provider) FundFlow(ctx context.Context, a t.Address, q t.FlowQuery) (*t.FundFlow, error) {
	var headHex string
	if err := p.rpc.Call(ctx, &headHex, "eth_blockNumber"); err != nil {
		return nil, &intel.ProviderError{Provider: p.Name(), Code: "rpc_error", Message: err.Error()}
	}
	head := hexToBig(headHex).Uint64()
	from := uint64(0)
	if head > p.lookback {
		from = head - p.lookback
	}
	rng := map[string]any{"fromBlock": fmt.Sprintf("0x%x", from), "toBlock": fmt.Sprintf("0x%x", head)}
	var logs []rpcLog
	for _, topics := range [][]any{{TransferTopic, topicAddr(a.Address)}, {TransferTopic, nil, topicAddr(a.Address)}} {
		filter := map[string]any{"topics": topics}
		for k, v := range rng {
			filter[k] = v
		}
		var part []rpcLog
		if err := p.rpc.Call(ctx, &part, "eth_getLogs", filter); err != nil {
			return nil, &intel.ProviderError{Provider: p.Name(), Code: "rpc_error", Message: err.Error()}
		}
		logs = append(logs, part...)
	}
	seen := map[string]bool{}
	out := &t.FundFlow{Subject: a, Edges: []t.FlowEdge{}, Provenance: t.SourceProvenance{Provider: p.Name(), Method: "eth_getLogs(Transfer)", RetrievedAt: intel.Timestamp()}}
	if rid := intel.RequestID(ctx); rid != "" {
		out.Provenance.RequestID = &rid
	}
	for _, l := range logs {
		if l.Removed || len(l.Topics) != 3 { // ERC-721 Transfer has 4 topics
			continue
		}
		id := l.TxHash + ":" + l.LogIndex
		if seen[id] {
			continue // self-transfer matches both filters
		}
		seen[id] = true
		ts := p.timestamp(ctx, l.BlockNumber)
		if ts != nil && (q.FromTS != nil && *ts < *q.FromTS || q.ToTS != nil && *ts > *q.ToTS) {
			continue
		}
		token := strings.ToLower(l.Address)
		h := l.TxHash
		out.Edges = append(out.Edges, t.FlowEdge{
			From: addrFromTopic(l.Topics[1]), To: addrFromTopic(l.Topics[2]), Asset: token,
			Amount: FormatUnits(hexToBig(l.Data), p.tokenDecimals(ctx, token)), TxHash: &h, Timestamp: ts, Hop: 1,
		})
	}
	sort.SliceStable(out.Edges, func(i, j int) bool {
		if out.Edges[i].Timestamp == nil || out.Edges[j].Timestamp == nil {
			return false
		}
		return *out.Edges[i].Timestamp < *out.Edges[j].Timestamp
	})
	if q.Limit != nil && len(out.Edges) > int(*q.Limit) {
		out.Edges = out.Edges[:*q.Limit]
	}
	return out, nil
}
