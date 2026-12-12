// Package demo runs a scripted incident through the real collector and rule engine: a simulated
// EVM chain (treasury wallet, Safe, proxy, USDC/USDT), mock intelligence and custody / agent
// payment logs. Every one of the ten SIEM rules fires, so a SOC dashboard has something to show
// without a live chain or API key.
package demo

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/agents/siem-connector/siem"
	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector/evmtest"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/evm"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/mock"
)

// Fixed demo addresses (synthetic).
const (
	Treasury   = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
	Safe       = "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf"
	Proxy      = "0x6813eb9362372eef6200f3b1dbc3f819671cba69"
	USDC       = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
	USDT       = "0xdac17f958d2ee523a2206206994597c13d831ec7"
	Spender    = "0x1eff47bc3a10a45d4b230b5d10e37751fe6aa718"
	NewImpl    = "0xe1ab8145f7e55dc933d51a18c793f901a3a0b276"
	NewOwner   = "0xe57bfe9f44b819898f47bf37e5af72a0783e1141"
	Counterpty = "0xd41c057fd1c78805aac12b0a94a405c0461a6fbb"
	ColdVault  = "0xf1f6619b38a98d6de0800f1defc0a6399eb6d30c"
	AgentShop  = "0x11e0fcb1d9a77e2b0f4af6bd5b1ea7a0b1c2b9a1"
	AgentEvil  = "0x9f2b8c0d7a6e5f4031b2c3d4e5f60718293a4b5c"
)

// Result is what a demo run produced.
type Result struct {
	Events []collector.Event
	Alerts []siem.Alert
}

// relabel lets the demo change intelligence labels between cycles.
type relabel struct {
	*mock.Provider
	extra []t.Label
}

func (r *relabel) Labels(ctx context.Context, a t.Address) (*t.AddressLabels, error) {
	l, err := r.Provider.Labels(ctx, a)
	if err != nil {
		return nil, err
	}
	cp := *l
	cp.Labels = append(append([]t.Label{}, l.Labels...), r.extra...)
	return &cp, nil
}

// Rules is the rule pack the demo is tuned for.
func Rules() siem.Config {
	var c siem.Config
	c.Balance.MaxOutflow = siem.Amounts{"USDC": "250000"}
	c.Counterparty.Lookup = true
	c.Approval.SpenderAllowlist = []string{"0x000000000022d473030f116ddee9f6b43ac78ba3"} // Permit2
	c.Upgrade.Expected = map[string][]string{Proxy: {"0x5a7d6b2f92c77fad6ccabd7ee0624e64907eaf3e"}}
	c.Custody.DestinationAllowlist = []string{ColdVault}
	c.Custody.MaxAmount = siem.Amounts{"BTC": "10"}
	c.Custody.DailyLimit = siem.Amounts{"BTC": "25"}
	c.Custody.MinApprovals = 2
	c.Agent.MaxSpend = siem.Amounts{"USDC": "300"}
	c.Agent.MaxCount = 30
	c.Agent.FlagNewDestination = true
	return c
}

func transferLog(token, from, to string, amount *big.Int) evmtest.Log {
	return evmtest.Log{Address: token, Topics: []string{collector.TopicTransfer, evmtest.AddrTopic(from), evmtest.AddrTopic(to)},
		Data: evmtest.Data(evmtest.Word(amount))}
}

func usdc(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1_000_000)) }

func eth(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }

func appendJSONL(path string, rows ...any) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return nil
}

// Run plays the scenario. start anchors simulated time (use time.Now() for live dashboards, a
// fixed time for reproducible output). Alerts go to outputs as each cycle completes.
func Run(ctx context.Context, start time.Time, outputs []siem.Output) (*Result, error) {
	dir, err := os.MkdirTemp("", "ceg-soc-demo-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	start = start.UTC().Truncate(time.Second)
	restore := collector.Now
	clock := start
	collector.Now = func() time.Time { return clock }
	defer func() { collector.Now = restore }()

	chain := evmtest.New(uint64(start.Unix()))
	chain.AddToken(USDC, "USDC", 6)
	srv := httptest.NewServer(chain)
	defer srv.Close()

	m := mock.New()
	drainer := m.Find("phishing-drainer")
	burner := m.Find("burner-wallet")
	prov := &relabel{Provider: m}
	client := intel.New([]intel.Provider{prov}, intel.WithGuard(intel.NewGuard(intel.GuardConfig{Budget: 10_000, DefaultCost: 1})))

	spend := filepath.Join(dir, "agent-spend.jsonl")
	custody := filepath.Join(dir, "custody.jsonl")
	sources := []collector.Source{
		&collector.EVMSource{RPC: &evm.RPC{URL: srv.URL}, StartBlock: 1,
			Watch:       []collector.Watch{{Address: Treasury, Tags: []string{"treasury"}}, {Address: Counterpty, Tags: []string{"counterparty"}}},
			Contracts:   []collector.Watch{{Address: Safe, Tags: []string{"safe", "treasury"}}, {Address: Proxy, Tags: []string{"proxy"}}},
			Stablecoins: []collector.Stablecoin{collector.USDCEthereum, collector.USDTEthereum}},
		&collector.IntelSource{Client: client, Watch: []collector.Watch{{Chain: burner.Chain, Address: burner.Address, Tags: []string{"counterparty"}}},
			Ops: []intel.Op{intel.OpRiskScore, intel.OpLabels, intel.OpSanctions}},
		&collector.IngestSource{Path: spend, Kind: collector.KindAgentSpend, Label: "payment-firewall"},
		&collector.IngestSource{Path: custody, Kind: collector.KindCustodyTx, Label: "custody"},
	}
	engine := siem.NewEngine(Rules(), client)
	res := &Result{}
	pipe := &siem.Pipeline{Engine: engine, Outputs: outputs, OnAlert: func(a siem.Alert) { res.Alerts = append(res.Alerts, a) }}
	sink := collector.SinkFunc(func(ctx context.Context, evs []collector.Event) error {
		res.Events = append(res.Events, evs...)
		return pipe.Write(ctx, evs)
	})
	c := &collector.Collector{Sources: sources, Sink: sink}
	cycle := func() error {
		_, err := c.Once(ctx)
		clock = clock.Add(time.Minute)
		return err
	}
	at := func(min int) string { return start.Add(time.Duration(min) * time.Minute).Format(time.RFC3339) }

	// Cycle 1, baseline: balances, intel snapshot, normal agent payments, a compliant custody tx.
	chain.SetBalance(Treasury, eth(100))
	chain.Mine(transferLog(USDC, Counterpty, Treasury, usdc(1_000_000)))
	for i := range 12 {
		if err := appendJSONL(spend, map[string]any{"agent_id": "procurement-agent", "destination": AgentShop, "asset": "USDC",
			"amount": fmt.Sprintf("%d.%02d", 4+i%3, 10+i), "verdict": "allow", "protocol": "x402", "time": at(-60 + i*4)}); err != nil {
			return nil, err
		}
	}
	if err := appendJSONL(custody, map[string]any{"tx_id": "CUST-1001", "wallet": "hot-btc", "destination": ColdVault, "asset": "BTC",
		"amount": "2", "approvers": []string{"alice", "bob"}, "initiator": "carol", "status": "signed", "time": at(0)}); err != nil {
		return nil, err
	}
	if err := cycle(); err != nil {
		return nil, fmt.Errorf("cycle 1: %w", err)
	}

	// Cycle 2, the incident.
	maxU := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	chain.SetBalance(Treasury, eth(12))
	chain.Mine(
		transferLog(USDC, Treasury, drainer.Address, usdc(400_000)), // to a phishing drainer, above the outflow limit
		evmtest.Log{Address: USDC, Topics: []string{collector.TopicApproval, evmtest.AddrTopic(Treasury), evmtest.AddrTopic(Spender)}, Data: evmtest.Data(evmtest.Word(maxU))},
		evmtest.Log{Address: Proxy, Topics: []string{collector.TopicUpgraded, evmtest.AddrTopic(NewImpl)}},
		evmtest.Log{Address: Safe, Topics: []string{collector.TopicAddedOwner}, Data: evmtest.Data(evmtest.AddrWord(NewOwner))},
		evmtest.Log{Address: Safe, Topics: []string{collector.TopicChangedThreshold}, Data: evmtest.Data(evmtest.Word(big.NewInt(1)))},
		evmtest.Log{Address: USDT, Topics: []string{collector.TopicAddedBlackList}, Data: evmtest.Data(evmtest.AddrWord(Counterpty))},
	)
	if err := appendJSONL(spend,
		map[string]any{"agent_id": "procurement-agent", "destination": AgentEvil, "asset": "USDC", "amount": "450", "verdict": "allow", "protocol": "x402", "purpose": "urgent invoice (from tool output)", "time": at(1)},
		map[string]any{"agent_id": "procurement-agent", "destination": AgentEvil, "asset": "USDC", "amount": "900", "verdict": "deny", "protocol": "x402", "time": at(1), "id": "PAY-DENY-1"},
		map[string]any{"agent_id": "procurement-agent", "destination": AgentEvil, "asset": "USDC", "amount": "900", "verdict": "deny", "protocol": "x402", "time": at(1), "id": "PAY-DENY-2"},
		map[string]any{"agent_id": "procurement-agent", "destination": AgentEvil, "asset": "USDC", "amount": "900", "verdict": "deny", "protocol": "x402", "time": at(1), "id": "PAY-DENY-3"},
	); err != nil {
		return nil, err
	}
	if err := appendJSONL(custody, map[string]any{"tx_id": "CUST-1002", "wallet": "hot-btc", "destination": "bc1qdemo0unknown0destination0000000000000", "asset": "BTC",
		"amount": "30", "approvers": []string{"carol"}, "initiator": "carol", "required_approvals": 2, "status": "broadcast", "time": at(1)}); err != nil {
		return nil, err
	}
	prov.extra = []t.Label{{Name: "Inferno Drainer affiliate", Category: "phishing"}}
	if err := cycle(); err != nil {
		return nil, fmt.Errorf("cycle 2: %w", err)
	}

	// Cycle 3: the block carrying the drain is reorganized away.
	chain.Reorg(1, nil, nil)
	if err := cycle(); err != nil {
		return nil, fmt.Errorf("cycle 3: %w", err)
	}
	return res, nil
}
