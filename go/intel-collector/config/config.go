// Package config loads an intel-collector configuration file and builds its sources.
package config

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/evm"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/setup"
)

// Config is the collector configuration (JSON).
type Config struct {
	Interval string        `json:"interval,omitempty"` // Go duration, default 30s
	State    string        `json:"state,omitempty"`    // state file; empty keeps state in memory
	MaxSeen  int           `json:"max_seen,omitempty"`
	Output   string        `json:"output,omitempty"` // "-" (stdout, default) or a JSONL file to append to
	Intel    *IntelConfig  `json:"intel,omitempty"`
	EVM      []EVMConfig   `json:"evm,omitempty"`
	Ingest   []IngestEntry `json:"ingest,omitempty"`
}

// IntelConfig configures the intelligence source. Provider credentials come from the
// environment, exactly as for crypto-intel-sdk's setup.FromEnv (BCS_API_KEY, OFAC_SDN_PATH, ...).
type IntelConfig struct {
	Providers     []string          `json:"providers,omitempty"` // default from CEG_INTEL_PROVIDERS, else mock
	Ops           []string          `json:"ops,omitempty"`       // risk_score, labels, sanctions, fund_flow
	Budget        uint64            `json:"budget,omitempty"`    // credits per window; 0 = CEG_INTEL_BUDGET or unlimited
	Window        string            `json:"window,omitempty"`
	CacheTTL      string            `json:"cache_ttl,omitempty"`
	EmitUnchanged bool              `json:"emit_unchanged,omitempty"`
	Watch         []collector.Watch `json:"watch"`
}

// EVMConfig configures one EVM chain. The RPC URL is read from the environment variable named by
// rpc_url_env (default CEG_EVM_RPC_URL) so that keys embedded in URLs stay out of config files.
type EVMConfig struct {
	Chain              t.Chain                `json:"chain,omitempty"`
	RPCURLEnv          string                 `json:"rpc_url_env,omitempty"`
	Confirmations      uint64                 `json:"confirmations,omitempty"`
	StartBlock         uint64                 `json:"start_block,omitempty"`
	MaxBlocks          uint64                 `json:"max_blocks,omitempty"`
	ReorgWindow        uint64                 `json:"reorg_window,omitempty"`
	EmitBlocks         bool                   `json:"emit_blocks,omitempty"`
	NativeAsset        string                 `json:"native_asset,omitempty"`
	NativeDecimals     int                    `json:"native_decimals,omitempty"`
	NoBalances         bool                   `json:"no_balances,omitempty"`
	Watch              []collector.Watch      `json:"watch,omitempty"`
	Contracts          []collector.Watch      `json:"contracts,omitempty"`
	Stablecoins        []collector.Stablecoin `json:"stablecoins,omitempty"`
	MainnetStablecoins bool                   `json:"mainnet_stablecoins,omitempty"` // add USDT and USDC (Ethereum)
}

// IngestEntry tails a JSON Lines file.
type IngestEntry struct {
	Path  string         `json:"path"`
	Kind  collector.Kind `json:"kind,omitempty"`
	Label string         `json:"label,omitempty"`
}

// Parse decodes a configuration, rejecting unknown fields.
func Parse(b []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, c.Check()
}

// Load reads and parses a configuration file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Check validates values that JSON decoding cannot.
func (c *Config) Check() error {
	for _, d := range []string{c.Interval} {
		if d != "" {
			if _, err := time.ParseDuration(d); err != nil {
				return fmt.Errorf("config: interval: %w", err)
			}
		}
	}
	if c.Intel != nil {
		for _, op := range c.Intel.Ops {
			switch intel.Op(op) {
			case intel.OpRiskScore, intel.OpLabels, intel.OpSanctions, intel.OpFundFlow:
			default:
				return fmt.Errorf("config: intel op %q (want risk_score, labels, sanctions or fund_flow)", op)
			}
		}
		for _, w := range c.Intel.Watch {
			if w.Chain == "" || w.Address == "" {
				return fmt.Errorf("config: intel watch entries need chain and address")
			}
		}
	}
	for i, e := range c.EVM {
		for _, w := range append(append([]collector.Watch{}, e.Watch...), e.Contracts...) {
			if !isEVMAddress(w.Address) {
				return fmt.Errorf("config: evm[%d]: %q is not an EVM address", i, w.Address)
			}
		}
		for _, s := range e.Stablecoins {
			if !isEVMAddress(s.Address) {
				return fmt.Errorf("config: evm[%d]: stablecoin %q is not an EVM address", i, s.Address)
			}
		}
	}
	for i, in := range c.Ingest {
		if in.Path == "" {
			return fmt.Errorf("config: ingest[%d] needs a path", i)
		}
		if in.Kind != "" {
			ok := false
			for _, k := range collector.Kinds {
				ok = ok || k == in.Kind
			}
			if !ok {
				return fmt.Errorf("config: ingest[%d]: unknown kind %q", i, in.Kind)
			}
		}
	}
	return nil
}

func isEVMAddress(s string) bool {
	if len(s) != 42 || !strings.HasPrefix(s, "0x") {
		return false
	}
	for _, c := range s[2:] {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

// IntervalValue returns the polling interval.
func (c *Config) IntervalValue() time.Duration {
	if d, err := time.ParseDuration(c.Interval); err == nil && d > 0 {
		return d
	}
	return 30 * time.Second
}

// Sources builds the configured sources.
func (c *Config) Sources(ctx context.Context) ([]collector.Source, error) {
	var out []collector.Source
	if c.Intel != nil && len(c.Intel.Watch) > 0 {
		sc := setup.FromEnv()
		if len(c.Intel.Providers) > 0 {
			sc.Providers = c.Intel.Providers
		}
		if c.Intel.Budget > 0 {
			sc.Budget = c.Intel.Budget
		}
		if d, err := time.ParseDuration(c.Intel.Window); err == nil {
			sc.Window = d
		}
		if d, err := time.ParseDuration(c.Intel.CacheTTL); err == nil {
			sc.CacheTTL = d
		}
		client, err := setup.Build(ctx, sc)
		if err != nil {
			return nil, err
		}
		src := &collector.IntelSource{Client: client, Watch: c.Intel.Watch, EmitUnchanged: c.Intel.EmitUnchanged}
		for _, op := range c.Intel.Ops {
			src.Ops = append(src.Ops, intel.Op(op))
		}
		out = append(out, src)
	}
	for i, e := range c.EVM {
		envName := e.RPCURLEnv
		if envName == "" {
			envName = "CEG_EVM_RPC_URL"
		}
		url := os.Getenv(envName)
		if url == "" {
			return nil, fmt.Errorf("config: evm[%d]: environment variable %s (RPC URL) is not set", i, envName)
		}
		chain := e.Chain
		if chain == "" {
			chain = t.ChainEthereum
		}
		watch := e.Watch
		for j := range watch {
			watch[j].Chain = chain
		}
		stables := e.Stablecoins
		if e.MainnetStablecoins {
			stables = append(stables, collector.USDTEthereum, collector.USDCEthereum)
		}
		out = append(out, &collector.EVMSource{
			Chain: chain, RPC: &evm.RPC{URL: url}, Watch: watch, Contracts: e.Contracts, Stablecoins: stables,
			Confirmations: e.Confirmations, StartBlock: e.StartBlock, MaxBlocks: e.MaxBlocks, ReorgWindow: e.ReorgWindow,
			EmitBlocks: e.EmitBlocks, NativeAsset: e.NativeAsset, NativeDecimals: e.NativeDecimals, NoBalances: e.NoBalances,
		})
	}
	for _, in := range c.Ingest {
		out = append(out, &collector.IngestSource{Path: in.Path, Kind: in.Kind, Label: in.Label})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("config: no sources configured (intel.watch, evm or ingest)")
	}
	return out, nil
}
