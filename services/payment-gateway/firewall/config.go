// Package firewall is the Agent Payment Firewall: it sits between an AI agent and the money. For
// each x402 payment challenge it picks an acceptable requirement, checks it against the agent's
// policy (assets, per-payment and windowed budgets, rate, payee and host allowlists), prompt-
// injection heuristics, KYT screening of the payee, an optional AP2 payment mandate and the agent's
// declared intent (verified by the Transaction Intent Verifier on the exact typed data to be
// signed), asks the owner for passkey step-up when the payment is high-risk, reserves the amount
// atomically, signs the EIP-3009 authorization with a pluggable signer and writes a signed,
// hash-chained decision record.
package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/ap2"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/signer"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/stepup"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/x402"
)

// AssetPolicy is a token an agent may pay with, and its limits in atomic units.
type AssetPolicy struct {
	Network       string `json:"network"` // CAIP-2, e.g. eip155:8453
	Asset         string `json:"asset"`   // token contract
	Symbol        string `json:"symbol,omitempty"`
	Decimals      int    `json:"decimals"`
	Currency      string `json:"currency,omitempty"` // ISO 4217 the token tracks (for AP2 mandates), e.g. USD
	PerPaymentMax string `json:"per_payment_max"`
	WindowMax     string `json:"window_max"`
	// Payments above this amount need the owner's passkey approval ("" = never).
	StepUpAbove string `json:"step_up_above,omitempty"`
}

// AgentPolicy is what one agent may do.
type AgentPolicy struct {
	ID     string `json:"id"`
	Signer string `json:"signer"`
	// Owner is the human whose passkey approves step-ups.
	Owner         string        `json:"owner,omitempty"`
	Assets        []AssetPolicy `json:"assets"`
	WindowSeconds int64         `json:"window_seconds,omitempty"` // budget window (default 86400)
	RatePerMinute int           `json:"rate_per_minute,omitempty"`
	// Payee addresses the agent may pay; empty allows any payee that passes KYT.
	Payees []string `json:"payees,omitempty"`
	// Resource hosts the agent may pay ("api.example.com", "*.example.com"); empty allows any.
	Hosts []string `json:"hosts,omitempty"`
	// Require an AP2 payment mandate for every payment.
	RequireMandate     bool  `json:"require_mandate,omitempty"`
	MaxValiditySeconds int64 `json:"max_validity_seconds,omitempty"` // authorization lifetime cap (default 300)
}

// KYTConfig controls payee screening (providers come from the CEG_INTEL_* environment).
type KYTConfig struct {
	Disabled bool `json:"disabled,omitempty"`
	// Intelligence chain to screen EVM payees as (EVM addresses are the same on every chain).
	Chain string `json:"chain,omitempty"` // default ethereum
	// Risk levels that deny / need review (none, low, medium, high, severe).
	Block  string `json:"block,omitempty"`  // default high
	Review string `json:"review,omitempty"` // default medium
	// FailOpen lets payments through (as review) when screening errors; default fails closed.
	FailOpen bool `json:"fail_open,omitempty"`
	// TimeoutMS bounds one screening call (default 3000): a hung provider must not hang payments.
	TimeoutMS int `json:"timeout_ms,omitempty"`
}

// ReconcileConfig resolves payments whose outcome is unknown (the paid request failed after the
// signed authorization was sent) by asking the token contract whether the EIP-3009 nonce was used.
type ReconcileConfig struct {
	// RPCEnv maps a CAIP-2 network to the environment variable holding its JSON-RPC URL.
	RPCEnv          map[string]string `json:"rpc_env"`
	IntervalSeconds int               `json:"interval_seconds,omitempty"` // default 60
	GraceSeconds    int               `json:"grace_seconds,omitempty"`    // default 30
}

// InjectionConfig sets prompt-injection score thresholds.
type InjectionConfig struct {
	Block  float64 `json:"block,omitempty"`  // default 0.7
	Review float64 `json:"review,omitempty"` // default 0.3
}

// AP2Config enables AP2 payment mandates.
type AP2Config struct {
	Audience    string    `json:"audience"`
	TrustedKeys []ap2.JWK `json:"trusted_keys"`
}

// StoreConfig selects the state store.
type StoreConfig struct {
	Kind   string `json:"kind,omitempty"`    // memory (default) | postgres
	DSNEnv string `json:"dsn_env,omitempty"` // environment variable with the Postgres DSN
	Schema string `json:"schema,omitempty"`
}

// LogConfig is the signed decision log.
type LogConfig struct {
	Path    string `json:"path,omitempty"`
	KeyFile string `json:"key_file,omitempty"` // go/signing secret key (ceg sign keygen)
}

// Config is the firewall configuration.
type Config struct {
	Agents    []AgentPolicy            `json:"agents"`
	Signers   map[string]signer.Config `json:"signers"`
	Store     StoreConfig              `json:"store,omitempty"`
	KYT       KYTConfig                `json:"kyt,omitempty"`
	Injection InjectionConfig          `json:"injection,omitempty"`
	AP2       *AP2Config               `json:"ap2,omitempty"`
	StepUp    *stepup.Config           `json:"step_up,omitempty"`
	Log       LogConfig                `json:"log,omitempty"`
	Reconcile *ReconcileConfig         `json:"reconcile,omitempty"`
	// AllowPrivateNetworks lets the x402 proxy reach loopback/private addresses (tests, labs).
	AllowPrivateNetworks bool `json:"allow_private_networks,omitempty"`
}

// ParseConfig decodes and validates a configuration strictly.
func ParseConfig(b []byte) (*Config, error) {
	var c Config
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, c.Normalize()
}

var levels = map[string]int{"none": 0, "low": 1, "medium": 2, "high": 3, "severe": 4}

func (c *Config) Normalize() error {
	if c.KYT.Chain == "" {
		c.KYT.Chain = "ethereum"
	}
	if c.KYT.Block == "" {
		c.KYT.Block = "high"
	}
	if c.KYT.Review == "" {
		c.KYT.Review = "medium"
	}
	if c.KYT.TimeoutMS == 0 {
		c.KYT.TimeoutMS = 3000
	}
	if r := c.Reconcile; r != nil {
		if r.IntervalSeconds == 0 {
			r.IntervalSeconds = 60
		}
		if r.GraceSeconds == 0 {
			r.GraceSeconds = 30
		}
	}
	if _, ok := levels[c.KYT.Block]; !ok {
		return fmt.Errorf("config: kyt.block %q", c.KYT.Block)
	}
	if _, ok := levels[c.KYT.Review]; !ok {
		return fmt.Errorf("config: kyt.review %q", c.KYT.Review)
	}
	if c.Injection.Block == 0 {
		c.Injection.Block = 0.7
	}
	if c.Injection.Review == 0 {
		c.Injection.Review = 0.3
	}
	if c.AP2 != nil && (c.AP2.Audience == "" || len(c.AP2.TrustedKeys) == 0) {
		return errors.New("config: ap2 needs audience and trusted_keys")
	}
	seen := map[string]bool{}
	for i := range c.Agents {
		a := &c.Agents[i]
		if a.ID == "" || seen[a.ID] {
			return fmt.Errorf("config: agent %d: missing or duplicate id", i)
		}
		seen[a.ID] = true
		if _, ok := c.Signers[a.Signer]; !ok {
			return fmt.Errorf("config: agent %s: unknown signer %q", a.ID, a.Signer)
		}
		if a.WindowSeconds == 0 {
			a.WindowSeconds = 86400
		}
		if a.MaxValiditySeconds == 0 {
			a.MaxValiditySeconds = 300
		}
		if a.RequireMandate && c.AP2 == nil {
			return fmt.Errorf("config: agent %s requires mandates but ap2 is not configured", a.ID)
		}
		if len(a.Assets) == 0 {
			return fmt.Errorf("config: agent %s has no assets", a.ID)
		}
		for j := range a.Assets {
			as := &a.Assets[j]
			if _, err := x402.ChainID(as.Network); err != nil {
				return fmt.Errorf("config: agent %s: %w", a.ID, err)
			}
			if _, err := evm.ParseAddress(as.Asset); err != nil {
				return fmt.Errorf("config: agent %s: asset: %w", a.ID, err)
			}
			if as.Decimals < 0 || as.Decimals > 36 {
				return fmt.Errorf("config: agent %s: decimals", a.ID)
			}
			for _, s := range []string{as.PerPaymentMax, as.WindowMax} {
				if _, err := evm.Uint256(s); err != nil {
					return fmt.Errorf("config: agent %s: limit: %w", a.ID, err)
				}
			}
			if as.StepUpAbove != "" {
				if _, err := evm.Uint256(as.StepUpAbove); err != nil {
					return fmt.Errorf("config: agent %s: step_up_above: %w", a.ID, err)
				}
			}
		}
		for _, p := range a.Payees {
			if _, err := evm.ParseAddress(p); err != nil {
				return fmt.Errorf("config: agent %s: payee: %w", a.ID, err)
			}
		}
	}
	return nil
}

func mustInt(s string) *big.Int {
	n, _ := evm.Uint256(s)
	if n == nil {
		return new(big.Int)
	}
	return n
}

func (a *AgentPolicy) asset(network, token string) *AssetPolicy {
	for i := range a.Assets {
		if a.Assets[i].Network == network && evm.SameAddress(a.Assets[i].Asset, token) {
			return &a.Assets[i]
		}
	}
	return nil
}

func hostAllowed(patterns []string, host string) bool {
	if len(patterns) == 0 {
		return true
	}
	host = strings.ToLower(host)
	for _, p := range patterns {
		p = strings.ToLower(p)
		if p == host || (strings.HasPrefix(p, "*.") && strings.HasSuffix(host, p[1:])) {
			return true
		}
	}
	return false
}
