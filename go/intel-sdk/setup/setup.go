// Package setup builds an intel.Client from configuration (usually environment variables), so
// CLIs, gateways and agents share one way to choose providers and credit limits.
package setup

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/bcs"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/ceghttp"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/esplora"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/evm"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/mock"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/ofac"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/trongrid"
)

// Config selects providers (in priority order) and guard settings.
type Config struct {
	Providers []string // mock, ofac, bcs, evm, esplora, trongrid, ceghttp
	BCSAPIKey string
	BCSURL    string
	EVMRPCURL string
	OFACPath  string // local SDN.CSV; empty downloads the official list
	ESPLORA   string
	TronURL   string
	TronKey   string
	CEGURL    string
	CEGKey    string
	Budget    uint64
	Window    time.Duration
	CacheTTL  time.Duration
	Cost      uint64
	Fallback  bool
}

// FromEnv reads CEG_INTEL_* and provider variables. Defaults to the mock provider only.
//
//	CEG_INTEL_PROVIDERS=mock,ofac   BCS_API_KEY  BCS_BASE_URL  CEG_EVM_RPC_URL  OFAC_SDN_PATH
//	ESPLORA_URL  TRONGRID_URL  TRONGRID_API_KEY  CEG_INTEL_URL  CEG_INTEL_API_KEY
//	CEG_INTEL_BUDGET  CEG_INTEL_WINDOW (e.g. 1h)  CEG_INTEL_CACHE_TTL  CEG_INTEL_COST  CEG_INTEL_FALLBACK=1
func FromEnv() Config {
	c := Config{
		Providers: splitList(env("CEG_INTEL_PROVIDERS", "mock")),
		BCSAPIKey: os.Getenv("BCS_API_KEY"), BCSURL: os.Getenv("BCS_BASE_URL"),
		EVMRPCURL: os.Getenv("CEG_EVM_RPC_URL"), OFACPath: os.Getenv("OFAC_SDN_PATH"),
		ESPLORA: env("ESPLORA_URL", "https://blockstream.info/api"),
		TronURL: os.Getenv("TRONGRID_URL"), TronKey: os.Getenv("TRONGRID_API_KEY"),
		CEGURL: env("CEG_INTEL_URL", "http://localhost:8080"), CEGKey: os.Getenv("CEG_INTEL_API_KEY"),
		Window: dur("CEG_INTEL_WINDOW", time.Hour), CacheTTL: dur("CEG_INTEL_CACHE_TTL", 5*time.Minute),
		Fallback: os.Getenv("CEG_INTEL_FALLBACK") == "1",
	}
	c.Budget, _ = strconv.ParseUint(os.Getenv("CEG_INTEL_BUDGET"), 10, 64)
	c.Cost, _ = strconv.ParseUint(env("CEG_INTEL_COST", "5"), 10, 64)
	return c
}

// Build constructs the client.
func Build(ctx context.Context, c Config) (*intel.Client, error) {
	var ps []intel.Provider
	for _, name := range c.Providers {
		switch name {
		case "mock":
			ps = append(ps, mock.New())
		case "bcs":
			p, err := bcs.New(bcs.Config{APIKey: c.BCSAPIKey, BaseURL: c.BCSURL})
			if err != nil {
				return nil, err
			}
			ps = append(ps, p)
		case "ofac":
			var l *ofac.List
			var err error
			if c.OFACPath != "" {
				f, ferr := os.Open(c.OFACPath)
				if ferr != nil {
					return nil, ferr
				}
				l, err = ofac.Parse(f, "file:"+c.OFACPath)
				f.Close()
			} else {
				l, err = ofac.Fetch(ctx, nil, ofac.DefaultURL)
			}
			if err != nil {
				return nil, err
			}
			ps = append(ps, ofac.New(l))
		case "evm":
			if c.EVMRPCURL == "" {
				return nil, fmt.Errorf("setup: evm provider needs CEG_EVM_RPC_URL")
			}
			ps = append(ps, evm.New(evm.Config{RPCURL: c.EVMRPCURL}))
		case "esplora":
			ps = append(ps, esplora.New(c.ESPLORA, nil))
		case "trongrid":
			ps = append(ps, trongrid.New(c.TronURL, c.TronKey, nil))
		case "ceghttp":
			ps = append(ps, ceghttp.New(c.CEGURL, c.CEGKey, nil))
		default:
			return nil, fmt.Errorf("setup: unknown provider %q", name)
		}
	}
	if len(ps) == 0 {
		return nil, fmt.Errorf("setup: no providers configured")
	}
	g := intel.NewGuard(intel.GuardConfig{Budget: c.Budget, Window: c.Window, DefaultCost: c.Cost, CacheTTL: c.CacheTTL})
	opts := []intel.Option{intel.WithGuard(g)}
	if c.Fallback {
		opts = append(opts, intel.WithFallback())
	}
	return intel.New(ps, opts...), nil
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func dur(k string, d time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(k)); err == nil {
		return v
	}
	return d
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
