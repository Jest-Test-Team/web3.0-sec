package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/server"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/setup"
)

// intelClient builds the crypto-intel-sdk client from CEG_INTEL_* environment variables
// (default provider: the synthetic mock dataset, no API key needed).
var intelClient = func(ctx context.Context) (*intel.Client, error) { return setup.Build(ctx, setup.FromEnv()) }

func init() {
	register("intel", command{product: "E1", summary: "address risk, labels, sanctions, fund flow, behaviour (crypto-intel-sdk)", run: runIntel})
}

func runIntel(ctx context.Context, args []string, out, errOut io.Writer) int {
	lookup := func(name string, call func(*intel.Client, t.Address) (any, error)) sub {
		return sub{usage: "<chain> <address>", run: func(args []string, out, errOut io.Writer) int {
			if len(args) != 2 {
				fmt.Fprintf(errOut, "usage: ceg intel %s <chain> <address>\n", name)
				return 2
			}
			c, err := intelClient(ctx)
			if err != nil {
				return fail(errOut, err)
			}
			v, err := call(c, t.Address{Chain: t.Chain(args[0]), Address: args[1]})
			if err != nil {
				return fail(errOut, err)
			}
			_ = printJSON(out, v)
			return 0
		}}
	}
	subs := map[string]sub{
		"risk":      lookup("risk", func(c *intel.Client, a t.Address) (any, error) { return c.RiskScore(ctx, a) }),
		"labels":    lookup("labels", func(c *intel.Client, a t.Address) (any, error) { return c.Labels(ctx, a) }),
		"sanctions": lookup("sanctions", func(c *intel.Client, a t.Address) (any, error) { return c.Sanctions(ctx, a) }),
		"fund-flow": lookup("fund-flow", func(c *intel.Client, a t.Address) (any, error) { return c.FundFlow(ctx, a, t.FlowQuery{}) }),
		"behavior":  lookup("behavior", func(c *intel.Client, a t.Address) (any, error) { return c.Behavior(ctx, a) }),
		"serve": {usage: "[-addr :8080] [-api-key K]  serve the normalized Intelligence API over configured providers", run: func(args []string, out, errOut io.Writer) int {
			fs := newFlags("serve", errOut)
			addr := fs.String("addr", ":8080", "listen address")
			key := fs.String("api-key", "", "require this API key")
			if fs.Parse(args) != nil {
				return 2
			}
			c, err := intelClient(ctx)
			if err != nil {
				return fail(errOut, err)
			}
			cfg := server.Config{Client: c}
			if *key != "" {
				cfg.APIKeys = []string{*key}
			}
			srv := &http.Server{Addr: *addr, Handler: server.New(cfg), ReadHeaderTimeout: 5 * time.Second}
			go func() { <-ctx.Done(); _ = srv.Close() }()
			fmt.Fprintf(errOut, "intel API on %s\n", *addr)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				return fail(errOut, err)
			}
			return 0
		}},
	}
	return dispatch("intel", subs, []string{"risk", "labels", "sanctions", "fund-flow", "behavior", "serve"}, args, out, errOut)
}
