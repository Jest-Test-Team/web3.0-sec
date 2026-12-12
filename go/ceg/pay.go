package main

import (
	"context"
	"io"

	paycli "github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/cli"
)

func init() {
	register("pay", command{product: "H1", summary: "agent payment firewall: x402 / AP2 payments with budgets, KYT, intent checks, passkey step-up and a signed decision log",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return paycli.Run(ctx, "ceg pay", args, out, errOut)
		}})
}
