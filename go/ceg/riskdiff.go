package main

import (
	"context"
	"io"

	rdcli "github.com/Jest-Test-Team/web3.0-sec/go/risk-diff/cli"
)

func init() {
	register("riskdiff", command{product: "N10", summary: "on-chain risk differential testing across intel providers, metamorphic checks",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return rdcli.Run(ctx, "ceg riskdiff", args, out, errOut)
		}})
}
