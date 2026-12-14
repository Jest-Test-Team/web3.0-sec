package main

import (
	"context"
	"io"

	sccli "github.com/Jest-Test-Team/web3.0-sec/services/stablecoin-risk/cli"
)

func init() {
	register("stablecoin", command{product: "H4", summary: "stablecoin risk engine: depeg, oracle, reserves, attestation, supply and freeze signals",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return sccli.Run(ctx, "ceg stablecoin", args, out, errOut)
		}})
}
