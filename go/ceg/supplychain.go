package main

import (
	"context"
	"io"

	sccheck "github.com/Jest-Test-Team/web3.0-sec/go/supplychain/cli"
)

func init() {
	register("supplychain", command{product: "H7", summary: "smart contract supply chain scanner: deps, remappings, typosquats, OSV, SARIF",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return sccheck.Run(ctx, "ceg supplychain", args, out, errOut)
		}})
}
