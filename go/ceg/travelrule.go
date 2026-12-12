package main

import (
	"context"
	"io"

	trcli "github.com/Jest-Test-Team/web3.0-sec/go/travelrule/cli"
)

func init() {
	register("travelrule", command{product: "H8", summary: "travel rule policy engine: IVMS101 validation, jurisdiction rules, pre-transaction decisions, signed policies, audit trail",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return trcli.Run(ctx, "ceg travelrule", args, out, errOut)
		}})
}
