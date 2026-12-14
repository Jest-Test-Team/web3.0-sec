package main

import (
	"context"
	"io"

	tmcli "github.com/Jest-Test-Team/web3.0-sec/services/temporal-intel/cli"
)

func init() {
	register("temporal", command{product: "N4", summary: "temporal intelligence: bitemporal address labels, as-of queries without look-ahead, HTTP service",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return tmcli.Run(ctx, "ceg temporal", args, out, errOut)
		}})
}
