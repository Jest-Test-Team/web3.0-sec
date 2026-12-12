package main

import (
	"context"
	"io"

	collectorcli "github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/cli"
)

func init() {
	register("collect", command{product: "E4", summary: "poll intel providers and EVM chains into a normalized event stream (crypto-intel-collector)",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return collectorcli.Run(ctx, "ceg collect", args, out, errOut)
		}})
}
