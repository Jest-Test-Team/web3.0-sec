package main

import (
	"context"
	"io"

	cccli "github.com/Jest-Test-Team/web3.0-sec/agents/crosschain-monitor/cli"
)

func init() {
	register("crosschain", command{product: "H6", summary: "cross-chain bridge monitor: unbacked mints, replays, supply invariants, stuck transfers",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return cccli.Run(ctx, "ceg crosschain", args, out, errOut)
		}})
}
