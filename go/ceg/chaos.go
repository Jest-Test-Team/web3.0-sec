package main

import (
	"context"
	"io"

	chaoscli "github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/cli"
)

func init() {
	register("chaos", command{product: "N3", summary: "custody chaos engineering: fault injection against custody / payment systems, five financial invariants, resilience report",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return chaoscli.Run(ctx, "ceg chaos", args, out, errOut)
		}})
}
