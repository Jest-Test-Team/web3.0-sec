package main

import (
	"context"
	"io"

	tfcli "github.com/Jest-Test-Team/web3.0-sec/go/travelrule-fuzzer/cli"
)

func init() {
	register("trfuzz", command{product: "N5", summary: "travel rule conformance fuzzer for IVMS101 validators and decision APIs",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return tfcli.Run(ctx, "ceg trfuzz", args, out, errOut)
		}})
}
