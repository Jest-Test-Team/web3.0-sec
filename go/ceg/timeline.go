package main

import (
	"context"
	"io"

	tlcli "github.com/Jest-Test-Team/web3.0-sec/go/timeline/cli"
)

func init() {
	register("timeline", command{product: "N9", summary: "forensic timeline correlator: merge sources, fix clock skew, link incidents, seal as evidence",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return tlcli.Run(ctx, "ceg timeline", args, out, errOut)
		}})
}
