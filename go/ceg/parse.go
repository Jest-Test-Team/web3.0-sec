package main

import (
	"context"
	"io"

	fpcli "github.com/Jest-Test-Team/web3.0-sec/go/forensic/cli"
)

func init() {
	register("parse", command{product: "N7", summary: "hardened forensic parsers: RLP, EVM tx, ABI calldata, Bitcoin tx",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return fpcli.Run(ctx, "ceg parse", args, out, errOut)
		}})
}
