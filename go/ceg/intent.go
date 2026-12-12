package main

import (
	"context"
	"io"

	intentcli "github.com/Jest-Test-Team/web3.0-sec/go/intent/cli"
)

func init() {
	register("intent", command{product: "H2", summary: "transaction intent verifier: EIP-712, ERC-7730 clear signing, calldata, proxies, simulation, signed approvals",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return intentcli.Run(ctx, "ceg intent", args, out, errOut)
		}})
}
