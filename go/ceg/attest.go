package main

import (
	"context"
	"io"

	atcli "github.com/Jest-Test-Team/web3.0-sec/agents/runtime-attestation/cli"
)

func init() {
	register("attest", command{product: "N8", summary: "wallet runtime attestation: measure, TPM quote, verify against reference values",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return atcli.Run(ctx, "ceg attest", args, out, errOut)
		}})
}
