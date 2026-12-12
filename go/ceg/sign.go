package main

import (
	"context"
	"io"

	signcli "github.com/Jest-Test-Team/web3.0-sec/go/signing/cli"
)

func init() {
	register("sign", command{product: "N6", summary: "post-quantum-ready signing: ML-DSA-65, ML-DSA-65+Ed25519 composite, Ed25519, P-256; staged migration; signed manifests",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return signcli.Run(ctx, "ceg sign", args, out, errOut)
		}})
}
