// Command runtime-attestation measures and attests a wallet/signer runtime and verifies
// attestation evidence (N8).
package main

import (
	"context"
	"os"

	"github.com/Jest-Test-Team/web3.0-sec/agents/runtime-attestation/cli"
)

func main() {
	os.Exit(cli.Run(context.Background(), "runtime-attestation", os.Args[1:], os.Stdout, os.Stderr))
}
