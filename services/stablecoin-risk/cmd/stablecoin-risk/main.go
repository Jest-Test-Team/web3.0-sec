// Command stablecoin-risk is the Stablecoin Risk Engine (H4): depeg, reserve, attestation,
// supply and issuer-control risk for a stablecoin snapshot. See `stablecoin-risk help`.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Jest-Test-Team/web3.0-sec/services/stablecoin-risk/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, "stablecoin-risk", os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
