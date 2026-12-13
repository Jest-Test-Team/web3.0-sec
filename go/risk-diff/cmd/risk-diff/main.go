// Command risk-diff is On-chain Risk Differential Testing (N10): compare intelligence
// providers on the same addresses. See `risk-diff help`.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Jest-Test-Team/web3.0-sec/go/risk-diff/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, "risk-diff", os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
