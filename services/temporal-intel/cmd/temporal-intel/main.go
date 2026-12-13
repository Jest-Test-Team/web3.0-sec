// Command temporal-intel is the Temporal Intelligence Engine (N4): bitemporal address labels
// served without look-ahead bias. See `temporal-intel help`.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Jest-Test-Team/web3.0-sec/services/temporal-intel/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, "temporal-intel", os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
