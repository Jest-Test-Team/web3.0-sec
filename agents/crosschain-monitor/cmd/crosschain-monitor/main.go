// Command crosschain-monitor is the Cross-chain Risk Monitor (H6): reconcile bridge
// legs across chains and alert on unbacked mints, replays and more. See `crosschain-monitor help`.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Jest-Test-Team/web3.0-sec/agents/crosschain-monitor/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, "crosschain-monitor", os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
