// Command timeline is the Forensic Timeline Correlator (N9): merge and correlate forensic
// sources into one timeline. See `timeline help`.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Jest-Test-Team/web3.0-sec/go/timeline/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, "timeline", os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
