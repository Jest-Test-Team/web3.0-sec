// Command travelrule-fuzzer is the Travel Rule Conformance Fuzzer (N5): seeded mutation
// testing of IVMS101 and travel-rule implementations. See `travelrule-fuzzer help`.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule-fuzzer/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, "travelrule-fuzzer", os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
