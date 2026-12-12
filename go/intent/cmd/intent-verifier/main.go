// Command intent-verifier checks that a transaction or EIP-712 payload matches the user's intent.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/Jest-Test-Team/web3.0-sec/go/intent/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, "intent-verifier", os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
