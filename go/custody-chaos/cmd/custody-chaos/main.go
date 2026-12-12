// Command custody-chaos runs custody chaos experiments.
package main

import (
	"context"
	"os"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/cli"
)

func main() {
	os.Exit(cli.Run(context.Background(), "custody-chaos", os.Args[1:], os.Stdout, os.Stderr))
}
