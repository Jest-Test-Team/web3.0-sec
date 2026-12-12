// Command travelrule validates IVMS101 data and makes pre-transaction Travel Rule decisions
// under versioned policy bundles, as a CLI or an HTTP service.
package main

import (
	"context"
	"os"

	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule/cli"
)

func main() {
	os.Exit(cli.Run(context.Background(), "travelrule", os.Args[1:], os.Stdout, os.Stderr))
}
