// Command supplychain scans a Solidity project's dependency supply chain (H7).
package main

import (
	"context"
	"os"

	"github.com/Jest-Test-Team/web3.0-sec/go/supplychain/cli"
)

func main() {
	os.Exit(cli.Run(context.Background(), "supplychain", os.Args[1:], os.Stdout, os.Stderr))
}
