// Command forensic runs the hardened forensic parsers (N7) from Go: RLP, EVM transactions,
// ABI calldata and Bitcoin transactions. Same commands as the Rust `ceg-parse`.
package main

import (
	"context"
	"os"

	"github.com/Jest-Test-Team/web3.0-sec/go/forensic/cli"
)

func main() {
	os.Exit(cli.Run(context.Background(), "forensic", os.Args[1:], os.Stdout, os.Stderr))
}
