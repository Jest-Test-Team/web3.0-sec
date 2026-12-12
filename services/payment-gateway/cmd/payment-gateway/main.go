// Command payment-gateway is the Agent Payment Firewall.
package main

import (
	"context"
	"os"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/cli"
)

func main() {
	os.Exit(cli.Run(context.Background(), "payment-gateway", os.Args[1:], os.Stdout, os.Stderr))
}
