package main

import (
	"context"
	"io"

	siemcli "github.com/Jest-Test-Team/web3.0-sec/agents/siem-connector/cli"
)

func init() {
	register("siem", command{product: "H3", summary: "on-chain SIEM connector: 10 Web3 detection rules to OCSF, CEF, syslog, OTLP, webhook, OpenSearch",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			return siemcli.Run(ctx, "ceg siem", args, out, errOut)
		}})
}
