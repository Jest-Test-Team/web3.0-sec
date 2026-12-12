// Command intel-collector polls crypto intelligence providers and EVM chains and writes a
// normalized event stream (JSON Lines) for SIEM, SOAR and SOC pipelines.
//
//	intel-collector -config collector.json            # run until interrupted
//	intel-collector -config collector.json -once      # one cycle, then exit
//	intel-collector -validate events.jsonl            # check events against the format
//	intel-collector -kinds                            # list event kinds
package main

import (
	"context"
	"os"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/cli"
)

func main() {
	os.Exit(cli.Run(context.Background(), "intel-collector", os.Args[1:], os.Stdout, os.Stderr))
}
