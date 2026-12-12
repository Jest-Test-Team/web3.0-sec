// Command siem-connector turns on-chain activity and crypto intelligence into SOC findings.
//
//	siem-connector -config connector.json           # collect, detect and deliver until interrupted
//	siem-connector -config connector.json -once     # one cycle
//	siem-connector -replay events.jsonl -format ocsf  # run the rules over collected events
//	siem-connector -demo -format cef                  # scripted incident, every rule fires
//	siem-connector -rules                             # list detection rules
package main

import (
	"context"
	"os"

	"github.com/Jest-Test-Team/web3.0-sec/agents/siem-connector/cli"
)

func main() {
	os.Exit(cli.Run(context.Background(), "siem-connector", os.Args[1:], os.Stdout, os.Stderr))
}
