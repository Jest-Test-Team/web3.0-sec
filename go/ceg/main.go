// Command ceg is the ChainEvidence Guard CLI: one binary over every module of the integrated
// stack. Each product also ships standalone (crate, npm package, Go module); `ceg` wires them
// together so an investigation can flow from intelligence lookups to signed, verifiable evidence.
//
//	ceg modules                 list modules and their status
//	ceg intel risk ethereum 0x… address risk via crypto-intel-sdk providers (mock by default)
//	ceg evidence collect …      build a sealed evidence bundle from an EVM node
//	ceg evidence verify b.json  verify a bundle offline
//	ceg eval run -agent …       benchmark an AI investigation agent
//	ceg collect -config c.json  normalized event stream from intel providers and chains
//	ceg siem -demo -format cef  Web3 detections to SIEM formats
//	ceg modules                 every product, its status and its command
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "0.1.0-dev"

type command struct {
	summary string
	product string // product code from the portfolio (E1, N1, …)
	run     func(ctx context.Context, args []string, out, errOut io.Writer) int
}

var commands = map[string]command{}

func register(name string, c command) { commands[name] = c }

func usage(w io.Writer) {
	fmt.Fprintf(w, "ceg %s: ChainEvidence Guard\n\nusage: ceg <module> <command> [flags]\n\nmodules:\n", version)
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "  %-12s %-4s %s\n", n, commands[n].product, commands[n].summary)
	}
	fmt.Fprintln(w, "\nRun 'ceg <module> help' for module commands.")
}

func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage(out)
		return 0
	}
	c, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(errOut, "unknown module %q\n\n", args[0])
		usage(errOut)
		return 2
	}
	return c.run(ctx, args[1:], out, errOut)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func init() {
	register("version", command{summary: "print version", run: func(_ context.Context, _ []string, out, _ io.Writer) int {
		fmt.Fprintln(out, "ceg", version)
		return 0
	}})
	register("modules", command{summary: "list integrated modules", run: func(_ context.Context, _ []string, out, _ io.Writer) int {
		for _, m := range modules {
			fmt.Fprintf(out, "%-4s %-40s %-10s %s\n", m.code, m.name, m.status, m.cmd)
		}
		return 0
	}})
}

type module struct{ code, name, status, cmd string }

// modules lists the portfolio; status flips to "available" as each module is wired in.
var modules = []module{
	{"E1", "crypto-intel-sdk", "available", "ceg intel"},
	{"E2", "crypto-intel-mcp (MCP server)", "available", "ceg mcp intel / npx @jef-ai/crypto-intel-mcp"},
	{"E3", "n8n-nodes-crypto-intel", "available", "ceg n8n install|workflow"},
	{"E4", "crypto-intel-collector", "available", "ceg collect / intel-collector"},
	{"N1", "Verifiable Evidence Engine", "available", "ceg evidence"},
	{"N2", "Crypto Investigation AI Eval", "available", "ceg eval"},
	{"N3", "Custody Chaos Engineering", "available", "ceg chaos / custody-chaos"},
	{"N4", "Temporal Intelligence Engine", "available", "ceg temporal / temporal-intel"},
	{"N5", "Travel Rule Conformance Fuzzer", "available", "ceg trfuzz / travelrule-fuzzer"},
	{"N6", "PQC Evidence Signing (ML-DSA-65 hybrid)", "available", "ceg sign / ceg-sign / ceg-sign-js"},
	{"N7", "Forensic Parser Security", "available", "ceg parse / ceg-parse / forensic"},
	{"N8", "Wallet Runtime Attestation", "available", "ceg attest / runtime-attestation / ceg-attest"},
	{"N9", "Forensic Timeline Correlator", "available", "ceg timeline / timeline"},
	{"N10", "On-chain Risk Differential Testing", "available", "ceg riskdiff / risk-diff"},
	{"H1", "Agent Payment Firewall (x402 / AP2)", "available", "ceg pay / payment-gateway / ceg-payment-firewall-mcp"},
	{"H2", "Transaction Intent Verifier", "available", "ceg intent / ceg-intent / intent-verifier"},
	{"H3", "On-chain SIEM Connector", "available", "ceg siem / siem-connector"},
	{"H4", "Stablecoin Risk Engine", "available", "ceg stablecoin / stablecoin-risk"},
	{"H5", "Blockchain Investigation MCP", "available", "ceg mcp investigation / npx @jef-ai/crypto-investigation-mcp"},
	{"H6", "Cross-chain Risk Monitor", "available", "ceg crosschain / crosschain-monitor"},
	{"H7", "Smart Contract Supply Chain Scanner", "available", "ceg supplychain / ceg-supply-chain / supplychain"},
	{"H8", "Travel Rule Policy Engine", "available", "ceg travelrule / ceg-policy / travelrule"},
}
