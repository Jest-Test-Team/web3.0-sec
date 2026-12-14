// Package cli implements `ceg parse`, the Go front end of the forensic parsers (the standalone
// binary is the Rust `ceg-parse`, with the same commands).
package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Jest-Test-Team/web3.0-sec/go/forensic"
)

// Exit codes: 0 parsed, 1 rejected or error, 2 usage.
const (
	ExitOK       = 0
	ExitRejected = 1
	ExitUsage    = 2
)

const usageText = `usage: %[1]s <rlp|evm-tx|btc-tx|abi> [flags] <hex|@file|->

Forensic Parser Security (N7): hardened parsers that never panic, enforce limits and reject
non-canonical encodings. Output is JSON; a rejection prints {"valid":false,"error":{code,offset,message}}.

flags:
  -sig SIG          function signature for abi, e.g. 'transfer(address,uint256)' or '(uint256,bytes)'
  -network NET      bitcoin network for addresses: mainnet (default), testnet, signet, regtest
  -raw              @file holds raw bytes instead of hex
  -max-input N  -max-depth N  -max-items N   resource limits
`

// Run executes the CLI.
func Run(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		w := out
		if len(args) == 0 {
			w = errOut
		}
		fmt.Fprintf(w, usageText, prog)
		if len(args) == 0 {
			return ExitUsage
		}
		return ExitOK
	}
	kind := args[0]
	if kind != "rlp" && kind != "evm-tx" && kind != "btc-tx" && kind != "abi" {
		fmt.Fprintf(errOut, "%s: unknown parser %q\n", prog, kind)
		return ExitUsage
	}
	fs := flag.NewFlagSet(prog+" "+kind, flag.ContinueOnError)
	fs.SetOutput(errOut)
	sig := fs.String("sig", "", "ABI signature")
	network := fs.String("network", "mainnet", "bitcoin network")
	raw := fs.Bool("raw", false, "@file holds raw bytes")
	var l forensic.Limits
	fs.IntVar(&l.MaxInput, "max-input", 0, "max input bytes")
	fs.IntVar(&l.MaxDepth, "max-depth", 0, "max nesting depth")
	fs.IntVar(&l.MaxItems, "max-items", 0, "max items")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 1 {
		fmt.Fprintf(errOut, usageText, prog)
		return ExitUsage
	}
	if kind == "abi" && *sig == "" {
		fmt.Fprintln(errOut, "abi needs -sig")
		return ExitUsage
	}
	data, err := readInput(fs.Arg(0), *raw)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return ExitRejected
	}
	p, err := forensic.New(ctx)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return ExitRejected
	}
	defer p.Close(ctx)
	var res *forensic.Result
	switch kind {
	case "rlp":
		res, err = p.RLP(ctx, data, &l)
	case "evm-tx":
		res, err = p.EVMTx(ctx, data, &l)
	case "btc-tx":
		res, err = p.BTCTx(ctx, data, *network, &l)
	case "abi":
		res, err = p.ABI(ctx, *sig, data, &l)
	}
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return ExitRejected
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if res.Valid {
		_ = enc.Encode(res.Result)
		return ExitOK
	}
	_ = enc.Encode(res)
	fmt.Fprintf(errOut, "rejected: %s at byte %d: %s\n", res.Error.Code, res.Error.Offset, res.Error.Message)
	return ExitRejected
}

func readInput(arg string, raw bool) ([]byte, error) {
	var b []byte
	var err error
	switch {
	case arg == "-":
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 130<<20))
	case strings.HasPrefix(arg, "@"):
		b, err = os.ReadFile(arg[1:])
	default:
		b = []byte(arg)
	}
	if err != nil || raw {
		return b, err
	}
	s := strings.Join(strings.Fields(string(b)), "")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	return hex.DecodeString(s)
}
