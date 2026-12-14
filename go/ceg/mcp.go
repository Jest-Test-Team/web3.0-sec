package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
)

// mcpServers maps `ceg mcp <name>` to the published npm package of an MCP server.
var mcpServers = map[string]struct{ pkg, product, about string }{
	"intel":         {"@jef-ai/crypto-intel-mcp", "E2", "crypto intelligence tools (risk, labels, sanctions) over MCP"},
	"investigation": {"@jef-ai/crypto-investigation-mcp", "H5", "blockchain investigation tools (tracing, clustering, labels as of) over MCP"},
}

func init() {
	register("mcp", command{product: "E2/H5", summary: "run an MCP server: intel (E2) or investigation (H5), via npx",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
				w := out
				if len(args) == 0 {
					w = errOut
				}
				fmt.Fprintln(w, "usage: ceg mcp <intel|investigation> [server args…]\n\nRuns the published MCP server with npx (Node.js 20+ required); arguments and")
				fmt.Fprintln(w, "environment pass through, and stdio is the MCP transport unless the server is told otherwise.\n\nservers:")
				for _, n := range []string{"intel", "investigation"} {
					s := mcpServers[n]
					fmt.Fprintf(w, "  %-14s %-3s %s (%s)\n", n, s.product, s.about, s.pkg)
				}
				if len(args) == 0 {
					return 2
				}
				return 0
			}
			s, ok := mcpServers[args[0]]
			if !ok {
				fmt.Fprintf(errOut, "unknown MCP server %q (intel, investigation)\n", args[0])
				return 2
			}
			return execPassthrough(ctx, "npx", append([]string{"-y", s.pkg + "@latest"}, args[1:]...), errOut)
		}})
}

// execPassthrough runs a tool with the caller's stdio and returns its exit code.
func execPassthrough(ctx context.Context, name string, args []string, errOut io.Writer) int {
	path, err := exec.LookPath(name)
	if err != nil {
		fmt.Fprintf(errOut, "%s not found on PATH: install Node.js 20+ (https://nodejs.org)\n", name)
		return 1
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	return 0
}
