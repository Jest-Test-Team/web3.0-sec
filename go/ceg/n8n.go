package main

import (
	"context"
	_ "embed"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// A copy of packages/n8n-nodes-crypto-intel/examples/screen-addresses.workflow.json (a test
// keeps them identical).
//
//go:embed assets/screen-addresses.workflow.json
var n8nWorkflow []byte

const n8nUsage = `usage: ceg n8n <command> [flags]

E3 n8n-nodes-crypto-intel: the Crypto Intel community node for n8n.

commands:
  install  [-repo DIR] [-dir ~/.n8n/nodes]   build the node from a repository checkout, pack it,
                                             and install it into n8n's custom nodes folder
                                             (needs pnpm and npm; restart n8n afterwards)
  workflow [-o FILE]                         write the example address-screening workflow;
                                             import it with: n8n import:workflow --input=FILE
`

func init() {
	register("n8n", command{product: "E3", summary: "n8n community node: install into n8n, export the example workflow",
		run: func(ctx context.Context, args []string, out, errOut io.Writer) int {
			if len(args) == 0 {
				fmt.Fprint(errOut, n8nUsage)
				return 2
			}
			fs := flag.NewFlagSet("ceg n8n "+args[0], flag.ContinueOnError)
			fs.SetOutput(errOut)
			switch args[0] {
			case "help", "-h", "--help":
				fmt.Fprint(out, n8nUsage)
				return 0
			case "workflow":
				o := fs.String("o", "", "output file (default stdout)")
				if fs.Parse(args[1:]) != nil {
					return 2
				}
				if *o == "" {
					_, _ = out.Write(n8nWorkflow)
					return 0
				}
				if err := os.WriteFile(*o, n8nWorkflow, 0o644); err != nil {
					fmt.Fprintln(errOut, "error:", err)
					return 1
				}
				fmt.Fprintf(out, "wrote %s; import with: n8n import:workflow --input=%s\n", *o, *o)
				return 0
			case "install":
				home, _ := os.UserHomeDir()
				repo := fs.String("repo", ".", "web3.0-sec repository checkout")
				dir := fs.String("dir", filepath.Join(home, ".n8n", "nodes"), "n8n custom nodes folder")
				if fs.Parse(args[1:]) != nil {
					return 2
				}
				return n8nInstall(ctx, *repo, *dir, out, errOut)
			}
			fmt.Fprintf(errOut, "unknown command %q\n%s", args[0], n8nUsage)
			return 2
		}})
}

func n8nInstall(ctx context.Context, repo, dir string, out, errOut io.Writer) int {
	pkg := filepath.Join(repo, "packages", "n8n-nodes-crypto-intel")
	if _, err := os.Stat(filepath.Join(pkg, "package.json")); err != nil {
		fmt.Fprintf(errOut, "%s is not a web3.0-sec checkout (missing %s); pass -repo\n", repo, pkg)
		return 1
	}
	step := func(dir string, name string, args ...string) (string, bool) {
		fmt.Fprintf(out, "$ %s %s\n", name, strings.Join(args, " "))
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = dir
		cmd.Stderr = errOut
		b, err := cmd.Output()
		if err != nil {
			fmt.Fprintf(errOut, "%s failed: %v\n", name, err)
			return "", false
		}
		return strings.TrimSpace(string(b)), true
	}
	for _, tool := range []string{"pnpm", "npm"} {
		if _, err := exec.LookPath(tool); err != nil {
			fmt.Fprintf(errOut, "%s not found on PATH\n", tool)
			return 1
		}
	}
	if _, ok := step(repo, "pnpm", "--filter", "n8n-nodes-crypto-intel...", "install", "--frozen-lockfile"); !ok {
		return 1
	}
	if _, ok := step(repo, "pnpm", "--filter", "n8n-nodes-crypto-intel...", "build"); !ok {
		return 1
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	absDir, _ := filepath.Abs(dir)
	tgz, ok := step(pkg, "pnpm", "pack", "--pack-destination", absDir)
	if !ok {
		return 1
	}
	lines := strings.Split(tgz, "\n")
	tarball := strings.TrimSpace(lines[len(lines)-1])
	if !filepath.IsAbs(tarball) {
		tarball = filepath.Join(absDir, filepath.Base(tarball))
	}
	if _, err := os.Stat(filepath.Join(absDir, "package.json")); err != nil {
		_ = os.WriteFile(filepath.Join(absDir, "package.json"), []byte("{\n  \"name\": \"installed-nodes\",\n  \"private\": true\n}\n"), 0o644)
	}
	if _, ok := step(absDir, "npm", "install", "--omit=dev", "--no-audit", "--no-fund", tarball); !ok {
		return 1
	}
	fmt.Fprintf(out, "installed into %s; restart n8n (or set N8N_CUSTOM_EXTENSIONS) to load the Crypto Intel node\n", absDir)
	return 0
}
