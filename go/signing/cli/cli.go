// Package cli implements `ceg sign`: post-quantum-ready signing for files and release manifests.
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Jest-Test-Team/web3.0-sec/go/signing"
)

const (
	exitError = 1
	exitUsage = 64
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

const usage = `usage: %[1]s <command> [flags]

  keygen [-alg ml-dsa-65+ed25519] -out key.json            new key (file mode 600); prints the kid
  pubkey key.json                                           public part of a key file
  sign -key key.json... -context C -out sig.json FILE
  verify -trust pub.json... -context C -sig sig.json [-stage hybrid] [-min N] FILE     exit 1 if invalid
  manifest-sign -subject S -key key.json... -out manifest.json DIR
  manifest-verify -manifest manifest.json -trust pub.json... [-stage hybrid] DIR      exit 1 if invalid
  algorithms                                                algorithm registry
`

func emit(out io.Writer, v any) {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func trust(paths []string) (*signing.TrustStore, error) {
	t := &signing.TrustStore{}
	for _, p := range paths {
		k, err := signing.LoadKey(p)
		if err != nil {
			return nil, err
		}
		if err := t.Add(k, p); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func policy(ctx context.Context, s *signing.Signer, stage string, min int) (*signing.VerifyPolicy, error) {
	p := &signing.VerifyPolicy{MinSignatures: 1}
	if stage != "" {
		var err error
		if p, err = s.StagePolicy(ctx, stage); err != nil {
			return nil, err
		}
	}
	if min > 0 {
		p.MinSignatures = min
	}
	return p, nil
}

// Run executes the CLI and returns the exit code.
func Run(ctx context.Context, name string, args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" || args[0] == "--help" {
		fmt.Fprintf(errOut, usage, name)
		if len(args) == 0 {
			return exitUsage
		}
		return 0
	}
	s, err := signing.New(ctx)
	if err != nil {
		fmt.Fprintf(errOut, "%s: %v\n", name, err)
		return exitError
	}
	defer s.Close(ctx)
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(errOut)
	var keys, trusts multi
	alg := fs.String("alg", signing.MlDsa65Ed25519, "algorithm")
	outPath := fs.String("out", "", "output file")
	domain := fs.String("context", "", "signing context (domain separation)")
	sigPath := fs.String("sig", "", "signature file")
	stage := fs.String("stage", "", "migration stage: classical, hybrid, post-quantum")
	min := fs.Int("min", 0, "minimum valid signatures from distinct keys")
	subject := fs.String("subject", "", "manifest subject")
	manifest := fs.String("manifest", "", "signed manifest file")
	fs.Var(&keys, "key", "private key file (repeatable)")
	fs.Var(&trusts, "trust", "trusted public key file (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return exitUsage
	}
	code, err := run(ctx, s, args[0], fs.Args(), runOpts{*alg, *outPath, *domain, *sigPath, *stage, *min, *subject, *manifest, keys, trusts}, out)
	if err != nil {
		fmt.Fprintf(errOut, "%s %s: %v\n", name, args[0], err)
		return exitError
	}
	if code == exitUsage {
		fmt.Fprintf(errOut, usage, name)
	}
	return code
}

type runOpts struct {
	alg, out, domain, sig, stage string
	min                          int
	subject, manifest            string
	keys, trust                  []string
}

func loadKeys(paths []string) ([]signing.KeyFile, error) {
	var ks []signing.KeyFile
	for _, p := range paths {
		k, err := signing.LoadKey(p)
		if err != nil {
			return nil, err
		}
		ks = append(ks, k)
	}
	return ks, nil
}

func run(ctx context.Context, s *signing.Signer, cmd string, pos []string, o runOpts, out io.Writer) (int, error) {
	switch cmd {
	case "keygen":
		if o.out == "" {
			return exitUsage, nil
		}
		k, err := s.Keygen(ctx, o.alg)
		if err != nil {
			return 0, err
		}
		b, _ := json.MarshalIndent(k, "", "  ")
		f, err := os.OpenFile(o.out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return 0, err
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			f.Close()
			return 0, err
		}
		if err := f.Close(); err != nil {
			return 0, err
		}
		fmt.Fprintln(out, k.Kid)
	case "pubkey":
		if len(pos) != 1 {
			return exitUsage, nil
		}
		k, err := signing.LoadKey(pos[0])
		if err != nil {
			return 0, err
		}
		pk, err := s.PublicKey(ctx, k)
		if err != nil {
			return 0, err
		}
		emit(out, pk)
	case "sign":
		if len(pos) != 1 || o.domain == "" || o.out == "" || len(o.keys) == 0 {
			return exitUsage, nil
		}
		data, err := os.ReadFile(pos[0])
		if err != nil {
			return 0, err
		}
		ks, err := loadKeys(o.keys)
		if err != nil {
			return 0, err
		}
		var sigs []signing.Signature
		for _, k := range ks {
			sig, err := s.Sign(ctx, k, o.domain, data)
			if err != nil {
				return 0, err
			}
			sigs = append(sigs, sig)
		}
		b, _ := json.MarshalIndent(sigs, "", "  ")
		return 0, os.WriteFile(o.out, append(b, '\n'), 0o644)
	case "verify":
		if len(pos) != 1 || o.domain == "" || o.sig == "" {
			return exitUsage, nil
		}
		data, err := os.ReadFile(pos[0])
		if err != nil {
			return 0, err
		}
		var sigs []signing.Signature
		if err := readJSON(o.sig, &sigs); err != nil {
			return 0, err
		}
		t, err := trust(o.trust)
		if err != nil {
			return 0, err
		}
		p, err := policy(ctx, s, o.stage, o.min)
		if err != nil {
			return 0, err
		}
		r, err := s.Verify(ctx, t, o.domain, data, sigs, p)
		if err != nil {
			return 0, err
		}
		emit(out, r)
		if !r.OK {
			return 1, nil
		}
	case "manifest-sign":
		if len(pos) != 1 || o.subject == "" || o.out == "" || len(o.keys) == 0 {
			return exitUsage, nil
		}
		files, err := signing.ScanDir(pos[0])
		if err != nil {
			return 0, err
		}
		ks, err := loadKeys(o.keys)
		if err != nil {
			return 0, err
		}
		sm, err := s.ManifestSign(ctx, o.subject, "", files, ks...)
		if err != nil {
			return 0, err
		}
		b, _ := json.MarshalIndent(sm, "", "  ")
		if err := os.WriteFile(o.out, append(b, '\n'), 0o644); err != nil {
			return 0, err
		}
		fmt.Fprintf(out, "%d files signed by %d key(s)\n", len(sm.Manifest.Files), len(sm.Signatures))
	case "manifest-verify":
		if len(pos) != 1 || o.manifest == "" {
			return exitUsage, nil
		}
		var sm signing.SignedManifest
		if err := readJSON(o.manifest, &sm); err != nil {
			return 0, err
		}
		files, err := signing.ScanDir(pos[0])
		if err != nil {
			return 0, err
		}
		t, err := trust(o.trust)
		if err != nil {
			return 0, err
		}
		p, err := policy(ctx, s, o.stage, o.min)
		if err != nil {
			return 0, err
		}
		r, err := s.ManifestVerify(ctx, &sm, t, p, files)
		if err != nil {
			return 0, err
		}
		emit(out, r)
		if !r.OK {
			return 1, nil
		}
	case "algorithms":
		a, err := s.Algorithms(ctx)
		if err != nil {
			return 0, err
		}
		emit(out, a)
	default:
		return exitUsage, nil
	}
	return 0, nil
}
