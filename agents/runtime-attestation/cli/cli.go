// Package cli implements `ceg attest` and the standalone `runtime-attestation` command (N8).
package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/agents/runtime-attestation/attest"
)

// Exit codes.
const (
	ExitOK        = 0
	ExitError     = 1
	ExitUsage     = 2
	ExitUntrusted = 3
)

const usageText = `usage: %[1]s <command> [flags]

Wallet Runtime Attestation (N8): measure a wallet/signer runtime, quote the measurements with a
TPM 2.0 (or a software key for development), and verify quotes against reference values.

commands:
  keygen  -key FILE                         create a software attestation key (ECDSA P-256, 0600)
  measure -manifest FILE [-o FILE]          hash the files a manifest lists, in order
  quote   -manifest FILE -nonce HEX|random  produce evidence
          [-tpm /dev/tpmrm0|tcp://127.0.0.1:2321 | -key FILE] [-o FILE]
  policy  -evidence FILE [-require-tpm] [-o FILE]
                                            derive reference values from known-good evidence
  verify  -evidence FILE -nonce HEX [-policy FILE]
                                            exit 0 trusted, 3 not trusted
  serve   [-addr 127.0.0.1:8097] -policy FILE [-api-key K]
                                            verifier service: POST /v1/nonce, POST /v1/verify
  attest  -server URL -manifest FILE [-tpm …|-key FILE] [-api-key K]
                                            get a nonce from a verifier service, quote, submit

env: CEG_ATTEST_TPM, CEG_ATTEST_KEY, CEG_ATTEST_ADDR, CEG_ATTEST_API_KEYS (comma-separated),
     CEG_ATTEST_API_KEY (client)
`

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// Run executes the CLI.
func Run(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintf(errOut, usageText, prog)
		return ExitUsage
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet(prog+" "+cmd, flag.ContinueOnError)
	fs.SetOutput(errOut)
	fail := func(err error) int {
		fmt.Fprintln(errOut, "error:", err)
		return ExitError
	}
	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprintf(out, usageText, prog)
		return ExitOK
	case "keygen":
		key := fs.String("key", env("CEG_ATTEST_KEY", ""), "key file to create")
		if fs.Parse(rest) != nil || *key == "" {
			return ExitUsage
		}
		s, err := attest.GenerateKey(*key)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(out, "{\"key\": %q, \"public_key\": %q}\n", *key, s.PublicKey())
		return ExitOK
	case "measure":
		man := fs.String("manifest", "", "manifest JSON")
		o := fs.String("o", "", "output file")
		if fs.Parse(rest) != nil || *man == "" {
			return ExitUsage
		}
		m, err := attest.LoadManifest(*man)
		if err != nil {
			return fail(err)
		}
		ev, err := attest.Measure(m)
		if err != nil {
			return fail(err)
		}
		pcrs, _ := attest.Replay(ev)
		return emit(out, errOut, *o, map[string]any{"event_log": ev, "pcrs": attest.PCRHex(pcrs)})
	case "quote", "attest":
		man := fs.String("manifest", "", "manifest JSON")
		nonceArg := fs.String("nonce", "", "hex nonce, or 'random'")
		tpm := fs.String("tpm", env("CEG_ATTEST_TPM", ""), "TPM device or tcp://host:port (swtpm)")
		key := fs.String("key", env("CEG_ATTEST_KEY", ""), "software key file")
		o := fs.String("o", "", "output file")
		server := fs.String("server", "", "verifier URL (attest)")
		apiKey := fs.String("api-key", env("CEG_ATTEST_API_KEY", ""), "verifier API key (attest)")
		if fs.Parse(rest) != nil || *man == "" || (*tpm == "") == (*key == "") {
			fmt.Fprintln(errOut, "need -manifest and exactly one of -tpm or -key")
			return ExitUsage
		}
		if cmd == "attest" && *server == "" {
			fmt.Fprintln(errOut, "attest needs -server")
			return ExitUsage
		}
		m, err := attest.LoadManifest(*man)
		if err != nil {
			return fail(err)
		}
		events, err := attest.Measure(m)
		if err != nil {
			return fail(err)
		}
		var q attest.Quoter
		if *tpm != "" {
			q, err = attest.OpenTPM(*tpm)
		} else {
			q, err = attest.LoadKey(*key)
		}
		if err != nil {
			return fail(err)
		}
		defer q.Close()
		client := &verifierClient{base: strings.TrimRight(*server, "/"), key: *apiKey}
		var nonce []byte
		switch {
		case cmd == "attest":
			nonce, err = client.nonce(ctx)
		case *nonceArg == "random":
			nonce = make([]byte, 32)
			_, err = rand.Read(nonce)
		default:
			nonce, err = hex.DecodeString(strings.TrimPrefix(*nonceArg, "0x"))
			if err == nil && len(nonce) == 0 {
				err = fmt.Errorf("-nonce is required (hex from the verifier, or 'random')")
			}
		}
		if err != nil {
			return fail(err)
		}
		ev, err := q.Quote(nonce, events)
		if err != nil {
			return fail(err)
		}
		if cmd == "quote" {
			if *nonceArg == "random" {
				fmt.Fprintf(errOut, "nonce %x\n", nonce)
			}
			return emit(out, errOut, *o, ev)
		}
		v, err := client.verify(ctx, ev, nonce)
		if err != nil {
			return fail(err)
		}
		if code := emit(out, errOut, *o, v); code != ExitOK {
			return code
		}
		if !v.Trusted {
			return ExitUntrusted
		}
		return ExitOK
	case "policy":
		evf := fs.String("evidence", "", "evidence JSON")
		req := fs.Bool("require-tpm", false, "refuse software-mode evidence")
		o := fs.String("o", "", "output file")
		if fs.Parse(rest) != nil || *evf == "" {
			return ExitUsage
		}
		var ev attest.Evidence
		if err := readJSON(*evf, &ev); err != nil {
			return fail(err)
		}
		return emit(out, errOut, *o, attest.PolicyFrom(&ev, *req))
	case "verify":
		evf := fs.String("evidence", "", "evidence JSON")
		nonceArg := fs.String("nonce", "", "expected nonce, hex")
		pol := fs.String("policy", "", "policy JSON")
		if fs.Parse(rest) != nil || *evf == "" || *nonceArg == "" {
			return ExitUsage
		}
		var ev attest.Evidence
		if err := readJSON(*evf, &ev); err != nil {
			return fail(err)
		}
		var p attest.Policy
		if *pol != "" {
			if err := readJSON(*pol, &p); err != nil {
				return fail(err)
			}
		}
		nonce, err := hex.DecodeString(strings.TrimPrefix(*nonceArg, "0x"))
		if err != nil {
			return fail(fmt.Errorf("nonce: %w", err))
		}
		v, err := attest.NewVerifier(ctx)
		if err != nil {
			return fail(err)
		}
		defer v.Close(ctx)
		verdict, err := v.Verify(ctx, &ev, nonce, &p)
		if err != nil {
			return fail(err)
		}
		emit(out, errOut, "", verdict)
		if !verdict.Trusted {
			for _, f := range verdict.Failures {
				fmt.Fprintln(errOut, "FAIL", f)
			}
			return ExitUntrusted
		}
		return ExitOK
	case "serve":
		addr := fs.String("addr", env("CEG_ATTEST_ADDR", "127.0.0.1:8097"), "listen address")
		pol := fs.String("policy", env("CEG_ATTEST_POLICY", ""), "policy JSON")
		var keys multi
		fs.Var(&keys, "api-key", "accepted API key (repeatable)")
		ttl := fs.Duration("nonce-ttl", 5*time.Minute, "nonce lifetime")
		if fs.Parse(rest) != nil || *pol == "" {
			fmt.Fprintln(errOut, "serve needs -policy")
			return ExitUsage
		}
		if e := os.Getenv("CEG_ATTEST_API_KEYS"); e != "" {
			keys = append(keys, strings.Split(e, ",")...)
		}
		var p attest.Policy
		if err := readJSON(*pol, &p); err != nil {
			return fail(err)
		}
		v, err := attest.NewVerifier(ctx)
		if err != nil {
			return fail(err)
		}
		defer v.Close(ctx)
		ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		log := slog.New(slog.NewJSONHandler(errOut, nil))
		log.Info("runtime attestation verifier listening", "addr", *addr, "auth", len(keys) > 0)
		if err := attest.Serve(ctx, *addr, &attest.Server{V: v, Policy: &p, TTL: *ttl, Keys: attest.HashKeys(keys), Log: log}); err != nil {
			return fail(err)
		}
		return ExitOK
	}
	fmt.Fprintf(errOut, "%s: unknown command %q\n", prog, cmd)
	fmt.Fprintf(errOut, usageText, prog)
	return ExitUsage
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func emit(out, errOut io.Writer, path string, v any) int {
	b, _ := json.MarshalIndent(v, "", "  ")
	b = append(b, '\n')
	if path == "" {
		_, _ = out.Write(b)
		return ExitOK
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return ExitError
	}
	return ExitOK
}

type verifierClient struct {
	base, key string
}

func (c *verifierClient) do(ctx context.Context, path string, body any, out any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", c.base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.key != "" {
		req.Header.Set("Authorization", "Bearer "+c.key)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: %s %s", path, resp.Status, strings.TrimSpace(string(data)))
	}
	return json.Unmarshal(data, out)
}

func (c *verifierClient) nonce(ctx context.Context) ([]byte, error) {
	var r struct{ Nonce string }
	if err := c.do(ctx, "/v1/nonce", map[string]any{}, &r); err != nil {
		return nil, err
	}
	return hex.DecodeString(r.Nonce)
}

func (c *verifierClient) verify(ctx context.Context, ev *attest.Evidence, nonce []byte) (*attest.Verdict, error) {
	var v attest.Verdict
	err := c.do(ctx, "/v1/verify", map[string]any{"evidence": ev, "nonce": hex.EncodeToString(nonce)}, &v)
	return &v, err
}
