package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invoke(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), "ceg attest", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestFlow(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "ak.pem")
	ev := filepath.Join(dir, "evidence.json")
	pol := filepath.Join(dir, "policy.json")
	if c, _, e := invoke("keygen", "-key", key); c != 0 {
		t.Fatal(e)
	}
	if c, out, e := invoke("measure", "-manifest", "../examples/manifest.json"); c != 0 || !strings.Contains(out, "signer.toml") {
		t.Fatal(c, e)
	}
	if c, _, e := invoke("quote", "-manifest", "../examples/manifest.json", "-key", key, "-nonce", "abcd", "-o", ev); c != 0 {
		t.Fatal(e)
	}
	if c, _, e := invoke("policy", "-evidence", ev, "-o", pol); c != 0 {
		t.Fatal(e)
	}
	if c, out, e := invoke("verify", "-evidence", ev, "-nonce", "abcd", "-policy", pol); c != ExitOK || !strings.Contains(out, `"trusted": true`) {
		t.Fatal(c, e)
	}
	if c, _, _ := invoke("verify", "-evidence", ev, "-nonce", "abce", "-policy", pol); c != ExitUntrusted {
		t.Fatal("wrong nonce trusted", c)
	}
	if c, _, _ := invoke("quote", "-manifest", "../examples/manifest.json", "-nonce", "ab"); c != ExitUsage {
		t.Fatal("quote without -tpm/-key")
	}
	if _, err := os.Stat(pol); err != nil {
		t.Fatal(err)
	}
}
