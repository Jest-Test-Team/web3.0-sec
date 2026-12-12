package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(args ...string) (int, string) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), "ceg sign", args, &out, &errOut)
	return code, out.String() + errOut.String()
}

func TestKeygenSignVerifyManifest(t *testing.T) {
	d := t.TempDir()
	key, pub, file := filepath.Join(d, "k.json"), filepath.Join(d, "k.pub"), filepath.Join(d, "f.txt")
	_ = os.WriteFile(file, []byte("payload"), 0o644)
	if code, out := runCLI("keygen", "-out", key); code != 0 {
		t.Fatal(out)
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", st.Mode())
	}
	if code, _ := runCLI("keygen", "-out", key); code == 0 {
		t.Fatal("keygen overwrote an existing key")
	}
	code, out := runCLI("pubkey", key)
	if code != 0 || strings.Contains(out, "secret") {
		t.Fatal(out)
	}
	_ = os.WriteFile(pub, []byte(out), 0o644)
	sig := filepath.Join(d, "s.json")
	if code, out := runCLI("sign", "-key", key, "-context", "release", "-out", sig, file); code != 0 {
		t.Fatal(out)
	}
	if code, out := runCLI("verify", "-trust", pub, "-context", "release", "-sig", sig, "-stage", "post-quantum", file); code != 0 {
		t.Fatal(out)
	}
	if code, _ := runCLI("verify", "-trust", pub, "-context", "other", "-sig", sig, file); code != 1 {
		t.Fatal("wrong context verified")
	}
	man := filepath.Join(d, "m.json")
	rel := filepath.Join(d, "rel")
	_ = os.MkdirAll(rel, 0o755)
	_ = os.WriteFile(filepath.Join(rel, "a"), []byte("A"), 0o644)
	if code, out := runCLI("manifest-sign", "-subject", "v1", "-key", key, "-out", man, rel); code != 0 {
		t.Fatal(out)
	}
	if code, out := runCLI("manifest-verify", "-manifest", man, "-trust", pub, "-stage", "hybrid", rel); code != 0 {
		t.Fatal(out)
	}
	_ = os.WriteFile(filepath.Join(rel, "b"), []byte("B"), 0o644)
	if code, out := runCLI("manifest-verify", "-manifest", man, "-trust", pub, rel); code != 1 || !strings.Contains(out, `"unexpected"`) {
		t.Fatal(out)
	}
}

// TestRustInterop verifies a manifest signed by the Rust ceg-sign binary, when it is built.
func TestRustInterop(t *testing.T) {
	bin := filepath.Join("..", "..", "..", "target", "debug", "ceg-sign")
	if _, err := os.Stat(bin); err != nil {
		t.Skip("build target/debug/ceg-sign (cargo build -p ceg-signing --features cli) to run")
	}
	d := t.TempDir()
	key, rel, man := filepath.Join(d, "k.json"), filepath.Join(d, "rel"), filepath.Join(d, "m.json")
	_ = os.MkdirAll(filepath.Join(rel, "sub"), 0o755)
	_ = os.WriteFile(filepath.Join(rel, "sub", "x"), []byte("x"), 0o644)
	for _, args := range [][]string{
		{"keygen", "--alg", "ml-dsa-65+ed25519", "--out", key},
		{"manifest-sign", rel, "--subject", "rust", "--key", key, "--out", man},
	} {
		if out, err := exec.Command(bin, args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	pubOut, err := exec.Command(bin, "pubkey", key).Output()
	if err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(d, "k.pub")
	_ = os.WriteFile(pub, pubOut, 0o644)
	if code, out := runCLI("manifest-verify", "-manifest", man, "-trust", pub, "-stage", "post-quantum", rel); code != 0 {
		t.Fatal(out)
	}
}
