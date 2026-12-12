package signer

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
)

func TestLocalSigner(t *testing.T) {
	l, secret, err := GenerateLocal()
	if err != nil {
		t.Fatal(err)
	}
	d := evm.Keccak256([]byte("digest"))
	sig, err := l.SignDigest(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := evm.RecoverAddress(d, sig); err != nil || a != l.Address() {
		t.Fatalf("%v %s %s", err, a, l.Address())
	}
	t.Setenv("PGW_TEST_KEY", "0x"+secret)
	s, err := Open(Config{Kind: "local", KeyEnv: "PGW_TEST_KEY"})
	if err != nil || s.Address() != l.Address() {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "k")
	os.WriteFile(p, []byte(secret), 0o644)
	if _, err := Open(Config{KeyFile: p}); err == nil {
		t.Fatal("world-readable key file accepted")
	}
	os.Chmod(p, 0o600)
	if s, err := Open(Config{KeyFile: p}); err != nil || s.Address() != l.Address() {
		t.Fatal(err)
	}
	if _, err := NewLocal("00"); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := Open(Config{Kind: "nope"}); err == nil {
		t.Fatal("unknown kind accepted")
	}
}
