//go:build pkcs11 && cgo

package signer

import (
	"context"
	"os"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
)

// Runs against SoftHSM: PGW_PKCS11_MODULE, PGW_PKCS11_TOKEN, PGW_PKCS11_PIN (see README).
func TestPKCS11SoftHSM(t *testing.T) {
	mod := os.Getenv("PGW_PKCS11_MODULE")
	if mod == "" {
		t.Skip("PGW_PKCS11_MODULE not set")
	}
	tok, pin := os.Getenv("PGW_PKCS11_TOKEN"), os.Getenv("PGW_PKCS11_PIN")
	label := "pgw-test-" + t.Name()
	if err := GenerateKeyPair(mod, tok, pin, label); err != nil {
		t.Fatal(err)
	}
	s, err := Open(Config{Kind: "pkcs11", Module: mod, TokenLabel: tok, PINEnv: "PGW_PKCS11_PIN", KeyLabel: label})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		d := evm.Keccak256([]byte{byte(i)})
		sig, err := s.SignDigest(context.Background(), d)
		if err != nil {
			t.Fatal(err)
		}
		if a, err := evm.RecoverAddress(d, sig); err != nil || a != s.Address() {
			t.Fatalf("%d: %v %s %s", i, err, a, s.Address())
		}
	}
}
