//go:build go1.27

package signing

import (
	"context"
	"crypto/mldsa"
	"testing"
)

// TestInteropMLDSA checks the embedded RustCrypto ML-DSA-65 against Go's crypto/mldsa: same keys
// from the same FIPS 204 seed, byte-identical deterministic signatures, and mutual verification.
func TestInteropMLDSA(t *testing.T) {
	s := signer(t)
	ctx := context.Background()
	k, err := s.KeyFromSeed(ctx, MlDsa65, seed(5))
	if err != nil {
		t.Fatal(err)
	}
	gsk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed(5))
	if err != nil {
		t.Fatal(err)
	}
	if string(gsk.PublicKey().Bytes()) != string(dec(k.Public)) {
		t.Fatal("public key differs from crypto/mldsa")
	}
	data := []byte("evidence bundle")
	sig, _ := s.Sign(ctx, k, "evidence-bundle", data)
	msg := preimage("evidence-bundle", data)
	if err := mldsa.Verify(gsk.PublicKey(), msg, dec(sig.Sig), &mldsa.Options{}); err != nil {
		t.Fatalf("crypto/mldsa rejects our signature: %v", err)
	}
	gdet, err := gsk.SignDeterministic(msg, &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if string(gdet) != string(dec(sig.Sig)) {
		t.Fatal("deterministic signatures differ between RustCrypto and crypto/mldsa")
	}
	// A randomized (hedged) Go signature verifies through the WASM core.
	gsig, err := gsk.Sign(nil, msg, &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	trust, _ := NewTrustStore(k.PublicOnly())
	r, err := s.Verify(ctx, trust, "evidence-bundle", data, []Signature{{Alg: MlDsa65, Kid: k.Kid, Sig: b64(gsig)}}, nil)
	if err != nil || !r.OK {
		t.Fatalf("hedged crypto/mldsa signature rejected: %+v %v", r, err)
	}
}
