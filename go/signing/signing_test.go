package signing

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func signer(t *testing.T) *Signer {
	t.Helper()
	s, err := New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

func seed(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

// preimage is the CEG signing preimage, rebuilt natively to prove the wire format.
func preimage(domain string, data []byte) []byte {
	h := sha256.Sum256(data)
	m := append([]byte("CEG-SIG-v1\x00"+domain+"\x00"), h[:]...)
	return m
}

func dec(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return b
}

func TestEveryAlgorithm(t *testing.T) {
	s := signer(t)
	ctx := context.Background()
	algs, err := s.Algorithms(ctx)
	if err != nil || len(algs) != 4 {
		t.Fatalf("algorithms: %v %v", algs, err)
	}
	data := []byte("release artifact")
	for _, a := range algs {
		k, err := s.KeyFromSeed(ctx, a.Algorithm, seed(1))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := s.Sign(ctx, k, "release", data)
		if err != nil {
			t.Fatal(err)
		}
		if len(dec(sig.Sig)) != a.SignatureBytes || len(dec(k.Public)) != a.PublicKeyBytes {
			t.Errorf("%s: sizes", a.Algorithm)
		}
		trust, err := NewTrustStore(k.PublicOnly())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			domain string
			data   []byte
			want   bool
		}{{"release", data, true}, {"evidence-bundle", data, false}, {"release", []byte("release artifacT"), false}} {
			r, err := s.Verify(ctx, trust, c.domain, c.data, []Signature{sig}, nil)
			if err != nil || r.OK != c.want {
				t.Errorf("%s %s: got %v want %v (%v)", a.Algorithm, c.domain, r, c.want, err)
			}
		}
	}
	if _, err := NewTrustStore(KeyFile{Kid: "x", Secret: "y"}); err == nil {
		t.Fatal("secret key accepted into trust store")
	}
}

// TestInteropEd25519 verifies a WASM-made Ed25519 signature with crypto/ed25519.
func TestInteropEd25519(t *testing.T) {
	s := signer(t)
	ctx := context.Background()
	k, _ := s.KeyFromSeed(ctx, Ed25519, seed(2))
	sig, _ := s.Sign(ctx, k, "release", []byte("x"))
	pub := ed25519.NewKeyFromSeed(seed(2)).Public().(ed25519.PublicKey)
	if string(pub) != string(dec(k.Public)) {
		t.Fatal("public key differs from crypto/ed25519")
	}
	if !ed25519.Verify(pub, preimage("release", []byte("x")), dec(sig.Sig)) {
		t.Fatal("crypto/ed25519 rejects the signature")
	}
}

func TestStagesAndManifest(t *testing.T) {
	s := signer(t)
	ctx := context.Background()
	ed, _ := s.KeyFromSeed(ctx, Ed25519, seed(3))
	comp, _ := s.KeyFromSeed(ctx, MlDsa65Ed25519, seed(4))
	trust, _ := NewTrustStore(ed.PublicOnly(), comp.PublicOnly())
	hybrid, err := s.StagePolicy(ctx, StageHybrid)
	if err != nil || !hybrid.RequireQuantumSafe || !hybrid.RequireClassical {
		t.Fatalf("hybrid policy: %+v %v", hybrid, err)
	}
	data := []byte("d")
	edSig, _ := s.Sign(ctx, ed, "c", data)
	compSig, _ := s.Sign(ctx, comp, "c", data)
	if r, _ := s.Verify(ctx, trust, "c", data, []Signature{edSig}, hybrid); r.OK {
		t.Fatal("classical-only signature passed hybrid")
	}
	if r, _ := s.Verify(ctx, trust, "c", data, []Signature{compSig}, hybrid); !r.OK {
		t.Fatalf("composite failed hybrid: %+v", r)
	}
	plan := Plan{Stages: [][2]string{{"2027-01-01T00:00:00Z", StageHybrid}, {"2029-01-01T00:00:00Z", StagePostQuantum}}}
	p, _ := s.PlanPolicy(ctx, plan, "2030-01-01T00:00:00Z")
	if r, _ := s.Verify(ctx, trust, "c", data, []Signature{edSig}, p); r.OK {
		t.Fatal("classical signature passed post-quantum")
	}

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "bin", "agent"), []byte("ELF"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "README"), []byte("hi"), 0o644)
	files, err := ScanDir(dir)
	if err != nil || len(files) != 2 || files[1].Path != "bin/agent" {
		t.Fatalf("scan: %+v %v", files, err)
	}
	sm, err := s.ManifestSign(ctx, "agent v1", "2026-12-12T00:00:00Z", files, comp)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.ManifestVerify(ctx, sm, trust, hybrid, files)
	if err != nil || !r.OK {
		t.Fatalf("manifest verify: %+v %v", r, err)
	}
	_ = os.WriteFile(filepath.Join(dir, "bin", "agent"), []byte("ELF!"), 0o644)
	files, _ = ScanDir(dir)
	r, _ = s.ManifestVerify(ctx, sm, trust, nil, files)
	if r.OK || r.Files == nil || strings.Join(r.Files.Modified, ",") != "bin/agent" {
		t.Fatalf("tampered manifest: %+v", r)
	}
}
