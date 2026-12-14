package attest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"
)

// Quoter produces evidence for a nonce.
type Quoter interface {
	Quote(nonce []byte, events []Event) (*Evidence, error)
	PublicKey() string
	Close() error
}

// Software signs quotes with an ECDSA P-256 key held in a file. It is for development and
// CI: the key is not hardware-bound, and verifiers report SOFTWARE_ROOT_OF_TRUST.
type Software struct {
	key *ecdsa.PrivateKey
}

// GenerateKey writes a new PKCS#8 PEM key with mode 0600 (refusing to overwrite).
func GenerateKey(path string) (*Software, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		return nil, err
	}
	return &Software{key: k}, nil
}

// LoadKey reads a PKCS#8 PEM ECDSA P-256 key.
func LoadKey(path string) (*Software, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: no PEM block", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("key is not ECDSA P-256")
	}
	return &Software{key: ek}, nil
}

// PublicKey returns the SEC1 uncompressed public key, hex.
func (s *Software) PublicKey() string {
	pk, err := s.key.PublicKey.ECDH()
	if err != nil {
		return ""
	}
	return hex.EncodeToString(pk.Bytes())
}

// Close is a no-op.
func (s *Software) Close() error { return nil }

// Quote builds and signs a TPM-format quote over the replayed event log.
func (s *Software) Quote(nonce []byte, events []Event) (*Evidence, error) {
	if len(nonce) == 0 || len(nonce) > 64 {
		return nil, errors.New("nonce must be 1..64 bytes")
	}
	pcrs, err := Replay(events)
	if err != nil {
		return nil, err
	}
	if len(pcrs) == 0 {
		pcrs[DefaultPCR] = [32]byte{}
	}
	pub, _ := hex.DecodeString(s.PublicKey())
	name := sha256.Sum256(pub)
	attest := buildAttest(append([]byte{0x00, 0x0b}, name[:]...), nonce, uint64(time.Now().UnixMilli()), pcrs)
	digest := sha256.Sum256(attest)
	r, sv, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	return &Evidence{
		Spec:      "ceg-attest/1",
		Mode:      "software",
		Attest:    hex.EncodeToString(attest),
		Signature: hex.EncodeToString(tpmtSignature(pad32(r), pad32(sv))),
		PublicKey: s.PublicKey(),
		PCRs:      PCRHex(pcrs),
		EventLog:  events,
		Host:      host,
	}, nil
}

func pad32(x *big.Int) []byte {
	b := make([]byte, 32)
	return x.FillBytes(b)
}
