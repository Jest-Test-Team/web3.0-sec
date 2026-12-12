// Package signer holds the payment firewall's pluggable EVM signers. The firewall decides; a
// signer only turns an approved EIP-712 digest into a secp256k1 signature. Backends: a local key
// (from an environment variable or a 0600 file) and, with the pkcs11 build tag, a PKCS#11 HSM
// such as SoftHSM.
package signer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
)

// Signer signs 32-byte digests for one EVM account.
type Signer interface {
	// Address is the EIP-55 address of the account.
	Address() string
	// SignDigest returns r||s||v (65 bytes, v = 27/28, low s).
	SignDigest(ctx context.Context, digest []byte) ([]byte, error)
	// Kind names the backend (local, pkcs11).
	Kind() string
}

// Config selects and configures a signer. Secrets are referenced through environment variables
// or files, never inlined.
type Config struct {
	Kind string `json:"kind"` // local | pkcs11
	// local: hex private key in this environment variable, or in this file (must be 0600).
	KeyEnv  string `json:"key_env,omitempty"`
	KeyFile string `json:"key_file,omitempty"`
	// pkcs11: module path, token label, PIN environment variable and key label.
	Module     string `json:"module,omitempty"`
	TokenLabel string `json:"token_label,omitempty"`
	PINEnv     string `json:"pin_env,omitempty"`
	KeyLabel   string `json:"key_label,omitempty"`
}

// Open builds the signer a config describes.
func Open(c Config) (Signer, error) {
	switch c.Kind {
	case "local", "":
		switch {
		case c.KeyEnv != "":
			v := os.Getenv(c.KeyEnv)
			if v == "" {
				return nil, fmt.Errorf("signer: environment variable %s is empty", c.KeyEnv)
			}
			return NewLocal(v)
		case c.KeyFile != "":
			return LocalFromFile(c.KeyFile)
		}
		return nil, errors.New("signer: local signer needs key_env or key_file")
	case "pkcs11":
		return OpenPKCS11(c)
	}
	return nil, fmt.Errorf("signer: unknown kind %q", c.Kind)
}

// Local signs with an in-process secp256k1 key.
type Local struct {
	k    *secp256k1.PrivateKey
	addr string
}

// NewLocal parses a hex private key (with or without 0x).
func NewLocal(hexKey string) (*Local, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(hexKey), "0x"))
	if err != nil || len(b) != 32 {
		return nil, errors.New("signer: private key must be 32 bytes of hex")
	}
	k := secp256k1.PrivKeyFromBytes(b)
	if k.Key.IsZero() {
		return nil, errors.New("signer: zero private key")
	}
	return &Local{k: k, addr: evm.PubkeyAddress(k.PubKey())}, nil
}

// LocalFromFile reads a hex key from a file that only its owner may read.
func LocalFromFile(path string) (*Local, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("signer: %s is readable by group or others (chmod 600)", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return NewLocal(string(b))
}

// GenerateLocal creates a fresh key and returns the signer and its hex secret.
func GenerateLocal() (*Local, string, error) {
	b := make([]byte, 32)
	for {
		if _, err := rand.Read(b); err != nil {
			return nil, "", err
		}
		if l, err := NewLocal(hex.EncodeToString(b)); err == nil {
			return l, hex.EncodeToString(b), nil
		}
	}
}

func (l *Local) Address() string { return l.addr }
func (l *Local) Kind() string    { return "local" }

func (l *Local) SignDigest(_ context.Context, d []byte) ([]byte, error) {
	if len(d) != 32 {
		return nil, errors.New("signer: digest must be 32 bytes")
	}
	return evm.SignDigest(l.k, d), nil
}
