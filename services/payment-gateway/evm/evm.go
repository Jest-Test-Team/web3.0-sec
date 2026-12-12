// Package evm holds the EVM primitives the payment firewall needs without a full Ethereum client:
// Keccak-256, EIP-55 addresses, secp256k1 recoverable signatures (low-s, v = 27/28) and EIP-712
// hashing of EIP-3009 TransferWithAuthorization / ReceiveWithAuthorization messages.
package evm

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

// Keccak256 hashes the concatenation of b.
func Keccak256(b ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, x := range b {
		h.Write(x)
	}
	return h.Sum(nil)
}

// ParseAddress decodes a 0x-prefixed 20-byte hex address. Mixed-case input must carry a valid
// EIP-55 checksum.
func ParseAddress(s string) ([20]byte, error) {
	var a [20]byte
	if len(s) != 42 || !strings.HasPrefix(s, "0x") {
		return a, fmt.Errorf("address %q: want 0x and 40 hex digits", s)
	}
	b, err := hex.DecodeString(s[2:])
	if err != nil {
		return a, fmt.Errorf("address %q: %w", s, err)
	}
	copy(a[:], b)
	body := s[2:]
	if body != strings.ToLower(body) && body != strings.ToUpper(body) && Checksum(a) != s {
		return a, fmt.Errorf("address %q: bad EIP-55 checksum", s)
	}
	return a, nil
}

// Checksum renders an address in EIP-55 mixed case.
func Checksum(a [20]byte) string {
	lower := hex.EncodeToString(a[:])
	h := Keccak256([]byte(lower))
	out := []byte("0x" + lower)
	for i := range 40 {
		c := lower[i]
		if c >= 'a' && c <= 'f' && (h[i/2]>>(4*(1-uint(i%2))))&0xf >= 8 {
			out[i+2] = c - 32
		}
	}
	return string(out)
}

// SameAddress compares two hex addresses case-insensitively; invalid input never matches.
func SameAddress(a, b string) bool {
	x, err1 := ParseAddress(strings.ToLower(a))
	y, err2 := ParseAddress(strings.ToLower(b))
	return err1 == nil && err2 == nil && x == y
}

// PubkeyAddress is the Ethereum address of a secp256k1 public key.
func PubkeyAddress(pub *secp256k1.PublicKey) string {
	u := pub.SerializeUncompressed()
	var a [20]byte
	copy(a[:], Keccak256(u[1:])[12:])
	return Checksum(a)
}

var halfN = new(big.Int).Rsh(secp256k1.S256().N, 1)

// SignDigest returns the 65-byte r||s||v signature (v = 27 or 28, low s) of a 32-byte digest.
func SignDigest(k *secp256k1.PrivateKey, digest []byte) []byte {
	c := ecdsa.SignCompact(k, digest, false) // [27+recid] || r || s, canonical low-s
	out := make([]byte, 65)
	copy(out, c[1:])
	out[64] = c[0]
	return out
}

// FromRS turns an (r, s) pair from an external signer (for example an HSM) into r||s||v for the
// given public key: s is normalized to the lower half and v is found by trial recovery.
func FromRS(r, s *big.Int, digest []byte, pub *secp256k1.PublicKey) ([]byte, error) {
	if s.Cmp(halfN) > 0 {
		s = new(big.Int).Sub(secp256k1.S256().N, s)
	}
	sig := make([]byte, 65)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:64])
	for _, v := range []byte{27, 28} {
		sig[64] = v
		got, err := Recover(digest, sig)
		if err == nil && got.IsEqual(pub) {
			return sig, nil
		}
	}
	return nil, errors.New("signature does not recover to the signer's public key")
}

// Recover returns the public key that produced sig (r||s||v, v in {0,1,27,28}) over digest.
// High-s signatures are rejected (EIP-2).
func Recover(digest, sig []byte) (*secp256k1.PublicKey, error) {
	if len(sig) != 65 || len(digest) != 32 {
		return nil, errors.New("want a 65-byte signature over a 32-byte digest")
	}
	if new(big.Int).SetBytes(sig[32:64]).Cmp(halfN) > 0 {
		return nil, errors.New("high-s signature")
	}
	v := sig[64]
	if v < 27 {
		v += 27
	}
	if v != 27 && v != 28 {
		return nil, fmt.Errorf("bad recovery id %d", sig[64])
	}
	c := make([]byte, 65)
	c[0] = v
	copy(c[1:], sig[:64])
	pub, _, err := ecdsa.RecoverCompact(c, digest)
	return pub, err
}

// RecoverAddress returns the checksummed address that signed digest.
func RecoverAddress(digest, sig []byte) (string, error) {
	pub, err := Recover(digest, sig)
	if err != nil {
		return "", err
	}
	return PubkeyAddress(pub), nil
}

// Uint256 parses a non-negative decimal (or 0x hex) integer below 2^256.
func Uint256(s string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(s, 0)
	if !ok || strings.HasPrefix(s, "+") || strings.HasPrefix(s, "0") && len(s) > 1 && !strings.HasPrefix(s, "0x") {
		return nil, fmt.Errorf("%q is not a canonical integer", s)
	}
	if n.Sign() < 0 || n.BitLen() > 256 {
		return nil, fmt.Errorf("%q is out of uint256 range", s)
	}
	return n, nil
}

func word(n *big.Int) []byte { return n.FillBytes(make([]byte, 32)) }

func addrWord(a [20]byte) []byte {
	w := make([]byte, 32)
	copy(w[12:], a[:])
	return w
}

// Domain is an EIP-712 domain with the four standard fields.
type Domain struct {
	Name              string
	Version           string
	ChainID           uint64
	VerifyingContract string
}

var domainType = Keccak256([]byte("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"))

// Separator is the domain separator.
func (d Domain) Separator() ([]byte, error) {
	vc, err := ParseAddress(d.VerifyingContract)
	if err != nil {
		return nil, fmt.Errorf("verifyingContract: %w", err)
	}
	return Keccak256(domainType, Keccak256([]byte(d.Name)), Keccak256([]byte(d.Version)),
		word(new(big.Int).SetUint64(d.ChainID)), addrWord(vc)), nil
}

// Authorization is an EIP-3009 authorization; integers are decimal strings, nonce is 0x + 64 hex.
type Authorization struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Value       string `json:"value"`
	ValidAfter  string `json:"validAfter"`
	ValidBefore string `json:"validBefore"`
	Nonce       string `json:"nonce"`
}

// EIP-3009 primary types.
const (
	TransferWithAuthorization = "TransferWithAuthorization"
	ReceiveWithAuthorization  = "ReceiveWithAuthorization"
)

// AuthorizationDigest is the EIP-712 digest a token contract checks for an EIP-3009 authorization.
func AuthorizationDigest(d Domain, primaryType string, a Authorization) ([]byte, error) {
	if primaryType != TransferWithAuthorization && primaryType != ReceiveWithAuthorization {
		return nil, fmt.Errorf("unsupported primary type %q", primaryType)
	}
	from, err := ParseAddress(a.From)
	if err != nil {
		return nil, fmt.Errorf("from: %w", err)
	}
	to, err := ParseAddress(a.To)
	if err != nil {
		return nil, fmt.Errorf("to: %w", err)
	}
	nums := make([]*big.Int, 3)
	for i, s := range []string{a.Value, a.ValidAfter, a.ValidBefore} {
		if nums[i], err = Uint256(s); err != nil {
			return nil, err
		}
	}
	nonce, err := hex.DecodeString(strings.TrimPrefix(a.Nonce, "0x"))
	if err != nil || len(nonce) != 32 || !strings.HasPrefix(a.Nonce, "0x") {
		return nil, errors.New("nonce: want 0x and 64 hex digits")
	}
	typeHash := Keccak256([]byte(primaryType + "(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"))
	structHash := Keccak256(typeHash, addrWord(from), addrWord(to), word(nums[0]), word(nums[1]), word(nums[2]), nonce)
	sep, err := d.Separator()
	if err != nil {
		return nil, err
	}
	return Keccak256([]byte{0x19, 0x01}, sep, structHash), nil
}

// MustUint parses a uint256 or returns zero.
func MustUint(s string) *big.Int {
	n, err := Uint256(s)
	if err != nil {
		return new(big.Int)
	}
	return n
}
