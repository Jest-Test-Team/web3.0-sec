// Package ethtx encodes, signs and decodes legacy EIP-155 Ethereum transactions (value transfers
// from custody wallets), with a minimal RLP implementation.
package ethtx

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
)

// Tx is a legacy transaction.
type Tx struct {
	Nonce    uint64
	GasPrice *big.Int
	Gas      uint64
	To       [20]byte
	Value    *big.Int
	Data     []byte
}

// Signer signs a 32-byte digest, returning r||s||v with v = 27/28 (HSM, local key, ...).
type Signer interface {
	SignDigest(ctx context.Context, digest []byte) ([]byte, error)
}

// Signed is a signed transaction.
type Signed struct {
	Tx      Tx
	ChainID uint64
	From    string // EIP-55
	Raw     []byte
	Hash    string // 0x...
}

// RawHex is the 0x-prefixed raw transaction.
func (s *Signed) RawHex() string { return "0x" + hex.EncodeToString(s.Raw) }

func (t Tx) fields() []any {
	return []any{u(t.Nonce), bi(t.GasPrice), u(t.Gas), t.To[:], bi(t.Value), t.Data}
}

// SigningHash is keccak256(rlp([nonce, gasPrice, gas, to, value, data, chainID, 0, 0])).
func (t Tx) SigningHash(chainID uint64) []byte {
	return evm.Keccak256(encode(append(t.fields(), u(chainID), u(0), u(0))))
}

// Sign signs t for chainID.
func Sign(ctx context.Context, s Signer, t Tx, chainID uint64) (*Signed, error) {
	h := t.SigningHash(chainID)
	sig, err := s.SignDigest(ctx, h)
	if err != nil {
		return nil, err
	}
	if len(sig) != 65 || (sig[64] != 27 && sig[64] != 28) {
		return nil, errors.New("ethtx: signer returned a malformed signature")
	}
	from, err := evm.RecoverAddress(h, sig)
	if err != nil {
		return nil, err
	}
	v := new(big.Int).SetUint64(uint64(sig[64]-27) + chainID*2 + 35)
	raw := encode(append(t.fields(), bi(v), trim(sig[:32]), trim(sig[32:64])))
	return &Signed{Tx: t, ChainID: chainID, From: from, Raw: raw, Hash: "0x" + hex.EncodeToString(evm.Keccak256(raw))}, nil
}

// Decode parses a signed legacy EIP-155 transaction and recovers its sender.
func Decode(raw []byte) (*Signed, error) {
	item, rest, err := decode(raw)
	if err != nil {
		return nil, err
	}
	l, ok := item.([]any)
	if len(rest) != 0 || !ok || len(l) != 9 {
		return nil, errors.New("ethtx: not a legacy transaction")
	}
	b := make([][]byte, 9)
	for i, x := range l {
		if b[i], ok = x.([]byte); !ok {
			return nil, errors.New("ethtx: nested list in transaction")
		}
	}
	if len(b[3]) != 20 {
		return nil, errors.New("ethtx: contract creation not supported")
	}
	t := Tx{Nonce: new(big.Int).SetBytes(b[0]).Uint64(), GasPrice: new(big.Int).SetBytes(b[1]), Gas: new(big.Int).SetBytes(b[2]).Uint64(),
		Value: new(big.Int).SetBytes(b[4]), Data: b[5]}
	copy(t.To[:], b[3])
	v := new(big.Int).SetBytes(b[6]).Uint64()
	if v < 35 {
		return nil, errors.New("ethtx: not EIP-155")
	}
	chainID := (v - 35) / 2
	sig := make([]byte, 65)
	if len(b[7]) > 32 || len(b[8]) > 32 {
		return nil, errors.New("ethtx: bad signature")
	}
	copy(sig[32-len(b[7]):32], b[7])
	copy(sig[64-len(b[8]):64], b[8])
	sig[64] = byte((v-35)%2) + 27
	from, err := evm.RecoverAddress(t.SigningHash(chainID), sig)
	if err != nil {
		return nil, fmt.Errorf("ethtx: %w", err)
	}
	return &Signed{Tx: t, ChainID: chainID, From: from, Raw: raw, Hash: "0x" + hex.EncodeToString(evm.Keccak256(raw))}, nil
}

func u(n uint64) []byte { return trim(new(big.Int).SetUint64(n).Bytes()) }
func bi(n *big.Int) []byte {
	if n == nil {
		return nil
	}
	return n.Bytes()
}
func trim(b []byte) []byte {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	return b
}

func encode(items []any) []byte {
	var payload []byte
	for _, it := range items {
		switch v := it.(type) {
		case []byte:
			payload = append(payload, encBytes(v)...)
		case []any:
			payload = append(payload, encode(v)...)
		}
	}
	return append(header(0xc0, len(payload)), payload...)
}

func encBytes(b []byte) []byte {
	if len(b) == 1 && b[0] < 0x80 {
		return b
	}
	return append(header(0x80, len(b)), b...)
}

func header(base byte, n int) []byte {
	if n <= 55 {
		return []byte{base + byte(n)}
	}
	l := new(big.Int).SetInt64(int64(n)).Bytes()
	return append([]byte{base + 55 + byte(len(l))}, l...)
}

func decode(b []byte) (any, []byte, error) {
	if len(b) == 0 {
		return nil, nil, errors.New("rlp: empty")
	}
	p := b[0]
	switch {
	case p < 0x80:
		return b[:1], b[1:], nil
	case p < 0xc0:
		n, off, err := length(b, 0x80)
		if err != nil {
			return nil, nil, err
		}
		return b[off : off+n], b[off+n:], nil
	default:
		n, off, err := length(b, 0xc0)
		if err != nil {
			return nil, nil, err
		}
		body, rest := b[off:off+n], b[off+n:]
		var out []any
		for len(body) > 0 {
			var it any
			if it, body, err = decode(body); err != nil {
				return nil, nil, err
			}
			out = append(out, it)
		}
		return out, rest, nil
	}
}

func length(b []byte, base byte) (int, int, error) {
	p := b[0] - base
	if p <= 55 {
		if 1+int(p) > len(b) {
			return 0, 0, errors.New("rlp: truncated")
		}
		return int(p), 1, nil
	}
	ll := int(p - 55)
	if ll > 4 || 1+ll > len(b) {
		return 0, 0, errors.New("rlp: bad length")
	}
	n := int(new(big.Int).SetBytes(b[1 : 1+ll]).Int64())
	if 1+ll+n > len(b) {
		return 0, 0, errors.New("rlp: truncated")
	}
	return n, 1 + ll, nil
}
