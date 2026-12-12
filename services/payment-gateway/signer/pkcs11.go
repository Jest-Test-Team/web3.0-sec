//go:build pkcs11 && cgo

package signer

import (
	"context"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"os"
	"sync"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/miekg/pkcs11"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
)

// OIDSecp256k1 is the DER-encoded named-curve OID 1.3.132.0.10 (CKA_EC_PARAMS).
var OIDSecp256k1 = []byte{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a}

// PKCS11 signs with a secp256k1 private key held in a PKCS#11 token. The key never leaves it.
type PKCS11 struct {
	mu   sync.Mutex
	ctx  *pkcs11.Ctx
	sess pkcs11.SessionHandle
	key  pkcs11.ObjectHandle
	pub  *secp256k1.PublicKey
	addr string
}

// OpenPKCS11 logs in to the token and finds the key pair by label.
func OpenPKCS11(c Config) (Signer, error) {
	p := pkcs11.New(c.Module)
	if p == nil {
		return nil, fmt.Errorf("signer: cannot load PKCS#11 module %s", c.Module)
	}
	if err := p.Initialize(); err != nil && !errors.Is(err, pkcs11.Error(pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED)) {
		return nil, fmt.Errorf("signer: initialize: %w", err)
	}
	slot, err := findSlot(p, c.TokenLabel)
	if err != nil {
		return nil, err
	}
	sess, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return nil, fmt.Errorf("signer: open session: %w", err)
	}
	pin := os.Getenv(c.PINEnv)
	if pin == "" {
		return nil, fmt.Errorf("signer: PIN environment variable %q is empty", c.PINEnv)
	}
	if err := p.Login(sess, pkcs11.CKU_USER, pin); err != nil && !errors.Is(err, pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN)) {
		return nil, fmt.Errorf("signer: login: %w", err)
	}
	priv, err := findOne(p, sess, pkcs11.CKO_PRIVATE_KEY, c.KeyLabel)
	if err != nil {
		return nil, err
	}
	pubH, err := findOne(p, sess, pkcs11.CKO_PUBLIC_KEY, c.KeyLabel)
	if err != nil {
		return nil, err
	}
	attrs, err := p.GetAttributeValue(sess, pubH, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil)})
	if err != nil {
		return nil, fmt.Errorf("signer: read EC point: %w", err)
	}
	var point []byte
	if _, err := asn1.Unmarshal(attrs[0].Value, &point); err != nil {
		point = attrs[0].Value // some tokens return the raw point
	}
	pub, err := secp256k1.ParsePubKey(point)
	if err != nil {
		return nil, fmt.Errorf("signer: key %q is not a secp256k1 key: %w", c.KeyLabel, err)
	}
	return &PKCS11{ctx: p, sess: sess, key: priv, pub: pub, addr: evm.PubkeyAddress(pub)}, nil
}

func findSlot(p *pkcs11.Ctx, label string) (uint, error) {
	slots, err := p.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("signer: slots: %w", err)
	}
	for _, s := range slots {
		ti, err := p.GetTokenInfo(s)
		if err == nil && ti.Label == label {
			return s, nil
		}
	}
	return 0, fmt.Errorf("signer: no token labelled %q", label)
}

func findOne(p *pkcs11.Ctx, sess pkcs11.SessionHandle, class uint, label string) (pkcs11.ObjectHandle, error) {
	tmpl := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_CLASS, class), pkcs11.NewAttribute(pkcs11.CKA_LABEL, label)}
	if err := p.FindObjectsInit(sess, tmpl); err != nil {
		return 0, err
	}
	defer p.FindObjectsFinal(sess)
	objs, _, err := p.FindObjects(sess, 2)
	if err != nil {
		return 0, err
	}
	if len(objs) != 1 {
		return 0, fmt.Errorf("signer: want exactly one object labelled %q (class %d), found %d", label, class, len(objs))
	}
	return objs[0], nil
}

// GenerateKeyPair creates a non-extractable secp256k1 key pair in the token (for provisioning and tests).
func GenerateKeyPair(module, tokenLabel, pin, keyLabel string) error {
	p := pkcs11.New(module)
	if p == nil {
		return fmt.Errorf("cannot load %s", module)
	}
	if err := p.Initialize(); err != nil && !errors.Is(err, pkcs11.Error(pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED)) {
		return err
	}
	slot, err := findSlot(p, tokenLabel)
	if err != nil {
		return err
	}
	sess, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return err
	}
	defer p.CloseSession(sess)
	if err := p.Login(sess, pkcs11.CKU_USER, pin); err != nil && !errors.Is(err, pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN)) {
		return err
	}
	pubT := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, OIDSecp256k1), pkcs11.NewAttribute(pkcs11.CKA_LABEL, keyLabel)}
	privT := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true), pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false), pkcs11.NewAttribute(pkcs11.CKA_LABEL, keyLabel)}
	_, _, err = p.GenerateKeyPair(sess, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)}, pubT, privT)
	return err
}

func (s *PKCS11) Address() string { return s.addr }
func (s *PKCS11) Kind() string    { return "pkcs11" }

// SignDigest runs CKM_ECDSA over the digest in the token and adds the recovery id.
func (s *PKCS11) SignDigest(_ context.Context, d []byte) ([]byte, error) {
	if len(d) != 32 {
		return nil, errors.New("signer: digest must be 32 bytes")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ctx.SignInit(s.sess, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}, s.key); err != nil {
		return nil, fmt.Errorf("signer: sign init: %w", err)
	}
	rs, err := s.ctx.Sign(s.sess, d)
	if err != nil {
		return nil, fmt.Errorf("signer: sign: %w", err)
	}
	if len(rs) != 64 {
		return nil, fmt.Errorf("signer: token returned a %d-byte signature", len(rs))
	}
	return evm.FromRS(new(big.Int).SetBytes(rs[:32]), new(big.Int).SetBytes(rs[32:]), d, s.pub)
}
