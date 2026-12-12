//go:build !pkcs11 || !cgo

package signer

import "errors"

// OpenPKCS11 is unavailable without the pkcs11 build tag (it needs cgo).
func OpenPKCS11(Config) (Signer, error) {
	return nil, errors.New("signer: built without PKCS#11 support (rebuild with -tags pkcs11 and cgo)")
}

// GenerateKeyPair is unavailable without the pkcs11 build tag.
func GenerateKeyPair(module, tokenLabel, pin, keyLabel string) error {
	return errors.New("signer: built without PKCS#11 support (rebuild with -tags pkcs11 and cgo)")
}
